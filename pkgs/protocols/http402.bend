import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ./pay_identifiers.bend as PayIdent
import ./private_remittance.bend as PrivRem
import ./http_payments.bend as HttpPay
import ../transactions/tx_bytes.bend as TxBytes
import ../transactions/atomic_beef.bend as AtomicBeef
import ../crypto/brc43_contract.bend as Brc43Contract
import ../crypto/scalar256.bend as Scalar
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage

# ==============================================================================
# BRC-120 (x402 settlement-gated), BRC-121 (simple 402 payments), BRC-166
# (P2PKH payments for HTTP 402)
# (bsv-plan-cat-http402)
# References: ReferenceRepos/BRCs/payments/0120.md (BRC-120 x402)
#             ReferenceRepos/BRCs/payments/0121.md (BRC-121 simple 402)
#             ReferenceRepos/BRCs/payments/0166.md (BRC-166 P2PKH)
#
# Each named header scheme and evidence profile is kept DISTINCT:
#   BRC-120 (x402, settlement-gated): `X402-Challenge` / `X402-Proof` headers
#     (per BRC-166 §2; the frozen merkleworks-x402-spec is NOT in this repo).
#     LOCAL SHAPE EVIDENCE ONLY (bsv-h1wa.10): presence/shape plus a
#     profile-tagged decision over CALLER-SUPPLIED evidence. This is not
#     x402 v1.0 role conformance and the shape decisions are never payment
#     acceptance; parsing a header proves nothing about settlement.
#   BRC-121 (simple 402): `x-bsv-sats` / `x-bsv-server` (server → client),
#     `x-bsv-beef` / `x-bsv-sender` / `x-bsv-nonce` / `x-bsv-time` /
#     `x-bsv-vout` (client → server). The real verifier derives the BRC-29
#     key with suffix base64(ascii(x-bsv-time)) (BRC-121 §3/§5), binds
#     server_priv to x-bsv-server and sender_pub to x-bsv-sender, enforces
#     the ±30 s freshness window against a host-supplied now_ms, refuses a
#     host-supplied wallet isMerge replay flag, and checks the Atomic BEEF
#     via the reviewed SPV package validator (reused, not reimplemented).
#   BRC-166 (P2PKH): `PAYMENT-REQUIRED` = base64(JSON(PaymentRequired)) with
#     x402Version 2, scheme "exact", network bsv:mainnet|bsv:testnet, asset
#     BSV, extra.chain bsv, extra.unit satoshi, extra.invoiceId required,
#     extra.lockingScriptHex required (hex), extra.expiresAt RFC 3339,
#     extra.payloadFormat.kind "p2pkh-rawtx"; `PAYMENT-SIGNATURE` =
#     base64(JSON(PaymentPayload)). The BASE verifier
#     (`verify_p2pkh402_payment`) checks the exact-parsed rawtx output sum
#     with checked U64 amounts and needs no detached signature or payer
#     identity (BRC-166 §3/§5.5/§9.4). `verify_p2pkh402_signed_payment` is a
#     separate LOCAL OPTIONAL profile (DER over sha256d(rawtx)); it is not
#     the base scheme and not the §9.1 optional origin signed receipt.
#
# WHAT THIS MODULE IS
#   * Pure decisions over SUPPLIED, typed records for the three profiles; a
#     matching grant case, a missing evidence case and a mismatched evidence
#     (profile) case, all through ONE pure settlement decision per profile.
#   * Evidence profiles are distinct types (EvidenceX402 / EvidenceSimple402
#     / EvidenceP2pkh402); an evidence record tagged for one profile never
#     settles another.
#   * Payment execution (broadcast, internalizeAction, wallet settlement) is
#     a typed port reporting unavailable results.
#
# WHAT THIS MODULE IS NOT
#   * No frozen-spec execution: BRC-120 verification itself (proof/nonce-UTXO
#     checks, RFC 8785 canonical JSON hashing) lives ONLY in the frozen
#     merkleworks-x402-spec repository; recorded as DEPENDENCY, never
#     re-derived here. The x402 decisions below are local shape evidence.
#   * No network, no wallet, no mempool: broadcast/internalizeAction is an
#     adapter (`payment_execute_availability`). Chain data reaches the pure
#     121 verifier only as a supplied Spv.ChainView judged by the reviewed
#     SPV package validator; now_ms/isMerge are supplied by the host that
#     owns the clock and the wallet, and Bend enforces their consequences.
#   * No claim that a supplied BRC-166 rawtx is validly signed or mineable;
#     the amount/output-sum check is arithmetic over the parsed outputs only,
#     and input-signature/broadcast validity is network arbitration (§9.3).
# ==============================================================================

type Http402PortAvailability is Data:
  Http402Unavailable{}
  Http402Available{}

# BRC-120 (x402 settlement-gated): the frozen spec (merkleworks-x402-spec)
# is not in this repo; this boundary checks presence/shape only and records
# the rest as DEPENDENCY.
type X402Challenge is Data:
  X402Challenge{challenge: String}

type X402Proof is Data:
  X402Proof{proof: String}

# BRC-121 (simple 402 payments)
type Simple402Challenge is Data:
  Simple402Challenge{sats: String, server: String}

type Simple402Paid is Data:
  Simple402Paid{beef: String, sender: String, nonce: String, time: String, vout: String}

# BRC-166 (P2PKH payments for HTTP 402)
type P2pkhExtra is Data:
  P2pkhExtra{chain: String, unit: String, invoice_id: String, locking_script_hex: String, expires_at: String, payload_format_kind: String, submit_url: Maybe<&2, String>}

type P2pkhRequirements is Data:
  P2pkhRequirements{scheme: String, network: String, amount: String, asset: String, pay_to: String, max_timeout_seconds: U64.U64, extra: P2pkhExtra}

type P2pkhChallenge is Data:
  P2pkhChallenge{x402_version: U64.U64, resource: String, accepts: +List<P2pkhRequirements>}

type P2pkhPayload is Data:
  P2pkhPayload{locking_script_hex: String, rawtx: String}

type P2pkhPaymentPayload is Data:
  P2pkhPaymentPayload{x402_version: U64.U64, accepted: P2pkhRequirements, payload: P2pkhPayload}

# Distinct evidence profiles (never blended)
type EvidenceProfile is Data:
  EvidenceX402{}
  EvidenceSimple402{}
  EvidenceP2pkh402{}

type EvidenceStatus is Data:
  EvidenceVerified{}
  EvidenceUnverified{}

type SettlementEvidence is Data:
  SettlementEvidence{profile: EvidenceProfile, status: EvidenceStatus}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def string_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case _:
      True{}

def base64_valid.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def hex_bytes.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match r:
    case Done{bs}:
      Some{bs}
    case Fail{_}:
      None{}

def tx_parses.go3(m: Maybe<TxBytes.TransactionPrefix>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def http402_port_str(+p: Http402PortAvailability) -> String:
  match p:
    case Http402Unavailable{}:
      "unavailable"
    case Http402Available{}:
      "available"

# Payment execution (broadcast, internalizeAction) is an adapter; nothing
# here performs it.
def payment_execute_availability() -> Http402PortAvailability:
  Http402Unavailable{}

# --------------------------------------------------------------------------
# BRC-120 (x402 settlement-gated, frozen spec) decisions
# --------------------------------------------------------------------------

def x402_challenge_decision.go(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:challenge"

def x402_proof_decision.go(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:proof"

# --------------------------------------------------------------------------
# BRC-121 (simple 402) decisions
# --------------------------------------------------------------------------

def simple402_challenge_decision.server(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:server"

def simple402_paid_decision.vout(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:vout"
# --------------------------------------------------------------------------
# BRC-166 (P2PKH) decisions
# --------------------------------------------------------------------------

def p2pkh_requirements_decision.payload_format(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:payload-format"

# --------------------------------------------------------------------------
# BRC-166 payment payload decision (incl. the output-sum check)
# --------------------------------------------------------------------------

def amount_ok.cmp(cmp: Cmp) -> Bool:
  match cmp:
    case GT{}:
      False{}
    case _:
      True{}

def amount_ok.bytes(digest: PayIdent.Digest, paid: Maybe<U64.U64>) -> Bool:
  match digest:
    case PayIdent.Digest{1n, amount}:
      match paid:
        case Some{sum}:
          amount_ok.cmp(U64.cmp_u64(amount, sum))
        case None{}:
          False{}
    case _:
      False{}

def scheme_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{scheme, _, _, _, _, _, _}:
      scheme

def network_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{_, network, _, _, _, _, _}:
      network

def amount_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{_, _, amount, _, _, _, _}:
      amount

def extra_locking_script(+e: P2pkhExtra) -> String:
  match e:
    case P2pkhExtra{_, _, _, locking_script_hex, _, _, _}:
      locking_script_hex

def p2pkh_payment_decision.amount(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:insufficient-funds"

# --------------------------------------------------------------------------
# Evidence profiles: never blended; each profile has its own settlement gate
# --------------------------------------------------------------------------

def profile_tag(+p: EvidenceProfile) -> U32:
  match p:
    case EvidenceX402{}:
      1
    case EvidenceSimple402{}:
      2
    case EvidenceP2pkh402{}:
      3

def evidence_status_ok(+e: SettlementEvidence) -> Bool:
  match e:
    case SettlementEvidence{_, status}:
      match status:
        case EvidenceVerified{}:
          True{}
        case EvidenceUnverified{}:
          False{}

def x402_settlement_decision.status(ok: Bool) -> String:
  match ok:
    case True{}:
      "granted"
    case False{}:
      "unsettled"

def simple402_settlement_decision.status(ok: Bool) -> String:
  match ok:
    case True{}:
      "granted"
    case False{}:
      "unsettled"

def p2pkh_settlement_decision.status(ok: Bool) -> String:
  match ok:
    case True{}:
      "granted"
    case False{}:
      "unsettled"

def accepts_decision.keep(+acc: String, +d: String) -> String:
  match acc:
    case "accepted":
      d
    case _:
      acc

def bytes_eq_ci.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case Con{_, _}:
          False{}
    case Con{x, +xa}:
      match b:
        case Nil{}:
          False{}
        case Con{y, +xb}:
          bytes_eq_ci.go(xa, xb, andb(eq, U32.is_eq(PayIdent.lower_code(x), PayIdent.lower_code(y))))

def u64_eq_two(+v: U64.U64) -> Bool:
  match v:
    case U64.U64{lo, hi}:
      andb(U32.is_eq(lo, 2), U32.is_eq(hi, 0))

def base58_u32(+x: U32) -> Bool:
  or_bool(or_bool(Common.in_u32(x, 49, 57), or_bool(Common.in_u32(x, 65, 72), Common.in_u32(x, 74, 78))), or_bool(or_bool(Common.in_u32(x, 80, 90), or_bool(Common.in_u32(x, 97, 107), Common.in_u32(x, 109, 122))), False{}))

def network_ok.go(+ps: +List<U32>) -> Bool:
  or_bool(PayIdent.bytes_eq(ps, [98, 115, 118, 58, 109, 97, 105, 110, 110, 101, 116]), PayIdent.bytes_eq(ps, [98, 115, 118, 58, 116, 101, 115, 116, 110, 101, 116]))

def hex_nonempty.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bs}:
      notb(Nat.is_eq(List.length(&2, U32, bs), 0n))
    case Fail{_}:
      False{}

def base64_valid_nonempty.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bs}:
      notb(Nat.is_eq(List.length(&2, U32, bs), 0n))
    case Fail{_}:
      False{}

def base64_valid(+s: String) -> Bool:
  base64_valid.go(Common.b64_decode(s))

def hex_bytes(+s: String) -> Maybe<&2, +List<U32>>:
  hex_bytes.go(Common.hex_decode(s))

def tx_parses.go2(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      tx_parses.go3(TxBytes.parse_prefix(bs))
    case None{}:
      False{}

def x402_challenge_decision(+c: X402Challenge) -> String:
  match c:
    case X402Challenge{challenge}:
      x402_challenge_decision.go(string_nonempty(challenge))

def x402_proof_decision(+p: X402Proof) -> String:
  match p:
    case X402Proof{proof}:
      x402_proof_decision.go(string_nonempty(proof))

def simple402_challenge_decision.sats(ok: Bool, +server: String) -> String:
  match ok:
    case False{}:
      "rejected:sats"
    case True{}:
      simple402_challenge_decision.server(PayIdent.is_identity_key_hex(server))

def p2pkh_requirements_decision.expires_at(ok: Bool, +payload_format_kind: String) -> String:
  match ok:
    case False{}:
      "rejected:expires-at"
    case True{}:
      p2pkh_requirements_decision.payload_format(String.eq(payload_format_kind, "p2pkh-rawtx"))

def locking_script_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{_, _, _, _, _, _, extra}:
      extra_locking_script(extra)

def evidence_profile_ok(+e: SettlementEvidence, +want: U32) -> Bool:
  match e:
    case SettlementEvidence{profile, _}:
      U32.is_eq(profile_tag(profile), want)

def x402_settlement_decision.evidence(+evidence: SettlementEvidence) -> String:
  x402_settlement_decision.status(evidence_status_ok(evidence))

def simple402_settlement_decision.evidence(+evidence: SettlementEvidence) -> String:
  simple402_settlement_decision.status(evidence_status_ok(evidence))

def p2pkh_settlement_decision.evidence(+evidence: SettlementEvidence) -> String:
  p2pkh_settlement_decision.status(evidence_status_ok(evidence))

def bytes_eq_ci(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq_ci.go(a, b, True{})

def charset_ok.go(+ps: +List<U32>, ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{x, +rest}:
      charset_ok.go(rest, andb(ok, base58_u32(x)))

def network_ok(+n: String) -> Bool:
  network_ok.go(PayIdent.string_cps(n))

def hex_nonempty(+s: String) -> Bool:
  hex_nonempty.go(Common.hex_decode(s))

def base64_valid_nonempty(+s: String) -> Bool:
  base64_valid_nonempty.go(Common.b64_decode(s))

def tx_parses(+s: String) -> Bool:
  tx_parses.go2(hex_bytes(s))

def p2pkh_requirements_decision.locking_script(ok: Bool, +expires_at: String, +payload_format_kind: String) -> String:
  match ok:
    case False{}:
      "rejected:locking-script"
    case True{}:
      p2pkh_requirements_decision.expires_at(PayIdent.rfc3339_ok(expires_at), payload_format_kind)

def x402_settlement_decision.proof(d: String, +evidence: SettlementEvidence) -> String:
  match d:
    case "accepted":
      x402_settlement_decision.evidence(evidence)
    case _:
      d

def simple402_settlement_decision.paid(d: String, +evidence: SettlementEvidence) -> String:
  match d:
    case "accepted":
      simple402_settlement_decision.evidence(evidence)
    case _:
      d

def p2pkh_settlement_decision.payment(d: String, +evidence: SettlementEvidence) -> String:
  match d:
    case "accepted":
      p2pkh_settlement_decision.evidence(evidence)
    case _:
      d

def outputs_paid.add_result(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<U64.U64>:
  match r:
    case Done{sum}:
      Some{sum}
    case Fail{_}:
      None{}

def outputs_paid.add(amount: Result<&2, &2, TxBytes.TxWireError, U64.U64>, acc: Maybe<U64.U64>) -> Maybe<U64.U64>:
  match amount:
    case Done{value}:
      match acc:
        case Some{sum}:
          outputs_paid.add_result(U64.add(sum, value))
        case None{}:
          None{}
    case Fail{_}:
      None{}

def outputs_paid.step(matches: Bool, out: TxBytes.TxOutBytes, acc: Maybe<U64.U64>) -> Maybe<U64.U64>:
  match matches:
    case True{}:
      outputs_paid.add(TxBytes.sat64(out), acc)
    case False{}:
      acc

def outputs_paid.go(outputs: +List<TxBytes.TxOutBytes>, +target: +List<U32>, acc: Maybe<U64.U64>) -> Maybe<U64.U64>:
  match outputs:
    case Nil{}:
      acc
    case Con{+o, rest}:
      match o:
        case TxBytes.TxOutBytes{_, script_pubkey}:
          outputs_paid.go(rest, target, outputs_paid.step(bytes_eq_ci(script_pubkey, target), o, acc))
# --------------------------------------------------------------------------
# Typed records: distinct per profile, plus evidence profiles
# --------------------------------------------------------------------------

def charset_ok(+ps: +List<U32>) -> Bool:
  match ps:
    case Nil{}:
      False{}
    case _:
      charset_ok.go(ps, True{})

def p2pkh_requirements_decision.invoice(ok: Bool, +locking_script_hex: String, +expires_at: String, +payload_format_kind: String) -> String:
  match ok:
    case False{}:
      "rejected:invoice-id"
    case True{}:
      p2pkh_requirements_decision.locking_script(hex_nonempty(locking_script_hex), expires_at, payload_format_kind)

def x402_settlement_decision.challenge(d: String, +p: X402Proof, +evidence: SettlementEvidence) -> String:
  match d:
    case "accepted":
      x402_settlement_decision.proof(x402_proof_decision(p), evidence)
    case _:
      d

def tx_paid_sum.sum(+tx: TxBytes.TransactionBytes, +target: Maybe<&2, +List<U32>>) -> Maybe<U64.U64>:
  match tx:
    case TxBytes.TransactionBytes{_, _, outputs, _}:
      match target:
        case Some{ts}:
          outputs_paid.go(outputs, ts, Some{U64.U64{0, 0}})
        case None{}:
          None{}

def address_like(+s: String) -> Bool:
  charset_ok(PayIdent.string_cps(s))

# Base58 charset check (Bitcoin address alphabet); no checksum verification.
def p2pkh_requirements_decision.unit(ok: Bool, +invoice_id: String, +locking_script_hex: String, +expires_at: String, +payload_format_kind: String) -> String:
  match ok:
    case False{}:
      "rejected:unit"
    case True{}:
      p2pkh_requirements_decision.invoice(string_nonempty(invoice_id), locking_script_hex, expires_at, payload_format_kind)

def x402_settlement_decision.profile(ok: Bool, +c: X402Challenge, +p: X402Proof, +evidence: SettlementEvidence) -> String:
  match ok:
    case False{}:
      "rejected:profile"
    case True{}:
      x402_settlement_decision.challenge(x402_challenge_decision(c), p, evidence)

def tx_paid_sum.tx(m: Maybe<TxBytes.TransactionPrefix>, +target: Maybe<&2, +List<U32>>) -> Maybe<U64.U64>:
  match m:
    case None{}:
      None{}
    case Some{prefix}:
      match prefix:
        case TxBytes.TransactionPrefix{tx, _}:
          tx_paid_sum.sum(tx, target)

def decimal_digits(+chars: +List<U32>) -> Bool:
  match chars:
    case Nil{}:
      True{}
    case +char <> +rest:
      andb(PayIdent.digit_u32(char), decimal_digits(rest))

def decimal_nonempty(+chars: +List<U32>) -> Bool:
  match chars:
    case Nil{}:
      False{}
    case _:
      decimal_digits(chars)

def decimal_ok(+s: String) -> Bool:
  decimal_nonempty(PayIdent.string_cps(s))

def amount_ok(+amount: String, paid: Maybe<U64.U64>) -> Bool:
  amount_ok.bytes(PayIdent.sats_digits(PayIdent.string_cps(amount)), paid)

def p2pkh_requirements_decision.chain(ok: Bool, +unit: String, +invoice_id: String, +locking_script_hex: String, +expires_at: String, +payload_format_kind: String) -> String:
  match ok:
    case False{}:
      "rejected:chain"
    case True{}:
      p2pkh_requirements_decision.unit(String.eq(unit, "satoshi"), invoice_id, locking_script_hex, expires_at, payload_format_kind)

def x402_settlement_decision(+c: X402Challenge, +p: X402Proof, +evidence: SettlementEvidence) -> String:
  x402_settlement_decision.profile(evidence_profile_ok(evidence, 1), c, p, evidence)

def tx_paid_sum.bytes(+m: Maybe<&2, +List<U32>>, +target: Maybe<&2, +List<U32>>) -> Maybe<U64.U64>:
  match m:
    case None{}:
      None{}
    case Some{bs}:
      tx_paid_sum.tx(TxBytes.parse_prefix(bs), target)

def simple402_challenge_decision(+c: Simple402Challenge) -> String:
  match c:
    case Simple402Challenge{sats, server}:
      simple402_challenge_decision.sats(decimal_ok(sats), server)

def simple402_paid_decision.time(ok: Bool, +vout: String) -> String:
  match ok:
    case False{}:
      "rejected:time"
    case True{}:
      simple402_paid_decision.vout(decimal_ok(vout))

def p2pkh_requirements_decision.pay_to(ok: Bool, +extra: P2pkhExtra) -> String:
  match ok:
    case False{}:
      "rejected:pay-to"
    case True{}:
      match extra:
        case P2pkhExtra{chain, unit, invoice_id, locking_script_hex, expires_at, payload_format_kind, _}:
          p2pkh_requirements_decision.chain(String.eq(chain, "bsv"), unit, invoice_id, locking_script_hex, expires_at, payload_format_kind)

def tx_paid_sum(+rawtx: String, +script_hex: String) -> Maybe<U64.U64>:
  tx_paid_sum.bytes(hex_bytes(rawtx), hex_bytes(script_hex))

def simple402_paid_decision.nonce(ok: Bool, +time: String, +vout: String) -> String:
  match ok:
    case False{}:
      "rejected:nonce"
    case True{}:
      simple402_paid_decision.time(decimal_ok(time), vout)

def p2pkh_requirements_decision.asset(ok: Bool, +pay_to: String, +extra: P2pkhExtra) -> String:
  match ok:
    case False{}:
      "rejected:asset"
    case True{}:
      p2pkh_requirements_decision.pay_to(address_like(pay_to), extra)

def p2pkh_payment_decision.script_match(ok: Bool, +rawtx: String, +locking_script_hex: String, +accepted: P2pkhRequirements) -> String:
  match ok:
    case False{}:
      "rejected:locking-script-mismatch"
    case True{}:
      p2pkh_payment_decision.amount(amount_ok(amount_of(accepted), tx_paid_sum(rawtx, locking_script_hex)))

def simple402_paid_decision.sender(ok: Bool, +nonce: String, +time: String, +vout: String) -> String:
  match ok:
    case False{}:
      "rejected:sender"
    case True{}:
      simple402_paid_decision.nonce(base64_valid_nonempty(nonce), time, vout)

def p2pkh_requirements_decision.amount(ok: Bool, +asset: String, +pay_to: String, +extra: P2pkhExtra) -> String:
  match ok:
    case False{}:
      "rejected:amount"
    case True{}:
      p2pkh_requirements_decision.asset(String.eq(asset, "BSV"), pay_to, extra)

def p2pkh_payment_decision.script(ok: Bool, +rawtx: String, +locking_script_hex: String, +accepted: P2pkhRequirements) -> String:
  match ok:
    case False{}:
      "rejected:locking-script"
    case True{}:
      p2pkh_payment_decision.script_match(bytes_eq_ci(PayIdent.string_cps(locking_script_hex), PayIdent.string_cps(locking_script_of(accepted))), rawtx, locking_script_hex, accepted)

def simple402_paid_decision.beef(ok: Bool, +sender: String, +nonce: String, +time: String, +vout: String) -> String:
  match ok:
    case False{}:
      "rejected:beef"
    case True{}:
      simple402_paid_decision.sender(PayIdent.is_identity_key_hex(sender), nonce, time, vout)

def p2pkh_requirements_decision.network(ok: Bool, +amount: String, +asset: String, +pay_to: String, +extra: P2pkhExtra) -> String:
  match ok:
    case False{}:
      "rejected:network"
    case True{}:
      p2pkh_requirements_decision.amount(decimal_ok(amount), asset, pay_to, extra)

def p2pkh_payment_decision.rawtx_parse(ok: Bool, +rawtx: String, +locking_script_hex: String, +accepted: P2pkhRequirements) -> String:
  match ok:
    case False{}:
      "rejected:rawtx"
    case True{}:
      p2pkh_payment_decision.script(hex_nonempty(locking_script_hex), rawtx, locking_script_hex, accepted)

def simple402_paid_decision(+p: Simple402Paid) -> String:
  match p:
    case Simple402Paid{beef, sender, nonce, time, vout}:
      simple402_paid_decision.beef(base64_valid_nonempty(beef), sender, nonce, time, vout)

def p2pkh_requirements_decision.scheme(ok: Bool, +network: String, +amount: String, +asset: String, +pay_to: String, +extra: P2pkhExtra) -> String:
  match ok:
    case False{}:
      "rejected:scheme"
    case True{}:
      p2pkh_requirements_decision.network(network_ok(network), amount, asset, pay_to, extra)

def p2pkh_payment_decision.rawtx(ok: Bool, +rawtx: String, +locking_script_hex: String, +accepted: P2pkhRequirements) -> String:
  match ok:
    case False{}:
      "rejected:rawtx"
    case True{}:
      p2pkh_payment_decision.rawtx_parse(tx_parses(rawtx), rawtx, locking_script_hex, accepted)

def simple402_settlement_decision.challenge(d: String, +p: Simple402Paid, +evidence: SettlementEvidence) -> String:
  match d:
    case "accepted":
      simple402_settlement_decision.paid(simple402_paid_decision(p), evidence)
    case _:
      d

def p2pkh_requirements_decision(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{scheme, network, amount, asset, pay_to, _, extra}:
      p2pkh_requirements_decision.scheme(String.eq(scheme, "exact"), network, amount, asset, pay_to, extra)

def p2pkh_payment_decision.network(ok: Bool, +accepted: P2pkhRequirements, +payload: P2pkhPayload) -> String:
  match ok:
    case False{}:
      "rejected:network"
    case True{}:
      match payload:
        case P2pkhPayload{locking_script_hex, rawtx}:
          p2pkh_payment_decision.rawtx(hex_nonempty(rawtx), rawtx, locking_script_hex, accepted)

def simple402_settlement_decision.profile(ok: Bool, +c: Simple402Challenge, +p: Simple402Paid, +evidence: SettlementEvidence) -> String:
  match ok:
    case False{}:
      "rejected:profile"
    case True{}:
      simple402_settlement_decision.challenge(simple402_challenge_decision(c), p, evidence)

def accepts_decision.go(+rs: +List<P2pkhRequirements>, +acc: String) -> String:
  match rs:
    case Nil{}:
      acc
    case Con{+h, +t}:
      accepts_decision.go(t, accepts_decision.keep(acc, p2pkh_requirements_decision(h)))

def p2pkh_payment_decision.scheme(ok: Bool, +accepted: P2pkhRequirements, +payload: P2pkhPayload) -> String:
  match ok:
    case False{}:
      "rejected:scheme"
    case True{}:
      p2pkh_payment_decision.network(network_ok(network_of(accepted)), accepted, payload)

def simple402_settlement_decision(+c: Simple402Challenge, +p: Simple402Paid, +evidence: SettlementEvidence) -> String:
  simple402_settlement_decision.profile(evidence_profile_ok(evidence, 2), c, p, evidence)

def p2pkh_challenge_decision.accepts(ok: Bool, +accepts: +List<P2pkhRequirements>) -> String:
  match ok:
    case False{}:
      "rejected:accepts"
    case True{}:
      accepts_decision.go(accepts, "accepted")

def p2pkh_payment_decision.version(ok: Bool, +accepted: P2pkhRequirements, +payload: P2pkhPayload) -> String:
  match ok:
    case False{}:
      "rejected:version"
    case True{}:
      p2pkh_payment_decision.scheme(String.eq(scheme_of(accepted), "exact"), accepted, payload)

def p2pkh_challenge_decision.resource(ok: Bool, +accepts: +List<P2pkhRequirements>) -> String:
  match ok:
    case False{}:
      "rejected:resource"
    case True{}:
      p2pkh_challenge_decision.accepts(Nat.is_le(1n, List.length(&2, P2pkhRequirements, accepts)), accepts)

def p2pkh_payment_decision(+p: P2pkhPaymentPayload) -> String:
  match p:
    case P2pkhPaymentPayload{x402_version, accepted, payload}:
      p2pkh_payment_decision.version(u64_eq_two(x402_version), accepted, payload)

def p2pkh_challenge_decision.version(ok: Bool, +resource: String, +accepts: +List<P2pkhRequirements>) -> String:
  match ok:
    case False{}:
      "rejected:version"
    case True{}:
      p2pkh_challenge_decision.resource(string_nonempty(resource), accepts)

def p2pkh_settlement_decision.profile(ok: Bool, +c: P2pkhPaymentPayload, +evidence: SettlementEvidence) -> String:
  match ok:
    case False{}:
      "rejected:profile"
    case True{}:
      p2pkh_settlement_decision.payment(p2pkh_payment_decision(c), evidence)

def p2pkh_challenge_decision(+c: P2pkhChallenge) -> String:
  match c:
    case P2pkhChallenge{x402_version, resource, accepts}:
      p2pkh_challenge_decision.version(u64_eq_two(x402_version), resource, accepts)

def p2pkh_settlement_decision(+c: P2pkhPaymentPayload, +evidence: SettlementEvidence) -> String:
  p2pkh_settlement_decision.profile(evidence_profile_ok(evidence, 3), c, evidence)

# ==============================================================================
# Real BRC-121 / BRC-166 HTTP 402 Payment Verification
# (BRC-29 derived P2PKH + Atomic BEEF SPV + Checked U64 + ECDSA)
# (bsv-plan-proto-payments-swaps-real; wire-contract repair bsv-h1wa.10)
# ==============================================================================

# BRC-121 §3 steps 4-5 / §5 step 4: the derivation suffix is
# base64(ascii(x-bsv-time)) with canonical RFC 4648 padding — never the raw
# decimal string, never double-encoded, never unpadded.
def simple402_time_suffix.go(rb: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, String>:
  match rb:
    case Done{bs}: Done{Common.b64_encode(bs)}
    case Fail{e}: Fail{e}

def simple402_time_suffix(+time: String) -> Result<&2, &2, Common.Diagnostic, String>:
  simple402_time_suffix.go(Common.utf8_encode(PayIdent.string_cps(time)))

# BRC-121 §5 step 2: reject when |now_ms - time_ms| is more than 30 seconds.
def simple402_time_fresh.le_diff(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match r:
    case Done{d}: Common.u64_le(d, U64.U64{30000, 0})
    case Fail{_}: False{}

def simple402_time_fresh.diff_cmp(c: Cmp, +a: U64.U64, +b: U64.U64) -> Bool:
  match c:
    case GT{}: simple402_time_fresh.le_diff(U64.sub(a, b))
    case LT{}: simple402_time_fresh.le_diff(U64.sub(b, a))
    case EQ{}: True{}

def simple402_time_fresh.diff(+a: U64.U64, +b: U64.U64) -> Bool:
  simple402_time_fresh.diff_cmp(U64.cmp_u64(a, b), a, b)

def simple402_time_fresh.go(m: Maybe<&2, U64.U64>, +now_ms: U64.U64) -> Bool:
  match m:
    case Some{tv}: simple402_time_fresh.diff(now_ms, tv)
    case None{}: False{}

def simple402_time_fresh(+now_ms: U64.U64, +time: String) -> Bool:
  simple402_time_fresh.go(HttpPay.decimal_header(time), now_ms)

def verify_simple402_payment.hex_pub_eq.go(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +pub: +List<U32>) -> Bool:
  match r:
    case Done{bs}: Common.bytes_eq(bs, pub)
    case Fail{_}: False{}

def verify_simple402_payment.hex_pub_eq(+s: String, +pub: +List<U32>) -> Bool:
  verify_simple402_payment.hex_pub_eq.go(Common.hex_decode(s), pub)

def verify_simple402_payment.server_pub_eq(rp: Result<&2, &2, Common.Diagnostic, +List<U32>>, +server_hex: String) -> Bool:
  match rp:
    case Done{pub}: verify_simple402_payment.hex_pub_eq(server_hex, pub)
    case Fail{_}: False{}

# BRC-121 §1/§2/§5: the verification keys must be the advertised identities:
# server_priv must derive x-bsv-server and sender_pub must equal x-bsv-sender.
def verify_simple402_payment.server_bound(+server_priv: +List<U32>, +server_hex: String) -> Bool:
  verify_simple402_payment.server_pub_eq(
    Brc43Contract.pub_from_scalars(Scalar.secret_from_bytes(server_priv)), server_hex)

def verify_simple402_payment.sender_bound(+sender_pub: +List<U32>, +sender_hex: String) -> Bool:
  verify_simple402_payment.hex_pub_eq(sender_hex, sender_pub)

def verify_simple402_payment.spv_class(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, +atomic_beef: +List<U32>, +vout: U32, +expected_script: +List<U32>, +min_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match r:
    case Fail{SpvPackage.UntrustedAnchor{}}: Fail{Common.UntrustedAnchor{"simple402 Atomic BEEF chain anchor untrusted"}}
    case Fail{SpvPackage.AtomicFailure{_}}: Fail{Common.Invalid{"simple402 malformed Atomic BEEF package"}}
    case Fail{SpvPackage.WireFailure{_}}: Fail{Common.Invalid{"simple402 malformed Atomic BEEF package"}}
    case Fail{SpvPackage.GraphFailure{_}}: Fail{Common.Invalid{"simple402 malformed Atomic BEEF package"}}
    case Fail{SpvPackage.MissingRecords{}}: Fail{Common.Invalid{"simple402 malformed Atomic BEEF package"}}
    case Fail{SpvPackage.MissingParentOutput{}}: Fail{Common.Invalid{"simple402 malformed Atomic BEEF package"}}
    case Fail{_}: Fail{Common.Invalid{"simple402 Atomic BEEF SPV package verification failed"}}
    case Done{_}: PrivRem.verify_atomic_p2pkh_output.parsed(AtomicBeef.atomic_parse(atomic_beef), vout, expected_script, min_sats)

def verify_simple402_payment.derived(rd: Result<&2, &2, Common.Diagnostic, +List<U32>>, +atomic_beef: +List<U32>, +vout: U32, +min_sats: U64.U64, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rd:
    case Fail{e}: Fail{e}
    case Done{pub}: verify_simple402_payment.spv_class(SpvPackage.verify_atomic_spv(atomic_beef, view, policy), atomic_beef, vout, PrivRem.brc29_p2pkh_script(pub), min_sats)

def verify_simple402_payment.suffix(rs: Result<&2, &2, Common.Diagnostic, String>, +server_priv: +List<U32>, +sender_pub: +List<U32>, +nonce: String, +beef_bytes: +List<U32>, +vout_lo: U32, +min_sats: U64.U64, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rs:
    case Fail{e}: Fail{e}
    case Done{suf}: verify_simple402_payment.derived(
      PrivRem.derive_brc29_payment_pubkey(server_priv, sender_pub, nonce, suf, True{}),
      beef_bytes, vout_lo, min_sats, view, policy)

def verify_simple402_payment.vout_hi(hi_zero: Bool, +server_priv: +List<U32>, +sender_pub: +List<U32>, +nonce: String, +time: String, +beef_bytes: +List<U32>, +vout_lo: U32, +min_sats: U64.U64, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match hi_zero:
    case True{}:
      verify_simple402_payment.suffix(
        simple402_time_suffix(time),
        server_priv, sender_pub, nonce, beef_bytes, vout_lo, min_sats, view, policy)
    case False{}:
      Fail{Common.Invalid{"simple402 vout exceeds U32"}}

def verify_simple402_payment.parsed(rb: Result<&2, &2, Common.Diagnostic, +List<U32>>, ms: Maybe<&2, U64.U64>, mv: Maybe<&2, U64.U64>,
    +server_priv: +List<U32>, +sender_pub: +List<U32>, +nonce: String, +time: String, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rb ms mv:
    case Done{beef_bytes} Some{min_sats} Some{U64.U64{vout_lo, vout_hi}}:
      verify_simple402_payment.vout_hi(U32.is_eq(vout_hi, 0), server_priv, sender_pub, nonce, time, beef_bytes, vout_lo, min_sats, view, policy)
    case Fail{e} _ _: Fail{e}
    case _ None{} _: Fail{Common.Invalid{"invalid simple402 sats"}}
    case _ _ None{}: Fail{Common.Invalid{"invalid simple402 vout"}}

def verify_simple402_payment.replay(is_merge: Bool, +server_priv: +List<U32>, +sender_pub: +List<U32>, +sats_s: String, +beef_b64: String, +nonce: String, +time: String, +vout_s: String, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match is_merge:
    case True{}: Fail{Common.Invalid{"simple402 replay: wallet isMerge"}}
    case False{}: verify_simple402_payment.parsed(Common.b64_decode(beef_b64), HttpPay.decimal_header(sats_s), HttpPay.decimal_header(vout_s), server_priv, sender_pub, nonce, time, view, policy)

def verify_simple402_payment.fresh(fresh_ok: Bool, is_merge: Bool, +server_priv: +List<U32>, +sender_pub: +List<U32>, +sats_s: String, +beef_b64: String, +nonce: String, +time: String, +vout_s: String, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match fresh_ok:
    case False{}: Fail{Common.Invalid{"simple402 time outside 30s freshness window"}}
    case True{}: verify_simple402_payment.replay(is_merge, server_priv, sender_pub, sats_s, beef_b64, nonce, time, vout_s, view, policy)

def verify_simple402_payment.bound(server_ok: Bool, sender_ok: Bool, +now_ms: U64.U64, is_merge: Bool, +server_priv: +List<U32>, +sender_pub: +List<U32>, +sats_s: String, +beef_b64: String, +nonce: String, +time: String, +vout_s: String, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match server_ok sender_ok:
    case True{} True{}: verify_simple402_payment.fresh(simple402_time_fresh(now_ms, time), is_merge, server_priv, sender_pub, sats_s, beef_b64, nonce, time, vout_s, view, policy)
    case False{} _: Fail{Common.Invalid{"simple402 server key does not match x-bsv-server"}}
    case _ False{}: Fail{Common.Invalid{"simple402 sender key does not match x-bsv-sender"}}

def verify_simple402_payment.gate(ok: Bool, +server_priv: +List<U32>, +sender_pub: +List<U32>, +sats_s: String, +beef_b64: String, +nonce: String, +time: String, +vout_s: String, +server_hex: String, +sender_hex: String, +now_ms: U64.U64, is_merge: Bool, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"invalid BRC-121 simple402 challenge/payment or keys"}}
    case True{}:
      verify_simple402_payment.bound(
        verify_simple402_payment.server_bound(server_priv, server_hex),
        verify_simple402_payment.sender_bound(sender_pub, sender_hex),
        now_ms, is_merge, server_priv, sender_pub, sats_s, beef_b64, nonce, time, vout_s, view, policy)

# now_ms is the host server clock in Unix milliseconds and is_merge is the
# host wallet's internalizeAction isMerge result for this transaction
# (BRC-121 §5 steps 2 and 5); Bend enforces both, the host authenticates them.
def verify_simple402_payment(+server_priv: +List<U32>, +sender_pub: +List<U32>, +challenge: Simple402Challenge, +paid: Simple402Paid, +now_ms: U64.U64, is_merge: Bool, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match challenge paid:
    case Simple402Challenge{+sats_s, +srv} Simple402Paid{+beef_b64, +snd, +nonce, +time, +vout_s}:
      +ok = String.eq(simple402_challenge_decision(Simple402Challenge{sats_s, srv}), "accepted") && String.eq(simple402_paid_decision(Simple402Paid{beef_b64, snd, nonce, time, vout_s}), "accepted") && Common.hash32_ok(server_priv) && Common.sec_compressed_ok(sender_pub)
      verify_simple402_payment.gate(ok, server_priv, sender_pub, sats_s, beef_b64, nonce, time, vout_s, srv, snd, now_ms, is_merge, view, policy)

def sum_matching_outputs.add(matched: Bool, ms: Maybe<&2, U64.U64>, acc: Result<&2, &2, Common.Diagnostic, U64.U64>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match matched ms acc:
    case False{} _ _: acc
    case True{} _ Fail{e}: Fail{e}
    case True{} Some{v} Done{s}: Common.u64_add_checked(s, v)
    case True{} None{} Done{_}: Fail{Common.Invalid{"malformed satoshis in rawtx output"}}

def sum_matching_outputs(+outs: +List<TxBytes.TxOutBytes>, +target_script: +List<U32>, acc: Result<&2, &2, Common.Diagnostic, U64.U64>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match outs:
    case Nil{}: acc
    case Con{TxBytes.TxOutBytes{sats_le, script}, rest}:
      sum_matching_outputs(rest, target_script, sum_matching_outputs.add(Common.bytes_eq(script, target_script), PrivRem.le8_to_u64(sats_le), acc))

# BRC-166 base verification (§5.5/§5.6 step 6): exact rawtx parse, checked
# output sum to the required locking script, overpayment accepted. The base
# payload carries no detached signature and no payer identity (§3, §9.4).
def verify_p2pkh402_payment.cmp_zero(is_zero: Bool, ge: Bool, +paid_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match is_zero ge:
    case _ True{}: Done{paid_sats}
    case True{} False{}: Fail{Common.Invalid{"BRC-166 no output pays the required locking script"}}
    case False{} False{}: Fail{Common.Invalid{"BRC-166 matching output satoshis below required amount"}}

def verify_p2pkh402_payment.cmp(ge: Bool, +paid_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  verify_p2pkh402_payment.cmp_zero(U64.is_zero(paid_sats), ge, paid_sats)

def verify_p2pkh402_payment.sum(rsum: Result<&2, &2, Common.Diagnostic, U64.U64>, +min_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rsum:
    case Fail{e}: Fail{e}
    case Done{+paid_sats}: verify_p2pkh402_payment.cmp(Common.u64_le(min_sats, paid_sats), paid_sats)

def verify_p2pkh402_payment.parsed(rtx: Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>, rscr: Result<&2, &2, Common.Diagnostic, +List<U32>>, ms: Maybe<&2, U64.U64>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rtx rscr ms:
    case Done{TxBytes.TransactionBytes{_, _, outs, _}} Done{target_script} Some{min_sats}:
      verify_p2pkh402_payment.sum(sum_matching_outputs(outs, target_script, Done{U64.U64{0, 0}}), min_sats)
    case Fail{_} _ _: Fail{Common.Invalid{"BRC-166 rawtx decode failed"}}
    case _ Fail{e} _: Fail{e}
    case _ _ None{}: Fail{Common.Invalid{"BRC-166 invalid required satoshi amount"}}

def verify_p2pkh402_payment.core(+amount_s: String, +script_hex: String, +rawtx: +List<U32>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  verify_p2pkh402_payment.parsed(
    TxBytes.deserialize_checked(rawtx),
    Common.hex_decode(script_hex),
    HttpPay.decimal_header(amount_s))

def verify_p2pkh402_payment.gate(ok: Bool, +amount_s: String, +script_hex: String, +rawtx: +List<U32>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid BRC-166 requirements or byte domain"}}
    case True{}: verify_p2pkh402_payment.core(amount_s, script_hex, rawtx)

def verify_p2pkh402_payment(+req: P2pkhRequirements, +rawtx: +List<U32>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match req:
    case P2pkhRequirements{sch, net, +amt, ast, pay_to, mto, P2pkhExtra{ch, un, iid, +scr_hex, exp, pfk, surl}}:
      +ok = String.eq(p2pkh_requirements_decision(P2pkhRequirements{sch, net, amt, ast, pay_to, mto, P2pkhExtra{ch, un, iid, scr_hex, exp, pfk, surl}}), "accepted") && Common.bytes_ok(rawtx)
      verify_p2pkh402_payment.gate(ok, amt, scr_hex, rawtx)

# Optional LOCAL signed profile only (not BRC-166 base, not the §9.1 origin
# signed receipt): base verification plus a DER ECDSA signature over
# sha256d(rawtx) by a supplied payer key. Altered signatures refuse here
# and nowhere else.
def verify_p2pkh402_signed_payment.sig(rs: Result<&2, &2, Common.Diagnostic, Bool>, +paid_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rs:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{paid_sats}
    case Done{False{}}: Fail{Common.Invalid{"BRC-166 payment ECDSA signature invalid"}}

def verify_p2pkh402_signed_payment.after_base(rb: Result<&2, &2, Common.Diagnostic, U64.U64>, +rawtx: +List<U32>, +sig_der: +List<U32>, +payer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rb:
    case Fail{e}: Fail{e}
    case Done{paid_sats}: verify_p2pkh402_signed_payment.sig(Common.verify_der_ecdsa(Hash.sha256(Hash.sha256(rawtx)), sig_der, payer_pub, False{}), paid_sats)

def verify_p2pkh402_signed_payment.gate(ok: Bool, +amount_s: String, +script_hex: String, +rawtx: +List<U32>, +sig_der: +List<U32>, +payer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid BRC-166 requirements, byte domain, or payer key"}}
    case True{}:
      verify_p2pkh402_signed_payment.after_base(
        verify_p2pkh402_payment.core(amount_s, script_hex, rawtx),
        rawtx, sig_der, payer_pub)

def verify_p2pkh402_signed_payment(+req: P2pkhRequirements, +rawtx: +List<U32>, +payer_pub: +List<U32>, +receipt_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match req:
    case P2pkhRequirements{sch, net, +amt, ast, pay_to, mto, P2pkhExtra{ch, un, iid, +scr_hex, exp, pfk, surl}}:
      +ok = String.eq(p2pkh_requirements_decision(P2pkhRequirements{sch, net, amt, ast, pay_to, mto, P2pkhExtra{ch, un, iid, scr_hex, exp, pfk, surl}}), "accepted") && Common.bytes_ok(rawtx) && Common.bytes_ok(receipt_sig_der) && Common.sec_pubkey_ok(payer_pub)
      verify_p2pkh402_signed_payment.gate(ok, amt, scr_hex, rawtx, receipt_sig_der, payer_pub)

# ==============================================================================
# Settlement staging (Sweep 10 T26, bsv-h1wa.10; design: core-wave-9
# http402/FINDINGS.md N35.2): bind challenge, destination, amount, paid
# request and settlement evidence; distinguish preflight, verified and
# durably settled. Host inputs: deterministic clock, chain view, wallet
# result and durable-store result. No HTTP here. The stage functions compose
# the verifiers above (simple402_time_fresh; the caller's verification result
# over verify_simple402_payment / verify_p2pkh402_payment, which own sender,
# destination, under/overpayment and, for the BRC-166 base profile, the
# absence of any detached signature); they do not re-verify cryptography.
# BRC-120 (x402) remains opaque local shape evidence and has no stage here.
# ==============================================================================

type Http402RequestBytes is Data:
  Http402RequestBytes{method: +List<U32>, url: +List<U32>, body: +List<U32>}

# BRC-121 §4 / BRC-166 §5.5: the paid retry repeats method, URL and body.
# Headers are adapter-normalized (the paid request adds payment headers).
def http402_request_bound(+a: Http402RequestBytes, +b: Http402RequestBytes) -> Bool:
  match a b:
    case Http402RequestBytes{+ma, +ua, +ba} Http402RequestBytes{+mb, +ub, +bb}:
      andb(Common.bytes_eq(ma, mb), andb(Common.bytes_eq(ua, ub), Common.bytes_eq(ba, bb)))

def p2pkh_extra_of(+r: P2pkhRequirements) -> P2pkhExtra:
  match r:
    case P2pkhRequirements{_, _, _, _, _, _, extra}:
      extra

def p2pkh_invoice_of(+e: P2pkhExtra) -> String:
  match e:
    case P2pkhExtra{_, _, invoice_id, _, _, _, _}:
      invoice_id

def p2pkh_expires_of(+e: P2pkhExtra) -> String:
  match e:
    case P2pkhExtra{_, _, _, _, expires_at, _, _}:
      expires_at

def p2pkh_kind_of(+e: P2pkhExtra) -> String:
  match e:
    case P2pkhExtra{_, _, _, _, _, payload_format_kind, _}:
      payload_format_kind

def pay_to_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{_, _, _, _, pay_to, _, _}:
      pay_to

def asset_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{_, _, _, asset, _, _, _}:
      asset

# BRC-166 §5.5: the payload's `accepted` must be the offer the origin issued
# for this invoice, not a self-consistent cheaper one. Optional/advisory
# fields (maxTimeoutSeconds, submitUrl, perCallSats) are excluded.
def p2pkh_offer_bound(+issued: P2pkhRequirements, +accepted: P2pkhRequirements) -> Bool:
  +ei = p2pkh_extra_of(issued)
  +ea = p2pkh_extra_of(accepted)
  +locking = bytes_eq_ci(PayIdent.string_cps(extra_locking_script(ei)), PayIdent.string_cps(extra_locking_script(ea)))
  String.eq(scheme_of(issued), scheme_of(accepted)) && String.eq(network_of(issued), network_of(accepted)) && String.eq(amount_of(issued), amount_of(accepted)) && String.eq(asset_of(issued), asset_of(accepted)) && String.eq(pay_to_of(issued), pay_to_of(accepted)) && String.eq(p2pkh_invoice_of(ei), p2pkh_invoice_of(ea)) && locking && String.eq(p2pkh_expires_of(ei), p2pkh_expires_of(ea)) && String.eq(p2pkh_kind_of(ei), p2pkh_kind_of(ea))

# BRC-166 §5.3/§5.6 step 5: expiry decides acceptance of NEW payment;
# expires_at_ms is the host's epoch-ms parse of the pinned RFC 3339 string.
def p2pkh_not_expired.cmp(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def p2pkh_not_expired(+now_ms: U64.U64, +expires_at_ms: U64.U64) -> Bool:
  p2pkh_not_expired.cmp(U64.cmp_u64(now_ms, expires_at_ms))

type Http402Wallet is Data:
  Http402WalletRejected{}
  Http402WalletAccepted{is_merge: Bool}

type Http402Durable is Data:
  Http402SaveFailed{}
  Http402SavedNew{}
  Http402SavedSettled{txid: +List<U32>}

type Http402Broadcast is Data:
  Http402BroadcastRejected{}
  Http402BroadcastUnavailable{}
  Http402BroadcastAccepted{}

type Http402Stage is Data:
  Http402Refused{reason: String}
  Http402Preflight{decision: String}
  Http402Verified{paid_sats: U64.U64}
  Http402Settled{paid_sats: U64.U64, served_from_record: Bool}

# BRC-121: stateless by pin. isMerge replay always refuses (§5 step 5);
# a lost response is not made idempotent by this module (that is the pin's
# design; BRC-121 §7 tells the client not to auto-retry).
def simple402_settle_stage.gates(rb: Bool, cp: Bool, tf: Bool,
    +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    +now_ms: U64.U64, +time: String,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    wallet: Maybe<Http402Wallet>, durable: Maybe<Http402Durable>) -> Http402Stage:
  match rb cp tf:
    case False{} _ _: Http402Refused{"request-mismatch"}
    case _ False{} _: Http402Refused{"missing-chain-evidence"}
    case _ _ False{}: Http402Refused{"stale-time"}
    case True{} True{} True{}:
      match verification:
        case None{}: Http402Preflight{"accepted"}
        case Some{Fail{_}}: Http402Refused{"verification-failed"}
        case Some{Done{paid}}:
          match wallet:
            case None{}: Http402Verified{paid}
            case Some{Http402WalletRejected{}}: Http402Refused{"wallet-rejected"}
            case Some{Http402WalletAccepted{is_merge}}:
              match is_merge:
                case True{}: Http402Refused{"replay"}
                case False{}:
                  match durable:
                    case None{}: Http402Verified{paid}
                    case Some{Http402SaveFailed{}}: Http402Verified{paid}
                    case Some{Http402SavedNew{}}: Http402Settled{paid, False{}}
                    case Some{Http402SavedSettled{_}}: Http402Settled{paid, True{}}

def simple402_settle_stage.accepted(ok: Bool, preflight: String, +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    chain_present: Bool, +now_ms: U64.U64, +time: String,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    wallet: Maybe<Http402Wallet>, durable: Maybe<Http402Durable>) -> Http402Stage:
  match ok:
    case False{}: Http402Refused{preflight}
    case True{}:
      simple402_settle_stage.gates(http402_request_bound(orig, paid_req), chain_present, simple402_time_fresh(now_ms, time),
        orig, paid_req, now_ms, time, verification, wallet, durable)

def simple402_settle_stage(+preflight: String, +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    chain_present: Bool, +now_ms: U64.U64, +time: String,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    wallet: Maybe<Http402Wallet>, durable: Maybe<Http402Durable>) -> Http402Stage:
  simple402_settle_stage.accepted(String.eq(preflight, "accepted"), preflight, orig, paid_req, chain_present, now_ms, time, verification, wallet, durable)

# BRC-166: idempotent settled-invoice re-serve (§5.6 step 4) runs before
# expiry; a failed save or unreachable broadcaster leaves the request Verified
# (retryable), never Settled. The resource is not served before settlement.
def p2pkh_settle_stage.fresh(not_expired: Bool,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    broadcast: Maybe<Http402Broadcast>, durable: Maybe<Http402Durable>) -> Http402Stage:
  match not_expired:
    case False{}: Http402Refused{"invoice-expired"}
    case True{}:
      match verification:
        case None{}: Http402Preflight{"accepted"}
        case Some{Fail{_}}: Http402Refused{"verification-failed"}
        case Some{Done{paid}}:
          match broadcast:
            case None{}: Http402Verified{paid}
            case Some{Http402BroadcastRejected{}}: Http402Refused{"broadcast-rejected"}
            case Some{Http402BroadcastUnavailable{}}: Http402Verified{paid}
            case Some{Http402BroadcastAccepted{}}:
              match durable:
                case Some{Http402SavedNew{}}: Http402Settled{paid, False{}}
                case Some{Http402SavedSettled{_}}: Http402Settled{paid, True{}}
                case _: Http402Verified{paid}

def p2pkh_settle_stage.settled_check(durable: Maybe<Http402Durable>,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    broadcast: Maybe<Http402Broadcast>, +now_ms: U64.U64, +expires_at_ms: U64.U64) -> Http402Stage:
  match durable:
    case Some{Http402SavedSettled{_}}:
      match verification:
        case Some{Done{paid}}: Http402Settled{paid, True{}}
        case _: Http402Refused{"record-without-payment"}
    case d:
      p2pkh_settle_stage.fresh(p2pkh_not_expired(now_ms, expires_at_ms), verification, broadcast, d)

def p2pkh_settle_stage.bound(ob: Bool, rb: Bool, +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    +now_ms: U64.U64, +expires_at_ms: U64.U64,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    broadcast: Maybe<Http402Broadcast>, durable: Maybe<Http402Durable>) -> Http402Stage:
  match ob rb:
    case False{} _: Http402Refused{"offer-mismatch"}
    case _ False{}: Http402Refused{"request-mismatch"}
    case True{} True{}:
      p2pkh_settle_stage.settled_check(durable, verification, broadcast, now_ms, expires_at_ms)

def p2pkh_settle_stage.accepted(ok: Bool, preflight: String, offer_bound: Bool, +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    +now_ms: U64.U64, +expires_at_ms: U64.U64,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    broadcast: Maybe<Http402Broadcast>, durable: Maybe<Http402Durable>) -> Http402Stage:
  match ok:
    case False{}: Http402Refused{preflight}
    case True{}:
      p2pkh_settle_stage.bound(offer_bound, http402_request_bound(orig, paid_req), orig, paid_req,
        now_ms, expires_at_ms, verification, broadcast, durable)

def p2pkh_settle_stage(+preflight: String, offer_bound: Bool, +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    +now_ms: U64.U64, +expires_at_ms: U64.U64,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    broadcast: Maybe<Http402Broadcast>, durable: Maybe<Http402Durable>) -> Http402Stage:
  p2pkh_settle_stage.accepted(String.eq(preflight, "accepted"), preflight, offer_bound, orig, paid_req,
    now_ms, expires_at_ms, verification, broadcast, durable)
