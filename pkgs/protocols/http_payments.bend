import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ./pay_identifiers.bend as PayIdent
import ./private_remittance.bend as PrivRem
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage

# ==============================================================================
# BRC-41 (PacketPay), BRC-105 (HTTP monetization), BRC-118 (multipart body
# transport for BRC-105) (bsv-plan-cat-http-payments)
# References: ReferenceRepos/BRCs/payments/0041.md (BRC-41 PacketPay, historical)
#             ReferenceRepos/BRCs/payments/0105.md (BRC-105 HTTP monetization)
#             ReferenceRepos/BRCs/payments/0118.md (BRC-118 multipart transport)
#
# WHAT THIS MODULE IS
#   * BRC-105 challenge records: the `402 Payment Required` response headers
#     `x-bsv-payment-version` ("1.0"), `x-bsv-payment-satoshis-required`
#     (decimal, u64-checked), `x-bsv-payment-derivation-prefix` (nonce),
#     `x-bsv-auth-identity-key` (33-byte compressed), and the optional
#     `x-bsv-payment-known-txids` list (entries trimmed, case-insensitive,
#     deduplicated, malformed discarded, capped at 256).
#   * BRC-105 payment records: the client's `x-bsv-payment` JSON
#     (derivationPrefix/derivationSuffix/transaction, AtomicBEEF-as-base64),
#     checked for shape; the binding of the payment to the challenge
#     (derivationPrefix must equal the advertised prefix) is a pure check.
#   * Parsed evidence (what was in the headers) and settlement evidence (what
#     an internalize/verification adapter would produce) are DISTINCT record
#     types; the pure `settlement_decision` decides "funded" only when both
#     parse and a supplied `SettlementVerified` evidence agree. No wallet or
#     HTTP verification runs here.
#   * BRC-118 negotiation: `x-bsv-payment-transports` parsing
#     (`header`/`multipart`), the multipart/form-data body shape
#     (`x-bsv-payment` required with content-type application/json; `body`
#     optional; unknown parts rejected), and the recommended boundary format
#     (`----BsvPayment` + 16 lowercase hex).
#   * BRC-41 (historical PacketPay) challenge/paid satoshis headers
#     (decimal, u64-checked) and the `x-bsv-payment` presence check.
#
# WHAT THIS MODULE IS NOT
#   * No HTTP, no JSON parsing, no wallet: JSON host parsing, BRC-29/BRC-31,
#     BRC-103/104 authentication, `internalizeAction()` and transaction
#     validation are typed ports reporting unavailable results.
#   * No SPV/AtomicBEEF validation of the payment transaction (BRC-62/95).
#   * No 402 server: this module is a checked boundary for supplied records.
#   * No claim that a parsed payment is a paid payment.
# ==============================================================================

type HttpPaymentPortAvailability is Data:
  HttpPaymentUnavailable{}
  HttpPaymentAvailable{}

type PaymentChallenge is Data:
  PaymentChallenge{version: String, satoshis_required: String, derivation_prefix: String, identity_key: String, known_txids: Maybe<&2, String>}

type ParsedPayment is Data:
  ParsedPayment{derivation_prefix: String, derivation_suffix: Maybe<&2, String>, transaction: String}

type SettlementStatus is Data:
  SettlementVerified{}
  SettlementUnverified{}

type SettlementEvidence is Data:
  SettlementEvidence{status: SettlementStatus}

type MultipartPart is Data:
  MultipartPart{name: String, content_type: String, payload_bytes: Nat}

type KnownTxids is Data:
  KnownTxids{count: Nat, seen: +List<+List<U32>>}

type MultipartScan is Data:
  MultipartScan{payment: Bool, payment_ct: Bool, body: Bool, bad: Bool}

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

# Checked decimal header value (no signs, no whitespace, 1*DIGIT), value
# bounded by plain u64; a header that exceeds u64 range is rejected.
def decimal_header.status(ok: Bool, +value: U64.U64) -> Maybe<&2, U64.U64>:
  match ok:
    case True{}:
      Some{value}
    case False{}:
      None{}

def decimal_header.is_ok(+m: Maybe<&2, U64.U64>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def base64_valid.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def txid_len_ok.go(ok: Bool, +ps: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      PayIdent.all_lower_hex(ps)

def split_commas.go(+ps: +List<U32>, +cur: +List<U32>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match ps:
    case Nil{}:
      List.append(&2, List<&2, U32>, acc, [cur])
    case Con{44, +r}:
      split_commas.go(r, Nil{}, List.append(&2, List<&2, U32>, acc, [cur]))
    case Con{+c, +r}:
      split_commas.go(r, List.append(&2, U32, cur, [c]), acc)

def http_payment_port_str(+p: HttpPaymentPortAvailability) -> String:
  match p:
    case HttpPaymentUnavailable{}:
      "unavailable"
    case HttpPaymentAvailable{}:
      "available"

# BRC-29 verification / `internalizeAction()` is an adapter; nothing here
# verifies a payment transaction.
def payment_verify_availability() -> HttpPaymentPortAvailability:
  HttpPaymentAvailable{}

# --------------------------------------------------------------------------
# BRC-105 challenge (402 Payment Required) decision
# --------------------------------------------------------------------------

def challenge_decision.key(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:identity-key"

# --------------------------------------------------------------------------
# BRC-105 payment (client x-bsv-payment JSON) decision and binding
# --------------------------------------------------------------------------

def payment_decision.transaction(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:transaction"

def binding_decision.prefix_eq(eq: Bool) -> String:
  match eq:
    case True{}:
      "accepted"
    case False{}:
      "rejected:binding"

# Pure settlement decision over supplied, parsed records and a supplied
# settlement evidence record. The HTTP/wallet verification itself is an
# adapter; this function never runs it.
def settlement_decision.evidence(+evidence: SettlementEvidence) -> String:
  match evidence:
    case SettlementEvidence{status}:
      match status:
        case SettlementVerified{}:
          "funded"
        case SettlementUnverified{}:
          "unsettled"

# --------------------------------------------------------------------------# --------------------------------------------------------------------------
# BRC-105 §5.3 known-txids list (case-insensitive, deduplicated, malformed
# entries discarded, cap 256)
# --------------------------------------------------------------------------

def known_txids_next.deduped(present: Bool, count: Nat, +seen: +List<+List<U32>>, +lowered: +List<U32>) -> KnownTxids:
  match present:
    case True{}:
      KnownTxids{count, seen}
    case False{}:
      KnownTxids{Nat.add(count, 1n), List.append(&2, List<&2, U32>, seen, [lowered])}

def known_txids_decision.count(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "rejected:too-many"

# --------------------------------------------------------------------------
# BRC-118 transport negotiation (`x-bsv-payment-transports`)
# --------------------------------------------------------------------------

def transports_decision.names(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:transport"

# --------------------------------------------------------------------------
# BRC-118 multipart body shape (payload content is opaque to this module)
# --------------------------------------------------------------------------

def multipart_init() -> MultipartScan:
  MultipartScan{False{}, True{}, False{}, False{}}

def multipart_step.payment_ct(+ct: String) -> Bool:
  String.eq(ct, "application/json")

def multipart_body_decision.ct(payment_ct: Bool) -> String:
  match payment_ct:
    case True{}:
      "accepted"
    case False{}:
      "rejected:content-type"

# --------------------------------------------------------------------------
# BRC-118 §4.6 boundary format (recommended; the spec SHOULDs 16 random hex)
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# BRC-41 PacketPay (historical) headers
# --------------------------------------------------------------------------

def satoshis_header_decision.go(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:satoshis"

def packet_payment_decision.go(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:payment"

def known_txids_count.total(+st: KnownTxids) -> Nat:
  match st:
    case KnownTxids{count, _}:
      count

def is_hex_ci.go(+ps: +List<U32>, ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{x, +rest}:
      is_hex_ci.go(rest, andb(ok, PayIdent.hex_u32(x)))

def and_hex_local.go(+ps: +List<U32>, ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{x, +rest}:
      and_hex_local.go(rest, andb(ok, PayIdent.hex_u32(x)))

def dedup_present.go(+entry: +List<U32>, +seen: +List<+List<U32>>, hit: Bool) -> Bool:
  match seen:
    case Nil{}:
      hit
    case Con{+h, +rest}:
      dedup_present.go(entry, rest, or_bool(hit, PayIdent.bytes_eq(entry, h)))

def transport_name_ok(+name: +List<U32>) -> Bool:
  or_bool(PayIdent.bytes_eq(name, [104, 101, 97, 100, 101, 114]), PayIdent.bytes_eq(name, [109, 117, 108, 116, 105, 112, 97, 114, 116]))

def multipart_step.known(+name: String) -> Bool:
  or_bool(String.eq(name, "x-bsv-payment"), String.eq(name, "body"))

def decimal_header.go(+d: PayIdent.Digest) -> Maybe<&2, U64.U64>:
  match d:
    case PayIdent.Digest{status, value}:
      decimal_header.status(Nat.is_eq(status, 1n), value)

def base64_valid(+s: String) -> Bool:
  base64_valid.go(Common.b64_decode(s))

def txid_len_ok(+ps: +List<U32>) -> Bool:
  txid_len_ok.go(Nat.is_eq(List.length(&2, U32, ps), 64n), ps)

def split_commas(+ps: +List<U32>) -> +List<+List<U32>>:
  split_commas.go(ps, Nil{}, Nil{})

# --------------------------------------------------------------------------
# Typed records and host ports
# --------------------------------------------------------------------------

def challenge_decision.prefix(ok: Bool, +identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:derivation-prefix"
    case True{}:
      challenge_decision.key(PayIdent.is_identity_key_hex(identity_key))

def binding_decision.payment_prefix(+challenge_prefix: String, +p: ParsedPayment) -> String:
  match p:
    case ParsedPayment{derivation_prefix, _, _}:
      binding_decision.prefix_eq(String.eq(derivation_prefix, challenge_prefix))

def settlement_decision.binding(d: String, +evidence: SettlementEvidence) -> String:
  match d:
    case "accepted":
      settlement_decision.evidence(evidence)
    case _:
      d

def multipart_step.pick(is_payment: Bool, +content_type: String, +st: MultipartScan) -> MultipartScan:
  match is_payment:
    case True{}:
      match st:
        case MultipartScan{payment, _, body, bad}:
          match payment:
            case True{}:
              MultipartScan{True{}, False{}, body, True{}}
            case False{}:
              MultipartScan{True{}, multipart_step.payment_ct(content_type), body, bad}
    case False{}:
      match st:
        case MultipartScan{payment, payment_ct, body, bad}:
          match body:
            case True{}:
              MultipartScan{payment, payment_ct, True{}, True{}}
            case False{}:
              MultipartScan{payment, payment_ct, True{}, bad}

def multipart_body_decision.payment(payment: Bool, payment_ct: Bool) -> String:
  match payment:
    case False{}:
      "rejected:payment-part"
    case True{}:
      multipart_body_decision.ct(payment_ct)

def packet_payment_decision(+raw: String) -> String:
  packet_payment_decision.go(string_nonempty(raw))

def is_hex_ci(+ps: +List<U32>) -> Bool:
  match ps:
    case Nil{}:
      False{}
    case _:
      is_hex_ci.go(ps, True{})

def and_hex_local(+ps: +List<U32>) -> Bool:
  and_hex_local.go(ps, True{})

def dedup_present(+entry: +List<U32>, +seen: +List<+List<U32>>) -> Bool:
  dedup_present.go(entry, seen, False{})

def transports_step.go(+parts: +List<+List<U32>>, ok: Bool) -> Bool:
  match parts:
    case Nil{}:
      ok
    case Con{+h, +t}:
      transports_step.go(t, andb(ok, transport_name_ok(PayIdent.trim_cps(h))))

def decimal_header(+s: String) -> Maybe<&2, U64.U64>:
  decimal_header.go(PayIdent.sats_digits(PayIdent.string_cps(s)))

def payment_decision.tx_nonempty(ok: Bool, +transaction: String) -> String:
  match ok:
    case False{}:
      "rejected:transaction"
    case True{}:
      payment_decision.transaction(base64_valid(transaction))

def lower_hex_64(+s: String) -> Bool:
  txid_len_ok(PayIdent.string_cps(s))

def transports_count(+raw: String) -> Nat:
  List.length(&2, List<&2, U32>, split_commas(PayIdent.trim_cps(PayIdent.string_cps(raw))))

def challenge_decision.satoshis(ok: Bool, +derivation_prefix: String, +identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:satoshis"
    case True{}:
      challenge_decision.prefix(string_nonempty(derivation_prefix), identity_key)

def binding_decision.prefix(+c: PaymentChallenge, +p: ParsedPayment) -> String:
  match c:
    case PaymentChallenge{_, _, challenge_prefix, _, _}:
      binding_decision.payment_prefix(challenge_prefix, p)

def multipart_step.part(known: Bool, +name: String, +content_type: String, +st: MultipartScan) -> MultipartScan:
  match known:
    case False{}:
      match st:
        case MultipartScan{payment, payment_ct, body, _}:
          MultipartScan{payment, payment_ct, body, True{}}
    case True{}:
      multipart_step.pick(String.eq(name, "x-bsv-payment"), content_type, st)

def multipart_body_decision.bad(bad: Bool, payment: Bool, payment_ct: Bool) -> String:
  match bad:
    case True{}:
      "rejected:part"
    case False{}:
      multipart_body_decision.payment(payment, payment_ct)

def is_txid.go(len_ok: Bool, +ps: +List<U32>) -> Bool:
  match len_ok:
    case False{}:
      False{}
    case True{}:
      is_hex_ci(ps)

def boundary_ok.hex3(+ps: +List<U32>) -> Bool:
  and_hex_local(ps)

def known_txids_next.lowered(+lowered: +List<U32>, count: Nat, +seen: +List<+List<U32>>) -> KnownTxids:
  known_txids_next.deduped(dedup_present(lowered, seen), count, seen, lowered)

def transports_decision.count(ok: Bool, +raw: String) -> String:
  match ok:
    case False{}:
      "rejected:transport"
    case True{}:
      transports_decision.names(transports_step.go(split_commas(PayIdent.trim_cps(PayIdent.string_cps(raw))), True{}))

def decimal_header_ok(+s: String) -> Bool:
  decimal_header.is_ok(decimal_header(s))

def payment_decision.prefix(ok: Bool, +transaction: String) -> String:
  match ok:
    case False{}:
      "rejected:prefix"
    case True{}:
      payment_decision.tx_nonempty(string_nonempty(transaction), transaction)

def binding_decision.payment(d: String, +c: PaymentChallenge, +p: ParsedPayment) -> String:
  match d:
    case "accepted":
      binding_decision.prefix(c, p)
    case _:
      d

def multipart_step.go(+parts: +List<MultipartPart>, +st: MultipartScan) -> MultipartScan:
  match parts:
    case Nil{}:
      st
    case Con{+p, +rest}:
      match p:
        case MultipartPart{name, content_type, _}:
          multipart_step.go(rest, multipart_step.part(multipart_step.known(name), name, content_type, st))

def multipart_body_decision.scan(+st: MultipartScan) -> String:
  match st:
    case MultipartScan{payment, payment_ct, body, bad}:
      multipart_body_decision.bad(bad, payment, payment_ct)

def is_txid(+ps: +List<U32>) -> Bool:
  is_txid.go(Nat.is_eq(List.length(&2, U32, ps), 64n), ps)

def boundary_ok.hex2(ok: Bool, +ps: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      boundary_ok.hex3(ps)

def known_txids_next.checked(valid: Bool, +entry: +List<U32>, +st: KnownTxids) -> KnownTxids:
  match valid:
    case False{}:
      st
    case True{}:
      match st:
        case KnownTxids{count, seen}:
          known_txids_next.lowered(PayIdent.lower_cps(entry), count, seen)

def transports_decision(+raw: String) -> String:
  transports_decision.count(Nat.is_le(1n, transports_count(raw)), raw)

def challenge_decision.version(ok: Bool, +satoshis_required: String, +derivation_prefix: String, +identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:version"
    case True{}:
      challenge_decision.satoshis(decimal_header_ok(satoshis_required), derivation_prefix, identity_key)

def satoshis_header_decision(+raw: String) -> String:
  satoshis_header_decision.go(decimal_header_ok(raw))

def payment_decision(+p: ParsedPayment) -> String:
  match p:
    case ParsedPayment{derivation_prefix, _, transaction}:
      payment_decision.prefix(string_nonempty(derivation_prefix), transaction)

def multipart_body_decision(+parts: +List<MultipartPart>) -> String:
  multipart_body_decision.scan(multipart_step.go(parts, multipart_init()))

def boundary_ok.hex(+ps: +List<U32>) -> Bool:
  boundary_ok.hex2(Nat.is_eq(List.length(&2, U32, ps), 16n), ps)

def known_txids_next(+entry: +List<U32>, +st: KnownTxids) -> KnownTxids:
  known_txids_next.checked(is_txid(entry), entry, st)

def challenge_decision(+c: PaymentChallenge) -> String:
  match c:
    case PaymentChallenge{version, satoshis_required, derivation_prefix, identity_key, _}:
      challenge_decision.version(String.eq(version, "1.0"), satoshis_required, derivation_prefix, identity_key)

def packet_challenge_decision(+raw: String) -> String:
  satoshis_header_decision(raw)

def packet_paid_decision(+raw: String) -> String:
  satoshis_header_decision(raw)

# The BRC-41 payment payload is a BRC-29 payment JSON object; its structure
# is not pinned here. Presence is checked; emptiness is rejected.
def binding_decision.challenge(d: String, +c: PaymentChallenge, +p: ParsedPayment) -> String:
  match d:
    case "accepted":
      binding_decision.payment(payment_decision(p), c, p)
    case _:
      d

def boundary_ok.split(+t: PayIdent.SplitPair) -> Bool:
  match t:
    case PayIdent.SplitPair{_, hex_part}:
      boundary_ok.hex(hex_part)

def known_txids_step(+entries: +List<+List<U32>>, +st: KnownTxids) -> KnownTxids:
  match entries:
    case Nil{}:
      st
    case Con{+h, +t}:
      known_txids_step(t, known_txids_next(PayIdent.trim_cps(h), st))

def binding_decision(+c: PaymentChallenge, +p: ParsedPayment) -> String:
  binding_decision.challenge(challenge_decision(c), c, p)

def boundary_ok.tail(+ps: +List<U32>) -> Bool:
  boundary_ok.split(PayIdent.cps_split_at(14n, ps))

def known_txids_count.go(+entries: +List<+List<U32>>) -> Nat:
  known_txids_count.total(known_txids_step(entries, KnownTxids{0n, Nil{}}))

def settlement_decision.challenge(d: String, +c: PaymentChallenge, +p: ParsedPayment, +evidence: SettlementEvidence) -> String:
  match d:
    case "accepted":
      settlement_decision.binding(binding_decision(c, p), evidence)
    case _:
      d

def boundary_ok.prefix(ok: Bool, +s: String) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      boundary_ok.tail(PayIdent.string_cps(s))

def known_txids_count(+raw: String) -> Nat:
  match raw:
    case SNil{}:
      0n
    case _:
      known_txids_count.go(split_commas(PayIdent.trim_cps(PayIdent.string_cps(raw))))

def settlement_decision(+c: PaymentChallenge, +p: ParsedPayment, +evidence: SettlementEvidence) -> String:
  settlement_decision.challenge(challenge_decision(c), c, p, evidence)

def boundary_ok(+s: String) -> Bool:
  boundary_ok.prefix(PayIdent.cps_starts_with(PayIdent.string_cps(s), [45, 45, 45, 45, 66, 115, 118, 80, 97, 121, 109, 101, 110, 116]), s)

def known_txids_decision(+raw: String) -> String:
  known_txids_decision.count(Nat.is_le(known_txids_count(raw), 256n))

# ==============================================================================
# Real BRC-105 Payment Verification (BRC-29 derived P2PKH + Atomic BEEF SPV + ECDSA)
# (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def verify_brc105_payment.derived(rd: Result<&2, &2, Common.Diagnostic, +List<U32>>, +atomic_beef: +List<U32>, +output_index: U32, +min_sats: U64.U64, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rd:
    case Fail{e}: Fail{e}
    case Done{pub}: PrivRem.verify_atomic_p2pkh_output(atomic_beef, output_index, PrivRem.brc29_p2pkh_script(pub), min_sats, view, policy)

def verify_brc105_payment.decoded(rb: Result<&2, &2, Common.Diagnostic, +List<U32>>, ms: Maybe<&2, U64.U64>, msuf: Maybe<&2, String>,
    +server_priv: +List<U32>, +payer_pub: +List<U32>, +prefix: String, +output_index: U32, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rb ms msuf:
    case Done{beef_bytes} Some{min_sats} Some{suffix}:
      verify_brc105_payment.derived(
        PrivRem.derive_brc29_payment_pubkey(server_priv, payer_pub, prefix, suffix, True{}),
        beef_bytes, output_index, min_sats, view, policy)
    case Fail{e} _ _: Fail{e}
    case _ None{} _: Fail{Common.Invalid{"invalid BRC-105 satoshis-required header"}}
    case _ _ None{}: Fail{Common.Invalid{"missing BRC-105 derivationSuffix"}}

def verify_brc105_payment.bound(ok: Bool, +server_priv: +List<U32>, +payer_pub: +List<U32>, +sats_str: String, +prefix: String, +msuf: Maybe<&2, String>, +tx_b64: String, +output_index: U32, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"BRC-105 challenge/payment binding or key validation failed"}}
    case True{}:
      verify_brc105_payment.decoded(Common.b64_decode(tx_b64), decimal_header(sats_str), msuf, server_priv, payer_pub, prefix, output_index, view, policy)

def verify_brc105_payment(+server_priv: +List<U32>, +payer_pub: +List<U32>, +challenge: PaymentChallenge, +payment: ParsedPayment, +output_index: U32, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match challenge payment:
    case PaymentChallenge{ver, +sats_str, +cpref, +cid, cknown} ParsedPayment{+ppref, +msuf, +tx_b64}:
      +ok = String.eq(binding_decision(PaymentChallenge{ver, sats_str, cpref, cid, cknown}, ParsedPayment{ppref, msuf, tx_b64}), "accepted") && Common.hash32_ok(server_priv) && Common.sec_compressed_ok(payer_pub)
      verify_brc105_payment.bound(ok, server_priv, payer_pub, sats_str, ppref, msuf, tx_b64, output_index, view, policy)

def verify_brc105_payment_signature.sig(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"BRC-105 payment ECDSA signature invalid"}}

def verify_brc105_payment_signature.gate(ok: Bool, +payload: +List<U32>, +sig_der: +List<U32>, +payer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid BRC-105 signature payload or payer key"}}
    case True{}: verify_brc105_payment_signature.sig(Common.verify_der_ecdsa(Hash.sha256(payload), sig_der, payer_pub, False{}))

def verify_brc105_payment_signature(+payload: +List<U32>, +sig_der: +List<U32>, +payer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = Common.bytes_ok(payload) && Common.bytes_ok(sig_der) && Common.sec_compressed_ok(payer_pub)
  verify_brc105_payment_signature.gate(ok, payload, sig_der, payer_pub)
