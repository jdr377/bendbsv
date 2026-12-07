import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ./pay_identifiers.bend as PayIdent
import ../crypto/brc43_contract.bend as Brc43
import ../transactions/tx_bytes.bend as TxBytes
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/atomic_beef.bend as AtomicBeef
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage

# ==============================================================================
# BRC-228: Unlinkable Payments under the Identity Paradigm
# (bsv-plan-cat-private-remittance)
# References: ReferenceRepos/BRCs/payments/0228.md (BRC-228)
#             ReferenceRepos/BRCs/payments/0029.md (BRC-29)
#             ReferenceRepos/BRCs/key-derivation/0042.md (BRC-42)
#
# WHAT THIS MODULE IS
#   * The remittance CONTEXT: the BRC-42 invoice-number components
#     (protocolID [2, "3241645161d8"], keyID "<derivationPrefix>
#     <derivationSuffix>", counterparty) and the BRC-29 paymentRemittance
#     record carried per beneficiary output (derivationPrefix,
#     derivationSuffix, senderIdentityKey).
#   * The signer SEPARATION boundary: under this profile the remitted
#     senderIdentityKey is a per-payment ephemeral public key E, never the
#     originator's long-term identity key. The `sender_identity_key` input
#     names the sender's long-term key; remittance carrying it is rejected.
#   * The payment-message envelope ("tx" + outputs[]{outputIndex, protocol,
#     paymentRemittance}), protocol "wallet payment", checked for shape; the
#     transaction bytes must parse.
#   * Synthetic public records only. The ephemeral private key `e` never
#     appears in this module or in fixtures; it is sampled and held by the
#     sender's wallet adapter (typed port).
#
# WHAT THIS MODULE IS NOT
#   * No ECDH, no BRC-42 derivation, no signature verification: those are
#     cryptographic operations behind typed ports reporting unavailable
#     results (`remittance_verify_availability`).
#   * No ephemeral key generation: CSPRNG sampling of `e` is an adapter
#     (`ephemeral_keygen_availability`); nothing here samples keys.
#   * No claim of anonymity: this profile is pseudonymous per payment. No
#     KYC/identity assertions are made or checked.
#   * No reuse detection (ephemeral key reuse is a wallet policy concern),
#     no graph-unlinkability claim, no KYC/AML assertions.
#   * No whole-BRC-29 conformance: BRC-29 internalization itself is a wallet
#     adapter boundary, not this module.
# ==============================================================================

type PrivateRemittancePortAvailability is Data:
  PrivateRemittanceUnavailable{}
  PrivateRemittanceAvailable{}

type RemittanceRecord is Data:
  RemittanceRecord{derivation_prefix: String, derivation_suffix: String, sender_identity_key: String}

type RemittanceOutput is Data:
  RemittanceOutput{output_index: U64.U64, protocol: String, remittance: RemittanceRecord}

type PaymentMessage is Data:
  PaymentMessage{tx: +List<U32>, outputs: +List<RemittanceOutput>, description: String}

type DerivationContext is Data:
  DerivationContext{security_level: U32, protocol: String, key_id: String, counterparty: String}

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

def string_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case _:
      True{}

def hex_bytes.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match r:
    case Done{bs}:
      Some{bs}
    case Fail{_}:
      None{}

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def tx_parses.go(m: Maybe<TxBytes.TransactionPrefix>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

# --------------------------------------------------------------------------
# Typed records
# --------------------------------------------------------------------------

def private_remittance_port_str(+p: PrivateRemittancePortAvailability) -> String:
  match p:
    case PrivateRemittanceUnavailable{}:
      "unavailable"
    case PrivateRemittanceAvailable{}:
      "available"

def ephemeral_keygen_availability() -> PrivateRemittancePortAvailability:
  PrivateRemittanceUnavailable{}

def remittance_verify_availability() -> PrivateRemittancePortAvailability:
  PrivateRemittanceAvailable{}

def remittance_sign_availability() -> PrivateRemittancePortAvailability:
  PrivateRemittanceAvailable{}

def remittance_decision.separation(eq: Bool) -> String:
  match eq:
    case True{}:
      "rejected:identity-key-in-remittance"
    case False{}:
      "accepted"
def payment_message_decision.list(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:remittance"

def derivation_context_decision.counterparty(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:counterparty"

def split_spaces.go(+ps: +List<U32>, +cur: +List<U32>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match ps:
    case Nil{}:
      List.append(&2, List<&2, U32>, acc, [cur])
    case Con{32, +r}:
      split_spaces.go(r, Nil{}, List.append(&2, List<&2, U32>, acc, [cur]))
    case Con{+c, +r}:
      split_spaces.go(r, List.append(&2, U32, cur, [c]), acc)

def nonempty_cps(+ps: +List<U32>) -> Bool:
  Nat.is_le(1n, List.length(&2, U32, ps))

def key_id_decision.value(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:key-id"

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

def is_identity_key_lower.bytes(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bs}:
      match bs:
        case Con{b0, rest}:
          or_bool(U32.is_eq(b0, 2), U32.is_eq(b0, 3))
        case Nil{}:
          False{}
    case Fail{_}:
      False{}

def hex_bytes(+s: String) -> Maybe<&2, +List<U32>>:
  hex_bytes.go(Common.hex_decode(s))

def notb_empty(n: Nat) -> Bool:
  notb(Nat.is_eq(n, 0n))

# 66 lowercase hex + 33-byte compressed secp256k1 key (02/03 prefix),
# strict lowercase (this profile's E is 66 lowercase hex by clause).
def tx_parses(+bs: +List<U32>) -> Bool:
  tx_parses.go(TxBytes.parse_prefix(bs))

def split_spaces(+ps: +List<U32>) -> +List<+List<U32>>:
  split_spaces.go(ps, Nil{}, Nil{})

def key_id_decision.parts(name_ok: Bool, +value_ok: Bool) -> String:
  match name_ok:
    case False{}:
      "rejected:key-id"
    case True{}:
      key_id_decision.value(value_ok)

def bytes_eq_ci(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq_ci.go(a, b, True{})

def is_identity_key_lower.hex(ok: Bool, +ps: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      is_identity_key_lower.bytes(Common.hex_decode(PayIdent.cps_to_string(ps)))

def hex_nonempty.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bs}:
      notb_empty(List.length(&2, U32, bs))
    case Fail{_}:
      False{}

def key_id_decision.split(+parts: +List<+List<U32>>) -> String:
  match parts:
    case Con{+name, Con{+value, Nil{}}}:
      key_id_decision.parts(nonempty_cps(name), nonempty_cps(value))
    case _:
      "rejected:key-id"

def remittance_decision.ephemeral(ok: Bool, +remitted: String, +sender_identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:ephemeral-key"
    case True{}:
      remittance_decision.separation(bytes_eq_ci(PayIdent.string_cps(remitted), PayIdent.string_cps(sender_identity_key)))

def is_identity_key_lower.go(ok: Bool, +ps: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      is_identity_key_lower.hex(PayIdent.all_lower_hex(ps), ps)

def hex_nonempty(+s: String) -> Bool:
  hex_nonempty.go(Common.hex_decode(s))

def key_id_decision(+key_id: String) -> String:
  key_id_decision.split(split_spaces(PayIdent.string_cps(key_id)))

def is_identity_key_lower(+s: String) -> Bool:
  is_identity_key_lower.go(Nat.is_eq(List.length(&2, U32, PayIdent.string_cps(s)), 66n), PayIdent.string_cps(s))

def remittance_decision.suffix(ok: Bool, +remitted: String, +sender_identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:derivation-suffix"
    case True{}:
      remittance_decision.ephemeral(is_identity_key_lower(remitted), remitted, sender_identity_key)

def derivation_context_decision.key_id(d: String, +counterparty: String) -> String:
  match d:
    case "accepted":
      derivation_context_decision.counterparty(is_identity_key_lower(counterparty))
    case _:
      d

def remittance_decision.prefix(ok: Bool, +derivation_suffix: String, +remitted: String, +sender_identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:derivation-prefix"
    case True{}:
      remittance_decision.suffix(string_nonempty(derivation_suffix), remitted, sender_identity_key)

def derivation_context_decision.protocol(ok: Bool, +key_id: String, +counterparty: String) -> String:
  match ok:
    case False{}:
      "rejected:protocol"
    case True{}:
      derivation_context_decision.key_id(key_id_decision(key_id), counterparty)

def remittance_decision(+r: RemittanceRecord, +sender_identity_key: String) -> String:
  match r:
    case RemittanceRecord{derivation_prefix, derivation_suffix, remitted}:
      remittance_decision.prefix(string_nonempty(derivation_prefix), derivation_suffix, remitted, sender_identity_key)

def derivation_context_decision.security(ok: Bool, +protocol: String, +key_id: String, +counterparty: String) -> String:
  match ok:
    case False{}:
      "rejected:security-level"
    case True{}:
      derivation_context_decision.protocol(String.eq(protocol, "3241645161d8"), key_id, counterparty)

def remittance_output_decision.protocol(ok: Bool, +remittance: RemittanceRecord, +sender_identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:protocol"
    case True{}:
      remittance_decision(remittance, sender_identity_key)

def derivation_context_decision(+c: DerivationContext) -> String:
  match c:
    case DerivationContext{security_level, protocol, key_id, counterparty}:
      derivation_context_decision.security(U32.is_eq(security_level, 2), protocol, key_id, counterparty)

def remittance_output_decision(+o: RemittanceOutput, +sender_identity_key: String) -> String:
  match o:
    case RemittanceOutput{_, protocol, remittance}:
      remittance_output_decision.protocol(String.eq(protocol, "wallet payment"), remittance, sender_identity_key)

def output_accepted(+o: RemittanceOutput, +sender_identity_key: String) -> Bool:
  String.eq(remittance_output_decision(o, sender_identity_key), "accepted")

def outputs_decision.go(+outputs: +List<RemittanceOutput>, +sender_identity_key: String, ok: Bool) -> Bool:
  match outputs:
    case Nil{}:
      ok
    case Con{o, +rest}:
      outputs_decision.go(rest, sender_identity_key, andb(ok, output_accepted(o, sender_identity_key)))

def payment_message_decision.outputs(ok: Bool, +outputs: +List<RemittanceOutput>, +sender_identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:outputs"
    case True{}:
      payment_message_decision.list(outputs_decision.go(outputs, sender_identity_key, True{}))

def payment_message_decision.tx(ok: Bool, +outputs: +List<RemittanceOutput>, +sender_identity_key: String) -> String:
  match ok:
    case False{}:
      "rejected:tx"
    case True{}:
      payment_message_decision.outputs(Nat.is_le(1n, List.length(&2, RemittanceOutput, outputs)), outputs, sender_identity_key)

def payment_message_decision(+m: PaymentMessage, +sender_identity_key: String) -> String:
  match m:
    case PaymentMessage{tx, outputs, _}:
      payment_message_decision.tx(tx_parses(tx), outputs, sender_identity_key)

# ==============================================================================
# Real BRC-29 Key Derivation, P2PKH Script Matching & Atomic BEEF SPV Verification
# (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def brc29_p2pkh_script(+pub_sec: +List<U32>) -> +List<U32>:
  List.append(&2, U32, [118, 169, 20], List.append(&2, U32, Hash.hash160(pub_sec), [136, 172]))

def derive_brc29_payment_pubkey.go(
    rp: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>,
    rk: Result<&2, &2, Common.Diagnostic, Common.KeyId>,
    rc: Result<&2, &2, Common.Diagnostic, Brc43.Counterparty>,
    +priv: +List<U32>, for_self: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match rp rk rc:
    case Done{proto} Done{kid} Done{cp}:
      Brc43.derive_public_key_with_target(priv, Brc43.Invoice43{Brc43.Level2{}, proto, kid}, cp, for_self)
    case Fail{e} _ _: Fail{e}
    case _ Fail{e} _: Fail{e}
    case _ _ Fail{e}: Fail{e}

def derive_brc29_payment_pubkey.gate(ok: Bool, +priv: +List<U32>, +counterparty_pub: +List<U32>, +prefix: String, +suffix: String, for_self: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"invalid BRC-29 prefix, suffix, or key bytes"}}
    case True{}:
      +kid_str = String.concat([prefix, " ", suffix])
      derive_brc29_payment_pubkey.go(
        Brc43.make_protocol_name("3241645161d8"),
        Brc43.make_key_id(kid_str),
        Brc43.make_explicit_counterparty(counterparty_pub),
        priv, for_self)

def derive_brc29_payment_pubkey(+priv: +List<U32>, +counterparty_pub: +List<U32>, +prefix: String, +suffix: String, for_self: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  +ok = string_nonempty(prefix) && string_nonempty(suffix) && Common.hash32_ok(priv) && Common.sec_compressed_ok(counterparty_pub)
  derive_brc29_payment_pubkey.gate(ok, priv, counterparty_pub, prefix, suffix, for_self)

def le8_to_u64(+bs: +List<U32>) -> Maybe<&2, U64.U64>:
  match bs:
    case Con{+b0, Con{+b1, Con{+b2, Con{+b3, Con{+b4, Con{+b5, Con{+b6, Con{+b7, Nil{}}}}}}}}}:
      +lo = U32.or(b0, U32.or(U32.shln(b1, 8n), U32.or(U32.shln(b2, 16n), U32.shln(b3, 24n))))
      +hi = U32.or(b4, U32.or(U32.shln(b5, 8n), U32.or(U32.shln(b6, 16n), U32.shln(b7, 24n))))
      Some{U64.U64{lo, hi}}
    case _:
      None{}

def nth_output.pick(eq: Bool, +h: TxBytes.TxOutBytes, acc: Maybe<&2, TxBytes.TxOutBytes>) -> Maybe<&2, TxBytes.TxOutBytes>:
  match eq acc:
    case _ Some{v}: Some{v}
    case True{} None{}: Some{h}
    case False{} None{}: None{}

def nth_output.go(+outs: +List<TxBytes.TxOutBytes>, +idx: U32, +target: U32, acc: Maybe<&2, TxBytes.TxOutBytes>) -> Maybe<&2, TxBytes.TxOutBytes>:
  match outs:
    case Nil{}: acc
    case Con{h, t}: nth_output.go(t, U32.add(idx, 1), target, nth_output.pick(U32.is_eq(idx, target), h, acc))

def find_subject_tx.pick(eq: Bool, +tx: TxBytes.TransactionBytes, acc: Maybe<&2, TxBytes.TransactionBytes>) -> Maybe<&2, TxBytes.TransactionBytes>:
  match eq acc:
    case _ Some{v}: Some{v}
    case True{} None{}: Some{tx}
    case False{} None{}: None{}

def find_subject_tx.go(+recs: +List<BeefWire.BeefV2Record>, +subject_txid: +List<U32>, acc: Maybe<&2, TxBytes.TransactionBytes>) -> Maybe<&2, TxBytes.TransactionBytes>:
  match recs:
    case Nil{}: acc
    case Con{rec, rest}:
      match rec:
        case BeefWire.RawBeefV2{+tx, _}:
          find_subject_tx.go(rest, subject_txid, find_subject_tx.pick(Common.bytes_eq(TxBytes.txid(tx), subject_txid), tx, acc))
        case BeefWire.TxidOnlyV2{_}:
          find_subject_tx.go(rest, subject_txid, acc)

def find_subject_tx(+recs: +List<BeefWire.BeefV2Record>, +subject_txid: +List<U32>) -> Maybe<&2, TxBytes.TransactionBytes>:
  find_subject_tx.go(recs, subject_txid, None{})

def match_output_p2pkh.check(ok: Bool, +sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ok:
    case True{}: Done{sats}
    case False{}: Fail{Common.Invalid{"BRC-29 output script or satoshi threshold mismatch"}}

def match_output_p2pkh.sats(ms: Maybe<&2, U64.U64>, +script: +List<U32>, +expected_script: +List<U32>, +min_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ms:
    case None{}: Fail{Common.Invalid{"malformed output satoshis"}}
    case Some{+sats}:
      match_output_p2pkh.check(Common.bytes_eq(script, expected_script) && Common.u64_le(min_sats, sats), sats)

def match_output_p2pkh(mo: Maybe<&2, TxBytes.TxOutBytes>, +expected_script: +List<U32>, +min_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match mo:
    case None{}: Fail{Common.Invalid{"payment output index out of range"}}
    case Some{TxBytes.TxOutBytes{sats_le, script}}:
      match_output_p2pkh.sats(le8_to_u64(sats_le), script, expected_script, min_sats)

def verify_atomic_p2pkh_output.tx(mt: Maybe<&2, TxBytes.TransactionBytes>, +output_index: U32, +expected_script: +List<U32>, +min_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match mt:
    case None{}: Fail{Common.Invalid{"subject transaction absent from Atomic BEEF"}}
    case Some{TxBytes.TransactionBytes{_, _, outs, _}}:
      match_output_p2pkh(nth_output.go(outs, 0, output_index, None{}), expected_script, min_sats)

def verify_atomic_p2pkh_output.parsed(rp: Result<&2, &2, AtomicBeef.AtomicError, AtomicBeef.AtomicParts>, +output_index: U32, +expected_script: +List<U32>, +min_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rp:
    case Fail{_}: Fail{Common.Invalid{"Atomic BEEF parse failed"}}
    case Done{AtomicBeef.AtomicParts{sub_txid, BeefWire.BeefV2{_, recs}}}:
      verify_atomic_p2pkh_output.tx(find_subject_tx(recs, sub_txid), output_index, expected_script, min_sats)

def verify_atomic_p2pkh_output.spv(rs: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, +atomic_beef_bytes: +List<U32>, +output_index: U32, +expected_script: +List<U32>, +min_sats: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rs:
    case Fail{_}: Fail{Common.Invalid{"Atomic BEEF SPV package verification failed"}}
    case Done{_}: verify_atomic_p2pkh_output.parsed(AtomicBeef.atomic_parse(atomic_beef_bytes), output_index, expected_script, min_sats)

def verify_atomic_p2pkh_output.gate(ok: Bool, +atomic_beef_bytes: +List<U32>, +output_index: U32, +expected_script: +List<U32>, +min_sats: U64.U64, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid Atomic BEEF byte domain"}}
    case True{}: verify_atomic_p2pkh_output.spv(SpvPackage.verify_atomic_spv(atomic_beef_bytes, view, policy), atomic_beef_bytes, output_index, expected_script, min_sats)

def verify_atomic_p2pkh_output(+atomic_beef_bytes: +List<U32>, +output_index: U32, +expected_script: +List<U32>, +min_sats: U64.U64, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  verify_atomic_p2pkh_output.gate(Common.bytes_ok(atomic_beef_bytes) && Common.bytes_ok(expected_script), atomic_beef_bytes, output_index, expected_script, min_sats, view, policy)

def verify_brc29_remittance.derived(rd: Result<&2, &2, Common.Diagnostic, +List<U32>>, +atomic_beef_bytes: +List<U32>, +output_index: U32, +min_sats: U64.U64, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match rd:
    case Fail{e}: Fail{e}
    case Done{derived_pub}:
      verify_atomic_p2pkh_output(atomic_beef_bytes, output_index, brc29_p2pkh_script(derived_pub), min_sats, view, policy)

def verify_brc29_remittance.sep(ok: Bool, +recipient_priv: +List<U32>, +sender_ephemeral_pub: +List<U32>, +prefix: String, +suffix: String, +output_index: U32, +min_sats: U64.U64, +atomic_beef_bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match ok:
    case False{}: Fail{Common.Invalid{"ephemeral sender key invalid or collides with long-term identity key"}}
    case True{}:
      verify_brc29_remittance.derived(
        derive_brc29_payment_pubkey(recipient_priv, sender_ephemeral_pub, prefix, suffix, True{}),
        atomic_beef_bytes, output_index, min_sats, view, policy)

def verify_brc29_remittance(+recipient_priv: +List<U32>, +sender_ephemeral_pub: +List<U32>, +sender_long_term_pub: +List<U32>,
    +prefix: String, +suffix: String, +output_index: U32, +min_sats: U64.U64,
    +atomic_beef_bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  +ok = Common.sec_compressed_ok(sender_ephemeral_pub) && Common.sec_compressed_ok(sender_long_term_pub) && Bool.not(Common.bytes_eq(sender_ephemeral_pub, sender_long_term_pub))
  verify_brc29_remittance.sep(ok, recipient_priv, sender_ephemeral_pub, prefix, suffix, output_index, min_sats, atomic_beef_bytes, view, policy)
