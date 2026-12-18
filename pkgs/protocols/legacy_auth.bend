import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/brc43_contract.bend as Brc43Contract
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/brc42_contract.bend as Bkds
import ../crypto/der.bend as Der
import ./common.bend as Common
import ./certificates_real.bend as Cert

# ==============================================================================
# BRC-31 Authrite legacy authentication messages (bsv-plan-cat-legacy-auth)
# References: ReferenceRepos/BRCs/peer-to-peer/0031.md (BRC-31 Authrite Mutual Authentication)
#             ReferenceRepos/ts-stack/packages/sdk/src/auth (behaviour parity only;
#             the BRC text wins where they differ)
#
# WHAT THIS MODULE IS
#   * Pure, typed validators for the four BRC-31 message forms:
#       - initialRequest   (authrite, messageType, identityKey, nonce[, requestedCertificates])
#       - initialResponse  (… + signature; no yourNonce in BRC-31)
#       - general          (authrite, identityKey, nonce, yourNonce, payload, signature;
#                           BRC-31 general messages carry NO messageType field —
#                           see the spec's JSON example; this differs from BRC-103,
#                           which pins messageType == "general")
#       - rescopingTrigger (authrite, messageType, message)
#   * Version gate: `authrite` must be exactly "0.1" (the only version this BRC
#     pins). Anything else is an Unsupported-version rejection, never a pass.
#   * identityKey: 66 lowercase hex chars, secp256k1 compressed (0x02/0x03),
#     33 decoded bytes. On-curve validity is a port, not checked here.
#   * Nonce: canonical base64 (RFC 4648, zero trailing pad bits) decoding to
#     exactly 32 bytes (BRC-31 §Nonce: a 256-bit number).
#   * Signature transcript construction (pure): for initialResponse the signed
#     data is Alice's nonce concatenated with Bob's nonce (BRC-31 §Bob's Initial
#     Message Signing); for general messages the signed data is the payload
#     itself (§General Message Signing). The transcript is construction-only;
#     nothing here verifies or produces a signature.
#   * RequestedCertificateSet: certifier list (33-byte compressed keys, unique,
#     at most 100) and certificate type-id list (canonical base64 of exactly
#     32 bytes, unique, at most 100). Field-name arrays of the JSON object are
#     host-adapter duty (no wire encoding is defined for them here).
#   * Rescoping trigger: nonempty message, at most 4096 UTF-8 bytes (a work
#     bound, not a protocol rule).
#
# WHAT THIS MODULE IS NOT
#   * No JSON parsing (the host adapter constructs records), no signature
#     creation/verification, no certificate validation, no session state, no
#     nonce generation, no network, no storage, no UI. Those are explicit
#     ports with typed Unavailable results.
#   * No BRC-103 semantics: certificateRequest / certificateResponse message
#     types, the 48-byte initial nonce, and the BRC-103 general-message
#     messageType do NOT exist in this boundary and are rejected here.
#   * Parsing these bytes never proves authentication, freshness, control of
#     the identity key or certificate validity.
#   * No binary wire encoding is invented: the host adapter hands over typed
#     records / strings / byte lists. The fixtures exercise the actual
#     validator entrypoints with cited field values only.
# ==============================================================================

# A closed failure family for the boundary.
type LegacyAuthError is Data:
  UnsupportedVersion{}       # authrite != "0.1"
  UnknownMessageType{}       # messageType not one of the four BRC-31 forms
  BadIdentityKey{}           # not 33B compressed, not lowercase hex, wrong parity
  BadNonce{}                 # nonce present but not canonical base64 of 32 bytes
  MissingNonce{}             # nonce field absent/empty where the form requires it
  BadYourNonce{}             # yourNonce malformed (general form)
  BadSignature{}             # signature absent, undecodable, empty or malformed
  BadCertificateType{}       # certificate type-id not canonical base64 of 32 bytes
  BadCertificateList{}       # certifier list malformed, duplicated or over bound
  BadMessage{}               # rescopingTrigger message empty or over the work bound
  BadPayload{}               # general payload not lowercase hex-decodable bytes
  ResourceLimitExceeded{}    # a caller work bound refused the input; NOT a protocol opinion

def legacy_auth_error_tag(e: LegacyAuthError) -> String:
  match e:
    case UnsupportedVersion{}:
      "rejected:unsupported-version"
    case UnknownMessageType{}:
      "rejected:unknown-message-type"
    case BadIdentityKey{}:
      "rejected:identity-key"
    case BadNonce{}:
      "rejected:nonce"
    case MissingNonce{}:
      "rejected:missing-nonce"
    case BadYourNonce{}:
      "rejected:your-nonce"
    case BadSignature{}:
      "rejected:signature"
    case BadCertificateType{}:
      "rejected:certificate-type"
    case BadCertificateList{}:
      "rejected:certificate-list"
    case BadMessage{}:
      "rejected:message"
    case BadPayload{}:
      "rejected:payload"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"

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

# Checked hex decode: host-adapter strings are lowercase-validated upstream;
# anything that does not round-trip through the checked decoder is rejected.
def hex_decode(s: Maybe<&1, List<&1, U32>>) -> Maybe<&2, +List<U32>>:
  match s:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def nat_eq.go(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          True{}
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_eq.go(p, q)

def nat_eq(a: Nat, b: Nat) -> Bool:
  nat_eq.go(a, b)

def nat_le.go(a: Nat, +b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_le.go(p, q, acc)

def nat_le(a: Nat, b: Nat) -> Bool:
  nat_le.go(a, b, True{})

def str_len_le(n: Nat, +s: String) -> Bool:
  nat_le(string_len_bytes(s), n)

def str_len_at_least(n: Nat, +s: String) -> Bool:
  nat_le(n, string_len_bytes(s))

# b in [lo, hi]; wrapping subtraction keeps tiny out-of-range values honest.
def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> +xa:
      match b:
        case Nil{}:
          False{}
        case +y <> +xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

# Lowercase hex scan: every character in [0-9a-f].
def lower_hex_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = or_bool(code_in(c, 48, 57), code_in(c, 97, 102))
      lower_hex_ok.go(rest, andb(ok, pok))

def lower_hex_ok(+s: String) -> Bool:
  lower_hex_ok.go(s, True{})

# Generic length probe: walks once, caps the count at budget+1, tracks overflow.
type LenProbe is Data:
  LenProbe{count: Nat, over: Bool}

def len_probe.go(+xs: +List<U32>, budget: Nat, count: Nat, over: Bool) -> LenProbe:
  match xs:
    case Nil{}:
      LenProbe{count, over}
    case +h <> +t:
      match budget:
        case 0n:
          len_probe.go(t, 0n, (count + 1n : Nat), True{})
        case 1n+p:
          len_probe.go(t, p, (count + 1n : Nat), over)

def len_probe.check(n: Nat, p: LenProbe) -> Bool:
  match p:
    case LenProbe{+count, over}:
      andb(notb(over), nat_eq(count, n))

def len_probe.count_1_to(p: LenProbe) -> Bool:
  match p:
    case LenProbe{+count, over}:
      andb(notb(over), nat_le(1n, count))

# --------------------------------------------------------------------------
# Version / message type gates
# --------------------------------------------------------------------------

def legacy_version_ok(+v: String) -> Bool:
  # BRC-31 pins exactly "0.1" (§Negotiation Protocol, §General Messages, §HTTP example).
  String.eq(v, "0.1")

def legacy_known_message_type(+t: String) -> Bool:
  # The four BRC-31 forms. BRC-103's certificateRequest/certificateResponse
  # are deliberately NOT members of this set.
  or_bool(String.eq(t, "initialRequest"),
    or_bool(String.eq(t, "initialResponse"),
      or_bool(String.eq(t, "general"), String.eq(t, "rescopingTrigger"))))

# --------------------------------------------------------------------------
# identityKey: 66 lowercase hex, secp256k1 compressed (0x02/0x03)
# --------------------------------------------------------------------------

type KeyProbe is Data:
  KeyProbe{len: Nat, parity_ok: Bool}

def key_probe.go(+xs: +List<U32>, +acc: Nat, +parity_ok: Bool, +first: Bool) -> KeyProbe:
  match xs:
    case Nil{}:
      KeyProbe{acc, parity_ok}
    case +h <> +t:
      match first:
        case True{}:
          +pk = or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))
          key_probe.go(t, (acc + 1n : Nat), pk, False{})
        case False{}:
          key_probe.go(t, (acc + 1n : Nat), parity_ok, False{})

def compressed_key_probe(p: KeyProbe) -> Bool:
  match p:
    case KeyProbe{+len, parity_ok}:
      andb(nat_eq(len, 33n), parity_ok)

def compressed_key_ok(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      compressed_key_probe(key_probe.go(bs, 0n, False{}, True{}))
    case None{}:
      False{}

def hex_identity_key_ok(+s: String) -> Bool:
  andb(str_len_at_least(66n, s), andb(str_len_le(66n, s), andb(lower_hex_ok(s), compressed_key_ok(hex_decode(Bytes.from_hex(s))))))

# --------------------------------------------------------------------------
# Nonces / certificate type-ids: canonical base64 of exactly 32 bytes (256 bits)
# --------------------------------------------------------------------------

def check_count32(+bs: +List<U32>) -> Bool:
  len_probe.check(32n, len_probe.go(bs, 32n, 0n, False{}))

def b64_list_len_ok(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bs}:
      check_count32(bs)
    case Fail{_}:
      False{}

def b64_nonce_ok(+s: String) -> Bool:
  b64_list_len_ok(Common.b64_decode(s))

def type_id_ok(+s: String) -> Bool:
  # BRC-31: CertificateTypeID is a 32-byte base64 value (cf. RequestedCertificateTypeIDAndFieldList).
  b64_list_len_ok(Common.b64_decode(s))

def nonce_state.pick(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      2

def nonce_state(+s: String) -> U32:
  # 0 = missing (empty), 1 = ok, 2 = malformed
  match s:
    case SNil{}:
      0
    case SCon{_, _}:
      nonce_state.pick(b64_nonce_ok(s))

# --------------------------------------------------------------------------
# Signature: lowercase hex, 1..1024 decoded bytes (ts-stack MAX_AUTH_SIGNATURE_BYTES;
# BRC-31 does not pin a maximum; this is a work bound, documented as such)
# --------------------------------------------------------------------------

def signature_state.zero(zero: Bool) -> U32:
  match zero:
    case True{}:
      2
    case False{}:
      1

def signature_state.count(over: Bool, count: Nat) -> U32:
  match over:
    case True{}:
      3
    case False{}:
      signature_state.zero(nat_eq(count, 0n))

def signature_probe_count(p: LenProbe) -> U32:
  match p:
    case LenProbe{+count, over}:
      signature_state.count(over, count)

def signature_after_decode(m: Maybe<&2, +List<U32>>) -> U32:
  # 1 = ok, 2 = empty/malformed, 3 = over the work bound
  match m:
    case Some{bs}:
      signature_probe_count(len_probe.go(bs, 1024n, 0n, False{}))
    case None{}:
      2

def signature_state.check(lower_ok: Bool, +s: String) -> U32:
  match lower_ok:
    case True{}:
      signature_after_decode(hex_decode(Bytes.from_hex(s)))
    case False{}:
      2

def signature_hex_state(+s: String) -> U32:
  # 0 = missing (empty), 1 = ok, 2 = malformed, 3 = over the work bound
  match s:
    case SNil{}:
      0
    case SCon{_, _}:
      signature_state.check(lower_hex_ok(s), s)

def signature_present_ok(+bs: +List<U32>) -> Bool:
  # Presence/width + byte-domain check (rejects non-byte U32 >= 256).
  andb(Common.bytes_ok(bs), len_probe.count_1_to(len_probe.go(bs, 1024n, 0n, False{})))

# --------------------------------------------------------------------------
# General-message payload: lowercase hex, at most 16 MiB (work bound)
# --------------------------------------------------------------------------

def payload_state.over(over: Bool) -> U32:
  match over:
    case True{}:
      3
    case False{}:
      0

def payload_probe_over(p: LenProbe) -> U32:
  match p:
    case LenProbe{+count, over}:
      payload_state.over(over)

def payload_after_decode(m: Maybe<&2, +List<U32>>) -> U32:
  # 0 = ok, 2 = malformed, 3 = over the work bound
  match m:
    case Some{bs}:
      payload_probe_over(len_probe.go(bs, 16777216n, 0n, False{}))
    case None{}:
      2

def payload_hex_state.decode(lower_ok: Bool, +s: String) -> U32:
  match lower_ok:
    case True{}:
      payload_after_decode(hex_decode(Bytes.from_hex(s)))
    case False{}:
      2

def payload_hex_state(+s: String) -> U32:
  payload_hex_state.decode(lower_hex_ok(s), s)

# --------------------------------------------------------------------------
# Rescoping-trigger message: nonempty, at most 4096 UTF-8 bytes (work bound)
# --------------------------------------------------------------------------

def message_state.bound(ok: Bool) -> U32:
  match ok:
    case True{}:
      0
    case False{}:
      2

def message_state(+s: String) -> U32:
  # 0 = ok, 2 = empty or over the work bound
  match s:
    case SNil{}:
      2
    case SCon{_, _}:
      message_state.bound(str_len_le(4096n, s))

# --------------------------------------------------------------------------
# RequestedCertificateSet parts
# --------------------------------------------------------------------------

def has_str.go(+s: String, +xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(String.eq(h, s), has_str.go(s, t))

def has_str(+s: String, +xs: +List<String>) -> Bool:
  has_str.go(s, xs)

def unique_str_list.go(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(notb(has_str(h, t)), unique_str_list.go(t))

def unique_str_list(+xs: +List<String>) -> Bool:
  unique_str_list.go(xs)

type StrListProbe is Data:
  StrListProbe{count: Nat, over: Bool, ok_all: Bool}

def certifier_probe.go(+xs: +List<String>, budget: Nat, count: Nat, over: Bool, ok_all: Bool) -> StrListProbe:
  match xs:
    case Nil{}:
      StrListProbe{count, over, ok_all}
    case +h <> +t:
      match budget:
        case 0n:
          certifier_probe.go(t, 0n, (count + 1n : Nat), True{}, andb(ok_all, hex_identity_key_ok(h)))
        case 1n+p:
          certifier_probe.go(t, p, (count + 1n : Nat), over, andb(ok_all, hex_identity_key_ok(h)))

def type_id_probe.go(+xs: +List<String>, budget: Nat, count: Nat, over: Bool, ok_all: Bool) -> StrListProbe:
  match xs:
    case Nil{}:
      StrListProbe{count, over, ok_all}
    case +h <> +t:
      match budget:
        case 0n:
          type_id_probe.go(t, 0n, (count + 1n : Nat), True{}, andb(ok_all, type_id_ok(h)))
        case 1n+p:
          type_id_probe.go(t, p, (count + 1n : Nat), over, andb(ok_all, type_id_ok(h)))

def certifiers_state.all_ok(ok_all: Bool) -> U32:
  match ok_all:
    case True{}:
      1
    case False{}:
      3

def certifiers_state.count(over: Bool, ok_all: Bool) -> U32:
  match over:
    case True{}:
      2
    case False{}:
      certifiers_state.all_ok(ok_all)

def type_ids_state.all_ok(ok_all: Bool) -> U32:
  match ok_all:
    case True{}:
      1
    case False{}:
      3

def type_ids_state.count(over: Bool, ok_all: Bool) -> U32:
  match over:
    case True{}:
      2
    case False{}:
      type_ids_state.all_ok(ok_all)

def certifiers_probe_count(p: StrListProbe) -> U32:
  match p:
    case StrListProbe{+count, over, ok_all}:
      certifiers_state.count(over, ok_all)

def type_ids_probe_count(p: StrListProbe) -> U32:
  match p:
    case StrListProbe{+count, over, ok_all}:
      type_ids_state.count(over, ok_all)

def certifiers_state.final(+certifiers: +List<String>) -> U32:
  certifiers_probe_count(certifier_probe.go(certifiers, 100n, 0n, False{}, True{}))

def type_ids_state.final(+type_ids: +List<String>) -> U32:
  type_ids_probe_count(type_id_probe.go(type_ids, 100n, 0n, False{}, True{}))

def unique_pick(uniq: Bool, +certifiers: +List<String>) -> U32:
  match uniq:
    case True{}:
      certifiers_state.final(certifiers)
    case False{}:
      4

def unique_pick2(uniq: Bool, +type_ids: +List<String>) -> U32:
  match uniq:
    case True{}:
      type_ids_state.final(type_ids)
    case False{}:
      4

def legacy_certifiers_state(+certifiers: +List<String>) -> U32:
  # 1 = ok, 2 = over bound, 3 = malformed key, 4 = duplicate
  unique_pick(unique_str_list(certifiers), certifiers)

def legacy_type_ids_state(+type_ids: +List<String>) -> U32:
  # 1 = ok, 2 = over bound, 3 = malformed id, 4 = duplicate
  unique_pick2(unique_str_list(type_ids), type_ids)

# --------------------------------------------------------------------------
# Signature transcripts (pure construction only; verification is a port)
# --------------------------------------------------------------------------

def legacy_initial_response_transcript(+alice_nonce: +List<U32>, +bob_nonce: +List<U32>) -> +List<U32>:
  # BRC-31 §Bob's Initial Message Signing: sign Alice's nonce concatenated with Bob's nonce.
  List.append(&2, U32, alice_nonce, bob_nonce)

def legacy_general_transcript(+payload: +List<U32>) -> +List<U32>:
  # BRC-31 §General Message Signing: sign the message payload.
  payload

# --------------------------------------------------------------------------
# Decision functions (string tags; the fixture boundary)
# --------------------------------------------------------------------------

def reject(e: LegacyAuthError) -> String:
  legacy_auth_error_tag(e)

def nonce_decision.pick(st: U32) -> String:
  match st:
    case 0:
      reject(MissingNonce{})
    case 1:
      "accepted"
    case _:
      reject(BadNonce{})

def nonce_decision(+nonce: String) -> String:
  nonce_decision.pick(nonce_state(nonce))

def response_after_signature.pick(sg: U32) -> String:
  match sg:
    case 0:
      reject(BadSignature{})
    case 1:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadSignature{})

def response_after_signature(+signature_hex: String) -> String:
  response_after_signature.pick(signature_hex_state(signature_hex))

def response_after_nonce.pick(st: U32, +signature_hex: String) -> String:
  match st:
    case 0:
      reject(MissingNonce{})
    case 1:
      response_after_signature(signature_hex)
    case _:
      reject(BadNonce{})

def response_after_nonce(+nonce: String, +signature_hex: String) -> String:
  response_after_nonce.pick(nonce_state(nonce), signature_hex)

def general_after_payload.pick(pl: U32) -> String:
  match pl:
    case 0:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadPayload{})

def general_after_payload(+payload_hex: String) -> String:
  general_after_payload.pick(payload_hex_state(payload_hex))

def general_after_nonce.pick(yt: U32, +payload_hex: String) -> String:
  match yt:
    case 0:
      reject(BadYourNonce{})
    case 1:
      general_after_payload(payload_hex)
    case _:
      reject(BadYourNonce{})

def general_after_nonce(+your_nonce: String, +payload_hex: String) -> String:
  general_after_nonce.pick(nonce_state(your_nonce), payload_hex)

def general_after_key.pick(st: U32, +your_nonce: String, +payload_hex: String) -> String:
  match st:
    case 0:
      reject(MissingNonce{})
    case 1:
      general_after_nonce(your_nonce, payload_hex)
    case _:
      reject(BadNonce{})

def general_after_key(+nonce: String, +your_nonce: String, +payload_hex: String) -> String:
  general_after_key.pick(nonce_state(nonce), your_nonce, payload_hex)

def message_decision.pick(ms: U32) -> String:
  match ms:
    case 0:
      "accepted"
    case _:
      reject(BadMessage{})

def message_decision(+message: String) -> String:
  message_decision.pick(message_state(message))

def type_ids_decision.pick(ts: U32) -> String:
  match ts:
    case 1:
      "accepted"
    case 3:
      reject(BadCertificateType{})
    case 4:
      reject(BadCertificateType{})
    case _:
      reject(ResourceLimitExceeded{})

def type_ids_decision(+type_ids: +List<String>) -> String:
  type_ids_decision.pick(legacy_type_ids_state(type_ids))

def requested_set_pick(cs: U32, +type_ids: +List<String>) -> String:
  match cs:
    case 1:
      type_ids_decision(type_ids)
    case 3:
      reject(BadIdentityKey{})
    case 4:
      reject(BadCertificateList{})
    case _:
      reject(BadCertificateList{})

def legacy_requested_set_decision(+certifiers: +List<String>, +type_ids: +List<String>) -> String:
  requested_set_pick(legacy_certifiers_state(certifiers), type_ids)

def rescoping.mt_pick(eq: Bool, +message: String) -> String:
  match eq:
    case False{}:
      reject(UnknownMessageType{})
    case True{}:
      message_decision(message)

def rescoping.mt(+mt: String, +message: String) -> String:
  rescoping.mt_pick(String.eq(mt, "rescopingTrigger"), message)

def rescoping.gate(ok: Bool, +mt: String, +message: String) -> String:
  match ok:
    case False{}:
      reject(UnsupportedVersion{})
    case True{}:
      rescoping.mt(mt, message)

def legacy_rescoping_trigger_decision(+v: String, +mt: String, +message: String) -> String:
  rescoping.gate(legacy_version_ok(v), mt, message)

def general.key_pick(ok: Bool, +nonce: String, +your_nonce: String, +payload_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadIdentityKey{})
    case True{}:
      general_after_key(nonce, your_nonce, payload_hex)

def general.key(+id_key: String, +nonce: String, +your_nonce: String, +payload_hex: String) -> String:
  general.key_pick(hex_identity_key_ok(id_key), nonce, your_nonce, payload_hex)

def general.gate(ok: Bool, +id_key: String, +nonce: String, +your_nonce: String, +payload_hex: String) -> String:
  match ok:
    case False{}:
      reject(UnsupportedVersion{})
    case True{}:
      general.key(id_key, nonce, your_nonce, payload_hex)

def legacy_general_decision(+v: String, +id_key: String, +nonce: String, +your_nonce: String, +payload_hex: String) -> String:
  # BRC-31 general messages carry no messageType; distinct from BRC-103.
  general.gate(legacy_version_ok(v), id_key, nonce, your_nonce, payload_hex)

def initial_response.key_pick(ok: Bool, +nonce: String, +signature_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadIdentityKey{})
    case True{}:
      response_after_nonce(nonce, signature_hex)

def initial_response.key(+id_key: String, +nonce: String, +signature_hex: String) -> String:
  initial_response.key_pick(hex_identity_key_ok(id_key), nonce, signature_hex)

def initial_response.mt_pick(eq: Bool, +id_key: String, +nonce: String, +signature_hex: String) -> String:
  match eq:
    case False{}:
      reject(UnknownMessageType{})
    case True{}:
      initial_response.key(id_key, nonce, signature_hex)

def initial_response.mt(+mt: String, +id_key: String, +nonce: String, +signature_hex: String) -> String:
  initial_response.mt_pick(String.eq(mt, "initialResponse"), id_key, nonce, signature_hex)

def initial_response.gate(ok: Bool, +mt: String, +id_key: String, +nonce: String, +signature_hex: String) -> String:
  match ok:
    case False{}:
      reject(UnsupportedVersion{})
    case True{}:
      initial_response.mt(mt, id_key, nonce, signature_hex)

def legacy_initial_response_decision(+v: String, +mt: String, +id_key: String, +nonce: String, +signature_hex: String) -> String:
  initial_response.gate(legacy_version_ok(v), mt, id_key, nonce, signature_hex)

def initial_request.key_pick(ok: Bool, +nonce: String) -> String:
  match ok:
    case False{}:
      reject(BadIdentityKey{})
    case True{}:
      nonce_decision(nonce)

def initial_request.key(+id_key: String, +nonce: String) -> String:
  initial_request.key_pick(hex_identity_key_ok(id_key), nonce)

def initial_request.mt_pick(eq: Bool, +id_key: String, +nonce: String) -> String:
  match eq:
    case False{}:
      reject(UnknownMessageType{})
    case True{}:
      initial_request.key(id_key, nonce)

def initial_request.mt(+mt: String, +id_key: String, +nonce: String) -> String:
  initial_request.mt_pick(String.eq(mt, "initialRequest"), id_key, nonce)

def initial_request.gate(ok: Bool, +mt: String, +id_key: String, +nonce: String) -> String:
  match ok:
    case False{}:
      reject(UnsupportedVersion{})
    case True{}:
      initial_request.mt(mt, id_key, nonce)

def legacy_initial_request_decision(+v: String, +mt: String, +id_key: String, +nonce: String) -> String:
  initial_request.gate(legacy_version_ok(v), mt, id_key, nonce)

# ==============================================================================
# Host ports (signature verification, session state, nonce generation, certificates)
# ==============================================================================

type LegacyAuthPortAvailability is Data:
  LegacyAuthUnavailable{}
  LegacyAuthAvailable{}

def nonce_generation_availability() -> LegacyAuthPortAvailability:
  LegacyAuthUnavailable{}

def signature_verification_availability() -> LegacyAuthPortAvailability:
  LegacyAuthAvailable{}

def certificate_validation_availability() -> LegacyAuthPortAvailability:
  LegacyAuthAvailable{}

def session_state_availability() -> LegacyAuthPortAvailability:
  LegacyAuthUnavailable{}

def certificate_exchange_availability() -> LegacyAuthPortAvailability:
  LegacyAuthUnavailable{}

def network_availability() -> LegacyAuthPortAvailability:
  LegacyAuthUnavailable{}

def legacy_auth_port_str(+p: LegacyAuthPortAvailability) -> String:
  match p:
    case LegacyAuthUnavailable{}:
      "unavailable"
    case LegacyAuthAvailable{}:
      "available"

# ==============================================================================
# Verified BRC-31 Authrite cryptography, on-curve keys and BRC-52 certificates
#
# Normative BRC-31 rules implemented here:
#   - Protocol ID: [2, "authrite message signature"] (distinct from BRC-103's
#     [2, "auth message signature"]).
#   - initialResponse: Key ID = "<alice_nonce> <bob_nonce>", signed data =
#     dec(alice_nonce) || dec(bob_nonce) (64 bytes), counterparty = recipient/sender.
#   - general: carries no messageType; Key ID = "<yourNonce> <nonce>", signed
#     data = payload bytes; optional caller-supplied expected_your_nonce check.
#   - Identity keys & requested certifiers enforce secp256k1 on-curve validity.
#   - Attached BRC-52 certificates enforce subject == sender identityKey, real
#     BRC-52 ECDSA signature verification, and supplied trust/revocation policy.
# ==============================================================================

type VerifiedLegacyResponse is Data:
  VerifiedLegacyResponse{
    sender_identity_key: +List<U32>,
    alice_nonce: +List<U32>,
    bob_nonce: +List<U32>
  }

type VerifiedLegacyGeneral is Data:
  VerifiedLegacyGeneral{
    sender_identity_key: +List<U32>,
    nonce: +List<U32>,
    your_nonce: +List<U32>,
    payload: +List<U32>
  }

def decode_verified_identity_key.curve(res: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +bs: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match res:
    case Done{_}:
      Done{bs}
    case Fail{_}:
      Fail{BadIdentityKey{}}

def decode_verified_identity_key.bytes(m: Maybe<&2, +List<U32>>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadIdentityKey{}}
    case Some{+bs}:
      decode_verified_identity_key.curve(Sec.decode_sec_pubkey(bs), bs)

def decode_verified_identity_key.shape(ok: Bool, +s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      decode_verified_identity_key.bytes(hex_decode(Bytes.from_hex(s)))

def decode_verified_identity_key(+s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  decode_verified_identity_key.shape(hex_identity_key_ok(s), s)

def decode_b64_32.len(ok: Bool, +bs: +List<U32>, +err: LegacyAuthError) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match ok:
    case True{}:
      Done{bs}
    case False{}:
      Fail{err}

def decode_b64_32.res(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +err: LegacyAuthError) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{err}
    case Done{+bs}:
      decode_b64_32.len(check_count32(bs), bs, err)

def decode_b64_nonce(+s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match s:
    case SNil{}:
      Fail{MissingNonce{}}
    case SCon{_, _}:
      decode_b64_32.res(Common.b64_decode(s), BadNonce{})

def decode_b64_your_nonce(+s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match s:
    case SNil{}:
      Fail{BadYourNonce{}}
    case SCon{_, _}:
      decode_b64_32.res(Common.b64_decode(s), BadYourNonce{})

def decode_payload_hex.bound(over: Bool, +bs: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match over:
    case True{}:
      Fail{ResourceLimitExceeded{}}
    case False{}:
      Done{bs}

def decode_payload_hex.probe(p: LenProbe, +bs: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match p:
    case LenProbe{_, over}:
      decode_payload_hex.bound(over, bs)

def decode_payload_hex.bytes(m: Maybe<&2, +List<U32>>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadPayload{}}
    case Some{+bs}:
      decode_payload_hex.probe(len_probe.go(bs, 16777216n, 0n, False{}), bs)

def decode_payload_hex.hex(ok: Bool, +s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadPayload{}}
    case True{}:
      decode_payload_hex.bytes(hex_decode(Bytes.from_hex(s)))

def decode_payload_hex(+s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  decode_payload_hex.hex(lower_hex_ok(s), s)

def decode_signature_hex.zero(zero: Bool, +bs: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match zero:
    case True{}:
      Fail{BadSignature{}}
    case False{}:
      Done{bs}

def decode_signature_hex.bound(over: Bool, count: Nat, +bs: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match over:
    case True{}:
      Fail{ResourceLimitExceeded{}}
    case False{}:
      decode_signature_hex.zero(nat_eq(count, 0n), bs)

def decode_signature_hex.probe(p: LenProbe, +bs: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match p:
    case LenProbe{+count, over}:
      decode_signature_hex.bound(over, count, bs)

def decode_signature_hex.bytes(m: Maybe<&2, +List<U32>>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadSignature{}}
    case Some{+bs}:
      decode_signature_hex.probe(len_probe.go(bs, 1024n, 0n, False{}), bs)

def decode_signature_hex.hex(ok: Bool, +s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadSignature{}}
    case True{}:
      decode_signature_hex.bytes(hex_decode(Bytes.from_hex(s)))

def decode_signature_hex(+s: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match s:
    case SNil{}:
      Fail{BadSignature{}}
    case SCon{_, _}:
      decode_signature_hex.hex(lower_hex_ok(s), s)

def verify_requested_certifiers.loop(certifiers: +List<String>, rev: +List<+List<U32>>) -> Result<&2, &2, LegacyAuthError, +List<+List<U32>>>:
  match certifiers:
    case Nil{}:
      Done{List.reverse(&2, +List<U32>, rev)}
    case +h <> t:
      do Result<&2, &2, LegacyAuthError, +List<+List<U32>>>:
        pk : +List<U32> <- decode_verified_identity_key(h)
        rest : +List<+List<U32>> <- verify_requested_certifiers.loop(t, Con{pk, rev})
        return rest

def verify_requested_certifiers.type_ids(ts: U32, certifiers: +List<String>) -> Result<&2, &2, LegacyAuthError, +List<+List<U32>>>:
  match ts:
    case 1:
      verify_requested_certifiers.loop(certifiers, Nil{})
    case 3:
      Fail{BadCertificateType{}}
    case 4:
      Fail{BadCertificateType{}}
    case _:
      Fail{ResourceLimitExceeded{}}

def verify_requested_certifiers.cs(cs: U32, certifiers: +List<String>, +type_ids: +List<String>) -> Result<&2, &2, LegacyAuthError, +List<+List<U32>>>:
  match cs:
    case 1:
      verify_requested_certifiers.type_ids(legacy_type_ids_state(type_ids), certifiers)
    case 3:
      Fail{BadIdentityKey{}}
    case 4:
      Fail{BadCertificateList{}}
    case _:
      Fail{BadCertificateList{}}

def verify_requested_certifiers(+certifiers: +List<String>, +type_ids: +List<String>) -> Result<&2, &2, LegacyAuthError, +List<+List<U32>>>:
  verify_requested_certifiers.cs(legacy_certifiers_state(certifiers), certifiers, type_ids)

def authrite_invoice.go(proto: Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, key: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, LegacyAuthError, Brc43Contract.Invoice43>:
  match proto key:
    case Done{p} Done{k}:
      Done{Brc43Contract.Invoice43{Brc43Contract.Level2{}, p, k}}
    case _ _:
      Fail{BadNonce{}}

def authrite_invoice(+nonce_a: String, +nonce_b: String) -> Result<&2, &2, LegacyAuthError, Brc43Contract.Invoice43>:
  authrite_invoice.go(Brc43Contract.make_protocol_name("authrite message signature"), Brc43Contract.make_key_id(nonce_a ++ " " ++ nonce_b))

def local_priv_ok.scalar(m: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, LegacyAuthError, Unit>:
  match m:
    case None{}:
      Fail{BadIdentityKey{}}
    case Some{_}:
      Done{Unit{}}

def local_priv_ok.bytes(ok: Bool, +priv: +List<U32>) -> Result<&2, &2, LegacyAuthError, Unit>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      local_priv_ok.scalar(Scalar.secret_from_bytes(priv))

def local_priv_ok(+priv: +List<U32>) -> Result<&2, &2, LegacyAuthError, Unit>:
  local_priv_ok.bytes(Common.bytes_ok(priv), priv)

def data_bytes_ok.bound(over: Bool) -> Result<&2, &2, LegacyAuthError, Unit>:
  match over:
    case True{}:
      Fail{ResourceLimitExceeded{}}
    case False{}:
      Done{Unit{}}

def data_bytes_ok.probe(p: LenProbe) -> Result<&2, &2, LegacyAuthError, Unit>:
  match p:
    case LenProbe{_, over}:
      data_bytes_ok.bound(over)

def data_bytes_ok.go(ok: Bool, +data: +List<U32>) -> Result<&2, &2, LegacyAuthError, Unit>:
  match ok:
    case False{}:
      Fail{BadPayload{}}
    case True{}:
      data_bytes_ok.probe(len_probe.go(data, 16777216n, 0n, False{}))

def data_bytes_ok(+data: +List<U32>) -> Result<&2, &2, LegacyAuthError, Unit>:
  data_bytes_ok.go(Common.bytes_ok(data), data)

def sign_authrite.der(res: Result<&2, &2, Der.DerError, +List<U32>>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match res:
    case Done{bs}:
      Done{bs}
    case Fail{_}:
      Fail{BadSignature{}}

def sign_authrite.scalars2(+r: Scalar.Scalar256, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match sm:
    case None{}:
      Fail{BadSignature{}}
    case Some{+s}:
      sign_authrite.der(Der.der_encode(Der.DerSig{r, s}))

def sign_authrite.scalars(rm: Maybe<&1, Scalar.Scalar256>, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match rm:
    case None{}:
      Fail{BadSignature{}}
    case Some{+r}:
      sign_authrite.scalars2(r, sm)

def sign_authrite.sig(res: Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match res:
    case Fail{_}:
      Fail{BadSignature{}}
    case Done{Ecl.EcdsaSignature{rb, sb}}:
      sign_authrite.scalars(Scalar.secret_from_bytes(rb), Scalar.secret_from_bytes(sb))

def sign_authrite.child(master: +List<U32>, res: Result<&2, &2, Common.Diagnostic, Brc43Contract.DerivationResult>, +digest: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  match res:
    case Done{Brc43Contract.ChildPrivate{child_priv}}:
      sign_authrite.sig(Bkds.sign.child(master, digest, child_priv))
    case _:
      Fail{BadSignature{}}

def sign_authrite_message(+local_priv: +List<U32>, +peer_pub_hex: String, +nonce_a: String, +nonce_b: String, +data: +List<U32>) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  do Result<&2, &2, LegacyAuthError, +List<U32>>:
    _ : Unit <- local_priv_ok(local_priv)
    peer_pub : +List<U32> <- decode_verified_identity_key(peer_pub_hex)
    _ : +List<U32> <- decode_b64_nonce(nonce_a)
    _ : +List<U32> <- decode_b64_nonce(nonce_b)
    _ : Unit <- data_bytes_ok(data)
    invoice : Brc43Contract.Invoice43 <- authrite_invoice(nonce_a, nonce_b)
    sig : +List<U32> <- sign_authrite.child(local_priv, Brc43Contract.derive_child(local_priv, invoice, Brc43Contract.Explicit{peer_pub}, Brc43Contract.Private{}), Hash.sha256(data))
    return sig

def verify_authrite.ecdsa(res: Result<&2, &2, Ecl.EcdsaLimbError, Bool>) -> Result<&2, &2, LegacyAuthError, Unit>:
  match res:
    case Done{True{}}:
      Done{Unit{}}
    case _:
      Fail{BadSignature{}}

def verify_authrite.pub(pub_res: Result<&2, &2, Common.Diagnostic, +List<U32>>, +digest: +List<U32>, der: Der.DerSignature) -> Result<&2, &2, LegacyAuthError, Unit>:
  match pub_res der:
    case Done{child_pub} Der.DerSig{r, s}:
      verify_authrite.ecdsa(Ecl.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), child_pub, False{}))
    case _ _:
      Fail{BadSignature{}}

def verify_authrite.der(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, +local_priv: +List<U32>, +peer_pub: +List<U32>, +invoice: Brc43Contract.Invoice43, +data: +List<U32>) -> Result<&2, &2, LegacyAuthError, Unit>:
  match parsed:
    case Fail{_}:
      Fail{BadSignature{}}
    case Done{der}:
      verify_authrite.pub(Brc43Contract.derive_public_key_with_target(local_priv, invoice, Brc43Contract.Explicit{peer_pub}, False{}), Hash.sha256(data), der)

def verify_authrite_signature(+local_priv: +List<U32>, +peer_pub_hex: String, +nonce_a: String, +nonce_b: String, +data: +List<U32>, +signature_hex: String) -> Result<&2, &2, LegacyAuthError, Unit>:
  do Result<&2, &2, LegacyAuthError, Unit>:
    _ : Unit <- local_priv_ok(local_priv)
    peer_pub : +List<U32> <- decode_verified_identity_key(peer_pub_hex)
    _ : +List<U32> <- decode_b64_nonce(nonce_a)
    _ : +List<U32> <- decode_b64_nonce(nonce_b)
    _ : Unit <- data_bytes_ok(data)
    sig_bytes : +List<U32> <- decode_signature_hex(signature_hex)
    invoice : Brc43Contract.Invoice43 <- authrite_invoice(nonce_a, nonce_b)
    _ : Unit <- verify_authrite.der(Der.der_parse(sig_bytes), local_priv, peer_pub, invoice, data)
    return Unit{}

def require_version(ok: Bool) -> Result<&2, &2, LegacyAuthError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{UnsupportedVersion{}}

def require_mt(ok: Bool) -> Result<&2, &2, LegacyAuthError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{UnknownMessageType{}}

def require_expected_your_nonce.eq(eq: Bool) -> Result<&2, &2, LegacyAuthError, Unit>:
  match eq:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadYourNonce{}}

def require_expected_your_nonce(expected: Maybe<&2, String>, +actual: String) -> Result<&2, &2, LegacyAuthError, Unit>:
  match expected:
    case None{}:
      Done{Unit{}}
    case Some{want}:
      require_expected_your_nonce.eq(String.eq(want, actual))

def sign_initial_response(+bob_priv: +List<U32>, +alice_pub_hex: String, +alice_nonce: String, +bob_nonce: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  do Result<&2, &2, LegacyAuthError, +List<U32>>:
    a_bytes : +List<U32> <- decode_b64_nonce(alice_nonce)
    b_bytes : +List<U32> <- decode_b64_nonce(bob_nonce)
    sig : +List<U32> <- sign_authrite_message(bob_priv, alice_pub_hex, alice_nonce, bob_nonce, legacy_initial_response_transcript(a_bytes, b_bytes))
    return sig

def verify_initial_response(+v: String, +mt: String, +bob_identity_hex: String, +bob_nonce: String, +signature_hex: String, +alice_priv: +List<U32>, +alice_nonce: String) -> Result<&2, &2, LegacyAuthError, VerifiedLegacyResponse>:
  do Result<&2, &2, LegacyAuthError, VerifiedLegacyResponse>:
    _ : Unit <- require_version(legacy_version_ok(v))
    _ : Unit <- require_mt(String.eq(mt, "initialResponse"))
    +bob_pub : +List<U32> <- decode_verified_identity_key(bob_identity_hex)
    +b_bytes : +List<U32> <- decode_b64_nonce(bob_nonce)
    +a_bytes : +List<U32> <- decode_b64_nonce(alice_nonce)
    sig_bytes : +List<U32> <- decode_signature_hex(signature_hex)
    _ : Unit <- local_priv_ok(alice_priv)
    invoice : Brc43Contract.Invoice43 <- authrite_invoice(alice_nonce, bob_nonce)
    _ : Unit <- verify_authrite.der(Der.der_parse(sig_bytes), alice_priv, bob_pub, invoice, legacy_initial_response_transcript(a_bytes, b_bytes))
    return VerifiedLegacyResponse{bob_pub, a_bytes, b_bytes}

def sign_general_message(+sender_priv: +List<U32>, +recipient_pub_hex: String, +your_nonce: String, +nonce: String, +payload_hex: String) -> Result<&2, &2, LegacyAuthError, +List<U32>>:
  do Result<&2, &2, LegacyAuthError, +List<U32>>:
    _ : +List<U32> <- decode_b64_your_nonce(your_nonce)
    _ : +List<U32> <- decode_b64_nonce(nonce)
    payload_bytes : +List<U32> <- decode_payload_hex(payload_hex)
    sig : +List<U32> <- sign_authrite_message(sender_priv, recipient_pub_hex, your_nonce, nonce, legacy_general_transcript(payload_bytes))
    return sig

def verify_general_message(+v: String, +sender_identity_hex: String, +nonce: String, +your_nonce: String, +expected_your_nonce: Maybe<&2, String>, +payload_hex: String, +signature_hex: String, +recipient_priv: +List<U32>) -> Result<&2, &2, LegacyAuthError, VerifiedLegacyGeneral>:
  do Result<&2, &2, LegacyAuthError, VerifiedLegacyGeneral>:
    _ : Unit <- require_version(legacy_version_ok(v))
    +sender_pub : +List<U32> <- decode_verified_identity_key(sender_identity_hex)
    +n_bytes : +List<U32> <- decode_b64_nonce(nonce)
    +yn_bytes : +List<U32> <- decode_b64_your_nonce(your_nonce)
    _ : Unit <- require_expected_your_nonce(expected_your_nonce, your_nonce)
    +payload_bytes : +List<U32> <- decode_payload_hex(payload_hex)
    sig_bytes : +List<U32> <- decode_signature_hex(signature_hex)
    _ : Unit <- local_priv_ok(recipient_priv)
    invoice : Brc43Contract.Invoice43 <- authrite_invoice(your_nonce, nonce)
    _ : Unit <- verify_authrite.der(Der.der_parse(sig_bytes), recipient_priv, sender_pub, invoice, legacy_general_transcript(payload_bytes))
    return VerifiedLegacyGeneral{sender_pub, n_bytes, yn_bytes, payload_bytes}

def verify_one_legacy_cert.trust(status: Cert.TrustStatus) -> Result<&2, &2, LegacyAuthError, Unit>:
  match status:
    case Cert.Trusted{}:
      Done{Unit{}}
    case Cert.Untrusted{}:
      Fail{BadCertificateList{}}
    case Cert.Revoked{}:
      Fail{BadCertificateList{}}
    case Cert.UnknownRevocation{}:
      Fail{BadCertificateList{}}
    case Cert.DisabledRevocationPolicyRequired{}:
      Fail{BadCertificateList{}}

def verify_one_legacy_cert.sig(validity: Cert.SigValidity, +cert: Cert.Certificate, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, Unit>:
  match validity:
    case Cert.SigInvalid{}:
      Fail{BadSignature{}}
    case Cert.SigValid{}:
      verify_one_legacy_cert.trust(Cert.trust_status(cert, trust))

def verify_one_legacy_cert.subject(matches: Bool, +cert: Cert.Certificate, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, Unit>:
  match matches:
    case False{}:
      Fail{BadCertificateList{}}
    case True{}:
      verify_one_legacy_cert.sig(Cert.verify_certificate_signature(cert), cert, trust)

def verify_one_legacy_cert(+sender_identity_pub: +List<U32>, +cert: Cert.Certificate, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, Unit>:
  match cert:
    case Cert.Certificate{_, _, subject, _, _, _, _, _}:
      verify_one_legacy_cert.subject(bytes_eq(subject, sender_identity_pub), cert, trust)

def verify_legacy_certificates.loop(certs: +List<Cert.Certificate>, +sender_identity_pub: +List<U32>, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, Unit>:
  match certs:
    case Nil{}:
      Done{Unit{}}
    case +c <> rest:
      do Result<&2, &2, LegacyAuthError, Unit>:
        _ : Unit <- verify_one_legacy_cert(sender_identity_pub, c, trust)
        _ : Unit <- verify_legacy_certificates.loop(rest, sender_identity_pub, trust)
        return Unit{}

def verify_legacy_certificates(+sender_identity_pub: +List<U32>, +certs: +List<Cert.Certificate>, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, Unit>:
  verify_legacy_certificates.loop(certs, sender_identity_pub, trust)

def verify_initial_response_with_certificates.certs(+vr: VerifiedLegacyResponse, +certs: +List<Cert.Certificate>, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, VerifiedLegacyResponse>:
  match vr:
    case VerifiedLegacyResponse{bob_pub, _, _}:
      do Result<&2, &2, LegacyAuthError, VerifiedLegacyResponse>:
        _ : Unit <- verify_legacy_certificates(bob_pub, certs, trust)
        return vr

def verify_initial_response_with_certificates(+v: String, +mt: String, +bob_identity_hex: String, +bob_nonce: String, +signature_hex: String, +alice_priv: +List<U32>, +alice_nonce: String, +certs: +List<Cert.Certificate>, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, VerifiedLegacyResponse>:
  do Result<&2, &2, LegacyAuthError, VerifiedLegacyResponse>:
    vr : VerifiedLegacyResponse <- verify_initial_response(v, mt, bob_identity_hex, bob_nonce, signature_hex, alice_priv, alice_nonce)
    out : VerifiedLegacyResponse <- verify_initial_response_with_certificates.certs(vr, certs, trust)
    return out

def verify_general_with_certificates.certs(+vg: VerifiedLegacyGeneral, +certs: +List<Cert.Certificate>, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, VerifiedLegacyGeneral>:
  match vg:
    case VerifiedLegacyGeneral{sender_pub, _, _, _}:
      do Result<&2, &2, LegacyAuthError, VerifiedLegacyGeneral>:
        _ : Unit <- verify_legacy_certificates(sender_pub, certs, trust)
        return vg

def verify_general_with_certificates(+v: String, +sender_identity_hex: String, +nonce: String, +your_nonce: String, +expected_your_nonce: Maybe<&2, String>, +payload_hex: String, +signature_hex: String, +recipient_priv: +List<U32>, +certs: +List<Cert.Certificate>, +trust: Cert.TrustPolicy) -> Result<&2, &2, LegacyAuthError, VerifiedLegacyGeneral>:
  do Result<&2, &2, LegacyAuthError, VerifiedLegacyGeneral>:
    vg : VerifiedLegacyGeneral <- verify_general_message(v, sender_identity_hex, nonce, your_nonce, expected_your_nonce, payload_hex, signature_hex, recipient_priv)
    out : VerifiedLegacyGeneral <- verify_general_with_certificates.certs(vg, certs, trust)
    return out
