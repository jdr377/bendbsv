import Base
import ./common.bend as Common
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/compactsize.bend as CompactSize
import ../primitives/bytes.bend as Bytes
import ../crypto/public_key.bend as Sec
import ./certificates_real.bend as CertReal

# ==============================================================================
# Identity certificate contracts (bsv-plan-cat-certificates)
# References:
#   ReferenceRepos/BRCs/peer-to-peer/0052.md  BRC-52 (Identity Certificates)
#   ReferenceRepos/BRCs/wallet/0053.md        BRC-53 (Certificate Creation and Revelation)
#   ReferenceRepos/BRCs/peer-to-peer/0063.md  BRC-63 (Genealogical Identity Protocol)
#   ReferenceRepos/BRCs/peer-to-peer/0200.md  BRC-200 (Certifier operating practices)
#   ReferenceRepos/BRCs/peer-to-peer/0201.md  BRC-201 (Social account certificate profiles)
#   ReferenceRepos/BRCs/peer-to-peer/0203.md  BRC-203 (BRC-52 VC interoperability)
#   ReferenceRepos/ts-stack/packages/sdk/src/auth/certificates/
#
# WHAT THIS MODULE IS:
#   The named, byte-exact boundary for identity certificates: core record and
#   field validation, the revocation outpoint (with the disabled sentinel),
#   the field-entry binary framing (step 8 of CertificateBinary), keyrings
#   (master/verifier) and proof-request records. It does NOT sign or verify
#   anything, does NOT decrypt keyring or field values, and does NOT judge
#   certifier trust or revocation status. Those are backend or supplied-policy
#   concerns (see planning/requirements/certificates.md).
#
# THE FIELD-ORDER RULE (BRC-52 §Field Encoding and Historical Ordering):
#   Field order is PART of the signed representation. This module keeps fields
#   in the exact list order given and never reorders them, never applies
#   Unicode normalization, case folding or locale-dependent collation. The
#   historical TypeScript serializer orders Object.keys(fields) by host-locale
#   `localeCompare`; nothing here reproduces or replaces that comparator.
#   Reordering fields produces a different preimage and fails verification.
#
# ENCODING RULES PRESERVED:
#   * type / serial are 32 bytes (Base64 in JSON; the bytes are signed as-is).
#   * subject / certifier are 33-byte compressed secp256k1 keys (shape only).
#   * revocationOutpoint text form is `<txid hex>.<vout>`; binary is 32-byte
#     txid || VarInt vout. The disabled sentinel is all-zero txid with vout 0.
#   * field names: 1..50 UTF-8 bytes, byte length NOT codepoint count
#     (Ac, U+00E9, is 2 bytes; e+U+0301, U+0065 U+0301, is 3 bytes); no
#     normalization, no folding.
#   * field values (in the preimage): UTF-8 bytes of the Base64 ciphertext
#     string, never the decoded bytes.
#   * CertificateFieldName order and value bytes are preserved exactly.
#
# NOT MODELLED HERE (see planning/requirements/certificates.md):
#   * RFC 8785 / JSON canonicalization; any JSON parse or emit; W3C VC
#     projection (BRC-203).
#   * ECDSA certificate-signature transcript: bsv-plan-certificates-real.
#   * Field encryption/keyring decryption, reveal computation: backend.
#   * Revocation chain source, certifier trust: supplied policies only.
#   * BRC-200/201 operating practices and social-type profiles: explicit
#     adapter/profile obligations, not code.
# ==============================================================================

type CertError is Data:
  BadType{}
  BadSerial{}
  BadIdentityKey{}
  BadRevocation{}
  BadFieldName{}
  BadFieldValue{}
  BadFieldCount{}
  BadField{}
  BadSignature{}
  BadEncoding{}
  BadKeyring{}
  MissingDependency{}
  UnsupportedVersion{}

# ------------------------------------------------------------------------------
# Small helpers (structural; no hidden decoding).
# ------------------------------------------------------------------------------

def list_len(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def at(+xs: +List<U32>, n: Nat) -> U32:
  match xs n:
    case Nil{} _:
      0
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      at(t, p)

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  Validated.count_at_least(n, xs) && Validated.rest_is_nil(Validated.drop_n(n, xs))

def certificate_type.gate(+bytes: +List<U32>, ok: Bool) -> Result<&2, &2, CertError, CertificateType>:
  match ok:
    case True{}:
      Done{CertificateType{bytes}}
    case False{}:
      Fail{BadType{}}

def certificate_serial.gate(+bytes: +List<U32>, ok: Bool) -> Result<&2, &2, CertError, CertificateSerial>:
  match ok:
    case True{}:
      Done{CertificateSerial{bytes}}
    case False{}:
      Fail{BadSerial{}}

def prefix_ok.pick(two: Bool, three: Bool) -> Bool:
  match two:
    case True{}:
      True{}
    case False{}:
      three

def identity_key.gate(+sec: +List<U32>, ok: Bool) -> Result<&2, &2, CertError, +List<U32>>:
  match ok:
    case True{}:
      Done{sec}
    case False{}:
      Fail{BadIdentityKey{}}

def outpoint.gate(+txid: +List<U32>, +vout: U32, ok: Bool) -> Result<&2, &2, CertError, Outpoint>:
  match ok:
    case True{}:
      Done{Outpoint{txid, vout}}
    case False{}:
      Fail{BadRevocation{}}

def is_zero_byte(+b: U32) -> Bool:
  U32.is_eq(b, 0)

def varint_u32(+x: U32) -> +List<U32>:
  +packed = CompactSize.encode(U64.U64{x, 0})
  packed

# ------------------------------------------------------------------------------
# Certificate fields: names are 1..50 UTF-8 bytes, values are the UTF-8 bytes
# of the Base64 ciphertext string (opaque here, <= 1 MiB). Field order is the
# signed order; this module never reorders.
# ------------------------------------------------------------------------------

type CertField is Data:
  CertField{name: +List<U32>, encrypted_value: +List<U32>}

def name_utf8_ok(+name: +List<U32>) -> Bool:
  Common.utf8_validate(name)

def field_name_ok.go(+name: +List<U32>, utf8_ok: Bool) -> Bool:
  match utf8_ok:
    case False{}:
      False{}
    case True{}:
      Validated.count_at_least(1n, name) && Common.exactly_n_or_less(50n, name)

def field_value_ok(+value: +List<U32>) -> Bool:
  Validated.bytes_ok(value) && Common.exactly_n_or_less(1048576n, value)

def cert_field.go(+name: +List<U32>, +value: +List<U32>, name_ok: Bool, value_ok: Bool) -> Result<&2, &2, CertError, CertField>:
  match name_ok:
    case False{}:
      Fail{BadFieldName{}}
    case True{}:
      match value_ok:
        case False{}:
          Fail{BadFieldValue{}}
        case True{}:
          Done{CertField{name, value}}

def notb(b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def list_len_nat(+xs: +List<CertField>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +h <> +t:
      list_len_nat(t, (acc + 1n : Nat))

def cert_fields.go(+fields: +List<CertField>, len_ok: Bool, bytes_ok: Bool, no_dupes: Bool) -> Result<&2, &2, CertError, +List<CertField>>:
  match len_ok:
    case False{}:
      Fail{BadFieldCount{}}
    case True{}:
      match bytes_ok:
        case False{}:
          Fail{BadField{}}
        case True{}:
          match no_dupes:
            case False{}:
              Fail{BadFieldName{}}
            case True{}:
              Done{fields}

def certificate_signature.bytes_ok(+sig: +List<U32>) -> Bool:
  Validated.bytes_ok(sig)

def certificate_signature.len_ok(+sig: +List<U32>) -> Bool:
  # SDK: MAX_CERTIFICATE_SIGNATURE_BYTES = 72 (DER-encoded ECDSA signature).
  Common.exactly_n_or_less(72n, sig) && Validated.count_at_least(1n, sig)

def certificate_signature.gate(+sig: +List<U32>, ok: Bool) -> Result<&2, &2, CertError, +List<U32>>:
  match ok:
    case True{}:
      Done{sig}
    case False{}:
      Fail{BadSignature{}}

def in_u32(+x: U32, +lo: U32, +hi: U32) -> Bool:
  U32.is_le(lo, x) && U32.is_le(x, hi)

def hex_nibble_ok(+c: Char) -> Bool:
  match c:
    case Chr{x}:
      (U32.is_le(48, x) && U32.is_le(x, 57)) || (U32.is_le(97, x) && U32.is_le(x, 102)) || (U32.is_le(65, x) && U32.is_le(x, 70))

def vout_canonical(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{48}, SNil{}}:
      True{}
    case SCon{Chr{c}, _}:
      U32.is_ge(c, 49) && U32.is_le(c, 57)

def outpoint_finish3.gate(+txb32: +List<U32>, vout: U32, ok: Bool) -> Result<&2, &2, CertError, Outpoint>:
  match ok:
    case True{}:
      Done{Outpoint{txb32, vout}}
    case False{}:
      Fail{BadRevocation{}}

def outpoint_finish3(+txb32: +List<U32>, vout: U32, ok: Bool) -> Result<&2, &2, CertError, Outpoint>:
  outpoint_finish3.gate(txb32, vout, ok && exactly(32n, txb32))

def keyring_entry.go(+name: +List<U32>, +value: +List<U32>, name_ok: Bool, value_ok: Bool) -> Result<&2, &2, CertError, KeyringEntry>:
  match name_ok:
    case False{}:
      Fail{BadFieldName{}}
    case True{}:
      match value_ok:
        case False{}:
          Fail{BadKeyring{}}
        case True{}:
          Done{KeyringEntry{name, KeyringValue{value}}}

def verifier_keyring.go2(+entries: +List<KeyringEntry>, +fields: +List<CertField>, dupes_ok: Bool, entries_ok: Bool) -> Result<&2, &2, CertError, Keyring>:
  match dupes_ok:
    case False{}:
      Fail{BadKeyring{}}
    case True{}:
      match entries_ok:
        case False{}:
          Fail{BadKeyring{}}
        case True{}:
          Done{Keyring{entries}}

def trusted_certifiers_ok.step(r: Result<&2, &2, CertError, +List<U32>>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def trust_policy.go2(+trusted_certifiers: +List<+List<U32>>, +revoked_serials: +List<+List<U32>>, t_ok: Bool, s_ok: Bool) -> Result<&2, &2, CertError, TrustPolicy>:
  match t_ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      match s_ok:
        case False{}:
          Fail{BadSerial{}}
        case True{}:
          Done{TrustPolicy{trusted_certifiers, revoked_serials}}

def proof_request.go3(+fields_to_reveal: +List<+List<U32>>, ver: Result<&2, &2, CertError, +List<U32>>) -> Result<&2, &2, CertError, ProofRequest>:
  match ver:
    case Fail{e}:
      Fail{e}
    case Done{vsec}:
      Done{ProofRequest{fields_to_reveal, vsec}}

def proof_request_fields_present.go(+fields_to_reveal: +List<+List<U32>>, ok: Bool) -> Result<&2, &2, CertError, +List<+List<U32>>>:
  match ok:
    case True{}:
      Done{fields_to_reveal}
    case False{}:
      Fail{BadFieldName{}}

def signature_verification_availability() -> PortAvailability:
  Available{}

def field_decryption_availability() -> PortAvailability:
  Available{}

def revocation_chain_source_availability() -> PortAvailability:
  Unavailable{}

def network_availability() -> PortAvailability:
  Unavailable{}

def storage_availability() -> PortAvailability:
  Unavailable{}

def ui_availability() -> PortAvailability:
  Unavailable{}

def missing_crypto() -> Result<&2, &2, CertError, Unit>:
  Fail{MissingDependency{}}

def transcript_unavailable() -> Result<&2, &2, CertError, +List<U32>>:
  Fail{MissingDependency{}}

def parse_decimal_go(+s: String, +acc: U32, ok: Bool) -> Result<&2, &2, CertError, U32>:
  match s:
    case SNil{}:
      match ok:
        case True{}:
          Done{acc}
        case False{}:
          Fail{BadRevocation{}}
    case SCon{Chr{c}, t}:
      +digit = U32.sub(c, 48)
      parse_decimal_go(t, (acc * 10 + digit : U32),
        ok && (U32.is_le(48, c) && U32.is_le(c, 57)) && (U32.is_le(acc, 429496728) || (U32.is_eq(acc, 429496729) && U32.is_le(digit, 5))))

# ------------------------------------------------------------------------------
# Keyrings (BRC-52 §Keyring Encryption). A keyring value is a BRC-2-encrypted
# field revelation key: Base64(IV(32) || ciphertext || tag(16)). The keyID
# parameters are [2, "certificate field encryption"] with keyID = field name
# (master keyring) or "<serialNumber> <fieldName>" (verifier keyring).
# Master keyring: at least one entry per certificate field.
# Verifier keyring: entries must be a SUBSET of the certificate fields.
# ------------------------------------------------------------------------------

type KeyringValue is Data:
  KeyringValue{bytes: +List<U32>}

type KeyringEntry is Data:
  KeyringEntry{name: +List<U32>, value: KeyringValue}

type Keyring is Data:
  Keyring{entries: +List<KeyringEntry>}

type TrustPolicy is Data:
  TrustPolicy{trusted_certifiers: +List<+List<U32>>, revoked_serials: +List<+List<U32>>}
  OutpointTrustPolicy{trusted_certifiers: +List<+List<U32>>, revocation: CertReal.RevocationView}

def keyring_value_ok(+bytes: +List<U32>) -> Bool:
  # IV(32) || ciphertext (>= 0) || tag(16) => at least 48 bytes.
  Validated.bytes_ok(bytes) && Validated.count_at_least(48n, bytes)

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes32(+xs: +List<U32>) -> Bool:
  Validated.bytes_ok(xs) && exactly(32n, xs)

# ------------------------------------------------------------------------------
# Certificate type and serial (32 bytes each; Base64 in JSON).
# ------------------------------------------------------------------------------

type CertificateType is Data:
  CertificateType{bytes: +List<U32>}

type CertificateSerial is Data:
  CertificateSerial{bytes: +List<U32>}

def prefix_ok(+p: U32) -> Bool:
  prefix_ok.pick(U32.is_eq(p, 2), U32.is_eq(p, 3))

def all_zero_go(+txid: +List<U32>, ok: Bool) -> Bool:
  match txid:
    case Nil{}:
      ok
    case +h <> +t:
      all_zero_go(t, ok && is_zero_byte(h))

def field_entry.go(+name: +List<U32>, +value: +List<U32>, name_ok: Bool, value_ok: Bool) -> Result<&2, &2, CertError, +List<U32>>:
  match name_ok:
    case False{}:
      Fail{BadFieldName{}}
    case True{}:
      match value_ok:
        case False{}:
          Fail{BadFieldValue{}}
        case True{}:
          Done{List.append(&2, U32, List.append(&2, U32,
            List.append(&2, U32, varint_u32(U32.from_nat(list_len(name))), name),
            varint_u32(U32.from_nat(list_len(value)))), value)}

def field_name_ok(+name: +List<U32>) -> Bool:
  field_name_ok.go(name, name_utf8_ok(name))

def fields_len_ok(+fields: +List<CertField>) -> Bool:
  # SDK: MAX_CERTIFICATE_FIELDS = 100_000.
  Nat.is_le(list_len_nat(fields, 0n), 100000n)

def certificate_signature(+sig: +List<U32>) -> Result<&2, &2, CertError, +List<U32>>:
  certificate_signature.gate(sig, certificate_signature.bytes_ok(sig) && certificate_signature.len_ok(sig))

def txid_hex_go(+s: String, n: U32, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      U32.is_eq(n, 64) && ok
    case SCon{c, t}:
      txid_hex_go(t, (n + 1 : U32), ok && hex_nibble_ok(c))

def outpoint_finish2(txb: Maybe<&1, List<&1, U32>>, vout: U32, ok: Bool) -> Result<&2, &2, CertError, Outpoint>:
  match txb:
    case Some{txb32}:
      outpoint_finish3(Common.byte_list_copy(txb32), vout, ok)
    case None{}:
      Fail{BadRevocation{}}

def parse_decimal(+s: String) -> Result<&2, &2, CertError, U32>:
  parse_decimal_go(s, 0, True{})

def contains_entry_name.go(+entries: +List<KeyringEntry>, +name: +List<U32>, found: Bool) -> Bool:
  match entries:
    case Nil{}:
      found
    case KeyringEntry{fname, value} <> rest:
      contains_entry_name.go(rest, name, found || bytes_eq(fname, name))

def contains_name.go(+fields: +List<CertField>, +name: +List<U32>, found: Bool) -> Bool:
  match fields:
    case Nil{}:
      found
    case CertField{fname, encrypted_value} <> rest:
      contains_name.go(rest, name, found || bytes_eq(fname, name))

def contains_bytes.go(+haystack: +List<+List<U32>>, +needle: +List<U32>, found: Bool) -> Bool:
  match haystack:
    case Nil{}:
      found
    case +h <> t:
      contains_bytes.go(t, needle, found || bytes_eq(h, needle))

def certificate_type(+bytes: +List<U32>) -> Result<&2, &2, CertError, CertificateType>:
  certificate_type.gate(bytes, bytes32(bytes))

def outpoint(+txid: +List<U32>, +vout: U32) -> Result<&2, &2, CertError, Outpoint>:
  outpoint.gate(txid, vout, bytes32(txid))

def revoked_serials_ok.go(+serials: +List<+List<U32>>, ok: Bool) -> Bool:
  match serials:
    case Nil{}:
      ok
    case +h <> +t:
      revoked_serials_ok.go(t, ok && bytes32(h))

def certificate_serial(+bytes: +List<U32>) -> Result<&2, &2, CertError, CertificateSerial>:
  certificate_serial.gate(bytes, bytes32(bytes))

# ------------------------------------------------------------------------------
# Identity keys (subject / certifier): 33-byte compressed shape only.
# Curve-membership validation is a crypto-backend duty, never this module's.
# ------------------------------------------------------------------------------

def all_zero(+txid: +List<U32>) -> Bool:
  all_zero_go(txid, True{})

def field_entry(+name: +List<U32>, +value: +List<U32>) -> Result<&2, &2, CertError, +List<U32>>:
  field_entry.go(name, value, field_name_ok(name), field_value_ok(value))

# ------------------------------------------------------------------------------
# Core certificate record. Field order is the signed order; this module never
# reorders fields and never applies Unicode normalization or case folding.
# ------------------------------------------------------------------------------

type Certificate is Data:
  Certificate{
    type_id: +List<U32>,
    serial: +List<U32>,
    subject: +List<U32>,
    certifier: +List<U32>,
    revocation_txid: +List<U32>,
    revocation_vout: U32,
    fields: +List<CertField>,
    signature: +List<U32>
  }

def cert_field(+name: +List<U32>, +value: +List<U32>) -> Result<&2, &2, CertError, CertField>:
  cert_field.go(name, value, field_name_ok(name), field_value_ok(value))

def keyring_entry(+name: +List<U32>, +value: +List<U32>) -> Result<&2, &2, CertError, KeyringEntry>:
  keyring_entry.go(name, value, field_name_ok(name), keyring_value_ok(value))

def field_entry_ok(+f: CertField) -> Bool:
  match f:
    case CertField{fname, encrypted_value}:
      field_name_ok(fname) && field_value_ok(encrypted_value)

def requested_names_ok.go(+names: +List<+List<U32>>, ok: Bool) -> Bool:
  match names:
    case Nil{}:
      ok
    case +h <> +t:
      requested_names_ok.go(t, ok && field_name_ok(h))

def txid_bytes_ok(+s: String) -> Bool:
  txid_hex_go(s, 0, True{})

def outpoint_vout(+s: String, +txid: String, +vout_str: String, +vout: U32, ok: Bool) -> Result<&2, &2, CertError, Outpoint>:
  match s:
    case SNil{}:
      outpoint_finish2(Bytes.from_hex(txid), vout, vout_canonical(vout_str) && ok)
    case SCon{Chr{c}, t}:
      +digit = U32.sub(c, 48)
      outpoint_vout(t, txid, vout_str ++ SCon{Chr{c}, SNil{}}, (vout * 10 + digit : U32),
        ok && (U32.is_le(48, c) && U32.is_le(c, 57)) && (U32.is_le(vout, 429496728) || (U32.is_eq(vout, 429496729) && U32.is_le(digit, 5))))

def contains_entry_name(+entries: +List<KeyringEntry>, +name: +List<U32>) -> Bool:
  contains_entry_name.go(entries, name, False{})

def contains_name(+fields: +List<CertField>, +name: +List<U32>) -> Bool:
  contains_name.go(fields, name, False{})

def contains_bytes(+haystack: +List<+List<U32>>, +needle: +List<U32>) -> Bool:
  contains_bytes.go(haystack, needle, False{})

# ------------------------------------------------------------------------------
# Proof request records (BRC-53 Certificate Proof Request, boundary only).
# A request names field names to reveal and the verifier's identity key.
# Validation covers shape and required-field presence ONLY. Verification and
# revelation are executed behind the crypto backend; nothing here decrypts
# or reveals anything.
# ------------------------------------------------------------------------------

type ProofRequest is Data:
  ProofRequest{fields_to_reveal: +List<+List<U32>>, verifier: +List<U32>}

def identity_key(+sec: +List<U32>) -> Result<&2, &2, CertError, +List<U32>>:
  +shape = Validated.bytes_ok(sec) && exactly(33n, sec)
  +ok = shape && prefix_ok(at(sec, 0n))
  identity_key.gate(sec, ok)

# ------------------------------------------------------------------------------
# Revocation outpoint: 32-byte txid + VarInt vout; disabled sentinel is the
# all-zero txid with vout 0. Text form is `<txid hex>.<vout>`.
# ------------------------------------------------------------------------------

type Outpoint is Data:
  Outpoint{txid: +List<U32>, vout: U32}

def certificate_core.g_signature(+type_id: +List<U32>, +serial: +List<U32>, +ssec: +List<U32>, +csec: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fs: +List<CertField>, +signature: +List<U32>, s: Result<&2, &2, CertError, +List<U32>>) -> Result<&2, &2, CertError, Certificate>:
  match s:
    case Fail{e}:
      Fail{e}
    case Done{sig}:
      Done{Certificate{type_id, serial, ssec, csec, txid, revocation_vout, fs, sig}}

# ------------------------------------------------------------------------------
# Revocation outpoint text form: `<txid hex>.<vout>` (BRC-52 JSON encoding).
# txid is exactly 32 bytes hex; vout is decimal without leading zeros and at
# most 4294967295. The disabled sentinel is all-zero txid with vout 0.
# ------------------------------------------------------------------------------

def revoked_serials_ok(+serials: +List<+List<U32>>) -> Bool:
  revoked_serials_ok.go(serials, True{})

def revocation_is_disabled.go(o: Outpoint) -> Bool:
  match o:
    case Outpoint{txid, vout}:
      all_zero(txid) && is_zero_byte(vout)

def fields_bytes_ok.go(+fields: +List<CertField>, ok: Bool) -> Bool:
  match fields:
    case Nil{}:
      ok
    case CertField{fname, encrypted_value} <> rest:
      fields_bytes_ok.go(rest, ok && field_entry_ok(CertField{fname, encrypted_value}))

def requested_names_ok(+names: +List<+List<U32>>) -> Bool:
  requested_names_ok.go(names, True{})

def outpoint_txid(+s: String, +txid: String, ok: Bool) -> Result<&2, &2, CertError, Outpoint>:
  match s:
    case SNil{}:
      Fail{BadRevocation{}}
    case SCon{Chr{c}, t}:
      match c:
        case 46:
          outpoint_vout(t, txid, SNil{}, 0, ok && txid_bytes_ok(txid))
        case _:
          outpoint_txid(t, txid ++ SCon{Chr{c}, SNil{}}, ok && hex_nibble_ok(Chr{c}))

def keyring_dupes_ok.go(+entries: +List<KeyringEntry>, ok: Bool) -> Bool:
  match entries:
    case Nil{}:
      ok
    case KeyringEntry{name, value} <> rest:
      keyring_dupes_ok.go(rest, ok && notb(contains_entry_name(rest, name)))

def master_keyring_covers.go(+fields: +List<CertField>, +entries: +List<KeyringEntry>, ok: Bool) -> Bool:
  match fields:
    case Nil{}:
      ok
    case CertField{fname, encrypted_value} <> rest:
      master_keyring_covers.go(rest, entries, ok && contains_entry_name(entries, fname))

def requested_present_go(+fields: +List<CertField>, +names: +List<+List<U32>>, ok: Bool) -> Bool:
  match names:
    case Nil{}:
      ok
    case +h <> +t:
      requested_present_go(fields, t, ok && contains_name(fields, h))

# ------------------------------------------------------------------------------
# Explicit ports with typed unavailable results.
# ------------------------------------------------------------------------------

type PortAvailability is Data:
  Available{}
  Unavailable{}

def fields_no_dupes.go(+fields: +List<CertField>, ok: Bool) -> Bool:
  match fields:
    case Nil{}:
      ok
    case CertField{fname, encrypted_value} <> rest:
      fields_no_dupes.go(rest, ok && notb(contains_name(rest, fname)))

def keyring_entries_ok.go(+entries: +List<KeyringEntry>, +fields: +List<CertField>, ok: Bool) -> Bool:
  match entries:
    case Nil{}:
      ok
    case KeyringEntry{name, value} <> rest:
      keyring_entries_ok.go(rest, fields, ok && contains_name(fields, name))

def requested_dupes_ok.go(+names: +List<+List<U32>>, ok: Bool) -> Bool:
  match names:
    case Nil{}:
      ok
    case +h <> +t:
      requested_dupes_ok.go(t, ok && notb(contains_bytes(t, h)))

def is_trusted_certifier(+certifier: +List<U32>, +policy: TrustPolicy) -> Bool:
  match policy:
    case TrustPolicy{trusted_certifiers, revoked_serials}:
      contains_bytes(trusted_certifiers, certifier)
    case OutpointTrustPolicy{trusted_certifiers, _}:
      contains_bytes(trusted_certifiers, certifier)

# Legacy list membership for serial-only records. Certificate acceptance calls
# the signed-outpoint decision in certificates_real.bend.
def is_revoked(+serial: +List<U32>, +policy: TrustPolicy) -> Bool:
  match policy:
    case TrustPolicy{trusted_certifiers, revoked_serials}:
      contains_bytes(revoked_serials, serial)
    case OutpointTrustPolicy{_, _}:
      False{}

def trusted_certifiers_ok.go(+certifiers: +List<+List<U32>>, ok: Bool) -> Bool:
  match certifiers:
    case Nil{}:
      ok
    case +h <> +t:
      trusted_certifiers_ok.go(t, ok && trusted_certifiers_ok.step(identity_key(h)))

def proof_request.go2(+fields_to_reveal: +List<+List<U32>>, +verifier: +List<U32>, names_ok: Bool, dupes_ok: Bool) -> Result<&2, &2, CertError, ProofRequest>:
  match names_ok:
    case False{}:
      Fail{BadFieldName{}}
    case True{}:
      match dupes_ok:
        case False{}:
          Fail{BadFieldName{}}
        case True{}:
          proof_request.go3(fields_to_reveal, identity_key(verifier))

def certificate_core.g_fields(+type_id: +List<U32>, +serial: +List<U32>, +ssec: +List<U32>, +csec: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fields: +List<CertField>, +signature: +List<U32>, f: Result<&2, &2, CertError, +List<CertField>>) -> Result<&2, &2, CertError, Certificate>:
  match f:
    case Fail{e}:
      Fail{e}
    case Done{fs}:
      certificate_core.g_signature(type_id, serial, ssec, csec, txid, revocation_vout, fs, signature, certificate_signature(signature))

def revocation_is_disabled(+o: Outpoint) -> Bool:
  revocation_is_disabled.go(o)

# VarInt for values < 2^32 that appear in outpoints and field framings.

def fields_bytes_ok(+fields: +List<CertField>) -> Bool:
  fields_bytes_ok.go(fields, True{})

def outpoint_from_text(+s: String) -> Result<&2, &2, CertError, Outpoint>:
  outpoint_txid(s, SNil{}, True{})

def keyring_dupes_ok(+entries: +List<KeyringEntry>) -> Bool:
  keyring_dupes_ok.go(entries, True{})

def master_keyring_covers(+fields: +List<CertField>, +entries: +List<KeyringEntry>) -> Bool:
  master_keyring_covers.go(fields, entries, True{})

# ------------------------------------------------------------------------------
# Trust and revocation inputs are SUPPLIED POLICY RECORDS, never inferred from
# the certificate signature. A certifier may be signature-valid and still be
# untrusted; a revoked serial invalidates regardless of signature validity.
# These records model exactly the supplied data; the checks here only validate
# shape. Anything richer is policy/chain-source and stays an adapter duty.
# ------------------------------------------------------------------------------

def proof_request_fields_present(+fields: +List<CertField>, +request: ProofRequest) -> Result<&2, &2, CertError, +List<+List<U32>>>:
  match request:
    case ProofRequest{fields_to_reveal, verifier}:
      proof_request_fields_present.go(fields_to_reveal, requested_present_go(fields, fields_to_reveal, True{}))

def fields_no_dupes(+fields: +List<CertField>) -> Bool:
  fields_no_dupes.go(fields, True{})

def keyring_entries_ok(+entries: +List<KeyringEntry>, +fields: +List<CertField>) -> Bool:
  keyring_entries_ok.go(entries, fields, True{})

def requested_dupes_ok(+names: +List<+List<U32>>) -> Bool:
  requested_dupes_ok.go(names, True{})

def trusted_certifiers_ok(+certifiers: +List<+List<U32>>) -> Bool:
  trusted_certifiers_ok.go(certifiers, True{})

def cert_fields(+fields: +List<CertField>) -> Result<&2, &2, CertError, +List<CertField>>:
  cert_fields.go(fields, fields_len_ok(fields), fields_bytes_ok(fields), fields_no_dupes(fields))

# ------------------------------------------------------------------------------
# Field-entry binary framing: VarInt(name length) || name ||
# VarInt(value length) || value. These are the exact signed bytes for one
# field (step 8 of CertificateBinary). The value is the Base64 string bytes.
# ------------------------------------------------------------------------------

def verifier_keyring.go(+entries: +List<KeyringEntry>, +fields: +List<CertField>, dupes_ok: Bool) -> Result<&2, &2, CertError, Keyring>:
  verifier_keyring.go2(entries, fields, dupes_ok, keyring_entries_ok(entries, fields))

def proof_request(+fields_to_reveal: +List<+List<U32>>, +verifier: +List<U32>) -> Result<&2, &2, CertError, ProofRequest>:
  proof_request.go2(fields_to_reveal, verifier, requested_names_ok(fields_to_reveal), requested_dupes_ok(fields_to_reveal))

def trust_policy(+trusted_certifiers: +List<+List<U32>>, +revoked_serials: +List<+List<U32>>) -> Result<&2, &2, CertError, TrustPolicy>:
  trust_policy.go2(trusted_certifiers, revoked_serials, trusted_certifiers_ok(trusted_certifiers), revoked_serials_ok(revoked_serials))

def certificate_core.g_outpoint(+type_id: +List<U32>, +serial: +List<U32>, +ssec: +List<U32>, +csec: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fields: +List<CertField>, +signature: +List<U32>, o: Result<&2, &2, CertError, Outpoint>) -> Result<&2, &2, CertError, Certificate>:
  match o:
    case Fail{e}:
      Fail{e}
    case Done{oo}:
      certificate_core.g_fields(type_id, serial, ssec, csec, txid, revocation_vout, fields, signature, cert_fields(fields))

def verifier_keyring(+entries: +List<KeyringEntry>, +fields: +List<CertField>) -> Result<&2, &2, CertError, Keyring>:
  verifier_keyring.go(entries, fields, keyring_dupes_ok(entries))

def certificate_core.g_certifier(+type_id: +List<U32>, +serial: +List<U32>, +ssec: +List<U32>, +certifier: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fields: +List<CertField>, +signature: +List<U32>, cert: Result<&2, &2, CertError, +List<U32>>) -> Result<&2, &2, CertError, Certificate>:
  match cert:
    case Fail{e}:
      Fail{e}
    case Done{csec}:
      certificate_core.g_outpoint(type_id, serial, ssec, csec, txid, revocation_vout, fields, signature, outpoint(txid, revocation_vout))

def certificate_core.g_subject(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fields: +List<CertField>, +signature: +List<U32>, sub: Result<&2, &2, CertError, +List<U32>>) -> Result<&2, &2, CertError, Certificate>:
  match sub:
    case Fail{e}:
      Fail{e}
    case Done{ssec}:
      certificate_core.g_certifier(type_id, serial, ssec, certifier, txid, revocation_vout, fields, signature, identity_key(certifier))

def certificate_core.g_serial(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fields: +List<CertField>, +signature: +List<U32>, serial_ok: Bool) -> Result<&2, &2, CertError, Certificate>:
  match serial_ok:
    case False{}:
      Fail{BadSerial{}}
    case True{}:
      certificate_core.g_subject(type_id, serial, subject, certifier, txid, revocation_vout, fields, signature, identity_key(subject))

def certificate_core.g_type(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fields: +List<CertField>, +signature: +List<U32>, type_ok: Bool) -> Result<&2, &2, CertError, Certificate>:
  match type_ok:
    case False{}:
      Fail{BadType{}}
    case True{}:
      certificate_core.g_serial(type_id, serial, subject, certifier, txid, revocation_vout, fields, signature, bytes32(serial))

def certificate_core(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>, +txid: +List<U32>, +revocation_vout: U32, +fields: +List<CertField>, +signature: +List<U32>) -> Result<&2, &2, CertError, Certificate>:
  certificate_core.g_type(type_id, serial, subject, certifier, txid, revocation_vout, fields, signature, bytes32(type_id))

# ==============================================================================
# Verified BRC-52 / BRC-53 cryptography, on-curve keys, codec & field reveal
# ==============================================================================

def verify_identity_key_on_curve.curve(res: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +sec: +List<U32>) -> Result<&2, &2, CertError, +List<U32>>:
  match res:
    case Done{_}:
      Done{sec}
    case Fail{_}:
      Fail{BadIdentityKey{}}

def verify_identity_key_on_curve.shape(res: Result<&2, &2, CertError, +List<U32>>) -> Result<&2, &2, CertError, +List<U32>>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{+sec}:
      verify_identity_key_on_curve.curve(Sec.decode_sec_pubkey(sec), sec)

def verify_identity_key_on_curve(+sec: +List<U32>) -> Result<&2, &2, CertError, +List<U32>>:
  verify_identity_key_on_curve.shape(identity_key(sec))

def to_real_fields.go(fields: +List<CertField>, rev: +List<CertReal.CertField>) -> +List<CertReal.CertField>:
  match fields:
    case Nil{}:
      List.reverse(&2, CertReal.CertField, rev)
    case CertField{n, v} <> rest:
      to_real_fields.go(rest, Con{CertReal.CertField{n, v}, rev})

def from_real_fields.go(fields: +List<CertReal.CertField>, rev: +List<CertField>) -> +List<CertField>:
  match fields:
    case Nil{}:
      List.reverse(&2, CertField, rev)
    case CertReal.CertField{n, v} <> rest:
      from_real_fields.go(rest, Con{CertField{n, v}, rev})

def to_real_certificate(cert: Certificate) -> CertReal.Certificate:
  match cert:
    case Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
      CertReal.Certificate{type_id, serial, subject, certifier, txid, vout, to_real_fields.go(fields, Nil{}), signature}

def from_real_certificate(cert: CertReal.Certificate) -> Certificate:
  match cert:
    case CertReal.Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
      Certificate{type_id, serial, subject, certifier, txid, vout, from_real_fields.go(fields, Nil{}), signature}

def to_real_trust_policy(policy: TrustPolicy) -> CertReal.TrustPolicy:
  match policy:
    case TrustPolicy{trusted, revoked}:
      CertReal.TrustPolicy{trusted, revoked}
    case OutpointTrustPolicy{trusted, view}:
      CertReal.OutpointTrustPolicy{trusted, view}

def verify_certificate_signature.res(v: CertReal.SigValidity) -> Result<&2, &2, CertError, Unit>:
  match v:
    case CertReal.SigValid{}:
      Done{Unit{}}
    case CertReal.SigInvalid{}:
      Fail{BadSignature{}}

def verify_certificate_signature(+cert: Certificate) -> Result<&2, &2, CertError, Unit>:
  verify_certificate_signature.res(CertReal.verify_certificate_signature(to_real_certificate(cert)))

def verify_certificate_trusted.status(st: CertReal.TrustStatus) -> Result<&2, &2, CertError, Unit>:
  match st:
    case CertReal.Trusted{}:
      Done{Unit{}}
    case CertReal.Untrusted{}:
      Fail{BadIdentityKey{}}
    case CertReal.Revoked{}:
      Fail{BadRevocation{}}
    case CertReal.UnknownRevocation{}:
      Fail{MissingDependency{}}
    case CertReal.DisabledRevocationPolicyRequired{}:
      Fail{MissingDependency{}}

def verify_certificate_with_policy(+cert: Certificate, +policy: TrustPolicy) -> Result<&2, &2, CertError, CertReal.TrustStatus>:
  do Result<&2, &2, CertError, CertReal.TrustStatus>:
    _ : Unit <- verify_certificate_signature(cert)
    return CertReal.trust_status(to_real_certificate(cert), to_real_trust_policy(policy))

def verify_certificate_trusted(+cert: Certificate, +policy: TrustPolicy) -> Result<&2, &2, CertError, Unit>:
  do Result<&2, &2, CertError, Unit>:
    st : CertReal.TrustStatus <- verify_certificate_with_policy(cert, policy)
    _ : Unit <- verify_certificate_trusted.status(st)
    return Unit{}

def map_reveal_error(e: CertReal.RevealError) -> CertError:
  match e:
    case CertReal.FieldNotFound{}:
      BadFieldName{}
    case CertReal.NotAuthorized{}:
      BadKeyring{}
    case CertReal.DecryptionFailed{}:
      BadSignature{}
    case CertReal.MissingDependency{}:
      MissingDependency{}
    case CertReal.InvalidCertificate{}:
      BadEncoding{}
    case CertReal.InvalidField{}:
      BadField{}
    case CertReal.ResourceLimit{}:
      BadFieldCount{}

def reveal_certificate_field.res(r: Result<&2, &2, CertReal.RevealError, CertReal.RevealedField>) -> Result<&2, &2, CertError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{map_reveal_error(e)}
    case Done{CertReal.RevealedField{_, pt}}:
      Done{pt}

def reveal_certificate_field(+cert: Certificate, +field_name: +List<U32>, authorized: Bool, +keyring_b64_bytes: +List<U32>, +counterparty_sec: +List<U32>, +decrypter_priv: +List<U32>, verifier_kind: Bool) -> Result<&2, &2, CertError, +List<U32>>:
  reveal_certificate_field.res(CertReal.reveal_field_decrypted(to_real_certificate(cert), field_name, authorized, keyring_b64_bytes, counterparty_sec, decrypter_priv, verifier_kind))

def verify_proof_request.fields(+cert: Certificate, +req: ProofRequest) -> Result<&2, &2, CertError, +List<+List<U32>>>:
  match cert req:
    case Certificate{_, _, _, _, _, _, fields, _} ProofRequest{_, verifier}:
      do Result<&2, &2, CertError, +List<+List<U32>>>:
        _ : +List<U32> <- verify_identity_key_on_curve(verifier)
        out : +List<+List<U32>> <- proof_request_fields_present(fields, req)
        return out

def verify_proof_request(+cert: Certificate, +req: ProofRequest) -> Result<&2, &2, CertError, +List<+List<U32>>>:
  do Result<&2, &2, CertError, +List<+List<U32>>>:
    _ : Unit <- verify_certificate_signature(cert)
    out : +List<+List<U32>> <- verify_proof_request.fields(cert, req)
    return out

def encode_certificate_binary.res(r: Result<&2, &2, CertReal.RevealError, +List<U32>>) -> Result<&2, &2, CertError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{map_reveal_error(e)}
    case Done{wire}:
      Done{wire}

def encode_certificate_binary(+cert: Certificate) -> Result<&2, &2, CertError, +List<U32>>:
  encode_certificate_binary.res(CertReal.serialize_certificate_binary(to_real_certificate(cert)))

def decode_certificate_binary.res(r: Result<&2, &2, CertReal.RevealError, CertReal.Certificate>) -> Result<&2, &2, CertError, Certificate>:
  match r:
    case Fail{e}:
      Fail{map_reveal_error(e)}
    case Done{c}:
      Done{from_real_certificate(c)}

def decode_certificate_binary(+wire: +List<U32>) -> Result<&2, &2, CertError, Certificate>:
  decode_certificate_binary.res(CertReal.parse_certificate_binary(wire))
