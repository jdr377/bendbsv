import Base
import ../primitives/hash.bend as Hash
import ../primitives/bytes.bend as Bytes
import ../primitives/cursor.bend as Cursor
import ../primitives/validated.bend as Validated
import ../primitives/u64.bend as U64
import ../primitives/compactsize.bend as CompactSize
import ./common.bend as Common
import ../crypto/brc42_limb.bend as Brc42Limb
import ../crypto/brc43_contract.bend as Brc43Contract
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/der.bend as Der
import ../crypto/aes_gcm.bend as Aes
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/secp256k1_limb.bend as SecpLimb
import ../crypto/inverse256.bend as Inverse

# ==============================================================================
# BRC-52/53 certificate transcript and selective revelation (bsv-plan-certificates-real)
# References: ReferenceRepos/BRCs/peer-to-peer/0052.md and wallet/0053.md.
#
# SCOPE: the certificate record model plus the named boundaries. Certifier
# trust and revocation are explicit supplied policies and are never inferred
# from signature validity. User authorization is a supplied policy and cannot
# substitute for the cryptographic check. The crypto backends for the
# signature and field-decryption paths ARE wired below (SHA-256 over the
# CertificateBinary(false) preimage; BRC-100 anyone-counterparty signature
# derivation; BRC-2-style field/keyring decryption). Signature validity is
# established from the certificate bytes at the reveal boundary.
# ==============================================================================

type CertField is Data:
  CertField{name: +List<U32>, encrypted_value: +List<U32>}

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

# The host authenticates one current chain view before providing observations.
# txid uses the exact byte order of the signed certificate's txid field.
type RevocationOutpointState is Data:
  OutpointSpent{}
  OutpointUnspent{}
  OutpointUnknown{}

type RevocationObservation is Data:
  RevocationObservation{txid: +List<U32>, vout: U32, state: RevocationOutpointState}

type RevocationView is Data:
  RevocationView{observations: +List<RevocationObservation>, allow_disabled_types: +List<+List<U32>>}

type TrustPolicy is Data:
  TrustPolicy{trusted_certifiers: +List<+List<U32>>, revoked_serials: +List<+List<U32>>}
  OutpointTrustPolicy{trusted_certifiers: +List<+List<U32>>, revocation: RevocationView}

type SigValidity is Data:
  SigValid{}
  SigInvalid{}

type TrustStatus is Data:
  Trusted{}
  Untrusted{}
  Revoked{}
  UnknownRevocation{}
  DisabledRevocationPolicyRequired{}

type RevealError is Data:
  FieldNotFound{}
  NotAuthorized{}
  DecryptionFailed{}
  MissingDependency{}
  InvalidCertificate{}
  InvalidField{}
  ResourceLimit{}

type RevealedField is Data:
  RevealedField{name: +List<U32>, plaintext: +List<U32>}

# ------------------------------------------------------------------------------
# Byte equality (structural, no hidden decoding).
# ------------------------------------------------------------------------------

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

def bytes_eq(a: +List<U32>, b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def contains.go(+haystack: +List<+List<U32>>, +needle: +List<U32>, found: Bool) -> Bool:
  match haystack:
    case Nil{}:
      found
    case +h <> t:
      contains.go(t, needle, found || bytes_eq(h, needle))

def contains(haystack: +List<+List<U32>>, +needle: +List<U32>) -> Bool:
  contains.go(haystack, needle, False{})

# ------------------------------------------------------------------------------
# Trust / revocation are explicit policy results, never derived from signature.
# ------------------------------------------------------------------------------

def disabled_revocation_outpoint(txid: +List<U32>, vout: U32) -> Bool:
  U32.is_eq(vout, 0) && bytes_eq(txid, List.replicate(U32, 32n, 0))

def revocation_outpoint_status.observed(matches: Bool, status: RevocationOutpointState, previous: RevocationOutpointState) -> RevocationOutpointState:
  match matches status previous:
    case True{} OutpointSpent{} _:
      OutpointSpent{}
    case True{} OutpointUnspent{} OutpointUnknown{}:
      OutpointUnspent{}
    case _ _ prior:
      prior

def revocation_outpoint_status.go(+txid: +List<U32>, +vout: U32, observations: +List<RevocationObservation>, status: RevocationOutpointState) -> RevocationOutpointState:
  match observations:
    case Nil{}:
      status
    case RevocationObservation{observed_txid, observed_vout, observed_state} <> tail:
      +matches = U32.is_eq(vout, observed_vout) && bytes_eq(txid, observed_txid)
      revocation_outpoint_status.go(txid, vout, tail, revocation_outpoint_status.observed(matches, observed_state, status))

def revocation_outpoint_status(txid: +List<U32>, vout: U32, observations: +List<RevocationObservation>) -> RevocationOutpointState:
  revocation_outpoint_status.go(txid, vout, observations, OutpointUnknown{})

def revocation_status.outpoint(status: RevocationOutpointState) -> TrustStatus:
  match status:
    case OutpointSpent{}:
      Revoked{}
    case OutpointUnspent{}:
      Trusted{}
    case OutpointUnknown{}:
      UnknownRevocation{}

def revocation_status(disabled: Bool, type_id: +List<U32>, txid: +List<U32>, vout: U32, view: RevocationView) -> TrustStatus:
  match disabled view:
    case True{} RevocationView{_, allowed_types}:
      Bool.pick(TrustStatus, contains(allowed_types, type_id), Trusted{}, DisabledRevocationPolicyRequired{})
    case False{} RevocationView{observations, _}:
      revocation_status.outpoint(revocation_outpoint_status(txid, vout, observations))

def trust_status.issuer(status: TrustStatus, authorized: Bool) -> TrustStatus:
  match status authorized:
    case Revoked{} _:
      Revoked{}
    case _ False{}:
      Untrusted{}
    case accepted True{}:
      accepted

def trust_status(cert: Certificate, policy: TrustPolicy) -> TrustStatus:
  match cert:
    case Certificate{type_id, _, _, certifier, +txid, +vout, _, _}:
      match policy:
        # A serial-only policy carries no authenticated outpoint or type evidence.
        case TrustPolicy{trusted, _}:
          trust_status.issuer(revocation_status(disabled_revocation_outpoint(txid, vout), type_id, txid, vout, RevocationView{Nil{}, Nil{}}), contains(trusted, certifier))
        case OutpointTrustPolicy{trusted, view}:
          trust_status.issuer(revocation_status(disabled_revocation_outpoint(txid, vout), type_id, txid, vout, view), contains(trusted, certifier))

# ==============================================================================
# Real backend wiring (bsv-plan-certificates-real).
#
# CERTIFICATE BINARY (BRC-52 Ã‚Â§Certificate Binary Format; the signed preimage
# is the exact unsigned prefix, includeSignature = false):
#   type(32) || serial(32) || subject(33) || certifier(33) || revocationTxid(32)
#   || VarInt(vout) || VarInt(fieldCount)
#   || each field: VarInt(nameLen) || nameUtf8 || VarInt(valueLen) || valueUtf8
# name/value lengths count UTF-8 BYTES; the field order is the signed order,
# preserved verbatim (never reordered, normalized or folded).
#
# CERTIFICATE SIGNATURE (BRC-52 Ã‚Â§Signature Creation and Verification):
#   protocolID = [2, "certificate signature"]
#   keyID      = "<b64(type)> <b64(serial)>" (Base64 strings, one U+0020 space)
#   counterparty = anyone (publicly verifiable; ts-sdk omits counterparty and
#                    defaults to anyone, PrivateKey(1))
#   data       = SHA-256(preimage)
# Invoice = "2-certificate signature-" ++ UTF-8(keyID) (BRC-43 semantics; the
# keyID is already an ASCII string, used as-is - exactly the SDK's
# computeInvoiceNumber(`${securityLevel}-${protocolName}-${keyID}`)).
#
# FIELD / KEYRING DECRYPTION (BRC-52 Ã‚Â§Field Encryption / Ã‚Â§Keyring Encryption;
# BRC-2 semantics via ProtoWallet.deriveSymmetricKey):
#   field value   = base64(IV(32) || AES-256-GCM_K_f(utf8(field plaintext)) || tag(16))
#   keyring value = base64(IV(32) || AES-256-GCM_SymKey(K_f)                 || tag(16))
#   protocolID    = [2, "certificate field encryption"]
#   keyID         = <fieldName>                     (master keyring)
#                 = "<b64(serial)> <fieldName>"     (verifier keyring)
#   invoice       = "2-certificate field encryption-" ++ keyID
#   SymKey        = x(ECDH(childPriv, childPub))    (BRC-42 children over the
#                   invoice; identical construction to the BRC-78 path)
# K_f handed to the field layer is the raw 32-byte revelation key. Both the
# keyring value and the field value are decoded from the stored Base64-text
# bytes with the strict base64 in Common before any AES-GCM open. A bad tag, a
# truncated/undecodable value, or a failed child derivation all fail closed -
# plaintext is NEVER produced on those paths (DecryptionFailed{}, or
# MissingDependency{} when a backend derivation itself fails).
# Authorization (the caller's grant decision) and certifier trust/revocation
# remain supplied policies; they gate but never replace this cryptography.
# ==============================================================================

def take_n.go(n: Nat, xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      acc
    case _ Nil{}:
      acc
    case 1n+p +h <> t:
      take_n.go(p, t, List.append(&2, U32, acc, [h]))

def take_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  take_n.go(n, xs, Nil{})

def drop_n.go(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      xs
    case _ Nil{}:
      Nil{}
    case 1n+p +h <> t:
      drop_n.go(p, t)

def drop_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  drop_n.go(n, xs)

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{c}, t}:
      Con{c, codepoints(t)}

def one_priv_bytes() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def anyone_pub_sec.pt(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Done{sec}:
      Done{sec}
    case Fail{_}:
      Fail{MissingDependency{}}

def anyone_pub_sec.go(m: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, RevealError, +List<U32>>:
  match m:
    case None{}:
      Fail{MissingDependency{}}
    case Some{+s}:
      anyone_pub_sec.pt(Brc43Contract.pub_from_scalar(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(s))))

def anyone_pub_sec() -> Result<&2, &2, RevealError, +List<U32>>:
  # The publicly known anyone public key (1*G, compressed).
  anyone_pub_sec.go(Scalar.secret_from_bytes(one_priv_bytes()))

def ecdh_x.normalize(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MissingDependency{}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{MissingDependency{}}
        case SecpLimb.Jacobian{x, y, z}:
          +sec = Sec.encode_sec_pubkey(x, y)
          Done{drop_n(1n, sec)}

def ecdh_x.pub(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, s: Scalar.Scalar256) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MissingDependency{}}
    case Done{q}:
      match q:
        case Sec.SecPubKey{x, y}:
          +kg = SecpLimb.ScalarMulBits(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(s)), Brc42Limb.pub_point(x, y))
          ecdh_x.normalize(SecpLimb.affine_normalize(kg))

def ecdh_x.scalar(m: Maybe<Scalar.Scalar256>, +pub_sec: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  match m:
    case None{}:
      Fail{MissingDependency{}}
    case Some{+s}:
      ecdh_x.pub(Sec.decode_sec_pubkey(pub_sec), s)

def ecdh_x(+priv_bytes: +List<U32>, +pub_sec: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  # SEC x-coordinate bytes (32) of priv * point(sec). The BRC-2/BRC-78
  # symmetric key is exactly this (no hashing).
  ecdh_x.scalar(Scalar.secret_from_bytes(priv_bytes), pub_sec)

def varint_u32(+x: U32) -> +List<U32>:
  CompactSize.encode(U64.U64{x, 0})

def field_frame(+name: +List<U32>, +value: +List<U32>) -> +List<U32>:
  +n = List.length(&2, U32, name)
  +v = List.length(&2, U32, value)
  List.append(&2, U32, List.append(&2, U32,
    List.append(&2, U32, varint_u32(U32.from_nat(n)), name),
    varint_u32(U32.from_nat(v))), value)

def fields_frame.entries(fields: +List<CertField>) -> +List<U32>:
  match fields:
    case Nil{}:
      Nil{}
    case CertField{fname, encrypted_value} <> rest:
      List.append(&2, U32, field_frame(fname, encrypted_value), fields_frame.entries(rest))

def fields_frame(+fields: +List<CertField>) -> +List<U32>:
  +count = U32.from_nat(List.length(&2, CertField, fields))
  List.append(&2, U32, varint_u32(count), fields_frame.entries(fields))

def certificate_preimage.encode(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>, +revocation_txid: +List<U32>, revocation_vout: U32, +fields: +List<CertField>) -> +List<U32>:
  +fb = fields_frame(fields)
  +p1 = List.append(&2, U32, type_id, serial)
  +p2 = List.append(&2, U32, p1, subject)
  +p3 = List.append(&2, U32, p2, certifier)
  +p4 = List.append(&2, U32, p3, revocation_txid)
  +p5 = List.append(&2, U32, p4, varint_u32(revocation_vout))
  List.append(&2, U32, p5, fb)

def certificate_preimage(cert: Certificate) -> +List<U32>:
  # The exact unsigned prefix of CertificateBinary (includeSignature = false).
  match cert:
    case Certificate{+type_id, +serial, +subject, +certifier, +revocation_txid, revocation_vout, +fields, +signature}:
      certificate_preimage.encode(type_id, serial, subject, certifier, revocation_txid, revocation_vout, fields)

def certificate_key_id(+type_id: +List<U32>, +serial: +List<U32>) -> +List<U32>:
  # "<b64(type)> <b64(serial)>" as UTF-8 bytes (JSON Base64 strings, one space).
  +t = codepoints(Common.b64_encode(type_id))
  +s = codepoints(Common.b64_encode(serial))
  List.append(&2, U32, List.append(&2, U32, t, [32]), s)

def prefix_certificate_signature() -> +List<U32>:
  [50, 45, 99, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101, 32, 115, 105, 103, 110, 97, 116, 117, 114, 101, 45]

def prefix_certificate_field_encryption() -> +List<U32>:
  [50, 45, 99, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101, 32, 102, 105, 101, 108, 100, 32, 101, 110, 99, 114, 121, 112, 116, 105, 111, 110, 45]

def certificate_signature_invoice(+type_id: +List<U32>, +serial: +List<U32>) -> +List<U32>:
  List.append(&2, U32, prefix_certificate_signature(), certificate_key_id(type_id, serial))

def certificate_field_encryption_invoice_master(+field_name: +List<U32>) -> +List<U32>:
  List.append(&2, U32, prefix_certificate_field_encryption(), field_name)

def certificate_field_encryption_invoice_verifier(+serial: +List<U32>, +field_name: +List<U32>) -> +List<U32>:
  +s = codepoints(Common.b64_encode(serial))
  List.append(&2, U32, List.append(&2, U32, prefix_certificate_field_encryption(), s), List.append(&2, U32, [32], field_name))

def utf8_to_string(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case b <> t:
      SCon{Chr{b}, utf8_to_string(t)}

def b64_text_to_bytes.go(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{DecryptionFailed{}}
    case Done{bytes}:
      Done{bytes}

def b64_text_to_bytes(+b64_bytes: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  # The stored field/keyring values are the UTF-8 bytes of the Base64 text.
  b64_text_to_bytes.go(Common.b64_decode(utf8_to_string(b64_bytes)))

def decrypt_wrapped.done(r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{DecryptionFailed{}}
    case Done{pt}:
      Done{pt}

def decrypt_wrapped.go(+wrapped: +List<U32>, +sym_key: +List<U32>, +n: Nat, ok: Bool) -> Result<&2, &2, RevealError, +List<U32>>:
  match ok:
    case False{}:
      Fail{DecryptionFailed{}}
    case True{}:
      +body_n = Nat.sub(Nat.sub(n, 32n), 16n)
      +iv = take_n(32n, wrapped)
      +rest = drop_n(32n, wrapped)
      +body = take_n(body_n, rest)
      +tag = drop_n(body_n, rest)
      decrypt_wrapped.done(Aes.aes_gcm_decrypt(body, tag, iv, sym_key, Nil{}))

def decrypt_wrapped(+wrapped: +List<U32>, +sym_key: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  # IV(32) || ciphertext || tag(16); no additional authenticated data.
  +n = List.length(&2, U32, wrapped)
  decrypt_wrapped.go(wrapped, sym_key, n, Nat.is_le(48n, n))

def field_sym_key.pub(+child_priv: +List<U32>, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MissingDependency{}}
    case Done{child_pub}:
      ecdh_x(child_priv, child_pub)

def field_sym_key.child2(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>, +decrypter_priv: +List<U32>, +counterparty_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MissingDependency{}}
    case Done{child_priv}:
      field_sym_key.pub(child_priv, Brc42Limb.brc42_child_public(decrypter_priv, counterparty_sec, invoice))

def field_sym_key.child(+decrypter_priv: +List<U32>, +counterparty_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  field_sym_key.child2(Brc42Limb.brc42_child_private(decrypter_priv, counterparty_sec, invoice), decrypter_priv, counterparty_sec, invoice)

def field_sym_key(+decrypter_priv: +List<U32>, +counterparty_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  field_sym_key.child(decrypter_priv, counterparty_sec, invoice)

def field_sym_key_for.invoice(verifier_kind: Bool, +serial: +List<U32>, +field_name: +List<U32>) -> +List<U32>:
  match verifier_kind:
    case True{}:
      certificate_field_encryption_invoice_verifier(serial, field_name)
    case False{}:
      certificate_field_encryption_invoice_master(field_name)

def field_sym_key_for(verifier_kind: Bool, +serial: +List<U32>, +field_name: +List<U32>, +decrypter_priv: +List<U32>, +counterparty_sec: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  field_sym_key(decrypter_priv, counterparty_sec, field_sym_key_for.invoice(verifier_kind, serial, field_name))

def decrypt_revealed_field.keyring2(+wrapped: +List<U32>, sym: Result<&2, &2, RevealError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match sym:
    case Fail{e}:
      Fail{e}
    case Done{sym_key}:
      decrypt_wrapped(wrapped, sym_key)

def decrypt_revealed_field.keyring3(r: Result<&2, &2, RevealError, +List<U32>>, +serial: +List<U32>, +field_name: +List<U32>, +counterparty_sec: +List<U32>, +decrypter_priv: +List<U32>, verifier_kind: Bool) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{wrapped}:
      decrypt_revealed_field.keyring2(wrapped, field_sym_key_for(verifier_kind, serial, field_name, decrypter_priv, counterparty_sec))

def decrypt_revealed_field.keyring(+serial: +List<U32>, +field_name: +List<U32>, +keyring_b64_bytes: +List<U32>, +counterparty_sec: +List<U32>, +decrypter_priv: +List<U32>, verifier_kind: Bool) -> Result<&2, &2, RevealError, +List<U32>>:
  decrypt_revealed_field.keyring3(b64_text_to_bytes(keyring_b64_bytes), serial, field_name, counterparty_sec, decrypter_priv, verifier_kind)

def decrypt_revealed_field.field2(r: Result<&2, &2, RevealError, +List<U32>>, +k_f: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{wrapped}:
      decrypt_wrapped(wrapped, k_f)

def decrypt_revealed_field.field(+field_b64_bytes: +List<U32>, k: Result<&2, &2, RevealError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match k:
    case Fail{e}:
      Fail{e}
    case Done{k_f}:
      decrypt_revealed_field.field2(b64_text_to_bytes(field_b64_bytes), k_f)


def decrypt_revealed_field(+serial: +List<U32>, +field_name: +List<U32>, +field_b64_bytes: +List<U32>, +keyring_b64_bytes: +List<U32>, +counterparty_sec: +List<U32>, +decrypter_priv: +List<U32>, verifier_kind: Bool) -> Result<&2, &2, RevealError, +List<U32>>:
  # Raw field plaintext bytes recoverable only with the keyring for this field.
  decrypt_revealed_field.field(field_b64_bytes, decrypt_revealed_field.keyring(serial, field_name, keyring_b64_bytes, counterparty_sec, decrypter_priv, verifier_kind))

def find_field.pick(is_match: Bool, +value: +List<U32>) -> Maybe<+List<U32>>:
  match is_match:
    case True{}:
      Some{value}
    case False{}:
      None{}

def find_field.keep(+fname: +List<U32>, +name: +List<U32>, +value: +List<U32>, acc: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match acc:
    case Some{v}:
      Some{v}
    case None{}:
      find_field.pick(bytes_eq(fname, name), value)

def find_field.done(m: Maybe<+List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match m:
    case Some{v}:
      Done{v}
    case None{}:
      Fail{FieldNotFound{}}

def find_field.go(+fields: +List<CertField>, +name: +List<U32>, acc: Maybe<+List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match fields:
    case Nil{}:
      find_field.done(acc)
    case CertField{fname, encrypted_value} <> rest:
      find_field.go(rest, name, find_field.keep(fname, name, encrypted_value, acc))

def find_field(+fields: +List<CertField>, +name: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  # First field whose name equals `name` (names are unique in a valid record).
  find_field.go(fields, name, None{})

def sign_certificate.final(r: Result<&2, &2, Der.DerError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MissingDependency{}}
    case Done{der_bytes}:
      Done{der_bytes}

def sign_certificate.scalars2(+r: Scalar.Scalar256, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, RevealError, +List<U32>>:
  match sm:
    case None{}:
      Fail{MissingDependency{}}
    case Some{+s}:
      sign_certificate.final(Der.der_encode(Der.DerSig{r, s}))

def sign_certificate.scalars(rm: Maybe<&1, Scalar.Scalar256>, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, RevealError, +List<U32>>:
  match rm:
    case None{}:
      Fail{MissingDependency{}}
    case Some{+r}:
      sign_certificate.scalars2(r, sm)

def sign_certificate.der2(+digest: +List<U32>, r: Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MissingDependency{}}
    case Done{sig}:
      match sig:
        case Ecl.EcdsaSignature{rb, sb}:
          sign_certificate.scalars(Scalar.secret_from_bytes(rb), Scalar.secret_from_bytes(sb))

def sign_certificate.der(+digest: +List<U32>, +child_priv: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  sign_certificate.der2(digest, Ecl.ecdsa_sign(digest, child_priv, True{}))

def sign_certificate.child2(+digest: +List<U32>, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MissingDependency{}}
    case Done{child_priv}:
      sign_certificate.der(digest, child_priv)

def sign_certificate.anyone2(+digest: +List<U32>, +invoice: +List<U32>, +signer_priv: +List<U32>, r: Result<&2, &2, RevealError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{g_sec}:
      sign_certificate.child2(digest, Brc42Limb.brc42_child_private(signer_priv, g_sec, invoice))

def valid_sec.result(decoded: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Bool:
  match decoded:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def exactly_bytes(+n: Nat, +bytes: +List<U32>) -> Bool:
  Validated.count_at_least(n, bytes) && Validated.rest_is_nil(Validated.drop_n(n, bytes)) && Validated.bytes_ok(bytes)

def valid_sec(+bytes: +List<U32>) -> Bool:
  exactly_bytes(33n, bytes) && valid_sec.result(Sec.decode_sec_pubkey(bytes))

def valid_field_name(+name: +List<U32>) -> Bool:
  Validated.count_at_least(1n, name) && Validated.rest_is_nil(Validated.drop_n(50n, name)) && Common.utf8_validate(name)

def valid_field_value(decoded: Result<&2, &2, RevealError, +List<U32>>) -> Bool:
  match decoded:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def key_not_present(probe: Set() & Bool) -> Bool:
  match probe:
    case (_, found):
      Bool.not(found)

def unique_name(+names: Set(), name: +List<U32>) -> Bool:
  key_not_present(Set.has(names, utf8_to_string(name)))

def valid_fields.value(ok: Bool, +value: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      Validated.bytes_ok(value) && valid_field_value(b64_text_to_bytes(value))

def valid_fields(fields: +List<CertField>, +names: Set()) -> Bool:
  match fields:
    case Nil{}:
      True{}
    case CertField{+name, value} <> rest:
      valid_fields.value(valid_field_name(name) && unique_name(names, name), value) && valid_fields(rest, Set.add(names, utf8_to_string(name)))

def certificate_preimage.checked(ok: Bool, cert: Certificate) -> Result<&2, &2, RevealError, +List<U32>>:
  match ok:
    case False{}:
      Fail{InvalidCertificate{}}
    case True{}:
      Done{certificate_preimage(cert)}

def certificate_preimage.build(+cert: Certificate) -> Result<&2, &2, RevealError, +List<U32>>:
  match cert:
    case Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
      +structural = exactly_bytes(32n, type_id) && exactly_bytes(32n, serial) && exactly_bytes(32n, txid) && valid_fields(fields, Set.new())
      certificate_preimage.checked(structural && valid_sec(subject) && valid_sec(certifier), cert)

def sign_certificate.identity(matches: Bool, +type_id: +List<U32>, +serial: +List<U32>, signer_priv: +List<U32>, wire: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  match matches:
    case False{}:
      Fail{InvalidCertificate{}}
    case True{}:
      sign_certificate.anyone2(Hash.sha256(wire), certificate_signature_invoice(type_id, serial), signer_priv, anyone_pub_sec())

def sign_certificate.checked(+type_id: +List<U32>, +serial: +List<U32>, +signer_priv: +List<U32>, +certifier: +List<U32>, actual: Result<&2, &2, Common.Diagnostic, +List<U32>>, preimage: Result<&2, &2, RevealError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match actual preimage:
    case Done{sec} Done{wire}:
      sign_certificate.identity(bytes_eq(sec, certifier), type_id, serial, signer_priv, wire)
    case _ _:
      Fail{InvalidCertificate{}}

def sign_certificate(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>, +revocation_txid: +List<U32>, revocation_vout: U32, +fields: +List<CertField>, +signer_priv: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  sign_certificate.checked(type_id, serial, signer_priv, certifier, Brc43Contract.pub_from_scalars(Scalar.secret_from_bytes(signer_priv)), certificate_preimage.build(Certificate{type_id, serial, subject, certifier, revocation_txid, revocation_vout, fields, Nil{}}))

def verify_certificate_signature.der2(+digest: +List<U32>, +child_sec: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>) -> SigValidity:
  +valid = Result.default(&2, &2, Ecl.EcdsaLimbError, Bool, Ecl.ecdsa_verify(digest, r_bs, s_bs, child_sec, False{}), False{})
  Bool.pick(SigValidity, valid, SigValid{}, SigInvalid{})

def verify_certificate_signature.child(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>, +digest: +List<U32>, signature: Der.DerSignature) -> SigValidity:
  match r:
    case Fail{_}:
      SigInvalid{}
    case Done{child_sec}:
      match signature:
        case Der.DerSig{r, s}:
          verify_certificate_signature.der2(digest, child_sec, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s))

def verify_certificate_signature.preimage(preimage: Result<&2, &2, RevealError, +List<U32>>, der: Der.DerSignature, +type_id: +List<U32>, +serial: +List<U32>, +certifier: +List<U32>) -> SigValidity:
  match preimage:
    case Done{wire}:
      verify_certificate_signature.child(Brc42Limb.brc42_child_public(one_priv_bytes(), certifier, certificate_signature_invoice(type_id, serial)), Hash.sha256(wire), der)
    case Fail{_}:
      SigInvalid{}

def verify_certificate_signature.checked(signature: Result<&2, &2, Der.DerError, Der.DerSignature>, +cert: Certificate) -> SigValidity:
  match signature:
    case Fail{_}:
      SigInvalid{}
    case Done{der}:
      match cert:
        case Certificate{type_id, serial, subject, certifier, txid, vout, fields, sig}:
          verify_certificate_signature.preimage(certificate_preimage.build(cert), der, type_id, serial, certifier)

def verify_certificate_signature(+cert: Certificate) -> SigValidity:
  match cert:
    case Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
      verify_certificate_signature.checked(Der.der_parse(signature), cert)

def require_signature.result(validity: SigValidity) -> Result<&2, &2, RevealError, Unit>:
  match validity:
    case SigValid{}:
      Done{Unit{}}
    case SigInvalid{}:
      Fail{DecryptionFailed{}}

def require_signature(cert: Certificate) -> Result<&2, &2, RevealError, Unit>:
  require_signature.result(verify_certificate_signature(cert))

def require_authorized(allowed: Bool) -> Result<&2, &2, RevealError, Unit>:
  match allowed:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{NotAuthorized{}}

def require_counterparty(matches: Bool) -> Result<&2, &2, RevealError, Unit>:
  match matches:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{DecryptionFailed{}}

def reveal_counterparty(kind: Bool, subject: +List<U32>, certifier: +List<U32>) -> +List<U32>:
  match kind:
    case True{}:
      subject
    case False{}:
      certifier

def reveal_field_decrypted(+cert: Certificate, +name: +List<U32>, authorized: Bool, +keyring_b64_bytes: +List<U32>, +counterparty_sec: +List<U32>, +decrypter_priv: +List<U32>, +verifier_kind: Bool) -> Result<&2, &2, RevealError, RevealedField>:
  match cert:
    case Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
      do Result<&2, &2, RevealError, RevealedField>:
        field : +List<U32> <- find_field(fields, name)
        permission : Unit <- require_authorized(authorized)
        party : Unit <- require_counterparty(bytes_eq(counterparty_sec, reveal_counterparty(verifier_kind, subject, certifier)))
        signed : Unit <- require_signature(cert)
        plaintext : +List<U32> <- decrypt_revealed_field(serial, name, field, keyring_b64_bytes, counterparty_sec, decrypter_priv, verifier_kind)
        return RevealedField{name, plaintext}

# Binary parsing with bounded canonical CompactSize and exact consumed fields.
type WireFields is Data:
  WireFields{entries: +List<CertField>, rest: Cursor.Cursor}

type WireField is Data:
  WireField{entry: CertField, rest: Cursor.Cursor}

def read_exact.result(result: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, RevealError, Cursor.CursorExact>:
  match result:
    case Done{entry}:
      Done{entry}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimit{}}
    case Fail{_}:
      Fail{InvalidCertificate{}}

def read_exact(limit: U32, length: U32, cur: Cursor.Cursor) -> Result<&2, &2, RevealError, Cursor.CursorExact>:
  read_exact.result(Cursor.read_exact_with_limit(limit, length, cur))

def read_varint.range(ok: Bool, value: U32, rest: Cursor.Cursor, over_limit: RevealError) -> Result<&2, &2, RevealError, Cursor.CursorU32>:
  match ok:
    case True{}:
      Done{Cursor.CursorU32{value, rest}}
    case False{}:
      Fail{over_limit}

def read_varint.result(result: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, limit: U32, over_limit: RevealError) -> Result<&2, &2, RevealError, Cursor.CursorU32>:
  match result:
    case Done{CompactSize.CompactOut{U64.U64{+lo, hi}, rest}}:
      read_varint.range(U32.is_eq(hi, 0) && U32.is_le(lo, limit), lo, rest, over_limit)
    case Fail{_}:
      Fail{InvalidCertificate{}}

def read_varint(limit: U32, cur: Cursor.Cursor, over_limit: RevealError) -> Result<&2, &2, RevealError, Cursor.CursorU32>:
  read_varint.result(CompactSize.decode(cur), limit, over_limit)

def read_length_prefixed.data(limit: U32, count: Cursor.CursorU32) -> Result<&2, &2, RevealError, Cursor.CursorExact>:
  match count:
    case Cursor.CursorU32{size, rest}:
      read_exact(limit, size, rest)

def read_length_prefixed(+limit: U32, cur: Cursor.Cursor, over_limit: RevealError) -> Result<&2, &2, RevealError, Cursor.CursorExact>:
  Result.bind(&2, &2, RevealError, Cursor.CursorU32, Cursor.CursorExact, read_varint(limit, cur, over_limit), count => read_length_prefixed.data(limit, count))

def read_field.tail(name: +List<U32>, value: Cursor.CursorExact) -> Result<&2, &2, RevealError, WireField>:
  match value:
    case Cursor.CursorExact{bytes, rest}:
      Done{WireField{CertField{name, bytes}, rest}}

def read_field.value(name: Cursor.CursorExact) -> Result<&2, &2, RevealError, WireField>:
  match name:
    case Cursor.CursorExact{bytes, rest}:
      Result.bind(&2, &2, RevealError, Cursor.CursorExact, WireField, read_length_prefixed(1048576, rest, ResourceLimit{}), value => read_field.tail(bytes, value))

def read_field(cur: Cursor.Cursor) -> Result<&2, &2, RevealError, WireField>:
  Result.bind(&2, &2, RevealError, Cursor.CursorExact, WireField, read_length_prefixed(50, cur, InvalidCertificate{}), read_field.value)

def read_fields.next(fuel: Nat, cur: Cursor.Cursor) -> Result<&2, &2, RevealError, WireField>:
  match fuel:
    case 0n:
      Fail{InvalidCertificate{}}
    case _:
      read_field(cur)

def read_fields(+fuel: Nat, cur: Cursor.Cursor, field: Result<&2, &2, RevealError, WireField>, rev: +List<CertField>) -> Result<&2, &2, RevealError, WireFields>:
  match fuel field:
    case 0n _:
      Done{WireFields{List.reverse(&2, CertField, rev), cur}}
    case 1n+tail Done{WireField{entry, +rest}}:
      read_fields(tail, rest, read_fields.next(tail, rest), entry <> rev)
    case _ Fail{e}:
      Fail{e}

def read_fields.fit(ok: Bool, count: U32, +cur: Cursor.Cursor) -> Result<&2, &2, RevealError, WireFields>:
  match ok:
    case False{}:
      Fail{InvalidCertificate{}}
    case True{}:
      +fuel = U32.to_nat(count)
      read_fields(fuel, cur, read_fields.next(fuel, cur), Nil{})

def read_fields.count(parsed: Cursor.CursorU32) -> Result<&2, &2, RevealError, WireFields>:
  match parsed:
    case Cursor.CursorU32{+count, Cursor.Cursor{+bytes}}:
      read_fields.fit(Cursor.fits(bytes, U32.mul(count, 3)), count, Cursor.Cursor{bytes})

def read_field_table(cur: Cursor.Cursor) -> Result<&2, &2, RevealError, WireFields>:
  # Match the pinned SDK's field count ceiling, and prove the count fits
  # minimum nonempty-name framing before using it as structural fuel.
  Result.bind(&2, &2, RevealError, Cursor.CursorU32, WireFields, read_varint(100000, cur, ResourceLimit{}), read_fields.count)

def certificate_wire_signature.der(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>) -> Bool:
  match parsed:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def certificate_wire_signature(signature: +List<U32>) -> Bool:
  match signature:
    case Nil{}:
      True{}
    case _:
      certificate_wire_signature.der(Der.der_parse(signature))

def parse_certificate_binary.validated(signature_ok: Bool, +cert: Certificate) -> Result<&2, &2, RevealError, Certificate>:
  match signature_ok:
    case False{}:
      Fail{InvalidCertificate{}}
    case True{}:
      Result.bind(&2, &2, RevealError, +List<U32>, Certificate, certificate_preimage.build(cert), _ => Done{cert})

def parse_certificate_binary.parts(+header: +List<U32>, vout: U32, table: WireFields) -> Result<&2, &2, RevealError, Certificate>:
  match table:
    case WireFields{fields, Cursor.Cursor{+signature}}:
      +after_type = drop_n(32n, header)
      +after_serial = drop_n(32n, after_type)
      +after_subject = drop_n(33n, after_serial)
      +after_certifier = drop_n(33n, after_subject)
      cert : Certificate = Certificate{take_n(32n, header), take_n(32n, after_type), take_n(33n, after_serial), take_n(33n, after_subject), after_certifier, vout, fields, signature}
      parse_certificate_binary.validated(certificate_wire_signature(signature), cert)

def parse_certificate_binary.vout(header: +List<U32>, vout: Cursor.CursorU32) -> Result<&2, &2, RevealError, Certificate>:
  match vout:
    case Cursor.CursorU32{index, rest}:
      Result.bind(&2, &2, RevealError, WireFields, Certificate, read_field_table(rest), table => parse_certificate_binary.parts(header, index, table))

def parse_certificate_binary.header(parsed: Cursor.CursorExact) -> Result<&2, &2, RevealError, Certificate>:
  match parsed:
    case Cursor.CursorExact{header, rest}:
      Result.bind(&2, &2, RevealError, Cursor.CursorU32, Certificate, read_varint(4294967295, rest, InvalidCertificate{}), vout => parse_certificate_binary.vout(header, vout))

def parse_certificate_binary(+wire: +List<U32>) -> Result<&2, &2, RevealError, Certificate>:
  Result.bind(&2, &2, RevealError, Cursor.CursorExact, Certificate, read_exact(162, 162, Cursor.Cursor{wire}), parse_certificate_binary.header)

def certificate_signature(cert: Certificate) -> +List<U32>:
  match cert:
    case Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
      signature

def serialize_certificate_binary.checked(ok: Bool, prefix: +List<U32>, signature: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  match ok:
    case False{}:
      Fail{InvalidCertificate{}}
    case True{}:
      Done{List.append(&2, U32, prefix, signature)}

def serialize_certificate_binary(+cert: Certificate) -> Result<&2, &2, RevealError, +List<U32>>:
  +signature = certificate_signature(cert)
  Result.bind(&2, &2, RevealError, +List<U32>, +List<U32>, certificate_preimage.build(cert), prefix => serialize_certificate_binary.checked(certificate_wire_signature(signature), prefix, signature))

# Field secrets and both IVs come from the caller's entropy source.
type PlainField is Data:
  PlainField{name: +List<U32>, plaintext: +List<U32>, field_key: +List<U32>, field_iv: +List<U32>, keyring_iv: +List<U32>}

type KeyringEntry is Data:
  KeyringEntry{name: +List<U32>, wrapped_key: +List<U32>}

type MasterFields is Data:
  MasterFields{fields: +List<CertField>, keyring: +List<KeyringEntry>}

type RevealRequest is Data:
  RevealRequest{name: +List<U32>, verifier_iv: +List<U32>}

def encrypt_wrapped.result(result: Result<&2, &2, Aes.GcmError, Aes.GcmBundle>, iv: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  match result:
    case Done{Aes.GcmBundle{ciphertext, tag}}:
      +wire = List.append(&2, U32, iv, List.append(&2, U32, ciphertext, tag))
      Done{codepoints(Common.b64_encode(wire))}
    case Fail{_}:
      Fail{InvalidField{}}

def encrypt_wrapped.checked(ok: Bool, plaintext: +List<U32>, key: +List<U32>, +iv: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  match ok:
    case True{}:
      encrypt_wrapped.result(Aes.aes_gcm_encrypt(plaintext, iv, key, Nil{}), iv)
    case False{}:
      Fail{InvalidField{}}

def encrypt_wrapped(plaintext: +List<U32>, key: +List<U32>, +iv: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  encrypt_wrapped.checked(exactly_bytes(32n, iv), plaintext, key, iv)

def wrap_field_key(verifier: Bool, serial: +List<U32>, name: +List<U32>, priv: +List<U32>, peer: +List<U32>, key: +List<U32>, iv: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  Result.bind(&2, &2, RevealError, +List<U32>, +List<U32>, field_sym_key_for(verifier, serial, name, priv, peer), sym => encrypt_wrapped(key, sym, iv))

def require_field(ok: Bool) -> Result<&2, &2, RevealError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{InvalidField{}}

def matches_identity(pub: Result<&2, &2, Common.Diagnostic, +List<U32>>, want: +List<U32>) -> Bool:
  match pub:
    case Done{actual}:
      bytes_eq(actual, want)
    case Fail{_}:
      False{}

def encrypt_certificate_fields.loop(input: +List<PlainField>, +priv: +List<U32>, +peer: +List<U32>, +names: Set(), fields: +List<CertField>, entries: +List<KeyringEntry>) -> Result<&2, &2, RevealError, MasterFields>:
  match input:
    case Nil{}:
      Done{MasterFields{List.reverse(&2, CertField, fields), List.reverse(&2, KeyringEntry, entries)}}
    case PlainField{+name, +plaintext, +key, field_iv, keyring_iv} <> tail:
      do Result<&2, &2, RevealError, MasterFields>:
        _ : Unit <- require_field(valid_field_name(name) && unique_name(names, name) && exactly_bytes(32n, key) && Common.utf8_validate(plaintext))
        encrypted : +List<U32> <- encrypt_wrapped(plaintext, key, field_iv)
        wrapped : +List<U32> <- wrap_field_key(False{}, Nil{}, name, priv, peer, key, keyring_iv)
        more : MasterFields <- encrypt_certificate_fields.loop(tail, priv, peer, Set.add(names, utf8_to_string(name)), CertField{name, encrypted} <> fields, KeyringEntry{name, wrapped} <> entries)
        return more

def encrypt_certificate_fields(input: +List<PlainField>, priv: +List<U32>, +peer: +List<U32>) -> Result<&2, &2, RevealError, MasterFields>:
  do Result<&2, &2, RevealError, MasterFields>:
    _ : Unit <- require_field(valid_sec(peer))
    result : MasterFields <- encrypt_certificate_fields.loop(input, priv, peer, Set.new(), Nil{}, Nil{})
    return result

def find_keyring_entry.go(entries: +List<KeyringEntry>, +name: +List<U32>, found: Maybe<+List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:
  match entries:
    case Nil{}:
      find_field.done(found)
    case KeyringEntry{entry, value} <> rest:
      find_keyring_entry.go(rest, name, find_field.keep(entry, name, value, found))

def find_keyring_entry(entries: +List<KeyringEntry>, +name: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:
  find_keyring_entry.go(entries, name, None{})

def has_field(found: Result<&2, &2, RevealError, +List<U32>>) -> Bool:
  match found:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def keyring_names(entries: +List<KeyringEntry>, +fields: +List<CertField>, +names: Set()) -> Bool:
  match entries:
    case Nil{}:
      True{}
    case KeyringEntry{+name, wire} <> rest:
      valid_field_name(name) && unique_name(names, name) && has_field(find_field(fields, name)) && keyring_names(rest, fields, Set.add(names, utf8_to_string(name)))

def complete_keyring(+entries: +List<KeyringEntry>, +fields: +List<CertField>) -> Bool:
  keyring_names(entries, fields, Set.new()) && Nat.is_eq(List.length(&2, KeyringEntry, entries), List.length(&2, CertField, fields))

def validate_master_fields(fields: +List<CertField>, +entries: +List<KeyringEntry>, +keyring_revealer: +List<U32>, +subject_priv: +List<U32>) -> Result<&2, &2, RevealError, Unit>:
  match fields:
    case Nil{}:
      Done{Unit{}}
    case CertField{+name, encrypted} <> rest:
      do Result<&2, &2, RevealError, Unit>:
        wrapped : +List<U32> <- find_keyring_entry(entries, name)
        plaintext : +List<U32> <- decrypt_revealed_field(Nil{}, name, encrypted, wrapped, keyring_revealer, subject_priv, False{})
        _ : Unit <- require_field(Common.utf8_validate(plaintext))
        result : Unit <- validate_master_fields(rest, entries, keyring_revealer, subject_priv)
        return result

# BRC-52 Direct Acquisition. The host authenticates the keyring revealer and
# persists only after this result succeeds. Certificate trust is separate.
def validate_direct_acquisition(+cert: Certificate, +master: +List<KeyringEntry>, +keyring_revealer: +List<U32>, +subject_priv: +List<U32>) -> Result<&2, &2, RevealError, Unit>:
  match cert:
    case Certificate{_, _, subject, _, _, _, +fields, _}:
      do Result<&2, &2, RevealError, Unit>:
        _ : Unit <- require_counterparty(matches_identity(Brc43Contract.pub_from_scalars(Scalar.secret_from_bytes(subject_priv)), subject))
        _ : Unit <- require_signature(cert)
        _ : Unit <- require_field(valid_sec(keyring_revealer) && complete_keyring(master, fields))
        result : Unit <- validate_master_fields(fields, master, keyring_revealer, subject_priv)
        return result

def create_keyring_for_verifier.loop(requests: +List<RevealRequest>, +cert: Certificate, +master: +List<KeyringEntry>, +subject_priv: +List<U32>, +keyring_revealer: +List<U32>, +verifier_sec: +List<U32>, +names: Set(), entries: +List<KeyringEntry>) -> Result<&2, &2, RevealError, +List<KeyringEntry>>:
  match requests:
    case Nil{}:
      Done{List.reverse(&2, KeyringEntry, entries)}
    case RevealRequest{+name, iv} <> rest:
      match cert:
        case Certificate{_, +serial, _, _, _, _, fields, _}:
          do Result<&2, &2, RevealError, +List<KeyringEntry>>:
            _ : Unit <- require_field(valid_field_name(name) && unique_name(names, name))
            encrypted : +List<U32> <- find_field(fields, name)
            wrapped : +List<U32> <- find_keyring_entry(master, name)
            +key : +List<U32> <- decrypt_revealed_field.keyring(serial, name, wrapped, keyring_revealer, subject_priv, False{})
            plaintext : +List<U32> <- decrypt_revealed_field.field(encrypted, Done{key})
            _ : Unit <- require_field(Common.utf8_validate(plaintext))
            keyring : +List<U32> <- wrap_field_key(True{}, serial, name, subject_priv, verifier_sec, key, iv)
            more : +List<KeyringEntry> <- create_keyring_for_verifier.loop(rest, cert, master, subject_priv, keyring_revealer, verifier_sec, Set.add(names, utf8_to_string(name)), KeyringEntry{name, keyring} <> entries)
            return more

def create_keyring_from_revealer(+cert: Certificate, +master: +List<KeyringEntry>, requests: +List<RevealRequest>, +subject_priv: +List<U32>, +keyring_revealer: +List<U32>, +verifier_sec: +List<U32>) -> Result<&2, &2, RevealError, +List<KeyringEntry>>:
  match cert:
    case Certificate{type_id, serial, subject, certifier, txid, vout, +fields, signature}:
      do Result<&2, &2, RevealError, +List<KeyringEntry>>:
        _ : Unit <- require_signature(cert)
        _ : Unit <- require_field(complete_keyring(master, fields))
        _ : Unit <- require_field(valid_sec(keyring_revealer) && valid_sec(verifier_sec) && matches_identity(Brc43Contract.pub_from_scalars(Scalar.secret_from_bytes(subject_priv)), subject))
        keyring : +List<KeyringEntry> <- create_keyring_for_verifier.loop(requests, cert, master, subject_priv, keyring_revealer, verifier_sec, Set.new(), Nil{})
        return keyring

def create_keyring_for_verifier(+cert: Certificate, master: +List<KeyringEntry>, requests: +List<RevealRequest>, subject_priv: +List<U32>, verifier_sec: +List<U32>) -> Result<&2, &2, RevealError, +List<KeyringEntry>>:
  match cert:
    case Certificate{_, _, _, certifier, _, _, _, _}:
      create_keyring_from_revealer(cert, master, requests, subject_priv, certifier, verifier_sec)

# A keyring envelope carries a length-prefixed signed core and raw wrapped
# key bytes. The role remains transport context, as specified by BRC-52.
type CertificateWithKeyring is Data:
  CertificateWithKeyring{certificate: Certificate, keyring: +List<KeyringEntry>}

def encode_keyring(entries: +List<KeyringEntry>, rev: +List<CertField>) -> Result<&2, &2, RevealError, +List<CertField>>:
  match entries:
    case Nil{}:
      Done{List.reverse(&2, CertField, rev)}
    case KeyringEntry{name, wrapped} <> rest:
      do Result<&2, &2, RevealError, +List<CertField>>:
        +bytes : +List<U32> <- b64_text_to_bytes(wrapped)
        _ : Unit <- require_field(exactly_bytes(80n, bytes))
        more : +List<CertField> <- encode_keyring(rest, CertField{name, bytes} <> rev)
        return more

def signature_present(signature: +List<U32>) -> Bool:
  Validated.count_at_least(1n, signature)

def encode_certificate_with_keyring(envelope: CertificateWithKeyring) -> Result<&2, &2, RevealError, +List<U32>>:
  match envelope:
    case CertificateWithKeyring{+cert, +entries}:
      match cert:
        case Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
          do Result<&2, &2, RevealError, +List<U32>>:
            _ : Unit <- require_field(signature_present(signature) && keyring_names(entries, fields, Set.new()))
            +core : +List<U32> <- serialize_certificate_binary(cert)
            +raw : +List<CertField> <- encode_keyring(entries, Nil{})
            return List.append(&2, U32, varint_u32(U32.from_nat(List.length(&2, U32, core))), List.append(&2, U32, core, fields_frame(raw)))

def decode_keyring(entries: +List<CertField>, rev: +List<KeyringEntry>) -> Result<&2, &2, RevealError, +List<KeyringEntry>>:
  match entries:
    case Nil{}:
      Done{List.reverse(&2, KeyringEntry, rev)}
    case CertField{name, +wire} <> rest:
      do Result<&2, &2, RevealError, +List<KeyringEntry>>:
        _ : Unit <- require_field(exactly_bytes(80n, wire))
        more : +List<KeyringEntry> <- decode_keyring(rest, KeyringEntry{name, codepoints(Common.b64_encode(wire))} <> rev)
        return more

def decode_certificate_with_keyring.entries(+cert: Certificate, parsed: WireFields) -> Result<&2, &2, RevealError, CertificateWithKeyring>:
  match cert parsed:
    case Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature} WireFields{raw, Cursor.Cursor{Nil{}}}:
      do Result<&2, &2, RevealError, CertificateWithKeyring>:
        +entries : +List<KeyringEntry> <- decode_keyring(raw, Nil{})
        _ : Unit <- require_field(signature_present(signature) && keyring_names(entries, fields, Set.new()))
        return CertificateWithKeyring{cert, entries}
    case _ _:
      Fail{InvalidCertificate{}}

def decode_certificate_with_keyring.core(parsed: Cursor.CursorExact) -> Result<&2, &2, RevealError, CertificateWithKeyring>:
  match parsed:
    case Cursor.CursorExact{core, rest}:
      do Result<&2, &2, RevealError, CertificateWithKeyring>:
        cert : Certificate <- parse_certificate_binary(core)
        table : WireFields <- read_field_table(rest)
        envelope : CertificateWithKeyring <- decode_certificate_with_keyring.entries(cert, table)
        return envelope

def decode_certificate_with_keyring(wire: +List<U32>) -> Result<&2, &2, RevealError, CertificateWithKeyring>:
  Result.bind(&2, &2, RevealError, Cursor.CursorExact, CertificateWithKeyring, read_length_prefixed(16777216, Cursor.Cursor{wire}, ResourceLimit{}), decode_certificate_with_keyring.core)
