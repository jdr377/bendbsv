import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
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
# BRC-77 / BRC-78 message envelope codec (bsv-plan-messages-real)
# References: ReferenceRepos/BRCs/peer-to-peer/0077.md and 0078.md,
# ReferenceRepos/ts-stack/packages/sdk/src/messages/{SignedMessage,EncryptedMessage}.ts
#
# Wire layouts (bytes):
#   BRC-77: version(4)=42 42 33 01 | signer(33) | verifier(0x00 or 33) |
#           keyID(32) | strict DER signature(variable)
#   BRC-78: version(4)=42 42 10 33 (SDK word) or 10 33 42 42 (BRC text word) |
#           sender(33) | recipient(33) | keyID(32) | ciphertext(IV||CT||tag, >= 48)
#
# BACKEND STATE: the BRC-42 derivation, ECDSA/DER verification and the
# BRC-78 ECDH + AES-256-GCM key agreement are WIRED (bsv-plan-brc42-real,
# bsv-plan-ecdsa-sign, bsv-plan-aesgcm, brc43_contract). A parsed envelope is
# still NOT an authenticated message: AuthenticatedSigned / DecryptedEnvelope
# are produced only by the real verification paths below.
#
# VERSION WORD DISCREPANCY (recorded, not silently resolved):
#   BRC-77 uses 42 42 33 01 unconditionally.
#   BRC-78's published text example writes 10 33 42 42 (batch-IV decision:
#   "local BRC text wins"); the pinned SDK encoder (ts-stack @ 4.0.1) writes
#   42 42 10 33; BRC-369's release payload example writes 33 10 42 42.
#   parse_encrypted accepts BOTH BRC-text and SDK words and retains the
#   original word in the envelope record so serialize_encrypted is byte-exact
#   for both. Fresh Bend encryptions emit the SDK word (42421033) because
#   interop with the pinned SDK is the operative requirement; the retained
#   word semantics is covered by fixtures. No other word is accepted.
# ==============================================================================

type MsgError is Data:
  BadVersion{}
  ShortInput{}
  BadIdentityKey{}
  MissingRecipient{}
  BadSignature{}
  BadCiphertext{}
  WrongRecipient{}
  CryptoBackend{}
  BadKeyId{}
  MissingDependency{}

type SignedEnvelope is Data:
  SignedEnvelope{signer: +List<U32>, verifier: +List<U32>, key_id: +List<U32>, signature: +List<U32>}

type EncryptedEnvelope is Data:
  EncryptedEnvelope{version: +List<U32>, sender: +List<U32>, recipient: +List<U32>, key_id: +List<U32>, ciphertext: +List<U32>}

type AuthenticatedSigned is Data:
  AuthenticatedSigned{envelope: SignedEnvelope, message: +List<U32>}

type DecryptedEnvelope is Data:
  DecryptedEnvelope{envelope: EncryptedEnvelope, plaintext: +List<U32>}

# ------------------------------------------------------------------------------
# Byte helpers (structural counts only).
# ------------------------------------------------------------------------------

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

def at(+xs: +List<U32>, n: Nat) -> U32:
  match xs n:
    case Nil{} _:
      0
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      at(t, p)

def len(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def valid_compressed.decoded(decoded: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Bool:
  match decoded:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def valid_compressed.curve(ok: Bool, key: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      valid_compressed.decoded(Sec.decode_sec_pubkey(key))

def valid_compressed(+key: +List<U32>) -> Bool:
  valid_compressed.curve(Validated.count_at_least(33n, key) && Validated.rest_is_nil(Validated.drop_n(33n, key)), key)

def anyone_public_key() -> +List<U32>:
  # Compressed SEC encoding of the secp256k1 generator (private scalar one).
  [2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]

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

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def valid_encryption_recipient(+key: +List<U32>) -> Bool:
  Bool.not(bytes_eq(key, anyone_public_key())) && valid_compressed(key)

def version.ok2(a0: Bool, a1: Bool, +version: +List<U32>, +want: +List<U32>) -> Bool:
  match a0:
    case False{}:
      False{}
    case True{}:
      match a1:
        case False{}:
          False{}
        case True{}:
          (U32.is_eq(at(version, 2n), at(want, 2n)) && U32.is_eq(at(version, 3n), at(want, 3n)))

def version_ok(+version: +List<U32>, +want: +List<U32>) -> Bool:
  version.ok2(U32.is_eq(at(version, 0n), at(want, 0n)), U32.is_eq(at(version, 1n), at(want, 1n)), version, want)

def signed_version() -> +List<U32>:
  [66, 66, 51, 1]

def encrypted_version() -> +List<U32>:
  # BRC-78 published example word (see module header). Fresh Bend
  # encryptions emit the SDK word instead; see encrypted_version_sdk.
  [16, 51, 66, 66]

def encrypted_version_brc() -> +List<U32>:
  [16, 51, 66, 66]

def encrypted_version_sdk() -> +List<U32>:
  # Pinned SDK encoder word (ts-stack @ 4.0.1 EncryptedMessage.ts VERSION).
  [66, 66, 16, 51]

# ------------------------------------------------------------------------------
# BRC-77 signed envelope: exact parse and serialize.
# ------------------------------------------------------------------------------

def parse_signed.signature(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, signature: +List<U32>, verifier: +List<U32>, key_id: +List<U32>, signer: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match parsed:
    case Done{_}:
      Done{SignedEnvelope{signer, verifier, key_id, signature}}
    case Fail{Der.Truncated{}}:
      Fail{ShortInput{}}
    case Fail{_}:
      Fail{BadSignature{}}

def parse_signed.body(ok: Bool, +body: +List<U32>, header_len: Nat, verifier: +List<U32>, signer: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      +after_verifier = drop_n(header_len, body)
      +signature = drop_n(32n, after_verifier)
      parse_signed.signature(Der.der_parse(signature), signature, verifier, take_n(32n, after_verifier), signer)

def parse_signed.designated(complete: Bool, +body: +List<U32>, signer: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match complete:
    case False{}:
      Fail{ShortInput{}}
    case True{}:
      +verifier = take_n(33n, body)
      parse_signed.body(valid_compressed(verifier), body, 33n, verifier, signer)

def parse_signed.verifier(is_anyone: Bool, +body: +List<U32>, signer: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match is_anyone:
    case True{}:
      parse_signed.body(True{}, body, 1n, [0], signer)
    case False{}:
      parse_signed.designated(Validated.count_at_least(65n, body), body, signer)

def parse_signed.signer(ok: Bool, +body: +List<U32>, signer: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      parse_signed.verifier(U32.is_eq(at(body, 0n), 0), body, signer)

def parse_signed.fields(complete: Bool, +body: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match complete:
    case False{}:
      Fail{ShortInput{}}
    case True{}:
      +signer = take_n(33n, body)
      parse_signed.signer(valid_compressed(signer), drop_n(33n, body), signer)

def parse_signed.version(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      +rest = drop_n(4n, bytes)
      parse_signed.fields(Validated.count_at_least(66n, rest), rest)

def parse_signed.bytes(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      parse_signed.version(version_ok(take_n(4n, bytes), signed_version()), bytes)

def parse_signed(+bytes: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  parse_signed.bytes(Validated.bytes_ok(bytes), bytes)

def serialize_signed(env: SignedEnvelope) -> +List<U32>:
  match env:
    case SignedEnvelope{+signer, +verifier, +key_id, +signature}:
      match verifier:
        case Nil{}:
          +tail = List.append(&2, U32, key_id, signature)
          List.append(&2, U32, List.append(&2, U32, signed_version(), signer), List.append(&2, U32, [0], tail))
        case _:
          +tail = List.append(&2, U32, key_id, signature)
          List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, signed_version(), signer), verifier), tail)

# ------------------------------------------------------------------------------
# BRC-78 encrypted envelope: exact parse and serialize.
# ------------------------------------------------------------------------------

def parse_encrypted.recipient_gate(ok: Bool, +rest1: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>, +version: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      +rest2 = drop_n(33n, rest1)
      +kid = take_n(32n, rest2)
      +ct = drop_n(32n, rest2)
      Done{EncryptedEnvelope{version, sender, recipient, kid, ct}}

def parse_encrypted.sender_gate(ok: Bool, +rest: +List<U32>, +sender: +List<U32>, +version: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      +rest1 = drop_n(33n, rest)
      +recipient = take_n(33n, rest1)
      +ok_recipient = valid_encryption_recipient(recipient)
      parse_encrypted.recipient_gate(ok_recipient, rest1, sender, recipient, version)

def parse_encrypted.fields(+rest: +List<U32>, +version: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  +sender = take_n(33n, rest)
  parse_encrypted.sender_gate(valid_encryption_recipient(sender), rest, sender, version)

def parse_encrypted.len_gate(header: Bool, body: Bool, +rest: +List<U32>, +version: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match header body:
    case False{} _:
      Fail{ShortInput{}}
    case True{} False{}:
      Fail{BadCiphertext{}}
    case True{} True{}:
      parse_encrypted.fields(rest, version)

def parse_encrypted.payload(+rest: +List<U32>, version: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  # 98 bytes of identity keys and key ID, 32 of IV, and 16 of GCM tag.
  parse_encrypted.len_gate(Validated.count_at_least(98n, rest), Validated.count_at_least(146n, rest), rest, version)

def parse_encrypted.version_pick(brc: Bool, sdk: Bool, +bytes: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match brc:
    case True{}:
      parse_encrypted.payload(drop_n(4n, bytes), encrypted_version_brc())
    case False{}:
      match sdk:
        case True{}:
          parse_encrypted.payload(drop_n(4n, bytes), encrypted_version_sdk())
        case False{}:
          Fail{BadVersion{}}

def parse_encrypted.bytes(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      +brc = version_ok(take_n(4n, bytes), encrypted_version_brc())
      +sdk = version_ok(take_n(4n, bytes), encrypted_version_sdk())
      parse_encrypted.version_pick(brc, sdk, bytes)

def parse_encrypted(+bytes: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  parse_encrypted.bytes(Validated.bytes_ok(bytes), bytes)

def serialize_encrypted(env: EncryptedEnvelope) -> +List<U32>:
  match env:
    case EncryptedEnvelope{+version, +sender, +recipient, +key_id, +ciphertext}:
      List.append(&2, U32,
        List.append(&2, U32,
          List.append(&2, U32, List.append(&2, U32, version, sender), recipient),
          key_id), ciphertext)

# ------------------------------------------------------------------------------
# BRC-77/78 real backend wiring (bsv-plan-messages-real).
#
# INVOICE CONSTRUCTION (BRC-43 invoice semantics, byte-exact):
#   invoice = UTF-8("2-message signing-")   ++ base64(keyID)   [BRC-77]
#   invoice = UTF-8("2-message encryption-") ++ base64(keyID)  [BRC-78]
# with RFC 4648 base64 with mandatory padding (Common.b64_encode), exactly the
# pinned SDK's invoice derivation (toBase64(keyID)).
#
# SIGNER / SENDER SIDE (BRC-77): child private key with counterparty = the
# designated verifier's public key (or the anyone public key G).
# VERIFIER SIDE (BRC-77): child PUBLIC key = signerPub + tweak * G with
# tweak = HMAC-SHA256(compressed(ECDH(verifierPriv, signerPub)), invoice).
# Anyone verification uses the publicly known private scalar 1 for the ECDH
# (SDK: recipientKey = new PrivateKey(1)); anyone-computable.
# DESIGNATED verification requires the verifier private key: its derived
# public key must equal the envelope verifier field, otherwise the outcome is
# WrongRecipient (mirrors the SDK's wrong-recipient error).
#
# SIGNER / SENDER SIDE (BRC-78): sender child private key; recipient child
# public key; shared = ECDH(child_sender_priv, child_recipient_pub_point);
# symmetric key = compressed shared point x-coordinate (32 bytes, big-endian,
# no hashing). IV is 32 bytes supplied by the caller (CSPRNG port); fresh
# Bend encryptions use the SDK version word; decryption accepts either word.
# RECIPIENT SIDE (BRC-78): the mirror — sender child public key, recipient
# child private key, same shared point; symmetric key = compressed x bytes.
#
# THE LOW-S POLICY: ECDSA verification does NOT enforce low-S (the SDK's
# verify() does not either); signing produces low-S. DER parsing is strict
# (der.bend). No arbitrary supplied Boolean is accepted as crypto evidence
# anywhere in this module; MissingDependency remains for unwired lanes (none
# for this backend family). Curve-validation of identity keys happens inside
# the crypto backends (on-curve checks), not here.
# ------------------------------------------------------------------------------

def one_priv_bytes() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def message_signing_prefix() -> +List<U32>:
  [50, 45, 109, 101, 115, 115, 97, 103, 101, 32, 115, 105, 103, 110, 105, 110, 103, 45]

def message_encryption_prefix() -> +List<U32>:
  [50, 45, 109, 101, 115, 115, 97, 103, 101, 32, 101, 110, 99, 114, 121, 112, 116, 105, 111, 110, 45]

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{c}, t}:
      Con{c, codepoints(t)}

def exactly_32(+xs: +List<U32>) -> Bool:
  Validated.count_at_least(32n, xs) && Validated.rest_is_nil(Validated.drop_n(32n, xs)) && Validated.bytes_ok(xs)

def brc42_err_to_msg(e: Brc42Limb.Brc42Error) -> MsgError:
  match e:
    case Brc42Limb.PrivateKeyInvalid{}:
      CryptoBackend{}
    case Brc42Limb.PublicKeyInvalid{}:
      BadIdentityKey{}
    case Brc42Limb.BadInvoice{}:
      CryptoBackend{}
    case Brc42Limb.Internal{}:
      CryptoBackend{}

def pub_of_priv.pt(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, MsgError, +List<U32>>:
  match r:
    case Done{sec}:
      Done{sec}
    case Fail{_}:
      Fail{CryptoBackend{}}

def ecdh_x.normalize(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, MsgError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{CryptoBackend{}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{CryptoBackend{}}
        case SecpLimb.Jacobian{x, y, z}:
          +sec = Sec.encode_sec_pubkey(x, y)
          Done{drop_n(1n, sec)}

def verify_mode_for.match(eq: Bool, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:
  match eq:
    case True{}:
      Done{recipient_priv}
    case False{}:
      Fail{WrongRecipient{}}

def verify_signed.verdict(+message: +List<U32>, ok: Bool, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  match ok:
    case True{}:
      Done{AuthenticatedSigned{env, message}}
    case False{}:
      Fail{BadSignature{}}

def decrypt_encrypted.gcm2(env: EncryptedEnvelope, r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{BadCiphertext{}}
    case Done{plaintext}:
      Done{DecryptedEnvelope{env, plaintext}}

def encrypt_encrypted.sender_pub2(+recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +ciphertext: +List<U32>, +tag: +List<U32>, r: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{sender_pub}:
      Done{EncryptedEnvelope{encrypted_version_sdk(), sender_pub, recipient_pub_sec, key_id, List.append(&2, U32, iv, List.append(&2, U32, ciphertext, tag))}}

def sign_message.envelope2(+verifier_env: +List<U32>, +key_id: +List<U32>, +der: +List<U32>, r: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{signer_pub}:
      Done{SignedEnvelope{signer_pub, verifier_env, key_id, der}}

def verify_mode_for.aud.gate(+b: U32, +recipient_priv: +List<U32>, zero: Bool) -> Result<&2, &2, MsgError, +List<U32>>:
  match zero:
    case True{}:
      Done{one_priv_bytes()}
    case False{}:
      Fail{BadIdentityKey{}}

def invoice_bytes(+prefix: +List<U32>, +key_id: +List<U32>) -> +List<U32>:
  List.append(&2, U32, prefix, codepoints(Common.b64_encode(key_id)))

def pub_of_priv.scalar(m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, MsgError, +List<U32>>:
  match m:
    case None{}:
      Fail{CryptoBackend{}}
    case Some{+s}:
      pub_of_priv.pt(Brc43Contract.pub_from_scalar(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(s))))

def ecdh_x.pub(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, s: Scalar.Scalar256) -> Result<&2, &2, MsgError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadIdentityKey{}}
    case Done{q}:
      match q:
        case Sec.SecPubKey{x, y}:
          +kg = SecpLimb.ScalarMulBits(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(s)), Brc42Limb.pub_point(x, y))
          ecdh_x.normalize(SecpLimb.affine_normalize(kg))

def verify_signed.verify2(+message: +List<U32>, env: SignedEnvelope, r: Result<&2, &2, Ecl.EcdsaLimbError, Bool>) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  match r:
    case Fail{e}:
      Fail{CryptoBackend{}}
    case Done{ok}:
      verify_signed.verdict(message, ok, env)

def decrypt_encrypted.gcm(+ct_body: +List<U32>, +tag: +List<U32>, +iv: +List<U32>, +sym_key: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  decrypt_encrypted.gcm2(env, Aes.aes_gcm_decrypt(ct_body, tag, iv, sym_key, Nil{}))

def verify_mode_for.aud(+b: U32, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:
  verify_mode_for.aud.gate(b, recipient_priv, U32.is_eq(b, 0))

def invoice_of.gate(+prefix: +List<U32>, +key_id: +List<U32>, ok: Bool) -> Result<&2, &2, MsgError, +List<U32>>:
  match ok:
    case True{}:
      Done{invoice_bytes(prefix, key_id)}
    case False{}:
      Fail{BadKeyId{}}

def designated_verifier_of.pub(r: Result<&2, &2, MsgError, +List<U32>>, +envelope_verifier: +List<U32>) -> Bool:
  match r:
    case Done{sec}:
      bytes_eq(sec, envelope_verifier)
    case Fail{_}:
      False{}

def pub_of_priv(+priv: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:
  # The caller's identity public key (SEC compressed). Curve-checked by the
  # limb backend.
  pub_of_priv.scalar(Scalar.secret_from_bytes(priv))

def ecdh_x.scalar(m: Maybe<Scalar.Scalar256>, +pub_sec: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:
  match m:
    case None{}:
      Fail{CryptoBackend{}}
    case Some{+s}:
      ecdh_x.pub(Sec.decode_sec_pubkey(pub_sec), s)

def verify_signed.verify(+message: +List<U32>, +digest: +List<U32>, +child_sec: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  verify_signed.verify2(message, env, Ecl.ecdsa_verify(digest, r_bs, s_bs, child_sec, False{}))

def decrypt_encrypted.len_gate(ok: Bool, +ct: +List<U32>, +sym_key: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadCiphertext{}}
    case True{}:
      +n_body = Nat.sub(Nat.sub(List.length(&2, U32, ct), 32n), 16n)
      +iv = take_n(32n, ct)
      +body_tag = drop_n(32n, ct)
      +body = take_n(n_body, body_tag)
      +tag = drop_n(n_body, body_tag)
      decrypt_encrypted.gcm(body, tag, iv, sym_key, env)

def invoice_of(+prefix: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:
  invoice_of.gate(prefix, key_id, exactly_32(key_id))

def encrypt_encrypted.sender_pub(+sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +ciphertext: +List<U32>, +tag: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  encrypt_encrypted.sender_pub2(recipient_pub_sec, key_id, iv, ciphertext, tag, pub_of_priv(sender_priv))

def designated_verifier_of(+envelope_verifier: +List<U32>, +recipient_priv: +List<U32>) -> Bool:
  designated_verifier_of.pub(pub_of_priv(recipient_priv), envelope_verifier)

def sign_message.envelope(+signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, +der: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  sign_message.envelope2(verifier_env, key_id, der, pub_of_priv(signer_priv))

def ecdh_x(+priv_bytes: +List<U32>, +pub_sec: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:
  # SEC x-coordinate bytes (32) of priv * point(sec). The BRC-78/BRC-2
  # symmetric key is exactly this (no hashing).
  ecdh_x.scalar(Scalar.secret_from_bytes(priv_bytes), pub_sec)

def verify_signed.der2(+message: +List<U32>, +digest: +List<U32>, +child_sec: +List<U32>, env: SignedEnvelope, r: Result<&2, &2, Der.DerError, Der.DerSignature>) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  match r:
    case Fail{e}:
      Fail{BadSignature{}}
    case Done{sig}:
      match sig:
        case Der.DerSig{r, s}:
          verify_signed.verify(message, digest, child_sec, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), env)

def decrypt_encrypted.frame(+ct: +List<U32>, +sym_key: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  +n_ct = List.length(&2, U32, ct)
  decrypt_encrypted.len_gate(Nat.is_le(48n, n_ct), ct, sym_key, env)

def encrypt_encrypted.gcm2(+sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, r: Result<&2, &2, Aes.GcmError, Aes.GcmBundle>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{CryptoBackend{}}
    case Done{bundle}:
      match bundle:
        case Aes.GcmBundle{ciphertext, tag}:
          encrypt_encrypted.sender_pub(sender_priv, recipient_pub_sec, key_id, iv, ciphertext, tag)

def verify_mode_for.designated(+verifier: +List<U32>, +recipient_priv: +List<U32>, compressed: Bool) -> Result<&2, &2, MsgError, +List<U32>>:
  match compressed:
    case True{}:
      verify_mode_for.match(designated_verifier_of(verifier, recipient_priv), recipient_priv)
    case False{}:
      Fail{BadIdentityKey{}}

def sign_message.der2(+signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, r: Result<&2, &2, Der.DerError, +List<U32>>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match r:
    case Fail{e}:
      Fail{CryptoBackend{}}
    case Done{der}:
      sign_message.envelope(signer_priv, verifier_env, key_id, der)

def verify_signed.der(+message: +List<U32>, +digest: +List<U32>, +child_sec: +List<U32>, +signature: +List<U32>, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  verify_signed.der2(message, digest, child_sec, env, Der.der_parse(signature))

def decrypt_encrypted.shared2(+ct: +List<U32>, env: EncryptedEnvelope, r: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{sym_key}:
      decrypt_encrypted.frame(ct, sym_key, env)

def encrypt_encrypted.gcm(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +sym_key: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  encrypt_encrypted.gcm2(sender_priv, recipient_pub_sec, key_id, iv, Aes.aes_gcm_encrypt(plaintext, iv, sym_key, Nil{}))

def verify_mode_for.go(+verifier: +List<U32>, +recipient_priv: +List<U32>, len1: Bool) -> Result<&2, &2, MsgError, +List<U32>>:
  match len1:
    case True{}:
      verify_mode_for.aud(at(verifier, 0n), recipient_priv)
    case False{}:
      verify_mode_for.designated(verifier, recipient_priv, valid_compressed(verifier))

def sign_message.der.scalars2(+signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, r: Scalar.Scalar256, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match sm:
    case None{}:
      Fail{CryptoBackend{}}
    case Some{+s}:
      sign_message.der2(signer_priv, verifier_env, key_id, Der.der_encode(Der.DerSig{r, s}))

def sign_message.der.scalars(+signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, rm: Maybe<&1, Scalar.Scalar256>, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match rm:
    case None{}:
      Fail{CryptoBackend{}}
    case Some{+r}:
      sign_message.der.scalars2(signer_priv, verifier_env, key_id, r, sm)

def sign_message.der(+signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, sig: Ecl.EcdsaSignature) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match sig:
    case Ecl.EcdsaSignature{r, s}:
      sign_message.der.scalars(signer_priv, verifier_env, key_id, Scalar.secret_from_bytes(r), Scalar.secret_from_bytes(s))

def verify_signed.child2(+message: +List<U32>, +digest: +List<U32>, +signer: +List<U32>, +signature: +List<U32>, env: SignedEnvelope, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  match r:
    case Fail{e}:
      Fail{brc42_err_to_msg(e)}
    case Done{child_sec}:
      verify_signed.der(message, digest, child_sec, signature, env)

def decrypt_encrypted.shared(+version: +List<U32>, +ct: +List<U32>, +child_priv: +List<U32>, +child_pub_sec: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  decrypt_encrypted.shared2(ct, env, ecdh_x(child_priv, child_pub_sec))

def encrypt_encrypted.shared2(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, r: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{sym_key}:
      encrypt_encrypted.gcm(plaintext, sender_priv, recipient_pub_sec, key_id, iv, sym_key)

def verify_mode_for(+verifier: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:
  # Returns the scalar bytes for the verifier-side derivation:
  #   0x00 (anyone)  -> priv = 1 (publicly computable result)
  #   33-byte designed -> the caller's recipient priv (must match envelope)
  verify_mode_for.go(verifier, recipient_priv, Nat.is_eq(List.length(&2, U32, verifier), 1n))

def sign_message.digest2(+signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, r: Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match r:
    case Fail{e}:
      Fail{CryptoBackend{}}
    case Done{sig}:
      sign_message.der(signer_priv, verifier_env, key_id, sig)

def verify_signed.child(+message: +List<U32>, +digest: +List<U32>, +signer: +List<U32>, +priv: +List<U32>, +invoice: +List<U32>, +signature: +List<U32>, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  verify_signed.child2(message, digest, signer, signature, env, Brc42Limb.brc42_child_public(priv, signer, invoice))

def decrypt_encrypted.child_pub2(+version: +List<U32>, +ct: +List<U32>, +child_priv: +List<U32>, env: EncryptedEnvelope, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{brc42_err_to_msg(e)}
    case Done{child_pub_sec}:
      decrypt_encrypted.shared(version, ct, child_priv, child_pub_sec, env)

def encrypt_encrypted.shared(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +child_priv: +List<U32>, +child_pub_recip: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  encrypt_encrypted.shared2(plaintext, sender_priv, recipient_pub_sec, key_id, iv, ecdh_x(child_priv, child_pub_recip))

def sign_message.digest(+message: +List<U32>, +signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, +child_priv: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  +digest = Hash.sha256(message)
  sign_message.digest2(signer_priv, verifier_env, key_id, Ecl.ecdsa_sign(digest, child_priv, True{}))

def verify_signed.invoice2(+message: +List<U32>, +digest: +List<U32>, +signer: +List<U32>, +priv: +List<U32>, +signature: +List<U32>, env: SignedEnvelope, inv: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  match inv:
    case Fail{e}:
      Fail{e}
    case Done{invoice}:
      verify_signed.child(message, digest, signer, priv, invoice, signature, env)

def decrypt_encrypted.child_pub(+version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, +invoice: +List<U32>, +child_priv: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  decrypt_encrypted.child_pub2(version, ct, child_priv, env, Brc42Limb.brc42_child_public(recipient_priv, sender, invoice))

def encrypt_encrypted.child_pub2(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +child_priv: +List<U32>, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{brc42_err_to_msg(e)}
    case Done{child_pub_recip}:
      encrypt_encrypted.shared(plaintext, sender_priv, recipient_pub_sec, key_id, iv, child_priv, child_pub_recip)

# BRC-42 line 65. A valid zero tweak can still select the master.
def sign_message.guard(identity: Bool, message: +List<U32>, signer_priv: +List<U32>, verifier_env: +List<U32>, key_id: +List<U32>, child_priv: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match identity:
    case True{}: Fail{BadIdentityKey{}}
    case False{}: sign_message.digest(message, signer_priv, verifier_env, key_id, child_priv)

def sign_message.child2(+message: +List<U32>, +signer_priv: +List<U32>, +verifier_env: +List<U32>, +key_id: +List<U32>, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match r:
    case Fail{e}:
      Fail{brc42_err_to_msg(e)}
    case Done{+child_priv}:
      sign_message.guard(bytes_eq(signer_priv, child_priv), message, signer_priv, verifier_env, key_id, child_priv)

def verify_signed.invoice(+message: +List<U32>, +digest: +List<U32>, +signer: +List<U32>, +priv: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  verify_signed.invoice2(message, digest, signer, priv, signature, env, invoice_of(message_signing_prefix(), key_id))

def decrypt_encrypted.child_priv2(+version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, +invoice: +List<U32>, env: EncryptedEnvelope, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{brc42_err_to_msg(e)}
    case Done{child_priv}:
      decrypt_encrypted.child_pub(version, sender, key_id, ct, recipient_priv, invoice, child_priv, env)

def encrypt_encrypted.child_pub(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +child_priv: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  encrypt_encrypted.child_pub2(plaintext, sender_priv, recipient_pub_sec, key_id, iv, child_priv, Brc42Limb.brc42_child_public(sender_priv, recipient_pub_sec, invoice))

def sign_message.child(+message: +List<U32>, +signer_priv: +List<U32>, +counterparty_sec: +List<U32>, +key_id: +List<U32>, +verifier_env: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  sign_message.child2(message, signer_priv, verifier_env, key_id, Brc42Limb.brc42_child_private(signer_priv, counterparty_sec, invoice))

def verify_signed.mode2(r: Result<&2, &2, MsgError, +List<U32>>, +message: +List<U32>, +digest: +List<U32>, +signer: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{priv}:
      verify_signed.invoice(message, digest, signer, priv, key_id, signature, env)

def decrypt_encrypted.child_priv(+version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, +invoice: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  decrypt_encrypted.child_priv2(version, sender, key_id, ct, recipient_priv, invoice, env, Brc42Limb.brc42_child_private(recipient_priv, sender, invoice))

def encrypt_encrypted.child_priv2(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +invoice: +List<U32>, r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match r:
    case Fail{e}:
      Fail{brc42_err_to_msg(e)}
    case Done{child_priv}:
      encrypt_encrypted.child_pub(plaintext, sender_priv, recipient_pub_sec, key_id, iv, child_priv, invoice)

def sign_message.invoice(+message: +List<U32>, +signer_priv: +List<U32>, +counterparty_sec: +List<U32>, +key_id: +List<U32>, +verifier_env: +List<U32>, inv: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match inv:
    case Fail{e}:
      Fail{e}
    case Done{invoice}:
      sign_message.child(message, signer_priv, counterparty_sec, key_id, verifier_env, invoice)

def verify_signed.mode(+message: +List<U32>, +digest: +List<U32>, +signer: +List<U32>, +verifier: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +recipient_priv: +List<U32>, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  verify_signed.mode2(verify_mode_for(verifier, recipient_priv), message, digest, signer, key_id, signature, env)

def decrypt_encrypted.invoice2(+version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, env: EncryptedEnvelope, inv: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match inv:
    case Fail{e}:
      Fail{e}
    case Done{invoice}:
      decrypt_encrypted.child_priv(version, sender, key_id, ct, recipient_priv, invoice, env)

def encrypt_encrypted.child_priv(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  encrypt_encrypted.child_priv2(plaintext, sender_priv, recipient_pub_sec, key_id, iv, invoice, Brc42Limb.brc42_child_private(sender_priv, recipient_pub_sec, invoice))

def sign_message(+message: +List<U32>, +signer_priv: +List<U32>, +counterparty_sec: +List<U32>, +key_id: +List<U32>, +verifier_env: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  # Shared worker for the designated and anyone paths. The counterparty SEC
  # bytes are supplied by the two entry points below; verifier_env is what
  # lands in the envelope (Nil{} for anyone).
  sign_message.invoice(message, signer_priv, counterparty_sec, key_id, verifier_env, invoice_of(message_signing_prefix(), key_id))

def verify_signed(+message: +List<U32>, env: SignedEnvelope, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, AuthenticatedSigned>:
  match env:
    case SignedEnvelope{+signer, +verifier, +key_id, +signature}:
      +digest = Hash.sha256(message)
      verify_signed.mode(message, digest, signer, verifier, key_id, signature, recipient_priv, env)

def decrypt_encrypted.invoice(+version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  decrypt_encrypted.invoice2(version, sender, key_id, ct, recipient_priv, env, invoice_of(message_encryption_prefix(), key_id))

def encrypt_encrypted.invoice(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, inv: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match inv:
    case Fail{e}:
      Fail{e}
    case Done{invoice}:
      encrypt_encrypted.child_priv(plaintext, sender_priv, recipient_pub_sec, key_id, iv, invoice)

def sign_message_designated.gate(ok: Bool, +message: +List<U32>, +signer_priv: +List<U32>, +verifier_sec: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      sign_message(message, signer_priv, verifier_sec, key_id, verifier_sec)

def sign_message_designated(+message: +List<U32>, +signer_priv: +List<U32>, +verifier_sec: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  # Designated-verifier BRC-77 signature. BRC-77 line 36 requires a 33-byte
  # compressed on-curve verifier public key (rejecting 65-byte uncompressed,
  # 0x00, and off-curve inputs before derivation or serialization).
  sign_message_designated.gate(valid_compressed(verifier_sec), message, signer_priv, verifier_sec, key_id)

def sign_message_anyone.go(+message: +List<U32>, +signer_priv: +List<U32>, +key_id: +List<U32>, r: Result<&2, &2, MsgError, +List<U32>>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{g_sec}:
      sign_message(message, signer_priv, g_sec, key_id, [0])

def decrypt_encrypted.recip_gate(eq: Bool, +version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match eq:
    case True{}:
      decrypt_encrypted.invoice(version, sender, key_id, ct, recipient_priv, env)
    case False{}:
      Fail{WrongRecipient{}}

def encrypt_encrypted.iv_gate(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, ok: Bool) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadCiphertext{}}
    case True{}:
      encrypt_encrypted.invoice(plaintext, sender_priv, recipient_pub_sec, key_id, iv, invoice_of(message_encryption_prefix(), key_id))

def sign_message_anyone(+message: +List<U32>, +signer_priv: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:
  # Anyone-verifiable BRC-77 signature (verifier field = 0x00).
  sign_message_anyone.go(message, signer_priv, key_id, pub_of_priv(one_priv_bytes()))

def decrypt_encrypted.recip_eq(r: Result<&2, &2, MsgError, +List<U32>>, +version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match r:
    case Done{sec}:
      decrypt_encrypted.recip_gate(bytes_eq(sec, recipient), version, sender, key_id, ct, recipient_priv, env)
    case Fail{e}:
      Fail{e}

def encrypt_encrypted.key_gate(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, ok: Bool) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadKeyId{}}
    case True{}:
      encrypt_encrypted.iv_gate(plaintext, sender_priv, recipient_pub_sec, key_id, iv, exactly_32(iv))

def decrypt_encrypted.checked(ok: Bool, +env: EncryptedEnvelope, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      match env:
        case EncryptedEnvelope{+version, +sender, +recipient, +key_id, +ciphertext}:
          decrypt_encrypted.recip_eq(pub_of_priv(recipient_priv), version, sender, recipient, key_id, ciphertext, recipient_priv, env)

def decrypt_encrypted(+env: EncryptedEnvelope, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:
  match env:
    case EncryptedEnvelope{version, +sender, +recipient, key_id, ct}:
      decrypt_encrypted.checked(Bool.not(bytes_eq(recipient_priv, one_priv_bytes())) && valid_encryption_recipient(recipient) && valid_encryption_recipient(sender), env, recipient_priv)

def encrypt_encrypted.sender(ok: Bool, +plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      encrypt_encrypted.key_gate(plaintext, sender_priv, recipient_pub_sec, key_id, iv, exactly_32(key_id))

def encrypt_encrypted.recipient(ok: Bool, +plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      encrypt_encrypted.sender(Bool.not(bytes_eq(sender_priv, one_priv_bytes())), plaintext, sender_priv, recipient_pub_sec, key_id, iv)

def encrypt_encrypted(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:
  # The caller supplies fresh 32-byte key IDs and IVs.
  encrypt_encrypted.recipient(valid_encryption_recipient(recipient_pub_sec), plaintext, sender_priv, recipient_pub_sec, key_id, iv)
