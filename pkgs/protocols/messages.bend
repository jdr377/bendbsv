import Base
import ./common.bend as Common
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/secp256k1_limb.bend as SecpLimb
import ../crypto/inverse256.bend as Inverse
import ../crypto/brc42_limb.bend as Brc42Limb
import ../crypto/brc43_contract.bend as Brc43Contract
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/der.bend as Der
import ../crypto/aes_gcm.bend as Aes
import ./messages_real.bend as MsgReal

# ==============================================================================
# Portable message and conditional-release transcript contracts (bsv-plan-cat-messages)
#
# References:
#   ReferenceRepos/BRCs/peer-to-peer/0077.md  BRC-77 (signed messages)
#   ReferenceRepos/BRCs/peer-to-peer/0078.md  BRC-78 (encrypted messages)
#   ReferenceRepos/BRCs/peer-to-peer/0085.md  BRC-85 (PIKE proven identity key exchange)
#   ReferenceRepos/BRCs/peer-to-peer/0369.md  BRC-369 (keyed content, conditional key release)
#   ReferenceRepos/ts-stack/packages/sdk/src/messages/{SignedMessage,EncryptedMessage}.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/auth/
#
# WHAT THIS MODULE IS:
#   The named, byte-exact transcript BOUNDARY for the four BRC contexts below.
#   It binds versions and context bytes, and it validates the SHAPE of every
#   field that enters a signature/encryption transcript. It does NOT verify or
#   produce cryptography: signature bytes, ciphertext bytes, ECDH points and
#   derived keys are opaque byte strings throughout this module, and no
#   function here authenticates anything. Authentication happens only behind
#   the real backends (pkgs/protocols/messages_real.bend via bsv-plan-messages-real;
#   certificates via bsv-plan-certificates-real). Curve-membership validation
#   of identity keys is a crypto-backend duty, not a shape check.
#
# FOUR BOUNDARY FORMS (each with fixtures and a named law):
#   1. BRC-77 signing transcript context: version word, signer/verifier
#      identity context, 32-byte key ID, BRC-43 invoice builder
#      (`2-message signing-<base64(keyID)>`). The 0x00 verifier marker is the
#      anyone-verifiable case; a single 0x00 byte is the ONLY anyone encoding.
#   2. BRC-78 encryption transcript context: version word (two orders, see
#      note below), sender/recipient identity contexts (anyone NOT permitted),
#      32-byte key ID, and the BRC-78 invoice builder
#      (`2-message encryption-<base64(keyID)>`).
#   3. BRC-369 keyed-content / conditional-release transcript: the two
#      domain strings (symmetric key vs. commitment digest), the RFC 8785
#      content-id SHA-256, the salt+index segment IV builder, the release
#      key ID (SHA-256(content id || epoch as 4-byte BE)) and its invoice
#      (`2-keyed content release-<base64(keyID)>`), and the payees'
#      basis-points clause (each share <= 10000, shares MUST sum to 10000).
#   4. BRC-85 PIKE (proven identity key exchange) records: random 32-byte
#      hash, 33-byte compressed key shape, opaque paymail identifier, and the
#      TOTP code shape. BRC-85 DEFINES NO WIRE ENCODING: transport is an
#      adapter duty and nothing here invents one. The flow (add-contact,
#      confirm, reject) is recorded in the requirements ledger, not in code.
#
# VERSION WORD DISCREPANCY (recorded, not resolved by this module):
#   BRC-77: `42423301` everywhere. Uncontested.
#   BRC-78: the published BRC text's example writes `10334242`; the pinned SDK
#           encoder (ts-stack @ 4.0.1, EncryptedMessage.ts) writes `42421033`;
#           BRC-369's release payload example writes `33104242` (byte-reverse
#           of the SDK order). The word used globally by the existing
#           messages-real fixtures was chosen under "local BRC text wins".
#           This module exposes ALL THREE words so a caller can bind either;
#           it does not pick one and it does not re-serialize envelopes.
#
# TARGETS NOT MODELLED HERE BY DESIGN (see planning/requirements/messages.md):
#   * RFC 8785 canonicalization of JSON descriptors: a typed port.
#   * AES-256-GCM, ECDSA, ECDH, BRC-42 derivation, TOTP, paymail resolution,
#     network, storage, UI: ports with typed unavailable results.
#   * Any authentication claim: never made here. MissingDependency is the
#     only outcome for unavailable backends.
# ==============================================================================

type TranscriptError is Data:
  BadVersion{}
  BadIdentityKey{}
  BadKeyId{}
  BadHash{}
  BadPayee{}
  BadEncoding{}
  UnsupportedVersion{}
  MissingDependency{}

# ------------------------------------------------------------------------------
# Small byte helpers (structural; no hidden decoding).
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

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  +count = Validated.count_at_least(n, xs)
  +rest = Validated.rest_is_nil(Validated.drop_n(n, xs))
  count && rest

def hash32.gate(+xs: +List<U32>, ok: Bool) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match ok:
    case True{}:
      Done{xs}
    case False{}:
      Fail{BadHash{}}

def hash4.gate(+xs: +List<U32>, ok: Bool) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match ok:
    case True{}:
      Done{xs}
    case False{}:
      Fail{BadHash{}}

def key32.gate(+xs: +List<U32>, ok: Bool) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match ok:
    case True{}:
      Done{xs}
    case False{}:
      Fail{BadKeyId{}}

def hash32(+xs: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  +bytes = Validated.bytes_ok(xs)
  +len_ok = exactly(32n, xs)
  hash32.gate(xs, bytes && len_ok)

def hash4(+xs: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  +bytes = Validated.bytes_ok(xs)
  +len_ok = exactly(4n, xs)
  hash4.gate(xs, bytes && len_ok)

def key32(+xs: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  +bytes = Validated.bytes_ok(xs)
  +len_ok = exactly(32n, xs)
  key32.gate(xs, bytes && len_ok)

# ------------------------------------------------------------------------------
# Form 1/2 shared: version word binding.
# ------------------------------------------------------------------------------

def signed_version() -> +List<U32>:
  [66, 66, 51, 1]

def encrypted_version_brc() -> +List<U32>:
  # BRC-78 published example word (local BRC text; see module header).
  [16, 51, 66, 66]

def encrypted_version_sdk() -> +List<U32>:
  # Pinned SDK encoder word (ts-stack @ 4.0.1 EncryptedMessage.ts VERSION).
  [66, 66, 16, 51]

def encrypted_version_brc369_release() -> +List<U32>:
  # The word carried by the BRC-369 release-payload example (byte-reverse of
  # the SDK word). Recorded for binding; not endorsed as canonical.
  [51, 16, 66, 66]

def version_bind.go(want: +List<U32>, got: +List<U32>, ok: Bool) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match ok:
    case True{}:
      Done{got}
    case False{}:
      Fail{BadVersion{}}

def version_bind(+want: +List<U32>, +got: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  +ok = bytes_eq(want, got)
  version_bind.go(want, got, ok)

# ------------------------------------------------------------------------------
# Form 1/2 shared: identity-key context (SHAPE only; curve validity is crypto).
# ------------------------------------------------------------------------------

def prefix_ok.pick(two: Bool, three: Bool) -> Bool:
  match two:
    case True{}:
      True{}
    case False{}:
      three

def prefix_ok(+p: U32) -> Bool:
  +two = U32.is_eq(p, 2)
  +three = U32.is_eq(p, 3)
  prefix_ok.pick(two, three)

def compressed_shape.go(+key: +List<U32>, bytes: Bool, len_ok: Bool) -> Bool:
  match bytes:
    case False{}:
      False{}
    case True{}:
      match len_ok:
        case False{}:
          False{}
        case True{}:
          prefix_ok(at(key, 0n))

def compressed_shape(+key: +List<U32>) -> Bool:
  +bytes = Validated.bytes_ok(key)
  +len_ok = exactly(33n, key)
  compressed_shape.go(key, bytes, len_ok)

def anyone_marker.go(+key: +List<U32>, bytes: Bool, len_ok: Bool) -> Bool:
  match bytes:
    case False{}:
      False{}
    case True{}:
      match len_ok:
        case False{}:
          False{}
        case True{}:
          U32.is_eq(at(key, 0n), 0)

def anyone_marker(+key: +List<U32>) -> Bool:
  # The anyone-verifiable marker is EXACTLY the single byte 0x00.
  +bytes = Validated.bytes_ok(key)
  +len_ok = exactly(1n, key)
  anyone_marker.go(key, bytes, len_ok)

type IdentityContext is Data:
  IdentityContext{key: +List<U32>}

def identity_context.gate(+sec: +List<U32>, ok: Bool) -> Result<&2, &2, TranscriptError, IdentityContext>:
  match ok:
    case True{}:
      Done{IdentityContext{sec}}
    case False{}:
      Fail{BadIdentityKey{}}

def identity_context(+sec: +List<U32>) -> Result<&2, &2, TranscriptError, IdentityContext>:
  +ok = compressed_shape(sec)
  identity_context.gate(sec, ok)

type VerifierContext is Data:
  Designated{key: +List<U32>}
  Anyone{}

def verifier_context.pick(+sec: +List<U32>, anyone: Bool, compressed: Bool) -> Result<&2, &2, TranscriptError, VerifierContext>:
  match anyone:
    case True{}:
      Done{Anyone{}}
    case False{}:
      match compressed:
        case True{}:
          Done{Designated{sec}}
        case False{}:
          Fail{BadIdentityKey{}}

def verifier_context(+sec: +List<U32>) -> Result<&2, &2, TranscriptError, VerifierContext>:
  +anyone = anyone_marker(sec)
  +compressed = compressed_shape(sec)
  verifier_context.pick(sec, anyone, compressed)

# BRC-78: anyone is NOT permitted for encrypted data.
def recipient_context.gate(+sec: +List<U32>, anyone: Bool, compressed: Bool) -> Result<&2, &2, TranscriptError, IdentityContext>:
  match anyone:
    case True{}:
      Fail{BadIdentityKey{}}
    case False{}:
      match compressed:
        case True{}:
          Done{IdentityContext{sec}}
        case False{}:
          Fail{BadIdentityKey{}}

def recipient_context(+sec: +List<U32>) -> Result<&2, &2, TranscriptError, IdentityContext>:
  +anyone = anyone_marker(sec)
  +compressed = compressed_shape(sec)
  recipient_context.gate(sec, anyone, compressed)

# ------------------------------------------------------------------------------
# Form 1/2/3 shared: BRC-43-style invoice builder for the named transcripts.
# `<level>-<protocol>-<base64(keyID)>` with the raw key ID base64-encoded per
# the pinned SDK (toBase64, RFC 4648 with mandatory padding).
# ------------------------------------------------------------------------------

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{c}, t}:
      Con{c, codepoints(t)}

def b64_utf8.gate(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Done{bs}:
      Done{bs}
    case Fail{_}:
      Fail{BadEncoding{}}

def b64_utf8(+raw: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  +encoded = Common.utf8_encode(codepoints(Common.b64_encode(raw)))
  b64_utf8.gate(encoded)

def transcript_invoice.go(+prefix: +List<U32>, +k: +List<U32>, r: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{kb}:
      Done{List.append(&2, U32, prefix, kb)}

def transcript_invoice.key(+prefix: +List<U32>, +k: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match k:
    case Fail{e}:
      Fail{e}
    case Done{key}:
      transcript_invoice.go(prefix, key, b64_utf8(key))

def transcript_invoice(+prefix: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  transcript_invoice.key(prefix, key32(key_id))

def message_signing_prefix() -> +List<U32>:
  [50, 45, 109, 101, 115, 115, 97, 103, 101, 32, 115, 105, 103, 110, 105, 110, 103, 45]

def message_encryption_prefix() -> +List<U32>:
  [50, 45, 109, 101, 115, 115, 97, 103, 101, 32, 101, 110, 99, 114, 121, 112, 116, 105, 111, 110, 45]

def keyed_content_release_prefix() -> +List<U32>:
  [50, 45, 107, 101, 121, 101, 100, 32, 99, 111, 110, 116, 101, 110, 116, 32, 114, 101, 108, 101, 97, 115, 101, 45]

def message_signing_invoice(+key_id: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  transcript_invoice(message_signing_prefix(), key_id)

def message_encryption_invoice(+key_id: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  transcript_invoice(message_encryption_prefix(), key_id)

def keyed_content_release_invoice(+content_id_or_key: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  transcript_invoice(keyed_content_release_prefix(), content_id_or_key)

# ------------------------------------------------------------------------------
# Form 1: BRC-77 signed-message transcript context.
# ------------------------------------------------------------------------------

type SignedTranscript is Data:
  SignedTranscript{version: +List<U32>, signer: IdentityContext, verifier: VerifierContext, key_id: +List<U32>}

def signed_transcript.key(+v: +List<U32>, +s: IdentityContext, +r: VerifierContext, +k: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, SignedTranscript>:
  match k:
    case Fail{e}:
      Fail{e}
    case Done{key}:
      Done{SignedTranscript{v, s, r, key}}

def signed_transcript.verifier(+v: +List<U32>, +s: IdentityContext, +r: Result<&2, &2, TranscriptError, VerifierContext>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, SignedTranscript>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ver}:
      signed_transcript.key(v, s, ver, key32(key_id))

def signed_transcript.signer(+v: +List<U32>, +s: Result<&2, &2, TranscriptError, IdentityContext>, +verifier: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, SignedTranscript>:
  match s:
    case Fail{e}:
      Fail{e}
    case Done{sig}:
      signed_transcript.verifier(v, sig, verifier_context(verifier), key_id)

def signed_transcript.version(+v: Result<&2, &2, TranscriptError, +List<U32>>, +signer: +List<U32>, +verifier: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, SignedTranscript>:
  match v:
    case Fail{e}:
      Fail{e}
    case Done{ver}:
      signed_transcript.signer(ver, identity_context(signer), verifier, key_id)

def signed_transcript(+version: +List<U32>, +signer: +List<U32>, +verifier: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, SignedTranscript>:
  signed_transcript.version(version_bind(signed_version(), version), signer, verifier, key_id)

# ------------------------------------------------------------------------------
# Form 2: BRC-78 encrypted-message transcript context.
# ------------------------------------------------------------------------------

type EncryptedTranscript is Data:
  EncryptedTranscript{version: +List<U32>, sender: IdentityContext, recipient: IdentityContext, key_id: +List<U32>}

def encrypted_transcript.key(+v: +List<U32>, +s: IdentityContext, +r: IdentityContext, +k: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, EncryptedTranscript>:
  match k:
    case Fail{e}:
      Fail{e}
    case Done{key}:
      Done{EncryptedTranscript{v, s, r, key}}

def encrypted_transcript.recipient(+v: +List<U32>, +s: IdentityContext, +r: Result<&2, &2, TranscriptError, IdentityContext>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, EncryptedTranscript>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      encrypted_transcript.key(v, s, rec, key32(key_id))

def encrypted_transcript.sender(+v: +List<U32>, +s: Result<&2, &2, TranscriptError, IdentityContext>, +recipient: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, EncryptedTranscript>:
  match s:
    case Fail{e}:
      Fail{e}
    case Done{sen}:
      encrypted_transcript.recipient(v, sen, recipient_context(recipient), key_id)

def encrypted_transcript.version(+v: Result<&2, &2, TranscriptError, +List<U32>>, +sender: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, EncryptedTranscript>:
  match v:
    case Fail{e}:
      Fail{e}
    case Done{ver}:
      encrypted_transcript.sender(ver, identity_context(sender), recipient, key_id)

def encrypted_transcript(+version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, EncryptedTranscript>:
  encrypted_transcript.version(version_bind(encrypted_version_brc(), version), sender, recipient, key_id)

def encrypted_transcript_sdk(+version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, TranscriptError, EncryptedTranscript>:
  encrypted_transcript.version(version_bind(encrypted_version_sdk(), version), sender, recipient, key_id)

# ------------------------------------------------------------------------------
# Form 3: BRC-369 keyed content / conditional key release transcript.
# The two domain strings and the release invoice are modelled byte-exactly.
# SHA-256 is executed by the same backend used by the ecdsa/der lanes
# (Hash.sha256). No serialization is invented for the descriptor JSON:
# RFC 8785 canonicalization is a port (see planning/requirements/messages.md).
# ------------------------------------------------------------------------------

def keyed_symmetric_domain() -> +List<U32>:
  [109, 101, 116, 97, 110, 101, 116, 32, 107, 101, 121, 101, 100, 32, 99, 111, 110, 116, 101, 110, 116, 32, 115, 121, 109, 109, 101, 116, 114, 105, 99, 32, 118, 49]

def keyed_commitment_domain() -> +List<U32>:
  [109, 101, 116, 97, 110, 101, 116, 32, 107, 101, 121, 101, 100, 32, 99, 111, 110, 116, 101, 110, 116, 32, 99, 111, 109, 109, 105, 116, 109, 101, 110, 116, 32, 118, 49]

def keyed_content_symmetric_key.key(+key: +List<U32>, r: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{k}:
      Done{Hash.sha256(List.append(&2, U32, keyed_symmetric_domain(), k))}

def keyed_content_symmetric_key(+k: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  keyed_content_symmetric_key.key(k, key32(k))

def keyed_content_commitment_digest.key(+key: +List<U32>, r: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{k}:
      Done{Hash.sha256(List.append(&2, U32, keyed_commitment_domain(), k))}

def keyed_content_commitment_digest(+k: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  keyed_content_commitment_digest.key(k, key32(k))

def keyed_content_id(+canonical_descriptor: +List<U32>) -> +List<U32>:
  # The content id is the SHA-256 of the RFC 8785 canonical form of the
  # descriptor with the signature member removed. Canonicalization itself is
  # NOT performed here (port); this function hashes exactly the bytes it is
  # given, which is the correct binding for a caller that already holds the
  # canonical bytes.
  Hash.sha256(canonical_descriptor)

def epoch_be(+epoch: U32) -> +List<U32>:
  [U32.and(U32.shrn(epoch, 24n), 255), U32.and(U32.shrn(epoch, 16n), 255), U32.and(U32.shrn(epoch, 8n), 255), U32.and(epoch, 255)]

def keyed_release_key_id.cid(+cid: +List<U32>, +epoch: U32, r: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c}:
      +eb = epoch_be(epoch)
      Done{Hash.sha256(List.append(&2, U32, c, eb))}

def keyed_release_key_id(+content_id: +List<U32>, +epoch: U32) -> Result<&2, &2, TranscriptError, +List<U32>>:
  # keyID = SHA-256(content id || epoch), the epoch as four bytes big-endian
  # (BRC-369 section 5.2). Binding: the release payload cannot be replayed
  # against a different descriptor or epoch.
  keyed_release_key_id.cid(content_id, epoch, hash32(content_id))

def segment_iv.salt(+index: U64.U64, r: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{salt}:
      Done{List.append(&2, U32, salt, U64.to_be_bytes(index))}

def segment_iv(+salt: +List<U32>, index: U64.U64) -> Result<&2, &2, TranscriptError, +List<U32>>:
  # BRC-369 §2.3.2: four salt octets followed by the entire BE8 index.
  segment_iv.salt(index, hash4(salt))

type KeyedContentCommitment is Data:
  DigestCommitment{digest: +List<U32>}
  PointCommitment{sec: +List<U32>}

def keyed_commitment_kind(+c: KeyedContentCommitment) -> U32:
  match c:
    case DigestCommitment{digest}:
      1
    case PointCommitment{sec}:
      2

def commitment_digest.hash(+c: +List<U32>, r: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, KeyedContentCommitment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{d}:
      Done{DigestCommitment{d}}

def commitment_digest(+c: +List<U32>) -> Result<&2, &2, TranscriptError, KeyedContentCommitment>:
  # Digest-form commitment (BRC-369 section 2.2.1, the default).
  commitment_digest.hash(c, hash32(c))

def commitment_point.gate(+c: +List<U32>, ok: Bool) -> Result<&2, &2, TranscriptError, KeyedContentCommitment>:
  match ok:
    case True{}:
      Done{PointCommitment{c}}
    case False{}:
      Fail{BadIdentityKey{}}

def commitment_point(+c: +List<U32>) -> Result<&2, &2, TranscriptError, KeyedContentCommitment>:
  # Point-form commitment (BRC-369 section 2.2.2). Shape only: SEC compressed
  # shape is checked; the on-curve check belongs to the crypto backend.
  +ok = compressed_shape(c)
  commitment_point.gate(c, ok)

type ReleaseCondition is Data:
  PaymentCondition{}
  GateCondition{}

type ReleaseOn is Data:
  OnReceipt{}
  OnBroadcast{}
  OnConfirmation{}

type KeyedPayee is Data:
  KeyedPayee{handle: String, share_bps: U32}

def payees_go(+payees: +List<KeyedPayee>, acc: U32, seen: Bool, ok: Bool) -> Bool:
  # BRC-369 section 7.2.1: at least one payee, each share <= 10000 basis
  # points, and the shares MUST sum to exactly 10000. The running sum never
  # exceeds 10000 + 10000 when every share passes its bound, so the U32
  # addition cannot wrap; when a share fails the bound, `ok` stays False and
  # the candidate is never trusted.
  match payees:
    case Nil{}:
      seen && ok && U32.is_eq(acc, 10000)
    case KeyedPayee{handle, share_bps} <> rest:
      +share_ok = U32.is_le(share_bps, 10000)
      +candidate = (acc + share_bps : U32)
      +fits = share_ok && U32.is_le(candidate, 10000)
      payees_go(rest, candidate, True{}, ok && fits)

def payees_total_share_ok(+payees: +List<KeyedPayee>) -> Bool:
  payees_go(payees, 0, False{}, True{})

def payee_share_ok(+p: KeyedPayee) -> Bool:
  match p:
    case KeyedPayee{handle, share_bps}:
      U32.is_le(share_bps, 10000)

# ------------------------------------------------------------------------------
# Form 4: BRC-85 PIKE (proven identity key exchange) records.
# BRC-85 defines NO wire encoding. Paymail transport/discovery, ECDH, TOTP
# and the add-contact/confirm flows are ports. What is checked here is only
# the SHAPE of the portable records both parties must hold.
# ------------------------------------------------------------------------------

def in_u32(+x: U32, +lo: U32, +hi: U32) -> Bool:
  U32.is_le(lo, x) && U32.is_le(x, hi)

def pike_string_go(+s: String, seen_at: Bool, seen_any: Bool, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      seen_at && seen_any && ok
    case SCon{Chr{c}, t}:
      +printable = in_u32(c, 33, 126)
      pike_string_go(t, seen_at || U32.is_eq(c, 64), True{}, ok && printable)

def pike_string_ok(+s: String) -> Bool:
  # Opaque identifier guard: non-empty, all printable ASCII (33..126),
  # at least one '@'. NOT a paymail grammar check: paymail resolution is an
  # adapter duty and its syntax is deliberately not re-specified here.
  pike_string_go(s, False{}, False{}, True{})

type PikeHash is Data:
  PikeHash{bytes: +List<U32>}

def pike_hash.go(+h: +List<U32>, r: Result<&2, &2, TranscriptError, +List<U32>>) -> Result<&2, &2, TranscriptError, PikeHash>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{bytes}:
      Done{PikeHash{bytes}}

def pike_hash(+h: +List<U32>) -> Result<&2, &2, TranscriptError, PikeHash>:
  # The PIKE "random hash" is a 32-byte value naming the contact pair inside
  # the add-contact flow. Accepted as a raw byte string of exactly 32 bytes.
  pike_hash.go(h, hash32(h))

type PikeContact is Data:
  PikeContact{paymail: String, hash: PikeHash, key: +List<U32>}

def pike_contact.key(+paymail: String, +h: PikeHash, +key: +List<U32>, ok: Bool) -> Result<&2, &2, TranscriptError, PikeContact>:
  match ok:
    case True{}:
      Done{PikeContact{paymail, h, key}}
    case False{}:
      Fail{BadIdentityKey{}}

def pike_contact.hash(+paymail: String, +h: Result<&2, &2, TranscriptError, PikeHash>, +key: +List<U32>) -> Result<&2, &2, TranscriptError, PikeContact>:
  match h:
    case Fail{e}:
      Fail{e}
    case Done{pp}:
      +ok = compressed_shape(key)
      pike_contact.key(paymail, pp, key, ok)

def pike_contact.paymail(+paymail: String, ok: Bool, +hash: +List<U32>, +key: +List<U32>) -> Result<&2, &2, TranscriptError, PikeContact>:
  match ok:
    case False{}:
      Fail{BadPayee{}}
    case True{}:
      pike_contact.hash(paymail, pike_hash(hash), key)

def pike_contact(+paymail: String, +hash: +List<U32>, +key: +List<U32>) -> Result<&2, &2, TranscriptError, PikeContact>:
  +ok = pike_string_ok(paymail)
  pike_contact.paymail(paymail, ok, hash, key)

def totp_end.gate2(+s: String, ok2: Bool) -> Result<&2, &2, TranscriptError, String>:
  match ok2:
    case True{}:
      Done{s}
    case False{}:
      Fail{BadEncoding{}}

def totp_end.gate(+s: String, +n: Nat, ok: Bool) -> Result<&2, &2, TranscriptError, String>:
  match ok:
    case False{}:
      Fail{BadEncoding{}}
    case True{}:
      +long_enough = Nat.is_ge(n, 6n)
      +short_enough = Nat.is_le(n, 8n)
      totp_end.gate2(s, long_enough && short_enough)

def totp_go(+s: String, n: Nat, ok: Bool) -> Result<&2, &2, TranscriptError, String>:
  match s:
    case SNil{}:
      totp_end.gate(s, n, ok)
    case SCon{Chr{c}, t}:
      +digit = in_u32(c, 48, 57)
      totp_go(t, (n + 1n : Nat), ok && digit)

def totp_code(+s: String) -> Result<&2, &2, TranscriptError, String>:
  # TOTP code shape: 6 to 8 ASCII decimal digits. The length window is a
  # local policy bound, not a BRC-85 rule; generation and comparison are
  # ports (RFC 6238). A wrong-length or non-digit code is rejected.
  totp_go(s, 0n, True{})

# ------------------------------------------------------------------------------
# Explicit ports with typed unavailable results.
# Every external operation the named BRCs require (crypto, network, storage,
# clock, TOTP, UI) is declared here ONCE as an availability constant; the
# typed MissingDependency result is returned by any attempt. None of these
# are booleans a caller can assert, and none of them authenticate anything.
# ------------------------------------------------------------------------------

type PortAvailability is Data:
  Available{}
  Unavailable{}

def signature_verification_availability() -> PortAvailability:
  Available{}

def encryption_availability() -> PortAvailability:
  Available{}

def ecdh_availability() -> PortAvailability:
  Available{}

def totp_availability() -> PortAvailability:
  Unavailable{}

def network_availability() -> PortAvailability:
  Unavailable{}

def storage_availability() -> PortAvailability:
  Unavailable{}

def clock_availability() -> PortAvailability:
  Unavailable{}

def ui_availability() -> PortAvailability:
  Unavailable{}

def missing_crypto() -> Result<&2, &2, TranscriptError, Unit>:
  # The single typed "backend missing" outcome for unavailable host ports (e.g. TOTP).
  Fail{MissingDependency{}}

def transcript_unavailable() -> Result<&2, &2, TranscriptError, +List<U32>>:
  # Explicit unavailable outcome for host-dependent transcript operations.
  Fail{MissingDependency{}}

# ==============================================================================
# Verified BRC-77 / BRC-78 / BRC-85 / BRC-369 cryptographic operations
# ==============================================================================

type KeyedReleaseError is Data:
  CiphertextHashMismatch{}
  CommitmentMismatch{}
  DecryptionTagFailed{}
  InvalidKey{}
  InvalidSignature{}
  InvalidEnvelope{}
  InvalidPayees{}
  InvalidAmount{}

def verify_brc77_envelope.parsed(parsed: Result<&2, &2, MsgReal.MsgError, MsgReal.SignedEnvelope>, +message: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgReal.MsgError, MsgReal.AuthenticatedSigned>:
  match parsed:
    case Fail{e}:
      Fail{e}
    case Done{env}:
      MsgReal.verify_signed(message, env, recipient_priv)

def verify_brc77_envelope(+message: +List<U32>, +envelope_bytes: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgReal.MsgError, MsgReal.AuthenticatedSigned>:
  verify_brc77_envelope.parsed(MsgReal.parse_signed(envelope_bytes), message, recipient_priv)

def decrypt_brc78_envelope.parsed(parsed: Result<&2, &2, MsgReal.MsgError, MsgReal.EncryptedEnvelope>, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgReal.MsgError, MsgReal.DecryptedEnvelope>:
  match parsed:
    case Fail{e}:
      Fail{e}
    case Done{env}:
      MsgReal.decrypt_encrypted(env, recipient_priv)

def decrypt_brc78_envelope(+envelope_bytes: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgReal.MsgError, MsgReal.DecryptedEnvelope>:
  decrypt_brc78_envelope.parsed(MsgReal.parse_encrypted(envelope_bytes), recipient_priv)

# --- Shared checked secp256k1 helpers ---

def take_n.go(n: Nat, xs: +List<U32>, rev: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      List.reverse(&2, U32, rev)
    case _ Nil{}:
      List.reverse(&2, U32, rev)
    case 1n+p +h <> t:
      take_n.go(p, t, Con{h, rev})

def take_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  take_n.go(n, xs, Nil{})

def drop_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      xs
    case _ Nil{}:
      Nil{}
    case 1n+p _ <> t:
      drop_n(p, t)

def ecdh_x.norm(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadIdentityKey{}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{BadIdentityKey{}}
        case SecpLimb.Jacobian{x, y, _}:
          Done{drop_n(1n, Sec.encode_sec_pubkey(x, y))}

def ecdh_x.pub(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, s: Scalar.Scalar256) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadIdentityKey{}}
    case Done{Sec.SecPubKey{x, y}}:
      +kg = SecpLimb.ScalarMulBits(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(s)), Brc42Limb.pub_point(x, y))
      ecdh_x.norm(SecpLimb.affine_normalize(kg))

def ecdh_x.scalar(m: Maybe<&1, Scalar.Scalar256>, +peer_pub: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadIdentityKey{}}
    case Some{+s}:
      ecdh_x.pub(Sec.decode_sec_pubkey(peer_pub), s)

def ecdh_x.bytes(ok: Bool, +local_priv: +List<U32>, +peer_pub: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      ecdh_x.scalar(Scalar.secret_from_bytes(local_priv), peer_pub)

# BRC-85 PIKE: real secp256k1 on-curve contact check & ECDH shared secret
def verify_pike_contact.curve(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +c: PikeContact) -> Result<&2, &2, TranscriptError, PikeContact>:
  match r:
    case Done{_}:
      Done{c}
    case Fail{_}:
      Fail{BadIdentityKey{}}

def verify_pike_contact.shape(r: Result<&2, &2, TranscriptError, PikeContact>, +key: +List<U32>) -> Result<&2, &2, TranscriptError, PikeContact>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c}:
      verify_pike_contact.curve(Sec.decode_sec_pubkey(key), c)

def verify_pike_contact(+paymail: String, +hash: +List<U32>, +key: +List<U32>) -> Result<&2, &2, TranscriptError, PikeContact>:
  verify_pike_contact.shape(pike_contact(paymail, hash, key), key)

def pike_shared_secret(+local_priv: +List<U32>, +peer_pub: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  ecdh_x.bytes(Validated.bytes_ok(local_priv) && Validated.bytes_ok(peer_pub), local_priv, peer_pub)

# --- BRC-369 checked content id, commitment, split keys, decryption, descriptor, release, payee split ---

def keyed_content_id_checked.gate(ok: Bool, +canonical_descriptor: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadEncoding{}}
    case True{}:
      Done{Hash.sha256(canonical_descriptor)}

def keyed_content_id_checked(+canonical_descriptor: +List<U32>) -> Result<&2, &2, TranscriptError, +List<U32>>:
  keyed_content_id_checked.gate(Validated.bytes_ok(canonical_descriptor), canonical_descriptor)

def verify_keyed_commitment.eq(ok: Bool) -> Result<&2, &2, KeyedReleaseError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{CommitmentMismatch{}}

def verify_keyed_commitment.point_pub(pub_res: Result<&2, &2, Common.Diagnostic, +List<U32>>, curve_ok: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +expected_sec: +List<U32>) -> Result<&2, &2, KeyedReleaseError, Unit>:
  match pub_res curve_ok:
    case Done{actual_sec} Done{_}:
      verify_keyed_commitment.eq(bytes_eq(actual_sec, expected_sec))
    case _ _:
      Fail{CommitmentMismatch{}}

def verify_keyed_commitment.digest_ok(ok: Bool, +k: +List<U32>, +expected: +List<U32>) -> Result<&2, &2, KeyedReleaseError, Unit>:
  match ok:
    case False{}:
      Fail{CommitmentMismatch{}}
    case True{}:
      verify_keyed_commitment.eq(bytes_eq(Hash.sha256(List.append(&2, U32, keyed_commitment_domain(), k)), expected))

def verify_keyed_commitment.scalar(m: Maybe<&1, Scalar.Scalar256>, +k: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, Unit>:
  match m commitment:
    case None{} _:
      Fail{InvalidKey{}}
    case Some{+s} DigestCommitment{expected}:
      verify_keyed_commitment.digest_ok(Validated.bytes_ok(expected) && exactly(32n, expected), k, expected)
    case Some{+s} PointCommitment{expected_sec}:
      verify_keyed_commitment.point_pub(Brc43Contract.pub_from_scalars(Some{s}), Sec.decode_sec_pubkey(expected_sec), expected_sec)

def verify_keyed_commitment.bytes(ok: Bool, +k: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, Unit>:
  match ok:
    case False{}:
      Fail{InvalidKey{}}
    case True{}:
      verify_keyed_commitment.scalar(Scalar.secret_from_bytes(k), k, commitment)

def verify_keyed_commitment(+k: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, Unit>:
  verify_keyed_commitment.bytes(Validated.bytes_ok(k) && exactly(32n, k), k, commitment)

# BRC-369 §6.4: Additive split keys k_1 + ... + k_m = k (mod n) with K_i = k_i*G and K = k*G
def verify_split_shares.finish(is_zero: Bool, +acc: Scalar.Scalar256, +aggregate_point: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match is_zero:
    case True{}:
      Fail{InvalidKey{}}
    case False{}:
      do Result<&2, &2, KeyedReleaseError, +List<U32>>:
        +k_bytes : +List<U32> <- Done{Scalar.scalar_to_be_bytes(acc)}
        _ : Unit <- verify_keyed_commitment(k_bytes, PointCommitment{aggregate_point})
        return k_bytes

def verify_split_one.scalar(m: Maybe<&1, Scalar.Scalar256>, +share: +List<U32>, +k_pt: +List<U32>) -> Result<&2, &2, KeyedReleaseError, Scalar.Scalar256>:
  match m:
    case None{}:
      Fail{InvalidKey{}}
    case Some{+s}:
      do Result<&2, &2, KeyedReleaseError, Scalar.Scalar256>:
        _ : Unit <- verify_keyed_commitment(share, PointCommitment{k_pt})
        return s

def verify_split_one(+share: +List<U32>, +k_pt: +List<U32>) -> Result<&2, &2, KeyedReleaseError, Scalar.Scalar256>:
  verify_split_one.scalar(Scalar.secret_from_bytes(share), share, k_pt)

def verify_split_shares.loop(shares: +List<+List<U32>>, pts: +List<+List<U32>>, +acc: Scalar.Scalar256, +aggregate_point: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match shares pts:
    case Nil{} Nil{}:
      verify_split_shares.finish(Scalar.scalar_is_zero(acc), acc, aggregate_point)
    case +sh <> sh_t +pt <> pt_t:
      do Result<&2, &2, KeyedReleaseError, +List<U32>>:
        s : Scalar.Scalar256 <- verify_split_one(sh, pt)
        out : +List<U32> <- verify_split_shares.loop(sh_t, pt_t, Scalar.add256s(acc, s), aggregate_point)
        return out
    case _ _:
      Fail{CommitmentMismatch{}}

def verify_split_key_shares(shares: +List<+List<U32>>, share_commitments: +List<+List<U32>>, +aggregate_point: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match shares share_commitments:
    case Nil{} _:
      Fail{InvalidKey{}}
    case _ Nil{}:
      Fail{CommitmentMismatch{}}
    case +sh <> sh_t +pt <> pt_t:
      do Result<&2, &2, KeyedReleaseError, +List<U32>>:
        s : Scalar.Scalar256 <- verify_split_one(sh, pt)
        out : +List<U32> <- verify_split_shares.loop(sh_t, pt_t, s, aggregate_point)
        return out

# BRC-369 §5.3: Verification in exact order (1. ciphertext hash -> 2. commitment -> 3. AES-256-GCM tag)
def decrypt_keyed_seg.gcm(r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match r:
    case Done{pt}:
      Done{pt}
    case Fail{_}:
      Fail{DecryptionTagFailed{}}

def decrypt_keyed_seg.iv(iv_res: Result<&2, &2, TranscriptError, +List<U32>>, +sym_key: +List<U32>, +seg_ct: +List<U32>, +seg_tag: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match iv_res:
    case Fail{_}:
      Fail{InvalidEnvelope{}}
    case Done{iv}:
      decrypt_keyed_seg.gcm(Aes.aes_gcm_decrypt(seg_ct, seg_tag, iv, sym_key, Nil{}))

def decrypt_keyed_seg.bytes(ok: Bool, +k: +List<U32>, +salt: +List<U32>, index: U64.U64, +seg_ct: +List<U32>, +seg_tag: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match ok:
    case False{}:
      Fail{InvalidEnvelope{}}
    case True{}:
      +sym_key = Hash.sha256(List.append(&2, U32, keyed_symmetric_domain(), k))
      decrypt_keyed_seg.iv(segment_iv(salt, index), sym_key, seg_ct, seg_tag)

def check_ct_hash.eq(ok: Bool) -> Result<&2, &2, KeyedReleaseError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{CiphertextHashMismatch{}}

def check_ct_hash(+expected_ct_hash: +List<U32>, +full_ct: +List<U32>) -> Result<&2, &2, KeyedReleaseError, Unit>:
  +ok = Validated.bytes_ok(expected_ct_hash) && exactly(32n, expected_ct_hash) && Validated.bytes_ok(full_ct) && bytes_eq(Hash.sha256(full_ct), expected_ct_hash)
  check_ct_hash.eq(ok)

def verify_and_decrypt_keyed_segment(+k: +List<U32>, +commitment: KeyedContentCommitment, +expected_ct_hash: +List<U32>, +full_ct: +List<U32>, +salt: +List<U32>, index: U64.U64, +seg_ct: +List<U32>, +seg_tag: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  do Result<&2, &2, KeyedReleaseError, +List<U32>>:
    _ : Unit <- check_ct_hash(expected_ct_hash, full_ct)
    _ : Unit <- verify_keyed_commitment(k, commitment)
    pt : +List<U32> <- decrypt_keyed_seg.bytes(Validated.bytes_ok(seg_ct) && Validated.bytes_ok(seg_tag) && exactly(16n, seg_tag), k, salt, index, seg_ct, seg_tag)
    return pt

# BRC-369 §4.2: Descriptor canonical SHA-256 content id & ECDSA author verification
def verify_descriptor_sig.ecdsa(r: Result<&2, &2, Ecl.EcdsaLimbError, Bool>, +content_id: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match r:
    case Done{True{}}:
      Done{content_id}
    case _:
      Fail{InvalidSignature{}}

def verify_descriptor_sig.parsed(der: Result<&2, &2, Der.DerError, Der.DerSignature>, curve: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +content_id: +List<U32>, +author_sec: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match der curve:
    case Done{Der.DerSig{r, s}} Done{_}:
      verify_descriptor_sig.ecdsa(Ecl.ecdsa_verify(content_id, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), author_sec, False{}), content_id)
    case _ _:
      Fail{InvalidSignature{}}

def verify_descriptor_sig.bytes(ok: Bool, +canonical_descriptor: +List<U32>, +author_sec: +List<U32>, +signature_der: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match ok:
    case False{}:
      Fail{InvalidSignature{}}
    case True{}:
      verify_descriptor_sig.parsed(Der.der_parse(signature_der), Sec.decode_sec_pubkey(author_sec), Hash.sha256(canonical_descriptor), author_sec)

def verify_keyed_descriptor_signature(+canonical_descriptor: +List<U32>, +author_sec: +List<U32>, +signature_der: +List<U32>) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  verify_descriptor_sig.bytes(Validated.bytes_ok(canonical_descriptor) && Validated.bytes_ok(author_sec) && Validated.bytes_ok(signature_der), canonical_descriptor, author_sec, signature_der)

# BRC-369 §5.2: Key release envelope decryption under [2, "keyed content release"]
def release_version_ok(+ver: +List<U32>) -> Bool:
  bytes_eq(ver, encrypted_version_sdk()) || bytes_eq(ver, encrypted_version_brc()) || bytes_eq(ver, encrypted_version_brc369_release())

def open_release.pt(r: Result<&2, &2, Aes.GcmError, +List<U32>>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{DecryptionTagFailed{}}
    case Done{+k}:
      do Result<&2, &2, KeyedReleaseError, +List<U32>>:
        _ : Unit <- verify_keyed_commitment(k, commitment)
        return k

def open_release.sym(sym_res: Result<&2, &2, TranscriptError, +List<U32>>, +ct_wire: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match sym_res:
    case Fail{_}:
      Fail{InvalidEnvelope{}}
    case Done{sym_key}:
      +iv = take_n(32n, ct_wire)
      +rest = drop_n(32n, ct_wire)
      +rest_len = List.length(&2, U32, rest)
      +ct_len = Nat.sub(rest_len, 16n)
      +ct = take_n(ct_len, rest)
      +tag = drop_n(ct_len, rest)
      open_release.pt(Aes.aes_gcm_decrypt(ct, tag, iv, sym_key, Nil{}), commitment)

def open_release.children(cpriv: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>, cpub: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>, +ct_wire: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match cpriv cpub:
    case Done{priv_c} Done{pub_c}:
      open_release.sym(ecdh_x.bytes(True{}, priv_c, pub_c), ct_wire, commitment)
    case _ _:
      Fail{InvalidEnvelope{}}

def open_release.invoice(inv_res: Result<&2, &2, TranscriptError, +List<U32>>, +recipient_priv: +List<U32>, +sender_sec: +List<U32>, +ct_wire: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match inv_res:
    case Fail{_}:
      Fail{InvalidEnvelope{}}
    case Done{+invoice}:
      open_release.children(
        Brc42Limb.brc42_child_private(recipient_priv, sender_sec, invoice),
        Brc42Limb.brc42_child_public(recipient_priv, sender_sec, invoice),
        ct_wire,
        commitment
      )

def open_release.check(ok: Bool, +recipient_priv: +List<U32>, +sender_sec: +List<U32>, +release_kid: +List<U32>, +ct_wire: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match ok:
    case False{}:
      Fail{InvalidEnvelope{}}
    case True{}:
      open_release.invoice(keyed_content_release_invoice(release_kid), recipient_priv, sender_sec, ct_wire, commitment)

def open_release.keys(rec_pub: Result<&2, &2, Common.Diagnostic, +List<U32>>, snd_curve: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, kid_res: Result<&2, &2, TranscriptError, +List<U32>>, +recipient_priv: +List<U32>, +expected_sender_sec: +List<U32>, +envelope_bytes: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match rec_pub snd_curve kid_res:
    case Done{rec_sec} Done{_} Done{+release_kid}:
      +ver = take_n(4n, envelope_bytes)
      +sender = take_n(33n, drop_n(4n, envelope_bytes))
      +recipient = take_n(33n, drop_n(37n, envelope_bytes))
      +kid = take_n(32n, drop_n(70n, envelope_bytes))
      +ct_wire = drop_n(102n, envelope_bytes)
      +hdr_ok = release_version_ok(ver) && bytes_eq(sender, expected_sender_sec) && bytes_eq(recipient, rec_sec) && bytes_eq(kid, release_kid) && Validated.count_at_least(48n, ct_wire)
      open_release.check(hdr_ok, recipient_priv, expected_sender_sec, release_kid, ct_wire, commitment)
    case _ _ _:
      Fail{InvalidEnvelope{}}

def open_release.bytes(ok: Bool, +recipient_priv: +List<U32>, +expected_sender_sec: +List<U32>, +content_id: +List<U32>, +epoch: U32, +envelope_bytes: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  match ok:
    case False{}:
      Fail{InvalidEnvelope{}}
    case True{}:
      open_release.keys(
        Brc43Contract.pub_from_scalars(Scalar.secret_from_bytes(recipient_priv)),
        Sec.decode_sec_pubkey(expected_sender_sec),
        keyed_release_key_id(content_id, epoch),
        recipient_priv,
        expected_sender_sec,
        envelope_bytes,
        commitment
      )

def open_keyed_release_envelope(+recipient_priv: +List<U32>, +expected_sender_sec: +List<U32>, +content_id: +List<U32>, +epoch: U32, +envelope_bytes: +List<U32>, +commitment: KeyedContentCommitment) -> Result<&2, &2, KeyedReleaseError, +List<U32>>:
  +ok = Validated.bytes_ok(recipient_priv) && Validated.bytes_ok(expected_sender_sec) && Validated.bytes_ok(envelope_bytes) && Validated.count_at_least(150n, envelope_bytes)
  open_release.bytes(ok, recipient_priv, expected_sender_sec, content_id, epoch, envelope_bytes, commitment)

# BRC-369 §7.2.3: Exact overflow-free integer satoshi payee division (up to 21M BSV cap)
type Div10000 is Data:
  Div10000{q2: U32, q1: U32, q0: U32, rem: U32}

def u64_div_10000(x: U64.U64) -> Div10000:
  match x:
    case U64.U64{+lo, +hi}:
      +w3 = U32.shrn(hi, 16n)
      +w2 = U32.and(hi, 65535)
      +w1 = U32.shrn(lo, 16n)
      +w0 = U32.and(lo, 65535)
      +t2 = ((w3 * 65536 : U32) + w2 : U32)
      +q2 = (t2 / 10000 : U32)
      +r2 = (t2 % 10000 : U32)
      +t1 = ((r2 * 65536 : U32) + w1 : U32)
      +q1 = (t1 / 10000 : U32)
      +r1 = (t1 % 10000 : U32)
      +t0 = ((r1 * 65536 : U32) + w0 : U32)
      +q0 = (t0 / 10000 : U32)
      +r0 = (t0 % 10000 : U32)
      Div10000{q2, q1, q0, r0}

def u64_fst(pair: (U64.U64 & Bool)) -> U64.U64:
  match pair:
    case (v, _):
      v

def u64_lo(x: U64.U64) -> U32:
  match x:
    case U64.U64{lo, _}:
      lo

def payee_base_share(+d: Div10000, +bps: U32) -> U64.U64:
  match d:
    case Div10000{q2, q1, q0, rem}:
      +p0 = (q0 * bps : U32)
      +p1 = ((q1 * bps : U32) + U32.shrn(p0, 16n) : U32)
      +p2 = ((q2 * bps : U32) + U32.shrn(p1, 16n) : U32)
      +prod_lo = ((U32.and(p1, 65535) * 65536 : U32) + U32.and(p0, 65535) : U32)
      +extra = ((rem * bps : U32) / 10000 : U32)
      u64_fst(U64.add_with_flags(U64.U64{prod_lo, p2}, U64.U64{extra, 0}))

def payee_bases.go(payees: +List<KeyedPayee>, +d: Div10000, rev: +List<U64.U64>, acc: U64.U64) -> (+List<U64.U64> & U64.U64):
  match payees:
    case Nil{}:
      (List.reverse(&2, U64.U64, rev), acc)
    case KeyedPayee{_, +bps} <> rest:
      +base = payee_base_share(d, bps)
      payee_bases.go(rest, d, Con{base, rev}, u64_fst(U64.add_with_flags(acc, base)))

def add_one_if(has_rem: Bool, +h: U64.U64) -> U64.U64:
  match has_rem:
    case False{}:
      h
    case True{}:
      u64_fst(U64.add_with_flags(h, U64.U64{1, 0}))

def dec_if(has_rem: Bool, +rem: U32) -> U32:
  match has_rem:
    case False{}:
      0
    case True{}:
      U32.sub(rem, 1)

def distribute_rem.go(xs: +List<U64.U64>, +rem: U32, rev: +List<U64.U64>) -> +List<U64.U64>:
  match xs:
    case Nil{}:
      List.reverse(&2, U64.U64, rev)
    case +h <> t:
      +has = U32.is_lt(0, rem)
      distribute_rem.go(t, dec_if(has, rem), Con{add_one_if(has, h), rev})

def divide_payee_satoshis.finish(pair: (+List<U64.U64> & U64.U64), total_sats: U64.U64) -> Result<&2, &2, KeyedReleaseError, +List<U64.U64>>:
  match pair:
    case (bases, sum_base):
      Done{distribute_rem.go(bases, u64_lo(u64_fst(U64.sub_with_flags(total_sats, sum_base))), Nil{})}

def divide_payee_satoshis.payees(ok: Bool, +total_sats: U64.U64, +payees: +List<KeyedPayee>) -> Result<&2, &2, KeyedReleaseError, +List<U64.U64>>:
  match ok:
    case False{}:
      Fail{InvalidPayees{}}
    case True{}:
      divide_payee_satoshis.finish(payee_bases.go(payees, u64_div_10000(total_sats), Nil{}, U64.U64{0, 0}), total_sats)

def divide_payee_satoshis.cap(cmp: Cmp, total_sats: U64.U64, +payees: +List<KeyedPayee>) -> Result<&2, &2, KeyedReleaseError, +List<U64.U64>>:
  match cmp:
    case GT{}:
      Fail{InvalidAmount{}}
    case _:
      divide_payee_satoshis.payees(payees_total_share_ok(payees), total_sats, payees)

def divide_payee_satoshis(+total_sats: U64.U64, +payees: +List<KeyedPayee>) -> Result<&2, &2, KeyedReleaseError, +List<U64.U64>>:
  # BRC-12 satoshi cap: 2,100,000,000,000,000 = 488944 * 2^32 + 1510424576
  divide_payee_satoshis.cap(U64.cmp_u64(total_sats, U64.U64{1510424576, 488944}), total_sats, payees)
