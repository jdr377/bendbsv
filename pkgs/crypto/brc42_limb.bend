import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ./scalar256.bend as Scalar
import ./secp256k1_limb.bend as SecpLimb
import ./public_key.bend as Sec
import ./hmac.bend as Hmac
import ../primitives/fe256.bend as Fe256
import ./inverse256.bend as Inverse

# ==============================================================================
# BRC-42 Key Derivation Scheme (full-width) — bsv-plan-brc42-real
#
# Reference (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/key-derivation/0042.md (BKDS: identity keys on
#     secp256k1; shared secret = point multiplication of one party's master
#     private key with the counterparty's master public key; HMAC-SHA256 over
#     UTF-8 invoice bytes with the shared secret's SEC-compressed encoding as
#     the key; the 256-bit HMAC converts to a scalar by big-endian encoding
#     and reduction mod N; public derivation adds tweak*G to the counterparty
#     public key; private derivation adds the tweak mod N to the recipient's
#     master private key)
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/PrivateKey.ts
#     (deriveSharedSecret: key.mulCT(this); deriveChild: sharedSecret =
#      deriveSharedSecret(publicKey); invoiceNumberBin = UTF-8 bytes;
#      hmac = sha256hmac(sharedSecret.encode(true), invoiceNumberBin);
#      new PrivateKey(this.add(new BigNumber(hmac)).mod(curve.n)))
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/PublicKey.ts
#     (deriveChild: same shared point; hmac identical; point = G * BigNumber(hmac);
#      finalPoint = this + point)
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/Hash.ts
#     (sha256hmac: raw HMAC-SHA256 over byte strings)
#
# Trust boundary:
#   * The private key enters ONLY as bytes through Scalar.secret_from_bytes:
#     length 32, bytes <= 255, 1 <= d < n. Zero or >= n rejects
#     Fail{PrivateKeyInvalid{}} before any curve arithmetic.
#   * The counterparty public key enters ONLY through Sec.decode_sec_pubkey:
#     prefix allow-list {02,03,04}, x/y < p, on-curve validation, compressed
#     y-recovery with prefix parity — exactly the verifier's path.
#   * The invoice is an OPAQUE UTF-8 byte string: length is unbounded, bytes
#     must be <= 255 (Fail{BadInvoice{}} otherwise); no decoding, no
#     normalization, no validation of content. Empty invoices are legal.
#     Non-ASCII invoices are legal (they are simply more bytes).
#   * The shared point is computed over the limb backend (fe256 coordinates,
#     Jacobian arithmetic), normalized to affine, and encoded as the
#     SEC-compressed key bytes — the same bytes the reference (and any other
#     independent implementation, e.g. the python-ecdsa oracle in
#     .scratch/brc42_oracle.py) feeds to HMAC-SHA256.
#   * The tweak is the FULL 32-byte HMAC reduced mod n via
#     digest_to_scalar (256-bit reduction, NOT first-byte and NOT unreduced
#     arithmetic — the reference's add-then-mod is equivalent to reduce-then-
#     add for the private case, and point-mul by the unreduced HMAC equals
#     point-mul by the reduced tweak for the public case).
#   * child_priv = (master_priv + tweak) mod n — Scalar.add256s.
#   * child_pub  = pub + tweak*G — CheckedAdd of the decoded pub with
#     ScalarMulBits over the limb backend.
#   * If the derived public point is the point at infinity (possible only
#     when pub == -(tweak*G), probability 2^-128-ish), the outcome is
#     Fail{Internal{}} — fail-closed, never a fabricated key. The matching
#     scalar sum of zero is rejected by private derivation as well.
#   * The toy module remains untouched at pkgs/crypto/brc42.bend and its
#     laws keep the old (toy, p=13) semantics; this module is the real one.
# ==============================================================================

type Brc42Error is Data:
  PrivateKeyInvalid{}
  PublicKeyInvalid{}
  BadInvoice{}
  Internal{}

def pub_point.go(x: Fe256.Fe256, y: Fe256.Fe256) -> SecpLimb.Point:
  SecpLimb.Jacobian{x, y, Fe256.one256()}

def pub_point(+xk: Fe256.Fe256, +yk: Fe256.Fe256) -> SecpLimb.Point:
  pub_point.go(xk, yk)

def brc42_tweak.hmac(+invoice: +List<U32>, +shared_sec: +List<U32>) -> Result<&2, &2, Brc42Error, Scalar.Scalar256>:
  Done{Scalar.digest_to_scalar(Hmac.hmac_sha256(shared_sec, invoice))}

def brc42_tweak.shared(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>, +invoice: +List<U32>) -> Result<&2, &2, Brc42Error, Scalar.Scalar256>:
  match r:
    case Fail{e}:
      Fail{Internal{}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{Internal{}}
        case SecpLimb.Jacobian{x, y, z}:
          brc42_tweak.hmac(invoice, Sec.encode_sec_pubkey(x, y))

def brc42_tweak.k.done(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +priv_scalar: Scalar.Scalar256, +invoice: +List<U32>) -> Result<&2, &2, Brc42Error, Scalar.Scalar256>:
  match r:
    case Fail{e}:
      Fail{PublicKeyInvalid{}}
    case Done{q}:
      match q:
        case Sec.SecPubKey{x, y}:
          +kg = SecpLimb.ScalarMulBits(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(priv_scalar)), pub_point(x, y))
          brc42_tweak.shared(SecpLimb.affine_normalize(kg), invoice)

def brc42_tweak.k(m: Maybe<Scalar.Scalar256>, +pub_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, Brc42Error, Scalar.Scalar256>:
  match m:
    case None{}:
      Fail{PrivateKeyInvalid{}}
    case Some{+priv_scalar}:
      brc42_tweak.k.done(Sec.decode_sec_pubkey(pub_sec), priv_scalar, invoice)

def brc42_tweak.inv(ok: Bool, +priv: +List<U32>, +pub_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, Brc42Error, Scalar.Scalar256>:
  match ok:
    case False{}:
      Fail{BadInvoice{}}
    case True{}:
      brc42_tweak.k(Scalar.secret_from_bytes(priv), pub_sec, invoice)

def brc42_tweak(+priv: +List<U32>, +pub_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, Brc42Error, Scalar.Scalar256>:
  brc42_tweak.inv(Validated.bytes_ok(invoice), priv, pub_sec, invoice)

def brc42_child_private.nonzero(+derived: Scalar.Scalar256, is_zero: Bool) -> Result<&2, &2, Brc42Error, +List<U32>>:
  match is_zero:
    case True{}:
      Fail{Internal{}}
    case False{}:
      Done{Scalar.scalar_to_be_bytes(derived)}

def brc42_child_private.enc(m: Maybe<Scalar.Scalar256>, +tweak: Scalar.Scalar256) -> Result<&2, &2, Brc42Error, +List<U32>>:
  match m:
    case None{}:
      Fail{PrivateKeyInvalid{}}
    case Some{+priv_scalar}:
      +derived = Scalar.add256s(priv_scalar, tweak)
      brc42_child_private.nonzero(derived, Scalar.scalar_is_zero(derived))

def brc42_child_private.go(t: Result<&2, &2, Brc42Error, Scalar.Scalar256>, +priv: +List<U32>) -> Result<&2, &2, Brc42Error, +List<U32>>:
  match t:
    case Fail{e}:
      Fail{e}
    case Done{tweak}:
      brc42_child_private.enc(Scalar.secret_from_bytes(priv), tweak)

def brc42_child_private(+priv: +List<U32>, +pub_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, Brc42Error, +List<U32>>:
  brc42_child_private.go(brc42_tweak(priv, pub_sec, invoice), priv)

def brc42_child_public.norm(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, Brc42Error, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{Internal{}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{Internal{}}
        case SecpLimb.Jacobian{x, y, z}:
          Done{Sec.encode_sec_pubkey(x, y)}

def brc42_child_public.sum(pt: SecpLimb.Point) -> Result<&2, &2, Brc42Error, +List<U32>>:
  brc42_child_public.norm(SecpLimb.affine_normalize(pt))

def brc42_child_public.add(+tweak: Scalar.Scalar256, m: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, Brc42Error, +List<U32>>:
  match m:
    case Fail{e}:
      Fail{PublicKeyInvalid{}}
    case Done{q}:
      match q:
        case Sec.SecPubKey{x, y}:
          brc42_child_public.sum(SecpLimb.CheckedAdd(pub_point(x, y), SecpLimb.ScalarMulBits(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(tweak)), SecpLimb.generator())))

def brc42_child_public.go(t: Result<&2, &2, Brc42Error, Scalar.Scalar256>, +pub_sec: +List<U32>) -> Result<&2, &2, Brc42Error, +List<U32>>:
  match t:
    case Fail{e}:
      Fail{e}
    case Done{tweak}:
      brc42_child_public.add(tweak, Sec.decode_sec_pubkey(pub_sec))

def brc42_child_public(+priv: +List<U32>, +pub_sec: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, Brc42Error, +List<U32>>:
  brc42_child_public.go(brc42_tweak(priv, pub_sec, invoice), pub_sec)
