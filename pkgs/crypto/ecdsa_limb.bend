import Base
import ../primitives/fe256.bend as Fe256
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ./scalar256.bend as Scalar
import ./public_key.bend as Sec
import ./secp256k1_limb.bend as SecpLimb
import ./inverse256.bend as Inverse
import ./rfc6979.bend as Rfc

# ==============================================================================
# Full-width ECDSA verification (bsv-plan-ecdsa-verify)
#
# Reference (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/ECDSA.ts
#     (verify: range checks r,s in [1, n-1]; w = s^{-1} mod n;
#      u1 = z*w mod n; u2 = r*w mod n; R = u1*G + u2*Q; point at infinity
#      rejects; affine x reduced mod n and compared to r)
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/BigNumber.ts
#     (modInvN / modMulN — the mod-n arithmetic is pkgs/crypto/scalar256.bend)
#
# Trust boundary (NO unchecked path exists):
#   * The digest MUST be exactly 32 octets. Digests are consumed in full by
#     reduce_bytes32 (all 32 bytes feed the reduction); no truncation, no
#     first-byte shortcut is reachable.
#   * The public key enters ONLY through Sec.decode_sec_pubkey, which pins
#     the SEC encoding, range-checks x,y < p and checks the curve equation;
#     an infinity point can never reach this module from bytes.
#   * r and s are range-checked 1 <= v < n (secret_from_bytes); zero r/s is
#     rejected explicitly; r == s == n is rejected (>= n).
#   * The point-at-infinity outcome (u1G + u2Q = O, incl. the constructed
#     r = n - z, s = 1 case) returns Done{False{}}, never a panic and never
#     a fabricated inverse — mirrors the reference and RFC-6979/SEC1.
#   * low-S is an EXPLICIT POLICY FLAG, not an unconditional DER rule:
#     low_s = False  -> any s in [1, n-1] verifies (math view);
#     low_s = True   -> s > halfN fails Fail{LowSPolicy{}} even when the
#                       signature is mathematically valid (malleability
#                       guard; BIP-62/BSV consensus side).
#   * DER is NOT parsed here: this module consumes (digest, r, s, sec)
#     already split; DER strict parsing lives in pkgs/crypto/der.bend
#     (bsv-plan-der), and the CHECKSIG wrapper (bsv-plan-script-checksig)
#     wires the two.
#   * No toy curve and no Nat magnitudes anywhere: scalars are Scalar256
#     (mont256s/mul256s domain), coordinates are Fe256 (limb field); the
#     affine x is compared via eq256s after fixed-width reduction
#     (x mod n == r is the ECDSA relation v = x_R mod n).
#
# ecdsa_verify(digest, r, s, pub_sec, low_s) -> Result<&2, &2, EcdsaLimbError, Bool>
#   Done{True{}}   verification succeeded
#   Done{False{}}  inputs well-formed; signature does not verify
#   Fail{...}      inputs malformed / out of range / policy violation —
#                  never a verifying zero sentinel
# ==============================================================================

type EcdsaLimbError is Data:
  MalformedDigest{}
  ScalarLength{}
  ZeroScalarR{}
  ZeroScalarS{}
  ScalarNotInRange{}
  LowSPolicy{}
  PublicKeyInvalid{}
  ScalarInverseFailed{}
  NormalizeFailed{}

# halfN = (n - 1) / 2  (n is odd);  low-S policy admits s <= halfN.
def half_n256() -> Scalar.Scalar256:
  Scalar.Scalar256{8352, 26651, 12102, 57321, 20509, 22436, 28275, 23895, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 32767}

def all_zero(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      True{}
    case Con{h, t}:
      match h:
        case 0:
          all_zero(t)
        case _:
          False{}

def low_s_violation(+s: Scalar.Scalar256) -> Bool:
  Scalar.lt256s(half_n256(), s)

def pub_point.go(x: Fe256.Fe256, y: Fe256.Fe256) -> SecpLimb.Point:
  SecpLimb.Jacobian{x, y, Fe256.one256()}

def pub_point(+xk: Fe256.Fe256, +yk: Fe256.Fe256) -> SecpLimb.Point:
  pub_point.go(xk, yk)

def ecdsa_pub.ok(+pub_sec: +List<U32>, q: Sec.SecPubKey) -> SecpLimb.Point:
  match q:
    case Sec.SecPubKey{x, y}:
      pub_point(x, y)

def digest32.spec(+ok: Bool, +digest: +List<U32>) -> Result<&2, &2, EcdsaLimbError, +List<U32>>:
  match ok:
    case True{}:
      Done{digest}
    case False{}:
      Fail{MalformedDigest{}}

def r_decode.gate_range(m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>:
  match m:
    case Some{s}:
      Done{s}
    case None{}:
      Fail{ScalarNotInRange{}}

def s_decode.gate_range(m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>:
  match m:
    case Some{s}:
      Done{s}
    case None{}:
      Fail{ScalarNotInRange{}}

def r_decode.zero(+z: Bool, +r_bs: +List<U32>) -> Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>:
  match z:
    case True{}:
      Fail{ZeroScalarR{}}
    case False{}:
      r_decode.gate_range(Scalar.secret_from_bytes(r_bs))

def s_decode.zero(+z: Bool, +s_bs: +List<U32>) -> Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>:
  match z:
    case True{}:
      Fail{ZeroScalarS{}}
    case False{}:
      s_decode.gate_range(Scalar.secret_from_bytes(s_bs))

def r_decode.len(+ok: Bool, +r_bs: +List<U32>) -> Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>:
  match ok:
    case True{}:
      r_decode.zero(all_zero(r_bs), r_bs)
    case False{}:
      Fail{ScalarLength{}}

def s_decode.len(+ok: Bool, +s_bs: +List<U32>) -> Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>:
  match ok:
    case True{}:
      s_decode.zero(all_zero(s_bs), s_bs)
    case False{}:
      Fail{ScalarLength{}}

def verify_core.final(+ax: Fe256.Fe256, +r_scalar: Scalar.Scalar256) -> Bool:
  Scalar.eq256s(Rfc.reduce_bytes32(Sec.fe256_to_be_bytes_reversed(ax)), r_scalar)

def norm_ok(+ax: Fe256.Fe256, +r_scalar: Scalar.Scalar256) -> Result<&2, &2, EcdsaLimbError, Bool>:
  Done{verify_core.final(ax, r_scalar)}

def norm_infinity.fin(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>, +r_scalar: Scalar.Scalar256) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match r:
    case Done{SecpLimb.Infinity{}}:
      Done{False{}}
    case Done{SecpLimb.Jacobian{ax, ay, az}}:
      norm_ok(ax, r_scalar)
    case Fail{e}:
      Fail{NormalizeFailed{}}

def norm_infinity(+p: SecpLimb.Point, +r_scalar: Scalar.Scalar256) -> Result<&2, &2, EcdsaLimbError, Bool>:
  norm_infinity.fin(SecpLimb.affine_normalize(p), r_scalar)

def point_after_mul(+q_point: SecpLimb.Point, +u1_fe: Fe256.Fe256, +u2_fe: Fe256.Fe256) -> SecpLimb.Point:
  SecpLimb.CheckedAdd(SecpLimb.ScalarMulBits(u1_fe, SecpLimb.generator()), SecpLimb.ScalarMulBits(u2_fe, q_point))

def point_step(+u1: Scalar.Scalar256, +u2: Scalar.Scalar256, +q_point: SecpLimb.Point) -> SecpLimb.Point:
  point_after_mul(q_point, Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(u1)), Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(u2)))

def scalar_step(+w: Scalar.Scalar256, +z: Scalar.Scalar256, +r_scalar: Scalar.Scalar256, +q_point: SecpLimb.Point) -> Result<&2, &2, EcdsaLimbError, Bool>:
  +u1 = Scalar.mul256s(z, w)
  +u2 = Scalar.mul256s(r_scalar, w)
  norm_infinity(point_step(u1, u2, q_point), r_scalar)

def wrap_inv_n256(m: Result<&2, &2, Inverse.InverseError, Scalar.Scalar256>) -> Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>:
  match m:
    case Done{w}:
      Done{w}
    case Fail{e}:
      Fail{ScalarInverseFailed{}}

def after_pub.signed_inv(m: Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>, +z: Scalar.Scalar256, +r_scalar: Scalar.Scalar256, +pub_pt: SecpLimb.Point) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{w}:
      scalar_step(w, z, r_scalar, pub_pt)

def after_pub.signed(+digest: +List<U32>, +pub_pt: SecpLimb.Point, +r_scalar: Scalar.Scalar256, +s_scalar: Scalar.Scalar256) -> Result<&2, &2, EcdsaLimbError, Bool>:
  +z = Rfc.reduce_bytes32(digest)
  after_pub.signed_inv(wrap_inv_n256(Inverse.inverse_n256(s_scalar)), z, r_scalar, pub_pt)

def after_pub.lows_gate(+violation: Bool, +digest: +List<U32>, +pub_pt: SecpLimb.Point, +r_scalar: Scalar.Scalar256, +s_scalar: Scalar.Scalar256) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match violation:
    case True{}:
      Fail{LowSPolicy{}}
    case False{}:
      after_pub.signed(digest, pub_pt, r_scalar, s_scalar)

def after_pub.lows_policy(+low_s: Bool, +digest: +List<U32>, +pub_pt: SecpLimb.Point, +r_scalar: Scalar.Scalar256, +s_scalar: Scalar.Scalar256) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match low_s:
    case True{}:
      after_pub.lows_gate(low_s_violation(s_scalar), digest, pub_pt, r_scalar, s_scalar)
    case False{}:
      after_pub.signed(digest, pub_pt, r_scalar, s_scalar)

def after_pub(+digest: +List<U32>, +pub_pt: SecpLimb.Point, r_s: Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>, +s_scalar: Scalar.Scalar256, +low_s: Bool) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match r_s:
    case Fail{e}:
      Fail{e}
    case Done{r_scalar}:
      after_pub.lows_policy(low_s, digest, pub_pt, r_scalar, s_scalar)

def after_s(+pub_pt: SecpLimb.Point, +digest: +List<U32>, r_s: Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>, s_s: Result<&2, &2, EcdsaLimbError, Scalar.Scalar256>, +low_s: Bool) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match s_s:
    case Fail{e}:
      Fail{e}
    case Done{s_scalar}:
      after_pub(digest, pub_pt, r_s, s_scalar, low_s)

def after_pubkey(+digest: +List<U32>, +pub_sec: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, +low_s: Bool, m: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match m:
    case Fail{e}:
      Fail{PublicKeyInvalid{}}
    case Done{q}:
      after_s(ecdsa_pub.ok(pub_sec, q), digest, r_decode.len(Sec.exactly_32(r_bs), r_bs), s_decode.len(Sec.exactly_32(s_bs), s_bs), low_s)

def decode_pub(+pub_sec: +List<U32>) -> Result<&2, &2, Sec.SecError, Sec.SecPubKey>:
  Sec.decode_sec_pubkey(pub_sec)

def after_digest.ok(+d: +List<U32>, +pub_sec: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, +low_s: Bool) -> Result<&2, &2, EcdsaLimbError, Bool>:
  after_pubkey(d, pub_sec, r_bs, s_bs, low_s, decode_pub(pub_sec))

def after_digest(+digest: +List<U32>, +pub_sec: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, +low_s: Bool, m: Result<&2, &2, EcdsaLimbError, +List<U32>>) -> Result<&2, &2, EcdsaLimbError, Bool>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{d}:
      after_digest.ok(d, pub_sec, r_bs, s_bs, low_s)

def ecdsa_verify(+digest: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, +pub_sec: +List<U32>, +low_s: Bool) -> Result<&2, &2, EcdsaLimbError, Bool>:
  after_digest(digest, pub_sec, r_bs, s_bs, low_s, digest32.spec(Sec.exactly_32(digest) && Validated.bytes_ok(digest), digest))

# ==============================================================================
# Full-width ECDSA signing (bsv-plan-ecdsa-sign)
#
# Reference (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/ECDSA.ts
#     (sign: the message representative must fit the curve order bit length;
#      callers MUST hash first — this module consumes exactly 32-byte digests,
#      making the check exact. z = digest mod n; the nonce k comes from the
#      RFC 6979 HMAC-SHA256 DRBG; R = kG; r = x_R mod n;
#      s = k^-1 (z + r d) mod n; forceLowS flips s to N - s when s > halfN;
#      r == 0 or s == 0 restarts with the next DRBG block)
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/DRBG.ts
#     (the HMAC-SHA256 DRBG behind the ts-stack deterministic nonce; this
#      module wires the repository's own RFC 6979 backend, pkgs/crypto/rfc6979.bend)
#
# Trust boundary (NO unchecked path exists):
#   * The digest MUST be exactly 32 bytes with every byte <= 255
#     (Validated.bytes_ok); no truncation path is reachable.
#   * The private key enters ONLY as bytes through Scalar.secret_from_bytes:
#     length 32, bytes <= 255, and 1 <= d < n. Zero or >= n key material
#     rejects PrivateKeyInvalid{} before any curve arithmetic.
#   * k is the RFC 6979 HMAC-SHA256 candidate; the generation step already
#     enforces 1 <= k < n. r == 0 or s == 0 advance the DRBG exactly the way
#     the reference restarts signing (K <- HMAC(K, V || 0x00), V <- HMAC(K, V),
#     next V-block is the next candidate); the public entry bounds the whole
#     search at 16 candidate attempts and returns ResourceLimit{} rather than
#     a fabricated signature.
#   * low_s = True applies the BIP-62-style low-S normalization
#     (s := N - s when s > halfN); low_s = False leaves s in [1, n-1].
#     The flag is EXPLICIT at every call site, mirroring the verifier's
#     explicit low-S policy — it is not an unconditional DER rule.
#   * Secrets (private key, k, k^-1 mod n) never leave this module. The
#     public result is exactly two 32-byte big-endian byte lists (r || s).
#     Constant-time arithmetic is a property of the chosen backend, NOT of
#     this module: timing resistance is a separate backend property and is
#     deliberately not claimed here.
#   * Signing is pure. Point at infinity for k in [1, n) is mathematically
#     unreachable on secp256k1, but the path is mapped to PointAtInfinity{}
#     explicitly rather than fabricated.
#   * DER encoding is NOT assembled here (pkgs/crypto/der.bend owns DER);
#     this module returns the raw scalar bytes.
# ==============================================================================

type EcdsaSignError is Data:
  PrivateKeyInvalid{}
  SignMalformedDigest{}
  ResourceLimit{}
  PointAtInfinity{}
  SignNormalizeFailed{}
  SignScalarInverseFailed{}

type EcdsaSignature is Data:
  EcdsaSignature{+r: +List<U32>, +s: +List<U32>}

def low_s_norm.go(flip: Bool, +s: Scalar.Scalar256) -> Scalar.Scalar256:
  match flip:
    case True{}:
      Scalar.sub256s(Scalar.n256(), s)
    case False{}:
      s

def low_s_norm(+s: Scalar.Scalar256, +force: Bool) -> Scalar.Scalar256:
  low_s_norm.go(force && low_s_violation(s), s)

def sign_point.norm(m: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, EcdsaSignError, Fe256.Fe256>:
  match m:
    case Done{SecpLimb.Infinity{}}:
      Fail{PointAtInfinity{}}
    case Done{SecpLimb.Jacobian{x, y, z}}:
      Done{x}
    case Fail{e}:
      Fail{SignNormalizeFailed{}}

def sign_point(+ks: Scalar.Scalar256) -> Result<&2, &2, EcdsaSignError, Fe256.Fe256>:
  sign_point.norm(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(ks)), SecpLimb.generator())))

# None requests the next RFC 6979 candidate. A present outcome terminates
# the search with either a signature or an internal arithmetic failure.
def sign_prep.s(+r: Scalar.Scalar256, +s: Scalar.Scalar256, +low_s: Bool, is_zero: Bool) -> Maybe<&2, Result<&2, &2, EcdsaSignError, EcdsaSignature>>:
  match is_zero:
    case True{}:
      None{}
    case False{}:
      Some{Done{EcdsaSignature{Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(low_s_norm(s, low_s))}}}

def sign_prep.inverse(m: Result<&2, &2, Inverse.InverseError, Scalar.Scalar256>, +r: Scalar.Scalar256, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +low_s: Bool) -> Maybe<&2, Result<&2, &2, EcdsaSignError, EcdsaSignature>>:
  match m:
    case Fail{_}:
      Some{Fail{SignScalarInverseFailed{}}}
    case Done{winv}:
      +s = Scalar.mul256s(winv, Scalar.add256s(z, Scalar.mul256s(r, sk)))
      sign_prep.s(r, s, low_s, Scalar.scalar_is_zero(s))

def sign_prep.r(+r: Scalar.Scalar256, +k: Scalar.Scalar256, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +low_s: Bool, is_zero: Bool) -> Maybe<&2, Result<&2, &2, EcdsaSignError, EcdsaSignature>>:
  match is_zero:
    case True{}:
      None{}
    case False{}:
      sign_prep.inverse(Inverse.inverse_n256(k), r, sk, z, low_s)

def sign_prep.point(m: Result<&2, &2, EcdsaSignError, Fe256.Fe256>, +k: Scalar.Scalar256, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +low_s: Bool) -> Maybe<&2, Result<&2, &2, EcdsaSignError, EcdsaSignature>>:
  match m:
    case Fail{e}:
      Some{Fail{e}}
    case Done{ax}:
      +r = Rfc.reduce_bytes32(Sec.fe256_to_be_bytes_reversed(ax))
      sign_prep.r(r, k, sk, z, low_s, Scalar.scalar_is_zero(r))

def sign_prep.valid(+k: Scalar.Scalar256, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +low_s: Bool, valid: Bool) -> Maybe<&2, Result<&2, &2, EcdsaSignError, EcdsaSignature>>:
  match valid:
    case False{}:
      None{}
    case True{}:
      sign_prep.point(sign_point(k), k, sk, z, low_s)

def sign_prep(+k: Scalar.Scalar256, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +low_s: Bool) -> Maybe<&2, Result<&2, &2, EcdsaSignError, EcdsaSignature>>:
  sign_prep.valid(k, sk, z, low_s, Bool.not(Scalar.scalar_is_zero(k)) && Scalar.is_well_formed(k))

type SignCandidate is Data:
  SignCandidate{+v: +List<U32>, outcome: Maybe<&2, Result<&2, &2, EcdsaSignError, EcdsaSignature>>}

def sign_candidate(step: Rfc.Step, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +low_s: Bool) -> SignCandidate:
  match step:
    case Rfc.Step{v, k, _, _}:
      SignCandidate{v, sign_prep(k, sk, z, low_s)}

def sign_attempt.last(candidate: SignCandidate) -> Result<&2, &2, EcdsaSignError, EcdsaSignature>:
  match candidate:
    case SignCandidate{_, outcome}:
      match outcome:
        case Some{result}:
          result
        case None{}:
          Fail{ResourceLimit{}}

# The first candidate already exists. The count is the number of retries
# available after it. At exhaustion no next HMAC state is computed.
def sign_attempt(retries: Nat, candidate: SignCandidate, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +kbx: +List<U32>, +low_s: Bool) -> Result<&2, &2, EcdsaSignError, EcdsaSignature>:
  match retries:
    case 0n:
      sign_attempt.last(candidate)
    case 1n+q:
      match candidate:
        case SignCandidate{+v, outcome}:
          match outcome:
            case Some{result}:
              result
            case None{}:
              +next_k = Rfc.advance_k(kbx, v)
              +next_v = Rfc.advance_v(next_k, v)
              sign_attempt(q, sign_candidate(Rfc.candidate.compute(next_k, next_v), sk, z, low_s), sk, z, next_k, low_s)

def ecdsa_sign.go.state(state: (+List<U32> & +List<U32>), retries: Nat, +sk: Scalar.Scalar256, +z: Scalar.Scalar256, +low_s: Bool) -> Result<&2, &2, EcdsaSignError, EcdsaSignature>:
  match state:
    case (+k, +v):
      sign_attempt(retries, sign_candidate(Rfc.candidate.compute(k, v), sk, z, low_s), sk, z, k, low_s)

def ecdsa_sign.go.priv(retries: Nat, +digest: +List<U32>, +low_s: Bool, m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, EcdsaSignError, EcdsaSignature>:
  match m:
    case None{}:
      Fail{PrivateKeyInvalid{}}
    case Some{+sk}:
      ecdsa_sign.go.state(Rfc.initial_state(sk, digest), retries, sk, Rfc.reduce_bytes32(digest), low_s)

def ecdsa_sign.go.digest(q: Nat, +digest: +List<U32>, +priv: +List<U32>, +low_s: Bool, digest_ok: Bool) -> Result<&2, &2, EcdsaSignError, EcdsaSignature>:
  match digest_ok:
    case False{}:
      Fail{SignMalformedDigest{}}
    case True{}:
      ecdsa_sign.go.priv(q, digest, low_s, Scalar.secret_from_bytes(priv))

def ecdsa_sign.go(limit: Nat, +digest: +List<U32>, +priv: +List<U32>, +low_s: Bool) -> Result<&2, &2, EcdsaSignError, EcdsaSignature>:
  match limit:
    case 0n:
      Fail{ResourceLimit{}}
    case 1n+q:
      ecdsa_sign.go.digest(q, digest, priv, low_s, Sec.exactly_32(digest) && Validated.bytes_ok(digest))

def ecdsa_sign(+digest: +List<U32>, +priv: +List<U32>, +low_s: Bool) -> Result<&2, &2, EcdsaSignError, EcdsaSignature>:
  ecdsa_sign.go(16n, digest, priv, low_s)
