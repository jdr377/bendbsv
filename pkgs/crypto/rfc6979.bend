import Base
import ./scalar256.bend as Scalar
import ./hmac.bend as Hmac
import ../primitives/validated.bend as Validated

# ==============================================================================
# RFC 6979 HMAC-SHA256 deterministic ECDSA nonces for secp256k1
#         (bsv-plan-rfc6979)
#
# Reference: RFC 6979 section 3.2 ("Generation of k") -- h1 = SHA-256(m) as a
#   32-byte digest; qlen == hlen == 256, so bits2int keeps all 256 bits and
#   one 32-byte HMAC block is T. Used with the secp256k1 group order
#   n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141.
#   Local reference TS (DRBG.ts) mirrors the same HMAC-DRBG instantiation.
#
# Protocol rules (from the RFC text, not invented):
#   V = 0x01 x 32 ; K = 0x00 x 32
#   K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1))
#   V = HMAC_K(V)
#   K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1))
#   V = HMAC_K(V)
#   then loop: V = HMAC_K(V); k = bits2int(V); accept iff 1 <= k < n, else
#     K = HMAC_K(V || 0x00); V = HMAC_K(V); retry.
#   * int2octets(x)  = 32-byte big-endian of x (scalar_to_be_bytes)
#   * bits2octets(h1) = z2 = z1 mod n with z1 = int(h1) as 32 bytes BE
#     (z1 < 2^256 < 2n, so the reduction is a SINGLE conditional subtraction);
#     note bits2octets(h1) == h1 whenever h1 < n
#   * candidate k == 0 or k >= n is rejected and the loop retries; it is NEVER
#     clamped, reduced, or replaced by a different nonce
#   * if the caller-provided retry bound is reached, the outcome is
#     Fail{ResourceLimit{}} -- an explicit resource outcome, not a nonce
#
# Secrets and digests travel as BE byte lists and Scalar256 limbs. No secret,
# digest or candidate magnitude is ever represented as a unary Nat (the only
# Nat is the small retry bound supplied by the caller).
# ==============================================================================

type Rfc6979Error is Data:
  BadKey{}         # private key rejected by the canonical [1, n-1] boundary
  BadDigest{}      # h1 is not exactly 32 bytes / not in range
  ResourceLimit{}  # caller-provided retry bound reached

type Step is Data:
  Step{v2: +List<U32>, ks: Scalar.Scalar256, is_zero: Bool, in_range: Bool}

# --------------------------------------------------------------------------
# BE byte list (exactly 32 bytes, masked) -> Scalar256
# --------------------------------------------------------------------------

def be_scalar(+bs: +List<U32>) -> Scalar.Scalar256:
  +ds = Scalar.digits_le(bs)
  Scalar.Scalar256{
    Scalar.nth(ds, 0n), Scalar.nth(ds, 1n), Scalar.nth(ds, 2n), Scalar.nth(ds, 3n),
    Scalar.nth(ds, 4n), Scalar.nth(ds, 5n), Scalar.nth(ds, 6n), Scalar.nth(ds, 7n),
    Scalar.nth(ds, 8n), Scalar.nth(ds, 9n), Scalar.nth(ds, 10n), Scalar.nth(ds, 11n),
    Scalar.nth(ds, 12n), Scalar.nth(ds, 13n), Scalar.nth(ds, 14n), Scalar.nth(ds, 15n)
  }

# --------------------------------------------------------------------------
# bits2octets(h1): z2 = z1 mod n via a single conditional subtraction
# --------------------------------------------------------------------------

def bits2octets.fold.go(lt_n: Bool, +z1: Scalar.Scalar256) -> Scalar.Scalar256:
  match lt_n:
    case True{}:
      z1
    case False{}:
      Scalar.sub256s(z1, Scalar.n256())

def bits2octets.fold(+z1: Scalar.Scalar256) -> Scalar.Scalar256:
  bits2octets.fold.go(Scalar.lt256s(z1, Scalar.n256()), z1)

# A checked 32-byte input is < 2n, so at most one subtraction is needed.
def reduce_bytes32(+h1: +List<U32>) -> Scalar.Scalar256:
  bits2octets.fold(be_scalar(h1))

def bits2octets(+h1: +List<U32>) -> +List<U32>:
  Scalar.scalar_to_be_bytes(reduce_bytes32(h1))

# --------------------------------------------------------------------------
# candidate evaluation (one RFC 6979 V-block and the accept predicate)
# --------------------------------------------------------------------------

def candidate.compute(+k: +List<U32>, +v: +List<U32>) -> Step:
  +v2 = Hmac.hmac_sha256(k, v)
  +ks = be_scalar(v2)
  Step{v2, ks, Scalar.scalar_is_zero(ks), Scalar.lt256s(ks, Scalar.n256())}

# Update the HMAC state after a rejected candidate.
def advance_k(+k: +List<U32>, +v: +List<U32>) -> +List<U32>:
  Hmac.hmac_sha256(k, List.append(&2, U32, v, [0]))

def advance_v(+next_k: +List<U32>, +v: +List<U32>) -> +List<U32>:
  Hmac.hmac_sha256(next_k, v)

def rfc6979_candidate(remaining: Nat, +k: +List<U32>, +v: +List<U32>, +step: Step) -> Result<&2, &2, Rfc6979Error, Scalar.Scalar256>:
  match remaining:
    case 0n:
      Fail{ResourceLimit{}}
    case 1n+q:
      match step:
        case Step{v2, ks, is_zero, in_range}:
          match is_zero:
            case True{}:
              +k2 = advance_k(k, v2)
              +v3 = advance_v(k2, v2)
              rfc6979_candidate(q, k2, v3, candidate.compute(k2, v3))
            case False{}:
              match in_range:
                case True{}:
                  Done{ks}
                case False{}:
                  +k2 = advance_k(k, v2)
              +v3 = advance_v(k2, v2)
                  rfc6979_candidate(q, k2, v3, candidate.compute(k2, v3))

# --------------------------------------------------------------------------
# RFC 6979 section 3.2 HMAC-SHA256 instantiation
# --------------------------------------------------------------------------

def repeat_byte(n: Nat, +b: U32, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_byte(p, b, b <> acc)

def zero_32() -> +List<U32>:
  repeat_byte(32n, 0, Nil{})

def one_32() -> +List<U32>:
  repeat_byte(32n, 1, Nil{})

def initial_state(+sk: Scalar.Scalar256, +h1: +List<U32>) -> (+List<U32> & +List<U32>):
  +seed = List.append(&2, U32, Scalar.scalar_to_be_bytes(sk), bits2octets(h1))
  +k1 = Hmac.hmac_sha256(zero_32(), List.append(&2, U32, one_32(), List.append(&2, U32, [0], seed)))
  +v1 = Hmac.hmac_sha256(k1, one_32())
  +k2 = Hmac.hmac_sha256(k1, List.append(&2, U32, v1, List.append(&2, U32, [1], seed)))
  (k2, Hmac.hmac_sha256(k2, v1))

def rfc6979.run.state(state: (+List<U32> & +List<U32>), limit: Nat) -> Result<&2, &2, Rfc6979Error, Scalar.Scalar256>:
  match state:
    case (+k, +v):
      rfc6979_candidate(limit, k, v, candidate.compute(k, v))

def rfc6979.run(+sk: Scalar.Scalar256, +h1: +List<U32>, limit: Nat) -> Result<&2, &2, Rfc6979Error, Scalar.Scalar256>:
  match limit:
    case 0n:
      Fail{ResourceLimit{}}
    case 1n+q:
      rfc6979.run.state(initial_state(sk, h1), 1n+q)

def rfc6979_nonce.digest_ok(+sk: Scalar.Scalar256, +h1: +List<U32>, limit: Nat, ok: Bool) -> Result<&2, &2, Rfc6979Error, Scalar.Scalar256>:
  match ok:
    case False{}:
      Fail{BadDigest{}}
    case True{}:
      rfc6979.run(sk, h1, limit)

def rfc6979_nonce.key_ok(+h1: +List<U32>, limit: Nat, m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, Rfc6979Error, Scalar.Scalar256>:
  match m:
    case None{}:
      Fail{BadKey{}}
    case Some{sk}:
      rfc6979_nonce.digest_ok(sk, h1, limit, Validated.exactly_32(h1) && Validated.bytes_ok(h1))

def rfc6979_nonce(+priv: +List<U32>, +h1: +List<U32>, limit: Nat) -> Result<&2, &2, Rfc6979Error, Scalar.Scalar256>:
  rfc6979_nonce.key_ok(h1, limit, Scalar.secret_from_bytes(priv))
