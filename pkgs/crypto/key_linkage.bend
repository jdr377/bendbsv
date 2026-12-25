import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/fe256.bend as Fe256
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../protocols/common.bend as Common
import ./aes_gcm.bend as Aes
import ./brc42_limb.bend as Brc42Limb
import ./brc43_contract.bend as Brc43
import ./hmac.bend as Hmac
import ./inverse256.bend as Inverse
import ./public_key.bend as Sec
import ./scalar256.bend as Scalar
import ./secp256k1_limb.bend as SecpLimb

# ==============================================================================
# Key-Linkage Proofs & Protected Revelation (bsv-plan-keylink-proofs)
#
# Normative references (local BRC text wins):
#   - ReferenceRepos/BRCs/key-derivation/0069.md (BRC-69: Revealing Key Linkages)
#   - ReferenceRepos/BRCs/key-derivation/0072.md (BRC-72: Protecting Linkage in Transit)
#   - ReferenceRepos/BRCs/key-derivation/0093.md (BRC-93: Limitations of BRC-69)
#   - ReferenceRepos/BRCs/key-derivation/0094.md (BRC-94: Schnorr Shared-Secret Proof)
#   - ReferenceRepos/BRCs/wallet/0097.md        (BRC-97: Extensible Proof-Type Format)
#   - ReferenceRepos/BRCs/wallet/0002.md        (BRC-2: AES-256-GCM Transport Encryption)
# Interoperability reference:
#   - ReferenceRepos/ts-stack/packages/sdk/src/primitives/Schnorr.ts
#   - ReferenceRepos/ts-stack/packages/sdk/src/wallet/ProtoWallet.ts
#
# WHAT THIS MODULE PROVES AND VERIFIES
#   1. BRC-94 Schnorr ZKP for Method-1 counterparty shared-secret revelation:
#      Given SEC-encoded points A (prover), B (counterparty), S (shared secret),
#      and proof (R, S', z):
#        - Every point (A, B, S, R, S') is decoded and validated on secp256k1
#          via Sec.decode_sec_pubkey (rejecting bad prefix/length, >= p,
#          off-curve, infinity, and hybrid encodings).
#        - Response scalar z is validated as 1 <= z < n (1..32 big-endian bytes).
#        - Challenge e = SHA-256(enc33(A) || enc33(B) || enc33(S) ||
#          enc33(S') || enc33(R)) mod n (exact 165-byte compressed transcript).
#        - Both real secp256k1 group equations are checked via SecpLimb:
#            (1) z * G == R + e * A
#            (2) z * B == S' + e * S
#   2. BRC-97 proof-type envelope for Method-2 specific key linkage:
#        - Wire format: Proof-Type (1 byte, 0..255) || Proof (variable).
#        - Proof-Type 0 requires an empty payload and yields an explicit
#          UnverifiedSpecificLinkage (never conflated with verified ZKP).
#        - Proof-Types 1..255 fail explicitly with UnsupportedProofType{tag}.
#   3. BRC-72 encrypted linkage transport via BRC-2 (BRC-42/43 + AES-256-GCM):
#        - Counterparty revelation protocol: [2, "counterparty linkage revelation"],
#          key ID = revelationTime.
#        - Specific revelation protocol: [2, "specific linkage revelation <s> <p>"],
#          key ID = disclosed keyID.
#        - Self-linkage (prover == counterparty) is rejected per BRC-69.
#
# DOCUMENTED PRIVACY & TRUST ASSUMPTIONS (BRC-69 / BRC-93 — NOT AN ANONYMITY THEOREM)
#   - BRC-69 Method 1 discloses the root ECDH shared point S for (prover,
#     counterparty). Together with public keys, derivation labels, and
#     ciphertexts, S enables deriving child keys and BRC-2 encryption keys across
#     all protocols and key IDs for that pair. A BRC-94 proof verifies S = a * B
#     is genuine; it does NOT restrict what the verifier can derive from S.
#   - BRC-69 Method 2 with BRC-97 Proof-Type 0 carries NO cryptographic proof
#     that the revealed offset was derived from the claimed (protocolID, keyID)
#     and counterparty; the verifier must trust the prover (BRC-93).
#   - BRC-72 transport encryption protects delivery in transit to the designated
#     verifier under AES-256-GCM assumptions; once decrypted, the verifier holds
#     the disclosed secret/offset and can retain or redistribute it.
#   - Entropy (nonce r for schnorr_prove, 32-byte IV for brc2_encrypt) and wall
#     clock (revelationTime) are explicit adapter inputs, never generated here.
# ==============================================================================

type KeyLinkError is Data:
  BadProverKey{}
  BadCounterpartyKey{}
  BadVerifierKey{}
  BadSharedSecret{}
  BadNoncePointR{}
  BadNoncePointSPrime{}
  BadResponseScalar{}
  BadPrivateKey{}
  BadProofWidth{}
  BadProofPayload{}
  UnsupportedProofType{tag: U32}
  SelfLinkage{}
  BadContext{}
  DecryptionFailed{}
  Equation1Failed{}
  Equation2Failed{}
  CryptoInternal{}

type SchnorrProof is Data:
  SchnorrProof{r_sec: +List<U32>, s_prime_sec: +List<U32>, z_bytes: +List<U32>}

type VerifiedCounterpartyLinkage is Data:
  VerifiedCounterpartyLinkage{prover_sec: +List<U32>, counterparty_sec: +List<U32>, shared_secret_sec: +List<U32>, challenge_bytes: +List<U32>}

type RevealedProofBundle is Data:
  RevealedProofBundle{prover_sec: +List<U32>, shared_secret_sec: +List<U32>, proof: SchnorrProof}

type SpecificProofEnvelope is Data:
  NoProofZero{}

type UnverifiedSpecificLinkage is Data:
  UnverifiedSpecificLinkage{prover_sec: +List<U32>, counterparty_sec: +List<U32>, invoice_bytes: +List<U32>, offset_bytes: +List<U32>, envelope: SpecificProofEnvelope}

type CounterpartyRevelation is Data:
  CounterpartyRevelation{prover: +List<U32>, verifier: +List<U32>, counterparty: +List<U32>, revelation_time: String, encrypted_linkage: +List<U32>, encrypted_proof: +List<U32>}

type SpecificRevelation is Data:
  SpecificRevelation{prover: +List<U32>, verifier: +List<U32>, counterparty: +List<U32>, security_level: Brc43.SecurityLevel, protocol: String, key_id: String, encrypted_linkage: +List<U32>, encrypted_proof: +List<U32>}

# Pure BRC-72 payloads (ReferenceRepos/BRCs/key-derivation/0072.md lines 28-63)
# without BRC-94/BRC-97 proof fields. DecryptedCounterpartyLinkage72 is typed
# distinctly from VerifiedCounterpartyLinkage because pure BRC-72 authenticates
# transport delivery to the verifier, not a Schnorr proof of S = a * B.
type CounterpartyPayload72 is Data:
  CounterpartyPayload72{prover: +List<U32>, verifier: +List<U32>, counterparty: +List<U32>, revelation_time: String, encrypted_linkage: +List<U32>}

type SpecificPayload72 is Data:
  SpecificPayload72{prover: +List<U32>, verifier: +List<U32>, counterparty: +List<U32>, security_level: Brc43.SecurityLevel, protocol: String, key_id: String, encrypted_linkage: +List<U32>}

type DecryptedCounterpartyLinkage72 is Data:
  DecryptedCounterpartyLinkage72{prover_sec: +List<U32>, counterparty_sec: +List<U32>, shared_secret_sec: +List<U32>}

# ------------------------------------------------------------------------------
# Small byte and list helpers (structural Nat counts only)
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

def drop_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      xs
    case _ Nil{}:
      Nil{}
    case 1n+p _ <> t:
      drop_n(p, t)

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

# BRC-69 / BRC-72 compressed secp256k1 generator G (counterparty/verifier = "anyone", scalar 1).
def anyone_compressed_pubkey() -> +List<U32>:
  [2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]

def is_anyone_pubkey(+sec: +List<U32>) -> Bool:
  bytes_eq(sec, anyone_compressed_pubkey())

# Strict ISO-8601 UTC timestamp check for BRC-72 revelationTime:
# accepts YYYY-MM-DDTHH:MM:SSZ (20 bytes) or YYYY-MM-DDTHH:MM:SS.sssZ (24 bytes).
def is_digit(+c: U32) -> Bool:
  U32.is_le(48, c) && U32.is_le(c, 57)

def two_digits.go(ok: Bool, +hi: U32, +lo: U32, +min_v: U32, +max_v: U32) -> Bool:
  match ok:
    case False{}: False{}
    case True{}:
      +dhi = ((hi - 48) : U32)
      +dlo = ((lo - 48) : U32)
      +v = ((((dhi * 10) : U32) + dlo) : U32)
      U32.is_le(min_v, v) && U32.is_le(v, max_v)

def two_digits(+hi: U32, +lo: U32, +min_v: U32, +max_v: U32) -> Bool:
  two_digits.go(is_digit(hi) && is_digit(lo), hi, lo, min_v, max_v)

def iso_date_time_core(+y0: U32, +y1: U32, +y2: U32, +y3: U32, +d1: U32,
    +m0: U32, +m1: U32, +d2: U32, +da0: U32, +da1: U32, +tsep: U32,
    +h0: U32, +h1: U32, +c1: U32, +mi0: U32, +mi1: U32, +c2: U32, +s0: U32, +s1: U32) -> Bool:
  (is_digit(y0) && is_digit(y1) && is_digit(y2) && is_digit(y3) &&
   U32.is_eq(d1, 45) && two_digits(m0, m1, 1, 12) &&
   U32.is_eq(d2, 45) && two_digits(da0, da1, 1, 31) &&
   U32.is_eq(tsep, 84) && two_digits(h0, h1, 0, 23) &&
   U32.is_eq(c1, 58) && two_digits(mi0, mi1, 0, 59) &&
   U32.is_eq(c2, 58) && two_digits(s0, s1, 0, 59))

def str_codepoints(s: String) -> +List<U32>:
  match s:
    case SNil{}: Nil{}
    case SCon{Chr{c}, rest}: Con{c, str_codepoints(rest)}

def iso8601_utc_bytes_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case [y0, y1, y2, y3, d1, m0, m1, d2, da0, da1, tsep, h0, h1, c1, mi0, mi1, c2, s0, s1, z]:
      iso_date_time_core(y0, y1, y2, y3, d1, m0, m1, d2, da0, da1, tsep, h0, h1, c1, mi0, mi1, c2, s0, s1) && U32.is_eq(z, 90)
    case [y0, y1, y2, y3, d1, m0, m1, d2, da0, da1, tsep, h0, h1, c1, mi0, mi1, c2, s0, s1, dot, f0, f1, f2, z]:
      iso_date_time_core(y0, y1, y2, y3, d1, m0, m1, d2, da0, da1, tsep, h0, h1, c1, mi0, mi1, c2, s0, s1) &&
      U32.is_eq(dot, 46) && is_digit(f0) && is_digit(f1) && is_digit(f2) && U32.is_eq(z, 90)
    case _:
      False{}

def iso8601_utc_ok(+s: String) -> Bool:
  iso8601_utc_bytes_ok(str_codepoints(s))

def zero_bytes(n: Nat) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+p:
      0 <> zero_bytes(p)

def exact_len(+n: Nat, +xs: +List<U32>) -> Bool:
  Validated.count_at_least(n, xs) && Validated.rest_is_nil(Validated.drop_n(n, xs))

def is_compressed_prefix(+b: U32) -> Bool:
  U32.is_eq(b, 2) || U32.is_eq(b, 3)

def has_compressed_shape(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      is_compressed_prefix(h) && exact_len(32n, t) && Validated.bytes_ok(t)

def to_jac(pk: Sec.SecPubKey) -> SecpLimb.Point:
  match pk:
    case Sec.SecPubKey{x, y}:
      SecpLimb.Jacobian{x, y, Fe256.one256()}

def encode_pk(pk: Sec.SecPubKey) -> +List<U32>:
  match pk:
    case Sec.SecPubKey{x, y}:
      Sec.encode_sec_pubkey(x, y)

def scalar_to_fe256(+s: Scalar.Scalar256) -> Fe256.Fe256:
  Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(s))

def point_to_compressed(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{CryptoInternal{}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{CryptoInternal{}}
        case SecpLimb.Jacobian{x, y, _}:
          Done{Sec.encode_sec_pubkey(x, y)}

def point_to_x_bytes(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{CryptoInternal{}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{CryptoInternal{}}
        case SecpLimb.Jacobian{x, _, _}:
          Done{Sec.fe256_to_be_bytes_reversed(x)}

def pub_of_priv.scalar(m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+s}:
      point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(s), SecpLimb.generator())))

def pub_of_priv(+priv: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  pub_of_priv.scalar(Scalar.secret_from_bytes(priv))

# ------------------------------------------------------------------------------
# BRC-94 Proof Wire Codec & Response Scalar Validation
#
# Binary counterparty-level proof format (BRC-97 §Counterparty-Level Proof Format):
#   R (33B compressed SEC) || S' (33B compressed SEC) || z (1..32B big-endian)
# ------------------------------------------------------------------------------

def pad_scalar_be_32.len(ok: Bool, len_z: Nat, +z: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadResponseScalar{}}
    case True{}:
      Done{List.append(&2, U32, zero_bytes(Nat.sub(32n, len_z)), z)}

def pad_scalar_be_32.bytes(ok: Bool, +z: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadResponseScalar{}}
    case True{}:
      +n = List.length(&2, U32, z)
      pad_scalar_be_32.len(Nat.is_le(1n, n) && Nat.is_le(n, 32n), n, z)

def pad_scalar_be_32(+z: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  pad_scalar_be_32.bytes(Validated.bytes_ok(z), z)

def parse_response_scalar.check(m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, KeyLinkError, Scalar.Scalar256>:
  match m:
    case None{}:
      Fail{BadResponseScalar{}}
    case Some{+s}:
      Done{s}

def parse_response_scalar.padded(r: Result<&2, &2, KeyLinkError, +List<U32>>) -> Result<&2, &2, KeyLinkError, Scalar.Scalar256>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+z32}:
      parse_response_scalar.check(Scalar.secret_from_bytes(z32))

def parse_response_scalar(+z: +List<U32>) -> Result<&2, &2, KeyLinkError, Scalar.Scalar256>:
  parse_response_scalar.padded(pad_scalar_be_32(z))

def parse_response_scalar_bytes.res(r: Result<&2, &2, KeyLinkError, Scalar.Scalar256>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+s}:
      Done{Scalar.scalar_to_be_bytes(s)}

def parse_response_scalar_bytes(+z: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  parse_response_scalar_bytes.res(parse_response_scalar(z))

def parse_schnorr_proof_bytes.s_prime(ok: Bool, +r_sec: +List<U32>, +s_prime_sec: +List<U32>, +z_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, SchnorrProof>:
  match ok:
    case False{}:
      Fail{BadNoncePointSPrime{}}
    case True{}:
      Done{SchnorrProof{r_sec, s_prime_sec, z_bytes}}

def parse_schnorr_proof_bytes.r(ok: Bool, +r_sec: +List<U32>, +s_prime_sec: +List<U32>, +z_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, SchnorrProof>:
  match ok:
    case False{}:
      Fail{BadNoncePointR{}}
    case True{}:
      parse_schnorr_proof_bytes.s_prime(has_compressed_shape(s_prime_sec), r_sec, s_prime_sec, z_bytes)

def parse_schnorr_proof_bytes.len(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, KeyLinkError, SchnorrProof>:
  match ok:
    case False{}:
      Fail{BadProofWidth{}}
    case True{}:
      +r_sec = take_n(33n, bs)
      +after_r = drop_n(33n, bs)
      +s_prime_sec = take_n(33n, after_r)
      +z_bytes = drop_n(33n, after_r)
      parse_schnorr_proof_bytes.r(has_compressed_shape(r_sec), r_sec, s_prime_sec, z_bytes)

def parse_schnorr_proof_bytes.bytes(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, KeyLinkError, SchnorrProof>:
  match ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      +n = List.length(&2, U32, bs)
      parse_schnorr_proof_bytes.len(Nat.is_le(67n, n) && Nat.is_le(n, 98n), bs)

def parse_schnorr_proof_bytes(+bs: +List<U32>) -> Result<&2, &2, KeyLinkError, SchnorrProof>:
  parse_schnorr_proof_bytes.bytes(Validated.bytes_ok(bs), bs)

def serialize_schnorr_proof(p: SchnorrProof) -> +List<U32>:
  match p:
    case SchnorrProof{r_sec, s_prime_sec, z_bytes}:
      List.append(&2, U32, List.append(&2, U32, r_sec, s_prime_sec), z_bytes)

# ------------------------------------------------------------------------------
# BRC-94 Exact Transcript & Challenge: e = SHA-256(A || B || S || S' || R) mod n
# ------------------------------------------------------------------------------

def schnorr_transcript(+a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +s_prime_comp: +List<U32>, +r_comp: +List<U32>) -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32,
      List.append(&2, U32,
        List.append(&2, U32, a_comp, b_comp),
        s_comp),
      s_prime_comp),
    r_comp)

def schnorr_challenge(+a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +s_prime_comp: +List<U32>, +r_comp: +List<U32>) -> Scalar.Scalar256:
  Scalar.digest_to_scalar(Hash.sha256(schnorr_transcript(a_comp, b_comp, s_comp, s_prime_comp, r_comp)))

def schnorr_challenge_bytes(+a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +s_prime_comp: +List<U32>, +r_comp: +List<U32>) -> +List<U32>:
  Scalar.scalar_to_be_bytes(schnorr_challenge(a_comp, b_comp, s_comp, s_prime_comp, r_comp))

# ------------------------------------------------------------------------------
# BRC-94 Real-Curve Schnorr Verifier
#   Equation 1: z * G == R  + e * A
#   Equation 2: z * B == S' + e * S
# ------------------------------------------------------------------------------

def schnorr_verify.eq2(ok2: Bool, +a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +e_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match ok2:
    case False{}:
      Fail{Equation2Failed{}}
    case True{}:
      Done{VerifiedCounterpartyLinkage{a_comp, b_comp, s_comp, e_bytes}}

def schnorr_verify.eq1(ok1: Bool, +a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>,
    +b_pt: SecpLimb.Point, +s_pt: SecpLimb.Point, +sp_pt: SecpLimb.Point,
    +z_fe: Fe256.Fe256, +e_fe: Fe256.Fe256, +e_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match ok1:
    case False{}:
      Fail{Equation1Failed{}}
    case True{}:
      +lhs2 = SecpLimb.ScalarMulBits(z_fe, b_pt)
      +rhs2 = SecpLimb.CheckedAdd(sp_pt, SecpLimb.ScalarMulBits(e_fe, s_pt))
      schnorr_verify.eq2(SecpLimb.CheckedEq(lhs2, rhs2), a_comp, b_comp, s_comp, e_bytes)

def schnorr_verify.check_points(+a_pk: Sec.SecPubKey, +b_pk: Sec.SecPubKey, +s_pk: Sec.SecPubKey,
    +r_pk: Sec.SecPubKey, +sp_pk: Sec.SecPubKey, +z_sc: Scalar.Scalar256) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  +a_comp = encode_pk(a_pk)
  +b_comp = encode_pk(b_pk)
  +s_comp = encode_pk(s_pk)
  +sp_comp = encode_pk(sp_pk)
  +r_comp = encode_pk(r_pk)
  +e_sc = schnorr_challenge(a_comp, b_comp, s_comp, sp_comp, r_comp)
  +e_bytes = Scalar.scalar_to_be_bytes(e_sc)
  +e_fe = Sec.bytes_to_fe256(e_bytes)
  +z_fe = scalar_to_fe256(z_sc)
  +a_pt = to_jac(a_pk)
  +b_pt = to_jac(b_pk)
  +s_pt = to_jac(s_pk)
  +r_pt = to_jac(r_pk)
  +sp_pt = to_jac(sp_pk)
  +lhs1 = SecpLimb.ScalarMulBits(z_fe, SecpLimb.generator())
  +rhs1 = SecpLimb.CheckedAdd(r_pt, SecpLimb.ScalarMulBits(e_fe, a_pt))
  schnorr_verify.eq1(SecpLimb.CheckedEq(lhs1, rhs1), a_comp, b_comp, s_comp, b_pt, s_pt, sp_pt, z_fe, e_fe, e_bytes)

def schnorr_verify.z(rz: Result<&2, &2, KeyLinkError, Scalar.Scalar256>,
    +a_pk: Sec.SecPubKey, +b_pk: Sec.SecPubKey, +s_pk: Sec.SecPubKey,
    +r_pk: Sec.SecPubKey, +sp_pk: Sec.SecPubKey) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rz:
    case Fail{e}:
      Fail{e}
    case Done{+z_sc}:
      schnorr_verify.check_points(a_pk, b_pk, s_pk, r_pk, sp_pk, z_sc)

def schnorr_verify.sp(rsp: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +a_pk: Sec.SecPubKey, +b_pk: Sec.SecPubKey, +s_pk: Sec.SecPubKey,
    +r_pk: Sec.SecPubKey, +z_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rsp:
    case Fail{_}:
      Fail{BadNoncePointSPrime{}}
    case Done{+sp_pk}:
      schnorr_verify.z(parse_response_scalar(z_bytes), a_pk, b_pk, s_pk, r_pk, sp_pk)

def schnorr_verify.r(rr: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +a_pk: Sec.SecPubKey, +b_pk: Sec.SecPubKey, +s_pk: Sec.SecPubKey,
    +s_prime_sec: +List<U32>, +z_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rr:
    case Fail{_}:
      Fail{BadNoncePointR{}}
    case Done{+r_pk}:
      schnorr_verify.sp(Sec.decode_sec_pubkey(s_prime_sec), a_pk, b_pk, s_pk, r_pk, z_bytes)

def schnorr_verify.s(rs: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +a_pk: Sec.SecPubKey, +b_pk: Sec.SecPubKey,
    +r_sec: +List<U32>, +s_prime_sec: +List<U32>, +z_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rs:
    case Fail{_}:
      Fail{BadSharedSecret{}}
    case Done{+s_pk}:
      schnorr_verify.r(Sec.decode_sec_pubkey(r_sec), a_pk, b_pk, s_pk, s_prime_sec, z_bytes)

def schnorr_verify.b_self(is_self: Bool,
    +a_pk: Sec.SecPubKey, +b_pk: Sec.SecPubKey, +s_sec: +List<U32>,
    +r_sec: +List<U32>, +s_prime_sec: +List<U32>, +z_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      schnorr_verify.s(Sec.decode_sec_pubkey(s_sec), a_pk, b_pk, r_sec, s_prime_sec, z_bytes)

def schnorr_verify.b(rb: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +a_pk: Sec.SecPubKey, +s_sec: +List<U32>,
    +r_sec: +List<U32>, +s_prime_sec: +List<U32>, +z_bytes: +List<U32>, reject_self: Bool) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rb:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      schnorr_verify.b_self(reject_self && bytes_eq(encode_pk(a_pk), encode_pk(b_pk)), a_pk, b_pk, s_sec, r_sec, s_prime_sec, z_bytes)

def schnorr_verify.a(ra: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +b_sec: +List<U32>, +s_sec: +List<U32>,
    +r_sec: +List<U32>, +s_prime_sec: +List<U32>, +z_bytes: +List<U32>, reject_self: Bool) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match ra:
    case Fail{_}:
      Fail{BadProverKey{}}
    case Done{+a_pk}:
      schnorr_verify.b(Sec.decode_sec_pubkey(b_sec), a_pk, s_sec, r_sec, s_prime_sec, z_bytes, reject_self)

def schnorr_verify_raw(+a_sec: +List<U32>, +b_sec: +List<U32>, +s_sec: +List<U32>, proof: SchnorrProof) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match proof:
    case SchnorrProof{r_sec, s_prime_sec, z_bytes}:
      schnorr_verify.a(Sec.decode_sec_pubkey(a_sec), b_sec, s_sec, r_sec, s_prime_sec, z_bytes, False{})

def verify_counterparty_linkage(+a_sec: +List<U32>, +b_sec: +List<U32>, +s_sec: +List<U32>, proof: SchnorrProof) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match proof:
    case SchnorrProof{r_sec, s_prime_sec, z_bytes}:
      schnorr_verify.a(Sec.decode_sec_pubkey(a_sec), b_sec, s_sec, r_sec, s_prime_sec, z_bytes, True{})

def verify_counterparty_linkage_bytes.parsed(rp: Result<&2, &2, KeyLinkError, SchnorrProof>,
    +a_sec: +List<U32>, +b_sec: +List<U32>, +s_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rp:
    case Fail{e}:
      Fail{e}
    case Done{proof}:
      verify_counterparty_linkage(a_sec, b_sec, s_sec, proof)

def verify_counterparty_linkage_bytes(+a_sec: +List<U32>, +b_sec: +List<U32>, +s_sec: +List<U32>, +proof_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  verify_counterparty_linkage_bytes.parsed(parse_schnorr_proof_bytes(proof_bytes), a_sec, b_sec, s_sec)

# ------------------------------------------------------------------------------
# BRC-94 Deterministic Prover (nonce r is an explicit adapter input)
# ------------------------------------------------------------------------------

def schnorr_prove.finish(is_zero: Bool, +a_comp: +List<U32>, +s_comp: +List<U32>, +r_comp: +List<U32>, +sp_comp: +List<U32>, +z_sc: Scalar.Scalar256) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match is_zero:
    case True{}:
      Fail{CryptoInternal{}}
    case False{}:
      Done{RevealedProofBundle{a_comp, s_comp, SchnorrProof{r_comp, sp_comp, Scalar.scalar_to_be_bytes(z_sc)}}}

def schnorr_prove.sp(rsp: Result<&2, &2, KeyLinkError, +List<U32>>,
    +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256,
    +a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +r_comp: +List<U32>) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match rsp:
    case Fail{e}:
      Fail{e}
    case Done{+sp_comp}:
      +e_sc = schnorr_challenge(a_comp, b_comp, s_comp, sp_comp, r_comp)
      +z_sc = Scalar.add256s(r_sc, Scalar.mul256s(e_sc, a_sc))
      schnorr_prove.finish(Scalar.scalar_is_zero(z_sc), a_comp, s_comp, r_comp, sp_comp, z_sc)

def schnorr_prove.r_pt(rr: Result<&2, &2, KeyLinkError, +List<U32>>,
    +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256,
    +a_comp: +List<U32>, +b_comp: +List<U32>, +b_pt: SecpLimb.Point, +s_comp: +List<U32>) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match rr:
    case Fail{e}:
      Fail{e}
    case Done{+r_comp}:
      +sp = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(r_sc), b_pt)))
      schnorr_prove.sp(sp, a_sc, r_sc, a_comp, b_comp, s_comp, r_comp)

def schnorr_prove.s_pt(rs: Result<&2, &2, KeyLinkError, +List<U32>>,
    +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256,
    +a_comp: +List<U32>, +b_comp: +List<U32>, +b_pt: SecpLimb.Point) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{+s_comp}:
      +rp = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(r_sc), SecpLimb.generator())))
      schnorr_prove.r_pt(rp, a_sc, r_sc, a_comp, b_comp, b_pt, s_comp)

def schnorr_prove.a_self(is_self: Bool,
    +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256,
    +a_comp: +List<U32>, +b_comp: +List<U32>, +b_pk: Sec.SecPubKey) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      +b_pt = to_jac(b_pk)
      +sp = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), b_pt)))
      schnorr_prove.s_pt(sp, a_sc, r_sc, a_comp, b_comp, b_pt)

def schnorr_prove.a_pt(ra: Result<&2, &2, KeyLinkError, +List<U32>>,
    +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256, +b_pk: Sec.SecPubKey) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match ra:
    case Fail{e}:
      Fail{e}
    case Done{+a_comp}:
      +b_comp = encode_pk(b_pk)
      schnorr_prove.a_self(bytes_eq(a_comp, b_comp), a_sc, r_sc, a_comp, b_comp, b_pk)

def schnorr_prove.b(rb: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match rb:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      +ap = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), SecpLimb.generator())))
      schnorr_prove.a_pt(ap, a_sc, r_sc, b_pk)

def schnorr_prove.nonce(mr: Maybe<Scalar.Scalar256>, +a_sc: Scalar.Scalar256, +counterparty_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match mr:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+r_sc}:
      schnorr_prove.b(Sec.decode_sec_pubkey(counterparty_sec), a_sc, r_sc)

def schnorr_prove.priv(ma: Maybe<Scalar.Scalar256>, +counterparty_sec: +List<U32>, +nonce_r: +List<U32>) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  match ma:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+a_sc}:
      schnorr_prove.nonce(Scalar.secret_from_bytes(nonce_r), a_sc, counterparty_sec)

def schnorr_prove(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +nonce_r: +List<U32>) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:
  schnorr_prove.priv(Scalar.secret_from_bytes(prover_priv), counterparty_sec, nonce_r)

# ------------------------------------------------------------------------------
# BRC-97 Proof-Type Envelope for Specific Key Linkage (Method 2)
#   - tag == 0 with empty payload -> Done{NoProofZero{}} (trust prover, BRC-93)
#   - tag == 0 with non-empty payload -> Fail{BadProofPayload{}}
#   - tag in 1..255 -> Fail{UnsupportedProofType{tag}}
# ------------------------------------------------------------------------------

def parse_proof_envelope.zero_payload(payload: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificProofEnvelope>:
  match payload:
    case Nil{}:
      Done{NoProofZero{}}
    case _:
      Fail{BadProofPayload{}}

def parse_proof_envelope.tag(is_zero: Bool, tag: U32, payload: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificProofEnvelope>:
  match is_zero:
    case True{}:
      parse_proof_envelope.zero_payload(payload)
    case False{}:
      Fail{UnsupportedProofType{tag}}

def parse_proof_envelope.bytes(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificProofEnvelope>:
  match ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      match bs:
        case Nil{}:
          Fail{BadProofWidth{}}
        case +tag <> payload:
          parse_proof_envelope.tag(U32.is_eq(tag, 0), tag, payload)

def parse_proof_envelope(+bs: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificProofEnvelope>:
  parse_proof_envelope.bytes(Validated.bytes_ok(bs), bs)

def serialize_proof_envelope(tag: U32, payload: +List<U32>) -> +List<U32>:
  tag <> payload

# ------------------------------------------------------------------------------
# BRC-69 Child Key Derivation From Verified Shared Secret / Offset
# ------------------------------------------------------------------------------

def derive_offset_from_shared_secret.pt(rs: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rs:
    case Fail{_}:
      Fail{BadSharedSecret{}}
    case Done{+s_pk}:
      Done{Hmac.hmac_sha256(encode_pk(s_pk), invoice_bytes)}

def derive_offset_from_shared_secret.inv(ok: Bool, +shared_secret_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      derive_offset_from_shared_secret.pt(Sec.decode_sec_pubkey(shared_secret_sec), invoice_bytes)

def derive_offset_from_shared_secret(+shared_secret_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  derive_offset_from_shared_secret.inv(Validated.bytes_ok(invoice_bytes), shared_secret_sec, invoice_bytes)

def derive_child_public_from_offset.pt(rt: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +offset_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rt:
    case Fail{_}:
      Fail{BadProverKey{}}
    case Done{+t_pk}:
      +tweak_fe = scalar_to_fe256(Scalar.digest_to_scalar(offset_bytes))
      +child_pt = SecpLimb.CheckedAdd(to_jac(t_pk), SecpLimb.ScalarMulBits(tweak_fe, SecpLimb.generator()))
      point_to_compressed(SecpLimb.affine_normalize(child_pt))

def derive_child_public_from_offset.len(ok: Bool, +offset_bytes: +List<U32>, +target_pub_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      derive_child_public_from_offset.pt(Sec.decode_sec_pubkey(target_pub_sec), offset_bytes)

def derive_child_public_from_offset(+offset_bytes: +List<U32>, +target_pub_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  derive_child_public_from_offset.len(exact_len(32n, offset_bytes) && Validated.bytes_ok(offset_bytes), offset_bytes, target_pub_sec)

def derive_child_public_from_verified(v: VerifiedCounterpartyLinkage, +target_pub_sec: +List<U32>, inv: Brc43.Invoice43) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match v:
    case VerifiedCounterpartyLinkage{_, _, +shared_secret_sec, _}:
      +offset = Hmac.hmac_sha256(shared_secret_sec, Brc43.invoice43_bytes(inv))
      derive_child_public_from_offset(offset, target_pub_sec)

# ------------------------------------------------------------------------------
# BRC-2 Authenticated Encryption / Decryption (BRC-42 + AES-256-GCM)
#   Key = x-coordinate (32 BE bytes, unhashed) of ECDH(child_priv, child_pub)
#   Wire framing = IV (32B) || ciphertext || authentication tag (16B)
# ------------------------------------------------------------------------------

def ecdh_x.pub(rp: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +priv_sc: Scalar.Scalar256) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rp:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+pk}:
      point_to_x_bytes(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(priv_sc), to_jac(pk))))

def ecdh_x.priv(mp: Maybe<Scalar.Scalar256>, +pub_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match mp:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+priv_sc}:
      ecdh_x.pub(Sec.decode_sec_pubkey(pub_sec), priv_sc)

def brc2_symmetric_key.pub(rpub: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>, +child_priv: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rpub:
    case Fail{_}:
      Fail{DecryptionFailed{}}
    case Done{+child_pub}:
      ecdh_x.priv(Scalar.secret_from_bytes(child_priv), child_pub)

def brc2_symmetric_key.priv(rpriv: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>, +my_priv: +List<U32>, +their_pub_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rpriv:
    case Fail{_}:
      Fail{DecryptionFailed{}}
    case Done{+child_priv}:
      brc2_symmetric_key.pub(Brc42Limb.brc42_child_public(my_priv, their_pub_sec, invoice_bytes), child_priv)

def brc2_symmetric_key(+my_priv: +List<U32>, +their_pub_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  brc2_symmetric_key.priv(Brc42Limb.brc42_child_private(my_priv, their_pub_sec, invoice_bytes), my_priv, their_pub_sec, invoice_bytes)

def brc2_encrypt.gcm(rg: Result<&2, &2, Aes.GcmError, Aes.GcmBundle>, +iv32: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rg:
    case Fail{_}:
      Fail{CryptoInternal{}}
    case Done{Aes.GcmBundle{ct, tag}}:
      Done{List.append(&2, U32, List.append(&2, U32, iv32, ct), tag)}

def brc2_encrypt.key(rk: Result<&2, &2, KeyLinkError, +List<U32>>, +iv32: +List<U32>, +plaintext: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rk:
    case Fail{e}:
      Fail{e}
    case Done{+sym_key}:
      brc2_encrypt.gcm(Aes.aes_gcm_encrypt(plaintext, iv32, sym_key, Nil{}), iv32)

def brc2_encrypt.iv(ok: Bool, +my_priv: +List<U32>, +their_pub_sec: +List<U32>, +invoice_bytes: +List<U32>, +iv32: +List<U32>, +plaintext: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      brc2_encrypt.key(brc2_symmetric_key(my_priv, their_pub_sec, invoice_bytes), iv32, plaintext)

def brc2_encrypt(+my_priv: +List<U32>, +their_pub_sec: +List<U32>, +invoice_bytes: +List<U32>, +iv32: +List<U32>, +plaintext: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  brc2_encrypt.iv(exact_len(32n, iv32) && Validated.bytes_ok(iv32) && Validated.bytes_ok(plaintext), my_priv, their_pub_sec, invoice_bytes, iv32, plaintext)

def brc2_decrypt.gcm(rg: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rg:
    case Fail{_}:
      Fail{DecryptionFailed{}}
    case Done{pt}:
      Done{pt}

def brc2_decrypt.key(rk: Result<&2, &2, KeyLinkError, +List<U32>>, +payload: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rk:
    case Fail{e}:
      Fail{e}
    case Done{+sym_key}:
      +n_body = Nat.sub(Nat.sub(List.length(&2, U32, payload), 32n), 16n)
      +iv = take_n(32n, payload)
      +body_tag = drop_n(32n, payload)
      +ct = take_n(n_body, body_tag)
      +tag = drop_n(n_body, body_tag)
      brc2_decrypt.gcm(Aes.aes_gcm_decrypt(ct, tag, iv, sym_key, Nil{}))

def brc2_decrypt.frame(ok: Bool, +my_priv: +List<U32>, +their_pub_sec: +List<U32>, +invoice_bytes: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      brc2_decrypt.key(brc2_symmetric_key(my_priv, their_pub_sec, invoice_bytes), payload)

def brc2_decrypt(+my_priv: +List<U32>, +their_pub_sec: +List<U32>, +invoice_bytes: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  brc2_decrypt.frame(Validated.bytes_ok(payload) && Nat.is_le(48n, List.length(&2, U32, payload)), my_priv, their_pub_sec, invoice_bytes, payload)

# ------------------------------------------------------------------------------
# BRC-72 Revelation Transport Invoice Builders
# ------------------------------------------------------------------------------

def level_str(level: Brc43.SecurityLevel) -> String:
  match level:
    case Brc43.Level0{}:
      "0"
    case Brc43.Level1{}:
      "1"
    case Brc43.Level2{}:
      "2"

def make_invoice43_local.kid(rk: Result<&2, &2, Common.Diagnostic, Common.KeyId>, level: Brc43.SecurityLevel, pn: Brc43.ProtocolName) -> Result<&2, &2, KeyLinkError, Brc43.Invoice43>:
  match rk:
    case Fail{_}:
      Fail{BadContext{}}
    case Done{kid}:
      Done{Brc43.Invoice43{level, pn, kid}}

def make_invoice43_local.pn(rp: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, level: Brc43.SecurityLevel, +key_id: String) -> Result<&2, &2, KeyLinkError, Brc43.Invoice43>:
  match rp:
    case Fail{_}:
      Fail{BadContext{}}
    case Done{pn}:
      make_invoice43_local.kid(Brc43.make_key_id(key_id), level, pn)

def make_invoice43_local(level: Brc43.SecurityLevel, +protocol: String, +key_id: String) -> Result<&2, &2, KeyLinkError, Brc43.Invoice43>:
  make_invoice43_local.pn(Brc43.make_protocol_name(protocol), level, key_id)

def invoice_from_brc43(r: Result<&2, &2, KeyLinkError, Brc43.Invoice43>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{inv}:
      Done{Brc43.invoice43_bytes(inv)}

def counterparty_revelation_invoice(+revelation_time: String) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  invoice_from_brc43(make_invoice43_local(Brc43.Level2{}, "counterparty linkage revelation", revelation_time))

def specific_revelation_invoice.outer(r: Result<&2, &2, KeyLinkError, Brc43.Invoice43>, +level: Brc43.SecurityLevel, +key_id: String) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Brc43.Invoice43{_, Brc43.ProtocolName{+norm, _}, _}}:
      +proto_str = String.concat(["specific linkage revelation ", level_str(level), " ", norm])
      invoice_from_brc43(make_invoice43_local(Brc43.Level2{}, proto_str, key_id))

def specific_revelation_invoice(+level: Brc43.SecurityLevel, +protocol: String, +key_id: String) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  specific_revelation_invoice.outer(make_invoice43_local(level, protocol, key_id), level, key_id)

# ------------------------------------------------------------------------------
# End-to-End BRC-72 + BRC-94 Counterparty Revelation Decryption & Verification
# ------------------------------------------------------------------------------

def verify_cp_rev.proof(rproof: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover: +List<U32>, +counterparty: +List<U32>, +shared_secret: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rproof:
    case Fail{e}:
      Fail{e}
    case Done{+proof_bytes}:
      verify_counterparty_linkage_bytes(prover, counterparty, shared_secret, proof_bytes)

def verify_cp_rev.linkage(rlink: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +inv_bytes: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+shared_secret}:
      verify_cp_rev.proof(brc2_decrypt(verifier_priv, prover, inv_bytes, enc_proof), prover, counterparty, shared_secret)

def verify_cp_rev.inv(rinv: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rinv:
    case Fail{e}:
      Fail{e}
    case Done{+inv_bytes}:
      verify_cp_rev.linkage(brc2_decrypt(verifier_priv, prover, inv_bytes, enc_linkage), verifier_priv, prover, counterparty, inv_bytes, enc_proof)

def verify_cp_rev.cp_self(is_self: Bool,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      verify_cp_rev.inv(counterparty_revelation_invoice(revelation_time), verifier_priv, prover_comp, cp_comp, enc_linkage, enc_proof)

def verify_cp_rev.counterparty(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+c_pk}:
      +cp_comp = encode_pk(c_pk)
      verify_cp_rev.cp_self(bytes_eq(prover_comp, cp_comp), verifier_priv, prover_comp, cp_comp, revelation_time, enc_linkage, enc_proof)

def verify_cp_rev.prover(rp: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +counterparty: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rp:
    case Fail{_}:
      Fail{BadProverKey{}}
    case Done{+p_pk}:
      verify_cp_rev.counterparty(Sec.decode_sec_pubkey(counterparty), verifier_priv, encode_pk(p_pk), revelation_time, enc_linkage, enc_proof)

def verify_cp_rev.verifier_match(ok: Bool,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      verify_cp_rev.prover(Sec.decode_sec_pubkey(prover), verifier_priv, counterparty, revelation_time, enc_linkage, enc_proof)

def verify_cp_rev.verifier_pk(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +expected_v_comp: +List<U32>,
    +prover: +List<U32>, +counterparty: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      verify_cp_rev.verifier_match(bytes_eq(expected_v_comp, encode_pk(v_pk)), verifier_priv, prover, counterparty, revelation_time, enc_linkage, enc_proof)

def verify_cp_rev.verifier_priv(rm: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +rec: CounterpartyRevelation) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  match rm:
    case Fail{e}:
      Fail{e}
    case Done{+expected_v_comp}:
      match rec:
        case CounterpartyRevelation{prover, verifier, counterparty, revelation_time, enc_linkage, enc_proof}:
          verify_cp_rev.verifier_pk(Sec.decode_sec_pubkey(verifier), verifier_priv, expected_v_comp, prover, counterparty, revelation_time, enc_linkage, enc_proof)

def decrypt_and_verify_counterparty_revelation(+verifier_priv: +List<U32>, +rec: CounterpartyRevelation) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:
  verify_cp_rev.verifier_priv(pub_of_priv(verifier_priv), verifier_priv, rec)

# ------------------------------------------------------------------------------
# End-to-End BRC-72 + BRC-97 Specific Revelation Decryption & Envelope Check
# (Returns UnverifiedSpecificLinkage for Proof-Type 0; rejects Proof-Types 1..255)
# ------------------------------------------------------------------------------

def check_spec_rev.envelope(renv: Result<&2, &2, KeyLinkError, SpecificProofEnvelope>,
    +prover: +List<U32>, +counterparty: +List<U32>, +inner_inv: +List<U32>, +offset: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match renv:
    case Fail{e}:
      Fail{e}
    case Done{env}:
      Done{UnverifiedSpecificLinkage{prover, counterparty, inner_inv, offset, env}}

def check_spec_rev.proof(rproof: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover: +List<U32>, +counterparty: +List<U32>, +inner_inv: +List<U32>, +offset: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rproof:
    case Fail{e}:
      Fail{e}
    case Done{+proof_bytes}:
      check_spec_rev.envelope(parse_proof_envelope(proof_bytes), prover, counterparty, inner_inv, offset)

def check_spec_rev.offset_len(ok: Bool, +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +inner_inv: +List<U32>, +outer_inv: +List<U32>, +offset: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      check_spec_rev.proof(brc2_decrypt(verifier_priv, prover, outer_inv, enc_proof), prover, counterparty, inner_inv, offset)

def check_spec_rev.linkage(rlink: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +inner_inv: +List<U32>, +outer_inv: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+offset}:
      check_spec_rev.offset_len(exact_len(32n, offset) && Validated.bytes_ok(offset), verifier_priv, prover, counterparty, inner_inv, outer_inv, offset, enc_proof)

def check_spec_rev.outer_inv(router: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +inner_inv: +List<U32>, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match router:
    case Fail{e}:
      Fail{e}
    case Done{+outer_inv}:
      check_spec_rev.linkage(brc2_decrypt(verifier_priv, prover, outer_inv, enc_linkage), verifier_priv, prover, counterparty, inner_inv, outer_inv, enc_proof)

def check_spec_rev.inner_inv(rinner: Result<&2, &2, KeyLinkError, Brc43.Invoice43>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +key_id: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rinner:
    case Fail{e}:
      Fail{e}
    case Done{Brc43.Invoice43{lv, Brc43.ProtocolName{+norm, pn_bs}, kid}}:
      +inner_bytes = Brc43.invoice43_bytes(Brc43.Invoice43{lv, Brc43.ProtocolName{norm, pn_bs}, kid})
      +proto_str = String.concat(["specific linkage revelation ", level_str(level), " ", norm])
      check_spec_rev.outer_inv(invoice_from_brc43(make_invoice43_local(Brc43.Level2{}, proto_str, key_id)), verifier_priv, prover, counterparty, inner_bytes, enc_linkage, enc_proof)

def check_spec_rev.cp_self(is_self: Bool,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      check_spec_rev.inner_inv(make_invoice43_local(level, protocol, key_id), verifier_priv, prover_comp, cp_comp, level, key_id, enc_linkage, enc_proof)

def check_spec_rev.counterparty(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+c_pk}:
      +cp_comp = encode_pk(c_pk)
      check_spec_rev.cp_self(bytes_eq(prover_comp, cp_comp), verifier_priv, prover_comp, cp_comp, level, protocol, key_id, enc_linkage, enc_proof)

def check_spec_rev.prover(rp: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rp:
    case Fail{_}:
      Fail{BadProverKey{}}
    case Done{+p_pk}:
      check_spec_rev.counterparty(Sec.decode_sec_pubkey(counterparty), verifier_priv, encode_pk(p_pk), level, protocol, key_id, enc_linkage, enc_proof)

def check_spec_rev.verifier_match(ok: Bool,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      check_spec_rev.prover(Sec.decode_sec_pubkey(prover), verifier_priv, counterparty, level, protocol, key_id, enc_linkage, enc_proof)

def check_spec_rev.verifier_pk(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +expected_v_comp: +List<U32>,
    +prover: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>, +enc_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      check_spec_rev.verifier_match(bytes_eq(expected_v_comp, encode_pk(v_pk)), verifier_priv, prover, counterparty, level, protocol, key_id, enc_linkage, enc_proof)

def check_spec_rev.verifier_priv(rm: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +rec: SpecificRevelation) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rm:
    case Fail{e}:
      Fail{e}
    case Done{+expected_v_comp}:
      match rec:
        case SpecificRevelation{prover, verifier, counterparty, level, protocol, key_id, enc_linkage, enc_proof}:
          check_spec_rev.verifier_pk(Sec.decode_sec_pubkey(verifier), verifier_priv, expected_v_comp, prover, counterparty, level, protocol, key_id, enc_linkage, enc_proof)

def decrypt_and_check_specific_revelation(+verifier_priv: +List<U32>, +rec: SpecificRevelation) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  check_spec_rev.verifier_priv(pub_of_priv(verifier_priv), verifier_priv, rec)

# ------------------------------------------------------------------------------
# End-to-End BRC-69 + BRC-72 + BRC-97 Specific Revelation Prover (Method 2)
# Enforces BRC-69 no-self-linkage and BRC-44 payment/admin namespace refusal.
# ------------------------------------------------------------------------------

def rev_spec.proof(rproof: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match rproof:
    case Fail{e}:
      Fail{e}
    case Done{+enc_proof}:
      Done{SpecificRevelation{prover_comp, ver_comp, cp_comp, level, norm, key_id, enc_linkage, enc_proof}}

def rev_spec.enc_link(rlink: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +outer_inv: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+enc_linkage}:
      rev_spec.proof(
        brc2_encrypt(prover_priv, ver_comp, outer_inv, iv_proof, serialize_proof_envelope(0, Nil{})),
        prover_comp, ver_comp, cp_comp, level, norm, key_id, enc_linkage)

def rev_spec.outer(router: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +offset: +List<U32>, +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match router:
    case Fail{e}:
      Fail{e}
    case Done{+outer_inv}:
      rev_spec.enc_link(
        brc2_encrypt(prover_priv, ver_comp, outer_inv, iv_linkage, offset),
        prover_priv, prover_comp, ver_comp, cp_comp, level, norm, key_id, outer_inv, iv_proof)

def rev_spec.shared(rs: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +inner_bytes: +List<U32>, +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{+shared_comp}:
      +offset = Hmac.hmac_sha256(shared_comp, inner_bytes)
      +proto_str = String.concat(["specific linkage revelation ", level_str(level), " ", norm])
      rev_spec.outer(
        invoice_from_brc43(make_invoice43_local(Brc43.Level2{}, proto_str, key_id)),
        prover_priv, prover_comp, ver_comp, cp_comp, level, norm, key_id, offset, iv_linkage, iv_proof)

def rev_spec.brc44(is_pay: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +inner_bytes: +List<U32>, +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match is_pay:
    case True{}:
      Fail{BadContext{}}
    case False{}:
      +sp = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), to_jac(b_pk))))
      rev_spec.shared(sp, prover_priv, prover_comp, ver_comp, cp_comp, level, norm, key_id, inner_bytes, iv_linkage, iv_proof)

def rev_spec.inner(rinner: Result<&2, &2, KeyLinkError, Brc43.Invoice43>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match rinner:
    case Fail{e}:
      Fail{e}
    case Done{Brc43.Invoice43{lv, Brc43.ProtocolName{+norm, +pn_bs}, kid}}:
      +inner_bytes = Brc43.invoice43_bytes(Brc43.Invoice43{lv, Brc43.ProtocolName{norm, pn_bs}, kid})
      rev_spec.brc44(Brc43.is_brc29_payment_protocol_name(Brc43.ProtocolName{norm, pn_bs}), prover_priv, a_sc, prover_comp, ver_comp, cp_comp, b_pk, level, norm, key_id, inner_bytes, iv_linkage, iv_proof)

def rev_spec.ver_anyone(is_any: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match is_any:
    case True{}:
      Fail{BadVerifierKey{}}
    case False{}:
      rev_spec.inner(make_invoice43_local(level, protocol, key_id), prover_priv, a_sc, prover_comp, ver_comp, cp_comp, b_pk, level, key_id, iv_linkage, iv_proof)

def rev_spec.ver(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      +vc = encode_pk(v_pk)
      rev_spec.ver_anyone(is_anyone_pubkey(vc), prover_priv, a_sc, prover_comp, vc, cp_comp, b_pk, level, protocol, key_id, iv_linkage, iv_proof)

def rev_spec.self(is_self: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      rev_spec.ver(Sec.decode_sec_pubkey(verifier_sec), prover_priv, a_sc, prover_comp, cp_comp, b_pk, level, protocol, key_id, iv_linkage, iv_proof)

def rev_spec.cp(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +verifier_sec: +List<U32>, +level: Brc43.SecurityLevel, +protocol: String, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      +cp_comp = encode_pk(b_pk)
      rev_spec.self(bytes_eq(prover_comp, cp_comp), prover_priv, a_sc, prover_comp, cp_comp, b_pk, verifier_sec, level, protocol, key_id, iv_linkage, iv_proof)

def rev_spec.prover_pub(rp: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256,
    +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match rp:
    case Fail{e}:
      Fail{e}
    case Done{+prover_comp}:
      rev_spec.cp(Sec.decode_sec_pubkey(counterparty_sec), prover_priv, a_sc, prover_comp, verifier_sec, level, protocol, key_id, iv_linkage, iv_proof)

def rev_spec.priv(ma: Maybe<Scalar.Scalar256>,
    +prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  match ma:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+a_sc}:
      +ap = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), SecpLimb.generator())))
      rev_spec.prover_pub(ap, prover_priv, a_sc, counterparty_sec, verifier_sec, level, protocol, key_id, iv_linkage, iv_proof)

def reveal_specific_key_linkage(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificRevelation>:
  rev_spec.priv(Scalar.secret_from_bytes(prover_priv), prover_priv, counterparty_sec, verifier_sec, level, protocol, key_id, iv_linkage, iv_proof)

# ------------------------------------------------------------------------------
# End-to-End BRC-69 + BRC-72 + BRC-94 Counterparty Revelation Prover (Method 1)
# Caller enforces BRC-44 root-linkage payment-namespace policy before invoking.
# ------------------------------------------------------------------------------

def rev_cp.proof(rproof: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  match rproof:
    case Fail{e}:
      Fail{e}
    case Done{+enc_proof}:
      Done{CounterpartyRevelation{prover_comp, ver_comp, cp_comp, revelation_time, enc_linkage, enc_proof}}

def rev_cp.enc_link(rlink: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +outer_inv: +List<U32>, +proof_bytes: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+enc_linkage}:
      rev_cp.proof(
        brc2_encrypt(prover_priv, ver_comp, outer_inv, iv_proof, proof_bytes),
        prover_comp, ver_comp, cp_comp, revelation_time, enc_linkage)

def rev_cp.inv(rinv: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +shared_comp: +List<U32>, +proof_bytes: +List<U32>,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  match rinv:
    case Fail{e}:
      Fail{e}
    case Done{+outer_inv}:
      rev_cp.enc_link(
        brc2_encrypt(prover_priv, ver_comp, outer_inv, iv_linkage, shared_comp),
        prover_priv, prover_comp, ver_comp, cp_comp, revelation_time, outer_inv, proof_bytes, iv_proof)

def rev_cp.ver_anyone(is_any: Bool,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +shared_comp: +List<U32>, +proof_bytes: +List<U32>,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  match is_any:
    case True{}:
      Fail{BadVerifierKey{}}
    case False{}:
      rev_cp.inv(counterparty_revelation_invoice(revelation_time), prover_priv, prover_comp, ver_comp, cp_comp, revelation_time, shared_comp, proof_bytes, iv_linkage, iv_proof)

def rev_cp.ver(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +shared_comp: +List<U32>, +proof_bytes: +List<U32>,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      +vc = encode_pk(v_pk)
      rev_cp.ver_anyone(is_anyone_pubkey(vc), prover_priv, prover_comp, vc, cp_comp, revelation_time, shared_comp, proof_bytes, iv_linkage, iv_proof)

def rev_cp.cp(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +verifier_sec: +List<U32>,
    +revelation_time: String, +shared_comp: +List<U32>, +proof_bytes: +List<U32>,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      rev_cp.ver(Sec.decode_sec_pubkey(verifier_sec), prover_priv, prover_comp, encode_pk(b_pk), revelation_time, shared_comp, proof_bytes, iv_linkage, iv_proof)

def rev_cp.proved(rb: Result<&2, &2, KeyLinkError, RevealedProofBundle>,
    +prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +revelation_time: String, +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  match rb:
    case Fail{e}:
      Fail{e}
    case Done{RevealedProofBundle{prover_comp, shared_comp, proof}}:
      rev_cp.cp(Sec.decode_sec_pubkey(counterparty_sec), prover_priv, prover_comp, verifier_sec, revelation_time, shared_comp, serialize_schnorr_proof(proof), iv_linkage, iv_proof)

def reveal_counterparty_key_linkage(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +revelation_time: String, +nonce_r: +List<U32>,
    +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyRevelation>:
  rev_cp.proved(schnorr_prove(prover_priv, counterparty_sec, nonce_r), prover_priv, counterparty_sec, verifier_sec, revelation_time, iv_linkage, iv_proof)

# ------------------------------------------------------------------------------
# Pure BRC-69 Primitives (Method 1 root secret, Method 2 offset, pair-wide BRC-2 key)
# ------------------------------------------------------------------------------

def rev_root.self(is_self: Bool, +a_sc: Scalar.Scalar256, +b_pk: Sec.SecPubKey) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), to_jac(b_pk))))

def rev_root.cp(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      rev_root.self(bytes_eq(prover_comp, encode_pk(b_pk)), a_sc, b_pk)

def rev_root.pub(rp: Result<&2, &2, KeyLinkError, +List<U32>>, +a_sc: Scalar.Scalar256, +counterparty_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rp:
    case Fail{e}:
      Fail{e}
    case Done{+prover_comp}:
      rev_root.cp(Sec.decode_sec_pubkey(counterparty_sec), a_sc, prover_comp)

def rev_root.priv(ma: Maybe<Scalar.Scalar256>, +counterparty_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ma:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+a_sc}:
      +ap = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), SecpLimb.generator())))
      rev_root.pub(ap, a_sc, counterparty_sec)

# BRC-69 Method 1: returns compressed 33-byte root ECDH shared point S = a * B.
# Rejects invalid private/public keys and MUST NEVER allow counterparty == self.
def reveal_root_shared_secret(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  rev_root.priv(Scalar.secret_from_bytes(prover_priv), counterparty_sec)

def rev_off.shared(rs: Result<&2, &2, KeyLinkError, +List<U32>>, +inner_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{+shared_comp}:
      Done{Hmac.hmac_sha256(shared_comp, inner_bytes)}

def rev_off.brc44(is_pay: Bool, +prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +inner_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match is_pay:
    case True{}:
      Fail{BadContext{}}
    case False{}:
      rev_off.shared(reveal_root_shared_secret(prover_priv, counterparty_sec), inner_bytes)

def rev_off.inv(rinner: Result<&2, &2, KeyLinkError, Brc43.Invoice43>, +prover_priv: +List<U32>, +counterparty_sec: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rinner:
    case Fail{e}:
      Fail{e}
    case Done{Brc43.Invoice43{lv, Brc43.ProtocolName{+norm, +pn_bs}, kid}}:
      +inner_bytes = Brc43.invoice43_bytes(Brc43.Invoice43{lv, Brc43.ProtocolName{norm, pn_bs}, kid})
      rev_off.brc44(Brc43.is_brc29_payment_protocol_name(Brc43.ProtocolName{norm, pn_bs}), prover_priv, counterparty_sec, inner_bytes)

# BRC-69 Method 2: returns 32-byte HMAC-SHA256(S, invoice) offset without disclosing S.
# Rejects self-linkage and BRC-44 payment namespace protocols.
def reveal_specific_offset(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  rev_off.inv(make_invoice43_local(level, protocol, key_id), prover_priv, counterparty_sec)

# BRC-69 Method 1 pair-wide BRC-2 consequence (0069.md lines 17-21):
# Given disclosed root shared point S = a*b*G, public keys A = a*G, B = b*G,
# and any invoice bytes, computes child ECDH x-coordinate for BRC-2 decryption
# without either private key: child_shared = S + t*(A + B) + t^2*G where t = HMAC(S, inv) mod n.
def brc2_from_root.self(is_self: Bool, +s_pk: Sec.SecPubKey, +a_pk: Sec.SecPubKey, +b_pk: Sec.SecPubKey, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      +offset = Hmac.hmac_sha256(encode_pk(s_pk), invoice_bytes)
      +t_sc = Scalar.digest_to_scalar(offset)
      +t2_sc = Scalar.mul256s(t_sc, t_sc)
      +ab = SecpLimb.CheckedAdd(to_jac(a_pk), to_jac(b_pk))
      +tab = SecpLimb.ScalarMulBits(scalar_to_fe256(t_sc), ab)
      +t2g = SecpLimb.ScalarMulBits(scalar_to_fe256(t2_sc), SecpLimb.generator())
      +child_shared = SecpLimb.CheckedAdd(SecpLimb.CheckedAdd(to_jac(s_pk), tab), t2g)
      point_to_x_bytes(SecpLimb.affine_normalize(child_shared))

def brc2_from_root.cp(rb: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +s_pk: Sec.SecPubKey, +a_pk: Sec.SecPubKey, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rb:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      brc2_from_root.self(bytes_eq(encode_pk(a_pk), encode_pk(b_pk)), s_pk, a_pk, b_pk, invoice_bytes)

def brc2_from_root.prover(ra: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +s_pk: Sec.SecPubKey, +counterparty_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ra:
    case Fail{_}:
      Fail{BadProverKey{}}
    case Done{+a_pk}:
      brc2_from_root.cp(Sec.decode_sec_pubkey(counterparty_sec), s_pk, a_pk, invoice_bytes)

def brc2_from_root.s(rs: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +prover_sec: +List<U32>, +counterparty_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match rs:
    case Fail{_}:
      Fail{BadSharedSecret{}}
    case Done{+s_pk}:
      brc2_from_root.prover(Sec.decode_sec_pubkey(prover_sec), s_pk, counterparty_sec, invoice_bytes)

def brc2_from_root.inv(ok: Bool, +shared_secret_sec: +List<U32>, +prover_sec: +List<U32>, +counterparty_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      brc2_from_root.s(Sec.decode_sec_pubkey(shared_secret_sec), prover_sec, counterparty_sec, invoice_bytes)

def derive_brc2_key_from_root_secret(+shared_secret_sec: +List<U32>, +prover_sec: +List<U32>, +counterparty_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, +List<U32>>:
  brc2_from_root.inv(Validated.bytes_ok(invoice_bytes), shared_secret_sec, prover_sec, counterparty_sec, invoice_bytes)

# ------------------------------------------------------------------------------
# Pure BRC-72 Payload Encryption & Decryption (without BRC-94/BRC-97 proof fields)
#   - Counterparty: protocol [2, "counterparty linkage revelation"], keyID = ISO-8601 UTC timestamp
#   - Specific:     protocol [2, "specific linkage revelation <s> <p>"], keyID = disclosed keyID
#   - Rejects self-linkage (prover == counterparty) and verifier == anyone (G)
# ------------------------------------------------------------------------------

def enc_cp72.done(rlink: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>, +revelation_time: String) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+enc_linkage}:
      Done{CounterpartyPayload72{prover_comp, ver_comp, cp_comp, revelation_time, enc_linkage}}

def enc_cp72.inv(rinv: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +shared_comp: +List<U32>, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match rinv:
    case Fail{e}:
      Fail{e}
    case Done{+outer_inv}:
      enc_cp72.done(brc2_encrypt(prover_priv, ver_comp, outer_inv, iv_linkage, shared_comp), prover_comp, ver_comp, cp_comp, revelation_time)

def enc_cp72.shared(rs: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{+shared_comp}:
      enc_cp72.inv(counterparty_revelation_invoice(revelation_time), prover_priv, prover_comp, ver_comp, cp_comp, revelation_time, shared_comp, iv_linkage)

def enc_cp72.time(iso_ok: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match iso_ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      +sp = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), to_jac(b_pk))))
      enc_cp72.shared(sp, prover_priv, prover_comp, ver_comp, cp_comp, revelation_time, iv_linkage)

def enc_cp72.ver_anyone(is_any: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match is_any:
    case True{}:
      Fail{BadVerifierKey{}}
    case False{}:
      enc_cp72.time(iso8601_utc_ok(revelation_time), prover_priv, a_sc, prover_comp, ver_comp, cp_comp, b_pk, revelation_time, iv_linkage)

def enc_cp72.ver(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      +vc = encode_pk(v_pk)
      enc_cp72.ver_anyone(is_anyone_pubkey(vc), prover_priv, a_sc, prover_comp, vc, cp_comp, b_pk, revelation_time, iv_linkage)

def enc_cp72.self(is_self: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey, +verifier_sec: +List<U32>,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      enc_cp72.ver(Sec.decode_sec_pubkey(verifier_sec), prover_priv, a_sc, prover_comp, cp_comp, b_pk, revelation_time, iv_linkage)

def enc_cp72.cp(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +verifier_sec: +List<U32>, +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      +cc = encode_pk(b_pk)
      enc_cp72.self(bytes_eq(prover_comp, cc), prover_priv, a_sc, prover_comp, cc, b_pk, verifier_sec, revelation_time, iv_linkage)

def enc_cp72.pub(rp: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256,
    +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match rp:
    case Fail{e}:
      Fail{e}
    case Done{+prover_comp}:
      enc_cp72.cp(Sec.decode_sec_pubkey(counterparty_sec), prover_priv, a_sc, prover_comp, verifier_sec, revelation_time, iv_linkage)

def enc_cp72.priv(ma: Maybe<Scalar.Scalar256>,
    +prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  match ma:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+a_sc}:
      +ap = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), SecpLimb.generator())))
      enc_cp72.pub(ap, prover_priv, a_sc, counterparty_sec, verifier_sec, revelation_time, iv_linkage)

def encrypt_counterparty_payload72(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, CounterpartyPayload72>:
  enc_cp72.priv(Scalar.secret_from_bytes(prover_priv), prover_priv, counterparty_sec, verifier_sec, revelation_time, iv_linkage)

def dec_cp72.point(rs: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +prover: +List<U32>, +counterparty: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match rs:
    case Fail{_}:
      Fail{BadSharedSecret{}}
    case Done{+s_pk}:
      Done{DecryptedCounterpartyLinkage72{prover, counterparty, encode_pk(s_pk)}}

def dec_cp72.len(ok: Bool, +pt: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match ok:
    case False{}:
      Fail{BadSharedSecret{}}
    case True{}:
      dec_cp72.point(Sec.decode_sec_pubkey(pt), prover, counterparty)

def dec_cp72.linkage(rlink: Result<&2, &2, KeyLinkError, +List<U32>>, +prover: +List<U32>, +counterparty: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+pt}:
      dec_cp72.len(exact_len(33n, pt), pt, prover, counterparty)

def dec_cp72.inv(rinv: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match rinv:
    case Fail{e}:
      Fail{e}
    case Done{+inv_bytes}:
      dec_cp72.linkage(brc2_decrypt(verifier_priv, prover, inv_bytes, enc_linkage), prover, counterparty)

def dec_cp72.time(iso_ok: Bool,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match iso_ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      dec_cp72.inv(counterparty_revelation_invoice(revelation_time), verifier_priv, prover_comp, cp_comp, enc_linkage)

def dec_cp72.self(is_self: Bool,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>, +cp_comp: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      dec_cp72.time(iso8601_utc_ok(revelation_time), verifier_priv, prover_comp, cp_comp, revelation_time, enc_linkage)

def dec_cp72.cp(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+c_pk}:
      +cc = encode_pk(c_pk)
      dec_cp72.self(bytes_eq(prover_comp, cc), verifier_priv, prover_comp, cc, revelation_time, enc_linkage)

def dec_cp72.prover(rp: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +counterparty: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match rp:
    case Fail{_}:
      Fail{BadProverKey{}}
    case Done{+p_pk}:
      dec_cp72.cp(Sec.decode_sec_pubkey(counterparty), verifier_priv, encode_pk(p_pk), revelation_time, enc_linkage)

def dec_cp72.vmatch(ok: Bool,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      dec_cp72.prover(Sec.decode_sec_pubkey(prover), verifier_priv, counterparty, revelation_time, enc_linkage)

def dec_cp72.vpk(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +expected_v_comp: +List<U32>,
    +prover: +List<U32>, +counterparty: +List<U32>,
    +revelation_time: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      dec_cp72.vmatch(bytes_eq(expected_v_comp, encode_pk(v_pk)), verifier_priv, prover, counterparty, revelation_time, enc_linkage)

def dec_cp72.vpriv(rm: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +rec: CounterpartyPayload72) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  match rm:
    case Fail{e}:
      Fail{e}
    case Done{+expected_v_comp}:
      match rec:
        case CounterpartyPayload72{prover, verifier, counterparty, revelation_time, enc_linkage}:
          dec_cp72.vpk(Sec.decode_sec_pubkey(verifier), verifier_priv, expected_v_comp, prover, counterparty, revelation_time, enc_linkage)

def decrypt_counterparty_payload72(+verifier_priv: +List<U32>, +rec: CounterpartyPayload72) -> Result<&2, &2, KeyLinkError, DecryptedCounterpartyLinkage72>:
  dec_cp72.vpriv(pub_of_priv(verifier_priv), verifier_priv, rec)

def enc_sp72.done(rlink: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+enc_linkage}:
      Done{SpecificPayload72{prover_comp, ver_comp, cp_comp, level, norm, key_id, enc_linkage}}

def enc_sp72.outer(router: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +offset: +List<U32>, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match router:
    case Fail{e}:
      Fail{e}
    case Done{+outer_inv}:
      enc_sp72.done(brc2_encrypt(prover_priv, ver_comp, outer_inv, iv_linkage, offset), prover_comp, ver_comp, cp_comp, level, norm, key_id)

def enc_sp72.shared(rs: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +prover_comp: +List<U32>, +ver_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +inner_bytes: +List<U32>, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{+shared_comp}:
      +offset = Hmac.hmac_sha256(shared_comp, inner_bytes)
      +proto_str = String.concat(["specific linkage revelation ", level_str(level), " ", norm])
      enc_sp72.outer(
        invoice_from_brc43(make_invoice43_local(Brc43.Level2{}, proto_str, key_id)),
        prover_priv, prover_comp, ver_comp, cp_comp, level, norm, key_id, offset, iv_linkage)

def enc_sp72.brc44(is_pay: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +norm: String, +key_id: String,
    +inner_bytes: +List<U32>, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match is_pay:
    case True{}:
      Fail{BadContext{}}
    case False{}:
      +sp = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), to_jac(b_pk))))
      enc_sp72.shared(sp, prover_priv, prover_comp, ver_comp, cp_comp, level, norm, key_id, inner_bytes, iv_linkage)

def enc_sp72.inner(rinner: Result<&2, &2, KeyLinkError, Brc43.Invoice43>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match rinner:
    case Fail{e}:
      Fail{e}
    case Done{Brc43.Invoice43{lv, Brc43.ProtocolName{+norm, +pn_bs}, kid}}:
      +inner_bytes = Brc43.invoice43_bytes(Brc43.Invoice43{lv, Brc43.ProtocolName{norm, pn_bs}, kid})
      enc_sp72.brc44(Brc43.is_brc29_payment_protocol_name(Brc43.ProtocolName{norm, pn_bs}), prover_priv, a_sc, prover_comp, ver_comp, cp_comp, b_pk, level, norm, key_id, inner_bytes, iv_linkage)

def enc_sp72.ver_anyone(is_any: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +ver_comp: +List<U32>, +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match is_any:
    case True{}:
      Fail{BadVerifierKey{}}
    case False{}:
      enc_sp72.inner(make_invoice43_local(level, protocol, key_id), prover_priv, a_sc, prover_comp, ver_comp, cp_comp, b_pk, level, key_id, iv_linkage)

def enc_sp72.ver(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      +vc = encode_pk(v_pk)
      enc_sp72.ver_anyone(is_anyone_pubkey(vc), prover_priv, a_sc, prover_comp, vc, cp_comp, b_pk, level, protocol, key_id, iv_linkage)

def enc_sp72.self(is_self: Bool,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +cp_comp: +List<U32>, +b_pk: Sec.SecPubKey, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      enc_sp72.ver(Sec.decode_sec_pubkey(verifier_sec), prover_priv, a_sc, prover_comp, cp_comp, b_pk, level, protocol, key_id, iv_linkage)

def enc_sp72.cp(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256, +prover_comp: +List<U32>,
    +verifier_sec: +List<U32>, +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+b_pk}:
      +cc = encode_pk(b_pk)
      enc_sp72.self(bytes_eq(prover_comp, cc), prover_priv, a_sc, prover_comp, cc, b_pk, verifier_sec, level, protocol, key_id, iv_linkage)

def enc_sp72.pub(rp: Result<&2, &2, KeyLinkError, +List<U32>>,
    +prover_priv: +List<U32>, +a_sc: Scalar.Scalar256,
    +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match rp:
    case Fail{e}:
      Fail{e}
    case Done{+prover_comp}:
      enc_sp72.cp(Sec.decode_sec_pubkey(counterparty_sec), prover_priv, a_sc, prover_comp, verifier_sec, level, protocol, key_id, iv_linkage)

def enc_sp72.priv(ma: Maybe<Scalar.Scalar256>,
    +prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  match ma:
    case None{}:
      Fail{BadPrivateKey{}}
    case Some{+a_sc}:
      +ap = point_to_compressed(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(scalar_to_fe256(a_sc), SecpLimb.generator())))
      enc_sp72.pub(ap, prover_priv, a_sc, counterparty_sec, verifier_sec, level, protocol, key_id, iv_linkage)

def encrypt_specific_payload72(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, SpecificPayload72>:
  enc_sp72.priv(Scalar.secret_from_bytes(prover_priv), prover_priv, counterparty_sec, verifier_sec, level, protocol, key_id, iv_linkage)

def dec_sp72.offset_len(ok: Bool, +prover: +List<U32>, +counterparty: +List<U32>, +inner_inv: +List<U32>, +offset: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      Done{UnverifiedSpecificLinkage{prover, counterparty, inner_inv, offset, NoProofZero{}}}

def dec_sp72.linkage(rlink: Result<&2, &2, KeyLinkError, +List<U32>>, +prover: +List<U32>, +counterparty: +List<U32>, +inner_inv: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rlink:
    case Fail{e}:
      Fail{e}
    case Done{+offset}:
      dec_sp72.offset_len(exact_len(32n, offset) && Validated.bytes_ok(offset), prover, counterparty, inner_inv, offset)

def dec_sp72.outer(router: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>, +inner_inv: +List<U32>, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match router:
    case Fail{e}:
      Fail{e}
    case Done{+outer_inv}:
      dec_sp72.linkage(brc2_decrypt(verifier_priv, prover, outer_inv, enc_linkage), prover, counterparty, inner_inv)

def dec_sp72.inner(rinner: Result<&2, &2, KeyLinkError, Brc43.Invoice43>,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +key_id: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rinner:
    case Fail{e}:
      Fail{e}
    case Done{Brc43.Invoice43{lv, Brc43.ProtocolName{+norm, pn_bs}, kid}}:
      +inner_bytes = Brc43.invoice43_bytes(Brc43.Invoice43{lv, Brc43.ProtocolName{norm, pn_bs}, kid})
      +proto_str = String.concat(["specific linkage revelation ", level_str(level), " ", norm])
      dec_sp72.outer(invoice_from_brc43(make_invoice43_local(Brc43.Level2{}, proto_str, key_id)), verifier_priv, prover, counterparty, inner_bytes, enc_linkage)

def dec_sp72.self(is_self: Bool,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>, +cp_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match is_self:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      dec_sp72.inner(make_invoice43_local(level, protocol, key_id), verifier_priv, prover_comp, cp_comp, level, key_id, enc_linkage)

def dec_sp72.cp(rc: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +prover_comp: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rc:
    case Fail{_}:
      Fail{BadCounterpartyKey{}}
    case Done{+c_pk}:
      +cc = encode_pk(c_pk)
      dec_sp72.self(bytes_eq(prover_comp, cc), verifier_priv, prover_comp, cc, level, protocol, key_id, enc_linkage)

def dec_sp72.prover(rp: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rp:
    case Fail{_}:
      Fail{BadProverKey{}}
    case Done{+p_pk}:
      dec_sp72.cp(Sec.decode_sec_pubkey(counterparty), verifier_priv, encode_pk(p_pk), level, protocol, key_id, enc_linkage)

def dec_sp72.vmatch(ok: Bool,
    +verifier_priv: +List<U32>, +prover: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match ok:
    case False{}:
      Fail{BadContext{}}
    case True{}:
      dec_sp72.prover(Sec.decode_sec_pubkey(prover), verifier_priv, counterparty, level, protocol, key_id, enc_linkage)

def dec_sp72.vpk(rv: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
    +verifier_priv: +List<U32>, +expected_v_comp: +List<U32>,
    +prover: +List<U32>, +counterparty: +List<U32>,
    +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +enc_linkage: +List<U32>) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rv:
    case Fail{_}:
      Fail{BadVerifierKey{}}
    case Done{+v_pk}:
      dec_sp72.vmatch(bytes_eq(expected_v_comp, encode_pk(v_pk)), verifier_priv, prover, counterparty, level, protocol, key_id, enc_linkage)

def dec_sp72.vpriv(rm: Result<&2, &2, KeyLinkError, +List<U32>>,
    +verifier_priv: +List<U32>, +rec: SpecificPayload72) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  match rm:
    case Fail{e}:
      Fail{e}
    case Done{+expected_v_comp}:
      match rec:
        case SpecificPayload72{prover, verifier, counterparty, level, protocol, key_id, enc_linkage}:
          dec_sp72.vpk(Sec.decode_sec_pubkey(verifier), verifier_priv, expected_v_comp, prover, counterparty, level, protocol, key_id, enc_linkage)

def decrypt_specific_payload72(+verifier_priv: +List<U32>, +rec: SpecificPayload72) -> Result<&2, &2, KeyLinkError, UnverifiedSpecificLinkage>:
  dec_sp72.vpriv(pub_of_priv(verifier_priv), verifier_priv, rec)

# ------------------------------------------------------------------------------
# Error String Helper (for conformance drivers and diagnostics)
# ------------------------------------------------------------------------------

def error_str(e: KeyLinkError) -> String:
  match e:
    case BadProverKey{}:
      "BadProverKey"
    case BadCounterpartyKey{}:
      "BadCounterpartyKey"
    case BadVerifierKey{}:
      "BadVerifierKey"
    case BadSharedSecret{}:
      "BadSharedSecret"
    case BadNoncePointR{}:
      "BadNoncePointR"
    case BadNoncePointSPrime{}:
      "BadNoncePointSPrime"
    case BadResponseScalar{}:
      "BadResponseScalar"
    case BadPrivateKey{}:
      "BadPrivateKey"
    case BadProofWidth{}:
      "BadProofWidth"
    case BadProofPayload{}:
      "BadProofPayload"
    case UnsupportedProofType{_}:
      "UnsupportedProofType"
    case SelfLinkage{}:
      "SelfLinkage"
    case BadContext{}:
      "BadContext"
    case DecryptionFailed{}:
      "DecryptionFailed"
    case Equation1Failed{}:
      "Equation1Failed"
    case Equation2Failed{}:
      "Equation2Failed"
    case CryptoInternal{}:
      "CryptoInternal"
