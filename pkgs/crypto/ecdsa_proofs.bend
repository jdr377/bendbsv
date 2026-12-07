import Base
import ../primitives/fe256.bend as Fe256
import ../primitives/validated.bend as Validated
import ./scalar256.bend as Scalar
import ./public_key.bend as Sec
import ./secp256k1_limb.bend as SecpLimb
import ./inverse256.bend as Inverse
import ./rfc6979.bend as Rfc
import ./ecdsa_limb.bend as Ecl

# ==============================================================================
# Full-width ECDSA verification helpers & compositional theorems
# (bsv-plan-crypto-der-ecdsa-fix, following planning/ARITHMETIC-STRATEGY.md)
# ==============================================================================

def d0() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def priv1() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def pub_uncomp_G() -> +List<U32>:
  [4, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152, 72, 58, 218, 119, 38, 163, 196, 101, 93, 164, 251, 252, 14, 17, 8, 168, 253, 23, 180, 72, 166, 133, 84, 25, 156, 71, 208, 143, 251, 16, 212, 184]

def nonce_k() -> Scalar.Scalar256:
  Scalar.Scalar256{38623, 10296, 28144, 2814, 49089, 63178, 46495, 8459, 42644, 49412, 60457, 51733, 54565, 27059, 38867, 260}

def verify_signed_out(sig: Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, +digest: +List<U32>, +pub: +List<U32>) -> Result<&2, &2, Ecl.EcdsaLimbError, Bool>:
  match sig:
    case Fail{_}:
      Done{False{}}
    case Done{Ecl.EcdsaSignature{r, s}}:
      Ecl.ecdsa_verify(digest, r, s, pub, True{})

def verify_prep_out(m: Maybe<&2, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>>, +digest: +List<U32>, +pub: +List<U32>) -> Result<&2, &2, Ecl.EcdsaLimbError, Bool>:
  match m:
    case None{}:
      Done{False{}}
    case Some{res}:
      verify_signed_out(res, digest, pub)

def compose_ecdsa_sign(+d: +List<U32>, +priv: +List<U32>, +sk: Scalar.Scalar256, +z: Scalar.Scalar256,
  +k0: +List<U32>, +v0: +List<U32>, +v1: +List<U32>, +ks: Scalar.Scalar256, +ax: Fe256.Fe256, +sig: Ecl.EcdsaSignature,
  dok: {Sec.exactly_32(d) && Validated.bytes_ok(d) == True{} : Bool},
  pok: {Scalar.secret_from_bytes(priv) == Some{sk} : Maybe<Scalar.Scalar256>},
  init_ok: {Rfc.initial_state(sk, d) == (k0, v0) : (+List<U32> & +List<U32>)},
  z_ok: {Rfc.reduce_bytes32(d) == z : Scalar.Scalar256},
  cand_ok: {Rfc.candidate.compute(k0, v0) == Rfc.Step{v1, ks, False{}, True{}} : Rfc.Step},
  v_ok: {Bool.not(Scalar.scalar_is_zero(ks)) && Scalar.is_well_formed(ks) == True{} : Bool},
  sp_ok: {Ecl.sign_point(ks) == Done{ax} : Result<&2, &2, Ecl.EcdsaSignError, Fe256.Fe256>},
  spp_ok: {Ecl.sign_prep.point(Done{ax}, ks, sk, z, True{}) == Some{Done{sig}} : Maybe<&2, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>>}) ->
  {Ecl.ecdsa_sign(d, priv, True{}) == Done{sig} : Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>}:
  e1 = Equal.cong(Bool, Maybe<&2, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>>, b => Ecl.sign_prep.valid(ks, sk, z, True{}, b), Bool.not(Scalar.scalar_is_zero(ks)) && Scalar.is_well_formed(ks), True{}, v_ok)
  e2 = Equal.cong(Result<&2, &2, Ecl.EcdsaSignError, Fe256.Fe256>, Maybe<&2, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>>, sp => Ecl.sign_prep.point(sp, ks, sk, z, True{}), Ecl.sign_point(ks), Done{ax}, sp_ok)
  prep_eq = Equal.trans(Maybe<&2, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>>, Ecl.sign_prep(ks, sk, z, True{}), Ecl.sign_prep.point(Done{ax}, ks, sk, z, True{}), Some{Done{sig}}, Equal.trans(Maybe<&2, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>>, Ecl.sign_prep(ks, sk, z, True{}), Ecl.sign_prep.point(Ecl.sign_point(ks), ks, sk, z, True{}), Ecl.sign_prep.point(Done{ax}, ks, sk, z, True{}), e1, e2), spp_ok)
  s1 = Equal.cong(Bool, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, b => Ecl.ecdsa_sign.go.digest(15n, d, priv, True{}, b), Sec.exactly_32(d) && Validated.bytes_ok(d), True{}, dok)
  s2 = Equal.cong(Maybe<Scalar.Scalar256>, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, m => Ecl.ecdsa_sign.go.priv(15n, d, True{}, m), Scalar.secret_from_bytes(priv), Some{sk}, pok)
  s3 = Equal.cong((+List<U32> & +List<U32>), Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, st => Ecl.ecdsa_sign.go.state(st, 15n, sk, Rfc.reduce_bytes32(d), True{}), Rfc.initial_state(sk, d), (k0, v0), init_ok)
  s4 = Equal.cong(Scalar.Scalar256, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, zv => Ecl.ecdsa_sign.go.state((k0, v0), 15n, sk, zv, True{}), Rfc.reduce_bytes32(d), z, z_ok)
  s5 = Equal.cong(Rfc.Step, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, step => Ecl.sign_attempt(15n, Ecl.sign_candidate(step, sk, z, True{}), sk, z, k0, True{}), Rfc.candidate.compute(k0, v0), Rfc.Step{v1, ks, False{}, True{}}, cand_ok)
  s6 = Equal.cong(Maybe<&2, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>>, Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, out => Ecl.sign_attempt(15n, Ecl.SignCandidate{v1, out}, sk, z, k0, True{}), Ecl.sign_prep(ks, sk, z, True{}), Some{Done{sig}}, prep_eq)
  t12 = Equal.trans(Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, Ecl.ecdsa_sign(d, priv, True{}), Ecl.ecdsa_sign.go.priv(15n, d, True{}, Scalar.secret_from_bytes(priv)), Ecl.ecdsa_sign.go.priv(15n, d, True{}, Some{sk}), s1, s2)
  t123 = Equal.trans(Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, Ecl.ecdsa_sign(d, priv, True{}), Ecl.ecdsa_sign.go.priv(15n, d, True{}, Some{sk}), Ecl.ecdsa_sign.go.state((k0, v0), 15n, sk, Rfc.reduce_bytes32(d), True{}), t12, s3)
  t1234 = Equal.trans(Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, Ecl.ecdsa_sign(d, priv, True{}), Ecl.ecdsa_sign.go.state((k0, v0), 15n, sk, Rfc.reduce_bytes32(d), True{}), Ecl.ecdsa_sign.go.state((k0, v0), 15n, sk, z, True{}), t123, s4)
  t12345 = Equal.trans(Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, Ecl.ecdsa_sign(d, priv, True{}), Ecl.ecdsa_sign.go.state((k0, v0), 15n, sk, z, True{}), Ecl.sign_attempt(15n, Ecl.sign_candidate(Rfc.Step{v1, ks, False{}, True{}}, sk, z, True{}), sk, z, k0, True{}), t1234, s5)
  Equal.trans(Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, Ecl.ecdsa_sign(d, priv, True{}), Ecl.sign_attempt(15n, Ecl.SignCandidate{v1, Ecl.sign_prep(ks, sk, z, True{})}, sk, z, k0, True{}), Done{sig}, t12345, s6)

def compose_sign_then_verify(+d: +List<U32>, +priv: +List<U32>, +r: +List<U32>, +s: +List<U32>, +pub: +List<U32>,
  sign_eq: {Ecl.ecdsa_sign(d, priv, True{}) == Done{Ecl.EcdsaSignature{r, s}} : Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>},
  ver_eq: {Ecl.ecdsa_verify(d, r, s, pub, True{}) == Done{True{}} : Result<&2, &2, Ecl.EcdsaLimbError, Bool>}) ->
  {verify_signed_out(Ecl.ecdsa_sign(d, priv, True{}), d, pub) == Done{True{}} : Result<&2, &2, Ecl.EcdsaLimbError, Bool>}:
  c1 = Equal.cong(Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>, Result<&2, &2, Ecl.EcdsaLimbError, Bool>,
    sig => verify_signed_out(sig, d, pub),
    Ecl.ecdsa_sign(d, priv, True{}), Done{Ecl.EcdsaSignature{r, s}}, sign_eq)
  Equal.trans(Result<&2, &2, Ecl.EcdsaLimbError, Bool>,
    verify_signed_out(Ecl.ecdsa_sign(d, priv, True{}), d, pub),
    Ecl.ecdsa_verify(d, r, s, pub, True{}),
    Done{True{}}, c1, ver_eq)
