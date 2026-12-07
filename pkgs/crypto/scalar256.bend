import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated

# ==============================================================================
# Scalar256: scalar arithmetic modulo the secp256k1 group order n
# (bead bsv-plan-scalar-field)
#
# n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
#
# Representation: SIXTEEN 16-bit digits in U32; value = sum d_i 2^(16 i).
# Every digit is documented to be < 2^16 (invariant, maintained by all
# constructors in this module). This is DISTINCT from Fe256 (base field
# p = 2^256 - 2^32 - 977, 8x32): nothing here uses p-specific reduction.
#
# Montgomery form: R = 2^256. to_mont256(a) = a*R mod n, from_mont256(a) =
# a*R^{-1} mod n. mont256s(a, b) = a*b*R^{-1} mod n. The CIOS reduction uses
# m' = -n^{-1} mod 2^16 = 45375 (0xb13f) and ADDS the correction multiple
# m*n. (The ts-stack MontgomoryMethod uses the positive inverse +n^{-1} mod R
# and SUBTRACTS its correction; same idea, opposite sign conventions. Fiat
# Crypto's 32-bit constant for this modulus is 0x5588b13f = -n^{-1} mod 2^32;
# its low half is 0xb13f.)
#
# Audited constants (recomputed three ways: direct, pow(), 2^256 - k*n):
#   n      = digits LE below
#   n0inv  = 45375 ; (n * 45375 + 1) mod 2^16 == 0
#   R mod n   = 0x000000000000000000000000000000014551231950b75fc4402da1732fc9bebf
#   R^2 mod n = 0x9d671cd581c69bc5e697f5e45bcd07c6741496c20e7cf878896cf21467d7d140
#   R*R mod n == 2^512 mod n == R^2 mod n (checked three ways)
# The full audit, the emission, and the bounds asserted on every oracle
# vector live in scripts/gen_scalar256.py (regeneration is reproducible).
#
# --------------------------------------------------------------------------
# WRITTEN INVARIANT FOR ONE CIOS ROW (bsv-crypto.3; the proof lives there)
# --------------------------------------------------------------------------
#
# Notation: s = 16, digit base B = 2^16. State T[0..s+1] (s+2 slots), T[s+1]
# == 0 at row entry. X := sum_j T[j]*B^j. Digits of a, of the current b digit
# and of n satisfy a_j, b_i, n_j < B. At row i, the loop invariant is
#   X == a * (sum_{t<i} b_t B^t) * R  (mod n)   ... phase-1 entry
# and the row transforms X -> X'' with X'' == a * (sum_{t<=i} b_t B^t) * R
# (mod n) as follows:
#
#   Phase 1 (multiply-accumulate): for j = 0..s-1, in order,
#     U_j := T[j] + a_j*b_i + C_{j-1} (C_{-1} = 0),
#     T[j] := U_j mod B,  C_j := floor(U_j / B).
#     C_{s-1} is folded into slots s and s+1:
#     u := T[s] + C_{s-1}; T[s] := u mod B; T[s+1] += floor(u / B).
#     Value after phase 1: U = X + a*b_i, each U_j <= 2^32 - 1 (fits U32).
#
#   Correction digit: m := U[0] * n0inv mod B  (m < B; n0inv = -n^{-1} mod B).
#
#   Phase 2 (modulus correction): for j = 0..s-1, in order,
#     V_j := T[j] + m*n_j + C_{j-1} (C_{-1} = 0),
#     T[j] := V_j mod B,  C_j := floor(V_j / B).
#     The same fold of C_{s-1} into slots s and s+1. Each V_j <= 2^32 - 1.
#
#   Digit drop: T[j] := T[j+1] for j = 0..s, T[s+1] := 0.
#
# Row lemma (to be proved in bsv-crypto.3; statement pinned here):
#   (i)   after phase 2, T[0] == 0 (because U[0] + m*n_0 == 0 mod B by the
#         construction of m), and the digit drop preserves the encoded
#         value's congruence class: X' == (U + m*n) / B == (X + a*b_i)*B^{-1}
#         (mod n)  (n odd => B invertible mod n),
#   (ii)  every intermediate U_j, V_j <= 2^32 - 1, slot-16 folds <= 2^17 - 2,
#         slot-17 folds <= 2,
#   (iii) after 16 iterations the final X_16 < 2n, so exactly one
#         conditional subtraction of n (cond_sub_n, used by the marked tail
#         below and by add256s) restores a canonical representative in
#         [0, n), which fits 16 digits.
#   Composition: iterating for i = 0..15 yields
#     X_16 == a*b*R^{-1} (mod n),  R = B^16 = 2^256.
#
# Bounds and this invariant are documented, not machine-checked here yet; the
# checker-verified row proof is bsv-crypto.3 (BINARY-PROOF-DESIGN.md route:
# full-adder L1, Word.adc L2, carry-out L3; induction over the fixed limb
# sequence, no unary Nat magnitudes).
#
# --------------------------------------------------------------------------
# API contract
# --------------------------------------------------------------------------
#
#   Canonical Scalar256 values are always < n. Public ops require canonical
#   inputs (documented; constructors and ops below maintain the invariant).
#   mont256s / to_mont256 / from_mont256 / mul256s take and return canonical
#   values.
#   secret_from_bytes: exactly 32 valid bytes, 1 <= x < n, else None.
#   digest_to_scalar: full reduction mod n over ANY length byte list
#     (empty list -> 0); each byte masked to 8 bits.
#   scalar_to_be_bytes: always exactly 32 big-endian bytes.
#   Variable-time: this is a conformance reference. No side-channel or
#   constant-time property is claimed. Production signing belongs to a
#   separate adapter over a vetted constant-time backend.
#
# References: ts-stack Curve.ts / MontgomoryMethod.ts (semantics + opposite
# sign convention), element-math big.bend (hub Bend CIOS reference), Fiat
# Crypto secp256k1_montgomery_scalar_32.c (generated reference, MIT),
# Handbook of Applied Cryptography 14.36.
# ==============================================================================

type Scalar256 is Data:
  Scalar256{
    d0: U32, d1: U32, d2: U32, d3: U32,
    d4: U32, d5: U32, d6: U32, d7: U32,
    d8: U32, d9: U32, d10: U32, d11: U32,
    d12: U32, d13: U32, d14: U32, d15: U32
  }

# ---- small constants -------------------------------------------------------

def zero256() -> Scalar256:
  Scalar256{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

def one256() -> Scalar256:
  Scalar256{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

def two256() -> Scalar256:
  Scalar256{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

def two_fifty_six256() -> Scalar256:
  Scalar256{256, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

# n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 (LE digits)
def n256() -> Scalar256:
  Scalar256{16705, 53302, 24204, 49106, 41019, 44872, 56550, 47790, 65534, 65535, 65535, 65535, 65535, 65535, 65535, 65535}

# R mod n = 0x000000000000000000000000000000014551231950b75fc4402da1732fc9bebf
def r_mod_n256() -> Scalar256:
  Scalar256{48831, 12233, 41331, 16429, 24516, 20663, 8985, 17745, 1, 0, 0, 0, 0, 0, 0, 0}

# R^2 mod n = 0x9d671cd581c69bc5e697f5e45bcd07c6741496c20e7cf878896cf21467d7d140
def r2_mod_n256() -> Scalar256:
  Scalar256{53568, 26583, 61972, 35180, 63608, 3708, 38594, 29716, 1990, 23501, 62948, 59031, 39877, 33222, 7381, 40295}

# -n^{-1} mod 2^16 = 45375 = 0xb13f
def n_neg_inv_16() -> U32:
  45375

# A small value masked to two little-endian digits.
def small256s(+v: U32) -> Scalar256:
  Scalar256{U32.and(v, 65535), U32.and(U32.shrn(v, 16n), 65535), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

# Conditional digit select: borrow == 0 -> raw (v - n), else orig.
def cond_digit(borrow: U32, raw: U32, orig: U32) -> U32:
  match borrow:
    case 0:
      raw
    case _:
      orig

# ---- the 17-slot conditional subtraction shared by add256s and mont256s ---

def cond_sub_n(+v0: U32, +v1: U32, +v2: U32, +v3: U32, +v4: U32, +v5: U32, +v6: U32, +v7: U32, +v8: U32, +v9: U32, +v10: U32, +v11: U32, +v12: U32, +v13: U32, +v14: U32, +v15: U32, +v16: U32) -> Scalar256:
  # Subtract n as a 17-slot value (n's slot-16 pad is 0). Values are below
  # 2n, so exactly one conditional subtraction suffices; the result fits
  # 16 digits in both branches (slot 16 of the raw difference is always 0
  # when v >= n, and v < n < 2^256 otherwise).
  +y0 = ((v0 + 65536 : U32) - 16705 : U32)
  +w0 = (1 - (y0 / 65536 : U32) : U32)
  +r0 = (U32.and(y0, 65535))
  +y1 = (((v1 + 65536 : U32) - 53302 : U32) - w0 : U32)
  +w1 = (1 - (y1 / 65536 : U32) : U32)
  +r1 = (U32.and(y1, 65535))
  +y2 = (((v2 + 65536 : U32) - 24204 : U32) - w1 : U32)
  +w2 = (1 - (y2 / 65536 : U32) : U32)
  +r2 = (U32.and(y2, 65535))
  +y3 = (((v3 + 65536 : U32) - 49106 : U32) - w2 : U32)
  +w3 = (1 - (y3 / 65536 : U32) : U32)
  +r3 = (U32.and(y3, 65535))
  +y4 = (((v4 + 65536 : U32) - 41019 : U32) - w3 : U32)
  +w4 = (1 - (y4 / 65536 : U32) : U32)
  +r4 = (U32.and(y4, 65535))
  +y5 = (((v5 + 65536 : U32) - 44872 : U32) - w4 : U32)
  +w5 = (1 - (y5 / 65536 : U32) : U32)
  +r5 = (U32.and(y5, 65535))
  +y6 = (((v6 + 65536 : U32) - 56550 : U32) - w5 : U32)
  +w6 = (1 - (y6 / 65536 : U32) : U32)
  +r6 = (U32.and(y6, 65535))
  +y7 = (((v7 + 65536 : U32) - 47790 : U32) - w6 : U32)
  +w7 = (1 - (y7 / 65536 : U32) : U32)
  +r7 = (U32.and(y7, 65535))
  +y8 = (((v8 + 65536 : U32) - 65534 : U32) - w7 : U32)
  +w8 = (1 - (y8 / 65536 : U32) : U32)
  +r8 = (U32.and(y8, 65535))
  +y9 = (((v9 + 65536 : U32) - 65535 : U32) - w8 : U32)
  +w9 = (1 - (y9 / 65536 : U32) : U32)
  +r9 = (U32.and(y9, 65535))
  +y10 = (((v10 + 65536 : U32) - 65535 : U32) - w9 : U32)
  +w10 = (1 - (y10 / 65536 : U32) : U32)
  +r10 = (U32.and(y10, 65535))
  +y11 = (((v11 + 65536 : U32) - 65535 : U32) - w10 : U32)
  +w11 = (1 - (y11 / 65536 : U32) : U32)
  +r11 = (U32.and(y11, 65535))
  +y12 = (((v12 + 65536 : U32) - 65535 : U32) - w11 : U32)
  +w12 = (1 - (y12 / 65536 : U32) : U32)
  +r12 = (U32.and(y12, 65535))
  +y13 = (((v13 + 65536 : U32) - 65535 : U32) - w12 : U32)
  +w13 = (1 - (y13 / 65536 : U32) : U32)
  +r13 = (U32.and(y13, 65535))
  +y14 = (((v14 + 65536 : U32) - 65535 : U32) - w13 : U32)
  +w14 = (1 - (y14 / 65536 : U32) : U32)
  +r14 = (U32.and(y14, 65535))
  +y15 = (((v15 + 65536 : U32) - 65535 : U32) - w14 : U32)
  +w15 = (1 - (y15 / 65536 : U32) : U32)
  +r15 = (U32.and(y15, 65535))
  +y16 = (((v16 + 65536 : U32) - 0 : U32) - w15 : U32)
  +b_out = (1 - (y16 / 65536 : U32) : U32)
  Scalar256{
    cond_digit(b_out, r0, v0), cond_digit(b_out, r1, v1), cond_digit(b_out, r2, v2), cond_digit(b_out, r3, v3),
    cond_digit(b_out, r4, v4), cond_digit(b_out, r5, v5), cond_digit(b_out, r6, v6), cond_digit(b_out, r7, v7),
    cond_digit(b_out, r8, v8), cond_digit(b_out, r9, v9), cond_digit(b_out, r10, v10), cond_digit(b_out, r11, v11),
    cond_digit(b_out, r12, v12), cond_digit(b_out, r13, v13), cond_digit(b_out, r14, v14), cond_digit(b_out, r15, v15)
  }

# ---- canonical add / sub (mod n) ------------------------------------------

def add256s(a: Scalar256, b: Scalar256) -> Scalar256:
  match a:
    case Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      match b:
        case Scalar256{+b0, +b1, +b2, +b3, +b4, +b5, +b6, +b7, +b8, +b9, +b10, +b11, +b12, +b13, +b14, +b15}:
          +t0 = (a0 + b0 : U32)
          +d0 = (U32.and(t0, 65535))
          +c0 = (U32.shrn(t0, 16n))
          +t1 = ((a1 + b1 : U32) + c0 : U32)
          +d1 = (U32.and(t1, 65535))
          +c1 = (U32.shrn(t1, 16n))
          +t2 = ((a2 + b2 : U32) + c1 : U32)
          +d2 = (U32.and(t2, 65535))
          +c2 = (U32.shrn(t2, 16n))
          +t3 = ((a3 + b3 : U32) + c2 : U32)
          +d3 = (U32.and(t3, 65535))
          +c3 = (U32.shrn(t3, 16n))
          +t4 = ((a4 + b4 : U32) + c3 : U32)
          +d4 = (U32.and(t4, 65535))
          +c4 = (U32.shrn(t4, 16n))
          +t5 = ((a5 + b5 : U32) + c4 : U32)
          +d5 = (U32.and(t5, 65535))
          +c5 = (U32.shrn(t5, 16n))
          +t6 = ((a6 + b6 : U32) + c5 : U32)
          +d6 = (U32.and(t6, 65535))
          +c6 = (U32.shrn(t6, 16n))
          +t7 = ((a7 + b7 : U32) + c6 : U32)
          +d7 = (U32.and(t7, 65535))
          +c7 = (U32.shrn(t7, 16n))
          +t8 = ((a8 + b8 : U32) + c7 : U32)
          +d8 = (U32.and(t8, 65535))
          +c8 = (U32.shrn(t8, 16n))
          +t9 = ((a9 + b9 : U32) + c8 : U32)
          +d9 = (U32.and(t9, 65535))
          +c9 = (U32.shrn(t9, 16n))
          +t10 = ((a10 + b10 : U32) + c9 : U32)
          +d10 = (U32.and(t10, 65535))
          +c10 = (U32.shrn(t10, 16n))
          +t11 = ((a11 + b11 : U32) + c10 : U32)
          +d11 = (U32.and(t11, 65535))
          +c11 = (U32.shrn(t11, 16n))
          +t12 = ((a12 + b12 : U32) + c11 : U32)
          +d12 = (U32.and(t12, 65535))
          +c12 = (U32.shrn(t12, 16n))
          +t13 = ((a13 + b13 : U32) + c12 : U32)
          +d13 = (U32.and(t13, 65535))
          +c13 = (U32.shrn(t13, 16n))
          +t14 = ((a14 + b14 : U32) + c13 : U32)
          +d14 = (U32.and(t14, 65535))
          +c14 = (U32.shrn(t14, 16n))
          +t15 = ((a15 + b15 : U32) + c14 : U32)
          +d15 = (U32.and(t15, 65535))
          +c15 = (U32.shrn(t15, 16n))
          cond_sub_n(d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15, c15)

# 16-digit wrapping subtraction, borrow out in the pair.
def sub256s.raw_core(+a0: U32, +a1: U32, +a2: U32, +a3: U32, +a4: U32, +a5: U32, +a6: U32, +a7: U32, +a8: U32, +a9: U32, +a10: U32, +a11: U32, +a12: U32, +a13: U32, +a14: U32, +a15: U32, +b0: U32, +b1: U32, +b2: U32, +b3: U32, +b4: U32, +b5: U32, +b6: U32, +b7: U32, +b8: U32, +b9: U32, +b10: U32, +b11: U32, +b12: U32, +b13: U32, +b14: U32, +b15: U32) -> (U32 & Scalar256):
  +y0 = ((a0 + 65536 : U32) - b0 : U32)
  +w0 = (1 - (y0 / 65536 : U32) : U32)
  +r0 = (U32.and(y0, 65535))
  +y1 = (((a1 + 65536 : U32) - b1 : U32) - w0 : U32)
  +w1 = (1 - (y1 / 65536 : U32) : U32)
  +r1 = (U32.and(y1, 65535))
  +y2 = (((a2 + 65536 : U32) - b2 : U32) - w1 : U32)
  +w2 = (1 - (y2 / 65536 : U32) : U32)
  +r2 = (U32.and(y2, 65535))
  +y3 = (((a3 + 65536 : U32) - b3 : U32) - w2 : U32)
  +w3 = (1 - (y3 / 65536 : U32) : U32)
  +r3 = (U32.and(y3, 65535))
  +y4 = (((a4 + 65536 : U32) - b4 : U32) - w3 : U32)
  +w4 = (1 - (y4 / 65536 : U32) : U32)
  +r4 = (U32.and(y4, 65535))
  +y5 = (((a5 + 65536 : U32) - b5 : U32) - w4 : U32)
  +w5 = (1 - (y5 / 65536 : U32) : U32)
  +r5 = (U32.and(y5, 65535))
  +y6 = (((a6 + 65536 : U32) - b6 : U32) - w5 : U32)
  +w6 = (1 - (y6 / 65536 : U32) : U32)
  +r6 = (U32.and(y6, 65535))
  +y7 = (((a7 + 65536 : U32) - b7 : U32) - w6 : U32)
  +w7 = (1 - (y7 / 65536 : U32) : U32)
  +r7 = (U32.and(y7, 65535))
  +y8 = (((a8 + 65536 : U32) - b8 : U32) - w7 : U32)
  +w8 = (1 - (y8 / 65536 : U32) : U32)
  +r8 = (U32.and(y8, 65535))
  +y9 = (((a9 + 65536 : U32) - b9 : U32) - w8 : U32)
  +w9 = (1 - (y9 / 65536 : U32) : U32)
  +r9 = (U32.and(y9, 65535))
  +y10 = (((a10 + 65536 : U32) - b10 : U32) - w9 : U32)
  +w10 = (1 - (y10 / 65536 : U32) : U32)
  +r10 = (U32.and(y10, 65535))
  +y11 = (((a11 + 65536 : U32) - b11 : U32) - w10 : U32)
  +w11 = (1 - (y11 / 65536 : U32) : U32)
  +r11 = (U32.and(y11, 65535))
  +y12 = (((a12 + 65536 : U32) - b12 : U32) - w11 : U32)
  +w12 = (1 - (y12 / 65536 : U32) : U32)
  +r12 = (U32.and(y12, 65535))
  +y13 = (((a13 + 65536 : U32) - b13 : U32) - w12 : U32)
  +w13 = (1 - (y13 / 65536 : U32) : U32)
  +r13 = (U32.and(y13, 65535))
  +y14 = (((a14 + 65536 : U32) - b14 : U32) - w13 : U32)
  +w14 = (1 - (y14 / 65536 : U32) : U32)
  +r14 = (U32.and(y14, 65535))
  +y15 = (((a15 + 65536 : U32) - b15 : U32) - w14 : U32)
  +w15 = (1 - (y15 / 65536 : U32) : U32)
  +r15 = (U32.and(y15, 65535))
  (w15, Scalar256{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15})

# 16-digit wrapping add of n (top carry discarded), used after a borrow.
def add256s.n_core(+r0: U32, +r1: U32, +r2: U32, +r3: U32, +r4: U32, +r5: U32, +r6: U32, +r7: U32, +r8: U32, +r9: U32, +r10: U32, +r11: U32, +r12: U32, +r13: U32, +r14: U32, +r15: U32) -> Scalar256:
  +t0 = (r0 + 16705 : U32)
  +d0 = (U32.and(t0, 65535))
  +c0 = (U32.shrn(t0, 16n))
  +t1 = ((r1 + 53302 : U32) + c0 : U32)
  +d1 = (U32.and(t1, 65535))
  +c1 = (U32.shrn(t1, 16n))
  +t2 = ((r2 + 24204 : U32) + c1 : U32)
  +d2 = (U32.and(t2, 65535))
  +c2 = (U32.shrn(t2, 16n))
  +t3 = ((r3 + 49106 : U32) + c2 : U32)
  +d3 = (U32.and(t3, 65535))
  +c3 = (U32.shrn(t3, 16n))
  +t4 = ((r4 + 41019 : U32) + c3 : U32)
  +d4 = (U32.and(t4, 65535))
  +c4 = (U32.shrn(t4, 16n))
  +t5 = ((r5 + 44872 : U32) + c4 : U32)
  +d5 = (U32.and(t5, 65535))
  +c5 = (U32.shrn(t5, 16n))
  +t6 = ((r6 + 56550 : U32) + c5 : U32)
  +d6 = (U32.and(t6, 65535))
  +c6 = (U32.shrn(t6, 16n))
  +t7 = ((r7 + 47790 : U32) + c6 : U32)
  +d7 = (U32.and(t7, 65535))
  +c7 = (U32.shrn(t7, 16n))
  +t8 = ((r8 + 65534 : U32) + c7 : U32)
  +d8 = (U32.and(t8, 65535))
  +c8 = (U32.shrn(t8, 16n))
  +t9 = ((r9 + 65535 : U32) + c8 : U32)
  +d9 = (U32.and(t9, 65535))
  +c9 = (U32.shrn(t9, 16n))
  +t10 = ((r10 + 65535 : U32) + c9 : U32)
  +d10 = (U32.and(t10, 65535))
  +c10 = (U32.shrn(t10, 16n))
  +t11 = ((r11 + 65535 : U32) + c10 : U32)
  +d11 = (U32.and(t11, 65535))
  +c11 = (U32.shrn(t11, 16n))
  +t12 = ((r12 + 65535 : U32) + c11 : U32)
  +d12 = (U32.and(t12, 65535))
  +c12 = (U32.shrn(t12, 16n))
  +t13 = ((r13 + 65535 : U32) + c12 : U32)
  +d13 = (U32.and(t13, 65535))
  +c13 = (U32.shrn(t13, 16n))
  +t14 = ((r14 + 65535 : U32) + c13 : U32)
  +d14 = (U32.and(t14, 65535))
  +c14 = (U32.shrn(t14, 16n))
  +t15 = ((r15 + 65535 : U32) + c14 : U32)
  +d15 = (U32.and(t15, 65535))
  Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15}

def sub256s.finish(borrow: U32, +r0: U32, +r1: U32, +r2: U32, +r3: U32, +r4: U32, +r5: U32, +r6: U32, +r7: U32, +r8: U32, +r9: U32, +r10: U32, +r11: U32, +r12: U32, +r13: U32, +r14: U32, +r15: U32) -> Scalar256:
  match borrow:
    case 0:
      Scalar256{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15}
    case _:
      add256s.n_core(r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15)

def sub256s.go(pair: (U32 & Scalar256)) -> Scalar256:
  match pair:
    case (borrow, raw):
      match raw:
        case Scalar256{+r0, +r1, +r2, +r3, +r4, +r5, +r6, +r7, +r8, +r9, +r10, +r11, +r12, +r13, +r14, +r15}:
          sub256s.finish(borrow, r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15)

def sub256s(a: Scalar256, b: Scalar256) -> Scalar256:
  match a:
    case Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      match b:
        case Scalar256{+b0, +b1, +b2, +b3, +b4, +b5, +b6, +b7, +b8, +b9, +b10, +b11, +b12, +b13, +b14, +b15}:
          sub256s.go(sub256s.raw_core(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15))

# ---- compare: 0 = eq, 1 = lt, 2 = ge ---------------------------------------

def cmp_pair.hi(gt: Bool) -> Nat:
  match gt:
    case True{}:
      2n
    case False{}:
      0n

def cmp_pair.go(lt: Bool, gt: Bool) -> Nat:
  match lt:
    case True{}:
      1n
    case False{}:
      cmp_pair.hi(gt)

def cmp_pair(+l: U32, +m: U32) -> Nat:
  cmp_pair.go(U32.is_lt(l, m), U32.is_gt(l, m))

def cmp_tail1(code: Nat, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_pair(l0, m0)
    case _:
      code

def cmp_tail2(code: Nat, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail1(cmp_pair(l1, m1), l0, m0)
    case _:
      code

def cmp_tail3(code: Nat, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail2(cmp_pair(l2, m2), l1, m1, l0, m0)
    case _:
      code

def cmp_tail4(code: Nat, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail3(cmp_pair(l3, m3), l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail5(code: Nat, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail4(cmp_pair(l4, m4), l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail6(code: Nat, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail5(cmp_pair(l5, m5), l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail7(code: Nat, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail6(cmp_pair(l6, m6), l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail8(code: Nat, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail7(cmp_pair(l7, m7), l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail9(code: Nat, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail8(cmp_pair(l8, m8), l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail10(code: Nat, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail9(cmp_pair(l9, m9), l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail11(code: Nat, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail10(cmp_pair(l10, m10), l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail12(code: Nat, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail11(cmp_pair(l11, m11), l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail13(code: Nat, l12: U32, m12: U32, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail12(cmp_pair(l12, m12), l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail14(code: Nat, l13: U32, m13: U32, l12: U32, m12: U32, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail13(cmp_pair(l13, m13), l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_tail15(code: Nat, l14: U32, m14: U32, l13: U32, m13: U32, l12: U32, m12: U32, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  match code:
    case 0n:
      cmp_tail14(cmp_pair(l14, m14), l13, m13, l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case _:
      code

def cmp_stage15(l15: U32, m15: U32, l14: U32, m14: U32, l13: U32, m13: U32, l12: U32, m12: U32, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) -> Nat:
  cmp_tail15(cmp_pair(l15, m15), l14, m14, l13, m13, l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)

def cmp256s(+a: Scalar256, +b: Scalar256) -> Nat:
  match a:
    case Scalar256{+l0, +l1, +l2, +l3, +l4, +l5, +l6, +l7, +l8, +l9, +l10, +l11, +l12, +l13, +l14, +l15}:
      match b:
        case Scalar256{+m0, +m1, +m2, +m3, +m4, +m5, +m6, +m7, +m8, +m9, +m10, +m11, +m12, +m13, +m14, +m15}:
          cmp_stage15(l15, m15, l14, m14, l13, m13, l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)

def eq256s.go(code: Nat) -> Bool:
  match code:
    case 0n:
      True{}
    case _:
      False{}

def eq256s(a: Scalar256, b: Scalar256) -> Bool:
  eq256s.go(cmp256s(a, b))

def lt256s.go(code: Nat) -> Bool:
  match code:
    case 1n:
      True{}
    case _:
      False{}

def lt256s(a: Scalar256, b: Scalar256) -> Bool:
  lt256s.go(cmp256s(a, b))

def scalar_is_zero(s: Scalar256) -> Bool:
  eq256s(s, zero256())

# BEGIN GENERATED mont256s -- scripts/gen_scalar256.py; do not edit by hand
type RowState is Data:
  RowState{t0: U32, t1: U32, t2: U32, t3: U32, t4: U32, t5: U32, t6: U32, t7: U32, t8: U32, t9: U32, t10: U32, t11: U32, t12: U32, t13: U32, t14: U32, t15: U32, t16: U32}

def cios_first_row(a: Scalar256, +b0: U32) -> RowState:
  match a:
    case Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      +q0_0 = (a0 * b0 : U32)
      +t0_0 = (q0_0)
      +s0_0 = (U32.and(t0_0, 65535))
      +k0_0 = (U32.shrn(t0_0, 16n))
      +q0_1 = (a1 * b0 : U32)
      +t0_1 = ((q0_1 + k0_0 : U32))
      +s0_1 = (U32.and(t0_1, 65535))
      +k0_1 = (U32.shrn(t0_1, 16n))
      +q0_2 = (a2 * b0 : U32)
      +t0_2 = ((q0_2 + k0_1 : U32))
      +s0_2 = (U32.and(t0_2, 65535))
      +k0_2 = (U32.shrn(t0_2, 16n))
      +q0_3 = (a3 * b0 : U32)
      +t0_3 = ((q0_3 + k0_2 : U32))
      +s0_3 = (U32.and(t0_3, 65535))
      +k0_3 = (U32.shrn(t0_3, 16n))
      +q0_4 = (a4 * b0 : U32)
      +t0_4 = ((q0_4 + k0_3 : U32))
      +s0_4 = (U32.and(t0_4, 65535))
      +k0_4 = (U32.shrn(t0_4, 16n))
      +q0_5 = (a5 * b0 : U32)
      +t0_5 = ((q0_5 + k0_4 : U32))
      +s0_5 = (U32.and(t0_5, 65535))
      +k0_5 = (U32.shrn(t0_5, 16n))
      +q0_6 = (a6 * b0 : U32)
      +t0_6 = ((q0_6 + k0_5 : U32))
      +s0_6 = (U32.and(t0_6, 65535))
      +k0_6 = (U32.shrn(t0_6, 16n))
      +q0_7 = (a7 * b0 : U32)
      +t0_7 = ((q0_7 + k0_6 : U32))
      +s0_7 = (U32.and(t0_7, 65535))
      +k0_7 = (U32.shrn(t0_7, 16n))
      +q0_8 = (a8 * b0 : U32)
      +t0_8 = ((q0_8 + k0_7 : U32))
      +s0_8 = (U32.and(t0_8, 65535))
      +k0_8 = (U32.shrn(t0_8, 16n))
      +q0_9 = (a9 * b0 : U32)
      +t0_9 = ((q0_9 + k0_8 : U32))
      +s0_9 = (U32.and(t0_9, 65535))
      +k0_9 = (U32.shrn(t0_9, 16n))
      +q0_10 = (a10 * b0 : U32)
      +t0_10 = ((q0_10 + k0_9 : U32))
      +s0_10 = (U32.and(t0_10, 65535))
      +k0_10 = (U32.shrn(t0_10, 16n))
      +q0_11 = (a11 * b0 : U32)
      +t0_11 = ((q0_11 + k0_10 : U32))
      +s0_11 = (U32.and(t0_11, 65535))
      +k0_11 = (U32.shrn(t0_11, 16n))
      +q0_12 = (a12 * b0 : U32)
      +t0_12 = ((q0_12 + k0_11 : U32))
      +s0_12 = (U32.and(t0_12, 65535))
      +k0_12 = (U32.shrn(t0_12, 16n))
      +q0_13 = (a13 * b0 : U32)
      +t0_13 = ((q0_13 + k0_12 : U32))
      +s0_13 = (U32.and(t0_13, 65535))
      +k0_13 = (U32.shrn(t0_13, 16n))
      +q0_14 = (a14 * b0 : U32)
      +t0_14 = ((q0_14 + k0_13 : U32))
      +s0_14 = (U32.and(t0_14, 65535))
      +k0_14 = (U32.shrn(t0_14, 16n))
      +q0_15 = (a15 * b0 : U32)
      +t0_15 = ((q0_15 + k0_14 : U32))
      +s0_15 = (U32.and(t0_15, 65535))
      +k0_15 = (U32.shrn(t0_15, 16n))
      +t0_16 = (k0_15)
      +s0_16 = (U32.and(t0_16, 65535))
      +d0_16 = (U32.shrn(t0_16, 16n))
      +s0_17 = (d0_16)
      +m0 = (U32.and((s0_0 * 45375 : U32), 65535))
      +r0_0 = (m0 * 16705 : U32)
      +u0_0 = ((s0_0 + r0_0 : U32))
      +v0_0 = (U32.and(u0_0, 65535))
      +w0_0 = (U32.shrn(u0_0, 16n))
      +r0_1 = (m0 * 53302 : U32)
      +u0_1 = (((s0_1 + r0_1 : U32) + w0_0 : U32))
      +v0_1 = (U32.and(u0_1, 65535))
      +w0_1 = (U32.shrn(u0_1, 16n))
      +r0_2 = (m0 * 24204 : U32)
      +u0_2 = (((s0_2 + r0_2 : U32) + w0_1 : U32))
      +v0_2 = (U32.and(u0_2, 65535))
      +w0_2 = (U32.shrn(u0_2, 16n))
      +r0_3 = (m0 * 49106 : U32)
      +u0_3 = (((s0_3 + r0_3 : U32) + w0_2 : U32))
      +v0_3 = (U32.and(u0_3, 65535))
      +w0_3 = (U32.shrn(u0_3, 16n))
      +r0_4 = (m0 * 41019 : U32)
      +u0_4 = (((s0_4 + r0_4 : U32) + w0_3 : U32))
      +v0_4 = (U32.and(u0_4, 65535))
      +w0_4 = (U32.shrn(u0_4, 16n))
      +r0_5 = (m0 * 44872 : U32)
      +u0_5 = (((s0_5 + r0_5 : U32) + w0_4 : U32))
      +v0_5 = (U32.and(u0_5, 65535))
      +w0_5 = (U32.shrn(u0_5, 16n))
      +r0_6 = (m0 * 56550 : U32)
      +u0_6 = (((s0_6 + r0_6 : U32) + w0_5 : U32))
      +v0_6 = (U32.and(u0_6, 65535))
      +w0_6 = (U32.shrn(u0_6, 16n))
      +r0_7 = (m0 * 47790 : U32)
      +u0_7 = (((s0_7 + r0_7 : U32) + w0_6 : U32))
      +v0_7 = (U32.and(u0_7, 65535))
      +w0_7 = (U32.shrn(u0_7, 16n))
      +r0_8 = (m0 * 65534 : U32)
      +u0_8 = (((s0_8 + r0_8 : U32) + w0_7 : U32))
      +v0_8 = (U32.and(u0_8, 65535))
      +w0_8 = (U32.shrn(u0_8, 16n))
      +r0_9 = (m0 * 65535 : U32)
      +u0_9 = (((s0_9 + r0_9 : U32) + w0_8 : U32))
      +v0_9 = (U32.and(u0_9, 65535))
      +w0_9 = (U32.shrn(u0_9, 16n))
      +r0_10 = (m0 * 65535 : U32)
      +u0_10 = (((s0_10 + r0_10 : U32) + w0_9 : U32))
      +v0_10 = (U32.and(u0_10, 65535))
      +w0_10 = (U32.shrn(u0_10, 16n))
      +r0_11 = (m0 * 65535 : U32)
      +u0_11 = (((s0_11 + r0_11 : U32) + w0_10 : U32))
      +v0_11 = (U32.and(u0_11, 65535))
      +w0_11 = (U32.shrn(u0_11, 16n))
      +r0_12 = (m0 * 65535 : U32)
      +u0_12 = (((s0_12 + r0_12 : U32) + w0_11 : U32))
      +v0_12 = (U32.and(u0_12, 65535))
      +w0_12 = (U32.shrn(u0_12, 16n))
      +r0_13 = (m0 * 65535 : U32)
      +u0_13 = (((s0_13 + r0_13 : U32) + w0_12 : U32))
      +v0_13 = (U32.and(u0_13, 65535))
      +w0_13 = (U32.shrn(u0_13, 16n))
      +r0_14 = (m0 * 65535 : U32)
      +u0_14 = (((s0_14 + r0_14 : U32) + w0_13 : U32))
      +v0_14 = (U32.and(u0_14, 65535))
      +w0_14 = (U32.shrn(u0_14, 16n))
      +r0_15 = (m0 * 65535 : U32)
      +u0_15 = (((s0_15 + r0_15 : U32) + w0_14 : U32))
      +v0_15 = (U32.and(u0_15, 65535))
      +w0_15 = (U32.shrn(u0_15, 16n))
      +u0_16 = ((s0_16 + w0_15 : U32))
      +v0_16 = (U32.and(u0_16, 65535))
      +h0_16 = (U32.shrn(u0_16, 16n))
      +v0_17 = ((s0_17 + h0_16 : U32))
      RowState{v0_1, v0_2, v0_3, v0_4, v0_5, v0_6, v0_7, v0_8, v0_9, v0_10, v0_11, v0_12, v0_13, v0_14, v0_15, v0_16, v0_17}

def cios_next_row(st: RowState, a: Scalar256, +b1: U32) -> RowState:
  match st a:
    case RowState{+v0_1, +v0_2, +v0_3, +v0_4, +v0_5, +v0_6, +v0_7, +v0_8, +v0_9, +v0_10, +v0_11, +v0_12, +v0_13, +v0_14, +v0_15, +v0_16, +v0_17} Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      +q1_0 = (a0 * b1 : U32)
      +t1_0 = ((v0_1 + q1_0 : U32))
      +s1_0 = (U32.and(t1_0, 65535))
      +k1_0 = (U32.shrn(t1_0, 16n))
      +q1_1 = (a1 * b1 : U32)
      +t1_1 = (((v0_2 + q1_1 : U32) + k1_0 : U32))
      +s1_1 = (U32.and(t1_1, 65535))
      +k1_1 = (U32.shrn(t1_1, 16n))
      +q1_2 = (a2 * b1 : U32)
      +t1_2 = (((v0_3 + q1_2 : U32) + k1_1 : U32))
      +s1_2 = (U32.and(t1_2, 65535))
      +k1_2 = (U32.shrn(t1_2, 16n))
      +q1_3 = (a3 * b1 : U32)
      +t1_3 = (((v0_4 + q1_3 : U32) + k1_2 : U32))
      +s1_3 = (U32.and(t1_3, 65535))
      +k1_3 = (U32.shrn(t1_3, 16n))
      +q1_4 = (a4 * b1 : U32)
      +t1_4 = (((v0_5 + q1_4 : U32) + k1_3 : U32))
      +s1_4 = (U32.and(t1_4, 65535))
      +k1_4 = (U32.shrn(t1_4, 16n))
      +q1_5 = (a5 * b1 : U32)
      +t1_5 = (((v0_6 + q1_5 : U32) + k1_4 : U32))
      +s1_5 = (U32.and(t1_5, 65535))
      +k1_5 = (U32.shrn(t1_5, 16n))
      +q1_6 = (a6 * b1 : U32)
      +t1_6 = (((v0_7 + q1_6 : U32) + k1_5 : U32))
      +s1_6 = (U32.and(t1_6, 65535))
      +k1_6 = (U32.shrn(t1_6, 16n))
      +q1_7 = (a7 * b1 : U32)
      +t1_7 = (((v0_8 + q1_7 : U32) + k1_6 : U32))
      +s1_7 = (U32.and(t1_7, 65535))
      +k1_7 = (U32.shrn(t1_7, 16n))
      +q1_8 = (a8 * b1 : U32)
      +t1_8 = (((v0_9 + q1_8 : U32) + k1_7 : U32))
      +s1_8 = (U32.and(t1_8, 65535))
      +k1_8 = (U32.shrn(t1_8, 16n))
      +q1_9 = (a9 * b1 : U32)
      +t1_9 = (((v0_10 + q1_9 : U32) + k1_8 : U32))
      +s1_9 = (U32.and(t1_9, 65535))
      +k1_9 = (U32.shrn(t1_9, 16n))
      +q1_10 = (a10 * b1 : U32)
      +t1_10 = (((v0_11 + q1_10 : U32) + k1_9 : U32))
      +s1_10 = (U32.and(t1_10, 65535))
      +k1_10 = (U32.shrn(t1_10, 16n))
      +q1_11 = (a11 * b1 : U32)
      +t1_11 = (((v0_12 + q1_11 : U32) + k1_10 : U32))
      +s1_11 = (U32.and(t1_11, 65535))
      +k1_11 = (U32.shrn(t1_11, 16n))
      +q1_12 = (a12 * b1 : U32)
      +t1_12 = (((v0_13 + q1_12 : U32) + k1_11 : U32))
      +s1_12 = (U32.and(t1_12, 65535))
      +k1_12 = (U32.shrn(t1_12, 16n))
      +q1_13 = (a13 * b1 : U32)
      +t1_13 = (((v0_14 + q1_13 : U32) + k1_12 : U32))
      +s1_13 = (U32.and(t1_13, 65535))
      +k1_13 = (U32.shrn(t1_13, 16n))
      +q1_14 = (a14 * b1 : U32)
      +t1_14 = (((v0_15 + q1_14 : U32) + k1_13 : U32))
      +s1_14 = (U32.and(t1_14, 65535))
      +k1_14 = (U32.shrn(t1_14, 16n))
      +q1_15 = (a15 * b1 : U32)
      +t1_15 = (((v0_16 + q1_15 : U32) + k1_14 : U32))
      +s1_15 = (U32.and(t1_15, 65535))
      +k1_15 = (U32.shrn(t1_15, 16n))
      +t1_16 = ((v0_17 + k1_15 : U32))
      +s1_16 = (U32.and(t1_16, 65535))
      +d1_16 = (U32.shrn(t1_16, 16n))
      +s1_17 = (d1_16)
      +m1 = (U32.and((s1_0 * 45375 : U32), 65535))
      +r1_0 = (m1 * 16705 : U32)
      +u1_0 = ((s1_0 + r1_0 : U32))
      +v1_0 = (U32.and(u1_0, 65535))
      +w1_0 = (U32.shrn(u1_0, 16n))
      +r1_1 = (m1 * 53302 : U32)
      +u1_1 = (((s1_1 + r1_1 : U32) + w1_0 : U32))
      +v1_1 = (U32.and(u1_1, 65535))
      +w1_1 = (U32.shrn(u1_1, 16n))
      +r1_2 = (m1 * 24204 : U32)
      +u1_2 = (((s1_2 + r1_2 : U32) + w1_1 : U32))
      +v1_2 = (U32.and(u1_2, 65535))
      +w1_2 = (U32.shrn(u1_2, 16n))
      +r1_3 = (m1 * 49106 : U32)
      +u1_3 = (((s1_3 + r1_3 : U32) + w1_2 : U32))
      +v1_3 = (U32.and(u1_3, 65535))
      +w1_3 = (U32.shrn(u1_3, 16n))
      +r1_4 = (m1 * 41019 : U32)
      +u1_4 = (((s1_4 + r1_4 : U32) + w1_3 : U32))
      +v1_4 = (U32.and(u1_4, 65535))
      +w1_4 = (U32.shrn(u1_4, 16n))
      +r1_5 = (m1 * 44872 : U32)
      +u1_5 = (((s1_5 + r1_5 : U32) + w1_4 : U32))
      +v1_5 = (U32.and(u1_5, 65535))
      +w1_5 = (U32.shrn(u1_5, 16n))
      +r1_6 = (m1 * 56550 : U32)
      +u1_6 = (((s1_6 + r1_6 : U32) + w1_5 : U32))
      +v1_6 = (U32.and(u1_6, 65535))
      +w1_6 = (U32.shrn(u1_6, 16n))
      +r1_7 = (m1 * 47790 : U32)
      +u1_7 = (((s1_7 + r1_7 : U32) + w1_6 : U32))
      +v1_7 = (U32.and(u1_7, 65535))
      +w1_7 = (U32.shrn(u1_7, 16n))
      +r1_8 = (m1 * 65534 : U32)
      +u1_8 = (((s1_8 + r1_8 : U32) + w1_7 : U32))
      +v1_8 = (U32.and(u1_8, 65535))
      +w1_8 = (U32.shrn(u1_8, 16n))
      +r1_9 = (m1 * 65535 : U32)
      +u1_9 = (((s1_9 + r1_9 : U32) + w1_8 : U32))
      +v1_9 = (U32.and(u1_9, 65535))
      +w1_9 = (U32.shrn(u1_9, 16n))
      +r1_10 = (m1 * 65535 : U32)
      +u1_10 = (((s1_10 + r1_10 : U32) + w1_9 : U32))
      +v1_10 = (U32.and(u1_10, 65535))
      +w1_10 = (U32.shrn(u1_10, 16n))
      +r1_11 = (m1 * 65535 : U32)
      +u1_11 = (((s1_11 + r1_11 : U32) + w1_10 : U32))
      +v1_11 = (U32.and(u1_11, 65535))
      +w1_11 = (U32.shrn(u1_11, 16n))
      +r1_12 = (m1 * 65535 : U32)
      +u1_12 = (((s1_12 + r1_12 : U32) + w1_11 : U32))
      +v1_12 = (U32.and(u1_12, 65535))
      +w1_12 = (U32.shrn(u1_12, 16n))
      +r1_13 = (m1 * 65535 : U32)
      +u1_13 = (((s1_13 + r1_13 : U32) + w1_12 : U32))
      +v1_13 = (U32.and(u1_13, 65535))
      +w1_13 = (U32.shrn(u1_13, 16n))
      +r1_14 = (m1 * 65535 : U32)
      +u1_14 = (((s1_14 + r1_14 : U32) + w1_13 : U32))
      +v1_14 = (U32.and(u1_14, 65535))
      +w1_14 = (U32.shrn(u1_14, 16n))
      +r1_15 = (m1 * 65535 : U32)
      +u1_15 = (((s1_15 + r1_15 : U32) + w1_14 : U32))
      +v1_15 = (U32.and(u1_15, 65535))
      +w1_15 = (U32.shrn(u1_15, 16n))
      +u1_16 = ((s1_16 + w1_15 : U32))
      +v1_16 = (U32.and(u1_16, 65535))
      +h1_16 = (U32.shrn(u1_16, 16n))
      +v1_17 = ((s1_17 + h1_16 : U32))
      RowState{v1_1, v1_2, v1_3, v1_4, v1_5, v1_6, v1_7, v1_8, v1_9, v1_10, v1_11, v1_12, v1_13, v1_14, v1_15, v1_16, v1_17}

def cios_finish(st: RowState) -> Scalar256:
  match st:
    case RowState{t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16}:
      cond_sub_n(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16)

def mont256s(+a: Scalar256, b: Scalar256) -> Scalar256:
  match b:
    case Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15}:
      st0 = cios_first_row(a, b0)
      st1 = cios_next_row(st0, a, b1)
      st2 = cios_next_row(st1, a, b2)
      st3 = cios_next_row(st2, a, b3)
      st4 = cios_next_row(st3, a, b4)
      st5 = cios_next_row(st4, a, b5)
      st6 = cios_next_row(st5, a, b6)
      st7 = cios_next_row(st6, a, b7)
      st8 = cios_next_row(st7, a, b8)
      st9 = cios_next_row(st8, a, b9)
      st10 = cios_next_row(st9, a, b10)
      st11 = cios_next_row(st10, a, b11)
      st12 = cios_next_row(st11, a, b12)
      st13 = cios_next_row(st12, a, b13)
      st14 = cios_next_row(st13, a, b14)
      st15 = cios_next_row(st14, a, b15)
      cios_finish(st15)
# END GENERATED mont256s

def to_mont256(a: Scalar256) -> Scalar256:
  mont256s(a, r2_mod_n256())

def from_mont256(a: Scalar256) -> Scalar256:
  mont256s(a, one256())

def mul256s(a: Scalar256, b: Scalar256) -> Scalar256:
  mont256s(mont256s(a, b), r2_mod_n256())

def sqr256s(+a: Scalar256) -> Scalar256:
  mul256s(a, a)

# ---- bytes helpers ----------------------------------------------------------

def nth.go(m: Maybe<&2, U32>) -> U32:
  match m:
    case Some{+v}:
      v
    case None{}:
      0

def nth(+xs: +List<U32>, i: Nat) -> U32:
  nth.go(List.get(&2, U32, xs, i))

# A scalar container is canonical when all sixteen digits fit in 16 bits
# and the represented value is below the secp256k1 group order.
def is_well_formed(+s: Scalar256) -> Bool:
  match s:
    case Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15}:
      U32.is_lt(d0, 65536) && U32.is_lt(d1, 65536) && U32.is_lt(d2, 65536) && U32.is_lt(d3, 65536) &&
      U32.is_lt(d4, 65536) && U32.is_lt(d5, 65536) && U32.is_lt(d6, 65536) && U32.is_lt(d7, 65536) &&
      U32.is_lt(d8, 65536) && U32.is_lt(d9, 65536) && U32.is_lt(d10, 65536) && U32.is_lt(d11, 65536) &&
      U32.is_lt(d12, 65536) && U32.is_lt(d13, 65536) && U32.is_lt(d14, 65536) && U32.is_lt(d15, 65536) &&
      lt256s(s, n256())

def digit_pairs(+xs: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match t:
        case +h2 <> t2:
          (U32.add(U32.mul(U32.and(h, 255), 256), U32.and(h2, 255))) <> digit_pairs(t2)
        case Nil{}:
          (U32.and(h, 255)) <> Nil{}

# digits in LE order from a BE byte list (bytes masked on entry)
def digits_le(+bs: +List<U32>) -> +List<U32>:
  Bytes.reverse(digit_pairs(bs))

# a masked byte as a Scalar256 (digest bytes are 0..255 in practice)
def digest_byte(+b: U32) -> Scalar256:
  small256s(U32.and(b, 255))

# ---- checked secret-key construction (1 <= x < n) ---------------------------

def secret_from_bytes.range(z: Bool, lt_n: Bool, s: Scalar256) -> Maybe<Scalar256>:
  match z:
    case True{}:
      None{}
    case False{}:
      match lt_n:
        case True{}:
          Some{s}
        case False{}:
          None{}

def secret_from_bytes.finish(+s: Scalar256) -> Maybe<Scalar256>:
  secret_from_bytes.range(scalar_is_zero(s), lt256s(s, n256()), s)

def secret_from_bytes.go(bs: +List<U32>, ok: Bool) -> Maybe<Scalar256>:
  match ok:
    case False{}:
      None{}
    case True{}:
      +ds = digits_le(bs)
      secret_from_bytes.finish(Scalar256{
        nth(ds, 0n), nth(ds, 1n), nth(ds, 2n), nth(ds, 3n),
        nth(ds, 4n), nth(ds, 5n), nth(ds, 6n), nth(ds, 7n),
        nth(ds, 8n), nth(ds, 9n), nth(ds, 10n), nth(ds, 11n),
        nth(ds, 12n), nth(ds, 13n), nth(ds, 14n), nth(ds, 15n)
      })

def secret_from_bytes(+bs: +List<U32>) -> Maybe<Scalar256>:
  secret_from_bytes.go(bs, Validated.exactly_32(bs) && Validated.bytes_ok(bs))

# ---- digest reduction (any length; bytes masked; 0 for empty) --------------

def digest_to_scalar.go(+bs: +List<U32>, acc: Scalar256) -> Scalar256:
  match bs:
    case Nil{}:
      acc
    case +h <> t:
      digest_to_scalar.go(t, add256s(mul256s(acc, two_fifty_six256()), digest_byte(h)))

def digest_to_scalar(+bs: +List<U32>) -> Scalar256:
  digest_to_scalar.go(bs, zero256())

# ---- encode (32 bytes big-endian, always) ----------------------------------

def scalar_to_be_bytes(s: Scalar256) -> +List<U32>:
  match s:
    case Scalar256{+d0, +d1, +d2, +d3, +d4, +d5, +d6, +d7, +d8, +d9, +d10, +d11, +d12, +d13, +d14, +d15}:
      [ U32.shrn(d15, 8n), U32.and(d15, 255), U32.shrn(d14, 8n), U32.and(d14, 255),
        U32.shrn(d13, 8n), U32.and(d13, 255), U32.shrn(d12, 8n), U32.and(d12, 255),
        U32.shrn(d11, 8n), U32.and(d11, 255), U32.shrn(d10, 8n), U32.and(d10, 255),
        U32.shrn(d9, 8n), U32.and(d9, 255), U32.shrn(d8, 8n), U32.and(d8, 255),
        U32.shrn(d7, 8n), U32.and(d7, 255), U32.shrn(d6, 8n), U32.and(d6, 255),
        U32.shrn(d5, 8n), U32.and(d5, 255), U32.shrn(d4, 8n), U32.and(d4, 255),
        U32.shrn(d3, 8n), U32.and(d3, 255), U32.shrn(d2, 8n), U32.and(d2, 255),
        U32.shrn(d1, 8n), U32.and(d1, 255), U32.shrn(d0, 8n), U32.and(d0, 255) ]


