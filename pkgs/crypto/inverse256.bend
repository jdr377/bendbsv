import Base
import ./scalar256.bend as Scalar
import ../primitives/fe256.bend as Fe256

# ==============================================================================
# Binary-GCD inverse for prime-like odd moduli (bsv-plan-inverse-runtime)
#
# Prescribed algorithm (planning/ARITHMETIC-STRATEGY.md "Inversion: binary GCD
# with combined steps"), implemented for both moduli:
#   * p = 2^256 - 2^32 - 977   (Fe256, eight 32-bit limbs, secp256k1 field)
#   * n = 0xffff...4141        (Scalar256, sixteen 16-bit digits, group order)
#
# Initialization: u = x, v = m, a = 1, b = 0, maintaining
#   u = a*x (mod m),  v = b*x (mod m),  gcd(u, v) = gcd(x, m)
#   input must satisfy 1 <= x < m (rejected otherwise).
# Each iteration, in order:
#   1. u == 1 -> return a;  v == 1 -> return b
#   2. u == 0 or v == 0 -> NonInvertible{}
#   3. u even -> u = u/2, a = half_mod(a)
#   4. v even -> v = v/2, b = half_mod(b)
#   5. both odd: subtract the smaller from the larger AND halve in the same
#      iteration; u >= v -> u = (u-v)/2, a = half_mod(a - b);
#      otherwise symmetric for v/b.
#
# half_mod(c) = c/2 if c is even, (c + m)/2 if c is odd. The ODD case needs a
# 257-bit addition including its carry bit -- wrapping c + m to 256 bits
# before the shift is wrong, so the carry is carried explicitly
# (Fe256.add256.core for p, add256s_raw below for n).
#
# The progress measure bit_length(u) + bit_length(v) starts at <= 512 bits and
# strictly decreases on every nonterminal iteration; 512 combined iterations
# are therefore a conservative bound. An exhausted bound is
# InvariantFailure{} -- an implementation/invariant failure, never a valid
# inverse and never evidence that x is noninvertible.
#
# Binary GCD is data dependent. This module is a variable-time conformance
# artifact; it is NOT a constant-time signer backend.
#
# No protocol magnitude is represented as a unary Nat.
# ==============================================================================

type InverseError is Data:
  OutOfRange{}        # x not in [1, m-1]
  NonInvertible{}     # zero reached before 1 (gcd(x, m) != 1)
  InvariantFailure{}  # 512 iterations exhausted: NOT a valid inverse

# --------------------------------------------------------------------------
# shared boolean / parity helpers
# --------------------------------------------------------------------------

def bool_not(a: Bool) -> Bool:
  match a:
    case True{}:
      False{}
    case False{}:
      True{}

def bool_or(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def bool_of_u32(+c: U32) -> Bool:
  U32.is_eq(c, 1)

def lowest_bit_u32.go(low: U32) -> Bool:
  bool_not(U32.is_eq(U32.and(low, 1), 0))

# 2^31 multiplier (parity-bit insertion for Fe256 limbs)
def bit31(b: Bool) -> U32:
  match b:
    case True{}:
      2147483648
    case False{}:
      0

# 2^15 multiplier (parity-bit insertion for Scalar256 digits)
def bit15(b: Bool) -> U32:
  match b:
    case True{}:
      32768
    case False{}:
      0

# ==========================================================================
# Fe256 (modulus p) -- helpers
# ==========================================================================

def fe_is_odd(+a: Fe256.Fe256) -> Bool:
  match a:
    case Fe256.Fe256{+l0, l1, l2, l3, l4, l5, l6, l7}:
      lowest_bit_u32.go(l0)

def shr256_1_fe(+a: Fe256.Fe256) -> Fe256.Fe256:
  match a:
    case Fe256.Fe256{+l0, +l1, +l2, +l3, +l4, +l5, +l6, +l7}:
      Fe256.Fe256{
        U32.or(U32.shrn(l0, 1n), bit31(lowest_bit_u32.go(l1))),
        U32.or(U32.and(U32.shrn(l1, 1n), 2147483647), bit31(lowest_bit_u32.go(l2))),
        U32.or(U32.and(U32.shrn(l2, 1n), 2147483647), bit31(lowest_bit_u32.go(l3))),
        U32.or(U32.and(U32.shrn(l3, 1n), 2147483647), bit31(lowest_bit_u32.go(l4))),
        U32.or(U32.and(U32.shrn(l4, 1n), 2147483647), bit31(lowest_bit_u32.go(l5))),
        U32.or(U32.and(U32.shrn(l5, 1n), 2147483647), bit31(lowest_bit_u32.go(l6))),
        U32.or(U32.and(U32.shrn(l6, 1n), 2147483647), bit31(lowest_bit_u32.go(l7))),
        U32.and(U32.shrn(l7, 1n), 2147483647)
      }

# 257-bit value (carry << 256 | low) >> 1
def shr257_1_fe(+low: Fe256.Fe256, carry: Bool) -> Fe256.Fe256:
  match low:
    case Fe256.Fe256{+l0, +l1, +l2, +l3, +l4, +l5, +l6, +l7}:
      Fe256.Fe256{
        U32.or(U32.shrn(l0, 1n), bit31(lowest_bit_u32.go(l1))),
        U32.or(U32.and(U32.shrn(l1, 1n), 2147483647), bit31(lowest_bit_u32.go(l2))),
        U32.or(U32.and(U32.shrn(l2, 1n), 2147483647), bit31(lowest_bit_u32.go(l3))),
        U32.or(U32.and(U32.shrn(l3, 1n), 2147483647), bit31(lowest_bit_u32.go(l4))),
        U32.or(U32.and(U32.shrn(l4, 1n), 2147483647), bit31(lowest_bit_u32.go(l5))),
        U32.or(U32.and(U32.shrn(l5, 1n), 2147483647), bit31(lowest_bit_u32.go(l6))),
        U32.or(U32.and(U32.shrn(l6, 1n), 2147483647), bit31(lowest_bit_u32.go(l7))),
        U32.or(U32.and(U32.shrn(l7, 1n), 2147483647), bit31(carry))
      }

def half_mod_fe.odd(+c: Fe256.Fe256, pair: (Fe256.Fe256 & Bool)) -> Fe256.Fe256:
  match pair:
    case (t, carry):
      shr257_1_fe(t, carry)

def half_mod_fe.go(odd: Bool, +c: Fe256.Fe256) -> Fe256.Fe256:
  match odd:
    case True{}:
      half_mod_fe.odd(c, Fe256.add256.core(c, Fe256.p256()))
    case False{}:
      shr256_1_fe(c)

# half_mod(c): c/2 if c even, (c + p)/2 if c odd (p = modulus)
def half_mod_fe(+c: Fe256.Fe256) -> Fe256.Fe256:
  half_mod_fe.go(fe_is_odd(c), c)

# --------------------------------------------------------------------------
# combined-step binary GCD, modulus p
# --------------------------------------------------------------------------

type FeStep is Data:
  FeStep{u_one: Bool, v_one: Bool, u_zero: Bool, v_zero: Bool, u_odd: Bool, v_odd: Bool, u_ge_v: Bool}

def inverse_p256.step(+u: Fe256.Fe256, +v: Fe256.Fe256) -> FeStep:
  FeStep{
    Fe256.eq256(u, Fe256.one256()), Fe256.eq256(v, Fe256.one256()),
    Fe256.eq256(u, Fe256.zero256()), Fe256.eq256(v, Fe256.zero256()),
    fe_is_odd(u), fe_is_odd(v),
    bool_not(Nat.is_eq(Fe256.cmp256(u, v), 1n))
  }

def inverse_p256.go(fuel: Nat, +u: Fe256.Fe256, +v: Fe256.Fe256, +a: Fe256.Fe256, +b: Fe256.Fe256, +step: FeStep) -> Result<&2, &2, InverseError, Fe256.Fe256>:
  match fuel:
    case 0n:
      Fail{InvariantFailure{}}
    case 1n+q:
      match step:
        case FeStep{u_one, v_one, u_zero, v_zero, u_odd, v_odd, u_ge_v}:
          match u_one:
            case True{}:
              Done{a}
            case False{}:
              match v_one:
                case True{}:
                  Done{b}
                case False{}:
                  match u_zero:
                    case True{}:
                      Fail{NonInvertible{}}
                    case False{}:
                      match v_zero:
                        case True{}:
                          Fail{NonInvertible{}}
                        case False{}:
                          match u_odd:
                            case False{}:
                              +nu = shr256_1_fe(u)
                              +na = half_mod_fe(a)
                              inverse_p256.go(q, nu, v, na, b, inverse_p256.step(nu, v))
                            case True{}:
                              match v_odd:
                                case False{}:
                                  +nv = shr256_1_fe(v)
                                  +nb = half_mod_fe(b)
                                  inverse_p256.go(q, u, nv, a, nb, inverse_p256.step(u, nv))
                                case True{}:
                                  match u_ge_v:
                                    case True{}:
                                      +nu = shr256_1_fe(Fe256.sub256_raw(u, v))
                                      +na = half_mod_fe(Fe256.sub256(a, b))
                                      inverse_p256.go(q, nu, v, na, b, inverse_p256.step(nu, v))
                                    case False{}:
                                      +nv = shr256_1_fe(Fe256.sub256_raw(v, u))
                                      +nb = half_mod_fe(Fe256.sub256(b, a))
                                      inverse_p256.go(q, u, nv, a, nb, inverse_p256.step(u, nv))

def inverse_p256.check(+x: Fe256.Fe256, is_zero: Bool, fits: Bool) -> Result<&2, &2, InverseError, Fe256.Fe256>:
  match is_zero:
    case True{}:
      Fail{OutOfRange{}}
    case False{}:
      match fits:
        case True{}:
          inverse_p256.go(512n, x, Fe256.p256(), Fe256.one256(), Fe256.zero256(), inverse_p256.step(x, Fe256.p256()))
        case False{}:
          Fail{OutOfRange{}}

def inverse_p256(+x: Fe256.Fe256) -> Result<&2, &2, InverseError, Fe256.Fe256>:
  inverse_p256.check(x, Fe256.eq256(x, Fe256.zero256()), Nat.is_eq(Fe256.cmp256(x, Fe256.p256()), 1n))

# ==========================================================================
# Scalar256 (modulus n) -- helpers
# ==========================================================================

def sc_is_odd(+a: Scalar.Scalar256) -> Bool:
  match a:
    case Scalar.Scalar256{+d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15}:
      lowest_bit_u32.go(d0)

# raw 256-bit addition with carry out (NO modular reduction)
def add256s_raw(+a: Scalar.Scalar256, +b: Scalar.Scalar256) -> (U32 & Scalar.Scalar256):
  match a:
    case Scalar.Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      match b:
        case Scalar.Scalar256{+b0, +b1, +b2, +b3, +b4, +b5, +b6, +b7, +b8, +b9, +b10, +b11, +b12, +b13, +b14, +b15}:
          +t0 = (a0 + b0 : U32)
          +d0 = U32.and(t0, 65535)
          +c0 = U32.shrn(t0, 16n)
          +t1 = ((a1 + b1 : U32) + c0 : U32)
          +d1 = U32.and(t1, 65535)
          +c1 = U32.shrn(t1, 16n)
          +t2 = ((a2 + b2 : U32) + c1 : U32)
          +d2 = U32.and(t2, 65535)
          +c2 = U32.shrn(t2, 16n)
          +t3 = ((a3 + b3 : U32) + c2 : U32)
          +d3 = U32.and(t3, 65535)
          +c3 = U32.shrn(t3, 16n)
          +t4 = ((a4 + b4 : U32) + c3 : U32)
          +d4 = U32.and(t4, 65535)
          +c4 = U32.shrn(t4, 16n)
          +t5 = ((a5 + b5 : U32) + c4 : U32)
          +d5 = U32.and(t5, 65535)
          +c5 = U32.shrn(t5, 16n)
          +t6 = ((a6 + b6 : U32) + c5 : U32)
          +d6 = U32.and(t6, 65535)
          +c6 = U32.shrn(t6, 16n)
          +t7 = ((a7 + b7 : U32) + c6 : U32)
          +d7 = U32.and(t7, 65535)
          +c7 = U32.shrn(t7, 16n)
          +t8 = ((a8 + b8 : U32) + c7 : U32)
          +d8 = U32.and(t8, 65535)
          +c8 = U32.shrn(t8, 16n)
          +t9 = ((a9 + b9 : U32) + c8 : U32)
          +d9 = U32.and(t9, 65535)
          +c9 = U32.shrn(t9, 16n)
          +t10 = ((a10 + b10 : U32) + c9 : U32)
          +d10 = U32.and(t10, 65535)
          +c10 = U32.shrn(t10, 16n)
          +t11 = ((a11 + b11 : U32) + c10 : U32)
          +d11 = U32.and(t11, 65535)
          +c11 = U32.shrn(t11, 16n)
          +t12 = ((a12 + b12 : U32) + c11 : U32)
          +d12 = U32.and(t12, 65535)
          +c12 = U32.shrn(t12, 16n)
          +t13 = ((a13 + b13 : U32) + c12 : U32)
          +d13 = U32.and(t13, 65535)
          +c13 = U32.shrn(t13, 16n)
          +t14 = ((a14 + b14 : U32) + c13 : U32)
          +d14 = U32.and(t14, 65535)
          +c14 = U32.shrn(t14, 16n)
          +t15 = ((a15 + b15 : U32) + c14 : U32)
          +d15 = U32.and(t15, 65535)
          +c15 = U32.shrn(t15, 16n)
          (c15, Scalar.Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15})

def shr256_1_sc(+a: Scalar.Scalar256) -> Scalar.Scalar256:
  match a:
    case Scalar.Scalar256{+d0, +d1, +d2, +d3, +d4, +d5, +d6, +d7, +d8, +d9, +d10, +d11, +d12, +d13, +d14, +d15}:
      Scalar.Scalar256{
        U32.or(U32.shrn(d0, 1n), bit15(lowest_bit_u32.go(d1))),
        U32.or(U32.and(U32.shrn(d1, 1n), 32767), bit15(lowest_bit_u32.go(d2))),
        U32.or(U32.and(U32.shrn(d2, 1n), 32767), bit15(lowest_bit_u32.go(d3))),
        U32.or(U32.and(U32.shrn(d3, 1n), 32767), bit15(lowest_bit_u32.go(d4))),
        U32.or(U32.and(U32.shrn(d4, 1n), 32767), bit15(lowest_bit_u32.go(d5))),
        U32.or(U32.and(U32.shrn(d5, 1n), 32767), bit15(lowest_bit_u32.go(d6))),
        U32.or(U32.and(U32.shrn(d6, 1n), 32767), bit15(lowest_bit_u32.go(d7))),
        U32.or(U32.and(U32.shrn(d7, 1n), 32767), bit15(lowest_bit_u32.go(d8))),
        U32.or(U32.and(U32.shrn(d8, 1n), 32767), bit15(lowest_bit_u32.go(d9))),
        U32.or(U32.and(U32.shrn(d9, 1n), 32767), bit15(lowest_bit_u32.go(d10))),
        U32.or(U32.and(U32.shrn(d10, 1n), 32767), bit15(lowest_bit_u32.go(d11))),
        U32.or(U32.and(U32.shrn(d11, 1n), 32767), bit15(lowest_bit_u32.go(d12))),
        U32.or(U32.and(U32.shrn(d12, 1n), 32767), bit15(lowest_bit_u32.go(d13))),
        U32.or(U32.and(U32.shrn(d13, 1n), 32767), bit15(lowest_bit_u32.go(d14))),
        U32.or(U32.and(U32.shrn(d14, 1n), 32767), bit15(lowest_bit_u32.go(d15))),
        U32.and(U32.shrn(d15, 1n), 32767)
      }

# 257-bit value (hi << 256 | low) >> 1
def shr257_1_sc(+low: Scalar.Scalar256, hi: Bool) -> Scalar.Scalar256:
  match low:
    case Scalar.Scalar256{+d0, +d1, +d2, +d3, +d4, +d5, +d6, +d7, +d8, +d9, +d10, +d11, +d12, +d13, +d14, +d15}:
      Scalar.Scalar256{
        U32.or(U32.shrn(d0, 1n), bit15(lowest_bit_u32.go(d1))),
        U32.or(U32.and(U32.shrn(d1, 1n), 32767), bit15(lowest_bit_u32.go(d2))),
        U32.or(U32.and(U32.shrn(d2, 1n), 32767), bit15(lowest_bit_u32.go(d3))),
        U32.or(U32.and(U32.shrn(d3, 1n), 32767), bit15(lowest_bit_u32.go(d4))),
        U32.or(U32.and(U32.shrn(d4, 1n), 32767), bit15(lowest_bit_u32.go(d5))),
        U32.or(U32.and(U32.shrn(d5, 1n), 32767), bit15(lowest_bit_u32.go(d6))),
        U32.or(U32.and(U32.shrn(d6, 1n), 32767), bit15(lowest_bit_u32.go(d7))),
        U32.or(U32.and(U32.shrn(d7, 1n), 32767), bit15(lowest_bit_u32.go(d8))),
        U32.or(U32.and(U32.shrn(d8, 1n), 32767), bit15(lowest_bit_u32.go(d9))),
        U32.or(U32.and(U32.shrn(d9, 1n), 32767), bit15(lowest_bit_u32.go(d10))),
        U32.or(U32.and(U32.shrn(d10, 1n), 32767), bit15(lowest_bit_u32.go(d11))),
        U32.or(U32.and(U32.shrn(d11, 1n), 32767), bit15(lowest_bit_u32.go(d12))),
        U32.or(U32.and(U32.shrn(d12, 1n), 32767), bit15(lowest_bit_u32.go(d13))),
        U32.or(U32.and(U32.shrn(d13, 1n), 32767), bit15(lowest_bit_u32.go(d14))),
        U32.or(U32.and(U32.shrn(d14, 1n), 32767), bit15(lowest_bit_u32.go(d15))),
        U32.or(U32.and(U32.shrn(d15, 1n), 32767), bit15(hi))
      }

def half_mod_sc.odd(+c: Scalar.Scalar256, pair: (U32 & Scalar.Scalar256)) -> Scalar.Scalar256:
  match pair:
    case (carry, t):
      shr257_1_sc(t, bool_of_u32(carry))

def half_mod_sc.go(odd: Bool, +c: Scalar.Scalar256) -> Scalar.Scalar256:
  match odd:
    case True{}:
      half_mod_sc.odd(c, add256s_raw(c, Scalar.n256()))
    case False{}:
      shr256_1_sc(c)

# half_mod(c): c/2 if c even, (c + n)/2 if c odd (n = modulus)
def half_mod_sc(+c: Scalar.Scalar256) -> Scalar.Scalar256:
  half_mod_sc.go(sc_is_odd(c), c)

# --------------------------------------------------------------------------
# combined-step binary GCD, modulus n
# --------------------------------------------------------------------------

type ScStep is Data:
  ScStep{u_one: Bool, v_one: Bool, u_zero: Bool, v_zero: Bool, u_odd: Bool, v_odd: Bool, u_ge_v: Bool}

def inverse_n256.step(+u: Scalar.Scalar256, +v: Scalar.Scalar256) -> ScStep:
  ScStep{
    Scalar.eq256s(u, Scalar.one256()), Scalar.eq256s(v, Scalar.one256()),
    Scalar.scalar_is_zero(u), Scalar.scalar_is_zero(v),
    sc_is_odd(u), sc_is_odd(v),
    bool_not(Nat.is_eq(Scalar.cmp256s(u, v), 1n))
  }

def inverse_n256.go(fuel: Nat, +u: Scalar.Scalar256, +v: Scalar.Scalar256, +a: Scalar.Scalar256, +b: Scalar.Scalar256, +step: ScStep) -> Result<&2, &2, InverseError, Scalar.Scalar256>:
  match fuel:
    case 0n:
      Fail{InvariantFailure{}}
    case 1n+q:
      match step:
        case ScStep{u_one, v_one, u_zero, v_zero, u_odd, v_odd, u_ge_v}:
          match u_one:
            case True{}:
              Done{a}
            case False{}:
              match v_one:
                case True{}:
                  Done{b}
                case False{}:
                  match u_zero:
                    case True{}:
                      Fail{NonInvertible{}}
                    case False{}:
                      match v_zero:
                        case True{}:
                          Fail{NonInvertible{}}
                        case False{}:
                          match u_odd:
                            case False{}:
                              +nu = shr256_1_sc(u)
                              +na = half_mod_sc(a)
                              inverse_n256.go(q, nu, v, na, b, inverse_n256.step(nu, v))
                            case True{}:
                              match v_odd:
                                case False{}:
                                  +nv = shr256_1_sc(v)
                                  +nb = half_mod_sc(b)
                                  inverse_n256.go(q, u, nv, a, nb, inverse_n256.step(u, nv))
                                case True{}:
                                  match u_ge_v:
                                    case True{}:
                                      +nu = shr256_1_sc(Scalar.sub256s(u, v))
                                      +na = half_mod_sc(Scalar.sub256s(a, b))
                                      inverse_n256.go(q, nu, v, na, b, inverse_n256.step(nu, v))
                                    case False{}:
                                      +nv = shr256_1_sc(Scalar.sub256s(v, u))
                                      +nb = half_mod_sc(Scalar.sub256s(b, a))
                                      inverse_n256.go(q, u, nv, a, nb, inverse_n256.step(u, nv))

def inverse_n256.check(+x: Scalar.Scalar256, is_zero: Bool, fits: Bool) -> Result<&2, &2, InverseError, Scalar.Scalar256>:
  match is_zero:
    case True{}:
      Fail{OutOfRange{}}
    case False{}:
      match fits:
        case True{}:
          inverse_n256.go(512n, x, Scalar.n256(), Scalar.one256(), Scalar.zero256(), inverse_n256.step(x, Scalar.n256()))
        case False{}:
          Fail{OutOfRange{}}

def inverse_n256(+x: Scalar.Scalar256) -> Result<&2, &2, InverseError, Scalar.Scalar256>:
  inverse_n256.check(x, Scalar.scalar_is_zero(x), Scalar.lt256s(x, Scalar.n256()))
