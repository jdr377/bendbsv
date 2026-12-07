import Base
import ../primitives/fe256.bend as Fe256
import ./inverse256.bend as Inverse

# ==============================================================================
# Secp256k1 limb-based point operations (Workshop B / B1)
# Jacobian coordinates. Normalization to affine requires an inverse and is
# deferred to bsv-plan-inverse-design; the checked public boundary only
# canonicalizes zero-z representations. Target curve: y^2 = x^3 + 7, a = 0.
#
# Compatibility rule (planning/ARITHMETIC-STRATEGY.md):
#   - Raw structural identity laws quantify over arbitrary Jacobian{x,y,z}:
#     JacobianAdd(Infinity, P) = P and JacobianAdd(P, Infinity) = P return the
#     supplied operand verbatim (z = 0 included). Those raw branches are
#     preserved unchanged; the laws remain literally true.
#   - For two Jacobian operands, z = 0 is treated as mathematical infinity:
#     if z1 = 0 the canonical second operand is returned, if z2 = 0 the first,
#     both zero yields Infinity{{}}.
#   - JacobianDouble: y = 0 or z = 0 returns Infinity.
#   - JacobianEq: every z = 0 representation is Infinity.
#   - Arithmetic outputs pass through mk_point (z = 0 -> Infinity).
#   - Public crypto consumers use the checked boundary: CheckedPoint /
#     CheckedAdd / CheckedDouble / CheckedEq. Inputs and outputs are
#     canonicalized there. Raw legacy constructors remain examples/internal
#     compatibility.
# ==============================================================================

type Point is Data:
  Infinity{}
  Jacobian{x: Fe256.Fe256, y: Fe256.Fe256, z: Fe256.Fe256}

# generator point G (secp256k1), Jacobian with z = 1
def generator() -> Point:
  Jacobian{
    Fe256.Fe256{385357720, 1509065051, 768485593, 43777243, 3464956679, 1436574357, 4191992748, 2042521214},
    Fe256.Fe256{4212184248, 2621952143, 2793755673, 4246189128, 235997352, 1571093500, 648266853, 1211816567},
    Fe256.one256()
  }

# affine oracle constants (Python big-int, WORKSTREAM-B-ROADMAP.md section 3.4):
# 2G and 3G, z = 1. Independently recomputed with affine doubling/addition.
def twoG() -> Point:
  Jacobian{
    Fe256.Fe256{1550884581, 2880178617, 2364488871, 1551339083, 2512420056, 809844846, 1106083181, 3322183572},
    Fe256.Fe256{1355801898, 593768873, 845598945, 4160107109, 1181543150, 2747630617, 2789065529, 450980094},
    Fe256.one256()
  }

def threeG() -> Point:
  Jacobian{
    Fe256.Fe256{3168810745, 2248274195, 2205129136, 3039938629, 4171059753, 1228164997, 2455290640, 4180707841},
    Fe256.Fe256{2226710130, 1824128373, 885138203, 1694542233, 708309846, 266549222, 1663952916, 948927247},
    Fe256.one256()
  }

def sq(+x: Fe256.Fe256) -> Fe256.Fe256:
  Fe256.mul256(x, x)

def pt_neg(pt: Point) -> Point:
  match pt:
    case Infinity{}:
      Infinity{}
    case Jacobian{x, y, z}:
      Jacobian{x, Fe256.sub256(Fe256.zero256(), y), z}

# canonical zero-z constructor: any z = 0 becomes Infinity
def mk_point.go(zflag: Bool, +x: Fe256.Fe256, +y: Fe256.Fe256, +z: Fe256.Fe256) -> Point:
  match zflag:
    case True{}:
      Infinity{}
    case False{}:
      Jacobian{x, y, z}

def mk_point(+x: Fe256.Fe256, +y: Fe256.Fe256, +z: Fe256.Fe256) -> Point:
  mk_point.go(Fe256.eq256(z, Fe256.zero256()), x, y, z)

# checked public boundary: canonicalize one point
def CheckedPoint(pt: Point) -> Point:
  match pt:
    case Infinity{}:
      Infinity{}
    case Jacobian{x, y, z}:
      mk_point(x, y, z)

# Jacobian doubling (a = 0 curve):
#   A = Y^2, B = 4*X*A, C = 8*A^2, D = 3*X^2
#   X' = D^2 - 2*B
#   Y' = D*(B - X') - C
#   Z' = 2*Y*Z

def JacobianDouble.inner(+x: Fe256.Fe256, +y: Fe256.Fe256, +z: Fe256.Fe256) -> Point:
  +a = sq(y)
  +b = Fe256.mul256(Fe256.Fe256{4, 0, 0, 0, 0, 0, 0, 0}, Fe256.mul256(x, a))
  +c = Fe256.mul256(Fe256.Fe256{8, 0, 0, 0, 0, 0, 0, 0}, sq(a))
  +d = Fe256.mul256(Fe256.Fe256{3, 0, 0, 0, 0, 0, 0, 0}, sq(x))
  +x3 = Fe256.sub256(sq(d), Fe256.add256(b, b))
  +y3 = Fe256.sub256(Fe256.mul256(d, Fe256.sub256(b, x3)), c)
  +z3 = Fe256.mul256(Fe256.mul256(Fe256.Fe256{2, 0, 0, 0, 0, 0, 0, 0}, y), z)
  mk_point(x3, y3, z3)

def JacobianDouble.go(yflag: Bool, zflag: Bool, +x: Fe256.Fe256, +y: Fe256.Fe256, +z: Fe256.Fe256) -> Point:
  match yflag:
    case True{}:
      Infinity{}
    case False{}:
      match zflag:
        case True{}:
          Infinity{}
        case False{}:
          JacobianDouble.inner(x, y, z)

def JacobianDouble(pt: Point) -> Point:
  match pt:
    case Infinity{}:
      Infinity{}
    case Jacobian{+x, +y, +z}:
      JacobianDouble.go(Fe256.eq256(y, Fe256.zero256()), Fe256.eq256(z, Fe256.zero256()), x, y, z)

# Jacobian general addition:
#   U1 = X1*Z2^2, U2 = X2*Z1^2, S1 = Y1*Z2^3, S2 = Y2*Z1^3
#   H = U2 - U1, R = S2 - S1
#   X' = R^2 - H^3 - 2*U1*H^2
#   Y' = R*(U1*H^2 - X') - S1*H^3
#   Z' = H*Z1*Z2
#   H = 0, R = 0  -> P == Q, double
#   H = 0, R != 0 -> P == -Q, Infinity

def JacobianAdd.finish.go(hflag: Bool, rflag: Bool, +x1: Fe256.Fe256, +y1: Fe256.Fe256, +z1: Fe256.Fe256, +x2: Fe256.Fe256, +y2: Fe256.Fe256, +z2: Fe256.Fe256, +u1: Fe256.Fe256, +u2: Fe256.Fe256, +s1: Fe256.Fe256, +s2: Fe256.Fe256, +h: Fe256.Fe256, +r: Fe256.Fe256) -> Point:
  match hflag:
    case True{}:
      match rflag:
        case True{}:
          JacobianDouble(Jacobian{x1, y1, z1})
        case False{}:
          Infinity{}
    case False{}:
      +h2 = sq(h)
      +h3 = Fe256.mul256(h2, h)
      +u1h2 = Fe256.mul256(u1, h2)
      +s1h3 = Fe256.mul256(s1, h3)
      +x3 = Fe256.sub256(Fe256.sub256(sq(r), h3), Fe256.mul256(Fe256.add256(u1, u1), h2))
      +y3 = Fe256.sub256(Fe256.mul256(r, Fe256.sub256(u1h2, x3)), s1h3)
      +z3 = Fe256.mul256(Fe256.mul256(h, z1), z2)
      mk_point(x3, y3, z3)

def JacobianAdd.finish(+x1: Fe256.Fe256, +y1: Fe256.Fe256, +z1: Fe256.Fe256, +x2: Fe256.Fe256, +y2: Fe256.Fe256, +z2: Fe256.Fe256, +u1: Fe256.Fe256, +u2: Fe256.Fe256, +s1: Fe256.Fe256, +s2: Fe256.Fe256, +h: Fe256.Fe256, +r: Fe256.Fe256) -> Point:
  JacobianAdd.finish.go(Fe256.eq256(h, Fe256.zero256()), Fe256.eq256(r, Fe256.zero256()), x1, y1, z1, x2, y2, z2, u1, u2, s1, s2, h, r)

def JacobianAdd.two.go(z1flag: Bool, z2flag: Bool, +x1: Fe256.Fe256, +y1: Fe256.Fe256, +z1: Fe256.Fe256, +x2: Fe256.Fe256, +y2: Fe256.Fe256, +z2: Fe256.Fe256) -> Point:
  match z1flag:
    case True{}:
      # z1 = 0 treated as Infinity
      mk_point(x2, y2, z2)
    case False{}:
      match z2flag:
        case True{}:
          # z2 = 0 treated as Infinity
          mk_point(x1, y1, z1)
        case False{}:
          +z1sq = sq(z1)
          +z2sq = sq(z2)
          +z1cub = Fe256.mul256(z1sq, z1)
          +z2cub = Fe256.mul256(z2sq, z2)
          +u1 = Fe256.mul256(x1, z2sq)
          +u2 = Fe256.mul256(x2, z1sq)
          +s1 = Fe256.mul256(y1, z2cub)
          +s2 = Fe256.mul256(y2, z1cub)
          +h = Fe256.sub256(u2, u1)
          +r = Fe256.sub256(s2, s1)
          JacobianAdd.finish(x1, y1, z1, x2, y2, z2, u1, u2, s1, s2, h, r)

def JacobianAdd.two(+x1: Fe256.Fe256, +y1: Fe256.Fe256, +z1: Fe256.Fe256, +x2: Fe256.Fe256, +y2: Fe256.Fe256, +z2: Fe256.Fe256) -> Point:
  JacobianAdd.two.go(Fe256.eq256(z1, Fe256.zero256()), Fe256.eq256(z2, Fe256.zero256()), x1, y1, z1, x2, y2, z2)

def JacobianAdd(p1: Point, p2: Point) -> Point:
  match p1:
    case Infinity{}:
      match p2:
        case Infinity{}:
          Infinity{}
        case Jacobian{x, y, z}:
          # raw structural identity: the supplied operand verbatim
          Jacobian{x, y, z}
    case Jacobian{x1, y1, z1}:
      match p2:
        case Infinity{}:
          # raw structural identity: the supplied operand verbatim
          Jacobian{x1, y1, z1}
        case Jacobian{x2, y2, z2}:
          JacobianAdd.two(x1, y1, z1, x2, y2, z2)

# small Nat multiplication is repeated addition (Nat is a count, never a magnitude)
def ScalarMul(+k: Nat, +pt: Point) -> Point:
  match k:
    case 0n:
      Infinity{}
    case 1n+q:
      JacobianAdd(pt, ScalarMul(q, pt))

# bit extraction/shift helpers, local to this module (Fe256 ships no bit ops)
def bit0.limb(x: Fe256.Fe256) -> Bool:
  match x:
    case Fe256.Fe256{+l0, +l1, +l2, +l3, +l4, +l5, +l6, +l7}:
      U32.is_eq(U32.and(l0, 1), 1)

def shr256.limb(x: Fe256.Fe256) -> Fe256.Fe256:
  match x:
    case Fe256.Fe256{+l0, +l1, +l2, +l3, +l4, +l5, +l6, +l7}:
      +s0 = U32.or(U32.shln(U32.and(l1, 1), 31n), U32.shrn(l0, 1n))
      +s1 = U32.or(U32.shln(U32.and(l2, 1), 31n), U32.shrn(l1, 1n))
      +s2 = U32.or(U32.shln(U32.and(l3, 1), 31n), U32.shrn(l2, 1n))
      +s3 = U32.or(U32.shln(U32.and(l4, 1), 31n), U32.shrn(l3, 1n))
      +s4 = U32.or(U32.shln(U32.and(l5, 1), 31n), U32.shrn(l4, 1n))
      +s5 = U32.or(U32.shln(U32.and(l6, 1), 31n), U32.shrn(l5, 1n))
      +s6 = U32.or(U32.shln(U32.and(l7, 1), 31n), U32.shrn(l6, 1n))
      +s7 = U32.shrn(l7, 1n)
      Fe256.Fe256{s0, s1, s2, s3, s4, s5, s6, s7}

# select yes/no by a Bool parameter (kept for backward compatibility)
def select_point(cond: Bool, yes: Point, no: Point) -> Point:
  match cond:
    case True{}:
      yes
    case False{}:
      no

# Lazy conditional addition: skips JacobianAdd(acc, dc) completely when bit == False{}.
def ScalarMulBits.add_if(bit: Bool, +acc: Point, +dc: Point) -> Point:
  match bit:
    case True{}:
      JacobianAdd(acc, dc)
    case False{}:
      acc

# 256-bit LSB-first double-and-add state machine (16 chunks of 16 bits = 256 bits)
# with early exit when the remaining scalar bits are all zero. No scalar-to-Nat
# conversion. Exposing `MulState`, `step_n_state`, and `mul_chunks` allows
# compositional 16-bit checkpoint proofs (like `hash_proofs.bend`) at O(1) memory.
type MulState is Data:
  MulState{done: Bool, k: Fe256.Fe256, dc: Point, acc: Point}

def step1_state(st: MulState) -> MulState:
  match st:
    case MulState{done, +k, +dc, +acc}:
      match done:
        case True{}:
          MulState{True{}, k, dc, acc}
        case False{}:
          +k_next = shr256.limb(k)
          MulState{Fe256.eq256(k_next, Fe256.zero256()), k_next, JacobianDouble(dc), ScalarMulBits.add_if(bit0.limb(k), acc, dc)}

def step_n_state(n: Nat, st: MulState) -> MulState:
  match n:
    case 0n:
      st
    case 1n+q:
      step_n_state(q, step1_state(st))

def mul_chunks(chunks: Nat, st: MulState) -> MulState:
  match chunks:
    case 0n:
      st
    case 1n+rem:
      mul_chunks(rem, step_n_state(16n, st))

def mul_state_acc(st: MulState) -> Point:
  match st:
    case MulState{_, _, _, acc}:
      acc

def ScalarMulBits.step(count: Nat, +done: Bool, +k: Fe256.Fe256, +dc: Point, +acc: Point) -> Point:
  match count:
    case 0n:
      acc
    case 1n+q:
      match done:
        case True{}:
          acc
        case False{}:
          +k_next = shr256.limb(k)
          ScalarMulBits.step(q, Fe256.eq256(k_next, Fe256.zero256()), k_next, JacobianDouble(dc), ScalarMulBits.add_if(bit0.limb(k), acc, dc))

def ScalarMulBits(+k: Fe256.Fe256, +pt: Point) -> Point:
  mul_state_acc(mul_chunks(16n, MulState{Fe256.eq256(k, Fe256.zero256()), k, pt, Infinity{}}))

# Compare two Jacobian points via cross products (no inverses):
# equal iff X1*Z2^2 == X2*Z1^2 and Y1*Z2^3 == Y2*Z1^3, with every z = 0
# representation treated as Infinity.

def and_bool(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def JacobianEq.inf.go(zflag: Bool) -> Bool:
  match zflag:
    case True{}:
      True{}
    case False{}:
      False{}

def JacobianEq.inf(+z: Fe256.Fe256) -> Bool:
  JacobianEq.inf.go(Fe256.eq256(z, Fe256.zero256()))

def JacobianEq.inner(+x1: Fe256.Fe256, +y1: Fe256.Fe256, +z1: Fe256.Fe256, +x2: Fe256.Fe256, +y2: Fe256.Fe256, +z2: Fe256.Fe256) -> Bool:
  +z1sq = sq(z1)
  +z2sq = sq(z2)
  +z1cub = Fe256.mul256(z1sq, z1)
  +z2cub = Fe256.mul256(z2sq, z2)
  +lhs_x = Fe256.mul256(x1, z2sq)
  +rhs_x = Fe256.mul256(x2, z1sq)
  +lhs_y = Fe256.mul256(y1, z2cub)
  +rhs_y = Fe256.mul256(y2, z1cub)
  and_bool(Fe256.eq256(lhs_x, rhs_x), Fe256.eq256(lhs_y, rhs_y))

def JacobianEq.go2(z1flag: Bool, z2flag: Bool, +x1: Fe256.Fe256, +y1: Fe256.Fe256, +z1: Fe256.Fe256, +x2: Fe256.Fe256, +y2: Fe256.Fe256, +z2: Fe256.Fe256) -> Bool:
  match z1flag:
    case True{}:
      JacobianEq.inf(z2)
    case False{}:
      match z2flag:
        case True{}:
          False{}
        case False{}:
          JacobianEq.inner(x1, y1, z1, x2, y2, z2)

def JacobianEq(p1: Point, p2: Point) -> Bool:
  match p1:
    case Infinity{}:
      match p2:
        case Infinity{}:
          True{}
        case Jacobian{x2, y2, z2}:
          # Infinity iff z2 = 0: every zero-z representation is Infinity
          JacobianEq.inf(z2)
    case Jacobian{x1, y1, +z1}:
      match p2:
        case Infinity{}:
          JacobianEq.inf(z1)
        case Jacobian{x2, y2, +z2}:
          JacobianEq.go2(Fe256.eq256(z1, Fe256.zero256()), Fe256.eq256(z2, Fe256.zero256()), x1, y1, z1, x2, y2, z2)

# checked public boundary: canonicalize inputs and outputs of the operations
def CheckedAdd(p1: Point, p2: Point) -> Point:
  CheckedPoint(JacobianAdd(CheckedPoint(p1), CheckedPoint(p2)))

def CheckedDouble(p: Point) -> Point:
  CheckedPoint(JacobianDouble(CheckedPoint(p)))

def CheckedEq(p1: Point, p2: Point) -> Bool:
  JacobianEq(p1, p2)

# ==========================================================================
# Jacobian-to-affine normalization (bsv-plan-inverse-runtime)
# Performs ONE inverse per boundary (design rule: once per required
# boundary, never inside identity branches). Both explicit infinity and
# z=0 normalize to Infinity. An affine point is returned only if its x and
# y are in the field. Other z values go through the checked inversion.
# The result keeps Jacobian representation with z = 1.
# ==========================================================================
def affine_normalize.fin(+x: Fe256.Fe256, +y: Fe256.Fe256, +zi: Fe256.Fe256) -> Result<&2, &2, Inverse.InverseError, Point>:
  +zi2 = sq(zi)
  +ax = Fe256.mul256(x, zi2)
  +ay = Fe256.mul256(y, Fe256.mul256(zi2, zi))
  Done{mk_point(ax, ay, Fe256.one256())}

def affine_normalize.inv_ok(+x: Fe256.Fe256, +y: Fe256.Fe256, m: Result<&2, &2, Inverse.InverseError, Fe256.Fe256>) -> Result<&2, &2, Inverse.InverseError, Point>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{zi}:
      affine_normalize.fin(x, y, zi)

def affine_normalize.in_range(ok: Bool, +x: Fe256.Fe256, +y: Fe256.Fe256, +z: Fe256.Fe256) -> Result<&2, &2, Inverse.InverseError, Point>:
  match ok:
    case True{}:
      Done{Jacobian{x, y, z}}
    case False{}:
      Fail{Inverse.OutOfRange{}}

def affine_normalize.already(is_one: Bool, +x: Fe256.Fe256, +y: Fe256.Fe256, +z: Fe256.Fe256) -> Result<&2, &2, Inverse.InverseError, Point>:
  match is_one:
    case True{}:
      affine_normalize.in_range(Nat.is_eq(Fe256.cmp256(x, Fe256.p256()), 1n) &&
                                Nat.is_eq(Fe256.cmp256(y, Fe256.p256()), 1n), x, y, z)
    case False{}:
      affine_normalize.inv_ok(x, y, Inverse.inverse_p256(z))

def affine_normalize.projective(is_zero: Bool, +x: Fe256.Fe256, +y: Fe256.Fe256, +z: Fe256.Fe256) -> Result<&2, &2, Inverse.InverseError, Point>:
  match is_zero:
    case True{}:
      Done{Infinity{}}
    case False{}:
      affine_normalize.already(Fe256.eq256(z, Fe256.one256()), x, y, z)

def affine_normalize(pt: Point) -> Result<&2, &2, Inverse.InverseError, Point>:
  match pt:
    case Infinity{}:
      Done{Infinity{}}
    case Jacobian{+x, +y, +z}:
      affine_normalize.projective(Fe256.eq256(z, Fe256.zero256()), x, y, z)
