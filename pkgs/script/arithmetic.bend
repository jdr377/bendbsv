import Base
import ./stack.bend as Stack
import ../primitives/bytes.bend as Bytes
import ./number.bend as Num

# ==============================================================================
# Checked signed numeric and comparison opcodes (bsv-plan-script-arithmetic)
#
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
#     (OP_1ADD 0x8b, OP_1SUB 0x8c, OP_2MUL 0x8d, OP_2DIV 0x8e, OP_NEGATE 0x8f,
#      OP_ABS 0x90, OP_NOT 0x91, OP_0NOTEQUAL 0x92, OP_ADD 0x93, OP_SUB 0x94,
#      OP_MUL 0x95, OP_DIV 0x96, OP_MOD 0x97, OP_BOOLAND 0x9a, OP_BOOLOR 0x9b,
#      OP_NUMEQUAL 0x9c, OP_NUMEQUALVERIFY 0x9d, OP_NUMNOTEQUAL 0x9e,
#      OP_LESSTHAN 0x9f, OP_GREATERTHAN 0xa0, OP_LESSTHANOREQUAL 0xa1,
#      OP_GREATERTHANOREQUAL 0xa2, OP_MIN 0xa3, OP_MAX 0xa4, OP_WITHIN 0xa5)
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/BigNumber.ts
#     (divmod: bigint-style truncation toward zero for DIV; `%` truncated
#      remainder carrying the dividend's sign for MOD)
#
# Operand order: the FIRST argument is the deeper (left, a) stack item, the
# SECOND is the top (right, b); OP_SUB computes a - b, OP_DIV computes a / b.
# Comparisons compare (a, b) in that order. OP_WITHIN takes (x, min, max)
# with x the deeper item and max the top; it tests min <= x < max.
#
# Semantics pinned (Spend.ts + BigNumber is the reference):
#   * OP_MUL / OP_DIV / OP_MOD are ENABLED in this leaf (Chronicle profile
#     semantics). OP_2MUL/OP_2DIV availability under legacy activation
#     profiles ("disabled until Chronicle") is a parser/control-layer
#     concern (see binary.bend); this module computes the semantics only.
#   * DIV truncates toward zero (bigint C semantics), MOD carries the
#     dividend's sign (bigint `%`), and a zero divisor (including the
#     negative-zero encoding [0x80]) fails Fail{DivByZero{}}.
#   * Booleans: comparisons, OP_NOT/OP_0NOTEQUAL and OP_BOOLAND/OP_BOOLOR
#     are zero tested NUMERICALLY (cmpn(0)), so the negative zero encoding
#     is falsy. The leaf exposes Bool only; pushing the script boolean
#     bytes ([1] for true, [] for false) is the stack layer's job (the
#     same split as op_equal in byte_ops.bend).
#   * Results are the canonical minimal sign-magnitude encoding; a zero
#     magnitude never carries a sign (negative zero is accepted on decode,
#     compared equal to zero, and never produced).
#   * Magnitudes are NEVER decoded to Nat. Arithmetic is schoolbook
#     limb-wise over little-endian magnitude bytes (grade-school multiply,
#     per-bit long division bounded by 8*len(dividend) iterations). Nat is
#     used only for byte-count fuels and bounded loop counters.
#   * OP_MIN/OP_MAX return the canonical re-encoding of the selected
#     operand; OP_NUMEQUALVERIFY is the same comparison as OP_NUMEQUAL at
#     leaf level, with the verify-and-pop policy left to the control layer.
#
# mag_divmod requires a non-zero divisor; the callers gate (op_div/op_mod on
# the magnitude-is-zero test, op_2div with the constant [2]). Every opcode
# here is total and deterministic. The engine checks the numeric encoding
# and era byte bound using check_operands before invoking these functions.
# ==============================================================================

type ArithError is Data:
  DivByZero{}
  BadNumber{what: Num.NumError}

type MagDiv is Data:
  MagDiv{quot: +List<U32>, rem: +List<U32>}

# --------------------------------------------------------------------------
# magnitude shl-by-one-bit and byte injection (LE magnitudes)
# --------------------------------------------------------------------------

def shl1_le.go(+xs: +List<U32>, +carry: U32, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      match carry:
        case 0:
          Bytes.reverse(acc)
        case _:
          Bytes.reverse(1 <> acc)
    case Con{h, t}:
      +b = U32.or(U32.and(U32.mul(h, 2), 254), carry)
      shl1_le.go(t, U32.shrn(h, 7n), b <> acc)

def shl1_le(+xs: +List<U32>) -> +List<U32>:
  shl1_le.go(xs, 0, Nil{})

def divmod_inject.go(+bit: U32, +rem1: +List<U32>) -> +List<U32>:
  match bit:
    case 0:
      rem1
    case _:
      Num.add_mag(rem1, [1])

def divmod_cmp(+cmp: Cmp, +quot: +List<U32>, +rem2: +List<U32>, +b: +List<U32>) -> MagDiv:
  match cmp:
    case LT{}:
      MagDiv{shl1_le(quot), rem2}
    case _:
      MagDiv{Num.add_mag(shl1_le(quot), [1]), Num.sub_mag(rem2, b)}

def divmod_bit(st: MagDiv, +b: +List<U32>, +bit: U32) -> MagDiv:
  match st:
    case MagDiv{quot, rem}:
      +rem1 = shl1_le(rem)
      +rem2 = divmod_inject.go(bit, rem1)
      divmod_cmp(Num.compare_mag(rem2, b), quot, rem2, b)

def divmod_byte(+h: U32, +idx: Nat, st: MagDiv, +b: +List<U32>) -> MagDiv:
  match idx:
    case 0n:
      divmod_bit(st, b, U32.and(h, 1))
    case 1n+p:
      +bit = U32.and(U32.shrn(h, idx), 1)
      divmod_byte(h, p, divmod_bit(st, b, bit), b)

def divmod_bytes(+be: +List<U32>, st: MagDiv, +b: +List<U32>) -> MagDiv:
  match be:
    case Nil{}:
      st
    case Con{h, t}:
      divmod_bytes(t, divmod_byte(h, 7n, st, b), b)

# Requires: b non-zero (callers gate). a and b are raw LE magnitudes.
def mag_divmod(+a: +List<U32>, +b: +List<U32>) -> MagDiv:
  +a_t = Num.strip_le_zeros(a)
  +b_t = Num.strip_le_zeros(b)
  divmod_bytes(Bytes.reverse(a_t), MagDiv{Nil{}, Nil{}}, b_t)

def xor_signs(+x: Bool, +y: Bool) -> Bool:
  match x:
    case True{}:
      Num.bool_not(y)
    case False{}:
      y

def div_trunc.go(qr: MagDiv, +a_neg: Bool, +b_neg: Bool) -> +List<U32>:
  match qr:
    case MagDiv{quot, rem}:
      Num.encode_mag(quot, xor_signs(a_neg, b_neg))

def mod_trunc.go(qr: MagDiv, +a_neg: Bool) -> +List<U32>:
  match qr:
    case MagDiv{quot, rem}:
      Num.encode_mag(rem, a_neg)

# --------------------------------------------------------------------------
# magnitude multiply (grade-school, byte limbs)
# --------------------------------------------------------------------------

def byte_times_mag.go(+mag: +List<U32>, +k: U32, +carry: U32, +acc: +List<U32>) -> +List<U32>:
  match mag:
    case Nil{}:
      match carry:
        case 0:
          Bytes.reverse(acc)
        case _:
          Bytes.reverse(carry <> acc)
    case Con{h, t}:
      +v = U32.add(U32.mul(h, k), carry)
      byte_times_mag.go(t, k, U32.shrn(v, 8n), U32.and(v, 255) <> acc)

def byte_times_mag(+mag: +List<U32>, +k: U32) -> +List<U32>:
  byte_times_mag.go(mag, k, 0, Nil{})

def zeros(+n: Nat) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+q:
      0 <> zeros(q)

def concat_le(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match a:
    case Nil{}:
      b
    case Con{h, t}:
      h <> concat_le(t, b)

def mul_terms(+a: +List<U32>, +b: +List<U32>, +i: Nat, +acc: +List<U32>) -> +List<U32>:
  match b:
    case Nil{}:
      acc
    case Con{h, t}:
      +term = concat_le(zeros(i), byte_times_mag(a, h))
      mul_terms(a, t, Nat.add(i, 1n), Num.add_mag(acc, term))

def mul_mag(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  mul_terms(a, b, 0n, Nil{})

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def canon(+x: +List<U32>) -> +List<U32>:
  +m = Num.magnitude.extract(x)
  Num.encode_mag(m, Num.is_negative(x))

def value_nonzero(+x: +List<U32>) -> Bool:
  Num.bool_not(Num.mag_is_zero(Num.magnitude.extract(x)))

def cmp_eq(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def cmp_neq(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      False{}
    case _:
      True{}

def cmp_lt(+c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def cmp_gt(+c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def cmp_lte(+c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def cmp_gte(+c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      True{}

# ==============================================================================
# opcode implementations
# ==============================================================================

# --- unary ---

def op_1add(+a: +List<U32>) -> +List<U32>:
  Num.add_bytes(a, [1])

def op_1sub(+a: +List<U32>) -> +List<U32>:
  Num.sub_bytes(a, [1])

def op_2mul(+a: +List<U32>) -> +List<U32>:
  Num.add_bytes(a, a)

def op_2div(+a: +List<U32>) -> +List<U32>:
  +qr = mag_divmod(Num.magnitude.extract(a), [2])
  div_trunc.go(qr, Num.is_negative(a), False{})

def negate_neg(+neg: Bool, +m: +List<U32>) -> +List<U32>:
  match neg:
    case True{}:
      Num.encode_mag(m, False{})
    case False{}:
      Num.encode_mag(m, True{})

def op_negate(+a: +List<U32>) -> +List<U32>:
  negate_neg(Num.is_negative(a), Num.magnitude.extract(a))

def op_abs(+a: +List<U32>) -> +List<U32>:
  Num.encode_mag(Num.magnitude.extract(a), False{})

def op_not(+a: +List<U32>) -> Bool:
  Num.bool_not(value_nonzero(a))

def op_0notequal(+a: +List<U32>) -> Bool:
  value_nonzero(a)

# --- binary add / sub / mul ---

def op_add(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  Num.add_bytes(a, b)

def op_sub(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  Num.sub_bytes(a, b)

def mul_sign(+a_neg: Bool, +b_neg: Bool) -> Bool:
  match a_neg:
    case True{}:
      Num.bool_not(b_neg)
    case False{}:
      b_neg

def op_mul(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  +mag = mul_mag(Num.magnitude.extract(a), Num.magnitude.extract(b))
  Num.encode_mag(mag, mul_sign(Num.is_negative(a), Num.is_negative(b)))

# --- binary div / mod (truncated; zero divisor fails) ---

def op_div.after_gate(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  +qr = mag_divmod(Num.magnitude.extract(a), Num.magnitude.extract(b))
  div_trunc.go(qr, Num.is_negative(a), Num.is_negative(b))

def op_div.gate(+zero: Bool, +a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ArithError, +List<U32>>:
  match zero:
    case True{}:
      Fail{DivByZero{}}
    case False{}:
      Done{op_div.after_gate(a, b)}

def op_div(+a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ArithError, +List<U32>>:
  op_div.gate(Num.mag_is_zero(Num.magnitude.extract(b)), a, b)

def op_mod.after_gate(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  +qr = mag_divmod(Num.magnitude.extract(a), Num.magnitude.extract(b))
  mod_trunc.go(qr, Num.is_negative(a))

def op_mod.gate(+zero: Bool, +a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ArithError, +List<U32>>:
  match zero:
    case True{}:
      Fail{DivByZero{}}
    case False{}:
      Done{op_mod.after_gate(a, b)}

def op_mod(+a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ArithError, +List<U32>>:
  op_mod.gate(Num.mag_is_zero(Num.magnitude.extract(b)), a, b)

# --- boolean binary ops (numeric zero test) ---

def op_booland.go(+nz_a: Bool, +nz_b: Bool) -> Bool:
  match nz_a:
    case True{}:
      nz_b
    case False{}:
      False{}

def op_booland(+a: +List<U32>, +b: +List<U32>) -> Bool:
  op_booland.go(value_nonzero(a), value_nonzero(b))

def op_boolor.go(+nz_a: Bool, +nz_b: Bool) -> Bool:
  match nz_a:
    case True{}:
      True{}
    case False{}:
      nz_b

def op_boolor(+a: +List<U32>, +b: +List<U32>) -> Bool:
  op_boolor.go(value_nonzero(a), value_nonzero(b))

# --- comparisons (value semantics; negative zero equals zero) ---

def op_numequal(+a: +List<U32>, +b: +List<U32>) -> Bool:
  cmp_eq(Num.compare_signed(a, b))

def op_numequalverify(+a: +List<U32>, +b: +List<U32>) -> Bool:
  op_numequal(a, b)

def op_numnotequal(+a: +List<U32>, +b: +List<U32>) -> Bool:
  cmp_neq(Num.compare_signed(a, b))

def op_lessthan(+a: +List<U32>, +b: +List<U32>) -> Bool:
  cmp_lt(Num.compare_signed(a, b))

def op_greaterthan(+a: +List<U32>, +b: +List<U32>) -> Bool:
  cmp_gt(Num.compare_signed(a, b))

def op_lessthanorequal(+a: +List<U32>, +b: +List<U32>) -> Bool:
  cmp_lte(Num.compare_signed(a, b))

def op_greaterorequal(+a: +List<U32>, +b: +List<U32>) -> Bool:
  cmp_gte(Num.compare_signed(a, b))

# --- min / max (canonical re-encoding of the selected operand) ---

def min_max_pick(+cmp: Cmp, +a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match cmp:
    case LT{}:
      canon(a)
    case GT{}:
      canon(b)
    case EQ{}:
      canon(a)

def min_max_pick_gt(+cmp: Cmp, +a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match cmp:
    case GT{}:
      canon(a)
    case LT{}:
      canon(b)
    case EQ{}:
      canon(a)

def op_min(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  min_max_pick(Num.compare_signed(a, b), a, b)

def op_max(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  min_max_pick_gt(Num.compare_signed(a, b), a, b)

# --- within (min <= x < max) ---

def op_within.ge(+c: Cmp, +x: +List<U32>, +max: +List<U32>) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      cmp_lt(Num.compare_signed(x, max))

def op_within(+x: +List<U32>, +min: +List<U32>, +max: +List<U32>) -> Bool:
  op_within.ge(Num.compare_signed(x, min), x, max)

def check_operands.combine(found: Result<&2, &2, Num.NumError, +List<U32>>, next: Maybe<Num.NumError>) -> Maybe<Num.NumError>:
  match found:
    case Done{checked}:
      next
    case Fail{error}:
      Some{error}

def check_operands(n: Nat, +items: +List<Stack.StackItem>, +minimal: Bool, +max_bytes: U32) -> Maybe<Num.NumError>:
  match n items:
    case 1n+q Con{Stack.StackBytes{bytes}, rest}:
      check_operands.combine(Num.decode(bytes, minimal, max_bytes), check_operands(q, rest, minimal, max_bytes))
    case _ _:
      None{}
