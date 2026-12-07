import Base
import ./bytes.bend as Bytes
import ./validated.bend as Validated

# ==============================================================================
# U64: checked two-word amounts and comparisons (bsv-plan-u64)
#
# A 64-bit amount held as two wrapping U32 limbs (lo covers bits 0..31).
# No unary Nat ever holds a magnitude; add/sub detect carry/borrow per word
# and reject overflow/underflow with a typed error instead of wrapping.
# Serialization capacity (8 bytes) is separate from monetary policy: nothing
# in this module knows about fees, dust limits or coinbases. Wire helpers
# reuse the validated byte-boundary checks (32-byte count logic, here 8n).
# Reference: tx_bytes.bend (limb-encoded satoshis); TS reference:
# ReferenceRepos/ts-stack ReaderUint8Array.ts.
# ==============================================================================

type U64 is Data:
  U64{lo: U32, hi: U32}

type AmountError is Data:
  Overflow{}
  Underflow{}

# --------------------------------------------------------------------------
# Basics
# --------------------------------------------------------------------------

def is_zero(x: U64) -> Bool:
  match x:
    case U64{lo, hi}:
      (U32.is_eq(lo, 0) && U32.is_eq(hi, 0))

# Lexicographic compare, hi limb first. Returns Base's Cmp.
def cmp_lo_go(c_hi: Cmp, lx: U32, ly: U32) -> Cmp:
  match c_hi:
    case EQ{}:
      U32.cmp(lx, ly)
    case c:
      c

def cmp_pair(hx: U32, lx: U32, hy: U32, ly: U32) -> Cmp:
  cmp_lo_go(U32.cmp(hx, hy), lx, ly)

def cmp_u64(x: U64, y: U64) -> Cmp:
  match x:
    case U64{lx, hx}:
      match y:
        case U64{ly, hy}:
          cmp_pair(hx, lx, hy, ly)

# --------------------------------------------------------------------------
# Checked add/sub (per-word carry/borrow detection; no unary Nat)
# --------------------------------------------------------------------------

def carry_bit(c: Bool) -> U32:
  match c:
    case True{}:
      1
    case False{}:
      0

def add_with_flags(x: U64, y: U64) -> (U64 & Bool):
  match x:
    case U64{+lx, +hx}:
      match y:
        case U64{+ly, +hy}:
          +lsum = (lx + ly : U32)
          lo_carry = U32.is_lt(lsum, lx)
          +hsum = (hx + hy : U32)
          ov1 = U32.is_lt(hsum, hx)
          carry_in = carry_bit(lo_carry)
          +hfin = (hsum + carry_in : U32)
          ov2 = U32.is_lt(hfin, hsum)
          (U64{lsum, hfin}, (ov1 || ov2 : Bool))

def add_finish(carry: Bool, sum: U64) -> Result<&2, &2, AmountError, U64>:
  match carry:
    case True{}:
      Fail{Overflow{}}
    case False{}:
      Done{sum}

def add_pair(pair: (U64 & Bool)) -> Result<&2, &2, AmountError, U64>:
  match pair:
    case (sum, carry):
      add_finish(carry, sum)

def add(x: U64, y: U64) -> Result<&2, &2, AmountError, U64>:
  add_pair(add_with_flags(x, y))

def sub_with_flags(x: U64, y: U64) -> (U64 & Bool):
  match x:
    case U64{+lx, +hx}:
      match y:
        case U64{+ly, +hy}:
          d = (lx - ly : U32)
          b1 = U32.is_lt(lx, ly)
          +s1 = (hx - hy : U32)
          bb1 = U32.is_lt(hx, hy)
          +borrow_in = carry_bit(b1)
          fin = (s1 - borrow_in : U32)
          bb2 = U32.is_lt(s1, borrow_in)
          (U64{d, fin}, (bb1 || bb2 : Bool))

def sub_finish(borrow: Bool, d: U64) -> Result<&2, &2, AmountError, U64>:
  match borrow:
    case True{}:
      Fail{Underflow{}}
    case False{}:
      Done{d}

def sub_pair(pair: (U64 & Bool)) -> Result<&2, &2, AmountError, U64>:
  match pair:
    case (d, borrow):
      sub_finish(borrow, d)

def sub(x: U64, y: U64) -> Result<&2, &2, AmountError, U64>:
  sub_pair(sub_with_flags(x, y))

# --------------------------------------------------------------------------
# LE8/BE8 serialization (8 bytes, low-endian storage; no unary Nat)
# --------------------------------------------------------------------------

def exactly_8(+xs: +List<U32>) -> Bool:
  Validated.count_at_least(8n, xs) && Validated.rest_is_nil(Validated.drop_n(8n, xs))

def codec_bytes_ok(+xs: +List<U32>, exactly_eight: Bool) -> Bool:
  match exactly_eight:
    case True{}:
      Validated.bytes_ok(xs)
    case False{}:
      False{}

# Reassemble one little-endian word from its four bytes (low byte first).
# Shift/or reassembly: no division or modulo anywhere in the codec, and no
# division/modulo reduction problem in the decoder. Bit positions are fixed.
def reasm_word(+b0: U32, +b1: U32, +b2: U32, +b3: U32) -> U32:
  U32.or(U32.or(U32.or(b0, U32.shln(b1, 8n)), U32.shln(b2, 16n)), U32.shln(b3, 24n))

def from_le_maybe(ok: Bool, +xs: +List<U32>) -> Maybe<U64>:
  match ok:
    case True{}:
      match xs:
        case [b0, b1, b2, b3, b4, b5, b6, b7]:
          Some{U64{
            reasm_word(b0, b1, b2, b3),
            reasm_word(b4, b5, b6, b7)
          }}
        case _:
          None{}
    case False{}:
      None{}

def from_le_bytes(+xs: +List<U32>) -> Maybe<U64>:
  from_le_maybe(codec_bytes_ok(xs, exactly_8(xs)), xs)

def from_be_maybe(ok: Bool, xs: +List<U32>) -> Maybe<U64>:
  match ok:
    case True{}:
      from_le_maybe(True{}, Bytes.reverse(xs))
    case False{}:
      None{}

# BE wire bytes, most significant byte first.
def from_be_bytes(+xs: +List<U32>) -> Maybe<U64>:
  from_be_maybe(codec_bytes_ok(xs, exactly_8(xs)), xs)

def to_le_bytes(x: U64) -> +List<U32>:
  match x:
    case U64{+lo, +hi}:
      [
        U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255),
        U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255)
      ]

def to_be_bytes(x: U64) -> +List<U32>:
  Bytes.reverse(to_le_bytes(x))
