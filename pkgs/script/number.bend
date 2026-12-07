import Base
import ../primitives/bytes.bend as Bytes

# ==============================================================================
# Signed Script numbers and boolean casting (bsv-plan-scriptnum)
#
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
#   #castToBool, #readScriptNumber, #scriptNumMaxSize
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/BigNumber.ts
#     fromScriptNum / toScriptNum / fromSm / toSm (signed-magnitude, little-endian)
#
# Script numbers are signed-magnitude, little-endian byte lists. The sign bit
# is the high bit of the MOST SIGNIFICANT byte (the LAST byte of the list):
#   []            -> 0            (canonical zero encoding)
#   [0x80]        -> -0 (valid on the wire; numerically zero; falsy)
#   [0x01]        -> 1
#   [0xff, 0x80]  -> -255         (0x00 magnitude high byte carries the sign)
#   [0x80, 0x00]  -> 128          (0x80 magnitude byte needs a 0x00 sign pad)
#   [0x00, 0x01]  -> 256
# Minimal encoding: no redundant trailing (most-significant) zero magnitude
# bytes; the byte carrying the sign bit never strips to bare 0x00/0x80.
# A mandatory sign-pad 0x00 (positive) or 0x80 (negative) byte is appended
# when the magnitude's most significant byte would have its sign bit set.
#
# Boolean casting is NOT numeric comparison: a value is falsy iff it is
# either all-zero bytes or its FIRST nonzero byte (scanning from the low
# byte up) is the final byte and is exactly 0x80. Negative zero is falsy.
# Minimality is NOT checked by the boolean cast. A zero magnitude encodes
# to []; [0x80] is accepted on decode (falsy, numerically zero) but is
# never produced by this module.
#
# Numeric magnitudes are NEVER decoded to Nat. Everything here works on
# bytes and on Nat fuels over byte counts. Comparisons are byte-wise after
# trimming most-significant zero magnitude bytes; addition and subtraction
# are schoolbook limb-wise on little-endian bytes.
#
# decode() validates size and minimality only; interpretation is via
# is_negative / magnitude.extract / compare_signed. Zero-magnitude values
# are treated as zero by the comparison regardless of their sign bit, so
# negative zero compares equal to zero (mirrors BigNumber value equality).
# ==============================================================================

type NumError is Data:
  NonMinimal{}
  TooBig{}

def bool_not(a: Bool) -> Bool:
  match a:
    case True{}:
      False{}
    case False{}:
      True{}

def bool_and(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def bool_or(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def u32_is_zero(+b: U32) -> Bool:
  U32.is_eq(b, 0)

def high_bit(+b: U32) -> Bool:
  bool_not(U32.is_eq(U32.and(b, 128), 0))

def bytes_len(+xs: +List<U32>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> t:
      Nat.add(1n, bytes_len(t))

def last_byte.go(+t: +List<U32>, +h: U32) -> U32:
  match t:
    case Nil{}:
      h
    case +h2 <> t2:
      last_byte.go(t2, h2)

def last_byte(+xs: +List<U32>) -> U32:
  match xs:
    case Nil{}:
      0
    case +h <> +t:
      last_byte.go(t, h)

# second-to-last byte of a list of at least 2 bytes (caller handles shorter)
def second_last_byte.go(+t: +List<U32>, h: U32, h2: U32) -> U32:
  match t:
    case Nil{}:
      h
    case +h3 <> t3:
      second_last_byte.go(t3, h2, h3)

def second_last_byte(+xs: +List<U32>) -> U32:
  match xs:
    case Nil{}:
      0
    case +h <> t:
      match t:
        case Nil{}:
          0
        case +h2 <> t2:
          second_last_byte.go(t2, h, h2)

# --------------------------------------------------------------------------
# boolean casting (distinct from numeric minimality)
# --------------------------------------------------------------------------

def any_nonzero_except_last(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      match t:
        case Nil{}:
          False{}   # the final byte is checked by the caller
        case _ <> t2:
          bool_or(bool_not(u32_is_zero(h)), any_nonzero_except_last(t))

def bool_from_bytes.go(+bs: +List<U32>, found: Bool) -> Bool:
  match found:
    case True{}:
      True{}
    case False{}:
      +lb = last_byte(bs)
      bool_and(bool_not(u32_is_zero(lb)), bool_not(U32.is_eq(lb, 128)))

def bool_from_bytes(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case _ <> _:
      bool_from_bytes.go(bs, any_nonzero_except_last(bs))

# --------------------------------------------------------------------------
# minimal encoding check (mirrors BigNumber.fromScriptNum requireMinimal)
#   minimal iff (last & 0x7f) != 0
#            or (len > 1 and (second_last & 0x80) != 0)
# --------------------------------------------------------------------------

def single_byte_minimal(+h: U32) -> Bool:
  bool_not(u32_is_zero(U32.and(h, 127)))

def is_minimal.multi.go(low7_zero: Bool, +second_last: U32) -> Bool:
  match low7_zero:
    case False{}:
      True{}
    case True{}:
      high_bit(second_last)

def is_minimal.multi(+last: U32, +second_last: U32) -> Bool:
  is_minimal.multi.go(u32_is_zero(U32.and(last, 127)), second_last)

def is_minimal(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      True{}
    case +h <> t:
      match t:
        case Nil{}:
          single_byte_minimal(h)
        case _ <> t2:
          is_minimal.multi(last_byte(bs), second_last_byte(bs))

# --------------------------------------------------------------------------
# magnitude compare (values are raw magnitude lists; no sign bits involved)
# --------------------------------------------------------------------------

def pick_idx(is_zero: Bool, old: Nat, new: Nat) -> Nat:
  match is_zero:
    case True{}:
      old
    case False{}:
      new

def trimmed_len.go(+xs: +List<U32>, idx: Nat, last_idx: Nat) -> Nat:
  match xs:
    case Nil{}:
      last_idx
    case +h <> t:
      +next = Nat.add(idx, 1n)
      trimmed_len.go(t, next, pick_idx(u32_is_zero(h), last_idx, next))

def trimmed_len(+xs: +List<U32>) -> Nat:
  trimmed_len.go(xs, 0n, 0n)

def take_le.go(n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      match xs:
        case Nil{}:
          acc
        case +h <> t:
          take_le.go(p, t, h <> acc)

def take_le(+xs: +List<U32>, n: Nat) -> +List<U32>:
  Bytes.reverse(take_le.go(n, xs, Nil{}))

def compare_be.go(+xs: +List<U32>, +ys: +List<U32>, code: Cmp) -> Cmp:
  match xs:
    case Nil{}:
      code
    case +h <> t:
      match ys:
        case Nil{}:
          EQ{}
        case +h2 <> t2:
          match code:
            case EQ{}:
              compare_be.go(t, t2, U32.cmp(h, h2))
            case LT{}:
              LT{}
            case GT{}:
              GT{}

def compare_mag.by_len.go(la_gt: Bool) -> Cmp:
  match la_gt:
    case True{}:
      GT{}
    case False{}:
      LT{}

def compare_mag.by_len(la: Nat, lb: Nat) -> Cmp:
  compare_mag.by_len.go(Nat.is_gt(la, lb))
# caller pre-checks Nat.is_eq(la, lb); la /= lb here

def compare_mag.eq(+la: Nat, +a: +List<U32>, +b: +List<U32>) -> Cmp:
  +ar = Bytes.reverse(take_le(a, la))
  +br = Bytes.reverse(take_le(b, la))
  compare_be.go(ar, br, EQ{})

def compare_mag.go(la: Nat, lb: Nat, eq: Bool, +a: +List<U32>, +b: +List<U32>) -> Cmp:
  match eq:
    case True{}:
      compare_mag.eq(la, a, b)
    case False{}:
      compare_mag.by_len(la, lb)

def compare_mag(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  +la = trimmed_len(a)
  +lb = trimmed_len(b)
  compare_mag.go(la, lb, Nat.is_eq(la, lb), a, b)

# --------------------------------------------------------------------------
# signedness helpers (negative zero is treated as zero where values compare)
# --------------------------------------------------------------------------

def is_negative(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case _ <> _:
      high_bit(last_byte(bs))

def mag_is_zero(+m: +List<U32>) -> Bool:
  match m:
    case Nil{}:
      True{}
    case +h <> t:
      bool_and(u32_is_zero(h), mag_is_zero(t))

def clear_high_last.go(+rev: +List<U32>) -> +List<U32>:
  match rev:
    case Nil{}:
      Nil{}
    case +h <> t:
      Bytes.reverse(U32.and(h, 127) <> t)

def clear_high_last(+bs: +List<U32>) -> +List<U32>:
  clear_high_last.go(Bytes.reverse(bs))

def drop_last_byte.go(+rev: +List<U32>) -> +List<U32>:
  match rev:
    case Nil{}:
      Nil{}
    case _ <> t:
      Bytes.reverse(t)

def drop_last_byte(+bs: +List<U32>) -> +List<U32>:
  drop_last_byte.go(Bytes.reverse(bs))

# The magnitude is the encoding without its sign bit, applying the same
# rule ts-stack's fromSm uses: if the final (most-significant) byte has
# its low 7 bits clear, it is a pure sign/pad byte and carries no
# magnitude bits, so it is dropped; otherwise only its high bit is cleared.
# Examples: [0x80, 0x00] (128) -> [0x80]; [0xff, 0xff] (-32767) ->
# [0xff, 0x7f]; [0x80] (negative zero) -> [] (zero).
def magnitude.extract.go(+bs: +List<U32>, pad: Bool) -> +List<U32>:
  match pad:
    case True{}:
      drop_last_byte(bs)
    case False{}:
      clear_high_last(bs)

def magnitude.extract(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case _ <> _:
      magnitude.extract.go(bs, u32_is_zero(U32.and(last_byte(bs), 127)))

def invert_cmp(c: Cmp) -> Cmp:
  match c:
    case LT{}:
      GT{}
    case GT{}:
      LT{}
    case EQ{}:
      EQ{}

def compare_signed.go(+a_mag: +List<U32>, +b_mag: +List<U32>, a_zero: Bool, b_zero: Bool, a_neg: Bool, b_neg: Bool) -> Cmp:
  match a_zero:
    case True{}:
      match b_zero:
        case True{}:
          EQ{}
        case False{}:
          match b_neg:
            case True{}:
              GT{}
            case False{}:
              LT{}
    case False{}:
      match b_zero:
        case True{}:
          match a_neg:
            case True{}:
              LT{}
            case False{}:
              GT{}
        case False{}:
          match a_neg:
            case True{}:
              match b_neg:
                case True{}:
                  invert_cmp(compare_mag(a_mag, b_mag))
                case False{}:
                  LT{}
            case False{}:
              match b_neg:
                case True{}:
                  GT{}
                case False{}:
                  compare_mag(a_mag, b_mag)

def compare_signed(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  +a_mag = magnitude.extract(a)
  +b_mag = magnitude.extract(b)
  compare_signed.go(a_mag, b_mag, mag_is_zero(a_mag), mag_is_zero(b_mag), is_negative(a), is_negative(b))

# --------------------------------------------------------------------------
# addition and subtraction via signed-magnitude bytes
# --------------------------------------------------------------------------

def add_be(fuel: Nat, +x: +List<U32>, +y: +List<U32>, +carry: U32, +acc: +List<U32>) -> +List<U32>:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match x:
        case Nil{}:
          match y:
            case Nil{}:
              match carry:
                case 0:
                  acc
                case _:
                  1 <> acc
            case +h <> +t:
              +s = U32.add(h, carry)
              add_be(p, Nil{}, t, U32.shrn(s, 8n), U32.and(s, 255) <> acc)
        case +h <> +t:
          match y:
            case Nil{}:
              +s = U32.add(h, carry)
              add_be(p, t, Nil{}, U32.shrn(s, 8n), U32.and(s, 255) <> acc)
            case +h2 <> +t2:
              +s = U32.add(U32.add(h, h2), carry)
              add_be(p, t, t2, U32.shrn(s, 8n), U32.and(s, 255) <> acc)

def add_mag(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  +fuel = Nat.add(bytes_len(a), bytes_len(b))
  Bytes.reverse(add_be(Nat.add(fuel, 1n), a, b, 0, Nil{}))

def strip_be_zeros(fuel: Nat, +xs: +List<U32>) -> +List<U32>:
  match fuel:
    case 0n:
      Nil{}
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case +h <> t:
          match h:
            case 0:
              strip_be_zeros(p, t)
            case _:
              h <> t

def strip_le_zeros(+xs: +List<U32>) -> +List<U32>:
  +r1 = Bytes.reverse(xs)
  +r2 = strip_be_zeros(Nat.add(bytes_len(r1), 1n), r1)
  Bytes.reverse(r2)

def sub_d(+h1: U32, +h2: U32, +borrow: U32, lt: Bool) -> U32:
  match lt:
    case True{}:
      # h1 < h2 + borrow (sum <= 256; compare in U32)
      +sum = U32.add(h2, borrow)
      U32.and(U32.add(U32.sub(256, sum), h1), 255)
    case False{}:
      U32.sub(U32.sub(h1, h2), borrow)

def sub_borrow(lt: Bool) -> U32:
  match lt:
    case True{}:
      1
    case False{}:
      0

def sub_be(fuel: Nat, +x: +List<U32>, +y: +List<U32>, +borrow: U32, +acc: +List<U32>) -> +List<U32>:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match x:
        case Nil{}:
          acc
        case +h <> +t:
          match y:
            case Nil{}:
              +lt = U32.is_lt(h, borrow)
              +d = sub_d(h, 0, borrow, lt)
              sub_be(p, t, Nil{}, sub_borrow(lt), d <> acc)
            case +h2 <> +t2:
              +lt = U32.is_lt(h, U32.add(h2, borrow))
              +d = sub_d(h, h2, borrow, lt)
              sub_be(p, t, t2, sub_borrow(lt), d <> acc)

def sub_mag(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  +fuel = Nat.add(bytes_len(a), bytes_len(b))
  Bytes.reverse(sub_be(Nat.add(fuel, 1n), a, b, 0, Nil{}))

# encode a magnitude (LE, guaranteed non-negative bytes) with a sign
def flip_last_high.go(+rev: +List<U32>) -> +List<U32>:
  match rev:
    case Nil{}:
      Nil{}
    case +h <> t:
      Bytes.reverse(U32.or(h, 128) <> t)

def flip_last_high(+mag: +List<U32>) -> +List<U32>:
  flip_last_high.go(Bytes.reverse(mag))

def encode_with_pad(+mag: +List<U32>, negative: Bool) -> +List<U32>:
  match negative:
    case True{}:
      List.append(&2, U32, mag, [128])
    case False{}:
      List.append(&2, U32, mag, [0])

def encode_mag.done(+mag: +List<U32>, sign_bit: Bool, negative: Bool) -> +List<U32>:
  match sign_bit:
    case True{}:
      encode_with_pad(mag, negative)
    case False{}:
      match negative:
        case True{}:
          flip_last_high(mag)
        case False{}:
          mag

def encode_mag.go(+mag: +List<U32>, negative: Bool) -> +List<U32>:
  encode_mag.done(mag, high_bit(last_byte(mag)), negative)

# A zero magnitude encodes canonically as [] regardless of the sign flag;
# negative zero is accepted on the decode side (falsy, compares equal to
# zero) but is never produced here. This matches end-to-end ts-stack
# behavior (fromSm([0x80]) -> 0 -> toScriptNum() == []).
def encode_mag.branch(+m: +List<U32>, negative: Bool) -> +List<U32>:
  match m:
    case Nil{}:
      Nil{}
    case _ <> _:
      encode_mag.go(m, negative)

def encode_mag(+mag: +List<U32>, negative: Bool) -> +List<U32>:
  +s = strip_le_zeros(mag)
  encode_mag.branch(s, negative)

def flip_sign.go(+rev: +List<U32>) -> +List<U32>:
  match rev:
    case Nil{}:
      Nil{}
    case +h <> t:
      Bytes.reverse(U32.xor(h, 128) <> t)

def flip_sign(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case _ <> _:
      flip_sign.go(Bytes.reverse(bs))

def add_bytes.cross_neg_a.go(+mag_a: +List<U32>, +mag_b: +List<U32>, cmp: Cmp) -> +List<U32>:
  match cmp:
    case EQ{}:
      Nil{}
    case LT{}:
      # |a| < |b| and b is positive: result is positive (|b| - |a|)
      encode_mag(sub_mag(mag_b, mag_a), False{})
    case GT{}:
      # |a| > |b| and a is negative: result is negative (|a| - |b|)
      encode_mag(sub_mag(mag_a, mag_b), True{})

def add_bytes.cross_neg_a(+mag_a: +List<U32>, +mag_b: +List<U32>) -> +List<U32>:
  add_bytes.cross_neg_a.go(mag_a, mag_b, compare_mag(mag_a, mag_b))

def add_bytes.cross_pos_a.go(+mag_a: +List<U32>, +mag_b: +List<U32>, cmp: Cmp) -> +List<U32>:
  match cmp:
    case EQ{}:
      Nil{}
    case LT{}:
      # a < |b| and b is negative: result is negative (|b| - a)
      encode_mag(sub_mag(mag_b, mag_a), True{})
    case GT{}:
      # a > |b| and a is positive: result is positive (a - |b|)
      encode_mag(sub_mag(mag_a, mag_b), False{})

def add_bytes.cross_pos_a(+mag_a: +List<U32>, +mag_b: +List<U32>) -> +List<U32>:
  add_bytes.cross_pos_a.go(mag_a, mag_b, compare_mag(mag_a, mag_b))

def add_bytes.go(+mag_a: +List<U32>, +mag_b: +List<U32>, a_neg: Bool, b_neg: Bool) -> +List<U32>:
  match a_neg:
    case True{}:
      match b_neg:
        case True{}:
          encode_mag(add_mag(mag_a, mag_b), True{})
        case False{}:
          add_bytes.cross_neg_a(mag_a, mag_b)
    case False{}:
      match b_neg:
        case True{}:
          add_bytes.cross_pos_a(mag_a, mag_b)
        case False{}:
          encode_mag(add_mag(mag_a, mag_b), False{})

def add_bytes(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  +mag_a = magnitude.extract(a)
  +mag_b = magnitude.extract(b)
  add_bytes.go(mag_a, mag_b, is_negative(a), is_negative(b))

def sub_bytes(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  add_bytes(a, flip_sign(b))

# strict decode with caller-supplied limits (never decodes to Nat)
def decode.parse_minimal.finish(+bs: +List<U32>, minimal: Bool) -> Result<&2, &2, NumError, +List<U32>>:
  match minimal:
    case True{}:
      Done{bs}
    case False{}:
      Fail{NonMinimal{}}

def decode.parse_minimal(+bs: +List<U32>) -> Result<&2, &2, NumError, +List<U32>>:
  decode.parse_minimal.finish(bs, is_minimal(bs))

def decode.minimize(+bs: +List<U32>, require_minimal: Bool) -> Result<&2, &2, NumError, +List<U32>>:
  match require_minimal:
    case True{}:
      decode.parse_minimal(bs)
    case False{}:
      Done{bs}

def decode.limit(+bs: +List<U32>, require_minimal: Bool, max_bytes: U32, too_big: Bool) -> Result<&2, &2, NumError, +List<U32>>:
  match too_big:
    case True{}:   # len > max_bytes
      Fail{TooBig{}}
    case False{}:
      decode.minimize(bs, require_minimal)

def decode(+bs: +List<U32>, require_minimal: Bool, +max_bytes: U32) -> Result<&2, &2, NumError, +List<U32>>:
  decode.limit(bs, require_minimal, max_bytes, U32.is_lt(max_bytes, U32.from_nat(bytes_len(bs))))

# Post-Genesis numeric span limits from the Script validation profiles.
def era_max_bytes(chronicle: Bool) -> U32:
  match chronicle:
    case True{}:
      32000000
    case False{}:
      750000

def encode_u32(+value: U32) -> +List<U32>:
  encode_mag([U32.and(value, 255), U32.and(U32.shrn(value, 8n), 255), U32.and(U32.shrn(value, 16n), 255), U32.shrn(value, 24n)], False{})

def is_strictly_negative(+bs: +List<U32>) -> Bool:
  bool_and(is_negative(bs), bool_from_bytes(bs))

# The caller has already bounded the magnitude to fit U32.
def bounded_mag_u32(+mag: +List<U32>) -> U32:
  match mag:
    case Nil{}:
      0
    case h <> t:
      U32.add(h, U32.shln(bounded_mag_u32(t), 8n))
