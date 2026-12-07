import Base
import ./number.bend as Num

# ==============================================================================
# Bitcoin Script splice, equality and bitwise opcode families (bsv-plan-script-bytes)
#
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
#     (OP_CAT, OP_SPLIT, OP_SIZE, OP_NUM2BIN, OP_BIN2NUM, OP_EQUAL,
#      OP_EQUALVERIFY, OP_INVERT, OP_AND/OP_OR/OP_XOR, OP_LSHIFT/OP_RSHIFT,
#      minimallyEncode, #readScriptNumber)
#   ReferenceRepos/ts-stack/packages/sdk/src/script/OP.ts
#   ReferenceRepos/BRCs/scripts/0106.md (BRC-106; every opcode below is
#     live in both the Legacy and the Chronicle columns)
#
# Semantics of the implemented ops (Spend.ts is the pinned reference):
#   * OP_CAT (0x7e): buf1 <> buf2 (deeper item, then top). The caller
#     supplies the size policy as an explicit +max_push parameter; a
#     result longer than the policy fails closed (Fail{PushTooBig{}})
#     BEFORE any bytes are appended — never after the allocation.
#   * OP_SPLIT (0x7f): pops the position (top) and the buffer (second);
#     pushes (left := buf[..n], right := buf[n..]). Bounds are byte-domain
#     (bounds are checked before conversion to Nat): negative amount, amount >
#     INT32_MAX, or amount > byte length -> Fail{SplitOutOfRange{}}.
#   * OP_SIZE (0x82): pushes the minimal sign-magnitude script number of
#     the item's BYTE LENGTH; does not pop (the caller owns the stack
#     semantics; op_size consumes the item).
#   * OP_NUM2BIN (0x80): pops the target size (top) and the value
#     (second). Negative size -> Fail{SizeNegative{}}; size > 0x7fffffff
#     (node int32 limit, maxNodeNum2BinSize) -> Fail{SizeTooBig{}}; the
#     value's minimal script-number form is used; if it does not fit the
#     size, Fail{Overflow{}}; the zero-padded result keeps the value's
#     sign in its new most-significant byte (TS semantics: negative zero
#     minimizes to the empty encoding and carries no sign).
#   * OP_BIN2NUM (0x81): pushes the minimal normalization of the item.
#     Its checked entry point enforces the era length on the normalized result.
#   * OP_EQUAL (0x87) / OP_EQUALVERIFY (0x88): byte equality of the two
#     top items (any width). This leaf exposes Bool only; stack semantics
#     (push vs verify+pop) belong to the control layer.
#   * OP_INVERT (0x83): per-byte one's complement (~b & 0xff).
#   * OP_AND (0x84) / OP_OR (0x85) / OP_XOR (0x86): operands must be the
#     same width -> Fail{UnequalSizes{}}; bytewise.
#   * OP_LSHIFT (0x98) / OP_RSHIFT (0x99): pop the shift amount (top, a
#     script number; negative -> Fail{ShiftNegative{}}) and the buffer
#     (second). The buffer is read as a BIG-ENDIAN number of exactly its
#     own width; a shift amount >= len*8 yields the zero buffer of that
#     width; LSHIFT sheds overflow MSBs by construction (fixed width);
#     the count is bounded by buffer width before conversion. Whole bytes
#     are shifted separately, leaving at most seven single-bit passes.
#
# Result taxonomy: structural/policy faults are Fail{ByteOpError{...}};
# every op is total and deterministic; no silent success on a policy hit.
# ==============================================================================

type ByteOpError is Data:
  UnequalSizes{}
  SplitOutOfRange{}
  SizeNegative{}
  SizeTooBig{}
  Overflow{}
  ShiftNegative{}
  PushTooBig{}
  AllocationLimit{}
  BadNumber{what: Num.NumError}

type SignMag is Data:
  SignMag{negative: Bool, mag: +List<U32>}

type KeepLen is Data:
  KeepLen{n: Nat, bs: +List<U32>}

type SplitPair is Data:
  SplitPair{left: +List<U32>, right: +List<U32>}

def u32_high_bit_eq(+b: U32) -> Bool:
  U32.is_eq(U32.and(b, 128), 128)

def u32_shift_left_one(+b: U32) -> U32:
  U32.and(U32.mul(b, 2), 254)

def append_all(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match a:
    case Nil{}:
      b
    case Con{h, t}:
      h <> append_all(t, b)

type RawSign is Data:
  RawSign{sign: Bool, bs: +List<U32>}

def raw_sign.go(+h: U32, tail: RawSign) -> RawSign:
  match tail:
    case RawSign{sign, bytes}:
      match bytes:
        case Nil{}:
          RawSign{u32_high_bit_eq(h), [h]}
        case _ <> _:
          RawSign{sign, h <> bytes}

def raw_sign(+bs: +List<U32>) -> RawSign:
  match bs:
    case Nil{}:
      RawSign{False{}, Nil{}}
    case Con{h, t}:
      raw_sign.go(h, raw_sign(t))

# Linear scans shared across ops (each walks once and re-emits the list)
# --------------------------------------------------------------------------

def keep_len.acc(+h: U32, tail: KeepLen) -> KeepLen:
  match tail:
    case KeepLen{n, rest}:
      KeepLen{Nat.add(n, 1n), h <> rest}

def keep_len(+bs: +List<U32>) -> KeepLen:
  match bs:
    case Nil{}:
      KeepLen{0n, Nil{}}
    case Con{h, t}:
      keep_len.acc(h, keep_len(t))

def bytes_len(+bs: +List<U32>) -> Nat:
  List.length(&2, U32, bs)

# magnitude of a LE sign-magnitude script number with the ms byte's high
# bit removed (mirrors fromSm); the sign is returned separately
def sign_mag.ms_byte(+high: Bool, +h: U32) -> SignMag:
  match high:
    case True{}:
      SignMag{True{}, [U32.and(h, 127)]}
    case False{}:
      SignMag{False{}, [h]}

def sign_mag.go(+h: U32, tail: SignMag) -> SignMag:
  match tail:
    case SignMag{negative, mag}:
      match mag:
        case Nil{}:
          sign_mag.ms_byte(u32_high_bit_eq(h), h)
        case _ <> _:
          SignMag{negative, h <> mag}

def sign_mag(+bs: +List<U32>) -> SignMag:
  match bs:
    case Nil{}:
      SignMag{False{}, Nil{}}
    case Con{h, t}:
      sign_mag.go(h, sign_mag(t))

def take_n(n: Nat, +bs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+q:
      match bs:
        case Con{h, t}:
          h <> take_n(q, t)
        case Nil{}:
          Nil{}

def drop_n(n: Nat, +bs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      bs
    case 1n+q:
      match bs:
        case Con{h, t}:
          drop_n(q, t)
        case Nil{}:
          Nil{}

def zeros(+n: Nat) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+q:
      0 <> zeros(q)

# LE minimal bytes of a Nat (used for OP_SIZE)
def le_u32_minimal(+n: Nat) -> +List<U32>:
  Num.encode_u32(U32.from_nat(n))

def set_sign_if.neg.last.go(+high: Bool, +h: U32) -> +List<U32>:
  match high:
    case True{}:
      [h, 128]
    case False{}:
      [U32.add(h, 128)]

def set_sign_if.neg.last(+h: U32) -> +List<U32>:
  set_sign_if.neg.last.go(u32_high_bit_eq(h), h)

def set_sign_if.neg(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      match t:
        case Nil{}:
          set_sign_if.neg.last(h)
        case _ <> t2:
          h <> set_sign_if.neg(t)

def set_sign_if.pos.last.go(+high: Bool, +h: U32) -> +List<U32>:
  match high:
    case True{}:
      [h, 0]
    case False{}:
      [h]

def set_sign_if.pos.last(+h: U32) -> +List<U32>:
  set_sign_if.pos.last.go(u32_high_bit_eq(h), h)

def set_sign_if.pos(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      match t:
        case Nil{}:
          set_sign_if.pos.last(h)
        case _ <> t2:
          h <> set_sign_if.pos(t)

def set_sign_if(+bs: +List<U32>, +sign: Bool) -> +List<U32>:
  match sign:
    case True{}:
      set_sign_if.neg(bs)
    case False{}:
      set_sign_if.pos(bs)

def minimize.go(snd: SignMag) -> +List<U32>:
  match snd:
    case SignMag{negative, mag}:
      set_sign_if(Num.strip_le_zeros(mag), negative)

def minimize(+bs: +List<U32>) -> +List<U32>:
  minimize.go(sign_mag(bs))

# ==============================================================================
# opcode family implementations
# ==============================================================================

def op_cat.cap(+over: Bool, +a2: +List<U32>, +b2: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match over:
    case True{}:
      Fail{PushTooBig{}}
    case False{}:
      Done{append_all(a2, b2)}

def op_cat.go(+max_push: U32, ka: KeepLen, kb: KeepLen) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match ka:
    case KeepLen{la, a2}:
      match kb:
        case KeepLen{lb, b2}:
          op_cat.cap(Nat.is_gt(Nat.add(la, lb), U32.to_nat(max_push)), a2, b2)

def op_cat(+max_push: U32, +a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_cat.go(max_push, keep_len(a), keep_len(b))

def split_pair(+split: Nat, +data: +List<U32>) -> SplitPair:
  SplitPair{take_n(split, data), drop_n(split, data)}

def split_first.go(code: Cmp, +mag: +List<U32>, +data: +List<U32>) -> Result<&2, &2, ByteOpError, SplitPair>:
  match code:
    case GT{}:
      Fail{SplitOutOfRange{}}
    case _:
      Done{split_pair(U32.to_nat(Num.bounded_mag_u32(Num.strip_le_zeros(mag))), data)}

def split_limit(code: Cmp, cap: U32, +mag: +List<U32>, +data: +List<U32>) -> Result<&2, &2, ByteOpError, SplitPair>:
  match code:
    case GT{}:
      Fail{SplitOutOfRange{}}
    case _:
      split_first.go(Num.compare_mag(mag, Num.magnitude.extract(Num.encode_u32(cap))), mag, data)

def split_first(negative: Bool, +mag: +List<U32>, +data: +List<U32>) -> Result<&2, &2, ByteOpError, SplitPair>:
  match negative:
    case True{}:
      Fail{SplitOutOfRange{}}
    case False{}:
      +cap = U32.from_nat(bytes_len(data))
      split_limit(Num.compare_mag(mag, [255, 255, 255, 127]), cap, mag, data)

def op_split(+data: +List<U32>, +pos: +List<U32>) -> Result<&2, &2, ByteOpError, SplitPair>:
  split_first(Num.is_strictly_negative(pos), Num.magnitude.extract(pos), data)

def op_size(+item: +List<U32>) -> +List<U32>:
  le_u32_minimal(bytes_len(item))

def num2bin_finalize.neg2.go(+zero_vlen: Bool, +vmag: +List<U32>, +sn: Nat, +vlen: Nat) -> +List<U32>:
  match zero_vlen:
    case True{}:
      zeros(sn)
    case False{}:
      set_sign_if.neg(append_all(vmag, zeros(Nat.sub(sn, vlen))))

def vlen_of(+vlen0: Nat, +hi: Bool) -> Nat:
  match hi:
    case True{}:
      Nat.add(vlen0, 1n)
    case False{}:
      vlen0

def num2bin_fit.go(+vmag: +List<U32>, +sn: Nat, +vneg: Bool) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match vneg:
    case True{}:
      Done{set_sign_if.neg(vmag)}
    case False{}:
      Done{vmag}

def num2bin_fit2.gate(+big: Bool, +sn: Nat, +vlen0: Nat, +vneg: Bool, +bytes: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match big:
    case True{}:
      Fail{Overflow{}}
    case False{}:
      num2bin_fit.go(append_all(bytes, zeros(Nat.sub(sn, vlen0))), sn, vneg)

def num2bin_fit.go2(+zero_vlen: Bool, +sn: Nat, +vlen0: Nat, +vneg: Bool, +bytes: +List<U32>, +hi: Bool) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match zero_vlen:
    case True{}:
      Done{zeros(sn)}
    case False{}:
      num2bin_fit2.gate(Nat.is_gt(vlen_of(vlen0, hi), sn), sn, vlen0, vneg, bytes)

def num2bin_fit(+sn: Nat, +vlen0: Nat, +vneg: Bool, +bytes: +List<U32>, +hi: Bool) -> Result<&2, &2, ByteOpError, +List<U32>>:
  num2bin_fit.go2(Nat.is_eq(vlen0, 0n), sn, vlen0, vneg, bytes, hi)

def num2bin_after_hi(+sn: Nat, +vlen0: Nat, +vneg: Bool, rd: RawSign) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match rd:
    case RawSign{hi, bytes}:
      num2bin_fit(sn, vlen0, vneg, bytes, hi)

def num2bin_after_sign.go(m: KeepLen, +sn: Nat, +vneg: Bool) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match m:
    case KeepLen{vlen0, vmag2}:
      num2bin_after_hi(sn, vlen0, vneg, raw_sign(vmag2))

def num2bin_after_sign(+sn: Nat, snd: SignMag) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match snd:
    case SignMag{vneg, raw}:
      num2bin_after_sign.go(keep_len(Num.strip_le_zeros(raw)), sn, vneg)

def num2bin_size.budget(outside: Bool, +sn: U32, +value_bs: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match outside:
    case True{}:
      Fail{AllocationLimit{}}
    case False{}:
      num2bin_after_sign(U32.to_nat(sn), sign_mag(value_bs))

def num2bin_size.word(+sn: U32, max_output: U32, +value_bs: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  num2bin_size.budget(U32.is_lt(max_output, sn), sn, value_bs)

def num2bin_size.gate(code: Cmp, +mag: +List<U32>, max_output: U32, +value_bs: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match code:
    case GT{}:
      Fail{SizeTooBig{}}
    case _:
      num2bin_size.word(Num.bounded_mag_u32(Num.strip_le_zeros(mag)), max_output, value_bs)

def op_num2bin.sign(negative: Bool, +mag: +List<U32>, max_output: U32, +value_bs: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match negative:
    case True{}:
      Fail{SizeNegative{}}
    case False{}:
      num2bin_size.gate(Num.compare_mag(mag, [255, 255, 255, 127]), mag, max_output, value_bs)

def op_num2bin_bounded(max_output: U32, +size_bs: +List<U32>, +value_bs: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_num2bin.sign(Num.is_strictly_negative(size_bs), Num.magnitude.extract(size_bs), max_output, value_bs)

# The local engine caps a single newly allocated padding result at 1 MiB.
def op_num2bin(+size_bs: +List<U32>, +value_bs: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_num2bin_bounded(1048576, size_bs, value_bs)

def op_bin2num(+bs: +List<U32>) -> +List<U32>:
  minimize(bs)

def op_bin2num_checked.go(r: Result<&2, &2, Num.NumError, +List<U32>>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match r:
    case Done{value}:
      Done{value}
    case Fail{e}:
      Fail{BadNumber{e}}

def op_bin2num_checked(+bs: +List<U32>, max_bytes: U32) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_bin2num_checked.go(Num.decode(op_bin2num(bs), False{}, max_bytes))

def splice_split.cap(code: Cmp, +data: +List<U32>, +pos: +List<U32>) -> Result<&2, &2, ByteOpError, SplitPair>:
  match code:
    case GT{}:
      op_split(data, [255, 255, 255, 127])
    case _:
      op_split(data, pos)

def splice_split.gate(invalid: Bool, +data: +List<U32>, +pos: +List<U32>, +mag: +List<U32>) -> Result<&2, &2, ByteOpError, SplitPair>:
  match invalid:
    case True{}:
      Fail{SplitOutOfRange{}}
    case False{}:
      splice_split.cap(Num.compare_mag(mag, [255, 255, 255, 127]), data, pos)

def splice_mag_overflow(code: Cmp) -> Bool:
  match code:
    case GT{}:
      True{}
    case _:
      False{}

def splice_split(+data: +List<U32>, +pos: +List<U32>) -> Result<&2, &2, ByteOpError, SplitPair>:
  +mag = Num.magnitude.extract(pos)
  +invalid = (Nat.is_gt(bytes_len(pos), 9n) || Num.is_strictly_negative(pos) || splice_mag_overflow(Num.compare_mag(mag, [255, 255, 255, 255, 255, 255, 255, 127])))
  splice_split.gate(invalid, data, pos, mag)

def op_left.go(r: Result<&2, &2, ByteOpError, SplitPair>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match r:
    case Done{SplitPair{left, right}}:
      Done{left}
    case Fail{e}:
      Fail{e}

def op_left(+data: +List<U32>, +pos: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_left.go(splice_split(data, pos))

def op_right.go(r: Result<&2, &2, ByteOpError, SplitPair>, +data: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match r:
    case Done{SplitPair{left, right}}:
      Done{drop_n(bytes_len(right), data)}
    case Fail{e}:
      Fail{e}

def op_right(+data: +List<U32>, +pos: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_right.go(splice_split(data, pos), data)

def op_substr.go(r: Result<&2, &2, ByteOpError, SplitPair>, +size: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match r:
    case Done{SplitPair{left, Nil{}}}:
      Fail{SplitOutOfRange{}}
    case Done{SplitPair{left, rest}}:
      op_left(rest, size)
    case Fail{e}:
      Fail{e}

def op_substr(+data: +List<U32>, +pos: +List<U32>, +size: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_substr.go(splice_split(data, pos), size)

def op_equal(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case Nil{} _ <> _:
      False{}
    case _ <> _ Nil{}:
      False{}
    case Con{x, xr} Con{y, yr}:
      U32.is_eq(x, y) && op_equal(xr, yr)

def bop_invert(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      U32.xor(h, 255) <> bop_invert(t)

def bop_and(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match a b:
    case Nil{} Nil{}:
      Nil{}
    case Con{x, xr} Con{y, yr}:
      U32.and(x, y) <> bop_and(xr, yr)
    case _ _:
      Nil{}

def bop_or(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match a b:
    case Nil{} Nil{}:
      Nil{}
    case Con{x, xr} Con{y, yr}:
      U32.or(x, y) <> bop_or(xr, yr)
    case _ _:
      Nil{}

def bop_xor(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match a b:
    case Nil{} Nil{}:
      Nil{}
    case Con{x, xr} Con{y, yr}:
      U32.xor(x, y) <> bop_xor(xr, yr)
    case _ _:
      Nil{}

def op_invert(+bs: +List<U32>) -> +List<U32>:
  bop_invert(bs)

def and_ok(+b: Bool, +a2: +List<U32>, +b2: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match b:
    case True{}:
      Done{bop_and(a2, b2)}
    case False{}:
      Fail{UnequalSizes{}}

def op_and.go(ka: KeepLen, kb: KeepLen) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match ka:
    case KeepLen{la, a2}:
      match kb:
        case KeepLen{lb, b2}:
          and_ok(Nat.is_eq(la, lb), a2, b2)

def or_ok(+b: Bool, +a2: +List<U32>, +b2: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match b:
    case True{}:
      Done{bop_or(a2, b2)}
    case False{}:
      Fail{UnequalSizes{}}

def op_or.go(ka: KeepLen, kb: KeepLen) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match ka:
    case KeepLen{la, a2}:
      match kb:
        case KeepLen{lb, b2}:
          or_ok(Nat.is_eq(la, lb), a2, b2)

def xor_ok(+b: Bool, +a2: +List<U32>, +b2: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match b:
    case True{}:
      Done{bop_xor(a2, b2)}
    case False{}:
      Fail{UnequalSizes{}}

def op_xor.go(ka: KeepLen, kb: KeepLen) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match ka:
    case KeepLen{la, a2}:
      match kb:
        case KeepLen{lb, b2}:
          xor_ok(Nat.is_eq(la, lb), a2, b2)

def op_and(+a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_and.go(keep_len(a), keep_len(b))

def op_or(+a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_or.go(keep_len(a), keep_len(b))

def op_xor(+a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  op_xor.go(keep_len(a), keep_len(b))

# --------------------------------------------------------------------------
# shifts (BE interpretation, fixed width, byte domain, no giant ints)
# --------------------------------------------------------------------------

def lshift1.pair(+t: +List<U32>, +h: U32) -> +List<U32>:
  match t:
    case Nil{}:
      [u32_shift_left_one(h)]
    case Con{next, t2}:
      append_all([U32.or(u32_shift_left_one(h), U32.and(U32.shrn(next, 7n), 1))], lshift1.pair(t2, next))

def lshift1(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      lshift1.pair(t, h)

def lshift_bits(n: Nat, +bs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      bs
    case 1n+q:
      lshift_bits(q, lshift1(bs))

def rshift1.carry(+bs: +List<U32>, +carry: U32) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      append_all([U32.or(U32.shrn(h, 1n), U32.and(carry, 128))], rshift1.carry(t, U32.and(U32.mul(h, 128), 128)))

def rshift1(+bs: +List<U32>) -> +List<U32>:
  rshift1.carry(bs, 0)

def rshift_bits(n: Nat, +bs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      bs
    case 1n+q:
      rshift_bits(q, rshift1(bs))

def shift_width(+whole: Nat, bits: Nat, +buf: +List<U32>, left: Bool) -> +List<U32>:
  match left:
    case True{}:
      lshift_bits(bits, append_all(drop_n(whole, buf), zeros(whole)))
    case False{}:
      rshift_bits(bits, append_all(zeros(whole), take_n(Nat.sub(bytes_len(buf), whole), buf)))

def shift_magnitude(+mag: +List<U32>, +buf: +List<U32>, left: Bool) -> +List<U32>:
  match mag:
    case Nil{}:
      buf
    case h <> t:
      +whole = U32.or(U32.shln(Num.bounded_mag_u32(t), 5n), U32.shrn(h, 3n))
      shift_width(U32.to_nat(whole), U32.to_nat(U32.and(h, 7)), buf, left)

# Width is compared in the byte domain before converting the shift count.
def shift_first.go(cmp: Cmp, +mag: +List<U32>, +buf: +List<U32>, +blen: Nat, left: Bool) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match cmp:
    case LT{}:
      Done{shift_magnitude(Num.strip_le_zeros(mag), buf, left)}
    case _:
      Done{zeros(blen)}

def shift_first.width(+mag: +List<U32>, +buf: +List<U32>, +blen: Nat, left: Bool) -> Result<&2, &2, ByteOpError, +List<U32>>:
  +width = U32.from_nat(blen)
  # Byte count and the carry of its multiplication by eight form a 35-bit cap.
  +low = Num.encode_u32(U32.shln(width, 3n))
  +cap = Num.add_mag(Num.magnitude.extract(low), [0, 0, 0, 0, U32.shrn(width, 29n)])
  shift_first.go(Num.compare_mag(mag, cap), mag, buf, blen, left)

def shift_first(negative: Bool, +mag: +List<U32>, +buf: +List<U32>, left: Bool) -> Result<&2, &2, ByteOpError, +List<U32>>:
  match negative:
    case True{}:
      Fail{ShiftNegative{}}
    case False{}:
      shift_first.width(mag, buf, bytes_len(buf), left)

def op_lshift(+amount: +List<U32>, +buf: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  shift_first(Num.is_strictly_negative(amount), Num.magnitude.extract(amount), buf, True{})

def op_rshift(+amount: +List<U32>, +buf: +List<U32>) -> Result<&2, &2, ByteOpError, +List<U32>>:
  shift_first(Num.is_strictly_negative(amount), Num.magnitude.extract(amount), buf, False{})
