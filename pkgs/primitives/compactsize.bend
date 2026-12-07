import Base
import ./bytes.bend as Bytes
import ./cursor.bend as Cursor
import ./u64.bend as U64
import ./validated.bend as Validated

# ==============================================================================
# CompactSize (bsv-plan-compactsize)
#
# Strict, full-width VarInt encoding per BRC-12 / readVarIntNumStrict.ts:
#   < 0xfd          : 1 byte
#   0xfd            : + 2 bytes LE, canonical iff value >= 253
#   0xfe            : + 4 bytes LE, canonical iff value > 0xffff
#   0xff            : + 8 bytes LE, canonical iff value > 0xffffffff
# Non-minimal encodings are rejected; the remainder is always returned; all
# value comparisons are in the U64 domain (no unary Nat anywhere). The legacy
# varint.bend module and its laws stay untouched until callers migrate.
# Wire reference: ReferenceRepos/BRCs/transactions/0012.md.
# ==============================================================================

type CompactError is Data:
  Truncated{}
  NonMinimal{}
  ResourceLimit{}

type CompactOut is Data:
  CompactOut{value: U64.U64, rest: Cursor.Cursor}

# --------------------------------------------------------------------------
# Encode (u64 limbs, LE wire order); callees first
# --------------------------------------------------------------------------

def encode_gt4294967295(c: Cmp, +x: U64.U64) -> +List<U32>:
  match c:
    case GT{}:
      # >= 2^32: 0xff + 8 LE bytes
      List.append(&2, U32, [255], U64.to_le_bytes(x))
    case _:
      # 65536..4294967295: 0xfe + 4 LE bytes
      match x:
        case U64.U64{+lo, hi}:
          [254, (lo % 256 : U32), ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)]

def encode_gt65535(c: Cmp, +x: U64.U64) -> +List<U32>:
  match c:
    case GT{}:
      encode_gt4294967295(U64.cmp_u64(x, U64.U64{4294967295, 0}), x)
    case _:
      # 253..65535: 0xfd + 2 LE bytes
      match x:
        case U64.U64{+lo, hi}:
          [253, (lo % 256 : U32), ((lo / 256) % 256 : U32)]

def encode_gt252(c: Cmp, +x: U64.U64) -> +List<U32>:
  match c:
    case GT{}:
      encode_gt65535(U64.cmp_u64(x, U64.U64{65535, 0}), x)
    case _:
      # value <= 252: single byte
      match x:
        case U64.U64{lo, hi}:
          [lo]

def encode(+x: U64.U64) -> +List<U32>:
  encode_gt252(U64.cmp_u64(x, U64.U64{252, 0}), x)

# --------------------------------------------------------------------------
# Decode: comparisons in the U64 domain; callees first
# --------------------------------------------------------------------------

def read_rest_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, CompactError, Cursor.CursorExact>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      Done{rec}

def read_rest_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, CompactError, Cursor.CursorExact>:
  read_rest_exact_go(Cursor.read_exact(n, n, c))

# --- 16-bit form

def decode_u16_canon(c: Cmp, lo16: U32, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match c:
    case LT{}:
      Fail{NonMinimal{}}
    case _:
      Done{CompactOut{U64.U64{lo16, 0}, rest}}

def decode_u16_checked(ok: Bool, bytes2: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match ok:
    case True{}:
      match bytes2:
        case [b1, b2]:
          +value = (b1 + b2 * 256 : U32)
          decode_u16_canon(U32.cmp(value, 253), value, rest)
        case _:
          Fail{Truncated{}}
    case False{}:
      Fail{Truncated{}}

def decode_u16_bytes(+bytes2: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match bytes2:
    case [+b0, +b1]:
      decode_u16_checked(Validated.bytes_ok([b0, b1]), [b0, b1], rest)
    case _:
      Fail{Truncated{}}

def read16_go(r: Result<&2, &2, CompactError, Cursor.CursorExact>) -> Result<&2, &2, CompactError, CompactOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes2, rest2}:
          decode_u16_bytes(bytes2, rest2)

def read16(rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  read16_go(read_rest_exact(2, rest))

# --- 32-bit form

def decode_u32_canon(c: Cmp, w: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match c:
    case GT{}:
      Done{CompactOut{w, rest}}
    case _:
      Fail{NonMinimal{}}

def make_u64_lo(b0: U32, b1: U32, b2: U32, b3: U32) -> U64.U64:
  U64.U64{(b0 + b1 * 256 + b2 * 65536 + b3 * 16777216 : U32), (0 : U32)}

def read32_compose_checked(ok: Bool, bytes4: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match ok:
    case True{}:
      match bytes4:
        case [b0, b1, b2, b3]:
          +value = make_u64_lo(b0, b1, b2, b3)
          decode_u32_canon(U64.cmp_u64(value, U64.U64{65535, 0}), value, rest)
        case _:
          Fail{Truncated{}}
    case False{}:
      Fail{Truncated{}}

def read32_compose(+bytes4: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match bytes4:
    case [+b0, +b1, +b2, +b3]:
      read32_compose_checked(Validated.bytes_ok([b0, b1, b2, b3]), [b0, b1, b2, b3], rest)
    case _:
      Fail{Truncated{}}

def read32_go(r: Result<&2, &2, CompactError, Cursor.CursorExact>) -> Result<&2, &2, CompactError, CompactOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes2, rest2}:
          read32_compose(bytes2, rest2)

def read32(rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  read32_go(read_rest_exact(4, rest))

# --- 64-bit form

def decode_u64_canon(c: Cmp, w: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match c:
    case GT{}:
      Done{CompactOut{w, rest}}
    case _:
      Fail{NonMinimal{}}

def read64_maybe(m: Maybe<U64.U64>, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match m:
    case Some{+w}:
      decode_u64_canon(U64.cmp_u64(w, U64.U64{4294967295, 0}), w, rest)
    case None{}:
      Fail{Truncated{}}

def read64_compose(+bytes2: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  read64_maybe(U64.from_le_bytes(bytes2), rest)

def read64_go(r: Result<&2, &2, CompactError, Cursor.CursorExact>) -> Result<&2, &2, CompactError, CompactOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes2, rest2}:
          read64_compose(bytes2, rest2)

def read64(rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  read64_go(read_rest_exact(8, rest))

# --- dispatch

def decode_last_tag(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match ok:
    case True{}:
      read64(rest)
    case False{}:
      # CompactError keeps the existing unreadable-field result.
      Fail{Truncated{}}

def decode_254(c: Cmp, v: U32, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match c:
    case EQ{}:
      read32(rest)
    case _:
      decode_last_tag(U32.is_eq(v, 255), rest)

def decode_small(c: Cmp, +v: U32, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match c:
    case LT{}:
      Done{CompactOut{U64.U64{v, 0}, rest}}
    case EQ{}:
      read16(rest)
    case GT{}:
      decode_254(U32.cmp(v, 254), v, rest)

def decode_first_byte(+v: U32, rest: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  decode_small(U32.cmp(v, 253), v, rest)

def decode_first(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, CompactError, CompactOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{v, rest}:
          decode_first_byte(v, rest)
    case Fail{_}:
      Fail{Truncated{}}

def decode(c: Cursor.Cursor) -> Result<&2, &2, CompactError, CompactOut>:
  match c:
    case Cursor.Cursor{bytes}:
      match bytes:
        case Nil{}:
          Fail{Truncated{}}
        case tag <> rest:
          decode_first_byte(tag, Cursor.Cursor{rest})

# --------------------------------------------------------------------------
# Count conversion: refuse unavailable counts explicitly
# --------------------------------------------------------------------------

def to_count_go(c: Cmp, x: U64.U64) -> Result<&2, &2, CompactError, U32>:
  match c:
    case GT{}:
      Fail{ResourceLimit{}}
    case _:
      match x:
        case U64.U64{lo, hi}:
          Done{lo}

def to_count(+x: U64.U64, +limit: U32) -> Result<&2, &2, CompactError, U32>:
  to_count_go(U64.cmp_u64(x, U64.U64{limit, 0}), x)
