import Base
import ./bytes.bend as Bytes
import ./validated.bend as Validated
import ./u64.bend as U64

# ==============================================================================
# Cursor: bounded remainder-based binary parsing (bsv-plan-cursor)
#
# Every read returns the exact unused suffix. Declared wire lengths are
# compared against the caller's work limit and the available bytes BEFORE
# anything is allocated; nothing is compared or computed by converting a
# wire-declared magnitude to Nat (a u32 declared as 0xFFFFFFFF must cost a
# bounded, tiny check — never a 4-GB walk). Prefix material reverse
# accumulates. new_cursor() validates the whole input. Reads also validate
# the consumed bytes so a directly constructed Cursor cannot bypass the check.
# Reference patterns: tx_bytes.bend; TS: readVarIntNumStrict.ts.
# ==============================================================================

type Cursor is Data:
  Cursor{bytes: +List<U32>}

type ParseError is Data:
  UnexpectedEof{}
  BadByte{}
  # Caller work limit refused the declared length: a resource outcome,
  # NOT a malformed encoding.
  ResourceLimit{}

# Result payloads for the reads (one record per shape; U32 payloads ride in
# a Data record because plain pairs are Type-kinded, not Data-kinded).
type CursorExact is Data:
  CursorExact{bytes: +List<U32>, rest: Cursor}

type CursorU32 is Data:
  CursorU32{value: U32, rest: Cursor}

type CursorU64 is Data:
  CursorU64{value: U64.U64, rest: Cursor}

# --------------------------------------------------------------------------
# Boundary: validate the byte domain once
# --------------------------------------------------------------------------

def new_cursor_go(+xs: +List<U32>, ok: Bool) -> Maybe<Cursor>:
  match ok:
    case True{}:
      Some{Cursor{xs}}
    case False{}:
      None{}

def new_cursor(+xs: +List<U32>) -> Maybe<Cursor>:
  new_cursor_go(xs, Validated.bytes_ok(xs))

def remaining(c: Cursor) -> Nat:
  match c:
    case Cursor{+bytes}:
      List.length(&2, U32, bytes)

# --------------------------------------------------------------------------
# Shape helpers (structural; xs is the shrinking parameter)
# --------------------------------------------------------------------------

def fits_go(+xs: +List<U32>, +n: U32, is_zero: Bool) -> Bool:
  match xs:
    case Nil{}:
      is_zero
    case _ <> t:
      match is_zero:
        case True{}:
          True{}
        case False{}:
          fits_go(t, (n - 1 : U32), U32.is_eq(((n - 1) : U32), 0))

def fits(+xs: +List<U32>, +n: U32) -> Bool:
  fits_go(xs, n, U32.is_eq(n, 0))

# Reverse-accumulate the first n bytes; returns (prefix_in_order, rest).
# The remainder-carrying parameter comes first (it is the shrinking one).
def split_go(+rest: +List<U32>, is_done: Bool, +rev: +List<U32>, +n: U32) -> (+List<U32> & +List<U32>):
  match rest:
    case Nil{}:
      (Bytes.reverse(rev), Nil{})
    case h <> t:
      match is_done:
        case True{}:
          (Bytes.reverse(rev), h <> t)
        case False{}:
          split_go(t, U32.is_eq(((n - 1) : U32), 0), List.append(&2, U32, [h], rev), (n - 1 : U32))

def split_take(+n: U32, +xs: +List<U32>) -> (+List<U32> & +List<U32>):
  split_go(xs, U32.is_eq(n, 0), Nil{}, n)

# --------------------------------------------------------------------------
# read_byte: exact 1-byte read
# --------------------------------------------------------------------------

def read_byte_checked(ok: Bool, h: U32, t: +List<U32>) -> Result<&2, &2, ParseError, CursorU32>:
  match ok:
    case True{}:
      Done{CursorU32{h, Cursor{t}}}
    case False{}:
      Fail{BadByte{}}

def read_byte_go(+bytes: +List<U32>) -> Result<&2, &2, ParseError, CursorU32>:
  match bytes:
    case Nil{}:
      Fail{UnexpectedEof{}}
    case +h <> t:
      read_byte_checked(U32.is_lt(h, 256), h, t)

def read_byte(c: Cursor) -> Result<&2, &2, ParseError, CursorU32>:
  match c:
    case Cursor{+bytes}:
      read_byte_go(bytes)

# --------------------------------------------------------------------------
# read_exact_with_limit: caller work limit FIRST, availability second
# --------------------------------------------------------------------------

def read_exact_emit_checked(ok: Bool, prefix: +List<U32>, rest: +List<U32>) -> Result<&2, &2, ParseError, CursorExact>:
  match ok:
    case True{}:
      Done{CursorExact{prefix, Cursor{rest}}}
    case False{}:
      Fail{BadByte{}}

def read_exact_emit(pair: (+List<U32> & +List<U32>)) -> Result<&2, &2, ParseError, CursorExact>:
  match pair:
    case (+prefix, rest):
      read_exact_emit_checked(Validated.bytes_ok(prefix), prefix, rest)

def read_exact_split(n: U32, +bytes: +List<U32>) -> Result<&2, &2, ParseError, CursorExact>:
  read_exact_emit(split_take(n, bytes))

def read_exact_fits(n: U32, +bytes: +List<U32>, ok: Bool) -> Result<&2, &2, ParseError, CursorExact>:
  match ok:
    case True{}:
      read_exact_split(n, bytes)
    case False{}:
      Fail{UnexpectedEof{}}

# Dispatch with explicit gate results for the existing proof model.
def read_exact_checked_worker(+too_big: Bool, +ok: Bool, +bytes: +List<U32>, +n: U32) -> Result<&2, &2, ParseError, CursorExact>:
  match too_big:
    case True{}:
      Fail{ResourceLimit{}}
    case False{}:
      read_exact_fits(n, bytes, ok)

# Enter the cursor and compute availability only after the resource check.
def read_exact_limit_go(too_big: Bool, +n: U32, c: Cursor) -> Result<&2, &2, ParseError, CursorExact>:
  match too_big:
    case True{}:
      Fail{ResourceLimit{}}
    case False{}:
      match c:
        case Cursor{+bytes}:
          read_exact_fits(n, bytes, fits(bytes, n))

def read_exact_with_limit(+limit: U32, +n: U32, c: Cursor) -> Result<&2, &2, ParseError, CursorExact>:
  read_exact_limit_go(U32.is_lt(limit, n), n, c)

def read_exact(limit: U32, n: U32, c: Cursor) -> Result<&2, &2, ParseError, CursorExact>:
  read_exact_with_limit(limit, n, c)

# --------------------------------------------------------------------------
# read_u32 / read_u64 (LE wire order)
# --------------------------------------------------------------------------

def read_u32_compose_checked(ok: Bool, prefix: +List<U32>, rest: +List<U32>) -> Result<&2, &2, ParseError, CursorU32>:
  match ok:
    case True{}:
      match prefix:
        case [b0, b1, b2, b3]:
          Done{CursorU32{(b0 + b1 * 256 + b2 * 65536 + b3 * 16777216 : U32), Cursor{rest}}}
        case _:
          Fail{UnexpectedEof{}}
    case False{}:
      Fail{BadByte{}}

def read_u32_compose(+prefix: +List<U32>, rest: +List<U32>) -> Result<&2, &2, ParseError, CursorU32>:
  read_u32_compose_checked(Validated.bytes_ok(prefix), prefix, rest)

def read_u32_emit(pair: (+List<U32> & +List<U32>)) -> Result<&2, &2, ParseError, CursorU32>:
  match pair:
    case (prefix, rest):
      read_u32_compose(prefix, rest)

def read_u32_split(+bytes: +List<U32>) -> Result<&2, &2, ParseError, CursorU32>:
  read_u32_emit(split_take(4, bytes))

def read_u32_go(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, ParseError, CursorU32>:
  match ok:
    case True{}:
      read_u32_split(bytes)
    case False{}:
      Fail{UnexpectedEof{}}

def read_u32_le(c: Cursor) -> Result<&2, &2, ParseError, CursorU32>:
  match c:
    case Cursor{+bytes}:
      read_u32_go(fits(bytes, 4), bytes)

def read_u64_maybe(m: Maybe<U64.U64>, +rest: +List<U32>) -> Result<&2, &2, ParseError, CursorU64>:
  match m:
    case Some{v}:
      Done{CursorU64{v, Cursor{rest}}}
    case None{}:
      # The caller has already checked the width before splitting.
      Fail{BadByte{}}

def read_u64_compose(+prefix: +List<U32>, +rest: +List<U32>) -> Result<&2, &2, ParseError, CursorU64>:
  read_u64_maybe(U64.from_le_bytes(prefix), rest)

def read_u64_emit(pair: (+List<U32> & +List<U32>)) -> Result<&2, &2, ParseError, CursorU64>:
  match pair:
    case (prefix, rest):
      read_u64_compose(prefix, rest)

def read_u64_split(+bytes: +List<U32>) -> Result<&2, &2, ParseError, CursorU64>:
  read_u64_emit(split_take(8, bytes))

def read_u64_go(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, ParseError, CursorU64>:
  match ok:
    case True{}:
      read_u64_split(bytes)
    case False{}:
      Fail{UnexpectedEof{}}

def read_u64_le(c: Cursor) -> Result<&2, &2, ParseError, CursorU64>:
  match c:
    case Cursor{+bytes}:
      read_u64_go(fits(bytes, 8), bytes)
