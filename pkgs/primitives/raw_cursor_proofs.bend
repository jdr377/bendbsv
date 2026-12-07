import Base
import ./cursor.bend as Cursor
import ./validated.bend as Validated

def kept_bytes(result: Maybe<Cursor.Cursor>, +fallback: +List<U32>) -> +List<U32>:
  match result:
    case Some{Cursor.Cursor{bytes}}:
      bytes
    case None{}:
      fallback

def success_valid(result: Maybe<Cursor.Cursor>, ok: Bool) -> Bool:
  match result:
    case Some{_}:
      ok
    case None{}:
      True{}

# Supports RD-01 and RD-03. The four byte weights fit in U32 on the
# checked byte domain, with the original wire suffix left untouched.
def le32_spec_checked(ok: Bool, value: U32, rest: +List<U32>) -> Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>:
  match ok:
    case True{}:
      Done{Cursor.CursorU32{value, Cursor.Cursor{rest}}}
    case False{}:
      Fail{Cursor.BadByte{}}

def le32_spec_cases(
  -P: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32> -> Type,
  ok: Bool, +value: U32, +rest: +List<U32>,
  accepted: P(Done{Cursor.CursorU32{value, Cursor.Cursor{rest}}}),
  rejected: P(Fail{Cursor.BadByte{}})) -> P(le32_spec_checked(ok, value, rest)):
  match ok:
    case True{}:
      accepted
    case False{}:
      rejected

def le32_compose_matches(ok: Bool, +a: U32, +b: U32, +c: U32, +d: U32, +rest: +List<U32>) ->
  {Cursor.read_u32_compose_checked(ok, [a, b, c, d], rest) ==
    le32_spec_checked(ok, (a + b * 256 + c * 65536 + d * 16777216 : U32), rest) :
    Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>}:
  match ok:
    case True{}:
      {==}
    case False{}:
      {==}

def le32_spec(+xs: +List<U32>) -> Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>:
  match xs:
    case +a <> +b <> +c <> +d <> rest:
      le32_spec_checked(Validated.bytes_ok([a, b, c, d]), (a + b * 256 + c * 65536 + d * 16777216 : U32), rest)
    case _:
      Fail{Cursor.UnexpectedEof{}}

def prepend(+prefix: +List<U32>, pair: (+List<U32> & +List<U32>)) -> (+List<U32> & +List<U32>):
  match pair:
    case (found, rest):
      (List.append(&2, U32, prefix, found), rest)

# Supports RD-02 through RD-04 and the RP-02 resource profile.
# Forward, structural specification of the consumed prefix and remaining suffix.
def split_spec(+xs: +List<U32>, +count: U32, zero: Bool) -> (+List<U32> & +List<U32>):
  match xs zero:
    case _ True{}:
      (Nil{}, xs)
    case Nil{} False{}:
      (Nil{}, Nil{})
    case h <> t False{}:
      +next = (count - 1 : U32)
      prepend([h], split_spec(t, next, U32.is_eq(next, 0)))

def exact_spec_go(too_big: Bool, fits: Bool, pair: (+List<U32> & +List<U32>)) -> Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>:
  match too_big fits:
    case True{} _:
      Fail{Cursor.ResourceLimit{}}
    case False{} False{}:
      Fail{Cursor.UnexpectedEof{}}
    case False{} True{}:
      Cursor.read_exact_emit(pair)

def exact_spec(+xs: +List<U32>, +count: U32, limit: U32) -> Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>:
  exact_spec_go(U32.is_lt(limit, count), Cursor.fits(xs, count), split_spec(xs, count, U32.is_eq(count, 0)))
def append(+xs: +List<U32>, +ys: +List<U32>) -> +List<U32>:
  List.append(&2, U32, xs, ys)


# Validate an exact word-sized count without constructing a unary numeral.
def width_matches(+xs: +List<U32>, +count: U32, zero: Bool) -> Bool:
  match xs zero:
    case Nil{} _:
      zero
    case _ <> _ True{}:
      False{}
    case _ <> tail False{}:
      +next = (count - 1 : U32)
      width_matches(tail, next, U32.is_eq(next, 0))

def guarded_width(pair: (+List<U32> & +List<U32>), +count: U32, zero: Bool, fits: Bool) -> Bool:
  match pair fits:
    case (prefix, _) True{}:
      width_matches(prefix, count, zero)
    case _ False{}:
      True{}
