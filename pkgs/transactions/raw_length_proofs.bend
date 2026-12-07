import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/compactsize.bend as CompactSize
import ../primitives/raw_cursor_proofs.bend as RawCursorProofs
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ./raw_payload_spec.bend as RawPayloadSpec

# RP-02. The largest low word has all bits set.
def ones(n: Nat) -> Word(n):
  match n:
    case 0n:
      WNil{}
    case 1n++p:
      WCon{True{}, ones(p)}

# Comparator support for the CompactSize canonicality bridges below.
def reverse_cmp(c: Cmp) -> Cmp:
  match c:
    case LT{}: GT{}
    case EQ{}: EQ{}
    case GT{}: LT{}

def reverse_cmp_involutive(c: Cmp) -> {reverse_cmp(reverse_cmp(c)) == c : Cmp}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def cmp_fin_reverse(a: Bool, b: Bool, c: Cmp) ->
  {Word.cmp.fin(a, b, c) == reverse_cmp(Word.cmp.fin(b, a, reverse_cmp(c))) : Cmp}:
  match a b c:
    case False{} False{} LT{}: {==}
    case False{} False{} EQ{}: {==}
    case False{} False{} GT{}: {==}
    case False{} True{} LT{}: {==}
    case False{} True{} EQ{}: {==}
    case False{} True{} GT{}: {==}
    case True{} False{} LT{}: {==}
    case True{} False{} EQ{}: {==}
    case True{} False{} GT{}: {==}
    case True{} True{} LT{}: {==}
    case True{} True{} EQ{}: {==}
    case True{} True{} GT{}: {==}

def cmp_reverse(n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.cmp(n, a, b) == reverse_cmp(Word.cmp(n, b, a)) : Cmp}:
  match n:
    case 0n:
      {==}
    case 1n++p:
      match a b:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          +cmp1 = Word.cmp(p, at, bt)
          +cmp2 = Word.cmp(p, bt, at)
          +ih = cmp_reverse(p, at, bt)
          +mid = Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, bb, c),
            cmp1, reverse_cmp(cmp2), ih)
          +fin = cmp_fin_reverse(ab, bb, reverse_cmp(cmp2))
          +inv = reverse_cmp_involutive(cmp2)
          +right = Equal.cong(Cmp, Cmp, c => reverse_cmp(Word.cmp.fin(bb, ab, c)),
            reverse_cmp(reverse_cmp(cmp2)), cmp2, inv)
          Equal.trans(Cmp, Word.cmp.fin(ab, bb, cmp1),
            Word.cmp.fin(ab, bb, reverse_cmp(cmp2)),
            reverse_cmp(Word.cmp.fin(bb, ab, cmp2)), mid,
            Equal.trans(Cmp, Word.cmp.fin(ab, bb, reverse_cmp(cmp2)),
              reverse_cmp(Word.cmp.fin(bb, ab, reverse_cmp(reverse_cmp(cmp2)))),
              reverse_cmp(Word.cmp.fin(bb, ab, cmp2)), fin, right))

def tail126() -> Word(31n):
  WCon{False{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{False{}, Word.zero(23n)}}}}}}}}

def threshold_rhs(bit: Bool, c: Cmp, c2: Cmp, sym: {c2 == reverse_cmp(c) : Cmp}) ->
  {Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, bit, c2))) ==
   Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, bit, reverse_cmp(c)))) : Bool}:
  Equal.cong(Cmp, Bool,
    d => Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, bit, d))), c2, reverse_cmp(c), sym)

def threshold16.go(bit: Bool, c: Cmp, c2: Cmp, sym: {c2 == reverse_cmp(c) : Cmp}) ->
  {Cmp.is_lt(Word.cmp.fin(bit, True{}, c)) ==
   Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, bit, c2))) : Bool}:
  match bit c:
    case False{} LT{}:
      Equal.trans(Bool, Cmp.is_lt(Word.cmp.fin(False{}, True{}, LT{})),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, GT{}))),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, c2))), {==},
        Equal.sym(Bool,
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, c2))),
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, GT{}))),
          threshold_rhs(False{}, LT{}, c2, sym)))
    case True{} LT{}:
      Equal.trans(Bool, Cmp.is_lt(Word.cmp.fin(True{}, True{}, LT{})),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, GT{}))),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, c2))), {==},
        Equal.sym(Bool,
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, c2))),
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, GT{}))),
          threshold_rhs(True{}, LT{}, c2, sym)))
    case False{} EQ{}:
      Equal.trans(Bool, Cmp.is_lt(Word.cmp.fin(False{}, True{}, EQ{})),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, EQ{}))),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, c2))), {==},
        Equal.sym(Bool,
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, c2))),
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, EQ{}))),
          threshold_rhs(False{}, EQ{}, c2, sym)))
    case True{} EQ{}:
      Equal.trans(Bool, Cmp.is_lt(Word.cmp.fin(True{}, True{}, EQ{})),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, EQ{}))),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, c2))), {==},
        Equal.sym(Bool,
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, c2))),
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, EQ{}))),
          threshold_rhs(True{}, EQ{}, c2, sym)))
    case False{} GT{}:
      Equal.trans(Bool, Cmp.is_lt(Word.cmp.fin(False{}, True{}, GT{})),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, LT{}))),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, c2))), {==},
        Equal.sym(Bool,
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, c2))),
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, False{}, LT{}))),
          threshold_rhs(False{}, GT{}, c2, sym)))
    case True{} GT{}:
      Equal.trans(Bool, Cmp.is_lt(Word.cmp.fin(True{}, True{}, GT{})),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, LT{}))),
        Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, c2))), {==},
        Equal.sym(Bool,
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, c2))),
          Bool.not(Cmp.is_lt(Word.cmp.fin(False{}, True{}, LT{}))),
          threshold_rhs(True{}, GT{}, c2, sym)))

def not_involutive(b: Bool) -> {Bool.not(Bool.not(b)) == b : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def threshold16(+lo: U32) ->
  {U32.is_lt(252, lo) == Bool.not(Cmp.is_lt(U32.cmp(lo, 253))) : Bool}:
  match lo:
    case U32{WCon{bit, tail}}:
      +c = Word.cmp(31n, tail, tail126())
      +c2 = Word.cmp(31n, tail126(), tail)
      +reject = Cmp.is_lt(U32.cmp(lo, 253))
      +model = U32.is_lt(252, lo)
      +bridge = threshold16.go(bit, c, c2, cmp_reverse(31n, tail126(), tail))
      +negated = Equal.cong(Bool, Bool, b => Bool.not(b), reject, Bool.not(model), bridge)
      +twice = not_involutive(model)
      Equal.sym(Bool, Bool.not(reject), model,
        Equal.trans(Bool, Bool.not(reject), Bool.not(Bool.not(model)), model, negated, twice))

def cmp_reverse_u32(+x: U32, +y: U32) ->
  {U32.cmp(x, y) == reverse_cmp(U32.cmp(y, x)) : Cmp}:
  match x y:
    case U32{wx} U32{wy}:
      cmp_reverse(32n, wx, wy)

def lt_reverse_gt(c: Cmp) -> {Cmp.is_lt(reverse_cmp(c)) == Cmp.is_gt(c) : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def threshold32(+lo: U32) ->
  {U32.is_lt(65535, lo) == Cmp.is_gt(U64.cmp_u64(U64.U64{lo, 0}, U64.U64{65535, 0})) : Bool}:
  +hi = U32.cmp(65535, lo)
  +low = U32.cmp(lo, 65535)
  +mirror = cmp_reverse_u32(65535, lo)
  +lt = Equal.cong(Cmp, Bool, c => Cmp.is_lt(c), hi, reverse_cmp(low), mirror)
  +gt = lt_reverse_gt(low)
  Equal.trans(Bool, U32.is_lt(65535, lo), Cmp.is_lt(reverse_cmp(low)), Cmp.is_gt(low), lt, gt)

type CompactReadWitness is Data:
  CompactReadWitness{value: U32, rest: Cursor.Cursor}

def cursor_bytes(c: Cursor.Cursor) -> +List<U32>:
  match c:
    case Cursor.Cursor{+bytes}:
      bytes

def u64_low_word(value: U64.U64) -> U32:
  match value:
    case U64.U64{lo, _}:
      lo

def cursor_exact_from_pair(pair: (+List<U32> & +List<U32>)) -> Cursor.CursorExact:
  match pair:
    case (prefix, suffix):
      Cursor.CursorExact{prefix, Cursor.Cursor{suffix}}

def exact_spec_success(+bs: +List<U32>, +lo: U32,
  within_width: {U32.is_lt(4294967295, lo) == False{} : Bool},
  fits: {Cursor.fits(bs, lo) == True{} : Bool}) ->
  {RawCursorProofs.exact_spec(bs, lo, 4294967295) ==
   Cursor.read_exact_emit(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0))) :
   Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>}:
  +too_big = U32.is_lt(4294967295, lo)
  +zero = U32.is_eq(lo, 0)
  +size = Equal.cong(Bool, Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    flag => RawCursorProofs.exact_spec_go(flag, Cursor.fits(bs, lo), RawCursorProofs.split_spec(bs, lo, zero)),
    too_big, False{}, within_width)
  +availability = Equal.cong(Bool, Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    flag => RawCursorProofs.exact_spec_go(False{}, flag, RawCursorProofs.split_spec(bs, lo, zero)),
    Cursor.fits(bs, lo), True{}, fits)
  +go = Equal.trans(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    RawCursorProofs.exact_spec_go(too_big, Cursor.fits(bs, lo), RawCursorProofs.split_spec(bs, lo, zero)),
    RawCursorProofs.exact_spec_go(False{}, Cursor.fits(bs, lo), RawCursorProofs.split_spec(bs, lo, zero)),
    RawCursorProofs.exact_spec_go(False{}, True{}, RawCursorProofs.split_spec(bs, lo, zero)), size, availability)
  Equal.trans(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    RawCursorProofs.exact_spec(bs, lo, 4294967295),
    RawCursorProofs.exact_spec_go(too_big, Cursor.fits(bs, lo), RawCursorProofs.split_spec(bs, lo, zero)),
    Cursor.read_exact_emit(RawCursorProofs.split_spec(bs, lo, zero)),
    {==}, go)

def compact_witness_if(ok: Bool, value: U32, rest: Cursor.Cursor) -> Maybe<CompactReadWitness>:
  match ok:
    case True{}:
      Some{CompactReadWitness{value, rest}}
    case False{}:
      None{}

def compact_decode_witness.done(hi_is_zero: Bool, lo: U32, rest: Cursor.Cursor) -> Maybe<CompactReadWitness>:
  match hi_is_zero:
    case True{}:
      Some{CompactReadWitness{lo, rest}}
    case False{}:
      None{}

def compact_decode_witness(+r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Maybe<CompactReadWitness>:
  match r:
    case Fail{_}:
      None{}
    case Done{CompactSize.CompactOut{U64.U64{lo, hi}, rest}}:
      compact_decode_witness.done(U32.is_eq(hi, 0), lo, rest)

def compact_model_witness.go(m: Maybe<U32>, suffix: +List<U32>) -> Maybe<CompactReadWitness>:
  match m:
    case None{}:
      None{}
    case Some{value}:
      Some{CompactReadWitness{value, Cursor.Cursor{suffix}}}

def compact_model_witness_if(ok: Bool, value: U32, suffix: +List<U32>) ->
  {compact_model_witness.go(RawPayloadSpec.word_if(ok, value), suffix) ==
   compact_witness_if(ok, value, Cursor.Cursor{suffix}) : Maybe<CompactReadWitness>}:
  match ok:
    case True{}:
      {==}
    case False{}:
      {==}

def compact_model_witness(+span: +List<U32>, +suffix: +List<U32>) -> Maybe<CompactReadWitness>:
  compact_model_witness.go(RawPayloadSpec.compact_value(span), suffix)

def compact_rechecked_payload(ok: Bool, +prefix: +List<U32>, +rest: +List<U32>,
  -read: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact> -> Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
  -compose: Bool -> Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
  same: {Validated.bytes_ok(prefix) == ok : Bool},
  accepts: {read(Done{Cursor.CursorExact{prefix, Cursor.Cursor{rest}}}) == compose(Validated.bytes_ok(prefix)) :
    Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>},
  rejects: {read(Fail{Cursor.BadByte{}}) == compose(False{}) :
    Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}) ->
  {read(Cursor.read_exact_emit_checked(ok, prefix, rest)) == compose(Validated.bytes_ok(prefix)) :
    Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  match ok:
    case True{}:
      accepts
    case False{}:
      Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
        read(Fail{Cursor.BadByte{}}), compose(False{}), compose(Validated.bytes_ok(prefix)), rejects,
        Equal.cong(Bool, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, compose,
          False{}, Validated.bytes_ok(prefix), Equal.sym(Bool, Validated.bytes_ok(prefix), False{}, same)))

# The prefix witnesses below compare the actual CompactSize branch results
# with the independent RD-02 model. The public decode laws supply the prefix
# decomposition for each lead byte.
def compact_decode_u16_canon_witness(c: Cmp, +lo: U32, rest: Cursor.Cursor) ->
  {compact_decode_witness(CompactSize.decode_u16_canon(c, lo, rest)) ==
   compact_witness_if(Bool.not(Cmp.is_lt(c)), lo, rest) : Maybe<CompactReadWitness>}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def compact_decode_u16_checked_model(ok: Bool, +b0: U32, +b1: U32, rest: Cursor.Cursor) ->
  {compact_decode_witness(CompactSize.decode_u16_checked(ok, [b0, b1], rest)) ==
   compact_model_witness.go(RawPayloadSpec.compact_u16_value(ok, RawPayloadSpec.le16(b0, b1)), cursor_bytes(rest)) : Maybe<CompactReadWitness>}:
  match ok rest:
    case False{} _:
      {==}
    case True{} Cursor.Cursor{+suffix}:
      +lo = (b0 + b1 * 256 : U32)
      +minimal = threshold16(lo)
      +not_lt = Bool.not(Cmp.is_lt(U32.cmp(lo, 253)))
      +decoded = compact_decode_u16_canon_witness(U32.cmp(lo, 253), lo, Cursor.Cursor{suffix})
      +guard = Equal.sym(Bool, U32.is_lt(252, lo), not_lt, minimal)
      +model = compact_model_witness_if(U32.is_lt(252, lo), lo, suffix)
      +guard_map = Equal.cong(Bool, Maybe<CompactReadWitness>, ok => compact_witness_if(ok, lo, Cursor.Cursor{suffix}),
        not_lt, U32.is_lt(252, lo), guard)
      +model_back = Equal.sym(Maybe<CompactReadWitness>,
        compact_model_witness.go(RawPayloadSpec.word_if(U32.is_lt(252, lo), lo), suffix),
        compact_witness_if(U32.is_lt(252, lo), lo, Cursor.Cursor{suffix}), model)
      +model_bridge = Equal.trans(Maybe<CompactReadWitness>,
        compact_witness_if(not_lt, lo, Cursor.Cursor{suffix}),
        compact_witness_if(U32.is_lt(252, lo), lo, Cursor.Cursor{suffix}),
        compact_model_witness.go(RawPayloadSpec.word_if(U32.is_lt(252, lo), lo), suffix),
        guard_map, model_back)
      Equal.trans(Maybe<CompactReadWitness>,
        compact_decode_witness(CompactSize.decode_u16_checked(True{}, [b0, b1], Cursor.Cursor{suffix})),
        compact_witness_if(not_lt, lo, Cursor.Cursor{suffix}),
        compact_model_witness.go(RawPayloadSpec.word_if(U32.is_lt(252, lo), lo), suffix),
        decoded, model_bridge)

def compact_decode_u16_model(+b0: U32, +b1: U32, rest: Cursor.Cursor) ->
  {compact_decode_witness(CompactSize.decode_u16_bytes([b0, b1], rest)) ==
   compact_model_witness([253, b0, b1], cursor_bytes(rest)) : Maybe<CompactReadWitness>}:
  compact_decode_u16_checked_model(Validated.bytes_ok([b0, b1]), b0, b1, rest)

def compact_decode_u32_canon_witness(c: Cmp, +lo: U32, rest: Cursor.Cursor) ->
  {compact_decode_witness(CompactSize.decode_u32_canon(c, U64.U64{lo, 0}, rest)) ==
   compact_witness_if(Cmp.is_gt(c), lo, rest) : Maybe<CompactReadWitness>}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def compact_decode_u32_checked_model(ok: Bool, +b0: U32, +b1: U32, +b2: U32, +b3: U32, rest: Cursor.Cursor) ->
  {compact_decode_witness(CompactSize.read32_compose_checked(ok, [b0, b1, b2, b3], rest)) ==
   compact_model_witness.go(RawPayloadSpec.compact_u32_value(ok, RawPayloadSpec.le32(b0, b1, b2, b3)), cursor_bytes(rest)) : Maybe<CompactReadWitness>}:
  match ok rest:
    case False{} _:
      {==}
    case True{} Cursor.Cursor{+suffix}:
      +made = CompactSize.make_u64_lo(b0, b1, b2, b3)
      +lo = u64_low_word(made)
      +minimal = threshold32(lo)
      +canonical = Cmp.is_gt(U64.cmp_u64(U64.U64{lo, 0}, U64.U64{65535, 0}))
      +decoded = compact_decode_u32_canon_witness(U64.cmp_u64(U64.U64{lo, 0}, U64.U64{65535, 0}), lo, Cursor.Cursor{suffix})
      +guard = Equal.sym(Bool, U32.is_lt(65535, lo), canonical, minimal)
      +model = compact_model_witness_if(U32.is_lt(65535, lo), lo, suffix)
      +guard_map = Equal.cong(Bool, Maybe<CompactReadWitness>, ok => compact_witness_if(ok, lo, Cursor.Cursor{suffix}),
        canonical, U32.is_lt(65535, lo), guard)
      +model_back = Equal.sym(Maybe<CompactReadWitness>,
        compact_model_witness.go(RawPayloadSpec.word_if(U32.is_lt(65535, lo), lo), suffix),
        compact_witness_if(U32.is_lt(65535, lo), lo, Cursor.Cursor{suffix}), model)
      +model_bridge = Equal.trans(Maybe<CompactReadWitness>,
        compact_witness_if(canonical, lo, Cursor.Cursor{suffix}),
        compact_witness_if(U32.is_lt(65535, lo), lo, Cursor.Cursor{suffix}),
        compact_model_witness.go(RawPayloadSpec.word_if(U32.is_lt(65535, lo), lo), suffix),
        guard_map, model_back)
      Equal.trans(Maybe<CompactReadWitness>,
        compact_decode_witness(CompactSize.read32_compose_checked(True{}, [b0, b1, b2, b3], Cursor.Cursor{suffix})),
        compact_witness_if(canonical, lo, Cursor.Cursor{suffix}),
        compact_model_witness.go(RawPayloadSpec.word_if(U32.is_lt(65535, lo), lo), suffix),
        decoded, model_bridge)

def compact_decode_u32_model(+b0: U32, +b1: U32, +b2: U32, +b3: U32, rest: Cursor.Cursor) ->
  {compact_decode_witness(CompactSize.read32_compose([b0, b1, b2, b3], rest)) ==
   compact_model_witness([254, b0, b1, b2, b3], cursor_bytes(rest)) : Maybe<CompactReadWitness>}:
  compact_decode_u32_checked_model(Validated.bytes_ok([b0, b1, b2, b3]), b0, b1, b2, b3, rest)
