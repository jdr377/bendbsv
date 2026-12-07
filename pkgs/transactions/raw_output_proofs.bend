import Base
import ../primitives/compactsize.bend as CompactSize
import ../primitives/u64.bend as U64
import ./raw_length_proofs.bend as RawLength
import ../primitives/cursor.bend as Cursor
import ../primitives/raw_cursor_proofs.bend as RawCursor
import ../primitives/validated.bend as Validated
import ../primitives/validated_proofs.bend as ByteProofs
import ./raw_payload_spec.bend as Model
import ./tx_bytes.bend as Wire

# RD-04. A successful production result must carry a model witness for
# the amount, locking script and exact unused suffix.
def output_sound(+wire: +List<U32>, result: Result<&2, &2, Wire.TxWireError, Wire.TxOutOut>) -> Type:
  match result:
    case Fail{_}:
      Unit
    case Done{Wire.TxOutOut{out, Cursor.Cursor{rest}}}:
      &span: Model.OutputSpans ->
        ({Model.output_span(span, out, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
         {Validated.bytes_ok(rest) == True{} : Bool})

# A read witness gives a read’s independently checked span and suffix.
def script_sound(+wire: +List<U32>, result: Result<&2, &2, Wire.TxWireError, Cursor.CursorExact>) -> Type:
  match result:
    case Fail{_}:
      Unit
    case Done{Cursor.CursorExact{+script, Cursor.Cursor{rest}}}:
      &prefix: +List<U32> ->
        ({Model.count_matches(U32, script, Model.compact_value(prefix)) == True{} : Bool} &
         ({Model.consume_next(script, Model.consume(prefix, wire)) == Some{rest} : Maybe<+List<U32>>} &
          {Validated.bytes_ok(rest) == True{} : Bool}))

def split_result(pair: (+List<U32> & +List<U32>), +wire: +List<U32>) -> Type:
  match pair:
    case (prefix, rest):
      {Model.consume(prefix, wire) == Some{rest} : Maybe<+List<U32>>}

def split_suffix(pair: (+List<U32> & +List<U32>)) -> +List<U32>:
  match pair:
    case (_, rest):
      rest

def require_true(ok: Bool) -> Type:
  match ok:
    case True{}:
      Unit
    case False{}:
      Empty

def false_is_not_true(eq: {False{} == True{} : Bool}) -> Empty:
  %Equal.sym(Bool, False{}, True{}, eq) : require_true(_)
  Unit{}

def absurd(-A: Type, impossible: Empty) -> A:
  match impossible:

def and_right(ok: Bool, +other: Bool, both: {Bool.and(ok, other) == True{} : Bool}) ->
  {other == True{} : Bool}:
  match ok:
    case True{}:
      both
    case False{}:
      absurd({other == True{} : Bool}, false_is_not_true(both))
def consume_self_step(+h: U32, +prefix: +List<U32>, +rest: +List<U32>, +wire: +List<U32>,
  eq_head: {U32.is_eq(h, h) == True{} : Bool},
  eq_tail: {Model.consume(prefix, wire) == Some{rest} : Maybe<+List<U32>>}) ->
  {Model.consume(h <> prefix, h <> wire) == Some{rest} : Maybe<+List<U32>>}:
  Equal.trans(Maybe<+List<U32>>,
    Model.consume(h <> prefix, h <> wire),
    Model.consume_go(prefix, wire, True{}),
    Some{rest},
    Equal.cong(Bool, Maybe<+List<U32>>, b => Model.consume_go(prefix, wire, b),
      U32.is_eq(h, h), True{}, eq_head), eq_tail)

def consume_split_step(+h: U32, +wire: +List<U32>, pair: (+List<U32> & +List<U32>),
  eq_head: {U32.is_eq(h, h) == True{} : Bool}, prior: split_result(pair, wire)) ->
  split_result(RawCursor.prepend([h], pair), h <> wire):
  match pair:
    case (prefix, rest):
      consume_self_step(h, prefix, rest, wire, eq_head, prior)

# The split induction reuses the canonical U32 equality law in PROOF.bend.

def split_valid_step(+h: U32, pair: (+List<U32> & +List<U32>),
  prior: {Validated.bytes_ok(split_suffix(pair)) == True{} : Bool}) ->
  {Validated.bytes_ok(split_suffix(RawCursor.prepend([h], pair))) == True{} : Bool}:
  match pair:
    case (_, _):
      prior

def split_valid(+wire: +List<U32>, +count: U32, +zero: Bool, valid: {Validated.bytes_ok(wire) == True{} : Bool}) ->
  {Validated.bytes_ok(split_suffix(RawCursor.split_spec(wire, count, zero))) == True{} : Bool}:
  match wire zero:
    case _ True{}:
      valid
    case Nil{} False{}:
      {==}
    case h <> t False{}:
      +next = (count - 1 : U32)
      +zero_next = U32.is_eq(next, 0)
      split_valid_step(h, RawCursor.split_spec(t, next, zero_next),
        split_valid(t, next, zero_next, and_right(U32.is_lt(h, 256), Validated.bytes_ok(t), ByteProofs.bytes_ok_as_and(h, t, valid))))


def same_bit_cmp(+b: Bool, c: Cmp) ->
  {Cmp.is_eq(Word.cmp.fin(b, b, c)) == Cmp.is_eq(c) : Bool}:
  match b c:
    case False{} LT{}: {==}
    case False{} EQ{}: {==}
    case False{} GT{}: {==}
    case True{} LT{}: {==}
    case True{} EQ{}: {==}
    case True{} GT{}: {==}

def different_bit_cmp(+b: Bool, c: Cmp) ->
  {Cmp.is_eq(Word.cmp.fin(b, Bool.not(b), c)) == False{} : Bool}:
  match b c:
    case False{} LT{}: {==}
    case False{} EQ{}: {==}
    case False{} GT{}: {==}
    case True{} LT{}: {==}
    case True{} EQ{}: {==}
    case True{} GT{}: {==}

def adc_sub_zero(+n: Nat, +w: Word(n)) ->
  {Word.adc(n, w, Word.zero(n), True{}, True{}) == w : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}:
          {==}
    case 1n+p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), tail => WCon{False{}, tail},
            Word.adc(p, t, Word.zero(p), True{}, True{}), t, adc_sub_zero(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), tail => WCon{True{}, tail},
            Word.adc(p, t, Word.zero(p), True{}, True{}), t, adc_sub_zero(p, t))

def decrement_cmp_zero(+n: Nat, +w: Word(1n+n)) ->
  {Cmp.is_eq(Word.cmp(1n+n, Word.sub(1n+n, w, WCon{True{}, Word.zero(n)}), Word.zero(1n+n))) ==
   Cmp.is_eq(Word.cmp(1n+n, w, WCon{True{}, Word.zero(n)})) : Bool}:
  match w:
    case WCon{False{}, tail}:
      +l = Word.cmp(n, Word.adc(n, tail, Word.zero(n), True{}, False{}), Word.zero(n))
      +r = Word.cmp(n, tail, Word.zero(n))
      Equal.trans(Bool, Cmp.is_eq(Word.cmp.fin(True{}, False{}, l)), False{},
        Cmp.is_eq(Word.cmp.fin(False{}, True{}, r)),
        different_bit_cmp(True{}, l),
        Equal.sym(Bool, Cmp.is_eq(Word.cmp.fin(False{}, True{}, r)), False{}, different_bit_cmp(False{}, r)))
    case WCon{True{}, tail}:
      +l = Word.cmp(n, Word.adc(n, tail, Word.zero(n), True{}, True{}), Word.zero(n))
      +r = Word.cmp(n, tail, Word.zero(n))
      Equal.trans(Bool, Cmp.is_eq(Word.cmp.fin(False{}, False{}, l)), Cmp.is_eq(l),
        Cmp.is_eq(Word.cmp.fin(True{}, True{}, r)),
        same_bit_cmp(False{}, l),
        Equal.trans(Bool, Cmp.is_eq(l), Cmp.is_eq(r), Cmp.is_eq(Word.cmp.fin(True{}, True{}, r)),
          Equal.cong(Word(n), Bool, t => Cmp.is_eq(Word.cmp(n, t, Word.zero(n))),
            Word.adc(n, tail, Word.zero(n), True{}, True{}), tail, adc_sub_zero(n, tail)),
          Equal.sym(Bool, Cmp.is_eq(Word.cmp.fin(True{}, True{}, r)), Cmp.is_eq(r), same_bit_cmp(True{}, r))))

def decrement_zero(+n: U32) ->
  {U32.is_eq((n - 1 : U32), 0) == U32.is_eq(n, 1) : Bool}:
  match n:
    case U32{w}:
      decrement_cmp_zero(31n, w)

def count_agrees(+xs: +List<U32>, +n: U32, +zero: Bool) ->
  {Model.has_count_go(U32, xs, n, zero) == RawCursor.width_matches(xs, n, zero) : Bool}:
  match xs zero:
    case Nil{} _:
      {==}
    case _ <> _ True{}:
      {==}
    case _ <> t False{}:
      +next = (n - 1 : U32)
      +same_zero = decrement_zero(n)
      %same_zero : {Model.has_count_go(U32, t, next, _) == RawCursor.width_matches(t, next, U32.is_eq(next, 0)) : Bool}
      count_agrees(t, next, U32.is_eq(next, 0))
def exact_sound_go(+n: U32, +wire: +List<U32>, result: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Type:
  match result:
    case Fail{_}:
      Unit
    case Done{Cursor.CursorExact{+prefix, Cursor.Cursor{+rest}}}:
      ({Model.has_count(U32, prefix, n) == True{} : Bool} &
       ({Model.consume(prefix, wire) == Some{rest} : Maybe<+List<U32>>} &
        {Validated.bytes_ok(rest) == True{} : Bool}))

def exact_model_checked(+n: U32, +wire: +List<U32>, +prefix: +List<U32>, +rest: +List<U32>, ok: Bool,
  consume: split_result((prefix, rest), wire),
  width: {RawCursor.width_matches(prefix, n, U32.is_eq(n, 0)) == True{} : Bool},
  valid: {Validated.bytes_ok(rest) == True{} : Bool}) ->
  exact_sound_go(n, wire, Cursor.read_exact_emit_checked(ok, prefix, rest)):
  match ok:
    case True{}:
      (Equal.trans(Bool, Model.has_count(U32, prefix, n),
        RawCursor.width_matches(prefix, n, U32.is_eq(n, 0)), True{},
        count_agrees(prefix, n, U32.is_eq(n, 0)), width), (consume, valid))
    case False{}:
      Unit{}

def exact_model(+n: U32, +wire: +List<U32>, too_big: Bool, +fit: Bool,
  pair: (+List<U32> & +List<U32>),
  consume: split_result(pair, wire),
  width: {RawCursor.guarded_width(pair, n, U32.is_eq(n, 0), fit) == True{} : Bool},
  valid: {Validated.bytes_ok(split_suffix(pair)) == True{} : Bool}) ->
  exact_sound_go(n, wire, RawCursor.exact_spec_go(too_big, fit, pair)):
  match too_big fit:
    case True{} _:
      Unit{}
    case False{} False{}:
      Unit{}
    case False{} True{}:
      match pair:
        case (+prefix, rest):
          exact_model_checked(n, wire, prefix, rest, Validated.bytes_ok(prefix), consume, width, valid)

def transport(-A: Type, -P: A -> Type, -a: A, -b: A, eq: {a == b : A}, witness: P(a)) -> P(b):
  %eq : P(_)
  witness

def script_from_exact(+prefix: +List<U32>, +wire: +List<U32>, +after_prefix: +List<U32>, +n: U32,
  r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  value: {Model.compact_value(prefix) == Some{n} : Maybe<U32>},
  consumed: {Model.consume(prefix, wire) == Some{after_prefix} : Maybe<+List<U32>>},
  read: exact_sound_go(n, after_prefix, r)) ->
  script_sound(wire, Wire.read_script.exact.go(r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{+bytes, Cursor.Cursor{+rest}}}:
      (count, (take, valid)) = read
      (prefix,
        (Equal.trans(Bool, Model.count_matches(U32, bytes, Model.compact_value(prefix)),
          Model.has_count(U32, bytes, n), True{},
          Equal.cong(Maybe<U32>, Bool, m => Model.count_matches(U32, bytes, m),
            Model.compact_value(prefix), Some{n}, value), count),
         (Equal.trans(Maybe<+List<U32>>, Model.consume_next(bytes, Model.consume(prefix, wire)),
           Model.consume(bytes, after_prefix), Some{rest},
           Equal.cong(Maybe<+List<U32>>, Maybe<+List<U32>>, current => Model.consume_next(bytes, current),
             Model.consume(prefix, wire), Some{after_prefix}, consumed), take), valid)))

def output_fields(+prefix: +List<U32>, +wire: +List<U32>, +amount: +List<U32>, +script: +List<U32>,
  +after_amount: +List<U32>, count: {Model.has_count(U32, amount, 8) == True{} : Bool},
  len: {Model.count_matches(U32, script, Model.compact_value(prefix)) == True{} : Bool},
  consumed: {Model.consume(amount, wire) == Some{after_amount} : Maybe<+List<U32>>}) ->
  {Model.output_span(Model.OutputSpans{prefix}, Wire.TxOutBytes{amount, script}, Some{wire}) ==
   Model.consume_next(script, Model.consume(prefix, after_amount)) : Maybe<+List<U32>>}:
  %Equal.sym(Bool, Model.has_count(U32, amount, 8), True{}, count) : {Model.keep(Bool.and(_, Model.count_matches(U32, script, Model.compact_value(prefix))),
    Model.consume_next(script, Model.consume_next(prefix, Model.consume(amount, wire)))) ==
    Model.consume_next(script, Model.consume(prefix, after_amount)) : Maybe<+List<U32>>}
  %Equal.sym(Bool, Model.count_matches(U32, script, Model.compact_value(prefix)), True{}, len) : {Model.keep(_, Model.consume_next(script, Model.consume_next(prefix, Model.consume(amount, wire)))) ==
    Model.consume_next(script, Model.consume(prefix, after_amount)) : Maybe<+List<U32>>}
  %Equal.sym(Maybe<+List<U32>>, Model.consume(amount, wire), Some{after_amount}, consumed) :
    {Model.consume_next(script, Model.consume_next(prefix, _)) ==
      Model.consume_next(script, Model.consume(prefix, after_amount)) : Maybe<+List<U32>>}
  {==}
def output_from_script(+wire: +List<U32>, +amount: +List<U32>, +after_amount: +List<U32>,
  script: Result<&2, &2, Wire.TxWireError, Cursor.CursorExact>,
  count: {Model.has_count(U32, amount, 8) == True{} : Bool},
  consumed: {Model.consume(amount, wire) == Some{after_amount} : Maybe<+List<U32>>},
  script_spec: script_sound(after_amount, script)) ->
  output_sound(wire, Wire.parse_output.done(amount, script)):
  match script:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{+bytes, Cursor.Cursor{+rest}}}:
      (+prefix, (len, (take, valid))) = script_spec
      (Model.OutputSpans{prefix},
        (Equal.trans(Maybe<+List<U32>>,
          Model.output_span(Model.OutputSpans{prefix}, Wire.TxOutBytes{amount, bytes}, Some{wire}),
          Model.consume_next(bytes, Model.consume(prefix, after_amount)), Some{rest},
          output_fields(prefix, wire, amount, bytes, after_amount, count, len, consumed), take), valid))


def compact_narrow_evidence(hi_is_zero: Bool, +lo: U32, +rest: +List<U32>, +wire: +List<U32>) -> Type:
  match hi_is_zero:
    case False{}:
      Unit
    case True{}:
      &prefix: +List<U32> ->
        ({Model.compact_value(prefix) == Some{lo} : Maybe<U32>} &
         ({Model.consume(prefix, wire) == Some{rest} : Maybe<+List<U32>>} &
          {Validated.bytes_ok(rest) == True{} : Bool}))


def compact_observation(+wire: +List<U32>, m: Maybe<RawLength.CompactReadWitness>) -> Type:
  match m:
    case None{}:
      Unit
    case Some{RawLength.CompactReadWitness{lo, Cursor.Cursor{rest}}}:
      compact_narrow_evidence(True{}, lo, rest, wire)

def compact_sound(+wire: +List<U32>, r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Type:
  compact_observation(wire, RawLength.compact_decode_witness(r))

def compact_from_model(+prefix: +List<U32>, +wire: +List<U32>, +after: +List<U32>, m: Maybe<U32>,
  value: {Model.compact_value(prefix) == m : Maybe<U32>},
  consumed: {Model.consume(prefix, wire) == Some{after} : Maybe<+List<U32>>},
  valid: {Validated.bytes_ok(after) == True{} : Bool}) ->
  compact_observation(wire, RawLength.compact_model_witness.go(m, after)):
  match m:
    case None{}:
      Unit{}
    case Some{_}:
      (prefix, (value, (consumed, valid)))

def known_compact_span(+prefix: +List<U32>, +wire: +List<U32>, +after: +List<U32>,
  +r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
  bridge: {RawLength.compact_decode_witness(r) == RawLength.compact_model_witness(prefix, after) : Maybe<RawLength.CompactReadWitness>},
  consumed: {Model.consume(prefix, wire) == Some{after} : Maybe<+List<U32>>},
  valid: {Validated.bytes_ok(after) == True{} : Bool}) ->
  compact_sound(wire, r):
  transport(Maybe<RawLength.CompactReadWitness>, m => compact_observation(wire, m),
    RawLength.compact_model_witness(prefix, after), RawLength.compact_decode_witness(r),
    Equal.sym(Maybe<RawLength.CompactReadWitness>, RawLength.compact_decode_witness(r),
      RawLength.compact_model_witness(prefix, after), bridge),
    compact_from_model(prefix, wire, after, Model.compact_value(prefix), {==}, consumed, valid))

def compact_16_finish(+after_tag: +List<U32>, +r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  read: exact_sound_go(2, after_tag, r)) ->
  compact_sound(253 <> after_tag, CompactSize.read16_go(CompactSize.read_rest_exact_go(r))):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{[a, b], Cursor.Cursor{+rest}}}:
      (_, (consumed, valid)) = read
      known_compact_span([253, a, b], 253 <> after_tag, rest,
        CompactSize.decode_u16_bytes([a, b], Cursor.Cursor{rest}),
        RawLength.compact_decode_u16_model(a, b, Cursor.Cursor{rest}),
        consume_self_step(253, [a, b], rest, after_tag, {==}, consumed), valid)
    case Done{Cursor.CursorExact{[], _}}:
      Unit{}
    case Done{Cursor.CursorExact{[_], _}}:
      Unit{}
    case Done{Cursor.CursorExact{_ <> _ <> _ <> _, _}}:
      Unit{}

def compact_32_finish(+after_tag: +List<U32>, +r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  read: exact_sound_go(4, after_tag, r)) ->
  compact_sound(254 <> after_tag, CompactSize.read32_go(CompactSize.read_rest_exact_go(r))):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{[a, b, c, d], Cursor.Cursor{+rest}}}:
      (_, (consumed, valid)) = read
      known_compact_span([254, a, b, c, d], 254 <> after_tag, rest,
        CompactSize.read32_compose([a, b, c, d], Cursor.Cursor{rest}),
        RawLength.compact_decode_u32_model(a, b, c, d, Cursor.Cursor{rest}),
        consume_self_step(254, [a, b, c, d], rest, after_tag, {==}, consumed), valid)
    case Done{Cursor.CursorExact{[], _}}:
      Unit{}
    case Done{Cursor.CursorExact{[_], _}}:
      Unit{}
    case Done{Cursor.CursorExact{[_, _], _}}:
      Unit{}
    case Done{Cursor.CursorExact{[_, _, _], _}}:
      Unit{}
    case Done{Cursor.CursorExact{_ <> _ <> _ <> _ <> _ <> _, _}}:
      Unit{}
def cmp_not_eq(c: Cmp) -> Type:
  match c:
    case EQ{}:
      Empty
    case _:
      Unit

def cmp_disagree(c: Cmp, eq: {c == EQ{} : Cmp}, not_eq: cmp_not_eq(c)) -> Empty:
  transport(Cmp, cmp_not_eq, c, EQ{}, eq, not_eq)

def cmp_distinct_bits(b: Bool, e: {Bool.cmp(b, Bool.not(b)) == EQ{} : Cmp}) -> Empty:
  match b:
    case False{}:
      cmp_disagree(LT{}, e, Unit{})
    case True{}:
      cmp_disagree(GT{}, e, Unit{})

def cmp_eq_step(ab: Bool, bb: Bool, c: Cmp, eq: {Word.cmp.fin(ab, bb, c) == EQ{} : Cmp}) ->
  ({ab == bb : Bool} & {c == EQ{} : Cmp}):
  match ab bb c:
    case _ _ LT{}:
      absurd(({ab == bb : Bool} & {LT{} == EQ{} : Cmp}), cmp_disagree(LT{}, eq, Unit{}))
    case _ _ GT{}:
      absurd(({ab == bb : Bool} & {GT{} == EQ{} : Cmp}), cmp_disagree(GT{}, eq, Unit{}))
    case False{} False{} EQ{}:
      ({==}, {==})
    case True{} True{} EQ{}:
      ({==}, {==})
    case False{} True{} EQ{}:
      absurd(({False{} == True{} : Bool} & {EQ{} == EQ{} : Cmp}), cmp_distinct_bits(False{}, eq))
    case True{} False{} EQ{}:
      absurd(({True{} == False{} : Bool} & {EQ{} == EQ{} : Cmp}), cmp_distinct_bits(True{}, eq))

def word_cmp_eq_combine(+n: Nat, +af: Bool, +at: Word(n), +bf: Bool, +bt: Word(n),
  parts: ({af == bf : Bool} & {Word.cmp(n, at, bt) == EQ{} : Cmp}),
  prove_tail: {Word.cmp(n, at, bt) == EQ{} : Cmp} -> {at == bt : Word(n)}) ->
  {WCon{af, at} == WCon{bf, bt} : Word(1n+n)}:
  (same_bit, same_tail) = parts
  Equal.trans(Word(1n+n), WCon{af, at}, WCon{bf, at}, WCon{bf, bt},
    Equal.cong(Bool, Word(1n+n), bit => WCon{bit, at}, af, bf, same_bit),
    Equal.cong(Word(n), Word(1n+n), tail => WCon{bf, tail}, at, bt, prove_tail(same_tail)))

def word_cmp_eq(+n: Nat, +a: Word(n), +b: Word(n), eq: {Word.cmp(n, a, b) == EQ{} : Cmp}) ->
  {a == b : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}:
          {==}
    case 1n+p:
      match a b:
        case WCon{+af, +at} WCon{+bf, +bt}:
          word_cmp_eq_combine(p, af, at, bf, bt, cmp_eq_step(af, bf, Word.cmp(p, at, bt), eq),
            tail => word_cmp_eq(p, at, bt, tail))

def word32_cmp_eq(+a: U32, +b: U32, eq: {U32.cmp(a, b) == EQ{} : Cmp}) ->
  {a == b : U32}:
  match a b:
    case U32{aw} U32{bw}:
      Equal.cong(Word(32n), U32, w => U32{w}, aw, bw, word_cmp_eq(32n, aw, bw, eq))

# Failure and canonical wide success both leave the U32 prefix observation
# empty. RP-02 rejects the latter before using its magnitude.
def WideCertificate() -> Type:
  @lo:U32 -> @hi:U32 ->
    {Cmp.is_gt(U64.cmp_u64(U64.U64{lo, hi}, U64.U64{4294967295, 0})) == True{} : Bool} ->
    {U32.is_eq(hi, 0) == False{} : Bool}

def compact_64_canon(+wire: +List<U32>, +after: Cursor.Cursor, c: Cmp, +w: U64.U64,
  same: {U64.cmp_u64(w, U64.U64{4294967295, 0}) == c : Cmp},
  wide: WideCertificate()) ->
  compact_sound(wire, CompactSize.decode_u64_canon(c, w, after)):
  match c:
    case LT{}:
      Unit{}
    case EQ{}:
      Unit{}
    case GT{}:
      match w:
        case U64.U64{lo, hi}:
          transport(Bool, z => compact_observation(wire, RawLength.compact_decode_witness.done(z, lo, after)),
            False{}, U32.is_eq(hi, 0),
            Equal.sym(Bool, U32.is_eq(hi, 0), False{},
              wide(lo, hi, Equal.cong(Cmp, Bool, Cmp.is_gt,
                U64.cmp_u64(w, U64.U64{4294967295, 0}), GT{}, same))),
            Unit{})

def compact_64_value(+wire: +List<U32>, +after: Cursor.Cursor, m: Maybe<U64.U64>, wide: WideCertificate()) ->
  compact_sound(wire, CompactSize.read64_maybe(m, after)):
  match m:
    case None{}:
      Unit{}
    case Some{+w}:
      compact_64_canon(wire, after, U64.cmp_u64(w, U64.U64{4294967295, 0}), w, {==}, wide)

def compact_64_finish(+wire: +List<U32>, r: Result<&2, &2, CompactSize.CompactError, Cursor.CursorExact>,
  wide: WideCertificate()) ->
  compact_sound(wire, CompactSize.read64_go(r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{bytes, +after}}:
      compact_64_value(wire, after, U64.from_le_bytes(bytes), wide)
def ExactCertificate() -> Type:
  @wire:+List<U32> -> @n:U32 -> @limit:U32 ->
    {Validated.bytes_ok(wire) == True{} : Bool} ->
    exact_sound_go(n, wire, Cursor.read_exact(limit, n, Cursor.Cursor{wire}))

def compact_last_tag(+tag: U32, +tail: +List<U32>, is_255: Bool, wide: WideCertificate()) ->
  compact_sound(tag <> tail, CompactSize.decode_last_tag(is_255, Cursor.Cursor{tail})):
  match is_255:
    case True{}:
      compact_64_finish(tag <> tail, CompactSize.read_rest_exact(8, Cursor.Cursor{tail}), wide)
    case False{}:
      Unit{}

def compact_above_253(+tag: U32, +tail: +List<U32>, c: Cmp,
  comparison: {U32.cmp(tag, 254) == c : Cmp},
  valid: {Validated.bytes_ok(tail) == True{} : Bool},
  exact: ExactCertificate(), wide: WideCertificate()) ->
  compact_sound(tag <> tail, CompactSize.decode_254(c, tag, Cursor.Cursor{tail})):
  match c:
    case EQ{}:
      transport(U32, h => compact_sound(h <> tail, CompactSize.read32(Cursor.Cursor{tail})),
        254, tag, Equal.sym(U32, tag, 254, word32_cmp_eq(tag, 254, comparison)),
        compact_32_finish(tail, Cursor.read_exact(4, 4, Cursor.Cursor{tail}), exact(tail, 4, 4, valid)))
    case LT{}:
      compact_last_tag(tag, tail, U32.is_eq(tag, 255), wide)
    case GT{}:
      compact_last_tag(tag, tail, U32.is_eq(tag, 255), wide)

def compact_from_tag(+tag: U32, +tail: +List<U32>, c: Cmp,
  comparison: {U32.cmp(tag, 253) == c : Cmp},
  valid: {Validated.bytes_ok(tail) == True{} : Bool},
  refl: {U32.is_eq(tag, tag) == True{} : Bool},
  exact: ExactCertificate(), wide: WideCertificate()) ->
  compact_sound(tag <> tail, CompactSize.decode_small(c, tag, Cursor.Cursor{tail})):
  match c:
    case LT{}:
      ([tag],
        (Equal.cong(Cmp, Maybe<U32>, cmp => Model.word_if(Cmp.is_lt(cmp), tag),
           U32.cmp(tag, 253), LT{}, comparison),
         (consume_self_step(tag, Nil{}, tail, tail, refl, {==}), valid)))
    case EQ{}:
      transport(U32, h => compact_sound(h <> tail, CompactSize.read16(Cursor.Cursor{tail})),
        253, tag, Equal.sym(U32, tag, 253, word32_cmp_eq(tag, 253, comparison)),
        compact_16_finish(tail, Cursor.read_exact(2, 2, Cursor.Cursor{tail}), exact(tail, 2, 2, valid)))
    case GT{}:
      compact_above_253(tag, tail, U32.cmp(tag, 254), {==}, valid, exact, wide)

def script_narrow(+wire: +List<U32>, +lo: U32, +after: +List<U32>, is_narrow: Bool,
  proof: compact_narrow_evidence(is_narrow, lo, after, wire), exact: ExactCertificate()) ->
  script_sound(wire, Wire.read_script.narrow.go(is_narrow, lo, Cursor.Cursor{after})):
  match is_narrow:
    case False{}:
      Unit{}
    case True{}:
      (+prefix, (value, (consumed, valid))) = proof
      script_from_exact(prefix, wire, after, lo, Cursor.read_exact(4294967295, lo, Cursor.Cursor{after}),
        value, consumed, exact(after, lo, 4294967295, valid))

def narrow_observation_view(+wire: +List<U32>, +lo: U32, +after: +List<U32>, is_narrow: Bool,
  proof: compact_observation(wire, RawLength.compact_decode_witness.done(is_narrow, lo, Cursor.Cursor{after}))) ->
  compact_narrow_evidence(is_narrow, lo, after, wire):
  match is_narrow:
    case False{}:
      proof
    case True{}:
      proof

def script_finish(+wire: +List<U32>, r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
  evidence: compact_sound(wire, r), exact: ExactCertificate()) ->
  script_sound(wire, Wire.read_script.go(r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{CompactSize.CompactOut{U64.U64{+lo, hi}, Cursor.Cursor{+after}}}:
      +narrow = U32.is_eq(hi, 0)
      script_narrow(wire, lo, after, narrow, narrow_observation_view(wire, lo, after, narrow, evidence), exact)

def ScriptCertificate() -> Type:
  @wire:+List<U32> -> {Validated.bytes_ok(wire) == True{} : Bool} ->
    script_sound(wire, Wire.read_script(Cursor.Cursor{wire}))

def output_finish(+wire: +List<U32>, r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  evidence: exact_sound_go(8, wire, r), prove_script: ScriptCertificate()) ->
  output_sound(wire, Wire.parse_output.sat_go(Wire.read_fixed_exact8.go(r))):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{+amount, Cursor.Cursor{+after}}}:
      (width, (consumed, valid)) = evidence
      output_from_script(wire, amount, after, Wire.read_script(Cursor.Cursor{after}), width, consumed, prove_script(after, valid))
