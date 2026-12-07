import Base
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Val
import ./raw_input_proofs.bend as Inputs
import ./raw_list_proofs.bend as Lists
import ./raw_output_proofs.bend as Readers
import ./raw_payload_spec.bend as Model
import ./tx_bytes.bend as Wire

# Relate a bounded count in the runtime fold to the model's U32 count.
# The proof steps over the word bits and the actual list. It never expands a
# symbolic word's magnitude into a sequence of successors.
def word_count_view(+n: Nat, +w: Word(n), value: Nat) -> Type:
  match value:
    case 0n:
      {Cmp.is_eq(Word.cmp(n, w, Word.zero(n))) == True{} : Bool}
    case 1n+p:
      ({Cmp.is_eq(Word.cmp(n, w, Word.zero(n))) == False{} : Bool} &
       {Word.to_nat(n, Word.adc(n, w, Word.zero(n), True{}, False{})) == p : Nat})

def double_count_view(+n: Nat, +tail: Word(n), +value: Nat, proof: word_count_view(n, tail, value)) ->
  word_count_view(1n+n, WCon{False{}, tail}, Nat.double(value)):
  match value:
    case 0n:
      Equal.trans(Bool, Cmp.is_eq(Word.cmp.fin(False{}, False{}, Word.cmp(n, tail, Word.zero(n)))),
        Cmp.is_eq(Word.cmp(n, tail, Word.zero(n))), True{},
        Readers.same_bit_cmp(False{}, Word.cmp(n, tail, Word.zero(n))), proof)
    case 1n+p:
      (nonzero, pred) = proof
      (Equal.trans(Bool, Cmp.is_eq(Word.cmp.fin(False{}, False{}, Word.cmp(n, tail, Word.zero(n)))),
        Cmp.is_eq(Word.cmp(n, tail, Word.zero(n))), False{},
        Readers.same_bit_cmp(False{}, Word.cmp(n, tail, Word.zero(n))), nonzero),
       Equal.cong(Nat, Nat, v => 1n+Nat.double(v),
         Word.to_nat(n, Word.adc(n, tail, Word.zero(n), True{}, False{})), p, pred))

def odd_count_view(+n: Nat, +tail: Word(n)) ->
  word_count_view(1n+n, WCon{True{}, tail}, 1n+Nat.double(Word.to_nat(n, tail))):
  (Readers.different_bit_cmp(True{}, Word.cmp(n, tail, Word.zero(n))),
   Equal.cong(Word(n), Nat, w => Nat.double(Word.to_nat(n, w)),
     Word.adc(n, tail, Word.zero(n), True{}, True{}), tail, Readers.adc_sub_zero(n, tail)))

def actual_word_count(+n: Nat, +w: Word(n)) -> word_count_view(n, w, Word.to_nat(n, w)):
  match n:
    case 0n:
      match w:
        case WNil{}:
          {==}
    case 1n+p:
      match w:
        case WCon{False{}, tail}:
          double_count_view(p, tail, Word.to_nat(p, tail), actual_word_count(p, tail))
        case WCon{True{}, tail}:
          odd_count_view(p, tail)

def adc_decrement(+n: Nat, +w: Word(1n+n)) ->
  {Word.adc(1n+n, w, Word.zero(1n+n), True{}, False{}) ==
   Word.sub(1n+n, w, WCon{True{}, Word.zero(n)}) : Word(1n+n)}:
  match w:
    case WCon{False{}, _}:
      {==}
    case WCon{True{}, _}:
      {==}

def count_view(+n: U32, value: Nat) -> Type:
  match value:
    case 0n:
      {U32.is_eq(n, 0) == True{} : Bool}
    case 1n+p:
      ({U32.is_eq(n, 0) == False{} : Bool} & {U32.to_nat((n - 1 : U32)) == p : Nat})

def count_word_view(+w: Word(32n), +value: Nat, proof: word_count_view(32n, w, value)) -> count_view(U32{w}, value):
  match value:
    case 0n:
      proof
    case 1n+p:
      (nonzero, pred) = proof
      (nonzero,
       Equal.trans(Nat,
         Word.to_nat(32n, Word.sub(32n, w, WCon{True{}, Word.zero(31n)})),
         Word.to_nat(32n, Word.adc(32n, w, Word.zero(32n), True{}, False{})), p,
         Equal.cong(Word(32n), Nat, v => Word.to_nat(32n, v),
           Word.sub(32n, w, WCon{True{}, Word.zero(31n)}),
           Word.adc(32n, w, Word.zero(32n), True{}, False{}),
           Equal.sym(Word(32n), Word.adc(32n, w, Word.zero(32n), True{}, False{}),
             Word.sub(32n, w, WCon{True{}, Word.zero(31n)}), adc_decrement(31n, w))),
         pred))

def actual_count_view(+n: U32) -> count_view(n, U32.to_nat(n)):
  match n:
    case U32{w}:
      count_word_view(w, Word.to_nat(32n, w), actual_word_count(32n, w))

def count_view_at(+n: U32, +size: Nat, exact: {size == U32.to_nat(n) : Nat}) -> count_view(n, size):
  Readers.transport(Nat, size => count_view(n, size), U32.to_nat(n), size,
    Equal.sym(Nat, size, U32.to_nat(n), exact), actual_count_view(n))

def count_model_more(-A: Data, +head: A, +tail: +List<A>, +n: U32,
  proof: count_view(n, 1n+List.length(&2, A, tail)),
  recurse: {List.length(&2, A, tail) == U32.to_nat((n - 1 : U32)) : Nat} ->
    {Model.has_count(A, tail, (n - 1 : U32)) == True{} : Bool}) ->
  {Model.has_count(A, head <> tail, n) == True{} : Bool}:
  (nonzero, pred) = proof
  %Equal.sym(Bool, U32.is_eq(n, 0), False{}, nonzero) :
    {Model.has_count_go(A, head <> tail, n, _) == True{} : Bool}
  %Readers.decrement_zero(n) : {Model.has_count_go(A, tail, (n - 1 : U32), _) == True{} : Bool}
  recurse(Equal.sym(Nat, U32.to_nat((n - 1 : U32)), List.length(&2, A, tail), pred))

def count_model(-A: Data, +xs: +List<A>, +n: U32, exact: {List.length(&2, A, xs) == U32.to_nat(n) : Nat}) ->
  {Model.has_count(A, xs, n) == True{} : Bool}:
  match xs:
    case Nil{}:
      count_view_at(n, 0n, exact)
    case h <> t:
      count_model_more(A, h, t, n, count_view_at(n, 1n+List.length(&2, A, t), exact),
        next => count_model(A, t, (n - 1 : U32), next))
def count_read_evidence(+wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.CountOut>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Wire.CountOut{count, Cursor.Cursor{after}}}:
      &prefix: +List<U32> -> &word: U32 ->
        ({count == U32.to_nat(word) : Nat} &
         ({Model.compact_value(prefix) == Some{word} : Maybe<U32>} &
          ({Model.consume(prefix, wire) == Some{after} : Maybe<+List<U32>>} &
           {Val.bytes_ok(after) == True{} : Bool})))

def count_read_narrow(+wire: +List<U32>, +lo: U32, +hi: U32, +after: +List<U32>,
  narrow: Bool, fits: Bool, proof: Readers.compact_narrow_evidence(narrow, lo, after, wire)) ->
  count_read_evidence(wire, Wire.read_count.narrow.go(narrow, fits, U64.U64{lo, hi}, Cursor.Cursor{after})):
  match narrow fits:
    case False{} _:
      Unit{}
    case True{} False{}:
      Unit{}
    case True{} True{}:
      (prefix, (value, (consumed, valid))) = proof
      (prefix, (lo, ({==}, (value, (consumed, valid)))))

def count_read_compact(+wire: +List<U32>, r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
  proof: Readers.compact_sound(wire, r)) -> count_read_evidence(wire, Wire.read_count.go(r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{CompactSize.CompactOut{U64.U64{+lo, +hi}, Cursor.Cursor{+after}}}:
      +narrow = U32.is_eq(hi, 0)
      count_read_narrow(wire, lo, hi, after, narrow, Cursor.fits(after, lo),
        Readers.narrow_observation_view(wire, lo, after, narrow, proof))

def CountCertificate() -> Type:
  @wire:+List<U32> -> {Val.bytes_ok(wire) == True{} : Bool} ->
    count_read_evidence(wire, Wire.read_count(Cursor.Cursor{wire}))

def InputListCertificate() -> Type:
  @count:Nat -> @wire:+List<U32> -> {Val.bytes_ok(wire) == True{} : Bool} ->
    Lists.input_list_sound(count, wire, Wire.parse_inputs(Cursor.Cursor{wire}, count))

def OutputListCertificate() -> Type:
  @count:Nat -> @wire:+List<U32> -> {Val.bytes_ok(wire) == True{} : Bool} ->
    Lists.output_list_sound(count, wire, Wire.parse_outputs(Cursor.Cursor{wire}, count))

def exact_decode(+wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.TransactionBytes>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{tx}:
      &spans: Model.PayloadSpans -> {Model.holds(wire, tx, spans) == True{} : Bool}

def spend_span(+span: +List<U32>, current: Maybe<+List<U32>>, +intermediate: +List<U32>, +suffix: +List<U32>,
  prev: {current == Some{intermediate} : Maybe<+List<U32>>},
  next: {Model.consume(span, intermediate) == Some{suffix} : Maybe<+List<U32>>}) ->
  {Model.consume_next(span, current) == Some{suffix} : Maybe<+List<U32>>}:
  Equal.trans(Maybe<+List<U32>>, Model.consume_next(span, current), Model.consume(span, intermediate), Some{suffix},
    Equal.cong(Maybe<+List<U32>>, Maybe<+List<U32>>, r => Model.consume_next(span, r),
      current, Some{intermediate}, prev), next)

def after_version(+wire: +List<U32>, +v: +List<U32>) -> Maybe<+List<U32>>:
  Model.consume(v, wire)

def after_input_count(+wire: +List<U32>, +v: +List<U32>, +ni: +List<U32>) -> Maybe<+List<U32>>:
  Model.consume_next(ni, after_version(wire, v))

def after_inputs(+wire: +List<U32>, +v: +List<U32>, +ni: +List<U32>, +spans: +List<Model.InputSpans>, +ins: +List<Wire.TxInBytes>) -> Maybe<+List<U32>>:
  Model.input_spans(spans, ins, after_input_count(wire, v, ni))

def after_output_count(+wire: +List<U32>, +v: +List<U32>, +ni: +List<U32>, +ispans: +List<Model.InputSpans>,
  +ins: +List<Wire.TxInBytes>, +no: +List<U32>) -> Maybe<+List<U32>>:
  Model.consume_next(no, after_inputs(wire, v, ni, ispans, ins))

def after_outputs(+wire: +List<U32>, +v: +List<U32>, +ni: +List<U32>, +ispans: +List<Model.InputSpans>,
  +ins: +List<Wire.TxInBytes>, +no: +List<U32>, +ospans: +List<Model.OutputSpans>, +outs: +List<Wire.TxOutBytes>) -> Maybe<+List<U32>>:
  Model.output_spans(ospans, outs, after_output_count(wire, v, ni, ispans, ins, no))

def count_value_model(-A: Data, +xs: +List<A>, +prefix: +List<U32>, +word: U32, +n: Nat,
  length: {List.length(&2, A, xs) == n : Nat}, converted: {n == U32.to_nat(word) : Nat},
  value: {Model.compact_value(prefix) == Some{word} : Maybe<U32>}) ->
  {Model.count_matches(A, xs, Model.compact_value(prefix)) == True{} : Bool}:
  %Equal.sym(Maybe<U32>, Model.compact_value(prefix), Some{word}, value) :
    {Model.count_matches(A, xs, _) == True{} : Bool}
  count_model(A, xs, word, Equal.trans(Nat, List.length(&2, A, xs), n, U32.to_nat(word), length, converted))

def final_fields(+wire: +List<U32>, +version: U32, +ins: +List<Wire.TxInBytes>, +outs: +List<Wire.TxOutBytes>, +locktime: U32,
  +v: +List<U32>, +ni: +List<U32>, +ispans: +List<Model.InputSpans>, +no: +List<U32>, +ospans: +List<Model.OutputSpans>, +lock: +List<U32>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool}, v_ok: {Model.word_matches(v, version) == True{} : Bool},
  ni_ok: {Model.count_matches(Wire.TxInBytes, ins, Model.compact_value(ni)) == True{} : Bool},
  no_ok: {Model.count_matches(Wire.TxOutBytes, outs, Model.compact_value(no)) == True{} : Bool},
  lock_ok: {Model.word_matches(lock, locktime) == True{} : Bool},
  consumed: {Model.consume_next(lock, after_outputs(wire, v, ni, ispans, ins, no, ospans, outs)) == Some{Nil{}} : Maybe<+List<U32>>}) ->
  {Model.holds(wire, Wire.TransactionBytes{version, ins, outs, locktime},
    Model.PayloadSpans{v, ni, ispans, no, ospans, lock}) == True{} : Bool}:
  +a = Model.word_matches(v, version)
  +b = Model.word_matches(lock, locktime)
  +c = Model.count_matches(Wire.TxInBytes, ins, Model.compact_value(ni))
  +d = Model.count_matches(Wire.TxOutBytes, outs, Model.compact_value(no))
  +end = Model.done(Model.consume_next(lock, after_outputs(wire, v, ni, ispans, ins, no, ospans, outs)))
  Inputs.and_intro(Val.bytes_ok(wire), a && b && c && d && end, byte_ok,
    Inputs.and_intro(a && b && c && d, end,
      Inputs.and_intro(a && b && c, d, Inputs.and_intro(a && b, c, Inputs.and_intro(a, b, v_ok, lock_ok), ni_ok), no_ok),
      Equal.cong(Maybe<+List<U32>>, Bool, Model.done,
        Model.consume_next(lock, after_outputs(wire, v, ni, ispans, ins, no, ospans, outs)), Some{Nil{}}, consumed)))
def decoder_lock_rest(+wire: +List<U32>, +version: U32, +ins: +List<Wire.TxInBytes>, +outs: +List<Wire.TxOutBytes>, +locktime: U32,
  +v: +List<U32>, +ni: +List<U32>, +ispans: +List<Model.InputSpans>, +no: +List<U32>, +ospans: +List<Model.OutputSpans>,
  +lock: +List<U32>, +rest: +List<U32>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool}, v_ok: {Model.word_matches(v, version) == True{} : Bool},
  ni_ok: {Model.count_matches(Wire.TxInBytes, ins, Model.compact_value(ni)) == True{} : Bool},
  no_ok: {Model.count_matches(Wire.TxOutBytes, outs, Model.compact_value(no)) == True{} : Bool},
  lock_ok: {Model.word_matches(lock, locktime) == True{} : Bool},
  consumed: {Model.consume_next(lock, after_outputs(wire, v, ni, ispans, ins, no, ospans, outs)) == Some{rest} : Maybe<+List<U32>>}) ->
  exact_decode(wire, Wire.deserialize_checked.done(version, ins, outs, locktime, Cursor.Cursor{rest})):
  match rest:
    case Nil{}:
      (Model.PayloadSpans{v, ni, ispans, no, ospans, lock},
       final_fields(wire, version, ins, outs, locktime, v, ni, ispans, no, ospans, lock,
         byte_ok, v_ok, ni_ok, no_ok, lock_ok, consumed))
    case _ <> _:
      Unit{}

def decoder_locktime(+wire: +List<U32>, +version: U32, +ins: +List<Wire.TxInBytes>, +outs: +List<Wire.TxOutBytes>,
  +v: +List<U32>, +ni: +List<U32>, +ispans: +List<Model.InputSpans>, +no: +List<U32>, +ospans: +List<Model.OutputSpans>,
  +after: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Cursor.CursorU32>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool}, v_ok: {Model.word_matches(v, version) == True{} : Bool},
  ni_ok: {Model.count_matches(Wire.TxInBytes, ins, Model.compact_value(ni)) == True{} : Bool},
  no_ok: {Model.count_matches(Wire.TxOutBytes, outs, Model.compact_value(no)) == True{} : Bool},
  spent: {after_outputs(wire, v, ni, ispans, ins, no, ospans, outs) == Some{after} : Maybe<+List<U32>>},
  read: Inputs.word_read_evidence(after, r)) ->
  exact_decode(wire, Wire.deserialize_checked.locktime(version, ins, outs, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorU32{locktime, Cursor.Cursor{+rest}}}:
      (+span, (value, (consumed, _))) = read
      decoder_lock_rest(wire, version, ins, outs, locktime, v, ni, ispans, no, ospans, span, rest,
        byte_ok, v_ok, ni_ok, no_ok, value,
        spend_span(span, after_outputs(wire, v, ni, ispans, ins, no, ospans, outs), after, rest, spent, consumed))

def decoder_outputs(+wire: +List<U32>, +version: U32, +ins: +List<Wire.TxInBytes>,
  +v: +List<U32>, +ni: +List<U32>, +ispans: +List<Model.InputSpans>, +no: +List<U32>, +word: U32, +count: Nat,
  +after: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.OutputsOut>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool}, v_ok: {Model.word_matches(v, version) == True{} : Bool},
  ni_ok: {Model.count_matches(Wire.TxInBytes, ins, Model.compact_value(ni)) == True{} : Bool},
  converted: {count == U32.to_nat(word) : Nat}, value: {Model.compact_value(no) == Some{word} : Maybe<U32>},
  spent: {after_output_count(wire, v, ni, ispans, ins, no) == Some{after} : Maybe<+List<U32>>},
  read: Lists.output_list_sound(count, after, r), prove_lock: Inputs.WordCertificate()) ->
  exact_decode(wire, Wire.deserialize_checked.outputs_go(version, ins, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.OutputsOut{+outs, Cursor.Cursor{+rest}}}:
      (+ospans, (length, (consumed, valid))) = read
      decoder_locktime(wire, version, ins, outs, v, ni, ispans, no, ospans, rest, Wire.read_fixed_u32(Cursor.Cursor{rest}),
        byte_ok, v_ok, ni_ok, count_value_model(Wire.TxOutBytes, outs, no, word, count, length, converted, value),
        Equal.trans(Maybe<+List<U32>>, after_outputs(wire, v, ni, ispans, ins, no, ospans, outs),
          Model.output_spans(ospans, outs, Some{after}), Some{rest},
          Equal.cong(Maybe<+List<U32>>, Maybe<+List<U32>>, current => Model.output_spans(ospans, outs, current),
            after_output_count(wire, v, ni, ispans, ins, no), Some{after}, spent), consumed),
        prove_lock(rest, valid))

def decoder_output_count(+wire: +List<U32>, +version: U32, +ins: +List<Wire.TxInBytes>,
  +v: +List<U32>, +ni: +List<U32>, +ispans: +List<Model.InputSpans>, +after: +List<U32>,
  r: Result<&2, &2, Wire.TxWireError, Wire.CountOut>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool}, v_ok: {Model.word_matches(v, version) == True{} : Bool},
  ni_ok: {Model.count_matches(Wire.TxInBytes, ins, Model.compact_value(ni)) == True{} : Bool},
  spent: {after_inputs(wire, v, ni, ispans, ins) == Some{after} : Maybe<+List<U32>>},
  read: count_read_evidence(after, r), prove_outputs: OutputListCertificate(), prove_lock: Inputs.WordCertificate()) ->
  exact_decode(wire, Wire.deserialize_checked.step_n_out(version, ins, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.CountOut{+count, Cursor.Cursor{+rest}}}:
      (+no, (word, (converted, (value, (consumed, valid))))) = read
      decoder_outputs(wire, version, ins, v, ni, ispans, no, word, count, rest, Wire.parse_outputs(Cursor.Cursor{rest}, count),
        byte_ok, v_ok, ni_ok, converted, value,
        spend_span(no, after_inputs(wire, v, ni, ispans, ins), after, rest, spent, consumed),
        prove_outputs(count, rest, valid), prove_lock)

def decoder_inputs(+wire: +List<U32>, +version: U32, +v: +List<U32>, +ni: +List<U32>, +word: U32, +count: Nat, +after: +List<U32>,
  r: Result<&2, &2, Wire.TxWireError, Wire.InputsOut>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool}, v_ok: {Model.word_matches(v, version) == True{} : Bool},
  converted: {count == U32.to_nat(word) : Nat}, value: {Model.compact_value(ni) == Some{word} : Maybe<U32>},
  spent: {after_input_count(wire, v, ni) == Some{after} : Maybe<+List<U32>>},
  read: Lists.input_list_sound(count, after, r), prove_no: CountCertificate(),
  prove_outputs: OutputListCertificate(), prove_lock: Inputs.WordCertificate()) ->
  exact_decode(wire, Wire.deserialize_checked.inputs_go(version, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.InputsOut{+ins, Cursor.Cursor{+rest}}}:
      (+ispans, (length, (consumed, valid))) = read
      decoder_output_count(wire, version, ins, v, ni, ispans, rest, Wire.read_count(Cursor.Cursor{rest}),
        byte_ok, v_ok, count_value_model(Wire.TxInBytes, ins, ni, word, count, length, converted, value),
        Equal.trans(Maybe<+List<U32>>, after_inputs(wire, v, ni, ispans, ins),
          Model.input_spans(ispans, ins, Some{after}), Some{rest},
          Equal.cong(Maybe<+List<U32>>, Maybe<+List<U32>>, current => Model.input_spans(ispans, ins, current),
            after_input_count(wire, v, ni), Some{after}, spent), consumed),
        prove_no(rest, valid), prove_outputs, prove_lock)

def decoder_input_count(+wire: +List<U32>, +version: U32, +v: +List<U32>, +after: +List<U32>,
  r: Result<&2, &2, Wire.TxWireError, Wire.CountOut>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool}, v_ok: {Model.word_matches(v, version) == True{} : Bool},
  spent: {after_version(wire, v) == Some{after} : Maybe<+List<U32>>},
  read: count_read_evidence(after, r), prove_inputs: InputListCertificate(), prove_no: CountCertificate(),
  prove_outputs: OutputListCertificate(), prove_lock: Inputs.WordCertificate()) ->
  exact_decode(wire, Wire.deserialize_checked.n_in_go(version, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.CountOut{+count, Cursor.Cursor{+rest}}}:
      (+ni, (word, (converted, (value, (consumed, valid))))) = read
      decoder_inputs(wire, version, v, ni, word, count, rest, Wire.parse_inputs(Cursor.Cursor{rest}, count),
        byte_ok, v_ok, converted, value, spend_span(ni, after_version(wire, v), after, rest, spent, consumed),
        prove_inputs(count, rest, valid), prove_no, prove_outputs, prove_lock)

def decoder_version(+wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Cursor.CursorU32>,
  byte_ok: {Val.bytes_ok(wire) == True{} : Bool},
  read: Inputs.word_read_evidence(wire, r), prove_ni: CountCertificate(), prove_inputs: InputListCertificate(),
  prove_no: CountCertificate(), prove_outputs: OutputListCertificate(), prove_lock: Inputs.WordCertificate()) ->
  exact_decode(wire, Wire.deserialize_checked.version(r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorU32{version, Cursor.Cursor{+rest}}}:
      (span, (value, (consumed, valid))) = read
      decoder_input_count(wire, version, span, rest, Wire.read_count(Cursor.Cursor{rest}),
        byte_ok, value, consumed, prove_ni(rest, valid), prove_inputs, prove_no, prove_outputs, prove_lock)


def copy_true(+b: Bool, e: {b == True{} : Bool}) -> ({b == True{} : Bool} & {b == True{} : Bool}):
  %Equal.sym(Bool, b, True{}, e) : ({_ == True{} : Bool} & {_ == True{} : Bool})
  ({==}, {==})

def decoder_validated(+wire: +List<U32>, checks: ({Val.bytes_ok(wire) == True{} : Bool} & {Val.bytes_ok(wire) == True{} : Bool}),
  prove_version: Inputs.WordCertificate(), prove_ni: CountCertificate(), prove_inputs: InputListCertificate(),
  prove_no: CountCertificate(), prove_outputs: OutputListCertificate(), prove_lock: Inputs.WordCertificate()) ->
  exact_decode(wire, Wire.deserialize_checked.go(Cursor.Cursor{wire})):
  (byte_ok, read_ok) = checks
  decoder_version(wire, Wire.read_fixed_u32(Cursor.Cursor{wire}), byte_ok, prove_version(wire, read_ok),
    prove_ni, prove_inputs, prove_no, prove_outputs, prove_lock)

def decoder_checked_cursor(+wire: +List<U32>, ok: Bool, linked: {Val.bytes_ok(wire) == ok : Bool},
  prove_version: Inputs.WordCertificate(), prove_ni: CountCertificate(), prove_inputs: InputListCertificate(),
  prove_no: CountCertificate(), prove_outputs: OutputListCertificate(), prove_lock: Inputs.WordCertificate()) ->
  exact_decode(wire, Wire.deserialize_checked.new(Cursor.new_cursor_go(wire, ok))):
  match ok:
    case False{}:
      Unit{}
    case True{}:
      decoder_validated(wire, copy_true(Val.bytes_ok(wire), linked), prove_version, prove_ni, prove_inputs,
        prove_no, prove_outputs, prove_lock)