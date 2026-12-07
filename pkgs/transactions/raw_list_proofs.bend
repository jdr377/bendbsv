import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/validated.bend as Val
import ./raw_input_proofs.bend as Inputs
import ./raw_output_proofs.bend as Outputs
import ./raw_payload_spec.bend as Model
import ./tx_bytes.bend as Wire

# The accumulator is the reverse of the consumed records. The invariant
# describes the still-unread records separately from that accumulator.
# RD-02 covers count and wire order. RP-02 is the local checked work bound.
def input_fold_sound(+fuel: Nat, +wire: +List<U32>, +acc: +List<Wire.TxInBytes>, r: Result<&2, &2, Wire.TxWireError, Wire.InputsOut>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Wire.InputsOut{full, Cursor.Cursor{rest}}}:
      &records: +List<Wire.TxInBytes> -> &spans: +List<Model.InputSpans> ->
        ({full == List.reverse.go(&2, Wire.TxInBytes, acc, records) : +List<Wire.TxInBytes>} &
         ({List.length(&2, Wire.TxInBytes, records) == fuel : Nat} &
          ({Model.input_spans(spans, records, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
           {Val.bytes_ok(rest) == True{} : Bool})))

def input_step_sound(+wire: +List<U32>, step: Wire.InputStep) -> Type:
  match step:
    case Wire.InputStepFail{_}:
      Unit
    case Wire.InputStep{record}:
      Inputs.input_sound(wire, Done{record})

def input_actual_step(+wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.TxInOut>,
  read: Inputs.input_sound(wire, r)) ->
  input_step_sound(wire, Wire.parse_inputs.step_of(r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{_}:
      read

def input_join(+q: Nat, +wire: +List<U32>, +acc: +List<Wire.TxInBytes>, +after: +List<U32>,
  +first: Wire.TxInBytes, +span: Model.InputSpans, r: Result<&2, &2, Wire.TxWireError, Wire.InputsOut>,
  first_consumed: {Model.input_span(span, first, Some{wire}) == Some{after} : Maybe<+List<U32>>},
  tail: input_fold_sound(q, after, first <> acc, r)) ->
  input_fold_sound(1n+q, wire, acc, r):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.InputsOut{full, Cursor.Cursor{+rest}}}:
      (+records, (+spans, (arranged, (length, (consumed, valid))))) = tail
      (first <> records, (span <> spans,
        (arranged, (Equal.cong(Nat, Nat, n => 1n+n, List.length(&2, Wire.TxInBytes, records), q, length),
         (Equal.trans(Maybe<+List<U32>>, Model.input_spans(span <> spans, first <> records, Some{wire}),
           Model.input_spans(spans, records, Some{after}), Some{rest},
           Equal.cong(Maybe<+List<U32>>, Maybe<+List<U32>>,
             suffix => Model.input_spans(spans, records, suffix),
             Model.input_span(span, first, Some{wire}), Some{after}, first_consumed), consumed), valid)))))

def input_more(+q: Nat, +wire: +List<U32>, +acc: +List<Wire.TxInBytes>, +first: Wire.TxInBytes, +after: +List<U32>,
  first_proof: Inputs.input_sound(wire, Done{Wire.TxInOut{first, Cursor.Cursor{after}}}),
  recurse: @rest:+List<U32> -> @seen:+List<Wire.TxInBytes> ->
    {Val.bytes_ok(rest) == True{} : Bool} ->
    input_fold_sound(q, rest, seen, Wire.parse_inputs.go(q, Cursor.Cursor{rest}, seen,
      Wire.parse_inputs.step_of(Wire.parse_input(Cursor.Cursor{rest}))))) ->
  input_fold_sound(1n+q, wire, acc, Wire.parse_inputs.go(q, Cursor.Cursor{after}, first <> acc, Wire.parse_inputs.step_of(Wire.parse_input(Cursor.Cursor{after})))):
  (span, (first_consumed, valid)) = first_proof
  input_join(q, wire, acc, after, first, span,
    Wire.parse_inputs.go(q, Cursor.Cursor{after}, first <> acc, Wire.parse_inputs.step_of(Wire.parse_input(Cursor.Cursor{after}))),
    first_consumed, recurse(after, first <> acc, valid))

def input_list_sound(+fuel: Nat, +wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.InputsOut>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Wire.InputsOut{records, Cursor.Cursor{rest}}}:
      &spans: +List<Model.InputSpans> ->
        ({List.length(&2, Wire.TxInBytes, records) == fuel : Nat} &
         ({Model.input_spans(spans, records, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
          {Val.bytes_ok(rest) == True{} : Bool}))

def input_from_empty(+fuel: Nat, +wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.InputsOut>,
  fold: input_fold_sound(fuel, wire, Nil{}, r)) -> input_list_sound(fuel, wire, r):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.InputsOut{+full, Cursor.Cursor{+rest}}}:
      (+records, (+spans, (arranged, (length, (consumed, valid))))) = fold
      (spans, Outputs.transport(+List<Wire.TxInBytes>, xs =>
        ({List.length(&2, Wire.TxInBytes, xs) == fuel : Nat} &
         ({Model.input_spans(spans, xs, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
          {Val.bytes_ok(rest) == True{} : Bool})),
        records, full, Equal.sym(+List<Wire.TxInBytes>, full, records, arranged), (length, (consumed, valid))))

# The accumulator is the reverse of the consumed records. The invariant
# describes the still-unread records separately from that accumulator.
# RD-02 covers count and wire order. RP-02 is the local checked work bound.
def output_fold_sound(+fuel: Nat, +wire: +List<U32>, +acc: +List<Wire.TxOutBytes>, r: Result<&2, &2, Wire.TxWireError, Wire.OutputsOut>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Wire.OutputsOut{full, Cursor.Cursor{rest}}}:
      &records: +List<Wire.TxOutBytes> -> &spans: +List<Model.OutputSpans> ->
        ({full == List.reverse.go(&2, Wire.TxOutBytes, acc, records) : +List<Wire.TxOutBytes>} &
         ({List.length(&2, Wire.TxOutBytes, records) == fuel : Nat} &
          ({Model.output_spans(spans, records, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
           {Val.bytes_ok(rest) == True{} : Bool})))

def output_step_sound(+wire: +List<U32>, step: Wire.OutputStep) -> Type:
  match step:
    case Wire.OutputStepFail{_}:
      Unit
    case Wire.OutputStep{record}:
      Outputs.output_sound(wire, Done{record})

def output_actual_step(+wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.TxOutOut>,
  read: Outputs.output_sound(wire, r)) ->
  output_step_sound(wire, Wire.parse_outputs.step_of(r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{_}:
      read

def output_join(+q: Nat, +wire: +List<U32>, +acc: +List<Wire.TxOutBytes>, +after: +List<U32>,
  +first: Wire.TxOutBytes, +span: Model.OutputSpans, r: Result<&2, &2, Wire.TxWireError, Wire.OutputsOut>,
  first_consumed: {Model.output_span(span, first, Some{wire}) == Some{after} : Maybe<+List<U32>>},
  tail: output_fold_sound(q, after, first <> acc, r)) ->
  output_fold_sound(1n+q, wire, acc, r):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.OutputsOut{full, Cursor.Cursor{+rest}}}:
      (+records, (+spans, (arranged, (length, (consumed, valid))))) = tail
      (first <> records, (span <> spans,
        (arranged, (Equal.cong(Nat, Nat, n => 1n+n, List.length(&2, Wire.TxOutBytes, records), q, length),
         (Equal.trans(Maybe<+List<U32>>, Model.output_spans(span <> spans, first <> records, Some{wire}),
           Model.output_spans(spans, records, Some{after}), Some{rest},
           Equal.cong(Maybe<+List<U32>>, Maybe<+List<U32>>,
             suffix => Model.output_spans(spans, records, suffix),
             Model.output_span(span, first, Some{wire}), Some{after}, first_consumed), consumed), valid)))))

def output_more(+q: Nat, +wire: +List<U32>, +acc: +List<Wire.TxOutBytes>, +first: Wire.TxOutBytes, +after: +List<U32>,
  first_proof: Outputs.output_sound(wire, Done{Wire.TxOutOut{first, Cursor.Cursor{after}}}),
  recurse: @rest:+List<U32> -> @seen:+List<Wire.TxOutBytes> ->
    {Val.bytes_ok(rest) == True{} : Bool} ->
    output_fold_sound(q, rest, seen, Wire.parse_outputs.go(q, Cursor.Cursor{rest}, seen,
      Wire.parse_outputs.step_of(Wire.parse_output(Cursor.Cursor{rest}))))) ->
  output_fold_sound(1n+q, wire, acc, Wire.parse_outputs.go(q, Cursor.Cursor{after}, first <> acc, Wire.parse_outputs.step_of(Wire.parse_output(Cursor.Cursor{after})))):
  (span, (first_consumed, valid)) = first_proof
  output_join(q, wire, acc, after, first, span,
    Wire.parse_outputs.go(q, Cursor.Cursor{after}, first <> acc, Wire.parse_outputs.step_of(Wire.parse_output(Cursor.Cursor{after}))),
    first_consumed, recurse(after, first <> acc, valid))

def output_list_sound(+fuel: Nat, +wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.OutputsOut>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Wire.OutputsOut{records, Cursor.Cursor{rest}}}:
      &spans: +List<Model.OutputSpans> ->
        ({List.length(&2, Wire.TxOutBytes, records) == fuel : Nat} &
         ({Model.output_spans(spans, records, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
          {Val.bytes_ok(rest) == True{} : Bool}))

def output_from_empty(+fuel: Nat, +wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.OutputsOut>,
  fold: output_fold_sound(fuel, wire, Nil{}, r)) -> output_list_sound(fuel, wire, r):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Wire.OutputsOut{+full, Cursor.Cursor{+rest}}}:
      (+records, (+spans, (arranged, (length, (consumed, valid))))) = fold
      (spans, Outputs.transport(+List<Wire.TxOutBytes>, xs =>
        ({List.length(&2, Wire.TxOutBytes, xs) == fuel : Nat} &
         ({Model.output_spans(spans, xs, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
          {Val.bytes_ok(rest) == True{} : Bool})),
        records, full, Equal.sym(+List<Wire.TxOutBytes>, full, records, arranged), (length, (consumed, valid))))