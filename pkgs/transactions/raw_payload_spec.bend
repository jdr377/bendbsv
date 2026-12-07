import Base
import ../primitives/validated.bend as V
import ./outpoint.bend as Prevout
import ./tx_bytes.bend as Wire

# Witnesses supply the wire spelling of each integer. The corresponding record
# supplies the opaque hash, amount and script bytes. The relation checks both
# against the payload, independently of the production reader and serializer.
type InputSpans is Data:
  InputSpans{index: +List<U32>, length: +List<U32>, sequence: +List<U32>}

type OutputSpans is Data:
  OutputSpans{length: +List<U32>}

type PayloadSpans is Data:
  PayloadSpans{
    version: +List<U32>,
    input_count: +List<U32>,
    inputs: +List<InputSpans>,
    output_count: +List<U32>,
    outputs: +List<OutputSpans>,
    locktime: +List<U32>
  }

# RD-01, RD-03, RD-04. The enclosing relation validates the byte domain.
def le16(a: U32, b: U32) -> U32:
  (a + b * 256 : U32)

def le32(a: U32, b: U32, c: U32, d: U32) -> U32:
  (a + b * 256 + c * 65536 + d * 16777216 : U32)

def word_matches(+span: +List<U32>, value: U32) -> Bool:
  match span:
    case [a, b, c, d]:
      U32.is_eq(le32(a, b, c, d), value)
    case _:
      False{}

def word_if(ok: Bool, value: U32) -> Maybe<U32>:
  match ok:
    case True{}:
      Some{value}
    case False{}:
      None{}

def compact_u16_value(ok: Bool, +n: U32) -> Maybe<U32>:
  match ok:
    case True{}:
      word_if(U32.is_lt(252, n), n)
    case False{}:
      None{}

def compact_u32_value(ok: Bool, +n: U32) -> Maybe<U32>:
  match ok:
    case True{}:
      word_if(U32.is_lt(65535, n), n)
    case False{}:
      None{}

# Multi-byte forms have a fixed tag, an exact width and octet-valued fields.
def compact_multi(+span: +List<U32>) -> Maybe<U32>:
  match span:
    case [253, +a, +b]:
      compact_u16_value(V.bytes_ok([a, b]), le16(a, b))
    case [254, +a, +b, +c, +d]:
      compact_u32_value(V.bytes_ok([a, b, c, d]), le32(a, b, c, d))
    case _:
      None{}

# RD-02, RP-01, RP-02. A canonical nine-byte value exceeds this profile.
# Select the singleton by list shape before comparing any tag.
def compact_value(+span: +List<U32>) -> Maybe<U32>:
  match span:
    case [a]:
      word_if(U32.is_lt(a, 253), a)
    case _:
      compact_multi(span)

# Recurse over actual elements. A declared width never constructs a large Nat.
def has_count_go(-A: Data, +xs: +List<A>, +n: U32, zero: Bool) -> Bool:
  match xs zero:
    case Nil{} _:
      zero
    case _ <> tail True{}:
      False{}
    case _ <> tail False{}:
      has_count_go(A, tail, (n - 1 : U32), U32.is_eq(n, 1))

def has_count(-A: Data, +xs: +List<A>, +n: U32) -> Bool:
  has_count_go(A, xs, n, U32.is_eq(n, 0))

def count_matches(-A: Data, +xs: +List<A>, decoded: Maybe<U32>) -> Bool:
  match decoded:
    case None{}:
      False{}
    case Some{n}:
      has_count(A, xs, n)

def consume_go(+span: +List<U32>, +wire: +List<U32>, equal: Bool) -> Maybe<+List<U32>>:
  match span wire equal:
    case _ _ False{}:
      None{}
    case Nil{} _ True{}:
      Some{wire}
    case a <> more b <> rest True{}:
      consume_go(more, rest, U32.is_eq(a, b))
    case _ _ True{}:
      None{}

def consume(+span: +List<U32>, +wire: +List<U32>) -> Maybe<+List<U32>>:
  consume_go(span, wire, True{})

def keep(ok: Bool, value: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match ok:
    case True{}:
      value
    case False{}:
      None{}

def consume_next(+span: +List<U32>, current: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match current:
    case Some{wire}:
      consume(span, wire)
    case None{}:
      None{}

def done(current: Maybe<+List<U32>>) -> Bool:
  match current:
    case Some{Nil{}}:
      True{}
    case _:
      False{}

# RD-03. Check all the field spans of one input and return the unused suffix.
def input_span(spans: InputSpans, inp: Wire.TxInBytes, wire: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match spans inp:
    case InputSpans{+index, +length, +sequence} Wire.TxInBytes{Prevout.Outpoint{+hash, vout}, +script, seq}:
      hash_ok index_ok = has_count(U32, hash, 32) word_matches(index, vout)
      len_ok seq_ok = count_matches(U32, script, compact_value(length)) word_matches(sequence, seq)
      after_hash = consume_next(hash, wire)
      after_index = consume_next(index, after_hash)
      after_length = consume_next(length, after_index)
      after_script = consume_next(script, after_length)
      keep(hash_ok && index_ok && len_ok && seq_ok, consume_next(sequence, after_script))

# RD-04. Preserve the eight amount bytes in wire order.
def output_span(spans: OutputSpans, out: Wire.TxOutBytes, wire: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match spans out:
    case OutputSpans{+length} Wire.TxOutBytes{+amount, +script}:
      amount_ok len_ok = has_count(U32, amount, 8) count_matches(U32, script, compact_value(length))
      after_amount = consume_next(amount, wire)
      after_length = consume_next(length, after_amount)
      keep(amount_ok && len_ok, consume_next(script, after_length))

def input_spans(+spans: +List<InputSpans>, +inputs: +List<Wire.TxInBytes>, wire: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match spans inputs:
    case Nil{} Nil{}:
      wire
    case span <> more inp <> rest:
      input_spans(more, rest, input_span(span, inp, wire))
    case _ _:
      None{}

def output_spans(+spans: +List<OutputSpans>, +outputs: +List<Wire.TxOutBytes>, wire: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match spans outputs:
    case Nil{} Nil{}:
      wire
    case span <> more out <> rest:
      output_spans(more, rest, output_span(span, out, wire))
    case _ _:
      None{}

def fields_match(spans: PayloadSpans, tx: Wire.TransactionBytes, +wire: +List<U32>) -> Bool:
  match spans tx:
    case PayloadSpans{+v, +ni, ins, +no, outs, +lock} Wire.TransactionBytes{version, +inputs, +outputs, locktime}:
      version_ok locktime_ok = word_matches(v, version) word_matches(lock, locktime)
      ni_ok no_ok = count_matches(Wire.TxInBytes, inputs, compact_value(ni)) count_matches(Wire.TxOutBytes, outputs, compact_value(no))
      after_version = consume(v, wire)
      after_ni = consume_next(ni, after_version)
      after_inputs = input_spans(ins, inputs, after_ni)
      after_no = consume_next(no, after_inputs)
      after_outputs = output_spans(outs, outputs, after_no)
      (version_ok && locktime_ok && ni_ok && no_ok && done(consume_next(lock, after_outputs)))

# RP-03, RP-04. Check every byte and consume the entire single payload.
def holds(+wire: +List<U32>, tx: Wire.TransactionBytes, spans: PayloadSpans) -> Bool:
  (V.bytes_ok(wire) && fields_match(spans, tx, wire))
