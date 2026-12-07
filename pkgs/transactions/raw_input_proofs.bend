import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/validated.bend as Val
import ./raw_payload_spec.bend as Model
import ./raw_output_proofs.bend as Readers
import ./outpoint.bend as Prevout
import ./tx_bytes.bend as Wire

# RD-01 and RD-03. Interpret the consumed four-byte span in little endian.
def word_read_evidence(+wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Cursor.CursorU32>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Cursor.CursorU32{n, Cursor.Cursor{rest}}}:
      &span: +List<U32> ->
        ({Model.word_matches(span, n) == True{} : Bool} &
         ({Model.consume(span, wire) == Some{rest} : Maybe<+List<U32>>} &
          {Val.bytes_ok(rest) == True{} : Bool}))

def WordCertificate() -> Type:
  @wire:+List<U32> ->
    {Val.bytes_ok(wire) == True{} : Bool} ->
    word_read_evidence(wire, Wire.read_fixed_u32(Cursor.Cursor{wire}))

# RD-03. On production success, the model validates the untouched previous
# hash, LE32 index and sequence, unlocking script, and exact remaining cursor.
def input_sound(+wire: +List<U32>, r: Result<&2, &2, Wire.TxWireError, Wire.TxInOut>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Wire.TxInOut{inp, Cursor.Cursor{rest}}}:
      &spans: Model.InputSpans ->
        ({Model.input_span(spans, inp, Some{wire}) == Some{rest} : Maybe<+List<U32>>} &
         {Val.bytes_ok(rest) == True{} : Bool})

def and_intro(+a: Bool, +b: Bool, left: {a == True{} : Bool}, right: {b == True{} : Bool}) ->
  {Bool.and(a, b) == True{} : Bool}:
  %Equal.sym(Bool, a, True{}, left) : {Bool.and(_, b) == True{} : Bool}
  right

def input_fields(+wire: +List<U32>, +hash: +List<U32>, +index: +List<U32>, +len: +List<U32>, +script: +List<U32>, +seq: +List<U32>,
  +vout: U32, +sequence: U32, +after_hash: +List<U32>, +after_index: +List<U32>, +after_script: +List<U32>, +rest: +List<U32>,
  ok: {(Model.has_count(U32, hash, 32) && Model.word_matches(index, vout) &&
         Model.count_matches(U32, script, Model.compact_value(len)) && Model.word_matches(seq, sequence)) == True{} : Bool},
  hash_read: {Model.consume(hash, wire) == Some{after_hash} : Maybe<+List<U32>>},
  index_read: {Model.consume(index, after_hash) == Some{after_index} : Maybe<+List<U32>>},
  script_read: {Model.consume_next(script, Model.consume(len, after_index)) == Some{after_script} : Maybe<+List<U32>>},
  seq_read: {Model.consume(seq, after_script) == Some{rest} : Maybe<+List<U32>>}) ->
  {Model.input_span(Model.InputSpans{index, len, seq},
     Wire.TxInBytes{Prevout.Outpoint{hash, vout}, script, sequence}, Some{wire}) == Some{rest} : Maybe<+List<U32>>}:
  +passes = Model.has_count(U32, hash, 32) && Model.word_matches(index, vout) &&
    Model.count_matches(U32, script, Model.compact_value(len)) && Model.word_matches(seq, sequence)
  %Equal.sym(Bool, passes, True{}, ok) :
    {Model.keep(_, Model.consume_next(seq, Model.consume_next(script,
      Model.consume_next(len, Model.consume_next(index, Model.consume(hash, wire)))))) == Some{rest} : Maybe<+List<U32>>}
  %Equal.sym(Maybe<+List<U32>>, Model.consume(hash, wire), Some{after_hash}, hash_read) :
    {Model.consume_next(seq, Model.consume_next(script, Model.consume_next(len, Model.consume_next(index, _)))) ==
      Some{rest} : Maybe<+List<U32>>}
  %Equal.sym(Maybe<+List<U32>>, Model.consume(index, after_hash), Some{after_index}, index_read) :
    {Model.consume_next(seq, Model.consume_next(script, Model.consume_next(len, _))) == Some{rest} : Maybe<+List<U32>>}
  %Equal.sym(Maybe<+List<U32>>, Model.consume_next(script, Model.consume(len, after_index)), Some{after_script}, script_read) :
    {Model.consume_next(seq, _) == Some{rest} : Maybe<+List<U32>>}
  seq_read

def input_finish_seq(+wire: +List<U32>, +hash: +List<U32>, +index: +List<U32>, +len: +List<U32>, +script: +List<U32>, +vout: U32,
  +after_hash: +List<U32>, +after_index: +List<U32>, +after_script: +List<U32>,
  r: Result<&2, &2, Wire.TxWireError, Cursor.CursorU32>,
  hash_count: {Model.has_count(U32, hash, 32) == True{} : Bool},
  index_word: {Model.word_matches(index, vout) == True{} : Bool},
  script_count: {Model.count_matches(U32, script, Model.compact_value(len)) == True{} : Bool},
  hash_read: {Model.consume(hash, wire) == Some{after_hash} : Maybe<+List<U32>>},
  index_read: {Model.consume(index, after_hash) == Some{after_index} : Maybe<+List<U32>>},
  script_read: {Model.consume_next(script, Model.consume(len, after_index)) == Some{after_script} : Maybe<+List<U32>>},
  read: word_read_evidence(after_script, r)) ->
  input_sound(wire, Wire.parse_input.seq(hash, vout, script, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorU32{+sequence, Cursor.Cursor{+rest}}}:
      (+seq, (seq_word, (seq_read, valid))) = read
      +h = Model.has_count(U32, hash, 32)
      +i = Model.word_matches(index, vout)
      +s = Model.count_matches(U32, script, Model.compact_value(len))
      +q = Model.word_matches(seq, sequence)
      checks = and_intro(((h && i) && s), q, and_intro(h && i, s, and_intro(h, i, hash_count, index_word), script_count), seq_word)
      (Model.InputSpans{index, len, seq},
        (input_fields(wire, hash, index, len, script, seq, vout, sequence, after_hash, after_index, after_script, rest,
          checks, hash_read, index_read, script_read, seq_read), valid))

def input_finish_script(+wire: +List<U32>, +hash: +List<U32>, +index: +List<U32>, +vout: U32,
  +after_hash: +List<U32>, +after_index: +List<U32>,
  r: Result<&2, &2, Wire.TxWireError, Cursor.CursorExact>,
  hash_count: {Model.has_count(U32, hash, 32) == True{} : Bool},
  index_word: {Model.word_matches(index, vout) == True{} : Bool},
  hash_read: {Model.consume(hash, wire) == Some{after_hash} : Maybe<+List<U32>>},
  index_read: {Model.consume(index, after_hash) == Some{after_index} : Maybe<+List<U32>>},
  spec: Readers.script_sound(after_index, r),
  word: WordCertificate()) ->
  input_sound(wire, Wire.parse_input.script(hash, vout, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{+script, Cursor.Cursor{+after_script}}}:
      (len, (script_count, (script_read, valid))) = spec
      input_finish_seq(wire, hash, index, len, script, vout, after_hash, after_index, after_script,
        Wire.read_fixed_u32(Cursor.Cursor{after_script}), hash_count, index_word, script_count, hash_read, index_read,
        script_read, word(after_script, valid))

def input_finish_index(+wire: +List<U32>, +hash: +List<U32>, +after_hash: +List<U32>,
  r: Result<&2, &2, Wire.TxWireError, Cursor.CursorU32>,
  hash_count: {Model.has_count(U32, hash, 32) == True{} : Bool},
  hash_read: {Model.consume(hash, wire) == Some{after_hash} : Maybe<+List<U32>>},
  spec: word_read_evidence(after_hash, r),
  script: Readers.ScriptCertificate(), word: WordCertificate()) ->
  input_sound(wire, Wire.parse_input.vout(hash, r)):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorU32{vout, Cursor.Cursor{+after_index}}}:
      (index, (index_word, (index_read, valid))) = spec
      input_finish_script(wire, hash, index, vout, after_hash, after_index, Wire.read_script(Cursor.Cursor{after_index}),
        hash_count, index_word, hash_read, index_read, script(after_index, valid), word)

def input_finish_hash(+wire: +List<U32>, r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  spec: Readers.exact_sound_go(32, wire, r), index: WordCertificate(), script: Readers.ScriptCertificate(),
  seq: WordCertificate()) ->
  input_sound(wire, Wire.parse_input.txid_go(Wire.read_txid_exact.go(r))):
  match r:
    case Fail{_}:
      Unit{}
    case Done{Cursor.CursorExact{hash, Cursor.Cursor{+after_hash}}}:
      (width, (hash_read, valid)) = spec
      input_finish_index(wire, hash, after_hash, Wire.read_fixed_u32(Cursor.Cursor{after_hash}), width,
        hash_read, index(after_hash, valid), script, seq)