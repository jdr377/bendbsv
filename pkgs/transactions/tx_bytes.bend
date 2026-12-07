import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ../primitives/u64.bend as U64
import ../primitives/cursor.bend as Cursor
import ../primitives/compactsize.bend as CompactSize
import ../primitives/hash.bend as Hash
import ./outpoint.bend as Prevout

# ==============================================================================
# BRC-12 raw transactions, checked (bsv-plan-raw-wire)
#
# Reference: ReferenceRepos/BRCs/transactions/0012.md
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/Transaction.ts
#
# Wire format: version(4 LE) | varint(n_in) | inputs | varint(n_out) |
# outputs | locktime(4 LE). Each input: prev txid(32, internal LE order) |
# vout(4 LE) | varint(script len) | script | sequence(4 LE). Each output:
# satoshis(8 LE) | varint(script len) | script.
#
# Design notes:
#   * Parsing is cursor-based (bounded, linear in the input). Quadratic
#     take/append parsing is gone; the only walks remaining are the
#     unavoidable O(n) limb copies inside the cursor reads.
#   * ALL counts and lengths travel as U64.U64 two-word values and are
#     checked by the cursor/CompactSize boundary BEFORE any payload is read.
#     A declared length of 0xFFFFFFFF is rejected by bounded limb compare,
#     never by materializing a Nat magnitude. The only unary Nats here are
#     tiny loop fuels and byte-list counters of at most the input length.
#   * Satoshis are stored as 8 little-endian bytes (the legacy TxOutBytes
#     shape, kept so recorded vectors and laws stay compatible); every U64
#     accessor checks the exact length. Display/bech32 form is a caller
#     concern (see the EF/BEEF modules).
#   * The outpoint txid is exactly 32 bytes and kept in WIRE (internal LE)
#     byte order; the displayed txid is the byte-reversed hex of the
#     double-SHA256 digest, matching the TS reference. This module does not
#     hex-display.
#   * Exact-remainder requirement: bytes after the locktime are rejected
#     (Trailing{}); a truncated read is Truncated{}.
#   * Parsing accepts SYNTAX only. Transaction policy (standardness,
#     activation, minimal scripts) is out of scope.
# ==============================================================================

type TxOutBytes is Data:
  TxOutBytes{satoshis: +List<U32>, script_pubkey: +List<U32>}

type TxInBytes is Data:
  TxInBytes{prevout: Prevout.Outpoint, script_sig: +List<U32>, sequence: U32}

type TransactionBytes is Data:
  TransactionBytes{
    version: U32,
    inputs: +List<TxInBytes>,
    outputs: +List<TxOutBytes>,
    locktime: U32
  }

type TxWireError is Data:
  BadByte{}        # a byte was out of the U32<256 range
  Truncated{}      # ran out of bytes
  Trailing{}       # bytes remained after the locktime
  NonMinimal{}      # non-canonical CompactSize prefix
  TooLong{}         # declared magnitude exceeds the accepted cap
  Unsupported{}     # checked projection cannot represent the value

type TxInOut is Data:
  TxInOut{inp: TxInBytes, rest: Cursor.Cursor}

type TxOutOut is Data:
  TxOutOut{out: TxOutBytes, rest: Cursor.Cursor}

type InputsOut is Data:
  InputsOut{inputs: +List<TxInBytes>, rest: Cursor.Cursor}

type OutputsOut is Data:
  OutputsOut{outputs: +List<TxOutBytes>, rest: Cursor.Cursor}

type CountOut is Data:
  CountOut{count: Nat, rest: Cursor.Cursor}

# --- error mapping (callees first) ---

def tx_wire_error_from_cursor(+e: Cursor.ParseError) -> TxWireError:
  match e:
    case Cursor.UnexpectedEof{}:
      Truncated{}
    case Cursor.BadByte{}:
      BadByte{}
    case Cursor.ResourceLimit{}:
      TooLong{}

def tx_wire_error_from_compact(+e: CompactSize.CompactError) -> TxWireError:
  match e:
    case CompactSize.Truncated{}:
      Truncated{}
    case CompactSize.NonMinimal{}:
      NonMinimal{}
    case CompactSize.ResourceLimit{}:
      TooLong{}

# --- satoshi byte helpers (two U32 halves; no unary Nat magnitude) ---
# Construct 8 LE bytes from two U32 halves (lo covers bits 0..31, hi bits
# 32..63); callers pass small literals for the halves when they only need a
# small satoshi.

def sat8(+lo: U32, +hi: U32) -> +List<U32>:
  [
    (lo % 256 : U32), (lo / 256 % 256 : U32), (lo / 65536 % 256 : U32), (lo / 16777216 : U32),
    (hi % 256 : U32), (hi / 256 % 256 : U32), (hi / 65536 % 256 : U32), (hi / 16777216 : U32)
  ]

def max_money() -> U64.U64:
  U64.U64{1510424576, 488944}

def at_most(c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def money_in_range(+amount: U64.U64) -> Bool:
  match amount:
    case U64.U64{lo, hi}:
      U32.is_lt(hi, 2147483648) && at_most(U64.cmp_u64(amount, max_money()))

def bytes_of_length.go(+bytes: +List<U32>, n: Nat) -> Bool:
  match bytes:
    case Nil{}:
      Nat.is_eq(n, 0n)
    case Con{b, rest}:
      match n:
        case 0n:
          False{}
        case 1n+k:
          U32.is_lt(b, 256) && bytes_of_length.go(rest, k)

def valid_outpoint(p: Prevout.Outpoint) -> Bool:
  match p:
    case Prevout.Outpoint{txid, _}:
      bytes_of_length.go(txid, 32n)

def zero_bytes(+bytes: +List<U32>) -> Bool:
  match bytes:
    case Nil{}:
      True{}
    case Con{b, rest}:
      U32.is_eq(b, 0) && zero_bytes(rest)

def is_null_outpoint(p: Prevout.Outpoint) -> Bool:
  match p:
    case Prevout.Outpoint{+txid, vout}:
      U32.is_eq(vout, 4294967295) && bytes_of_length.go(txid, 32n) && zero_bytes(txid)

def coinbase_script_size(+n: Nat) -> Bool:
  Nat.is_le(2n, n) && Nat.is_le(n, 100n)

def valid_spend_inputs(+inputs: +List<TxInBytes>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Con{TxInBytes{p, script, _}, rest}:
      valid_outpoint(p) && Bool.not(is_null_outpoint(p)) && valid_spend_inputs(rest)

def valid_inputs(+inputs: +List<TxInBytes>) -> Bool:
  match inputs:
    case Nil{}:
      False{}
    case Con{TxInBytes{p, script, _}, Nil{}}:
      valid_outpoint(p) && (Bool.not(is_null_outpoint(p)) || coinbase_script_size(List.length(&2, U32, script)))
    case Con{_, Con{_, _}}:
      valid_spend_inputs(inputs)

def checked_amount_total(+sum: U64.U64, ok: Bool) -> Maybe<U64.U64>:
  match ok:
    case True{}:
      Some{sum}
    case False{}:
      None{}

def checked_amount_result(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<U64.U64>:
  match r:
    case Fail{_}:
      None{}
    case Done{+sum}:
      checked_amount_total(sum, money_in_range(sum))

def checked_amount_add(total: U64.U64, value: U64.U64, ok: Bool) -> Maybe<U64.U64>:
  match ok:
    case False{}:
      None{}
    case True{}:
      checked_amount_result(U64.add(total, value))

def checked_amount_step(+total: U64.U64, amount: Maybe<U64.U64>) -> Maybe<U64.U64>:
  match amount:
    case None{}:
      None{}
    case Some{+value}:
      checked_amount_add(total, value, money_in_range(value))

def valid_output_sum(+outputs: +List<TxOutBytes>, total: Maybe<U64.U64>) -> Bool:
  match outputs:
    case Nil{}:
      match total:
        case None{}:
          False{}
        case Some{_}:
          True{}
    case Con{TxOutBytes{satoshis, _}, rest}:
      match total:
        case None{}:
          False{}
        case Some{sum}:
          valid_output_sum(rest, checked_amount_step(sum, U64.from_le_bytes(satoshis)))

def valid_outputs(+outputs: +List<TxOutBytes>) -> Bool:
  match outputs:
    case Nil{}:
      False{}
    case Con{_, _}:
      valid_output_sum(outputs, Some{U64.U64{0, 0}})

def valid_transaction(tx: TransactionBytes) -> Bool:
  match tx:
    case TransactionBytes{_, inputs, outputs, _}:
      valid_inputs(inputs) && valid_outputs(outputs)

# --- serialization (callees first) ---
# Scripts, inputs and outputs can be long. Every walk whose depth grows with
# them is tail recursive, so generated backends run it as a loop. Only the
# generated words and CompactSize prefixes still use List.append.
# codec_proofs.bend proves count == List.length, prepend == List.append and
# the recursive record equations used by the decoder roundtrip proofs.

# Counts list elements with an accumulator (tail recursive).
def count.go(-A: Data, xs: +List<A>, n: Nat) -> Nat:
  match xs:
    case Nil{}:
      n
    case _ <> t:
      count.go(A, t, 1n+n)

def count(-A: Data, xs: +List<A>) -> Nat:
  count.go(A, xs, 0n)

# Reverse xs, then reverse it onto ys. Both walks are tail recursive.
def prepend(xs: +List<U32>, ys: +List<U32>) -> +List<U32>:
  List.reverse.go(&2, U32, List.reverse.go(&2, U32, xs, Nil{}), ys)

def serialize_input(inp: TxInBytes) -> +List<U32>:
  match inp:
    case TxInBytes{prevout, +script_sig, sequence}:
      match prevout:
        case Prevout.Outpoint{+txid, vout}:
          prepend(txid,
            List.append(&2, U32, Hash.put_u32_le(vout),
              List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(count(U32, script_sig)), 0}),
                prepend(script_sig, Hash.put_u32_le(sequence)))))

# Emits reversed records onto a suffix, last record first.
def serialize_inputs.onto(rev: +List<TxInBytes>, suffix: +List<U32>) -> +List<U32>:
  match rev:
    case Nil{}:
      suffix
    case Con{h, t}:
      serialize_inputs.onto(t, prepend(serialize_input(h), suffix))

def serialize_inputs.go(xs: +List<TxInBytes>) -> +List<U32>:
  serialize_inputs.onto(List.reverse.go(&2, TxInBytes, xs, Nil{}), Nil{})

def serialize_output(out: TxOutBytes) -> +List<U32>:
  match out:
    case TxOutBytes{+satoshis, +script_pubkey}:
      prepend(satoshis,
        List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(count(U32, script_pubkey)), 0}), script_pubkey))

def serialize_outputs.onto(rev: +List<TxOutBytes>, suffix: +List<U32>) -> +List<U32>:
  match rev:
    case Nil{}:
      suffix
    case Con{h, t}:
      serialize_outputs.onto(t, prepend(serialize_output(h), suffix))

def serialize_outputs.go(xs: +List<TxOutBytes>) -> +List<U32>:
  serialize_outputs.onto(List.reverse.go(&2, TxOutBytes, xs, Nil{}), Nil{})

# Serializes a transaction: version(4 LE) | varint(n_in) | inputs |
# varint(n_out) | outputs | locktime(4 LE). A satoshi field must be exactly
# 8 bytes; a malformed record is emitted as-is (untrusted callers own that).
def serialize(tx: TransactionBytes) -> +List<U32>:
  match tx:
    case TransactionBytes{version, +inputs, +outputs, locktime}:
      List.append(&2, U32, Hash.put_u32_le(version),
        List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(count(TxInBytes, inputs)), 0}),
          prepend(serialize_inputs.go(inputs),
            List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(count(TxOutBytes, outputs)), 0}),
              prepend(serialize_outputs.go(outputs), Hash.put_u32_le(locktime))))))

def txid(tx: TransactionBytes) -> +List<U32>:
  Hash.hash256(serialize(tx))

# --- U64 accessors for the satoshi payload (exact 8-byte check) ---

def sat64.maybe(m: Maybe<U64.U64>) -> Result<&2, &2, TxWireError, U64.U64>:
  match m:
    case Some{v}:
      Done{v}
    case None{}:
      Fail{BadByte{}}

def sat64.check(+satoshis: +List<U32>, ok: Bool) -> Result<&2, &2, TxWireError, U64.U64>:
  match ok:
    case False{}:
      Fail{Truncated{}}
    case True{}:
      sat64.maybe(U64.from_le_bytes(satoshis))

def exactly_8(+xs: +List<U32>) -> Bool:
  Validated.count_at_least(8n, xs) && Validated.rest_is_nil(Validated.drop_n(8n, xs))

def sat64(out: TxOutBytes) -> Result<&2, &2, TxWireError, U64.U64>:
  match out:
    case TxOutBytes{+satoshis, script_pubkey}:
      sat64.check(satoshis, exactly_8(satoshis))

# ==========================================================================
# Checked parse (cursor-based, BRC-12 syntax only)
# ==========================================================================

# --- fixed-width readers ---

def read_fixed_u32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, TxWireError, Cursor.CursorU32>:
  match r:
    case Fail{e}:
      Fail{tx_wire_error_from_cursor(e)}
    case Done{v}:
      Done{v}

def read_fixed_u32(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, Cursor.CursorU32>:
  read_fixed_u32.go(Cursor.read_u32_le(c))

def read_fixed_exact8.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{tx_wire_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_fixed_exact8(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  read_fixed_exact8.go(Cursor.read_exact(8, 8, c))

def read_txid_exact.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{tx_wire_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_txid_exact(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  read_txid_exact.go(Cursor.read_exact(32, 32, c))

# --- CompactSize counts (bounded by the remaining cursor bytes) ---
# The count is compared against the remaining bytes BEFORE its low word is
# converted to Nat. The high word is checked first; conversion happens only
# on the branch that fits. counts that cannot fit in the cursor are rejected
# as TooLong{}; truncation and nonminimal outcomes are unchanged.

def read_count.narrow.go(hi_is_zero: Bool, fits_ok: Bool, +w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, CountOut>:
  match hi_is_zero:
    case True{}:
      match fits_ok:
        case True{}:
          match w:
            case U64.U64{lo, hi}:
              Done{CountOut{U32.to_nat(lo), rest}}
        case False{}:
          Fail{TooLong{}}
    case False{}:
      Fail{TooLong{}}

def read_count.narrow(+w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, CountOut>:
  match w:
    case U64.U64{lo, hi}:
      match rest:
        case Cursor.Cursor{+bytes}:
          read_count.narrow.go(U32.is_eq(hi, 0), Cursor.fits(bytes, lo), w, rest)

def read_count.check(+co: CompactSize.CompactOut) -> Result<&2, &2, TxWireError, CountOut>:
  match co:
    case CompactSize.CompactOut{value, rest}:
      read_count.narrow(value, rest)

def read_count.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, TxWireError, CountOut>:
  match r:
    case Fail{e}:
      Fail{tx_wire_error_from_compact(e)}
    case Done{co}:
      read_count.check(co)

def read_count(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, CountOut>:
  read_count.go(CompactSize.decode(c))

# --- script reads (bounded by the input bytes) ---

def read_script.exact.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{tx_wire_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_script.narrow.go(hi_is_zero: Bool, +lo: U32, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  match hi_is_zero:
    case True{}:
      read_script.exact.go(Cursor.read_exact(4294967295, lo, rest))
    case False{}:
      Fail{TooLong{}}

def read_script.narrow(+w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  match w:
    case U64.U64{lo, hi}:
      read_script.narrow.go(U32.is_eq(hi, 0), lo, rest)

def read_script.check(+co: CompactSize.CompactOut) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  match co:
    case CompactSize.CompactOut{value, rest}:
      read_script.narrow(value, rest)

def read_script.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{tx_wire_error_from_compact(e)}
    case Done{co}:
      read_script.check(co)

def read_script(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, Cursor.CursorExact>:
  read_script.go(CompactSize.decode(c))

# --- input parse ---

def parse_input.seq(+txid_bytes: +List<U32>, +vout: U32, +script: +List<U32>, r: Result<&2, &2, TxWireError, Cursor.CursorU32>) -> Result<&2, &2, TxWireError, TxInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          Done{TxInOut{TxInBytes{Prevout.Outpoint{txid_bytes, vout}, script, value}, rest}}

def parse_input.script(+txid_bytes: +List<U32>, +vout: U32, r: Result<&2, &2, TxWireError, Cursor.CursorExact>) -> Result<&2, &2, TxWireError, TxInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          parse_input.seq(txid_bytes, vout, bytes, read_fixed_u32(rest))

def parse_input.vout(+txid_bytes: +List<U32>, r: Result<&2, &2, TxWireError, Cursor.CursorU32>) -> Result<&2, &2, TxWireError, TxInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          parse_input.script(txid_bytes, value, read_script(rest))

def parse_input.after_txid(+txid_bytes: +List<U32>, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, TxInOut>:
  parse_input.vout(txid_bytes, read_fixed_u32(rest))

def parse_input.txid_go(r: Result<&2, &2, TxWireError, Cursor.CursorExact>) -> Result<&2, &2, TxWireError, TxInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          parse_input.after_txid(bytes, rest)

def parse_input(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, TxInOut>:
  parse_input.txid_go(read_txid_exact(c))

type InputStep is Data:
  InputStepFail{error: TxWireError}
  InputStep{io: TxInOut}

def parse_inputs.step_of(r: Result<&2, &2, TxWireError, TxInOut>) -> InputStep:
  match r:
    case Fail{e}:
      InputStepFail{e}
    case Done{io}:
      InputStep{io}

def parse_inputs.go(fuel: Nat, +c: Cursor.Cursor, +acc: +List<TxInBytes>, +step: InputStep) -> Result<&2, &2, TxWireError, InputsOut>:
  match fuel:
    case 0n:
      Done{InputsOut{List.reverse(&2, TxInBytes, acc), c}}
    case 1n+q:
      match step:
        case InputStepFail{e}:
          Fail{e}
        case InputStep{io}:
          match io:
            case TxInOut{inp, rest}:
              parse_inputs.go(q, rest, inp <> acc, parse_inputs.step_of(parse_input(rest)))

def parse_inputs(+c: Cursor.Cursor, count: Nat) -> Result<&2, &2, TxWireError, InputsOut>:
  parse_inputs.go(count, c, Nil{}, parse_inputs.step_of(parse_input(c)))

# --- output parse ---

def parse_output.done(+satoshis: +List<U32>, r: Result<&2, &2, TxWireError, Cursor.CursorExact>) -> Result<&2, &2, TxWireError, TxOutOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          Done{TxOutOut{TxOutBytes{satoshis, bytes}, rest}}

def parse_output.sat_go(r: Result<&2, &2, TxWireError, Cursor.CursorExact>) -> Result<&2, &2, TxWireError, TxOutOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          parse_output.done(bytes, read_script(rest))

def parse_output(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, TxOutOut>:
  parse_output.sat_go(read_fixed_exact8(c))

type OutputStep is Data:
  OutputStepFail{error: TxWireError}
  OutputStep{oo: TxOutOut}

def parse_outputs.step_of(r: Result<&2, &2, TxWireError, TxOutOut>) -> OutputStep:
  match r:
    case Fail{e}:
      OutputStepFail{e}
    case Done{oo}:
      OutputStep{oo}

def parse_outputs.go(fuel: Nat, +c: Cursor.Cursor, +acc: +List<TxOutBytes>, +step: OutputStep) -> Result<&2, &2, TxWireError, OutputsOut>:
  match fuel:
    case 0n:
      Done{OutputsOut{List.reverse(&2, TxOutBytes, acc), c}}
    case 1n+q:
      match step:
        case OutputStepFail{e}:
          Fail{e}
        case OutputStep{oo}:
          match oo:
            case TxOutOut{out, rest}:
              parse_outputs.go(q, rest, out <> acc, parse_outputs.step_of(parse_output(rest)))

def parse_outputs(+c: Cursor.Cursor, count: Nat) -> Result<&2, &2, TxWireError, OutputsOut>:
  parse_outputs.go(count, c, Nil{}, parse_outputs.step_of(parse_output(c)))

# --- top-level: version | inputs | outputs | locktime, exact remainder ---

def deserialize_checked.done_go(+version: U32, +inputs: +List<TxInBytes>, +outputs: +List<TxOutBytes>, +locktime: U32, is_nil: Bool) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match is_nil:
    case True{}:
      Done{TransactionBytes{version, inputs, outputs, locktime}}
    case False{}:
      Fail{Trailing{}}

def deserialize_checked.done(+version: U32, +inputs: +List<TxInBytes>, +outputs: +List<TxOutBytes>, +locktime: U32, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, TransactionBytes>:
  deserialize_checked.done_go(version, inputs, outputs, locktime, Nat.is_eq(Cursor.remaining(rest), 0n))

def deserialize_checked.locktime(+version: U32, +inputs: +List<TxInBytes>, +outputs: +List<TxOutBytes>, r: Result<&2, &2, TxWireError, Cursor.CursorU32>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          deserialize_checked.done(version, inputs, outputs, value, rest)

def deserialize_checked.outputs_go(+version: U32, +inputs: +List<TxInBytes>, r: Result<&2, &2, TxWireError, OutputsOut>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{oo}:
      match oo:
        case OutputsOut{outputs, rest}:
          deserialize_checked.locktime(version, inputs, outputs, read_fixed_u32(rest))

def deserialize_checked.outputs(+version: U32, +inputs: +List<TxInBytes>, count: Nat, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, TransactionBytes>:
  deserialize_checked.outputs_go(version, inputs, parse_outputs(rest, count))

def deserialize_checked.step_n_out(+version: U32, +inputs: +List<TxInBytes>, r: Result<&2, &2, TxWireError, CountOut>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          deserialize_checked.outputs(version, inputs, count, rest)

def deserialize_checked.inputs_go(+version: U32, r: Result<&2, &2, TxWireError, InputsOut>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{io}:
      match io:
        case InputsOut{inputs, rest}:
          deserialize_checked.step_n_out(version, inputs, read_count(rest))

def deserialize_checked.n_in_go(+version: U32, r: Result<&2, &2, TxWireError, CountOut>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          deserialize_checked.inputs_go(version, parse_inputs(rest, count))

def deserialize_checked.n_in(+version: U32, +rest: Cursor.Cursor) -> Result<&2, &2, TxWireError, TransactionBytes>:
  deserialize_checked.n_in_go(version, read_count(rest))

def deserialize_checked.version(r: Result<&2, &2, TxWireError, Cursor.CursorU32>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          deserialize_checked.n_in(value, rest)

def deserialize_checked.go(+c: Cursor.Cursor) -> Result<&2, &2, TxWireError, TransactionBytes>:
  deserialize_checked.version(read_fixed_u32(c))

def deserialize_checked.new(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match m:
    case None{}:
      Fail{BadByte{}}
    case Some{c}:
      deserialize_checked.go(c)

def deserialize_checked(+bs: +List<U32>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  deserialize_checked.new(Cursor.new_cursor(bs))

def deserialize_transaction.shape(+tx: TransactionBytes, ok: Bool) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match ok:
    case True{}:
      Done{tx}
    case False{}:
      Fail{Unsupported{}}

def deserialize_transaction.result(r: Result<&2, &2, TxWireError, TransactionBytes>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tx}:
      deserialize_transaction.shape(tx, valid_transaction(tx))

# Use this boundary when decoding a transaction for validation. The wire-only
# decoder above remains lossless for protocol frames and historical vectors.
def deserialize_transaction(+bs: +List<U32>) -> Result<&2, &2, TxWireError, TransactionBytes>:
  deserialize_transaction.result(deserialize_checked(bs))

# --- Maybe compatibility wrapper (legacy callers; new code uses deserialize_checked) ---

def deserialize_maybe.go(r: Result<&2, &2, TxWireError, TransactionBytes>) -> Maybe<TransactionBytes>:
  match r:
    case Fail{e}:
      None{}
    case Done{tx}:
      Some{tx}

def deserialize(bs: +List<U32>) -> Maybe<TransactionBytes>:
  deserialize_maybe.go(deserialize_checked(bs))

# --- checked transaction prefix for framed payloads ---

type TransactionPrefix is Data:
  TransactionPrefix{tx: TransactionBytes, rest: +List<U32>}

def parse_prefix.locktime(+version: U32, +inputs: +List<TxInBytes>, +outputs: +List<TxOutBytes>, r: Result<&2, &2, TxWireError, Cursor.CursorU32>) -> Maybe<TransactionPrefix>:
  match r:
    case Fail{_}:
      None{}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          match rest:
            case Cursor.Cursor{bytes}:
              Some{TransactionPrefix{TransactionBytes{version, inputs, outputs, value}, bytes}}

def parse_prefix.outputs(+version: U32, +inputs: +List<TxInBytes>, r: Result<&2, &2, TxWireError, OutputsOut>) -> Maybe<TransactionPrefix>:
  match r:
    case Fail{_}:
      None{}
    case Done{out}:
      match out:
        case OutputsOut{outputs, rest}:
          parse_prefix.locktime(version, inputs, outputs, read_fixed_u32(rest))

def parse_prefix.output_count(+version: U32, +inputs: +List<TxInBytes>, r: Result<&2, &2, TxWireError, CountOut>) -> Maybe<TransactionPrefix>:
  match r:
    case Fail{_}:
      None{}
    case Done{out}:
      match out:
        case CountOut{count, rest}:
          parse_prefix.outputs(version, inputs, parse_outputs(rest, count))

def parse_prefix.inputs(+version: U32, r: Result<&2, &2, TxWireError, InputsOut>) -> Maybe<TransactionPrefix>:
  match r:
    case Fail{_}:
      None{}
    case Done{out}:
      match out:
        case InputsOut{inputs, rest}:
          parse_prefix.output_count(version, inputs, read_count(rest))

def parse_prefix.input_count(+version: U32, r: Result<&2, &2, TxWireError, CountOut>) -> Maybe<TransactionPrefix>:
  match r:
    case Fail{_}:
      None{}
    case Done{out}:
      match out:
        case CountOut{count, rest}:
          parse_prefix.inputs(version, parse_inputs(rest, count))

def parse_prefix.version(r: Result<&2, &2, TxWireError, Cursor.CursorU32>) -> Maybe<TransactionPrefix>:
  match r:
    case Fail{_}:
      None{}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          parse_prefix.input_count(value, read_count(rest))

def parse_prefix.start(m: Maybe<Cursor.Cursor>) -> Maybe<TransactionPrefix>:
  match m:
    case None{}:
      None{}
    case Some{c}:
      parse_prefix.version(read_fixed_u32(c))

def parse_prefix(+bs: +List<U32>) -> Maybe<TransactionPrefix>:
  parse_prefix.start(Cursor.new_cursor(bs))
