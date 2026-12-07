import Base
import ../primitives/hash.bend as Hash
import ../primitives/bytes.bend as Bytes
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ./outpoint.bend as Prevout
import ./tx_bytes.bend as TBytes

# ==============================================================================
# BRC-30 Extended Format (EF) wire codec (bsv-plan-ef-wire)
#
# Reference: ReferenceRepos/BRCs/transactions/0030.md
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/Transaction.ts
#               (#writeEF lines 1127-1164, fromEF lines 370-421)
# Fixture provenance: conformance/vectors/sdk/transactions/serialization.json,
#               vector tx-004 ("EF-format transaction (BRC-30)") == the
#               Transaction.additional.test.ts KNOWN_EF_HEX constant; the raw
#               projection fixture is the standard-format serialization of the
#               same transaction; txid cross-checked with an independent
#               SHA-256d+reverse oracle (see .scratch/probes). The raw fixture
#               is identical to vector tx-004's transaction in raw form and to
#               the first-embedded transaction of BEEF vector tx-003.
#
# Wire format:
#   version(4 LE) | 00 00 00 00 00 EF (6-byte marker) | varint(n_in) | inputs |
#   varint(n_out) | outputs | locktime(4 LE).
#   Each input: prev txid(32, internal LE order) | vout(4 LE) |
#   varint(script len) | scriptSig | sequence(4 LE) |
#   prevout satoshis(8 LE) | varint(prev script len) | prevout locking script.
#   Outputs are the standard BRC-12 outputs (8-byte satoshis, varint script).
#
# Design notes:
#   * EF amounts are carried as exactly-8-byte little-endian lists end to end
#     (the TBytes.TxOutBytes representation for outputs; raw byte lists for the
#     extended inputs' prevout amounts). NO amount is ever converted to or
#     from unary Nat, and no amount is ever bridged through a Nat/U64 value;
#     only the CompactSize counters are two-word U64 values narrowed before
#     use. A prevout amount with a high word of 0x00000080 (value 2^39) is
#     parsed, round-trips and projects byte-exactly.
#   * Parsing is cursor-based (bounded, linear in the input); the EF marker is
#     required exactly (00 00 00 00 00 EF) and any other 6 bytes are rejected
#     as BadMarker{}. Bytes after the locktime reject as Trailing{}; a
#     truncated read rejects as Truncated{}. A malformed CompactSize rejects
#     as NonMinimal{} (canonical only) or TooLong{} (over the cap).
#   * Projection to the checked raw model (to_raw) drops ONLY the EF-extension
#     fields (prevout satoshis + locking script, per BRC-30's marker design);
#     version, inputs' prevout/scriptSig/sequence, outputs and locktime are
#     preserved bit-for-bit, so the projected raw transaction's txid equals
#     the raw transaction's txid. The EF bytes are never hashed.
#   * Parsing accepts SYNTAX only. Policy/standardness is out of scope.
#   * Untrusted callers own the "satoshis are exactly 8 bytes" invariant on
#     the serialize path (like TBytes.serialize); the checked parse always
#     produces exactly-8-byte amounts.
# ==============================================================================

type EfInputBytes is Data:
  EfInputBytes{prevout: Prevout.Outpoint, script_sig: +List<U32>, sequence: U32,
               prev_satoshis: +List<U32>, prev_script_pubkey: +List<U32>}

type ExtendedTransactionBytes is Data:
  ExtendedTransactionBytes{version: U32, inputs: +List<EfInputBytes>,
                           outputs: +List<TBytes.TxOutBytes>, locktime: U32}

type EfWireError is Data:
  BadByte{}          # a byte was out of the U32<256 range
  Truncated{}        # ran out of bytes
  Trailing{}         # bytes remained after the locktime
  NonMinimal{}       # non-canonical CompactSize prefix
  TooLong{}          # declared magnitude exceeds the accepted cap
  BadMarker{}        # the 6-byte EF marker did not match 00 00 00 00 00 EF
  Unsupported{}      # checked projection cannot represent the value

type EfInOut is Data:
  EfInOut{inp: EfInputBytes, rest: Cursor.Cursor}

type EfInputsOut is Data:
  EfInputsOut{inputs: +List<EfInputBytes>, rest: Cursor.Cursor}

type EfInputStep is Data:
  EfInputStepFail{error: EfWireError}
  EfInputStep{io: EfInOut}

type CountOut is Data:
  CountOut{count: Nat, rest: Cursor.Cursor}

# --- error mapping (callees first) ---

def ef_wire_error_from_cursor(+e: Cursor.ParseError) -> EfWireError:
  match e:
    case Cursor.UnexpectedEof{}:
      Truncated{}
    case Cursor.BadByte{}:
      BadByte{}
    case Cursor.ResourceLimit{}:
      TooLong{}

def ef_wire_error_from_compact(+e: CompactSize.CompactError) -> EfWireError:
  match e:
    case CompactSize.Truncated{}:
      Truncated{}
    case CompactSize.NonMinimal{}:
      NonMinimal{}
    case CompactSize.ResourceLimit{}:
      TooLong{}

def ef_wire_error_from_txbytes(+e: TBytes.TxWireError) -> EfWireError:
  match e:
    case TBytes.BadByte{}:
      BadByte{}
    case TBytes.Truncated{}:
      Truncated{}
    case TBytes.Trailing{}:
      Trailing{}
    case TBytes.NonMinimal{}:
      NonMinimal{}
    case TBytes.TooLong{}:
      TooLong{}
    case TBytes.Unsupported{}:
      Unsupported{}

# --- marker ---

def marker() -> +List<U32>:
  [0, 0, 0, 0, 0, 239]

def bytes_prefix_eq(+xs: +List<U32>, +ys: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Con{h, t}:
      match ys:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          bytes_prefix_eq(t, t2) && U32.is_eq(h, h2)

# --- serialization (callees first) ---

def serialize_input(inp: EfInputBytes) -> +List<U32>:
  match inp:
    case EfInputBytes{prevout, +script_sig, sequence, +prev_satoshis, +prev_script_pubkey}:
      match prevout:
        case Prevout.Outpoint{+txid, vout}:
          List.append(&2, U32, txid,
            List.append(&2, U32, Hash.put_u32_le(vout),
              List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script_sig)), 0}),
                List.append(&2, U32, script_sig,
                  List.append(&2, U32, Hash.put_u32_le(sequence),
                    List.append(&2, U32, prev_satoshis,
                      List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, prev_script_pubkey)), 0}), prev_script_pubkey)))))))

def serialize_inputs.go(xs: +List<EfInputBytes>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      List.append(&2, U32, serialize_input(h), serialize_inputs.go(t))

# Serializes an EF transaction: version | 00 00 00 00 00 EF marker |
# varint(n_in) | extended inputs | varint(n_out) | outputs | locktime.
def serialize(ef: ExtendedTransactionBytes) -> +List<U32>:
  match ef:
    case ExtendedTransactionBytes{version, +inputs, +outputs, locktime}:
      List.append(&2, U32, Hash.put_u32_le(version),
        List.append(&2, U32, marker(),
          List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, EfInputBytes, inputs)), 0}),
            List.append(&2, U32, serialize_inputs.go(inputs),
              List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TBytes.TxOutBytes, outputs)), 0}),
                List.append(&2, U32, TBytes.serialize_outputs.go(outputs), Hash.put_u32_le(locktime)))))))

# --- projection to the checked raw model (drop only EF metadata) ---

def to_raw_input(inp: EfInputBytes) -> TBytes.TxInBytes:
  match inp:
    case EfInputBytes{prevout, +script_sig, sequence, prev_satoshis, prev_script_pubkey}:
      TBytes.TxInBytes{prevout, script_sig, sequence}

def to_raw_inputs.go(xs: +List<EfInputBytes>) -> +List<TBytes.TxInBytes>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      to_raw_input(h) <> to_raw_inputs.go(t)

# The raw projection: EF-extension fields are dropped; every raw field is
# preserved exactly. The EF bytes are never hashed.
def to_raw(ef: ExtendedTransactionBytes) -> TBytes.TransactionBytes:
  match ef:
    case ExtendedTransactionBytes{version, +inputs, +outputs, locktime}:
      TBytes.TransactionBytes{version, to_raw_inputs.go(inputs), outputs, locktime}

# The EF transaction's txid: the raw (non-extended) serialization hashed
# (double SHA-256, internal byte order), matching the TS reference.
def txid(ef: ExtendedTransactionBytes) -> +List<U32>:
  TBytes.txid(to_raw(ef))

# ==========================================================================
# Checked parse (cursor-based, BRC-30 syntax only; exact remainder)
# ==========================================================================

def read_fixed_u32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, EfWireError, Cursor.CursorU32>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_cursor(e)}
    case Done{v}:
      Done{v}

def read_fixed_u32(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.CursorU32>:
  read_fixed_u32.go(Cursor.read_u32_le(c))

def read_exact8.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

# Exactly 8 raw bytes (the prevout amount payload).
def read_exact8(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  read_exact8.go(Cursor.read_exact(8, 8, c))

def marker_check.prefix(b: Bool, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.Cursor>:
  match b:
    case True{}:
      Done{rest}
    case False{}:
      Fail{BadMarker{}}

def marker_check(+marker_bytes: +List<U32>, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.Cursor>:
  marker_check.prefix(bytes_prefix_eq(marker_bytes, marker()), rest)

def read_marker.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, Cursor.Cursor>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_cursor(e)}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{+bytes, rest}:
          marker_check(bytes, rest)

def read_marker(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.Cursor>:
  read_marker.go(Cursor.read_exact(6, 6, c))

# CompactSize counter, compared against the remaining cursor bytes BEFORE
# its low word is converted to Nat. The high word is checked first;
# conversion happens only on the branch that fits. counts that cannot fit
# in the cursor are rejected as TooLong{}; truncation and nonminimal
# outcomes are unchanged.
def read_count.narrow.go(hi_is_zero: Bool, fits_ok: Bool, +w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, CountOut>:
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

def read_count.narrow(+w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, CountOut>:
  match w:
    case U64.U64{lo, hi}:
      match rest:
        case Cursor.Cursor{+bytes}:
          read_count.narrow.go(U32.is_eq(hi, 0), Cursor.fits(bytes, lo), w, rest)

def read_count.check(+co: CompactSize.CompactOut) -> Result<&2, &2, EfWireError, CountOut>:
  match co:
    case CompactSize.CompactOut{value, rest}:
      read_count.narrow(value, rest)

def read_count.go2(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, EfWireError, CountOut>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_compact(e)}
    case Done{co}:
      read_count.check(co)

def read_count(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, CountOut>:
  read_count.go2(CompactSize.decode(c))

# Script (or any CompactSize-prefixed payload), bounded by the input bytes.
def read_script.exact.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_script.narrow.go(hi_is_zero: Bool, +lo: U32, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  match hi_is_zero:
    case True{}:
      read_script.exact.go(Cursor.read_exact(4294967295, lo, rest))
    case False{}:
      Fail{TooLong{}}

def read_script.narrow(+w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  match w:
    case U64.U64{lo, hi}:
      read_script.narrow.go(U32.is_eq(hi, 0), lo, rest)

def read_script.check(+co: CompactSize.CompactOut) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  match co:
    case CompactSize.CompactOut{value, rest}:
      read_script.narrow(value, rest)

def read_script.go3(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_compact(e)}
    case Done{co}:
      read_script.check(co)

def read_script(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  read_script.go3(CompactSize.decode(c))

def read_txid_exact.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_txid_exact(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, Cursor.CursorExact>:
  read_txid_exact.go(Cursor.read_exact(32, 32, c))

# --- extended input parse ---

def parse_input.prev_script(+txid_bytes: +List<U32>, +vout: U32, +script_sig: +List<U32>, +sequence: U32, +prev_satoshis: +List<U32>, r: Result<&2, &2, EfWireError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, EfInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{+prev_script_pubkey, rest}:
          Done{EfInOut{EfInputBytes{Prevout.Outpoint{txid_bytes, vout}, script_sig, sequence, prev_satoshis, prev_script_pubkey}, rest}}

def parse_input.prev_sat(+txid_bytes: +List<U32>, +vout: U32, +script_sig: +List<U32>, +sequence: U32, r: Result<&2, &2, EfWireError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, EfInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{+prev_satoshis, rest}:
          parse_input.prev_script(txid_bytes, vout, script_sig, sequence, prev_satoshis, read_script(rest))

def parse_input.seq(+txid_bytes: +List<U32>, +vout: U32, +script_sig: +List<U32>, r: Result<&2, &2, EfWireError, Cursor.CursorU32>) -> Result<&2, &2, EfWireError, EfInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          parse_input.prev_sat(txid_bytes, vout, script_sig, value, read_exact8(rest))

def parse_input.after_script(+txid_bytes: +List<U32>, +vout: U32, +script_sig: +List<U32>, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, EfInOut>:
  parse_input.seq(txid_bytes, vout, script_sig, read_fixed_u32(rest))

def parse_input.script(+txid_bytes: +List<U32>, +vout: U32, r: Result<&2, &2, EfWireError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, EfInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          parse_input.after_script(txid_bytes, vout, bytes, rest)

def parse_input.vout(+txid_bytes: +List<U32>, r: Result<&2, &2, EfWireError, Cursor.CursorU32>) -> Result<&2, &2, EfWireError, EfInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          parse_input.script(txid_bytes, value, read_script(rest))

def parse_input.txid_go(r: Result<&2, &2, EfWireError, Cursor.CursorExact>) -> Result<&2, &2, EfWireError, EfInOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{+bytes, rest}:
          parse_input.vout(bytes, read_fixed_u32(rest))

def parse_input(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, EfInOut>:
  parse_input.txid_go(read_txid_exact(c))

def parse_inputs.step_of(r: Result<&2, &2, EfWireError, EfInOut>) -> EfInputStep:
  match r:
    case Fail{e}:
      EfInputStepFail{e}
    case Done{io}:
      EfInputStep{io}

def parse_inputs.go(fuel: Nat, +c: Cursor.Cursor, +acc: +List<EfInputBytes>, +step: EfInputStep) -> Result<&2, &2, EfWireError, EfInputsOut>:
  match fuel:
    case 0n:
      Done{EfInputsOut{List.reverse(&2, EfInputBytes, acc), c}}
    case 1n+q:
      match step:
        case EfInputStepFail{e}:
          Fail{e}
        case EfInputStep{io}:
          match io:
            case EfInOut{inp, rest}:
              parse_inputs.go(q, rest, inp <> acc, parse_inputs.step_of(parse_input(rest)))

def parse_inputs(+c: Cursor.Cursor, count: Nat) -> Result<&2, &2, EfWireError, EfInputsOut>:
  parse_inputs.go(count, c, Nil{}, parse_inputs.step_of(parse_input(c)))

# --- top-level: version | marker | inputs | outputs | locktime ---

def outputs_map.go(r: Result<&2, &2, TBytes.TxWireError, TBytes.OutputsOut>) -> Result<&2, &2, EfWireError, TBytes.OutputsOut>:
  match r:
    case Fail{e}:
      Fail{ef_wire_error_from_txbytes(e)}
    case Done{oo}:
      Done{oo}

def deserialize_checked.done_go(+version: U32, +inputs: +List<EfInputBytes>, +outputs: +List<TBytes.TxOutBytes>, +locktime: U32, is_nil: Bool) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match is_nil:
    case True{}:
      Done{ExtendedTransactionBytes{version, inputs, outputs, locktime}}
    case False{}:
      Fail{Trailing{}}

def deserialize_checked.done(+version: U32, +inputs: +List<EfInputBytes>, +outputs: +List<TBytes.TxOutBytes>, +locktime: U32, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  deserialize_checked.done_go(version, inputs, outputs, locktime, Nat.is_eq(Cursor.remaining(rest), 0n))

def deserialize_checked.locktime(+version: U32, +inputs: +List<EfInputBytes>, +outputs: +List<TBytes.TxOutBytes>, r: Result<&2, &2, EfWireError, Cursor.CursorU32>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          deserialize_checked.done(version, inputs, outputs, value, rest)

def deserialize_checked.outputs_go(+version: U32, +inputs: +List<EfInputBytes>, r: Result<&2, &2, EfWireError, TBytes.OutputsOut>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{oo}:
      match oo:
        case TBytes.OutputsOut{outputs, rest}:
          deserialize_checked.locktime(version, inputs, outputs, read_fixed_u32(rest))

def deserialize_checked.outputs(+version: U32, +inputs: +List<EfInputBytes>, count: Nat, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  deserialize_checked.outputs_go(version, inputs, outputs_map.go(TBytes.parse_outputs(rest, count)))

def deserialize_checked.step_n_out(+version: U32, +inputs: +List<EfInputBytes>, r: Result<&2, &2, EfWireError, CountOut>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          deserialize_checked.outputs(version, inputs, count, rest)

def deserialize_checked.inputs_go(+version: U32, r: Result<&2, &2, EfWireError, EfInputsOut>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{io}:
      match io:
        case EfInputsOut{inputs, rest}:
          deserialize_checked.step_n_out(version, inputs, read_count(rest))

def deserialize_checked.n_in_go(+version: U32, r: Result<&2, &2, EfWireError, CountOut>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          deserialize_checked.inputs_go(version, parse_inputs(rest, count))

def deserialize_checked.n_in(+version: U32, +rest: Cursor.Cursor) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  deserialize_checked.n_in_go(version, read_count(rest))

def deserialize_checked.marker_go(+version: U32, r: Result<&2, &2, EfWireError, Cursor.Cursor>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rest}:
      deserialize_checked.n_in(version, rest)

def deserialize_checked.version(r: Result<&2, &2, EfWireError, Cursor.CursorU32>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          deserialize_checked.marker_go(value, read_marker(rest))

def deserialize_checked.go(+c: Cursor.Cursor) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  deserialize_checked.version(read_fixed_u32(c))

def deserialize_checked.new(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match m:
    case None{}:
      Fail{BadByte{}}
    case Some{c}:
      deserialize_checked.go(c)

def deserialize_checked(+bs: +List<U32>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  deserialize_checked.new(Cursor.new_cursor(bs))

def valid_source_amount(value: Maybe<U64.U64>) -> Bool:
  match value:
    case None{}:
      False{}
    case Some{amount}:
      TBytes.money_in_range(amount)

def valid_source_amounts(+inputs: +List<EfInputBytes>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Con{EfInputBytes{_, _, _, amount, _}, rest}:
      valid_source_amount(U64.from_le_bytes(amount)) && valid_source_amounts(rest)

def valid_transaction(+tx: ExtendedTransactionBytes) -> Bool:
  match tx:
    case ExtendedTransactionBytes{_, inputs, _, _}:
      TBytes.valid_transaction(to_raw(tx)) && valid_source_amounts(inputs)

def deserialize_transaction.shape(+tx: ExtendedTransactionBytes, ok: Bool) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match ok:
    case True{}:
      Done{tx}
    case False{}:
      Fail{Unsupported{}}

def deserialize_transaction.result(r: Result<&2, &2, EfWireError, ExtendedTransactionBytes>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tx}:
      deserialize_transaction.shape(tx, valid_transaction(tx))

def deserialize_transaction(+bs: +List<U32>) -> Result<&2, &2, EfWireError, ExtendedTransactionBytes>:
  deserialize_transaction.result(deserialize_checked(bs))

# ==========================================================================
# Fixtures and law predicates (closed conformance vectors)
#
# known_ef_fixture is conformance vector tx-004 (BRC-30); the raw projection
# fixture is the standard-format serialization of the same transaction.
# ==========================================================================

# A marker that is not 00 00 00 00 00 EF (byte 9 is 01, not EF).
def bad_marker_fixture() -> +List<U32>:
  [1, 0, 0, 0, 0, 0, 0, 0, 0, 1]

# The first 100 bytes of the known fixture (cut inside the scriptSig).
def truncated_fixture() -> +List<U32>:
  [1, 0, 0, 0, 0, 0, 0, 0, 0, 239, 1, 172, 78, 22, 79, 91, 193, 103, 70, 187, 8, 104, 64, 66, 146, 172, 131, 24, 187, 172, 56, 0, 228, 170, 209, 58, 1, 77, 164, 39, 173, 206, 62, 0, 0, 0, 0, 106, 71, 48, 68, 2, 32, 58, 97, 162, 233, 49, 97, 43, 75, 218, 8, 213, 65, 207, 185, 128, 136, 81, 115, 184, 220, 246, 74, 52, 113, 35, 138, 231, 171, 205, 54, 141, 100, 2, 32, 76, 191, 36, 240, 75, 154, 162, 37, 109, 137, 1, 240, 237]

# The known fixture with one trailing byte appended.
# A high-word EF fixture: the same transaction, but the prevout amount's high
# U32 word is 0x00000080 (the 8-byte amount is 0x0000008000000000 = 2^39).
def known_ef_fixture() -> +List<U32>:
  [
   1, 0, 0, 0, 0, 0, 0, 0, 0, 239, 1, 172, 78, 22, 79, 91,
   193, 103, 70, 187, 8, 104, 64, 66, 146, 172, 131, 24, 187, 172, 56, 0,
   228, 170, 209, 58, 1, 77, 164, 39, 173, 206, 62, 0, 0, 0, 0, 106,
   71, 48, 68, 2, 32, 58, 97, 162, 233, 49, 97, 43, 75, 218, 8, 213,
   65, 207, 185, 128, 136, 81, 115, 184, 220, 246, 74, 52, 113, 35, 138, 231,
   171, 205, 54, 141, 100, 2, 32, 76, 191, 36, 240, 75, 154, 162, 37, 109,
   137, 1, 240, 237, 151, 134, 102, 3, 210, 190, 131, 36, 194, 191, 183, 163,
   123, 248, 252, 144, 237, 213, 180, 65, 33, 2, 99, 226, 222, 226, 43, 29,
   220, 94, 17, 246, 250, 184, 188, 210, 55, 139, 221, 25, 88, 13, 100, 5,
   1, 234, 149, 110, 192, 231, 134, 249, 62, 118, 255, 255, 255, 255, 62, 102,
   0, 0, 0, 0, 0, 0, 25, 118, 169, 20, 107, 253, 92, 127, 190, 33,
   82, 157, 69, 128, 61, 188, 240, 200, 125, 211, 199, 30, 251, 194, 136, 172,
   1, 60, 102, 0, 0, 0, 0, 0, 0, 25, 118, 169, 20, 107, 253, 92,
   127, 190, 33, 82, 157, 69, 128, 61, 188, 240, 200, 125, 211, 199, 30, 251,
   194, 136, 172, 0, 0, 0, 0
  ]

def known_ef_hi_fixture() -> +List<U32>:
  [
   1, 0, 0, 0, 0, 0, 0, 0, 0, 239, 1, 172, 78, 22, 79, 91,
   193, 103, 70, 187, 8, 104, 64, 66, 146, 172, 131, 24, 187, 172, 56, 0,
   228, 170, 209, 58, 1, 77, 164, 39, 173, 206, 62, 0, 0, 0, 0, 106,
   71, 48, 68, 2, 32, 58, 97, 162, 233, 49, 97, 43, 75, 218, 8, 213,
   65, 207, 185, 128, 136, 81, 115, 184, 220, 246, 74, 52, 113, 35, 138, 231,
   171, 205, 54, 141, 100, 2, 32, 76, 191, 36, 240, 75, 154, 162, 37, 109,
   137, 1, 240, 237, 151, 134, 102, 3, 210, 190, 131, 36, 194, 191, 183, 163,
   123, 248, 252, 144, 237, 213, 180, 65, 33, 2, 99, 226, 222, 226, 43, 29,
   220, 94, 17, 246, 250, 184, 188, 210, 55, 139, 221, 25, 88, 13, 100, 5,
   1, 234, 149, 110, 192, 231, 134, 249, 62, 118, 255, 255, 255, 255, 0, 0,
   0, 0, 128, 0, 0, 0, 25, 118, 169, 20, 107, 253, 92, 127, 190, 33,
   82, 157, 69, 128, 61, 188, 240, 200, 125, 211, 199, 30, 251, 194, 136, 172,
   1, 60, 102, 0, 0, 0, 0, 0, 0, 25, 118, 169, 20, 107, 253, 92,
   127, 190, 33, 82, 157, 69, 128, 61, 188, 240, 200, 125, 211, 199, 30, 251,
   194, 136, 172, 0, 0, 0, 0
  ]

def trailing_fixture() -> +List<U32>:
  List.append(&2, U32, known_ef_fixture(), [0])

def known_ef_raw_fixture() -> +List<U32>:
  [
   1, 0, 0, 0, 1, 172, 78, 22, 79, 91, 193, 103, 70, 187, 8, 104,
   64, 66, 146, 172, 131, 24, 187, 172, 56, 0, 228, 170, 209, 58, 1, 77,
   164, 39, 173, 206, 62, 0, 0, 0, 0, 106, 71, 48, 68, 2, 32, 58,
   97, 162, 233, 49, 97, 43, 75, 218, 8, 213, 65, 207, 185, 128, 136, 81,
   115, 184, 220, 246, 74, 52, 113, 35, 138, 231, 171, 205, 54, 141, 100, 2,
   32, 76, 191, 36, 240, 75, 154, 162, 37, 109, 137, 1, 240, 237, 151, 134,
   102, 3, 210, 190, 131, 36, 194, 191, 183, 163, 123, 248, 252, 144, 237, 213,
   180, 65, 33, 2, 99, 226, 222, 226, 43, 29, 220, 94, 17, 246, 250, 184,
   188, 210, 55, 139, 221, 25, 88, 13, 100, 5, 1, 234, 149, 110, 192, 231,
   134, 249, 62, 118, 255, 255, 255, 255, 1, 60, 102, 0, 0, 0, 0, 0,
   0, 25, 118, 169, 20, 107, 253, 92, 127, 190, 33, 82, 157, 69, 128, 61,
   188, 240, 200, 125, 211, 199, 30, 251, 194, 136, 172, 0, 0, 0, 0
  ]

def list_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          acc
        case _:
          False{}
    case Con{h, t}:
      match ys:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          list_eq(t, t2, acc && U32.is_eq(h, h2))

def parse.known.go(r: Result<&2, &2, EfWireError, ExtendedTransactionBytes>) -> Maybe<ExtendedTransactionBytes>:
  match r:
    case Done{ef}:
      Some{ef}
    case Fail{_}:
      None{}

def parse.known() -> Maybe<ExtendedTransactionBytes>:
  parse.known.go(deserialize_checked(known_ef_fixture()))

def roundtrip.go(m: Maybe<ExtendedTransactionBytes>) -> Bool:
  match m:
    case Some{ef}:
      list_eq(serialize(ef), known_ef_fixture(), True{})
    case None{}:
      False{}

def roundtrip_ok() -> Bool:
  roundtrip.go(parse.known())

def hi_roundtrip.go(r: Result<&2, &2, EfWireError, ExtendedTransactionBytes>) -> Bool:
  match r:
    case Done{ef}:
      list_eq(serialize(ef), known_ef_hi_fixture(), True{})
    case Fail{_}:
      False{}

def hi_roundtrip_ok() -> Bool:
  hi_roundtrip.go(deserialize_checked(known_ef_hi_fixture()))

# The projection drops EF metadata and preserves every raw field exactly.
def project.go(m: Maybe<ExtendedTransactionBytes>) -> Bool:
  match m:
    case Some{ef}:
      list_eq(TBytes.serialize(to_raw(ef)), known_ef_raw_fixture(), True{})
    case None{}:
      False{}

def project_ok() -> Bool:
  project.go(parse.known())

# The projected raw transaction's txid (double SHA-256, internal byte order).
def txid.go(m: Maybe<ExtendedTransactionBytes>) -> Bool:
  match m:
    case Some{ef}:
      list_eq(TBytes.txid(to_raw(ef)),
        [28, 13, 210, 7, 159, 247, 95, 140, 111, 44, 136, 213, 54, 59, 171, 189,
         161, 15, 84, 76, 94, 115, 3, 50, 18, 17, 125, 230, 174, 40, 116, 21],
        True{})
    case None{}:
      False{}

def txid_ok() -> Bool:
  txid.go(parse.known())

# The fixture parses to the expected shape: version 1, one extended input
# (sequence 0xFFFFFFFF, prevout amount 26174 with a zero high word, 25-byte
# prevout script), one output of 26172 satoshis, locktime 0.
def shape.body(ef: ExtendedTransactionBytes) -> Bool:
  match ef:
    case ExtendedTransactionBytes{version, +inputs, +outputs, locktime}:
      match inputs:
        case Con{i0, rest_in}:
          match i0:
            case EfInputBytes{prevout, +script_sig, sequence, +prev_satoshis, +prev_script_pubkey}:
              match rest_in:
                case Nil{}:
                  match outputs:
                    case Con{o0, rest_out}:
                      match o0:
                        case TBytes.TxOutBytes{+satoshis, +script_pubkey}:
                          match rest_out:
                            case Nil{}:
                              (U32.is_eq(version, 1)
                               && U32.is_eq(locktime, 0)
                               && U32.is_eq(sequence, 4294967295)
                               && Nat.is_eq(List.length(&2, U32, script_sig), 106n)
                               && list_eq(prev_satoshis, [62, 102, 0, 0, 0, 0, 0, 0], True{})
                               && Nat.is_eq(List.length(&2, U32, prev_script_pubkey), 25n)
                               && list_eq(satoshis, [60, 102, 0, 0, 0, 0, 0, 0], True{})
                               && Nat.is_eq(List.length(&2, U32, script_pubkey), 25n))
                            case Con{_, _}:
                              False{}
                      case Con{_, _}:
                        False{}
                    case Nil{}:
                      False{}
                case Con{_, _}:
                  False{}
        case Nil{}:
          False{}

def shape.go(m: Maybe<ExtendedTransactionBytes>) -> Bool:
  match m:
    case Some{ef}:
      shape.body(ef)
    case None{}:
      False{}

def shape_ok() -> Bool:
  shape.go(parse.known())
# A minimal synthetic EF fixture (synthetic vector, .scratch/gen_small_ef.py):
# version 1, one extended input (txid 0x11..11, vout 5, 1-byte scriptSig 118,
# sequence 0xFFFFFFFF, prevout amount 1494, 1-byte prevout script), one output
# of 1476 satoshis, locktime 0. Small enough for the proof normalizer; the
# full 231-byte tx-004 vector is verified by the compiled executor evidence in
# the bead's close reason (roundtrip/projection/txid/shape/high-word all pass).
def small_ef_fixture() -> +List<U32>:
  [
   1, 0, 0, 0, 0, 0, 0, 0, 0, 239, 1, 17, 17, 17, 17, 17,
   17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
   17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 5, 0, 0, 0, 1,
   118, 255, 255, 255, 255, 214, 5, 0, 0, 0, 0, 0, 0, 1, 0, 1,
   156, 5, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0
  ]

# The same fixture with the prevout amount's high U32 word set to 0x00000080
# (2^39-scale amount; must parse and round-trip without a Nat bridge).
def small_ef_hi_fixture() -> +List<U32>:
  [
   1, 0, 0, 0, 0, 0, 0, 0, 0, 239, 1, 17, 17, 17, 17, 17,
   17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
   17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 5, 0, 0, 0, 1,
   118, 255, 255, 255, 255, 214, 5, 0, 0, 128, 0, 0, 0, 1, 0, 1,
   156, 5, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0
  ]

# The standard-format projection of the small fixture.
def small_ef_raw_fixture() -> +List<U32>:
  [
   1, 0, 0, 0, 1, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
   17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
   17, 17, 17, 17, 17, 5, 0, 0, 0, 1, 118, 255, 255, 255, 255, 1,
   156, 5, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0
  ]

def small_roundtrip.go(r: Result<&2, &2, EfWireError, ExtendedTransactionBytes>) -> Bool:
  match r:
    case Done{ef}:
      list_eq(serialize(ef), small_ef_fixture(), True{})
    case Fail{_}:
      False{}

def small_roundtrip_ok() -> Bool:
  small_roundtrip.go(deserialize_checked(small_ef_fixture()))

def small_hi_roundtrip.go(r: Result<&2, &2, EfWireError, ExtendedTransactionBytes>) -> Bool:
  match r:
    case Done{ef}:
      list_eq(serialize(ef), small_ef_hi_fixture(), True{})
    case Fail{_}:
      False{}

def small_hi_roundtrip_ok() -> Bool:
  small_hi_roundtrip.go(deserialize_checked(small_ef_hi_fixture()))

def small_project.go(r: Result<&2, &2, EfWireError, ExtendedTransactionBytes>) -> Bool:
  match r:
    case Done{ef}:
      list_eq(TBytes.serialize(to_raw(ef)), small_ef_raw_fixture(), True{})
    case Fail{_}:
      False{}

def small_project_ok() -> Bool:
  small_project.go(deserialize_checked(small_ef_fixture()))

def small_txid.go(r: Result<&2, &2, EfWireError, ExtendedTransactionBytes>) -> Bool:
  match r:
    case Done{ef}:
      list_eq(TBytes.txid(to_raw(ef)),
        [142, 198, 21, 113, 163, 232, 52, 239, 98, 144, 139, 13, 251, 71,
         60, 249, 253, 190, 222, 197, 248, 61, 1, 228, 155, 160, 114, 105,
         49, 212, 98, 12],
        True{})
    case Fail{_}:
      False{}

def small_txid_ok() -> Bool:
  small_txid.go(deserialize_checked(small_ef_fixture()))
