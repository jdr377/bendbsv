import Base
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../merkle/bump_wire.bend as BumpWire
import ./tx_bytes.bend as TBytes

# ==============================================================================
# BRC-62 BEEF V1 wire codec (bsv-plan-beef-v1)
#
# Reference: ReferenceRepos/BRCs/transactions/0062.md
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/Beef.ts
#               (toWriter 1169-1181, BeefTx.toWriter 241-286, fromReader 1240-1273,
#               BeefTx.fromReader 288-311), BeefConstants.ts (BEEF_V1 = 4022206465
#               = bytes 01 00 BE EF little-endian)
# Fixture provenance: ts-stack conformance/vectors/sdk/transactions/serialization.json,
#               vector tx-003 ("BEEF V1 encoded transaction — outer wrapper
#               contains merkle paths and two transactions") == the BRC-62 spec
#               "BEEF Example" hex; the computed txids and the block-814435
#               merkle root were cross-checked with an independent Python
#               SHA-256d oracle (bb6f640cc4ee56bf38eb5a1969ac0c16caa2d3d202b22bf3735d10eec0ca6e00).
#
# Wire format (V1):
#   version u32le (4022206465, bytes 01 00 BE EF) | varint nBUMPs | BUMP blobs |
#   varint nTransactions | per transaction: rawtx bytes [BRC-12] | presence byte |
#   [varint bumpIndex]. Presence byte: 0 = no BUMP, 1 = BUMP follows; any other
#   value rejects as BadPresenceFlag{} (BRC-62 defines only 00/01).
#   The bumpIndex is an index into the BUMPs array (not a byte offset).
#
# Design notes:
#   * Version dispatch is explicit: version must be exactly 4022206465 (V1);
#     anything else rejects as BadVersion{}. V2 (02 00 BE EF, BRC-96 txid-only
#     records) lives in this same module, below the V1 section; both dispatches
#     are strict and symmetric.
#   * Order is preserved exactly as read: BUMPs first, then transactions;
#     serialization writes the same order. The TS writer re-sorts transactions
#     into dependency order on serialize; this codec preserves the input
#     order verbatim (BRC-62 does not require the writer to sort; the
#     dependency-order rule is a sender-side concern recorded here, not a
#     parser relaxation: a parsed BEEF is a SYNTAX object).
#   * A syntactically valid parsed BEEF is NOT SPV-verified: nothing here
#     checks that a bumpIndex is in range (see check_bump_indices, a
#     separate explicit pass), that any txid matches a BUMP's level-0 marked
#     leaves, that the DAG is acyclic, or that any Merkle root matches a
#     block header. Proof/graph acceptance is a separate concern.
#   * BUMPs are parsed with the real BRC-74 compound path model
#     (BumpWire granular readers over a cursor; the level-0 non-empty rule
#     and 1..64 tree height apply as in pkgs/merkle/bump_wire.bend). The
#     remainder cursor is threaded through: BEEF is self-delimiting per
#     record, so no BUMP or transaction is required to consume the whole
#     remaining input.
#   * Transactions are parsed with the checked cursor model
#     (TBytes.TransactionBytes); the exact-remainder requirement applies only
#     to the very end of the BEEF stream (Trailing{}).
#   * Counts and indices travel as two-word U64 values and are narrowed to a
#     Nat only after the high word is proven zero; no protocol magnitude is
#     ever a unary Nat. bumpIndex has the same narrowing rule; a bump index
#     exceeding 2^32-1 rejects as TooLong{} (a stricter-than-reference local
#     limit; the TS reader accepts up to 2^53, but such BUMPs arrays cannot
#     exist inside a real byte string).
# ==============================================================================

type BumpIndex is Data:
  NoBump{}
  BumpAt{index: Nat}

type BeefTxBytes is Data:
  BeefTxBytes{tx: TBytes.TransactionBytes, bump_index: BumpIndex}

type BeefV1 is Data:
  BeefV1{bumps: +List<BumpWire.Bump>, txs: +List<BeefTxBytes>}

type BeefWireError is Data:
  BadVersion{}        # version bytes other than 01 00 BE EF
  Truncated{}
  Trailing{}          # bytes remained after the last transaction record
  NonMinimal{}        # non-canonical CompactSize prefix
  TooLong{}           # a count exceeds the accepted cap
  BadPresenceFlag{}   # presence byte other than 0x00/0x01 (V1)
  BadFormatFlag{}     # tx data format byte other than 0x00/0x01/0x02 (V2)
  BadBumpIndex{}      # a bump index does not address the BUMPs array
  MissingDependency{} # V2 txid-only record outside the caller-owned known-transaction trust set
  Bump{error: BumpWire.BumpError}
  Tx{error: TBytes.TxWireError}

type BumpOut is Data:
  BumpOut{bump: BumpWire.Bump, rest: Cursor.Cursor}

type TxRecordOut is Data:
  TxRecordOut{record: BeefTxBytes, rest: Cursor.Cursor}

type RecordsOut is Data:
  RecordsOut{txs: +List<BeefTxBytes>, rest: Cursor.Cursor}

type RecordsStep is Data:
  RecordsStepFail{error: BeefWireError}
  RecordsStep{rec: TxRecordOut}

type CountOut is Data:
  CountOut{count: Nat, rest: Cursor.Cursor}

# --- error mapping (callees first) ---

def beef_error_from_cursor(+e: Cursor.ParseError) -> BeefWireError:
  match e:
    case Cursor.UnexpectedEof{}:
      Truncated{}
    case Cursor.BadByte{}:
      BadVersion{}
    case Cursor.ResourceLimit{}:
      TooLong{}

def beef_error_from_compact(+e: CompactSize.CompactError) -> BeefWireError:
  match e:
    case CompactSize.Truncated{}:
      Truncated{}
    case CompactSize.NonMinimal{}:
      NonMinimal{}
    case CompactSize.ResourceLimit{}:
      TooLong{}

def beef_error_from_bump(+e: BumpWire.BumpError) -> BeefWireError:
  match e:
    case BumpWire.Truncated{}:
      Truncated{}
    case BumpWire.BadVarint{}:
      NonMinimal{}
    case _:
      Bump{e}

def beef_error_from_txbytes(+e: TBytes.TxWireError) -> BeefWireError:
  match e:
    case TBytes.BadByte{}:
      BadVersion{}
    case TBytes.Truncated{}:
      Truncated{}
    case TBytes.Trailing{}:
      Trailing{}
    case TBytes.NonMinimal{}:
      NonMinimal{}
    case TBytes.TooLong{}:
      TooLong{}
    case TBytes.Unsupported{}:
      Tx{e}

def new_cursor_of.go(b: Bool, bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  match b:
    case True{}:
      Some{Cursor.Cursor{bs}}
    case False{}:
      None{}

def new_cursor_of(+bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  new_cursor_of.go(Validated.bytes_ok(bs), bs)

def read_fixed_u32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, BeefWireError, Cursor.CursorU32>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_cursor(e)}
    case Done{v}:
      Done{v}

def read_fixed_u32(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, Cursor.CursorU32>:
  read_fixed_u32.go(Cursor.read_u32_le(c))

def read_fixed_exact8.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, BeefWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_fixed_exact8(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, Cursor.CursorExact>:
  read_fixed_exact8.go(Cursor.read_exact(8, 8, c))

# CompactSize count, narrowed to a Nat only after the high word proves zero.
def read_count_nat.go(hi_is_zero: Bool, +w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, BeefWireError, CountOut>:
  match hi_is_zero:
    case True{}:
      match w:
        case U64.U64{lo, hi}:
          Done{CountOut{U32.to_nat(lo), rest}}
    case False{}:
      Fail{TooLong{}}

def read_count_nat.hi_check(+w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, BeefWireError, CountOut>:
  match w:
    case U64.U64{lo, hi}:
      read_count_nat.go(U32.is_eq(hi, 0), w, rest)

def read_count_nat.check(+co: CompactSize.CompactOut) -> Result<&2, &2, BeefWireError, CountOut>:
  match co:
    case CompactSize.CompactOut{value, rest}:
      read_count_nat.hi_check(value, rest)

def read_count_nat.go2(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, BeefWireError, CountOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_compact(e)}
    case Done{co}:
      read_count_nat.check(co)

def read_count_nat(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, CountOut>:
  read_count_nat.go2(CompactSize.decode(c))
def version_bytes() -> +List<U32>:
  [1, 0, 190, 239]

def beef_v1_version() -> U32:
  4022206465
# ==========================================================================
# BUMP record prefix parse (returns the remainder cursor; BEEF is self-delimiting)
# ==========================================================================

def bump_prefix.level0(+levels: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +height: U32, +rest4: Cursor.Cursor, ok: Bool) -> Result<&2, &2, BeefWireError, BumpOut>:
  match ok:
    case True{}:
      Done{BumpOut{BumpWire.Bump{bh, height, levels}, rest4}}
    case False{}:
      Fail{Bump{BumpWire.EmptyLevelZero{}}}

def bump_prefix.levels(r: Result<&2, &2, BumpWire.BumpError, BumpWire.LevelsOut>, +bh: U64.U64, +height: U32) -> Result<&2, &2, BeefWireError, BumpOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_bump(e)}
    case Done{rec}:
      match rec:
        case BumpWire.LevelsOut{+levels, rest4}:
          bump_prefix.level0(levels, bh, height, rest4, BumpWire.level0_ok(levels))

def bump_prefix.body(+rest3: Cursor.Cursor, +bh: U64.U64, +height: U32, ok: Bool) -> Result<&2, &2, BeefWireError, BumpOut>:
  match ok:
    case False{}:
      Fail{Bump{BumpWire.BadHeight{}}}
    case True{}:
      bump_prefix.levels(BumpWire.read_levels(rest3, U32.to_nat(height)), bh, height)

def bump_prefix.height_byte(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +bh: U64.U64) -> Result<&2, &2, BeefWireError, BumpOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_cursor(e)}
    case Done{v}:
      match v:
        case Cursor.CursorU32{+height, rest2}:
          bump_prefix.body(rest2, bh, height, BumpWire.check_height(height))

def bump_prefix.block_height(r: Result<&2, &2, BumpWire.BumpError, BumpWire.HeightOut>) -> Result<&2, &2, BeefWireError, BumpOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_bump(e)}
    case Done{ho}:
      match ho:
        case BumpWire.HeightOut{value, rest}:
          bump_prefix.height_byte(Cursor.read_byte(rest), value)

def parse_bump_prefix(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, BumpOut>:
  bump_prefix.block_height(BumpWire.read_block_height(c))

# ==========================================================================
# Transaction record prefix parse (no exact-remainder requirement)
# ==========================================================================

type TxOut is Data:
  TxOut{tx: TBytes.TransactionBytes, rest: Cursor.Cursor}

def tx_prefix.locktime(+version: U32, +inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, r: Result<&2, &2, TBytes.TxWireError, Cursor.CursorU32>) -> Result<&2, &2, BeefWireError, TxOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_txbytes(e)}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          Done{TxOut{TBytes.TransactionBytes{version, inputs, outputs, value}, rest}}

def tx_prefix.outputs_go(+version: U32, +inputs: +List<TBytes.TxInBytes>, r: Result<&2, &2, TBytes.TxWireError, TBytes.OutputsOut>) -> Result<&2, &2, BeefWireError, TxOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_txbytes(e)}
    case Done{oo}:
      match oo:
        case TBytes.OutputsOut{outputs, rest}:
          tx_prefix.locktime(version, inputs, outputs, TBytes.read_fixed_u32(rest))

def tx_prefix.outputs_map(+version: U32, +inputs: +List<TBytes.TxInBytes>, r: Result<&2, &2, TBytes.TxWireError, TBytes.OutputsOut>) -> Result<&2, &2, BeefWireError, TxOut>:
  tx_prefix.outputs_go(version, inputs, r)

def tx_prefix.n_out(+version: U32, +inputs: +List<TBytes.TxInBytes>, r: Result<&2, &2, BeefWireError, CountOut>) -> Result<&2, &2, BeefWireError, TxOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          tx_prefix.outputs_map(version, inputs, TBytes.parse_outputs(rest, count))

def tx_prefix.inputs_go(+version: U32, r: Result<&2, &2, TBytes.TxWireError, TBytes.InputsOut>) -> Result<&2, &2, BeefWireError, TxOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_txbytes(e)}
    case Done{io}:
      match io:
        case TBytes.InputsOut{inputs, rest}:
          tx_prefix.n_out(version, inputs, read_count_nat(rest))

def tx_prefix.inputs_map(+version: U32, r: Result<&2, &2, TBytes.TxWireError, TBytes.InputsOut>) -> Result<&2, &2, BeefWireError, TxOut>:
  tx_prefix.inputs_go(version, r)

def tx_prefix.n_in(+version: U32, r: Result<&2, &2, BeefWireError, CountOut>) -> Result<&2, &2, BeefWireError, TxOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          tx_prefix.inputs_map(version, TBytes.parse_inputs(rest, count))

def tx_prefix.version(r: Result<&2, &2, BeefWireError, Cursor.CursorU32>) -> Result<&2, &2, BeefWireError, TxOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          tx_prefix.n_in(value, read_count_nat(rest))

def parse_tx_prefix(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxOut>:
  tx_prefix.version(read_fixed_u32(c))

# ==========================================================================
# Presence byte and bump index (V1: presence follows the rawtx)
# ==========================================================================

def presence.index(+tx: TBytes.TransactionBytes, r: Result<&2, &2, BeefWireError, CountOut>) -> Result<&2, &2, BeefWireError, TxRecordOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          Done{TxRecordOut{BeefTxBytes{tx, BumpAt{count}}, rest}}

def presence.flag(+tx: TBytes.TransactionBytes, +rest: Cursor.Cursor, flag: U32) -> Result<&2, &2, BeefWireError, TxRecordOut>:
  match flag:
    case 0:
      Done{TxRecordOut{BeefTxBytes{tx, NoBump{}}, rest}}
    case 1:
      presence.index(tx, read_count_nat(rest))
    case _:
      Fail{BadPresenceFlag{}}

def presence.byte(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +tx: TBytes.TransactionBytes) -> Result<&2, &2, BeefWireError, TxRecordOut>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_cursor(e)}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          presence.flag(tx, rest, value)

def tx_record.step(r: Result<&2, &2, BeefWireError, TxOut>) -> Result<&2, &2, BeefWireError, TxRecordOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case TxOut{tx, rest}:
          presence.byte(Cursor.read_byte(rest), tx)

def parse_tx_record(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxRecordOut>:
  tx_record.step(parse_tx_prefix(c))

# ==========================================================================
# BUMP sequence parse (bounded by the input bytes)
# ==========================================================================

type BumpsOut is Data:
  BumpsOut{bumps: +List<BumpWire.Bump>, rest: Cursor.Cursor}

type BumpsStep is Data:
  BumpsStepFail{error: BeefWireError}
  BumpsStep{rec: BumpOut}

def bumps.step_of(r: Result<&2, &2, BeefWireError, BumpOut>) -> BumpsStep:
  match r:
    case Fail{e}:
      BumpsStepFail{e}
    case Done{rec}:
      BumpsStep{rec}

def bumps.go(fuel: Nat, +c: Cursor.Cursor, +acc: +List<BumpWire.Bump>, +step: BumpsStep) -> Result<&2, &2, BeefWireError, BumpsOut>:
  match fuel:
    case 0n:
      Done{BumpsOut{List.reverse(&2, BumpWire.Bump, acc), c}}
    case 1n+q:
      match step:
        case BumpsStepFail{e}:
          Fail{e}
        case BumpsStep{rec}:
          match rec:
            case BumpOut{bump, rest}:
              bumps.go(q, rest, bump <> acc, bumps.step_of(parse_bump_prefix(rest)))

def parse_bumps(+c: Cursor.Cursor, count: Nat) -> Result<&2, &2, BeefWireError, BumpsOut>:
  bumps.go(count, c, Nil{}, bumps.step_of(parse_bump_prefix(c)))

# ==========================================================================
# Transaction sequence parse
# ==========================================================================

def records.step_of(r: Result<&2, &2, BeefWireError, TxRecordOut>) -> RecordsStep:
  match r:
    case Fail{e}:
      RecordsStepFail{e}
    case Done{rec}:
      RecordsStep{rec}

def records.go(fuel: Nat, +c: Cursor.Cursor, +acc: +List<BeefTxBytes>, +step: RecordsStep) -> Result<&2, &2, BeefWireError, RecordsOut>:
  match fuel:
    case 0n:
      Done{RecordsOut{List.reverse(&2, BeefTxBytes, acc), c}}
    case 1n+q:
      match step:
        case RecordsStepFail{e}:
          Fail{e}
        case RecordsStep{rec}:
          match rec:
            case TxRecordOut{record, rest}:
              records.go(q, rest, record <> acc, records.step_of(parse_tx_record(rest)))

def parse_records(+c: Cursor.Cursor, count: Nat) -> Result<&2, &2, BeefWireError, RecordsOut>:
  records.go(count, c, Nil{}, records.step_of(parse_tx_record(c)))

# ==========================================================================
# Top-level BEEF V1 parse
# ==========================================================================

def done_beef(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefTxBytes>, is_nil: Bool) -> Result<&2, &2, BeefWireError, BeefV1>:
  match is_nil:
    case True{}:
      Done{BeefV1{bumps, txs}}
    case False{}:
      Fail{Trailing{}}

def finish_beef(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefTxBytes>) -> Result<&2, &2, BeefWireError, BeefV1>:
  done_beef(rest, bumps, txs, Nat.is_eq(Cursor.remaining(rest), 0n))

def finish_beef_txs(r: Result<&2, &2, BeefWireError, RecordsOut>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, BeefV1>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case RecordsOut{txs, rest}:
          finish_beef(rest, bumps, txs)

def step_n_txs(r: Result<&2, &2, BeefWireError, CountOut>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, BeefV1>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          finish_beef_txs(parse_records(rest, count), bumps)

def parse_beef.bumps(r: Result<&2, &2, BeefWireError, BumpsOut>) -> Result<&2, &2, BeefWireError, BeefV1>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case BumpsOut{bumps, rest}:
          step_n_txs(read_count_nat(rest), bumps)

def parse_beef.n_bumps(r: Result<&2, &2, BeefWireError, CountOut>) -> Result<&2, &2, BeefWireError, BeefV1>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          parse_beef.bumps(parse_bumps(rest, count))

def parse_beef.version_check(value: U32, +rest: Cursor.Cursor, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV1>:
  match ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      parse_beef.n_bumps(read_count_nat(rest))

def parse_beef.version(r: Result<&2, &2, BeefWireError, Cursor.CursorU32>) -> Result<&2, &2, BeefWireError, BeefV1>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{+value, rest}:
          parse_beef.version_check(value, rest, U32.is_eq(value, beef_v1_version()))

def parse_beef.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, BeefWireError, BeefV1>:
  match m:
    case None{}:
      Fail{BadVersion{}}
    case Some{c}:
      parse_beef.version(read_fixed_u32(c))

def deserialize_checked(+bs: +List<U32>) -> Result<&2, &2, BeefWireError, BeefV1>:
  parse_beef.go(new_cursor_of(bs))
# ==========================================================================
# Serialization (callees first)
# ==========================================================================

def bump_index_bytes(idx: BumpIndex) -> +List<U32>:
  match idx:
    case NoBump{}:
      [0]
    case BumpAt{index}:
      List.append(&2, U32, [1], CompactSize.encode(U64.U64{U32.from_nat(index), 0}))

def serialize_record(rec: BeefTxBytes) -> +List<U32>:
  match rec:
    case BeefTxBytes{tx, bump_index}:
      List.append(&2, U32, TBytes.serialize(tx), bump_index_bytes(bump_index))

def serialize_records.go(+xs: +List<BeefTxBytes>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      List.append(&2, U32, serialize_record(h), serialize_records.go(t))

def encode_bump_bumps(+xs: +List<BumpWire.Bump>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      # W6-E delimited hunk (Track F owns BEEF serializer rejection): the
      # trusted serializer is used here because encode_v1() is a total
      # syntax encoder over records that parse/validation produced; the
      # checked entry point is serialize_v1 (below, next to serialize_v2).
      List.append(&2, U32, BumpWire.encode_bump_trusted(h), encode_bump_bumps(t))

def u64_from_nat_lo(n: Nat) -> U64.U64:
  U64.U64{U32.from_nat(n), 0}

# Count-fits-U32 gate for the checked serializers (local policy): a Nat
# count above 4294967295 would silently wrap in u64_from_nat_lo (and hence
# in bump_index_bytes) via U32.from_nat. Scalar comparison only: the
# argument is List.length of an existing list, never a newly allocated
# list, so this never allocates anything proportional to a protocol max.
# The 2^32-1 / 2^32 boundary is pinned by closed scalar laws proposed in
# conformance/core-wave-10/wire/PROPOSED_LAWS_APPEND.bend.
def count_fits_u32(n: Nat) -> Bool:
  Nat.is_le(n, 4294967295n)

def count_gate(ok: Bool) -> Result<&2, &2, BeefWireError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{TooLong{}}

# Syntax-only BEEF V1 encoder (total, no validation — mirrors encode_v2):
# version | varint nBUMPs | BUMPs | varint nTransactions |
# per-record rawtx + presence byte [+ varint index]. Hand-built typed
# records that have not passed validation must go through the checked
# serialize_v1 entry point (defined next to serialize_v2 below), which
# validates and only then emits encode_v1 bytes.
def encode_v1(beef: BeefV1) -> +List<U32>:
  match beef:
    case BeefV1{+bumps, +txs}:
      List.append(&2, U32, version_bytes(),
        List.append(&2, U32, CompactSize.encode(u64_from_nat_lo(List.length(&2, BumpWire.Bump, bumps))),
          List.append(&2, U32, encode_bump_bumps(bumps),
            List.append(&2, U32, CompactSize.encode(u64_from_nat_lo(List.length(&2, BeefTxBytes, txs))), serialize_records.go(txs)))))

# ==========================================================================
# Bump-index range check (a separate explicit pass; syntax parse does not guess)
# ==========================================================================

def check_record.index(+rec: BeefTxBytes, ok: Bool) -> Result<&2, &2, BeefWireError, BeefTxBytes>:
  match ok:
    case True{}:
      Done{rec}
    case False{}:
      Fail{BadBumpIndex{}}

def check_record.bump(+rec: BeefTxBytes, bump_index: BumpIndex, bumps_len: Nat) -> Result<&2, &2, BeefWireError, BeefTxBytes>:
  match bump_index:
    case NoBump{}:
      Done{rec}
    case BumpAt{index}:
      check_record.index(rec, Nat.is_lt(index, bumps_len))

def check_record(+rec: BeefTxBytes, bumps_len: Nat) -> Result<&2, &2, BeefWireError, BeefTxBytes>:
  match rec:
    case BeefTxBytes{tx, bump_index}:
      check_record.bump(rec, bump_index, bumps_len)

def check_records.go(+xs: +List<BeefTxBytes>, +bumps_len: Nat, +acc: +List<BeefTxBytes>, +step: Result<&2, &2, BeefWireError, BeefTxBytes>) -> Result<&2, &2, BeefWireError, +List<BeefTxBytes>>:
  match xs:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          Done{List.reverse(&2, BeefTxBytes, rec <> acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          check_records.go(t, bumps_len, rec <> acc, check_record(h, bumps_len))

def check_records(+xs: +List<BeefTxBytes>, +bumps_len: Nat) -> Result<&2, &2, BeefWireError, +List<BeefTxBytes>>:
  match xs:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      check_records.go(t, bumps_len, Nil{}, check_record(h, bumps_len))

def check_bump_indices.go(r: Result<&2, &2, BeefWireError, +List<BeefTxBytes>>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, BeefV1>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{txs}:
      Done{BeefV1{bumps, txs}}

# Every present bump index must reference the BUMPs array. Index semantics:
# BumpAt{index} addresses BUMPs by position (zero-based).
def check_bump_indices(beef: BeefV1) -> Result<&2, &2, BeefWireError, BeefV1>:
  match beef:
    case BeefV1{+bumps, +txs}:
      check_bump_indices.go(check_records(txs, List.length(&2, BumpWire.Bump, bumps)), bumps)

# ==========================================================================
# Fixtures and law predicates (closed conformance vectors)
# ==========================================================================

def take_bytes.go(fuel: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match fuel:
    case 0n:
      List.reverse(&2, U32, acc)
    case 1n+q:
      match xs:
        case Nil{}:
          List.reverse(&2, U32, acc)
        case Con{h, t}:
          take_bytes.go(q, t, h <> acc)

def take_bytes(n: Nat, +xs: +List<U32>) -> +List<U32>:
  take_bytes.go(n, xs, Nil{})

def brc62_fixture() -> +List<U32>:
  [
   1, 0, 190, 239, 1, 254, 99, 109, 12, 0, 7, 2, 20, 0, 254, 80,
   124, 12, 122, 167, 84, 206, 241, 247, 136, 157, 95, 211, 149, 207, 31, 120,
   93, 215, 222, 152, 238, 216, 149, 219, 237, 254, 78, 91, 199, 13, 21, 2,
   172, 78, 22, 79, 91, 193, 103, 70, 187, 8, 104, 64, 66, 146, 172, 131,
   24, 187, 172, 56, 0, 228, 170, 209, 58, 1, 77, 164, 39, 173, 206, 62,
   1, 11, 0, 188, 79, 243, 149, 239, 209, 23, 25, 178, 119, 105, 76, 250,
   206, 90, 165, 13, 8, 90, 11, 184, 31, 97, 63, 112, 49, 58, 205, 40,
   207, 69, 87, 1, 4, 0, 87, 75, 45, 145, 66, 184, 210, 139, 97, 216,
   142, 59, 44, 63, 68, 216, 88, 65, 19, 86, 180, 154, 40, 164, 100, 59,
   109, 26, 106, 9, 42, 82, 1, 3, 0, 81, 160, 95, 200, 77, 83, 27,
   93, 37, 12, 35, 244, 248, 134, 246, 129, 47, 159, 227, 244, 2, 214, 22,
   7, 249, 119, 180, 236, 210, 112, 28, 25, 1, 0, 0, 253, 120, 21, 41,
   213, 143, 194, 82, 60, 243, 150, 167, 242, 84, 64, 180, 9, 133, 126, 126,
   34, 23, 102, 197, 114, 20, 177, 211, 140, 123, 72, 31, 1, 1, 0, 98,
   245, 66, 244, 94, 163, 102, 15, 134, 192, 19, 206, 216, 5, 52, 203, 95,
   212, 193, 157, 102, 197, 110, 126, 140, 93, 75, 242, 212, 10, 204, 94, 1,
   1, 0, 177, 33, 233, 24, 54, 253, 124, 213, 16, 43, 101, 78, 159, 114,
   243, 207, 111, 219, 253, 11, 22, 28, 83, 169, 197, 75, 18, 200, 65, 18,
   99, 49, 2, 1, 0, 0, 0, 1, 205, 78, 76, 172, 60, 123, 86, 146,
   13, 30, 118, 85, 231, 226, 96, 211, 31, 41, 217, 163, 136, 208, 73, 16,
   241, 187, 215, 35, 4, 167, 144, 41, 1, 0, 0, 0, 107, 72, 48, 69,
   2, 33, 0, 231, 82, 121, 162, 5, 165, 71, 196, 69, 113, 148, 32, 170,
   49, 56, 191, 20, 116, 62, 63, 66, 97, 142, 95, 134, 161, 155, 222, 20,
   187, 149, 247, 2, 32, 100, 119, 125, 52, 119, 107, 5, 216, 22, 218, 241,
   105, 148, 147, 252, 223, 46, 245, 165, 171, 26, 215, 16, 217, 201, 123, 251,
   91, 143, 124, 239, 54, 65, 33, 2, 99, 226, 222, 226, 43, 29, 220, 94,
   17, 246, 250, 184, 188, 210, 55, 139, 221, 25, 88, 13, 100, 5, 1, 234,
   149, 110, 192, 231, 134, 249, 62, 118, 255, 255, 255, 255, 1, 62, 102, 0,
   0, 0, 0, 0, 0, 25, 118, 169, 20, 107, 253, 92, 127, 190, 33, 82,
   157, 69, 128, 61, 188, 240, 200, 125, 211, 199, 30, 251, 194, 136, 172, 0,
   0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 172, 78, 22, 79, 91, 193,
   103, 70, 187, 8, 104, 64, 66, 146, 172, 131, 24, 187, 172, 56, 0, 228,
   170, 209, 58, 1, 77, 164, 39, 173, 206, 62, 0, 0, 0, 0, 106, 71,
   48, 68, 2, 32, 58, 97, 162, 233, 49, 97, 43, 75, 218, 8, 213, 65,
   207, 185, 128, 136, 81, 115, 184, 220, 246, 74, 52, 113, 35, 138, 231, 171,
   205, 54, 141, 100, 2, 32, 76, 191, 36, 240, 75, 154, 162, 37, 109, 137,
   1, 240, 237, 151, 134, 102, 3, 210, 190, 131, 36, 194, 191, 183, 163, 123,
   248, 252, 144, 237, 213, 180, 65, 33, 2, 99, 226, 222, 226, 43, 29, 220,
   94, 17, 246, 250, 184, 188, 210, 55, 139, 221, 25, 88, 13, 100, 5, 1,
   234, 149, 110, 192, 231, 134, 249, 62, 118, 255, 255, 255, 255, 1, 60, 102,
   0, 0, 0, 0, 0, 0, 25, 118, 169, 20, 107, 253, 92, 127, 190, 33,
   82, 157, 69, 128, 61, 188, 240, 200, 125, 211, 199, 30, 251, 194, 136, 172,
   0, 0, 0, 0, 0
  ]

# The fixture with the first transaction's presence byte (483) set to 0x07.
def brc62_bad_presence() -> +List<U32>:
  List.append(&2, U32, take_bytes(483n, brc62_fixture()),
    List.append(&2, U32, [7], Validated.drop_n(484n, brc62_fixture())))

# The fixture with the first transaction's bumpIndex byte (484) set to 0x01.
def brc62_bad_bump_index() -> +List<U32>:
  List.append(&2, U32, take_bytes(484n, brc62_fixture()),
    List.append(&2, U32, [1], Validated.drop_n(485n, brc62_fixture())))

# The fixture with one trailing byte appended.
def brc62_trailing() -> +List<U32>:
  List.append(&2, U32, brc62_fixture(), [0])

# A minimal BEEF V1 envelope: zero BUMPs, one minimal rawtx (10 bytes), and
# the given presence byte (0 = no BUMP; any non-zero presence would require a
# bumpIndex varint — see minimal_envelope_bump). 7 is the invalid-flag probe.
def minimal_envelope(presence: U32) -> +List<U32>:
  [1, 0, 190, 239, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, presence]

# The same envelope with presence byte 1 and bumpIndex varint 0x00.
def minimal_envelope_bump() -> +List<U32>:
  [1, 0, 190, 239, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]

# A minimal envelope with the version bytes swapped to 02 00 BE EF (BEEF V2
# terra incognita — dispatch must reject it).
def minimal_envelope_v2() -> +List<U32>:
  [2, 0, 190, 239, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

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

def minimal_roundtrip.go(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Done{beef}:
      list_eq(encode_v1(beef), minimal_envelope(0), True{})
    case Fail{_}:
      False{}

def minimal_roundtrip_ok() -> Bool:
  minimal_roundtrip.go(deserialize_checked(minimal_envelope(0)))

def bump_index_is_zero(rec: BeefTxBytes) -> Bool:
  match rec:
    case BeefTxBytes{tx, bump_index}:
      match bump_index:
        case BumpAt{index}:
          Nat.is_eq(index, 0n)
        case NoBump{}:
          False{}

def one_record(txs: +List<BeefTxBytes>) -> Bool:
  match txs:
    case Con{rec, Nil{}}:
      bump_index_is_zero(rec)
    case _:
      False{}

def minimal_presence1.go(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Done{beef}:
      match beef:
        case BeefV1{bumps, txs}:
          one_record(txs)
    case Fail{_}:
      False{}

def minimal_presence1_ok() -> Bool:
  minimal_presence1.go(deserialize_checked(minimal_envelope_bump()))

# The BRC-62/serialization.json tx-003 fixture: one BUMP (block 814435,
# tree height 7), two transactions, first with bumpIndex 0, second without a
# BUMP. Compiled-executor predicates; the small envelopes above carry the
# law proofs.
def u64_is(b: U64.U64, lo: U32, hi: U32) -> Bool:
  match b:
    case U64.U64{blo, bhi}:
      U32.is_eq(blo, lo) && U32.is_eq(bhi, hi)

def bump_is_814435(b: BumpWire.Bump) -> Bool:
  match b:
    case BumpWire.Bump{block_height, tree_height, levels}:
      u64_is(block_height, 814435, 0) && U32.is_eq(tree_height, 7)

def fixture_shape_body.bumps(+bumps: +List<BumpWire.Bump>, +txs: +List<BeefTxBytes>) -> Bool:
  match bumps:
    case Con{b0, Nil{}}:
      Nat.is_eq(List.length(&2, BeefTxBytes, txs), 2n) && bump_is_814435(b0)
    case _:
      False{}

def tx_is_no_bump(t: BeefTxBytes) -> Bool:
  match t:
    case BeefTxBytes{tx, bump_index}:
      match bump_index:
        case NoBump{}:
          True{}
        case BumpAt{_}:
          False{}

def fixture_shape_body.txs(+txs: +List<BeefTxBytes>) -> Bool:
  match txs:
    case Con{t0, Con{t1, Nil{}}}:
      bump_index_is_zero(t0) && tx_is_no_bump(t1)
    case _:
      False{}

def fixture_shape_body(beef: BeefV1) -> Bool:
  match beef:
    case BeefV1{+bumps, +txs}:
      fixture_shape_body.bumps(bumps, txs) && fixture_shape_body.txs(txs)

def fixture_shape.go(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Done{beef}:
      fixture_shape_body(beef)
    case Fail{_}:
      False{}

def fixture_shape_ok() -> Bool:
  fixture_shape.go(deserialize_checked(brc62_fixture()))

def fixture_roundtrip.go(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Done{beef}:
      list_eq(encode_v1(beef), brc62_fixture(), True{})
    case Fail{_}:
      False{}

def fixture_roundtrip_ok() -> Bool:
  fixture_roundtrip.go(deserialize_checked(brc62_fixture()))

def fixture_indices.done(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def fixture_indices.check(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Done{beef}:
      fixture_indices.done(check_bump_indices(beef))
    case Fail{_}:
      False{}

def fixture_indices_ok() -> Bool:
  fixture_indices.check(deserialize_checked(brc62_fixture()))

def fixture_bad_index.done(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Fail{e}:
      match e:
        case BadBumpIndex{}:
          True{}
        case _:
          False{}
    case Done{_}:
      False{}

def fixture_bad_index.go(r: Result<&2, &2, BeefWireError, BeefV1>) -> Bool:
  match r:
    case Done{beef}:
      fixture_bad_index.done(check_bump_indices(beef))
    case Fail{_}:
      False{}

def fixture_bad_index_ok() -> Bool:
  fixture_bad_index.go(deserialize_checked(brc62_bad_bump_index()))

# ==============================================================================
# BRC-96 BEEF V2 wire codec (bsv-plan-beef-v2)
#
# Reference: ReferenceRepos/BRCs/transactions/0096.md
#   ("BRC-96: BEEF V2, Txid Only Extension")
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/Beef.ts,
#               BeefTx.ts (V2 branch of toWriter/fromReader),
#               BeefConstants.ts (BEEF_V2 = 4022206466 = bytes 02 00 BE EF;
#               TX_DATA_FORMAT: RAWTX = 0, RAWTX_AND_BUMP_INDEX = 1,
#               TXID_ONLY = 2)
# Fixture provenance: the minimal/synthetic V2 fixtures in this section are
#   pinned by hand-checked byte layout and an independent Python SHA-256d
#   oracle (.scratch/fixture_scan3.py): the minimal rawtx
#   `[1,0,0,0, 0, 0,0,0,0,0]` hashes to digest
#   43ec7a579f5561a42a7e9637ad4156672735a658be2752181801f723ba3316d2, the 32
#   bytes stored on the wire for a txid-only record. The two-root fixture's
#   BUMPs are synthetic (block heights 100/200, tree height 1, single leaf
#   each), sized to exercise multiple merkle roots without the 677-byte
#   BRC-62 body.
#
# Wire format (V2):
#   version u32le (4022206466, bytes 02 00 BE EF) | varint nBUMPs | BUMP blobs |
#   varint nTransactions | per record, LEADING Tx Data Format byte:
#     00 -> raw transaction without BUMP index (BRC-12 bytes follow)
#     01 -> raw transaction WITH BUMP index: the varint bumpIndex is written
#           FIRST (unlike V1), then the BRC-12 raw transaction bytes
#     02 -> txid-only: 32 bytes in internal (reversed) byte order; no raw
#           transaction, no BUMP index, and NO source output values exist on
#           the record — a txid-only record cannot invent source output
#           amounts/scripts; it carries exactly its 32-byte txid
#   any other value rejects as BadFormatFlag{} (V2 renames the byte that held
#   V1's presence flag; BRC-96 defines only 00/01/02).
#
# Design notes:
#   * V1 support is preserved verbatim: version dispatch is explicit and
#     symmetric (V1 bytes reject at deserialize_v2_checked as BadVersion{},
#     V2 bytes reject at deserialize_checked as BadVersion{} — see law
#     bsv_plan_beef_v2_unknown_version_rejected).
#   * Ordering follows the V1 rules: parents (including txid-only records)
#     must occur before children; this codec preserves the serialized order
#     verbatim (syntax object; dependency-order acceptance is a separate,
#     validation-layer concern — see bsv-plan-beef-graph).
#   * A txid-only record is treated as implicitly valid; additional
#     transactions consuming its outputs treat those inputs as fully
#     validated. That semantic is only safe between parties with a shared
#     history. For STANDALONE verification the caller must supply an explicit
#     caller-owned known-transaction trust set; check_txid_only_known rejects
#     any txid-only record whose txid is absent as MissingDependency{} —
#     the "explicit agreement requirement" of the bead. The trust set is
#     never inferred, defaulted, or widened by this module.
#   * The trust set is keyed by the same 32-byte internal (wire) byte order
#     as the serialized record payload (byte-identical comparison).
#   * Multiple roots are first-class: the BUMPs array is unchanged (any
#     number of compound paths, any block heights). The multi-root fixture
#     demonstrates two roots in one BEEF.
#   * Counts and indices are two-word U64 values narrowed to Nat only after
#     the high word proves zero; bumpIndex has the usual narrowing rule.
# ==============================================================================

type BeefV2Record is Data:
  RawBeefV2{tx: TBytes.TransactionBytes, bump_index: BumpIndex}
  TxidOnlyV2{txid: +List<U32>}

type BeefV2 is Data:
  BeefV2{bumps: +List<BumpWire.Bump>, txs: +List<BeefV2Record>}

type TxV2Out is Data:
  TxV2Out{record: BeefV2Record, rest: Cursor.Cursor}

type V2RecordsOut is Data:
  V2RecordsOut{txs: +List<BeefV2Record>, rest: Cursor.Cursor}

type V2RecordsStep is Data:
  V2RecordsStepFail{error: BeefWireError}
  V2RecordsStep{rec: TxV2Out}

def version_bytes_v2() -> +List<U32>:
  [2, 0, 190, 239]

def beef_v2_version() -> U32:
  4022206466

# ==========================================================================
# Record parse helpers (V2: format byte leads; bump index precedes the rawtx)
# ==========================================================================

def tx_v2.txid.go(ex: Cursor.CursorExact) -> Result<&2, &2, BeefWireError, TxV2Out>:
  match ex:
    case Cursor.CursorExact{+bytes, rest}:
      Done{TxV2Out{TxidOnlyV2{bytes}, rest}}

def tx_v2.txid.go2(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, BeefWireError, TxV2Out>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_cursor(e)}
    case Done{ex}:
      tx_v2.txid.go(ex)

def tx_v2.txid(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:
  tx_v2.txid.go2(Cursor.read_exact(32, 32, c))

def tx_v2.raw.go(r: Result<&2, &2, BeefWireError, TxOut>) -> Result<&2, &2, BeefWireError, TxV2Out>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case TxOut{tx, rest}:
          Done{TxV2Out{RawBeefV2{tx, NoBump{}}, rest}}

def tx_v2.raw(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:
  tx_v2.raw.go(parse_tx_prefix(c))

def tx_v2.bump.go(+count: Nat, r: Result<&2, &2, BeefWireError, TxOut>) -> Result<&2, &2, BeefWireError, TxV2Out>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case TxOut{tx, rest}:
          Done{TxV2Out{RawBeefV2{tx, BumpAt{count}}, rest}}

def tx_v2.bump.go2(+count: Nat, +rest: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:
  tx_v2.bump.go(count, parse_tx_prefix(rest))

def tx_v2.bump.check(r: Result<&2, &2, BeefWireError, CountOut>) -> Result<&2, &2, BeefWireError, TxV2Out>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          tx_v2.bump.go2(count, rest)

def tx_v2.bump(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:
  tx_v2.bump.check(read_count_nat(c))

def tx_v2.format(flag: U32, +rest: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:
  match flag:
    case 0:
      tx_v2.raw(rest)
    case 1:
      tx_v2.bump(rest)
    case 2:
      tx_v2.txid(rest)
    case _:
      Fail{BadFormatFlag{}}

def parse_v2_record.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, BeefWireError, TxV2Out>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_cursor(e)}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest}:
          tx_v2.format(value, rest)

def parse_v2_record(+c: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:
  parse_v2_record.go(Cursor.read_byte(c))

# ==========================================================================
# Record sequence parse (self-delimiting records; exact-remainder at the end)
# ==========================================================================

def v2_step_of(r: Result<&2, &2, BeefWireError, TxV2Out>) -> V2RecordsStep:
  match r:
    case Fail{e}:
      V2RecordsStepFail{e}
    case Done{rec}:
      V2RecordsStep{rec}

def v2_records.go(fuel: Nat, +c: Cursor.Cursor, +acc: +List<BeefV2Record>, +step: V2RecordsStep) -> Result<&2, &2, BeefWireError, V2RecordsOut>:
  match fuel:
    case 0n:
      Done{V2RecordsOut{List.reverse(&2, BeefV2Record, acc), c}}
    case 1n+q:
      match step:
        case V2RecordsStepFail{e}:
          Fail{e}
        case V2RecordsStep{rec}:
          match rec:
            case TxV2Out{record, rest}:
              v2_records.go(q, rest, record <> acc, v2_step_of(parse_v2_record(rest)))

def parse_v2_records(+c: Cursor.Cursor, count: Nat) -> Result<&2, &2, BeefWireError, V2RecordsOut>:
  v2_records.go(count, c, Nil{}, v2_step_of(parse_v2_record(c)))

# ==========================================================================
# Top-level BEEF V2 parse (version dispatch is cut strictly on 02 00 BE EF)
# ==========================================================================

def done_beef_v2(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefV2Record>, is_nil: Bool) -> Result<&2, &2, BeefWireError, BeefV2>:
  match is_nil:
    case True{}:
      Done{BeefV2{bumps, txs}}
    case False{}:
      Fail{Trailing{}}

def finish_beef_v2(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefV2Record>) -> Result<&2, &2, BeefWireError, BeefV2>:
  done_beef_v2(rest, bumps, txs, Nat.is_eq(Cursor.remaining(rest), 0n))

def finish_beef_v2_txs(r: Result<&2, &2, BeefWireError, V2RecordsOut>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case V2RecordsOut{txs, rest}:
          finish_beef_v2(rest, bumps, txs)

def step_n_txs_v2(r: Result<&2, &2, BeefWireError, CountOut>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          finish_beef_v2_txs(parse_v2_records(rest, count), bumps)

def parse_beef_v2.bumps(r: Result<&2, &2, BeefWireError, BumpsOut>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case BumpsOut{bumps, rest}:
          step_n_txs_v2(read_count_nat(rest), bumps)

def parse_beef_v2.n_bumps(r: Result<&2, &2, BeefWireError, CountOut>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          parse_beef_v2.bumps(parse_bumps(rest, count))

def parse_beef_v2.version_check(value: U32, +rest: Cursor.Cursor, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV2>:
  match ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      parse_beef_v2.n_bumps(read_count_nat(rest))

def parse_beef_v2.version(r: Result<&2, &2, BeefWireError, Cursor.CursorU32>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{+value, rest}:
          parse_beef_v2.version_check(value, rest, U32.is_eq(value, beef_v2_version()))

def parse_beef_v2.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match m:
    case None{}:
      Fail{BadVersion{}}
    case Some{c}:
      parse_beef_v2.version(read_fixed_u32(c))

def deserialize_v2_checked(+bs: +List<U32>) -> Result<&2, &2, BeefWireError, BeefV2>:
  parse_beef_v2.go(new_cursor_of(bs))

# ==========================================================================
# Serialization (V2: Tx Data Format byte leads each record)
#
# encode_v2* are the internal syntax callees: they emit whatever typed
# value they are given. The public serialize_v2 below is the checked
# serializer used by every production caller (consumer bridge, wallet
# packaging, Atomic): it rejects, before returning any bytes,
#   * format-02 records whose txid is not exactly 32 bytes
#     (Truncated{} below 32, Trailing{} above 32, BadFormatFlag{} when a
#     carried word is not a byte),
#   * BumpAt indices outside the BUMPs array (BadBumpIndex{}),
#   * raw transactions and BUMPs that are not representable on the wire
#     (their encoding does not reparse to the same encoding), and
#   * transitively, any record variant that fails these checks, whether
#     the value came from wire parsing or was built as a typed value
#     bypassing the parser. Syntax-only conformance lanes (wire
#     roundtrip / J03 reserialization evidence) call encode_v2 directly.
# ==========================================================================

def encode_v2_record(rec: BeefV2Record) -> +List<U32>:
  match rec:
    case RawBeefV2{tx, bump_index}:
      match bump_index:
        case NoBump{}:
          List.append(&2, U32, [0], TBytes.serialize(tx))
        case BumpAt{index}:
          List.append(&2, U32, [1], List.append(&2, U32, CompactSize.encode(u64_from_nat_lo(index)), TBytes.serialize(tx)))
    case TxidOnlyV2{txid}:
      List.append(&2, U32, [2], txid)

def encode_v2_records.go(+xs: +List<BeefV2Record>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      List.append(&2, U32, encode_v2_record(h), encode_v2_records.go(t))

def encode_v2(beef: BeefV2) -> +List<U32>:
  match beef:
    case BeefV2{+bumps, +txs}:
      List.append(&2, U32, version_bytes_v2(),
        List.append(&2, U32, CompactSize.encode(u64_from_nat_lo(List.length(&2, BumpWire.Bump, bumps))),
          List.append(&2, U32, encode_bump_bumps(bumps),
            List.append(&2, U32, CompactSize.encode(u64_from_nat_lo(List.length(&2, BeefV2Record, txs))), encode_v2_records.go(txs)))))

# --- checked record serialization ---

def ser_tx_error(e: TBytes.TxWireError) -> BeefWireError:
  match e:
    case TBytes.BadByte{}:
      BadFormatFlag{}
    case _:
      beef_error_from_txbytes(e)

def ser_tx_bytes.eq(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match ok:
    case True{}:
      Done{bs}
    case False{}:
      Fail{BadFormatFlag{}}

def ser_tx_bytes.go(+bs: +List<U32>, r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{ser_tx_error(e)}
    case Done{tx2}:
      ser_tx_bytes.eq(bs, list_eq(TBytes.serialize(tx2), bs, True{}))

# A raw transaction is serializable iff its encoding reparses (syntax
# decoder) to a transaction with the identical encoding.
def ser_tx_bytes(+tx: TBytes.TransactionBytes) -> Result<&2, &2, BeefWireError, +List<U32>>:
  ser_tx_bytes.go(TBytes.serialize(tx), TBytes.deserialize_checked(TBytes.serialize(tx)))

def serialize_v2_record.txid_bytes(+txid: +List<U32>, ok: Bool) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match ok:
    case True{}:
      Done{List.append(&2, U32, [2], txid)}
    case False{}:
      Fail{BadFormatFlag{}}

def serialize_v2_record.txid_len(+txid: +List<U32>, small: Bool, big: Bool) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match small:
    case True{}:
      Fail{Truncated{}}
    case False{}:
      match big:
        case True{}:
          Fail{Trailing{}}
        case False{}:
          serialize_v2_record.txid_bytes(txid, Validated.bytes_ok(txid))

def serialize_v2_record.no_bump.go(r: Result<&2, &2, BeefWireError, +List<U32>>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+bs}:
      Done{List.append(&2, U32, [0], bs)}

def serialize_v2_record.no_bump(+tx: TBytes.TransactionBytes) -> Result<&2, &2, BeefWireError, +List<U32>>:
  serialize_v2_record.no_bump.go(ser_tx_bytes(tx))

def serialize_v2_record.bump_bytes(index: Nat, +bs: +List<U32>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  Done{List.append(&2, U32, [1], List.append(&2, U32, CompactSize.encode(u64_from_nat_lo(index)), bs))}

def serialize_v2_record.bump_tx.go(index: Nat, r: Result<&2, &2, BeefWireError, +List<U32>>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+bs}:
      serialize_v2_record.bump_bytes(index, bs)

def serialize_v2_record.bump_tx(+tx: TBytes.TransactionBytes, index: Nat) -> Result<&2, &2, BeefWireError, +List<U32>>:
  serialize_v2_record.bump_tx.go(index, ser_tx_bytes(tx))

def serialize_v2_record.bump.go(+tx: TBytes.TransactionBytes, +index: Nat, in_range: Bool) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match in_range:
    case False{}:
      Fail{BadBumpIndex{}}
    case True{}:
      serialize_v2_record.bump_tx(tx, index)

def serialize_v2_record.bump(+tx: TBytes.TransactionBytes, +index: Nat, +bumps_len: Nat) -> Result<&2, &2, BeefWireError, +List<U32>>:
  serialize_v2_record.bump.go(tx, index, Nat.is_lt(index, bumps_len))

def serialize_v2_record(rec: BeefV2Record, +bumps_len: Nat) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match rec:
    case RawBeefV2{tx, bump_index}:
      match bump_index:
        case NoBump{}:
          serialize_v2_record.no_bump(tx)
        case BumpAt{+index}:
          serialize_v2_record.bump(tx, index, bumps_len)
    case TxidOnlyV2{+txid}:
      serialize_v2_record.txid_len(txid, Nat.is_lt(List.length(&2, U32, txid), 32n), Nat.is_lt(32n, List.length(&2, U32, txid)))

def serialize_v2_records.go(+xs: +List<BeefV2Record>, +bumps_len: Nat, +acc: +List<+List<U32>>, +step: Result<&2, &2, BeefWireError, +List<U32>>) -> Result<&2, &2, BeefWireError, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{bs}:
          Done{List.reverse(&2, +List<U32>, bs <> acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{bs}:
          serialize_v2_records.go(t, bumps_len, bs <> acc, serialize_v2_record(h, bumps_len))

def serialize_v2_records(+xs: +List<BeefV2Record>, +bumps_len: Nat) -> Result<&2, &2, BeefWireError, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      serialize_v2_records.go(t, bumps_len, Nil{}, serialize_v2_record(h, bumps_len))

# --- checked BUMP representability ---

def ser_bump.eq(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match ok:
    case True{}:
      Done{bs}
    case False{}:
      Fail{BadFormatFlag{}}

def ser_bump.go(+bs: +List<U32>, r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_bump(e)}
    case Done{b2}:
      ser_bump.eq(bs, list_eq(BumpWire.encode_bump_trusted(b2), bs, True{}))

def ser_bump.recheck(+bs: +List<U32>, +b: BumpWire.Bump) -> Result<&2, &2, BeefWireError, +List<U32>>:
  ser_bump.go(bs, BumpWire.parse_bump(BumpWire.encode_bump_trusted(b)))

def ser_bump.first(+b: BumpWire.Bump, r: Result<&2, &2, BumpWire.BumpError, +List<U32>>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{beef_error_from_bump(e)}
    case Done{bs}:
      ser_bump.recheck(bs, b)

def ser_bump(+b: BumpWire.Bump) -> Result<&2, &2, BeefWireError, +List<U32>>:
  ser_bump.first(b, BumpWire.encode_bump(b))

def ser_bumps.go(+xs: +List<BumpWire.Bump>, +acc: +List<+List<U32>>, +step: Result<&2, &2, BeefWireError, +List<U32>>) -> Result<&2, &2, BeefWireError, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{bs}:
          Done{List.reverse(&2, +List<U32>, bs <> acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{bs}:
          ser_bumps.go(t, bs <> acc, ser_bump(h))

def ser_bumps(+xs: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      ser_bumps.go(t, Nil{}, ser_bump(h))

def serialize_v2.records(+beef: BeefV2, +bumps: +List<BumpWire.Bump>, r: Result<&2, &2, BeefWireError, +List<+List<U32>>>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{encode_v2(beef)}

def serialize_v2.bumps(+beef: BeefV2, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefV2Record>, r: Result<&2, &2, BeefWireError, +List<+List<U32>>>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      serialize_v2.records(beef, bumps, serialize_v2_records(txs, List.length(&2, BumpWire.Bump, bumps)))

def serialize_v2.checked(+beef: BeefV2, r: Result<&2, &2, BeefWireError, BeefV2>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{checked}:
      match checked:
        case BeefV2{+bumps, +txs}:
          serialize_v2.bumps(beef, bumps, txs, ser_bumps(bumps))

# serialize_v2 itself is defined after check_bump_indices_v2 below
# (defs are checked in file order).

# ==========================================================================
# Bump-index range check for V2 (explicit separate pass; syntax does not guess)
# ==========================================================================

def check_v2_record.done(+rec: BeefV2Record, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV2Record>:
  match ok:
    case True{}:
      Done{rec}
    case False{}:
      Fail{BadBumpIndex{}}

def check_v2_record.bump(+rec: BeefV2Record, bump_index: BumpIndex, bumps_len: Nat) -> Result<&2, &2, BeefWireError, BeefV2Record>:
  match bump_index:
    case NoBump{}:
      Done{rec}
    case BumpAt{index}:
      check_v2_record.done(rec, Nat.is_lt(index, bumps_len))

def check_v2_record(+rec: BeefV2Record, bumps_len: Nat) -> Result<&2, &2, BeefWireError, BeefV2Record>:
  match rec:
    case RawBeefV2{tx, bump_index}:
      check_v2_record.bump(rec, bump_index, bumps_len)
    case TxidOnlyV2{_}:
      # A txid-only record carries no bump index; there is nothing to range-check.
      Done{rec}

def check_v2_records.go(+xs: +List<BeefV2Record>, +bumps_len: Nat, +acc: +List<BeefV2Record>, +step: Result<&2, &2, BeefWireError, BeefV2Record>) -> Result<&2, &2, BeefWireError, +List<BeefV2Record>>:
  match xs:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          Done{List.reverse(&2, BeefV2Record, rec <> acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          check_v2_records.go(t, bumps_len, rec <> acc, check_v2_record(h, bumps_len))

def check_v2_records(+xs: +List<BeefV2Record>, +bumps_len: Nat) -> Result<&2, &2, BeefWireError, +List<BeefV2Record>>:
  match xs:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      check_v2_records.go(t, bumps_len, Nil{}, check_v2_record(h, bumps_len))

def check_bump_indices_v2.go(r: Result<&2, &2, BeefWireError, +List<BeefV2Record>>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{txs}:
      Done{BeefV2{bumps, txs}}

# Every present bump index must reference the BUMPs array. Index semantics:
# BumpAt{index} addresses BUMPs by position (zero-based). Txid-only records
# carry no index and are unaffected by this check.
def check_bump_indices_v2(beef: BeefV2) -> Result<&2, &2, BeefWireError, BeefV2>:
  match beef:
    case BeefV2{+bumps, +txs}:
      check_bump_indices_v2.go(check_v2_records(txs, List.length(&2, BumpWire.Bump, bumps)), bumps)

def v2_count_gate.txs(r: Result<&2, &2, BeefWireError, Unit>, +txs: +List<BeefV2Record>) -> Result<&2, &2, BeefWireError, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      count_gate(count_fits_u32(List.length(&2, BeefV2Record, txs)))

def v2_count_gate(beef: BeefV2) -> Result<&2, &2, BeefWireError, Unit>:
  match beef:
    case BeefV2{+bumps, +txs}:
      v2_count_gate.txs(count_gate(count_fits_u32(List.length(&2, BumpWire.Bump, bumps))), txs)

def serialize_v2.gate(+beef: BeefV2, r: Result<&2, &2, BeefWireError, Unit>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      serialize_v2.checked(beef, check_bump_indices_v2(beef))

# Serializes a BEEF V2 stream: version | varint nBUMPs | BUMPs |
# varint nTransactions | per record: format byte [+ varint bumpIndex] [+ rawtx | txid].
# A txid-only record emits exactly its format byte and the carried 32-byte
# txid; no source output values exist to invent or emit. Every record and
# BUMP is validated before any bytes are returned (see section header).
# Counts are gated first (TooLong{} when nBUMPs/nTransactions exceed
# 2^32-1): every BumpAt index is already range-checked against the BUMPs
# length, so once that length fits U32 every emitted index fits too.
def serialize_v2(+beef: BeefV2) -> Result<&2, &2, BeefWireError, +List<U32>>:
  serialize_v2.gate(beef, v2_count_gate(beef))

# --- checked BEEF V1 serializer (mirrors serialize_v2; BRC-62 has no
# txid-only record, so the record check is rawtx representability via
# ser_tx_bytes plus the bump-index range pass check_bump_indices) ---

def ser_v1_tx(+rec: BeefTxBytes) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match rec:
    case BeefTxBytes{+tx, _}:
      ser_tx_bytes(tx)

def ser_v1_records.go(+xs: +List<BeefTxBytes>, +acc: +List<+List<U32>>, +step: Result<&2, &2, BeefWireError, +List<U32>>) -> Result<&2, &2, BeefWireError, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{bs}:
          Done{List.reverse(&2, +List<U32>, bs <> acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{bs}:
          ser_v1_records.go(t, bs <> acc, ser_v1_tx(h))

def ser_v1_records(+xs: +List<BeefTxBytes>) -> Result<&2, &2, BeefWireError, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      ser_v1_records.go(t, Nil{}, ser_v1_tx(h))

def serialize_v1.records(+beef: BeefV1, r: Result<&2, &2, BeefWireError, +List<+List<U32>>>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{encode_v1(beef)}

def serialize_v1.bumps(+beef: BeefV1, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefTxBytes>, r: Result<&2, &2, BeefWireError, +List<+List<U32>>>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      serialize_v1.records(beef, ser_v1_records(txs))

def serialize_v1.checked(+beef: BeefV1, r: Result<&2, &2, BeefWireError, BeefV1>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{checked}:
      match checked:
        case BeefV1{+bumps, +txs}:
          serialize_v1.bumps(beef, bumps, txs, ser_bumps(bumps))

def v1_count_gate.txs(r: Result<&2, &2, BeefWireError, Unit>, +txs: +List<BeefTxBytes>) -> Result<&2, &2, BeefWireError, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      count_gate(count_fits_u32(List.length(&2, BeefTxBytes, txs)))

def v1_count_gate(beef: BeefV1) -> Result<&2, &2, BeefWireError, Unit>:
  match beef:
    case BeefV1{+bumps, +txs}:
      v1_count_gate.txs(count_gate(count_fits_u32(List.length(&2, BumpWire.Bump, bumps))), txs)

def serialize_v1.gate(+beef: BeefV1, r: Result<&2, &2, BeefWireError, Unit>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      serialize_v1.checked(beef, check_bump_indices(beef))

# Serializes a BEEF V1 stream (BRC-62): every BUMP is checked for
# representability, every bump index must reference the BUMPs array, and
# every raw transaction must reparse from its own encoding; no bytes are
# returned on any failure. Only then is the syntax encoder's output emitted.
# Counts are gated first (TooLong{} when nBUMPs/nTransactions exceed
# 2^32-1), exactly as in serialize_v2 above.
def serialize_v1(+beef: BeefV1) -> Result<&2, &2, BeefWireError, +List<U32>>:
  serialize_v1.gate(beef, v1_count_gate(beef))

# ==========================================================================
# Known-transaction trust set (explicit caller-owned; standalone verification)
# ==========================================================================

# Does `known` contain `txid`? Both are compared byte-for-byte in the wire's
# internal (reversed) byte order. The set is owned by the caller; this module
# never infers, defaults, or widens it.
def known_contains.or(found: Bool, eq: Bool) -> Bool:
  match found:
    case True{}:
      True{}
    case False{}:
      eq

def known_contains.loop(+known: +List<+List<U32>>, found: Bool, +txid: +List<U32>) -> Bool:
  match known:
    case Nil{}:
      found
    case Con{h, t}:
      known_contains.loop(t, known_contains.or(found, list_eq(h, txid, True{})), txid)

def known_contains(+txid: +List<U32>, +known: +List<+List<U32>>) -> Bool:
  known_contains.loop(known, False{}, txid)

def check_known_record.gate(+rec: BeefV2Record, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV2Record>:
  match ok:
    case True{}:
      Done{rec}
    case False{}:
      Fail{MissingDependency{}}

def check_known_record(+rec: BeefV2Record, +known: +List<+List<U32>>) -> Result<&2, &2, BeefWireError, BeefV2Record>:
  match rec:
    case RawBeefV2{_, _}:
      # Raw records carry full data; the trust set is not consulted.
      Done{rec}
    case TxidOnlyV2{txid}:
      check_known_record.gate(rec, known_contains(txid, known))

def check_known_records.go(+xs: +List<BeefV2Record>, +known: +List<+List<U32>>, +acc: +List<BeefV2Record>, +step: Result<&2, &2, BeefWireError, BeefV2Record>) -> Result<&2, &2, BeefWireError, +List<BeefV2Record>>:
  match xs:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          Done{List.reverse(&2, BeefV2Record, rec <> acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          check_known_records.go(t, known, rec <> acc, check_known_record(h, known))

def check_known_records(+xs: +List<BeefV2Record>, +known: +List<+List<U32>>) -> Result<&2, &2, BeefWireError, +List<BeefV2Record>>:
  match xs:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      check_known_records.go(t, known, Nil{}, check_known_record(h, known))

def check_txid_only_known.go(r: Result<&2, &2, BeefWireError, +List<BeefV2Record>>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{txs}:
      Done{BeefV2{bumps, txs}}

# Standalone verification gate: every txid-only record must be covered by the
# caller-owned known-transaction trust set; an unknown txid rejects as
# MissingDependency{} (the explicit agreement requirement of BRC-96 — the
# record is only meaningful between parties that have agreed on it). Raw
# records carry full data and are never gated on the set. A txid-only record
# exposes no source output values, so acceptance contributes nothing but the
# agreement itself.
def check_txid_only_known(beef: BeefV2, +known: +List<+List<U32>>) -> Result<&2, &2, BeefWireError, BeefV2>:
  match beef:
    case BeefV2{+bumps, +txs}:
      check_txid_only_known.go(check_known_records(txs, known), bumps)

# ==========================================================================
# V2 fixtures and law predicates (closed conformance vectors)
# ==========================================================================

def minimal_v2_envelope() -> +List<U32>:
  [2, 0, 190, 239, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def minimal_v2_bump() -> +List<U32>:
  [2, 0, 190, 239, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]

# The 32 wire bytes of the minimal rawtx's txid (SHA-256d digest, internal
# byte order); see fixture provenance note above.
def minimal_v2_txid_bytes() -> +List<U32>:
  [67, 236, 122, 87, 159, 85, 97, 164, 42, 126, 150, 55, 173, 65, 86, 103, 39, 53, 166, 88, 190, 39, 82, 24, 24, 1, 247, 35, 186, 51, 22, 210]

def minimal_v2_txid() -> +List<U32>:
  List.append(&2, U32, [2, 0, 190, 239, 0, 1, 2], minimal_v2_txid_bytes())

def minimal_v2_bad_format() -> +List<U32>:
  [2, 0, 190, 239, 0, 1, 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def minimal_v2_truncated_txid() -> +List<U32>:
  List.append(&2, U32, [2, 0, 190, 239, 0, 1, 2], take_bytes(31n, minimal_v2_txid_bytes()))

def minimal_v2_trailing() -> +List<U32>:
  List.append(&2, U32, minimal_v2_envelope(), [0])

# A two-root fixture: two synthetic BUMPs (block heights 100 and 200, tree
# height 1, one leaf each) and two raw transactions in exact order (version
# 1, then version 2), each referencing its own root's BUMP.
def v2_multi_bump() -> +List<U32>:
  [2, 0, 190, 239, 2,
   100, 1, 1, 5, 0, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   200, 1, 1, 7, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   2,
   1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
   1, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def v2_txid_beef() -> BeefV2:
  BeefV2{Nil{}, Con{TxidOnlyV2{minimal_v2_txid_bytes()}, Nil{}}}

def v2_bad_index_beef() -> BeefV2:
  BeefV2{Nil{}, Con{RawBeefV2{TBytes.TransactionBytes{1, Nil{}, Nil{}, 0}, BumpAt{0n}}, Nil{}}}

def v1_minimal_beef() -> BeefV1:
  BeefV1{Nil{}, Con{BeefTxBytes{TBytes.TransactionBytes{1, Nil{}, Nil{}, 0}, NoBump{}}, Nil{}}}

def v1_bad_index_beef() -> BeefV1:
  BeefV1{Nil{}, Con{BeefTxBytes{TBytes.TransactionBytes{1, Nil{}, Nil{}, 0}, BumpAt{0n}}, Nil{}}}

def v2_known_matching() -> +List<+List<U32>>:
  Con{minimal_v2_txid_bytes(), Nil{}}

def zeros32() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def v2_known_wrong() -> +List<+List<U32>>:
  Con{zeros32(), Nil{}}

def minimal_v2_roundtrip.go(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{beef}:
      list_eq(encode_v2(beef), minimal_v2_envelope(), True{})
    case Fail{_}:
      False{}

def minimal_v2_roundtrip_ok() -> Bool:
  minimal_v2_roundtrip.go(deserialize_v2_checked(minimal_v2_envelope()))

def minimal_v2_bump_roundtrip.go(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{beef}:
      list_eq(encode_v2(beef), minimal_v2_bump(), True{})
    case Fail{_}:
      False{}

def minimal_v2_bump_ok() -> Bool:
  minimal_v2_bump_roundtrip.go(deserialize_v2_checked(minimal_v2_bump()))

def minimal_v2_txid_roundtrip.go(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{beef}:
      list_eq(encode_v2(beef), minimal_v2_txid(), True{})
    case Fail{_}:
      False{}

def minimal_v2_txid_roundtrip_ok() -> Bool:
  minimal_v2_txid_roundtrip.go(deserialize_v2_checked(minimal_v2_txid()))

# Quantified txid-only round-trip predicate (bsv-av1e.34): a singleton
# txid-only V2 package round-trips through the checked V2 serializer and
# the checked V2 parser iff the carried txid is a well-formed 32-byte hash
# (exactly 32 elements, every element a byte). This is the production
# helper only; the quantified law w6f_beef_ser_txidonly_roundtrip_iff is
# proposed for LAWS.bend landing in
# conformance/core-wave-10/wire/PROPOSED_LAWS_APPEND.bend, with proofs in
# PROPOSED_PROOFS_APPEND.bend (coordinator-owned). No general V1/V2 inverse
# is claimed here: raw/BUMP record round-trips remain open.
def txidonly32_roundtrip_ok.done(r: Result<&2, &2, BeefWireError, BeefV2>, +xs: +List<U32>) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{beef}:
      match beef:
        case BeefV2{Nil{}, Con{TxidOnlyV2{ys}, Nil{}}}:
          list_eq(ys, xs, True{})
        case _:
          False{}

def txidonly32_roundtrip_ok.go(+xs: +List<U32>, r: Result<&2, &2, BeefWireError, +List<U32>>) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{+bs}:
      txidonly32_roundtrip_ok.done(deserialize_v2_checked(bs), xs)

def txidonly32_roundtrip_ok(+xs: +List<U32>) -> Bool:
  txidonly32_roundtrip_ok.go(xs, serialize_v2(BeefV2{Nil{}, Con{TxidOnlyV2{xs}, Nil{}}}))

def single_leaf.leaf_ok(leaf: BumpWire.Leaf, leaf_off: U32) -> Bool:
  match leaf:
    case BumpWire.Leaf{offset, flag, _}:
      u64_is(offset, leaf_off, 0) && U32.is_eq(flag, 0)

def single_leaf.go(+lvl0: +List<BumpWire.Leaf>, leaf_off: U32) -> Bool:
  match lvl0:
    case Con{leaf, Nil{}}:
      single_leaf.leaf_ok(leaf, leaf_off)
    case _:
      False{}

def single_leaf_ok(+levels: +List<+List<BumpWire.Leaf>>, leaf_off: U32) -> Bool:
  match levels:
    case Con{lvl0, Nil{}}:
      single_leaf.go(lvl0, leaf_off)
    case _:
      False{}

def multi_bump_bump_ok(b: BumpWire.Bump, lo: U32, leaf_off: U32) -> Bool:
  match b:
    case BumpWire.Bump{block_height, tree_height, levels}:
      u64_is(block_height, lo, 0) && U32.is_eq(tree_height, 1) && single_leaf_ok(levels, leaf_off)

def multi_bump_bumps_pair_ok(+bumps: +List<BumpWire.Bump>) -> Bool:
  match bumps:
    case Con{b0, Con{b1, Nil{}}}:
      multi_bump_bump_ok(b0, 100, 5) && multi_bump_bump_ok(b1, 200, 7)
    case _:
      False{}

def raw_index_tx_ok(tx: TBytes.TransactionBytes, want_version: U32) -> Bool:
  match tx:
    case TBytes.TransactionBytes{version, inputs, outputs, locktime}:
      U32.is_eq(version, want_version) && Nat.is_eq(List.length(&2, TBytes.TxInBytes, inputs), 0n) && Nat.is_eq(List.length(&2, TBytes.TxOutBytes, outputs), 0n) && U32.is_eq(locktime, 0)

def bump_at_index_ok(bump_index: BumpIndex, want_idx: Nat) -> Bool:
  match bump_index:
    case NoBump{}:
      False{}
    case BumpAt{index}:
      Nat.is_eq(index, want_idx)

def raw_index_ok(rec: BeefV2Record, want_version: U32, want_idx: Nat) -> Bool:
  match rec:
    case RawBeefV2{tx, bump_index}:
      raw_index_tx_ok(tx, want_version) && bump_at_index_ok(bump_index, want_idx)
    case TxidOnlyV2{_}:
      False{}

def multi_bump_records_ok(+txs: +List<BeefV2Record>) -> Bool:
  match txs:
    case Con{r0, Con{r1, Nil{}}}:
      raw_index_ok(r0, 1, 0n) && raw_index_ok(r1, 2, 1n)
    case _:
      False{}

def multi_bump.shape(beef: BeefV2) -> Bool:
  match beef:
    case BeefV2{bumps, txs}:
      multi_bump_bumps_pair_ok(bumps) && multi_bump_records_ok(txs)

def multi_bump.go(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{beef}:
      multi_bump.shape(beef)
    case Fail{_}:
      False{}

def multi_bump_ok() -> Bool:
  multi_bump.go(deserialize_v2_checked(v2_multi_bump()))

def multi_bump_roundtrip.go(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{beef}:
      list_eq(encode_v2(beef), v2_multi_bump(), True{})
    case Fail{_}:
      False{}

def multi_bump_roundtrip_ok() -> Bool:
  multi_bump_roundtrip.go(deserialize_v2_checked(v2_multi_bump()))

def multi_bump_indices.check(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def multi_bump_indices.go(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{beef}:
      multi_bump_indices.check(check_bump_indices_v2(beef))
    case Fail{_}:
      False{}

def multi_bump_indices_ok() -> Bool:
  multi_bump_indices.go(deserialize_v2_checked(v2_multi_bump()))

def v2_known_accepted.go(r: Result<&2, &2, BeefWireError, BeefV2>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def v2_known_accepted_ok() -> Bool:
  v2_known_accepted.go(check_txid_only_known(v2_txid_beef(), v2_known_matching()))
