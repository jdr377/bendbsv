import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/transactions/tx_bytes.bend as TBytes
import ../pkgs/transactions/ef_bytes.bend as EfWire
import ../pkgs/transactions/beef_wire.bend as BeefWire
import ../pkgs/transactions/beef_validate.bend as Graph
import ../pkgs/transactions/beef_ops.bend as BeefOps
import ../pkgs/merkle/bump_wire.bend as BumpWire
import ../pkgs/merkle/bump_validate.bend as BumpValidate
import ../pkgs/merkle/bump_ops.bend as BumpOps
import ../pkgs/merkle/tsc_wire.bend as TscWire
import ../pkgs/merkle/stump_wire.bend as StumpWire
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/merkle/spv_package.bend as SpvPackage
import ../pkgs/script/interpreter.bend as Interpreter
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/script/templates_extra.bend as TemplatesExtra

# ==============================================================================
# Wire regression runner (bsv-plan-wire-regressions)
#
# Reads a pipe-delimited fixture batch produced by scripts/conformance.py from
# conformance/fixtures/wire/fixtures.jsonl (host-side JSON; the Bend side
# never parses JSON). One line per fixture:
#   <id>|<capability>|<arg hex...>|<expected.kind>|<expected.value>
#
# Verdicts are PASS <id> / FAIL <id> <reason>; the final line is RESULT ok|fail.
# Exit code: 0 iff no fixture failed, 1 otherwise, 2 on IO/format failure.
# Unsupported capabilities are reported as failures, never as passes.
#
# This runner executes the CURRENT modules: raw/EF transactions, BUMP
# validate/combine/trim, TSC proofs and their roots, BEEF V1/V2 roundtrips and
# outcome classes, and the shared-ancestor (diamond) merge lane. The
# header PoW lane consumes a single wire header. The Atomic/SPV chain
# fixtures exercise the caller-trusted anchor in conformance/wire_driver.mjs.
# ==============================================================================

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def hex_to_bytes_go(parsed: Maybe<&1, List<&1, U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def nib_char_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), SNil{}}})

def list_eq(+xs: +List<U32>, +ys: +List<U32>, same: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          same
        case _:
          False{}
    case +h <> +t:
      match ys:
        case Nil{}:
          False{}
        case +h2 <> +t2:
          list_eq(t, t2, same && U32.is_eq(h, h2))

# --------------------------------------------------------------------------
# Verdict plumbing: one carrier per decision; every match is on a parameter.
# --------------------------------------------------------------------------

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def bool_str(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def expect_success_hex2(+id: String, computed: String, is_hex: Bool, is_error: Bool, is_bool: Bool, evalue: String) -> (String & Bool):
  match is_hex:
    case True{}:
      verdict_go(id, String.eq(computed, evalue), "hex-mismatch")
    case False{}:
      match is_error:
        case True{}:
          verdict_go(id, False{}, "expected-error-got-success")
        case False{}:
          match is_bool:
            case True{}:
              verdict_go(id, False{}, "expected-bool-got-success")
            case False{}:
              verdict_go(id, False{}, "unknown-expected-kind")

def expect_success_hex(+id: String, computed: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_success_hex2(id, computed, String.eq(ekind, "hex"), String.eq(ekind, "error"), String.eq(ekind, "bool"), evalue)

def bool_done2(+id: String, b: Bool, is_bool: Bool, is_error: Bool, is_hex: Bool, evalue: String) -> (String & Bool):
  match is_bool:
    case True{}:
      verdict_go(id, String.eq(bool_str(b), evalue), "bool-mismatch")
    case False{}:
      match is_error:
        case True{}:
          verdict_go(id, False{}, "expected-error-got-success")
        case False{}:
          match is_hex:
            case True{}:
              verdict_go(id, False{}, "expected-hex-got-success")
            case False{}:
              verdict_go(id, False{}, "unknown-expected-kind")

def bool_done(+id: String, b: Bool, +ekind: String, evalue: String) -> (String & Bool):
  bool_done2(id, b, String.eq(ekind, "bool"), String.eq(ekind, "error"), String.eq(ekind, "hex"), evalue)

def expect_error2(+id: String, got: String, is_error: Bool, is_hex: Bool, is_bool: Bool, evalue: String) -> (String & Bool):
  match is_error:
    case True{}:
      verdict_go(id, String.eq(got, evalue), "wrong-error")
    case False{}:
      match is_hex:
        case True{}:
          verdict_go(id, False{}, "expected-hex-got-error")
        case False{}:
          match is_bool:
            case True{}:
              verdict_go(id, False{}, "expected-bool-got-error")
            case False{}:
              verdict_go(id, False{}, "unknown-expected-kind")

def expect_error(+id: String, got: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_error2(id, got, String.eq(ekind, "error"), String.eq(ekind, "hex"), String.eq(ekind, "bool"), evalue)

# --------------------------------------------------------------------------
# Error-name mappers
# --------------------------------------------------------------------------

def ef_err_name(e: EfWire.EfWireError) -> String:
  match e:
    case EfWire.BadByte{}:
      "BadByte"
    case EfWire.Truncated{}:
      "Truncated"
    case EfWire.Trailing{}:
      "Trailing"
    case EfWire.NonMinimal{}:
      "NonMinimal"
    case EfWire.TooLong{}:
      "TooLong"
    case EfWire.BadMarker{}:
      "BadMarker"
    case EfWire.Unsupported{}:
      "Unsupported"

def tx_err_name(e: TBytes.TxWireError) -> String:
  match e:
    case TBytes.BadByte{}:
      "BadByte"
    case TBytes.Truncated{}:
      "Truncated"
    case TBytes.Trailing{}:
      "Trailing"
    case TBytes.NonMinimal{}:
      "NonMinimal"
    case TBytes.TooLong{}:
      "TooLong"
    case TBytes.Unsupported{}:
      "Unsupported"

def bump_err_name(e: BumpValidate.BumpValidateError) -> String:
  match e:
    case BumpValidate.BadShape{}:
      "BadShape"
    case BumpValidate.BadOffset{}:
      "BadOffset"
    case BumpValidate.BadLeaf{}:
      "BadLeaf"
    case BumpValidate.MissingSibling{}:
      "MissingSibling"
    case BumpValidate.ConflictingHash{}:
      "ConflictingHash"
    case BumpValidate.DuplicateOffset{}:
      "DuplicateOffset"
    case BumpValidate.MissingHash{}:
      "MissingHash"
    case BumpValidate.NoMarkedTxid{}:
      "NoMarkedTxid"

def bump_ops_err_name(e: BumpOps.BumpOpsError) -> String:
  match e:
    case BumpOps.HeightMismatch{}:
      "HeightMismatch"
    case BumpOps.RootMismatch{}:
      "RootMismatch"
    case BumpOps.InvalidPath{}:
      "InvalidPath"
    case BumpOps.ConflictingHash{}:
      "ConflictingHash"
    case BumpOps.ConflictingFlag{}:
      "ConflictingFlag"
    case BumpOps.EmptyTargets{}:
      "EmptyTargets"
    case BumpOps.TargetNotFound{}:
      "TargetNotFound"

def tsc_err_name(e: TscWire.TscWireError) -> String:
  match e:
    case TscWire.Truncated{}:
      "Truncated"
    case TscWire.Trailing{}:
      "Trailing"
    case TscWire.NonMinimal{}:
      "NonMinimal"
    case TscWire.TooLong{}:
      "TooLong"
    case TscWire.UnsupportedFlag{}:
      "UnsupportedFlag"
    case TscWire.UnsupportedNodeType{}:
      "UnsupportedNodeType"
    case TscWire.ValidateFailed{}:
      "ValidateFailed"
    case TscWire.EmptyPath{}:
      "EmptyPath"
    case TscWire.HeightMismatch{}:
      "HeightMismatch"
    case TscWire.Unsupported{}:
      "Unsupported"

def beef_err_name(e: BeefWire.BeefWireError) -> String:
  match e:
    case BeefWire.BadVersion{}:
      "BadVersion"
    case BeefWire.Truncated{}:
      "Truncated"
    case BeefWire.Trailing{}:
      "Trailing"
    case BeefWire.NonMinimal{}:
      "NonMinimal"
    case BeefWire.TooLong{}:
      "TooLong"
    case BeefWire.BadPresenceFlag{}:
      "BadPresenceFlag"
    case BeefWire.BadFormatFlag{}:
      "BadFormatFlag"
    case BeefWire.BadBumpIndex{}:
      "BadBumpIndex"
    case BeefWire.MissingDependency{}:
      "MissingDependency"
    case BeefWire.Bump{_}:
      "Bump"
    case BeefWire.Tx{_}:
      "Tx"

def stump_err_name(e: StumpWire.StumpWireError) -> String:
  match e:
    case StumpWire.BadHeight{}:
      "BadHeight"
    case StumpWire.Truncated{}:
      "Truncated"
    case StumpWire.Trailing{}:
      "Trailing"
    case StumpWire.NonMinimal{}:
      "NonMinimal"
    case StumpWire.BadFlag{}:
      "BadFlag"
    case StumpWire.BadBlockHash{}:
      "BadBlockHash"
    case StumpWire.EmptyLevelZero{}:
      "EmptyLevelZero"
    case StumpWire.Unsupported{}:
      "Unsupported"

def stump_compose_out2(r: Result<&2, &2, StumpWire.StumpWireError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, stump_err_name(e), ekind, evalue)

def stump_compose_lane.done(+id: String, +ekind: String, evalue: String, stump: StumpWire.Stump, block: BumpWire.Bump) -> (String & Bool):
  stump_compose_out2(StumpWire.compose(stump, block, U64.U64{0, 0}), id, ekind, evalue)

def stump_compose_block(+id: String, +ekind: String, evalue: String, stump: StumpWire.Stump, r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> (String & Bool):
  match r:
    case Done{block}:
      stump_compose_lane.done(id, ekind, evalue, stump, block)
    case Fail{_}:
      verdict_go(id, False{}, "block-parse-failed")

def stump_compose_block2(+id: String, +ekind: String, evalue: String, stump: StumpWire.Stump, pb: Maybe<+List<U32>>) -> (String & Bool):
  match pb:
    case Some{block_bs}:
      stump_compose_block(id, ekind, evalue, stump, BumpWire.parse_bump(block_bs))
    case None{}:
      verdict_go(id, False{}, "bad-block-hex")

def stump_compose_stump(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, StumpWire.StumpWireError, StumpWire.Stump>, +block_hex: String) -> (String & Bool):
  match r:
    case Done{stump}:
      stump_compose_block2(id, ekind, evalue, stump, hex_to_bytes(block_hex))
    case Fail{e}:
      expect_error(id, stump_err_name(e), ekind, evalue)

def stump_compose_parse_stump(+id: String, +ekind: String, evalue: String, ps: Maybe<+List<U32>>, +block_hex: String) -> (String & Bool):
  match ps:
    case Some{stump_bs}:
      stump_compose_stump(id, ekind, evalue, StumpWire.deserialize_checked(stump_bs), block_hex)
    case None{}:
      verdict_go(id, False{}, "bad-stump-hex")

def stump_compose_lane(+id: String, +stump_hex: String, +block_hex: String, +ekind: String, evalue: String) -> (String & Bool):
  stump_compose_parse_stump(id, ekind, evalue, hex_to_bytes(stump_hex), block_hex)

def stump_roundtrip_out2(r: Result<&2, &2, StumpWire.StumpWireError, StumpWire.Stump>, +id: String, bs2: Maybe<+List<U32>>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{s}:
      match bs2:
        case Some{bs}:
          bool_done(id, list_eq(StumpWire.serialize(s), bs, True{}), ekind, evalue)
        case None{}:
          verdict_go(id, False{}, "bad-input-hex-copy")
    case Fail{_}:
      bool_done(id, False{}, ekind, evalue)

def stump_roundtrip_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      stump_roundtrip_out2(StumpWire.deserialize_checked(bs), id, hex_to_bytes(input_hex), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def stump_error_out2(r: Result<&2, &2, StumpWire.StumpWireError, StumpWire.Stump>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, stump_err_name(e), ekind, evalue)

def stump_error_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      stump_error_out2(StumpWire.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def merge_err_name(e: BeefOps.MergeError) -> String:
  match e:
    case BeefOps.ConflictingBytes{}:
      "ConflictingBytes"
    case BeefOps.ConflictingProof{}:
      "ConflictingProof"
    case BeefOps.MissingSubject{}:
      "MissingSubject"
    case BeefOps.ExtractEmpty{}:
      "ExtractEmpty"
    case BeefOps.Beef{_}:
      "Beef"

# --------------------------------------------------------------------------
# Raw tx / EF / BUMP / TSC lanes
# --------------------------------------------------------------------------

def tx_parse_out2(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      bool_done(id, True{}, ekind, evalue)
    case Fail{_}:
      bool_done(id, False{}, ekind, evalue)

def tx_parse_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      tx_parse_out2(TBytes.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def tx_txid_out2(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{tx}:
      expect_success_hex(id, hex_str_go(Hash.hash256(TBytes.serialize(tx)), SNil{}), ekind, evalue)
    case Fail{_}:
      verdict_go(id, False{}, "parse-failed")

def tx_txid_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      tx_txid_out2(TBytes.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def tx_error_out2(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, tx_err_name(e), ekind, evalue)

def tx_error_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      tx_error_out2(TBytes.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def ef_roundtrip_out2(r: Result<&2, &2, EfWire.EfWireError, EfWire.ExtendedTransactionBytes>, +id: String, bs2: Maybe<+List<U32>>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{ef}:
      match bs2:
        case Some{bs}:
          bool_done(id, list_eq(EfWire.serialize(ef), bs, True{}), ekind, evalue)
        case None{}:
          verdict_go(id, False{}, "bad-input-hex-copy")
    case Fail{_}:
      bool_done(id, False{}, ekind, evalue)
def ef_roundtrip_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      ef_roundtrip_out2(EfWire.deserialize_checked(bs), id, hex_to_bytes(input_hex), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def ef_project_out2(r: Result<&2, &2, EfWire.EfWireError, EfWire.ExtendedTransactionBytes>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{ef}:
      expect_success_hex(id, hex_str_go(TBytes.serialize(EfWire.to_raw(ef)), SNil{}), ekind, evalue)
    case Fail{_}:
      verdict_go(id, False{}, "parse-failed")

def ef_project_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      ef_project_out2(EfWire.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def ef_error_out2(r: Result<&2, &2, EfWire.EfWireError, EfWire.ExtendedTransactionBytes>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, ef_err_name(e), ekind, evalue)

def ef_error_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      ef_error_out2(EfWire.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def tsc_roundtrip_out2(r: Result<&2, &2, TscWire.TscWireError, TscWire.TscProof>, +id: String, bs2: Maybe<+List<U32>>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{p}:
      match bs2:
        case Some{bs}:
          bool_done(id, list_eq(TscWire.serialize(p), bs, True{}), ekind, evalue)
        case None{}:
          verdict_go(id, False{}, "bad-input-hex-copy")
    case Fail{_}:
      bool_done(id, False{}, ekind, evalue)

def tsc_roundtrip_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      tsc_roundtrip_out2(TscWire.deserialize_checked(bs), id, hex_to_bytes(input_hex), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def tsc_validate_ok2(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{v}:
      match v:
        case BumpValidate.ValidateOk{block_height, tree_height, root}:
          expect_success_hex(id, hex_str_go(root, SNil{}), ekind, evalue)
    case Fail{_}:
      expect_error(id, "ValidateFailed", ekind, evalue)

def tsc_reduce2(r: Result<&2, &2, TscWire.TscWireError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{b}:
      tsc_validate_ok2(BumpValidate.validate_bump(b), id, ekind, evalue)
    case Fail{e}:
      expect_error(id, tsc_err_name(e), ekind, evalue)

def tsc_root_res(r: Result<&2, &2, TscWire.TscWireError, +List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{root}:
      expect_success_hex(id, hex_str_go(root, SNil{}), ekind, evalue)
    case Fail{e}:
      expect_error(id, tsc_err_name(e), ekind, evalue)

def tsc_root_out2(r: Result<&2, &2, TscWire.TscWireError, TscWire.TscProof>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{p}:
      tsc_root_res(TscWire.reduce_to_root(p, U64.U64{0, 0}), id, ekind, evalue)
    case Fail{e}:
      expect_error(id, tsc_err_name(e), ekind, evalue)

def tsc_root_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      tsc_root_out2(TscWire.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def tsc_error_out2(r: Result<&2, &2, TscWire.TscWireError, TscWire.TscProof>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, tsc_err_name(e), ekind, evalue)

def tsc_error_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      tsc_error_out2(TscWire.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def bump_validate_lane.done(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{v}:
      match v:
        case BumpValidate.ValidateOk{block_height, tree_height, root}:
          expect_success_hex(id, hex_str_go(root, SNil{}), ekind, evalue)
    case Fail{e}:
      expect_error(id, bump_err_name(e), ekind, evalue)

def bump_validate_parse(parse_result: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match parse_result:
    case Done{b}:
      bump_validate_lane.done(BumpValidate.validate_bump(b), id, ekind, evalue)
    case Fail{BumpWire.DuplicateOffset{}}:
      expect_error(id, "DuplicateOffset", ekind, evalue)
    case Fail{_}:
      expect_error(id, "BumpParseError", ekind, evalue)

def bump_validate_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      bump_validate_parse(BumpWire.parse_bump(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def bump_combine_out3(r: Result<&2, &2, BumpWire.BumpError, +List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{bs}:
      expect_success_hex(id, hex_str_go(bs, SNil{}), ekind, evalue)
    case Fail{_}:
      expect_error(id, "BumpEncodeError", ekind, evalue)

def bump_combine_out2(r: Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{b}:
      bump_combine_out3(BumpWire.encode_bump(b), id, ekind, evalue)
    case Fail{e}:
      expect_error(id, bump_ops_err_name(e), ekind, evalue)

def bump_combine_parse_a(parse_result: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String, a: BumpWire.Bump) -> (String & Bool):
  match parse_result:
    case Done{b}:
      bump_combine_out2(BumpOps.combine(a, b), id, ekind, evalue)
    case Fail{_}:
      expect_error(id, "BumpParseError", ekind, evalue)

def bump_combine_b(+id: String, +ekind: String, evalue: String, a: BumpWire.Bump, pb: Maybe<+List<U32>>) -> (String & Bool):
  match pb:
    case Some{bs}:
      bump_combine_parse_a(BumpWire.parse_bump(bs), id, ekind, evalue, a)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def bump_combine_parse_prefix(parse_result: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String, +b_hex: String) -> (String & Bool):
  match parse_result:
    case Done{a}:
      bump_combine_b(id, ekind, evalue, a, hex_to_bytes(b_hex))
    case Fail{_}:
      expect_error(id, "BumpParseError", ekind, evalue)

def bump_combine_lane.go(+id: String, +b_hex: String, +ekind: String, evalue: String, pa: Maybe<+List<U32>>) -> (String & Bool):
  match pa:
    case Some{a_bs}:
      bump_combine_parse_prefix(BumpWire.parse_bump(a_bs), id, ekind, evalue, b_hex)
    case None{}:
      verdict_go(id, False{}, "bad-input-a-hex")

def bump_combine_lane(+id: String, +a_hex: String, +b_hex: String, +ekind: String, evalue: String) -> (String & Bool):
  bump_combine_lane.go(id, b_hex, ekind, evalue, hex_to_bytes(a_hex))

def bump_extract_one(parse_result: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>,
    target: Maybe<+List<U32>>, +id: String, +kind: String, value: String) -> (String & Bool):
  match parse_result target:
    case Done{bump} Some{hash}:
      bump_combine_out2(BumpOps.extract(bump, [hash]), id, kind, value)
    case Fail{_} _:
      expect_error(id, "BumpParseError", kind, value)
    case _ None{}:
      verdict_go(id, False{}, "bad-target-hex")

def bump_extract_one_input(parsed: Maybe<+List<U32>>, +target: String, +id: String, +kind: String, value: String) -> (String & Bool):
  match parsed:
    case Some{input}:
      bump_extract_one(BumpWire.parse_bump(input), hex_to_bytes(target), id, kind, value)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def bump_extract_targets(parse_result: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>,
    first: Maybe<+List<U32>>, second: Maybe<+List<U32>>, +id: String, +kind: String, value: String) -> (String & Bool):
  match parse_result first second:
    case Done{bump} Some{a} Some{b}:
      bump_combine_out2(BumpOps.extract(bump, [a, b]), id, kind, value)
    case Fail{_} _ _:
      expect_error(id, "BumpParseError", kind, value)
    case _ _ _:
      verdict_go(id, False{}, "bad-target-hex")

def bump_extract_input(parsed: Maybe<+List<U32>>, +a: String, +b: String, +id: String, +kind: String, value: String) -> (String & Bool):
  match parsed:
    case Some{input}:
      bump_extract_targets(BumpWire.parse_bump(input), hex_to_bytes(a), hex_to_bytes(b), id, kind, value)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def tsc_combine_bump(converted: Result<&2, &2, TscWire.TscWireError, BumpWire.Bump>, +other: String,
    +id: String, +kind: String, value: String) -> (String & Bool):
  match converted:
    case Done{bump}:
      bump_combine_b(id, kind, value, bump, hex_to_bytes(other))
    case Fail{err}:
      expect_error(id, tsc_err_name(err), kind, value)

def tsc_combine_proof(parsed: Result<&2, &2, TscWire.TscWireError, TscWire.TscProof>, height: Maybe<U64.U64>,
    +other: String, +id: String, +kind: String, value: String) -> (String & Bool):
  match parsed height:
    case Done{proof} Some{block_height}:
      tsc_combine_bump(TscWire.to_bump(proof, block_height), other, id, kind, value)
    case Fail{err} _:
      expect_error(id, tsc_err_name(err), kind, value)
    case _ None{}:
      verdict_go(id, False{}, "bad-block-height")

def tsc_combine_height(parsed: Maybe<+List<U32>>) -> Maybe<U64.U64>:
  match parsed:
    case Some{bytes}:
      U64.from_le_bytes(bytes)
    case None{}:
      None{}

def tsc_combine_input(parsed: Maybe<+List<U32>>, +height: String, +other: String,
    +id: String, +kind: String, value: String) -> (String & Bool):
  match parsed:
    case Some{input}:
      tsc_combine_proof(TscWire.deserialize_checked(input), tsc_combine_height(hex_to_bytes(height)), other, id, kind, value)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def bump_trim_parse(parse_result: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match parse_result:
    case Done{b}:
      bump_combine_out2(BumpOps.trim(b), id, ekind, evalue)
    case Fail{_}:
      expect_error(id, "BumpParseError", ekind, evalue)

def bump_trim_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      bump_trim_parse(BumpWire.parse_bump(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

# --------------------------------------------------------------------------
# BEEF lanes
# --------------------------------------------------------------------------

def beef_v1_roundtrip_out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, +id: String, bs2: Maybe<+List<U32>>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{b}:
      match bs2:
        case Some{bs}:
          bool_done(id, list_eq(BeefWire.serialize(b), bs, True{}), ekind, evalue)
        case None{}:
          verdict_go(id, False{}, "bad-input-hex-copy")
    case Fail{_}:
      bool_done(id, False{}, ekind, evalue)

def beef_v1_roundtrip_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      beef_v1_roundtrip_out2(BeefWire.deserialize_checked(bs), id, hex_to_bytes(input_hex), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def beef_v1_error_out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, beef_err_name(e), ekind, evalue)

def beef_v1_error_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      beef_v1_error_out2(BeefWire.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def beef_v1_check_fail(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, beef_err_name(e), ekind, evalue)

def beef_v1_check_out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{b}:
      beef_v1_check_fail(BeefWire.check_bump_indices(b), id, ekind, evalue)
    case Fail{e}:
      expect_error(id, beef_err_name(e), ekind, evalue)

def beef_v1_check_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      beef_v1_check_out2(BeefWire.deserialize_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def beef_v2_roundtrip_out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, bs2: Maybe<+List<U32>>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{b}:
      match bs2:
        case Some{bs}:
          bool_done(id, list_eq(BeefWire.encode_v2(b), bs, True{}), ekind, evalue)
        case None{}:
          verdict_go(id, False{}, "bad-input-hex-copy")
    case Fail{_}:
      bool_done(id, False{}, ekind, evalue)

def beef_v2_roundtrip_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      beef_v2_roundtrip_out2(BeefWire.deserialize_v2_checked(bs), id, hex_to_bytes(input_hex), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def beef_v2_error_out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{_}:
      expect_error(id, "Done", ekind, evalue)
    case Fail{e}:
      expect_error(id, beef_err_name(e), ekind, evalue)

def beef_v2_error_lane(+id: String, +input_hex: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      beef_v2_error_out2(BeefWire.deserialize_v2_checked(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def merge_lane.success.hex(id: String, ekind: String, evalue: String, r: Result<&2, &2, BeefWire.BeefWireError, +List<U32>>) -> (String & Bool):
  match r:
    case Done{+bs}:
      expect_success_hex(id, hex_str_go(bs, ""), ekind, evalue)
    case Fail{e}:
      expect_error(id, beef_err_name(e), ekind, evalue)

def merge_lane.success(beef: BeefWire.BeefV2, id: String, ekind: String, evalue: String, wants_hex: Bool) -> (String & Bool):
  match wants_hex:
    case True{}:
      merge_lane.success.hex(id, ekind, evalue, BeefWire.serialize_v2(beef))
    case False{}:
      bool_done(id, True{}, ekind, evalue)

def merge_lane_out2(r: Result<&2, &2, BeefOps.MergeError, BeefWire.BeefV2>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{beef}:
      merge_lane.success(beef, id, ekind, evalue, String.eq(ekind, "hex"))
    case Fail{e}:
      expect_error(id, merge_err_name(e), ekind, evalue)

def merge_b.out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, +ekind: String, evalue: String, a: BeefWire.BeefV2) -> (String & Bool):
  match r:
    case Done{b}:
      merge_lane_out2(BeefOps.merge_components(a, b), id, ekind, evalue)
    case Fail{_}:
      verdict_go(id, False{}, "bad-input-b-bytes")

def merge_b(+id: String, +ekind: String, evalue: String, a: BeefWire.BeefV2, pb: Maybe<+List<U32>>) -> (String & Bool):
  match pb:
    case Some{bs}:
      merge_b.out2(BeefWire.deserialize_v2_checked(bs), id, ekind, evalue, a)
    case None{}:
      verdict_go(id, False{}, "bad-input-b-hex")

def merge_a.out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, +ekind: String, evalue: String, +b_hex: String) -> (String & Bool):
  match r:
    case Done{a2}:
      merge_b(id, ekind, evalue, a2, hex_to_bytes(b_hex))
    case Fail{_}:
      verdict_go(id, False{}, "bad-input-a-bytes")

def merge_a(+id: String, +ekind: String, evalue: String, pa: Maybe<+List<U32>>, +b_hex: String) -> (String & Bool):
  match pa:
    case Some{a_bs}:
      merge_a.out2(BeefWire.deserialize_v2_checked(a_bs), id, ekind, evalue, b_hex)
    case None{}:
      verdict_go(id, False{}, "bad-input-a-hex")

def merge_lane(+id: String, +a_hex: String, +b_hex: String, +ekind: String, evalue: String) -> (String & Bool):
  merge_a(id, ekind, evalue, hex_to_bytes(a_hex), b_hex)

def rec_txid_eq_go(rec: BeefWire.BeefV2Record, +txid: +List<U32>) -> Bool:
  list_eq(BeefOps.record_txid(rec), txid, True{})

def count_txid_one(eq: Bool, rec: BeefWire.BeefV2Record, +txid: +List<U32>) -> U32:
  match eq:
    case True{}:
      1
    case False{}:
      0

def count_txid_go(+txs: +List<BeefWire.BeefV2Record>, +txid: +List<U32>, acc: U32) -> U32:
  match txs:
    case Nil{}:
      acc
    case +rec <> +t:
      count_txid_go(t, txid, U32.add(acc, count_txid_one(rec_txid_eq_go(rec, txid), rec, txid)))

def count_txid(+txs: +List<BeefWire.BeefV2Record>, +txid: +List<U32>) -> U32:
  count_txid_go(txs, txid, 0)

def merge_contains_out2(r: Result<&2, &2, BeefOps.MergeError, BeefWire.BeefV2>, +id: String, +txid: +List<U32>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{beef}:
      match beef:
        case BeefWire.BeefV2{bumps, txs}:
          bool_done(id, U32.is_eq(count_txid(txs, txid), 1), ekind, evalue)
    case Fail{_}:
      bool_done(id, False{}, ekind, evalue)

def merge_contains_b.out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, +ekind: String, evalue: String, a: BeefWire.BeefV2, ptx: Maybe<+List<U32>>) -> (String & Bool):
  match r:
    case Done{bb}:
      match ptx:
        case Some{txid_bs}:
          merge_contains_out2(BeefOps.merge_components(a, bb), id, txid_bs, ekind, evalue)
        case None{}:
          verdict_go(id, False{}, "bad-txid-hex")
    case Fail{_}:
      verdict_go(id, False{}, "bad-input-b-bytes")

def merge_contains_b(+id: String, +ekind: String, evalue: String, a: BeefWire.BeefV2, pb: Maybe<+List<U32>>, ptx: Maybe<+List<U32>>) -> (String & Bool):
  match pb:
    case Some{bs}:
      merge_contains_b.out2(BeefWire.deserialize_v2_checked(bs), id, ekind, evalue, a, ptx)
    case None{}:
      verdict_go(id, False{}, "bad-input-b-hex")

def merge_contains_a.out2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, +ekind: String, evalue: String, +b_hex: String, +txid_hex: String) -> (String & Bool):
  match r:
    case Done{a2}:
      merge_contains_b(id, ekind, evalue, a2, hex_to_bytes(b_hex), hex_to_bytes(txid_hex))
    case Fail{_}:
      verdict_go(id, False{}, "bad-input-a-bytes")

def merge_contains_a(+id: String, +ekind: String, evalue: String, pa: Maybe<+List<U32>>, +b_hex: String, +txid_hex: String) -> (String & Bool):
  match pa:
    case Some{a_bs}:
      merge_contains_a.out2(BeefWire.deserialize_v2_checked(a_bs), id, ekind, evalue, b_hex, txid_hex)
    case None{}:
      verdict_go(id, False{}, "bad-input-a-hex")

def merge_contains_lane(+id: String, +a_hex: String, +b_hex: String, +txid_hex: String, +ekind: String, evalue: String) -> (String & Bool):
  merge_contains_a(id, ekind, evalue, hex_to_bytes(a_hex), b_hex, txid_hex)
def route_stump_error(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      stump_error_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      verdict_go(id, False{}, "unknown-capability")

def route_stump_compose(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +a <> +rest1:
          match rest1:
            case +b <> +rest2:
              match rest2:
                case +ekind <> +rest3:
                  match rest3:
                    case +evalue <> +tail:
                      match tail:
                        case Nil{}:
                          stump_compose_lane(id, a, b, ekind, evalue)
                        case _:
                          verdict_go(id, False{}, "too-many-fields")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_stump_error(id, cap, String.eq(cap, "stump-error"), fields)

def route_stump_roundtrip(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      stump_roundtrip_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_stump_compose(id, cap, String.eq(cap, "stump-compose"), fields)

def route_beef_merge_contains(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +a <> +rest1:
          match rest1:
            case +b <> +rest2:
              match rest2:
                case +c <> +rest3:
                  match rest3:
                    case +ekind <> +rest4:
                      match rest4:
                        case +evalue <> +tail:
                          match tail:
                            case Nil{}:
                              merge_contains_lane(id, a, b, c, ekind, evalue)
                            case _:
                              verdict_go(id, False{}, "too-many-fields")
                        case _:
                          verdict_go(id, False{}, "short-line")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_stump_roundtrip(id, cap, String.eq(cap, "stump-roundtrip"), fields)

def route_beef_merge(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +a <> +rest1:
          match rest1:
            case +b <> +rest2:
              match rest2:
                case +ekind <> +rest3:
                  match rest3:
                    case +evalue <> +tail:
                      match tail:
                        case Nil{}:
                          merge_lane(id, a, b, ekind, evalue)
                        case _:
                          verdict_go(id, False{}, "too-many-fields")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_beef_merge_contains(id, cap, String.eq(cap, "beef-merge-contains"), fields)

def route_bump_combine(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +a <> +rest1:
          match rest1:
            case +b <> +rest2:
              match rest2:
                case +ekind <> +rest3:
                  match rest3:
                    case +evalue <> +tail:
                      match tail:
                        case Nil{}:
                          bump_combine_lane(id, a, b, ekind, evalue)
                        case _:
                          verdict_go(id, False{}, "too-many-fields")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_beef_merge(id, cap, String.eq(cap, "beef-merge"), fields)

def route_beef_v2_error(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      beef_v2_error_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_bump_combine(id, cap, String.eq(cap, "bump-combine"), fields)

def route_beef_v2_roundtrip(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      beef_v2_roundtrip_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_beef_v2_error(id, cap, String.eq(cap, "beef-v2-error"), fields)

def route_beef_v1_check(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      beef_v1_check_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_beef_v2_roundtrip(id, cap, String.eq(cap, "beef-v2-roundtrip"), fields)

def route_beef_v1_error(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      beef_v1_error_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_beef_v1_check(id, cap, String.eq(cap, "beef-v1-check"), fields)

def route_beef_v1_roundtrip(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      beef_v1_roundtrip_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_beef_v1_error(id, cap, String.eq(cap, "beef-v1-error"), fields)

def route_tsc_error(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      tsc_error_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_beef_v1_roundtrip(id, cap, String.eq(cap, "beef-v1-roundtrip"), fields)

def route_tsc_root(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      tsc_root_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_tsc_error(id, cap, String.eq(cap, "tsc-error"), fields)

def route_tsc_roundtrip(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      tsc_roundtrip_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_tsc_root(id, cap, String.eq(cap, "tsc-root"), fields)

def tsc_shape_observation(+field: String, parsed: Result<&2, &2, TscWire.TscWireError, TscWire.TscProof>, +id: String, +kind: String, value: String) -> (String & Bool):
  match field:
    case "00":
      bool_done(id, TscWire.target_kind.go(parsed), kind, value)
    case "01":
      bool_done(id, TscWire.index_of.go(parsed), kind, value)
    case "02":
      bool_done(id, TscWire.node_count.go(parsed), kind, value)
    case "03":
      bool_done(id, TscWire.height_of.go(parsed), kind, value)
    case _:
      verdict_go(id, False{}, "unknown-tsc-field")

def tsc_shape_input(input: Maybe<+List<U32>>, +id: String, +field: String, +kind: String, value: String) -> (String & Bool):
  match input:
    case Some{bytes}:
      tsc_shape_observation(field, TscWire.deserialize_checked(bytes), id, kind, value)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def stump_trailer(parsed: Result<&2, &2, StumpWire.StumpWireError, StumpWire.Stump>, +id: String, +kind: String, value: String) -> (String & Bool):
  match parsed:
    case Done{StumpWire.Stump{_, _, StumpWire.NoTrailer{}}}:
      bool_done(id, False{}, kind, value)
    case Done{StumpWire.Stump{_, _, StumpWire.BlockTrailer{_}}}:
      bool_done(id, True{}, kind, value)
    case Fail{err}:
      expect_error(id, stump_err_name(err), kind, value)

def stump_trailer_input(input: Maybe<+List<U32>>, +id: String, +kind: String, value: String) -> (String & Bool):
  match input:
    case Some{bytes}:
      stump_trailer(StumpWire.deserialize_checked(bytes), id, kind, value)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def beef_v2_check_result(result: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, +kind: String, expected: String) -> (String & Bool):
  match result:
    case Done{_}:
      bool_done(id, True{}, kind, expected)
    case Fail{error}:
      expect_error(id, beef_err_name(error), kind, expected)

def beef_v2_check_parsed(result: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +id: String, +kind: String, expected: String) -> (String & Bool):
  match result:
    case Done{beef}:
      beef_v2_check_result(BeefWire.check_bump_indices_v2(beef), id, kind, expected)
    case Fail{_}:
      verdict_go(id, False{}, "beef-v2-parse-failed")

def beef_wire_observe(+op: String, +wire: +List<U32>, +id: String, +kind: String, expected: String) -> (String & Bool):
  match op:
    case "00":
      bool_done(id, BeefWire.fixture_shape.go(BeefWire.deserialize_checked(wire)), kind, expected)
    case "01":
      bool_done(id, BeefWire.fixture_indices.check(BeefWire.deserialize_checked(wire)), kind, expected)
    case "02":
      bool_done(id, BeefWire.multi_bump.go(BeefWire.deserialize_v2_checked(wire)), kind, expected)
    case "03":
      bool_done(id, BeefWire.multi_bump_indices.go(BeefWire.deserialize_v2_checked(wire)), kind, expected)
    case "04":
      beef_v2_check_parsed(BeefWire.deserialize_v2_checked(wire), id, kind, expected)
    case _:
      verdict_go(id, False{}, "unknown-beef-observation")

def beef_wire_observe_input(wire: Maybe<+List<U32>>, +op: String, +id: String, +kind: String, expected: String) -> (String & Bool):
  match wire:
    case Some{bytes}:
      beef_wire_observe(op, bytes, id, kind, expected)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def route_beef_wire_observe(+id: String, +cap: String, active: Bool, +fields: +List<String>) -> (String & Bool):
  match active:
    case True{}:
      match fields:
        case wire <> op <> kind <> value <> Nil{}:
          beef_wire_observe_input(hex_to_bytes(wire), op, id, kind, value)
        case _:
          verdict_go(id, False{}, "bad-field-count")
    case False{}:
      route_tsc_roundtrip(id, cap, String.eq(cap, "tsc-roundtrip"), fields)

def route_stump_trailer(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case input <> kind <> value <> Nil{}:
          stump_trailer_input(hex_to_bytes(input), id, kind, value)
        case _:
          verdict_go(id, False{}, "bad-field-count")
    case False{}:
      route_beef_wire_observe(id, cap, String.eq(cap, "beef-wire-observe"), fields)

def route_tsc_shape(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case input <> field <> kind <> value <> Nil{}:
          tsc_shape_input(hex_to_bytes(input), id, field, kind, value)
        case _:
          verdict_go(id, False{}, "bad-field-count")
    case False{}:
      route_stump_trailer(id, cap, String.eq(cap, "stump-trailer"), fields)

def route_bump_trim(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      bump_trim_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_tsc_shape(id, cap, String.eq(cap, "tsc-shape"), fields)

def bump_validate_full_out(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{BumpValidate.ValidateOk{block_height, tree_height, root}}:
      +bytes = List.append(&2, U32, U64.to_le_bytes(block_height), Con{tree_height, root})
      expect_success_hex(id, hex_str_go(bytes, SNil{}), ekind, evalue)
    case Fail{e}:
      expect_error(id, bump_err_name(e), ekind, evalue)

def bump_validate_full_parse(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{b}:
      bump_validate_full_out(BumpValidate.validate_bump(b), id, ekind, evalue)
    case Fail{_}:
      expect_error(id, "BumpParseError", ekind, evalue)

def bump_validate_full_input(input: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match input:
    case Some{bytes}:
      bump_validate_full_parse(BumpWire.parse_bump(bytes), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def route_tsc_combine(+id: String, +cap: String, active: Bool, +fields: +List<String>) -> (String & Bool):
  match active:
    case True{}:
      match fields:
        case tsc <> height <> bump <> kind <> value <> Nil{}:
          tsc_combine_input(hex_to_bytes(tsc), height, bump, id, kind, value)
        case _:
          verdict_go(id, False{}, "bad-field-count")
    case False{}:
      route_bump_trim(id, cap, String.eq(cap, "bump-trim"), fields)

def route_bump_extract_one(+id: String, +cap: String, active: Bool, +fields: +List<String>) -> (String & Bool):
  match active:
    case True{}:
      match fields:
        case bump <> target <> kind <> value <> Nil{}:
          bump_extract_one_input(hex_to_bytes(bump), target, id, kind, value)
        case _:
          verdict_go(id, False{}, "bad-field-count")
    case False{}:
      route_tsc_combine(id, cap, String.eq(cap, "tsc-combine"), fields)

def route_bump_extract(+id: String, +cap: String, active: Bool, +fields: +List<String>) -> (String & Bool):
  match active:
    case True{}:
      match fields:
        case bump <> first <> second <> kind <> value <> Nil{}:
          bump_extract_input(hex_to_bytes(bump), first, second, id, kind, value)
        case _:
          verdict_go(id, False{}, "bad-field-count")
    case False{}:
      route_bump_extract_one(id, cap, String.eq(cap, "bump-extract-one"), fields)

def route_bump_validate(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      bump_validate_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_bump_extract(id, cap, String.eq(cap, "bump-extract"), fields)

def route_bump_full(+id: String, +cap: String, active: Bool, +fields: +List<String>) -> (String & Bool):
  match active:
    case True{}:
      match fields:
        case +input <> +ekind <> evalue <> Nil{}:
          bump_validate_full_input(hex_to_bytes(input), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_bump_validate(id, cap, String.eq(cap, "bump-validate"), fields)

def route_ef_error(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      ef_error_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_bump_full(id, cap, String.eq(cap, "bump-validate-full"), fields)

def route_ef_project(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      ef_project_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_ef_error(id, cap, String.eq(cap, "ef-error"), fields)

def route_ef_roundtrip(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      ef_roundtrip_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_ef_project(id, cap, String.eq(cap, "ef-project"), fields)

def route_tx_txid(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      tx_txid_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_ef_roundtrip(id, cap, String.eq(cap, "ef-roundtrip"), fields)

def route_tx_parse(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      tx_parse_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_tx_txid(id, cap, String.eq(cap, "tx-txid"), fields)

def route_tx_error(+id: String, +cap: String, is_x: Bool, +fields: +List<String>) -> (String & Bool):
  match is_x:
    case True{}:
      match fields:
        case +hexv <> +rest1:
          match rest1:
            case +ekind <> +rest2:
              match rest2:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      tx_error_lane(id, hexv, ekind, evalue, hex_to_bytes(hexv))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
          case _:
            verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case False{}:
      route_tx_parse(id, cap, String.eq(cap, "tx-parse"), fields)

def spv_pow_outcome(r: Result<&2, &2, Spv.SpvError, Unit>, id: String, kind: String, expected: String) -> (String & Bool):
  match r:
    case Done{_}:
      bool_done(id, True{}, kind, expected)
    case Fail{Spv.InsufficientWork{}}:
      expect_error(id, "InsufficientWork", kind, expected)
    case Fail{_}:
      expect_error(id, "HeaderError", kind, expected)

def spv_pow_parsed(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, id: String, kind: String, expected: String) -> (String & Bool):
  match r:
    case Done{header}:
      spv_pow_outcome(Spv.check_header_pow(header), id, kind, expected)
    case Fail{_}:
      expect_error(id, "HeaderError", kind, expected)

def spv_pow_lane(header: Maybe<+List<U32>>, id: String, kind: String, expected: String) -> (String & Bool):
  match header:
    case Some{bytes}:
      spv_pow_parsed(Spv.parse_header(bytes), id, kind, expected)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def route_spv_pow(id: String, fields: +List<String>) -> (String & Bool):
  match fields:
    case Con{header, Con{kind, Con{expected, Nil{}}}}:
      spv_pow_lane(hex_to_bytes(header), id, kind, expected)
    case _:
      verdict_go(id, False{}, "wrong-header-field-count")

def spv_op_true_result(result: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, +id: String, +kind: String, value: String) -> (String & Bool):
  match result:
    case Done{SpvPackage.FullSpvVerified{txid, fee}}:
      +fields = List.append(&2, U32, txid, U64.to_le_bytes(fee))
      expect_success_hex(id, hex_str_go(fields, SNil{}), kind, value)
    case Fail{_}:
      verdict_go(id, False{}, "spv-package-failed")

def spv_op_true_check(+beef: +List<U32>, +anchor_id: +List<U32>, parsed: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>,
    +id: String, +kind: String, value: String) -> (String & Bool):
  match parsed:
    case Done{header}:
      +height : U64.U64 = U64.U64{1000, 0}
      +view : Spv.ChainView = Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{height, anchor_id}}, height, [header]}
      +policy : SpvPackage.PackagePolicy = SpvPackage.PackagePolicy{Interpreter.Policy{False{}, False{}, True{}, True{}}, 20n,
        SpvPackage.UnspecifiedFinality{}, U64.U64{1, 0}, True{}, False{}}
      spv_op_true_result(SpvPackage.verify_beef_spv(beef, view, policy), id, kind, value)
    case Fail{_}:
      verdict_go(id, False{}, "bad-header")

def spv_op_true_input(beef: Maybe<+List<U32>>, header: Maybe<+List<U32>>, anchor: Maybe<+List<U32>>,
    +id: String, +kind: String, value: String) -> (String & Bool):
  match beef header anchor:
    case Some{wire} Some{block} Some{anchor_id}:
      spv_op_true_check(wire, anchor_id, Spv.parse_header(block), id, kind, value)
    case _ _ _:
      verdict_go(id, False{}, "bad-input-hex")

def route_spv_op_true(active: Bool, +id: String, +cap: String, fields: +List<String>) -> (String & Bool):
  match active:
    case True{}:
      match fields:
        case beef <> header <> anchor <> kind <> value <> Nil{}:
          spv_op_true_input(hex_to_bytes(beef), hex_to_bytes(header), hex_to_bytes(anchor), id, kind, value)
        case _:
          verdict_go(id, False{}, "bad-field-count")
    case False{}:
      route_tx_error(id, cap, String.eq(cap, "tx-error"), fields)

def route_dispatch(+id: String, +cap: String, fields: +List<String>, is_header_pow: Bool) -> (String & Bool):
  match is_header_pow:
    case True{}:
      route_spv_pow(id, fields)
    case False{}:
      route_spv_op_true(String.eq(cap, "spv-op-true"), id, cap, fields)

def checked_graph.outcome(r: Result<&2, &2, Graph.GraphError, Graph.GraphOk>) -> Bool:
  match r:
    case Done{Graph.GraphOk{2n, 1n, 0n, Graph.GraphVerified{}}}:
      True{}
    case _:
      False{}

def checked_graph.v1(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> Bool:
  match r:
    case Done{beef}:
      checked_graph.outcome(Graph.graph_verify_v1(beef, Graph.brc62_view(), Nil{}))
    case Fail{_}:
      False{}

def checked_graph.v2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Bool:
  match r:
    case Done{beef}:
      checked_graph.outcome(Graph.graph_verify(beef, Graph.brc62_view(), Nil{}))
    case Fail{_}:
      False{}

def checked_wire.raw(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def checked_wire.bytes(+bs: +List<U32>, version1: Bool, version2: Bool) -> Bool:
  match version1:
    case True{}:
      checked_graph.v1(BeefWire.deserialize_checked(bs))
    case False{}:
      match version2:
        case True{}:
          checked_graph.v2(BeefWire.deserialize_v2_checked(bs))
        case False{}:
          checked_wire.raw(TBytes.deserialize_transaction(bs))

def checked_wire.lane(input: Maybe<+List<U32>>, +id: String, kind: String, expected: String, version1: Bool, version2: Bool) -> (String & Bool):
  match input:
    case Some{bs}:
      bool_done(id, checked_wire.bytes(bs, version1, version2), kind, expected)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def checked_wire.fields(+fields: +List<String>, +id: String, version1: Bool, version2: Bool) -> (String & Bool):
  match fields:
    case Con{hex, Con{kind, Con{expected, Nil{}}}}:
      checked_wire.lane(hex_to_bytes(hex), id, kind, expected, version1, version2)
    case _:
      verdict_go(id, False{}, "wrong-checked-wire-field-count")

def route_checked_wire(takes_check: Bool, +id: String, +cap: String, +fields: +List<String>, version1: Bool, version2: Bool) -> (String & Bool):
  match takes_check:
    case True{}:
      checked_wire.fields(fields, id, version1, version2)
    case False{}:
      route_dispatch(id, cap, fields, String.eq(cap, "spv-header-pow"))

def diag_err_name(e: Common.Diagnostic) -> String:
  match e:
    case Common.Invalid{_}:
      "Invalid"
    case Common.Unsupported{_}:
      "Unsupported"
    case Common.MissingDependency{_}:
      "MissingDependency"
    case Common.UntrustedAnchor{_}:
      "UntrustedAnchor"
    case Common.ResourceLimit{_}:
      "ResourceLimit"

def rpuzzle_build_res(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +id: String, +kind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{bs}:
      expect_success_hex(id, hex_str_go(bs, SNil{}), kind, evalue)
    case Fail{e}:
      expect_error(id, diag_err_name(e), kind, evalue)

def rpuzzle_recog_res(r: Result<&2, &2, Common.Diagnostic, TemplatesExtra.RPuzzleLock>, +id: String, +kind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{TemplatesExtra.RPuzzleLock{_, val}}:
      expect_success_hex(id, hex_str_go(val, SNil{}), kind, evalue)
    case Fail{e}:
      expect_error(id, diag_err_name(e), kind, evalue)

def replace_head_bad_octet(bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      [256]
    case _ <> t:
      Con{256, t}

def rpuzzle_exec(+bs: +List<U32>, +id: String, +kind: String, evalue: String,
  is_build: Bool, is_checked: Bool, is_recog: Bool, is_bad_octet: Bool) -> (String & Bool):
  match is_build:
    case True{}:
      rpuzzle_build_res(TemplatesExtra.rpuzzle_lock_bytes(TemplatesExtra.RPuzzleLock{TemplatesExtra.RPuzzleHash160{}, bs}), id, kind, evalue)
    case False{}:
      match is_checked:
        case True{}:
          rpuzzle_build_res(TemplatesExtra.rpuzzle_lock_bytes_checked(TemplatesExtra.RPuzzleLock{TemplatesExtra.RPuzzleHash160{}, bs}), id, kind, evalue)
        case False{}:
          match is_recog:
            case True{}:
              rpuzzle_recog_res(TemplatesExtra.recognize_rpuzzle_bytes(bs, TemplatesExtra.RPuzzleHash160{}), id, kind, evalue)
            case False{}:
              match is_bad_octet:
                case True{}:
                  rpuzzle_build_res(TemplatesExtra.rpuzzle_lock_bytes(TemplatesExtra.RPuzzleLock{TemplatesExtra.RPuzzleHash160{}, replace_head_bad_octet(bs)}), id, kind, evalue)
                case False{}:
                  rpuzzle_build_res(TemplatesExtra.rpuzzle_lock_bytes_checked(TemplatesExtra.RPuzzleLock{TemplatesExtra.RPuzzleHash160{}, replace_head_bad_octet(bs)}), id, kind, evalue)

def rpuzzle_lane(input: Maybe<+List<U32>>, +id: String, +kind: String, evalue: String,
  is_build: Bool, is_checked: Bool, is_recog: Bool, is_bad_octet: Bool) -> (String & Bool):
  match input:
    case Some{bs}:
      rpuzzle_exec(bs, id, kind, evalue, is_build, is_checked, is_recog, is_bad_octet)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def rpuzzle_fields(+fields: +List<String>, +id: String,
  is_build: Bool, is_checked: Bool, is_recog: Bool, is_bad_octet: Bool) -> (String & Bool):
  match fields:
    case Con{hex, Con{kind, Con{expected, Nil{}}}}:
      rpuzzle_lane(hex_to_bytes(hex), id, kind, expected, is_build, is_checked, is_recog, is_bad_octet)
    case _:
      verdict_go(id, False{}, "wrong-rpuzzle-field-count")

def route_rpuzzle(takes_rpuzzle: Bool, +id: String, +cap: String, +fields: +List<String>,
  is_build: Bool, is_checked: Bool, is_recog: Bool, is_bad_octet: Bool) -> (String & Bool):
  match takes_rpuzzle:
    case True{}:
      rpuzzle_fields(fields, id, is_build, is_checked, is_recog, is_bad_octet)
    case False{}:
      +v1 = String.eq(cap, "beef-v1-verify")
      +v2 = String.eq(cap, "beef-v2-verify")
      route_checked_wire(v1 || v2 || String.eq(cap, "raw-transaction-check"), id, cap, fields, v1, v2)

def route(+id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  +rb = String.eq(cap, "rpuzzle-hash160-build")
  +rc = String.eq(cap, "rpuzzle-hash160-build-checked")
  +rr = String.eq(cap, "rpuzzle-hash160-recognize")
  +rbo = String.eq(cap, "rpuzzle-hash160-bad-octet")
  +rco = String.eq(cap, "rpuzzle-hash160-checked-bad-octet")
  route_rpuzzle(rb || rc || rr || rbo || rco, id, cap, fields, rb, rc, rr, rbo)

def run_fixture_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case Nil{}:
      ("FAIL bad-line empty", False{})
    case +id <> +rest:
      match rest:
        case Nil{}:
          ("FAIL " ++ id ++ " short-line", False{})
        case +cap <> +args:
          route(id, cap, args)

def run_fixture_line(+line: String) -> (String & Bool):
  run_fixture_fields(split_pipe(line))

# --------------------------------------------------------------------------
# IO driver
# --------------------------------------------------------------------------

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}:
                      IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_fixture_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}:
                  IO.exit(2)
        case Some{v}:
          match v:
            case (verdict_line, is_pass):
              match is_pass:
                case True{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: wire_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: wire_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
