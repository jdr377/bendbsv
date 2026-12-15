import Base
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/primitives/bytes.bend as Bytes
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/merkle/bump_wire.bend as BW
import ../../../pkgs/merkle/bump_validate.bend as BV
import ../../../pkgs/merkle/bump_ops.bend as BO

# Wave-3 track I thin native adapter for BRC-74 BUMP (pkgs/merkle/*).
# Conversion/serialization only: hex <-> bytes, dispatch on capability
# name, call the real pure Bend entries (BW.parse_bump / encode_bump /
# bump_to_json, BV.validate_bump, BO.combine / extract / trim), and
# serialize the outcome as one string:
#   success  -> lowercase hex (encoded bump / root / full binding) or JSON text
#   failure  -> "Wire:<BumpError>" | "Validate:<BumpValidateError>" | "Ops:<BumpOpsError>"
# No policy decisions, expected values, or fallback logic live here; all
# inputs arrive as pipe fields from the conformance fixture batch:
#   <id>|<capability>|<arg hex...>|value|<expected string>
# Capabilities: bump-parse, bump-validate, bump-validate-full (arg: bump hex),
# bump-combine (args: a hex, b hex), bump-extract-one (bump hex, target hex),
# bump-extract-two (bump hex, target1 hex, target2 hex),
# bump-extract-zero (bump hex), bump-trim (bump hex), bump-json (bump hex).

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

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch got=" ++ got)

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

def to_hex(+bs: +List<U32>) -> String:
  hex_str_go(bs, SNil{})

def bw_name(e: BW.BumpError) -> String:
  match e:
    case BW.Truncated{}:
      "Truncated"
    case BW.BadVarint{}:
      "BadVarint"
    case BW.DuplicateOffset{}:
      "DuplicateOffset"
    case BW.BadFlag{}:
      "BadFlag"
    case BW.BadHashLength{}:
      "BadHashLength"
    case BW.BadHeight{}:
      "BadHeight"
    case BW.EmptyLevelZero{}:
      "EmptyLevelZero"
    case BW.Trailing{}:
      "Trailing"
    case BW.Unsupported{}:
      "Unsupported"
    case BW.BadJson{}:
      "BadJson"
    case BW.BadOrder{}:
      "BadOrder"

def bv_name(e: BV.BumpValidateError) -> String:
  match e:
    case BV.BadShape{}:
      "BadShape"
    case BV.BadOffset{}:
      "BadOffset"
    case BV.BadLeaf{}:
      "BadLeaf"
    case BV.MissingSibling{}:
      "MissingSibling"
    case BV.ConflictingHash{}:
      "ConflictingHash"
    case BV.DuplicateOffset{}:
      "DuplicateOffset"
    case BV.MissingHash{}:
      "MissingHash"
    case BV.NoMarkedTxid{}:
      "NoMarkedTxid"

def bo_name(e: BO.BumpOpsError) -> String:
  match e:
    case BO.HeightMismatch{}:
      "HeightMismatch"
    case BO.RootMismatch{}:
      "RootMismatch"
    case BO.InvalidPath{}:
      "InvalidPath"
    case BO.ConflictingHash{}:
      "ConflictingHash"
    case BO.ConflictingFlag{}:
      "ConflictingFlag"
    case BO.EmptyTargets{}:
      "EmptyTargets"
    case BO.TargetNotFound{}:
      "TargetNotFound"

def encode_str(r: Result<&2, &2, BW.BumpError, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      to_hex(bs)
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def ops_str(r: Result<&2, &2, BO.BumpOpsError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      encode_str(BW.encode_bump(b))
    case Fail{e}:
      "Ops:" ++ bo_name(e)

def parse_out(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      encode_str(BW.encode_bump(b))
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def parse_str(parsed: Maybe<+List<U32>>) -> String:
  match parsed:
    case Some{bs}:
      parse_out(BW.parse_bump(bs))
    case None{}:
      "Wire:Truncated"

def validate_str.ok(r: Result<&2, &2, BV.BumpValidateError, BV.ValidateOk>, full: Bool) -> String:
  match r:
    case Done{BV.ValidateOk{bh, th, root}}:
      match full:
        case True{}:
          to_hex(List.append(&2, U32, U64.to_le_bytes(bh), Con{th, root}))
        case False{}:
          to_hex(root)
    case Fail{e}:
      "Validate:" ++ bv_name(e)

def validate_str.bump(b: BW.Bump, full: Bool) -> String:
  validate_str.ok(BV.validate_bump(b), full)

def validate_str.parse(r: Result<&2, &2, BW.BumpError, BW.Bump>, full: Bool) -> String:
  match r:
    case Done{b}:
      validate_str.bump(b, full)
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def validate_str(parsed: Maybe<+List<U32>>, full: Bool) -> String:
  match parsed:
    case Some{bs}:
      validate_str.parse(BW.parse_bump(bs), full)
    case None{}:
      "Wire:Truncated"

def json_str.result(r: Result<&2, &2, BW.BumpError, String>) -> String:
  match r:
    case Done{s}:
      s
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def json_str.bump(b: BW.Bump) -> String:
  json_str.result(BW.bump_to_json(b))

def json_str.parse(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      json_str.bump(b)
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def json_str(parsed: Maybe<+List<U32>>) -> String:
  match parsed:
    case Some{bs}:
      json_str.parse(BW.parse_bump(bs))
    case None{}:
      "Wire:Truncated"

def combine_str.parse_b(r: Result<&2, &2, BW.BumpError, BW.Bump>, a: BW.Bump) -> String:
  match r:
    case Done{b}:
      ops_str(BO.combine(a, b))
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def combine_str.b(a: BW.Bump, pb: Maybe<+List<U32>>) -> String:
  match pb:
    case Some{bs}:
      combine_str.parse_b(BW.parse_bump(bs), a)
    case None{}:
      "Wire:Truncated"

def combine_str.parse_a(r: Result<&2, &2, BW.BumpError, BW.Bump>, pb: Maybe<+List<U32>>) -> String:
  match r:
    case Done{a}:
      combine_str.b(a, pb)
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def combine_str(pa: Maybe<+List<U32>>, pb: Maybe<+List<U32>>) -> String:
  match pa:
    case Some{bs}:
      combine_str.parse_a(BW.parse_bump(bs), pb)
    case None{}:
      "Wire:Truncated"

def extract_str.one(b: BW.Bump, targets: +List<+List<U32>>) -> String:
  ops_str(BO.extract(b, targets))

def extract_str.parse(r: Result<&2, &2, BW.BumpError, BW.Bump>, targets: +List<+List<U32>>) -> String:
  match r:
    case Done{b}:
      extract_str.one(b, targets)
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def extract_str.parsed(parsed: Maybe<+List<U32>>, targets: +List<+List<U32>>) -> String:
  match parsed:
    case Some{bs}:
      extract_str.parse(BW.parse_bump(bs), targets)
    case None{}:
      "Wire:Truncated"

def trim_str.parse(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      ops_str(BO.trim(b))
    case Fail{e}:
      "Wire:" ++ bw_name(e)

def trim_str(parsed: Maybe<+List<U32>>) -> String:
  match parsed:
    case Some{bs}:
      trim_str.parse(BW.parse_bump(bs))
    case None{}:
      "Wire:Truncated"

def lane1(id: String, fields: +List<String>, mode: U32) -> (String & Bool):
  match fields:
    case h <> _k <> v <> Nil{}:
      match mode:
        case 0:
          expect_value(id, parse_str(hex_to_bytes(h)), v)
        case 1:
          expect_value(id, validate_str(hex_to_bytes(h), False{}), v)
        case 2:
          expect_value(id, validate_str(hex_to_bytes(h), True{}), v)
        case 3:
          expect_value(id, trim_str(hex_to_bytes(h)), v)
        case 4:
          expect_value(id, json_str(hex_to_bytes(h)), v)
        case _:
          expect_value(id, extract_str.parsed(hex_to_bytes(h), Nil{}), v)
    case _:
      verdict_go(id, False{}, "bad-field-count")

def lane2.extract_target(t: Maybe<+List<U32>>, id: String, a: String, v: String) -> (String & Bool):
  match t:
    case Some{target}:
      expect_value(id, extract_str.parsed(hex_to_bytes(a), Con{target, Nil{}}), v)
    case None{}:
      verdict_go(id, False{}, "bad-target-hex")

def lane2(id: String, fields: +List<String>, mode: U32) -> (String & Bool):
  match fields:
    case a <> b <> _k <> v <> Nil{}:
      match mode:
        case 0:
          expect_value(id, combine_str(hex_to_bytes(a), hex_to_bytes(b)), v)
        case _:
          lane2.extract_target(hex_to_bytes(b), id, a, v)
    case _:
      verdict_go(id, False{}, "bad-field-count")

def lane3.first(t1: Maybe<+List<U32>>, t2: Maybe<+List<U32>>, id: String, a: String, v: String) -> (String & Bool):
  match t1 t2:
    case Some{x1} Some{x2}:
      expect_value(id, extract_str.parsed(hex_to_bytes(a), Con{x1, Con{x2, Nil{}}}), v)
    case _ _:
      verdict_go(id, False{}, "bad-target-hex")

def lane3(id: String, fields: +List<String>) -> (String & Bool):
  match fields:
    case a <> b <> c <> _k <> v <> Nil{}:
      lane3.first(hex_to_bytes(b), hex_to_bytes(c), id, a, v)
    case _:
      verdict_go(id, False{}, "bad-field-count")

def pick(+id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match cap:
    case "bump-parse":
      lane1(id, fields, 0)
    case "bump-validate":
      lane1(id, fields, 1)
    case "bump-validate-full":
      lane1(id, fields, 2)
    case "bump-trim":
      lane1(id, fields, 3)
    case "bump-json":
      lane1(id, fields, 4)
    case "bump-extract-zero":
      lane1(id, fields, 5)
    case "bump-combine":
      lane2(id, fields, 0)
    case "bump-extract-one":
      lane2(id, fields, 1)
    case "bump-extract-two":
      lane3(id, fields)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +cap <> rest:
      pick(id, cap, rest)
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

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
                      fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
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

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(f, 65536),
              pair => fixture_loop(65536n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: runner_bump <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: runner_bump <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
