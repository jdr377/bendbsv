import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/legacy_auth.bend as Laz

# Contract runner for bsv-plan-cat-legacy-auth fixtures.
#
# Batch line format: <id>|<capability>|<arg0>|<arg1>|...|<kind>|<value>
# Arguments are lowercase hex strings; the runner hex-decodes them back to
# the validator's string arguments (none contains '|'). For
# "legacy-requested-set" the two arguments are hex strings of comma-separated
# lists (empty string decodes to the empty list). The runner decodes nothing
# else itself: it hands the cited arguments to the actual validator
# entrypoints.

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{+c, +rest}:
      SCon{c, strip_lf(rest)}

def split_csv_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{44}, rest}:
      split_csv_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_csv_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_csv(+s: String) -> +List<String>:
  match s:
    case SNil{}:
      Nil{}
    case _:
      split_csv_go(s, SNil{}, Nil{})

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def bytes_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +h <> +t:
      bytes_to_string_go(t, acc ++ SCon{Chr{h}, SNil{}})

def bytes_to_string(+bs: +List<U32>) -> String:
  bytes_to_string_go(bs, SNil{})

def hex_to_string2(m: Maybe<&1, List<&1, U32>>) -> String:
  match m:
    case Some{bs}:
      bytes_to_string(Common.byte_list_copy(bs))
    case None{}:
      SNil{}

def hex_to_string(+s: String) -> String:
  hex_to_string2(Bytes.from_hex(s))

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# --- capability argument conversion -----------------------------------------

def request_args(+a0: String, +a1: String, +a2: String, +a3: String) -> String:
  Laz.legacy_initial_request_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3))

def response_args(+a0: String, +a1: String, +a2: String, +a3: String, +a4: String) -> String:
  Laz.legacy_initial_response_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4))

def general_args(+a0: String, +a1: String, +a2: String, +a3: String, +a4: String) -> String:
  Laz.legacy_general_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4))

def rescope_args(+a0: String, +a1: String, +a2: String) -> String:
  Laz.legacy_rescoping_trigger_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2))

def reqset_args(+a0: String, +a1: String) -> String:
  Laz.legacy_requested_set_decision(split_csv(hex_to_string(a0)), split_csv(hex_to_string(a1)))

def four(+args: +List<String>) -> String:
  match args:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              match r2:
                case +a3 <> Nil{}:
                  request_args(a0, a1, a2, a3)
                case _:
                  "FAIL-ARGCOUNT"
            case _:
              "FAIL-ARGCOUNT"
        case _:
          "FAIL-ARGCOUNT"
    case _:
      "FAIL-ARGCOUNT"

def five_resp(+args: +List<String>) -> String:
  match args:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              match r2:
                case +a3 <> +r3:
                  match r3:
                    case +a4 <> Nil{}:
                      response_args(a0, a1, a2, a3, a4)
                    case _:
                      "FAIL-ARGCOUNT"
                case _:
                  "FAIL-ARGCOUNT"
            case _:
              "FAIL-ARGCOUNT"
        case _:
          "FAIL-ARGCOUNT"
    case _:
      "FAIL-ARGCOUNT"

def five_general(+args: +List<String>) -> String:
  match args:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              match r2:
                case +a3 <> +r3:
                  match r3:
                    case +a4 <> Nil{}:
                      general_args(a0, a1, a2, a3, a4)
                    case _:
                      "FAIL-ARGCOUNT"
                case _:
                  "FAIL-ARGCOUNT"
            case _:
              "FAIL-ARGCOUNT"
        case _:
          "FAIL-ARGCOUNT"
    case _:
      "FAIL-ARGCOUNT"

def three(+args: +List<String>) -> String:
  match args:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> Nil{}:
              rescope_args(a0, a1, a2)
            case _:
              "FAIL-ARGCOUNT"
        case _:
          "FAIL-ARGCOUNT"
    case _:
      "FAIL-ARGCOUNT"

def two(+args: +List<String>) -> String:
  match args:
    case +a0 <> +r0:
      match r0:
        case +a1 <> Nil{}:
          reqset_args(a0, a1)
        case _:
          "FAIL-ARGCOUNT"
    case _:
      "FAIL-ARGCOUNT"

def decision_for(+cap: String, +args: +List<String>) -> String:
  match cap:
    case "legacy-initial-request":
      four(args)
    case "legacy-initial-response":
      five_resp(args)
    case "legacy-general":
      five_general(args)
    case "legacy-rescoping-trigger":
      three(args)
    case "legacy-requested-set":
      two(args)
    case _:
      "UNKNOWN-CAPABILITY"

# --- batch framing ---------------------------------------------------------

def finish.pick(ok: Bool, +cap: String, +id: String, +args: +List<String>, +evalue: String) -> (String & Bool):
  match ok:
    case True{}:
      expect_value(id, decision_for(cap, args), evalue)
    case False{}:
      verdict_go(id, False{}, "unknown-kind")

def finish(+cap: String, +id: String, +args: +List<String>, +ekind: String, +evalue: String) -> (String & Bool):
  finish.pick(String.eq(ekind, "value"), cap, id, args, evalue)

def four_fields(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          finish(cap, id, [a0, a1, a2, a3], ekind, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def five_fields(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          finish(cap, id, [a0, a1, a2, a3, a4], ekind, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def three_fields(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          finish(cap, id, [a0, a1, a2], ekind, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def two_fields(+cap: String, +id: String, +a0: String, +a1: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          finish(cap, id, [a0, a1], ekind, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def rest_fields(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "legacy-initial-request":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  match r2:
                    case +a3 <> +r3:
                      four_fields(cap, id, a0, a1, a2, a3, r3)
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "legacy-initial-response":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  match r2:
                    case +a3 <> +r3:
                      match r3:
                        case +a4 <> +r4:
                          five_fields(cap, id, a0, a1, a2, a3, a4, r4)
                        case _:
                          verdict_go(id, False{}, "missing-arg")
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "legacy-general":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  match r2:
                    case +a3 <> +r3:
                      match r3:
                        case +a4 <> +r4:
                          five_fields(cap, id, a0, a1, a2, a3, a4, r4)
                        case _:
                          verdict_go(id, False{}, "missing-arg")
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "legacy-rescoping-trigger":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  three_fields(cap, id, a0, a1, a2, r2)
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "legacy-requested-set":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              two_fields(cap, id, a0, a1, r1)
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          rest_fields(cap, id, rest)
        case _:
          verdict_go(id, False{}, "missing-capability")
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
      IO.bind(Unit, Unit, IO.print("usage: legacy_auth_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: legacy_auth_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
