import Base
import ../pkgs/protocols/labels.bend as L

# Contract-boundary runner for the labels suite (bsv-plan-cat-labels).
# Line: <id>|<capability>|<kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.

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

def time_from() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 49, 55, 51, 56, 51, 54, 56, 48, 48, 48, 48, 48, 48]

def time_to() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 49, 55, 52, 48, 55, 56, 55, 50, 48, 48, 48, 48, 48]

def time_from_eq() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 49, 54, 57, 54, 54, 57, 54, 57, 56, 48, 48, 48, 48]

def time_to_eq() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 49, 54, 57, 54, 54, 57, 54, 57, 56, 48, 48, 48, 48]

def time_from_gt_to() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 49, 55, 52, 48, 55, 56, 55, 50, 48, 48, 48, 48, 48]

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def pick_verdict(+cap: String) -> String:
  match cap:
    case "time-from-ok":
      L.filter_result_str(L.build_filter(Con{time_from(), Nil{}}))
    case "time-to-ok":
      L.filter_result_str(L.build_filter(Con{time_to(), Nil{}}))
    case "time-from-to-ok":
      L.filter_result_str(L.build_filter(Con{time_from(), Con{time_to(), Nil{}}}))
    case "time-from-ge-to-reject":
      L.filter_result_str(L.build_filter(Con{time_from_gt_to(), Con{[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 49, 55, 51, 56, 51, 54, 56, 48, 48, 48, 48, 48, 48], Nil{}}}))
    case "time-from-eq-to-reject":
      L.filter_result_str(L.build_filter(Con{time_from_eq(), Con{time_to_eq(), Nil{}}}))
    case "time-from-nine-to-ten":
      L.filter_result_str(L.build_filter([[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 57], [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 49, 48]]))
    case "time-from-ten-to-nine":
      L.filter_result_str(L.build_filter([[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 49, 48], [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 57]]))
    case "time-from-padded-equal":
      L.filter_result_str(L.build_filter([[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 48, 48, 48, 57], [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 57]]))
    case "time-from-zero-to-one":
      L.filter_result_str(L.build_filter([[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 48, 48, 48], [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 49]]))
    case "time-from-twenty-digit":
      L.filter_result_str(L.build_filter([[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 56], [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57]]))
    case "time-from-over-limit":
      L.filter_result_str(L.build_filter([[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57], [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32, 49]]))
    case "time-bad-digit":
      L.filter_result_str(L.build_filter(Con{[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32, 49, 55, 51, 56, 97, 54, 56, 48, 48, 48, 48, 48, 48, 48], Nil{}}))
    case "time-empty-payload":
      L.filter_result_str(L.build_filter(Con{[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32], Nil{}}))
    case "time-dup-from":
      L.filter_result_str(L.build_filter(Con{time_from(), Con{time_from(), Nil{}}}))
    case "time-dup-to":
      L.filter_result_str(L.build_filter(Con{time_to(), Con{time_to(), Nil{}}}))
    case "response-label-ordinary":
      L.filter_result_str(L.build_filter(Con{[97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 49, 55, 51, 56, 51, 54, 56, 48, 48, 48, 48, 48, 48, 48], Nil{}}))
    case "ref-ok":
      L.filter_result_str(L.build_filter(Con{[114, 101, 102, 101, 114, 101, 110, 99, 101, 32, 48, 49, 97, 98, 50, 99], Nil{}}))
    case "ref-bad-uppercase":
      L.filter_result_str(L.build_filter(Con{[114, 101, 102, 101, 114, 101, 110, 99, 101, 32, 48, 49, 65, 66, 50, 67], Nil{}}))
    case "ref-bad-odd-length":
      L.filter_result_str(L.build_filter(Con{[114, 101, 102, 101, 114, 101, 110, 99, 101, 32, 48, 49, 97, 98, 50, 99, 97], Nil{}}))
    case "ref-bad-prefix":
      L.filter_result_str(L.build_filter(Con{[114, 101, 102, 101, 114, 101, 110, 99, 101, 32, 48, 120, 48, 49, 97], Nil{}}))
    case "ref-empty-value":
      L.filter_result_str(L.build_filter(Con{[114, 101, 102, 101, 114, 101, 110, 99, 101, 32], Nil{}}))
    case "id-tag-ok":
      L.filter_result_str(L.build_filter(Con{[105, 100, 58, 109, 121, 107, 101, 121], Nil{}}))
    case "id-tag-empty-key":
      L.filter_result_str(L.build_filter(Con{[105, 100, 58], Nil{}}))
    case "id-tag-mixed-case-key":
      L.filter_result_str(L.build_filter(Con{[105, 100, 58, 77, 121, 75, 101, 121], Nil{}}))
    case "uid-prefix-ordinary":
      L.filter_result_str(L.build_filter(Con{[117, 105, 100, 58, 97, 98, 99], Nil{}}))
    case "ordinary-ok":
      L.filter_result_str(L.build_filter(Con{[103, 97, 109, 101], Nil{}}))
    case "limit-default":
      "10"
    case _:
      "UNKNOWN-CAPABILITY"

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdict(cap), value)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "missing-value")
        case _:
          verdict_go(id, False{}, "short-line")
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
      IO.bind(Unit, Unit, IO.print("usage: labels_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: labels_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
