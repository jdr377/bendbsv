import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/overlay_core.bend as Ov

# Contract-boundary runner for the overlay-core suite (bsv-plan-cat-overlay-core).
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

def beef_stub() -> +List<U32>:
  [2, 0, 190, 239, 9, 8, 7]

def beef_too_long_body() -> +List<U32>:
  [7, 2, 0, 190]

def offchain_body() -> +List<U32>:
  [7, 2, 0, 190, 239, 9, 8, 7, 99, 98]

def offchain_empty_body() -> +List<U32>:
  [7, 2, 0, 190, 239, 9, 8, 7]

def no_magic_body() -> +List<U32>:
  [1, 2, 3, 4, 5]

def error_str(e: Ov.OverlayError) -> String:
  match e:
    case Ov.BadTopicPrefix{}:
      "BadTopicPrefix"
    case Ov.BadLookupPrefix{}:
      "BadLookupPrefix"
    case Ov.BadBeef{}:
      "BadBeef"
    case Ov.TruncatedBeef{}:
      "TruncatedBeef"
    case Ov.DuplicateIndex{}:
      "DuplicateIndex"
    case Ov.CompactTxid{}:
      "CompactTxid"
    case Ov.CompactCount{}:
      "CompactCount"

def submit_result_str(r: Result<&2, &2, Ov.OverlayError, Ov.SubmitBody>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def topics_str(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "bad-topic"

def tm_example() -> String:
  "tm_example"

def xt_example() -> String:
  "xt_example"

def ls_example() -> String:
  "ls_example"

def xs_example() -> String:
  "xs_example"

def topic_admit_tm() -> Ov.TopicAdmittance:
  Ov.TopicAdmittance{"tm_example", Con{0, Con{2, Nil{}}}, Con{0, Con{3, Nil{}}}, Nil{}}

def topic_admit_empty() -> Ov.TopicAdmittance:
  Ov.TopicAdmittance{"tm_example", Nil{}, Nil{}, Nil{}}

def topic_admit_dup_ou() -> Ov.TopicAdmittance:
  Ov.TopicAdmittance{"tm_example", Con{1, Con{1, Nil{}}}, Nil{}, Nil{}}

def topic_admit_dup_ret() -> Ov.TopicAdmittance:
  Ov.TopicAdmittance{"tm_example", Con{0, Nil{}}, Con{2, Con{2, Nil{}}}, Nil{}}

def topic_admit_dup_rem() -> Ov.TopicAdmittance:
  Ov.TopicAdmittance{"tm_example", Con{0, Nil{}}, Nil{}, Con{3, Con{3, Nil{}}}}

def topic_admit_bad_prefix() -> Ov.TopicAdmittance:
  Ov.TopicAdmittance{"xt_example", Nil{}, Nil{}, Nil{}}

def admittance_str(r: Result<&2, &2, Ov.OverlayError, Ov.AdmittanceOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def thirty_two() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def thirty_one() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def lookup_output_1() -> Ov.LookupOutput:
  Ov.LookupOutput{beef_stub(), 0, Some{[99, 98]}}

def lookup_output_2() -> Ov.LookupOutput:
  Ov.LookupOutput{beef_stub(), 2, None{}}

def lookup_output_bad() -> Ov.LookupOutput:
  Ov.LookupOutput{no_magic_body(), 0, None{}}

def lookup_compact_1() -> Ov.LookupCompactEntry:
  Ov.LookupCompactEntry{thirty_two(), 0, Some{[42]}}

def lookup_compact_2() -> Ov.LookupCompactEntry:
  Ov.LookupCompactEntry{thirty_two(), 1, None{}}

def lookup_compact_bad() -> Ov.LookupCompactEntry:
  Ov.LookupCompactEntry{thirty_one(), 1, None{}}

def output_list_ok() -> Ov.LookupAnswer:
  Ov.LookupOutputList{Con{lookup_output_1(), Con{lookup_output_2(), Nil{}}}}

def output_list_bad() -> Ov.LookupAnswer:
  Ov.LookupOutputList{Con{lookup_output_bad(), Nil{}}}

def compact_ok() -> Ov.LookupAnswer:
  Ov.LookupCompact{2n, Con{lookup_compact_1(), Con{lookup_compact_2(), Nil{}}}, beef_stub()}

def compact_bad_txid() -> Ov.LookupAnswer:
  Ov.LookupCompact{2n, Con{lookup_compact_bad(), Con{lookup_compact_2(), Nil{}}}, beef_stub()}

def compact_bad_count() -> Ov.LookupAnswer:
  Ov.LookupCompact{1n, Con{lookup_compact_1(), Con{lookup_compact_2(), Nil{}}}, beef_stub()}

def answer_str(r: Result<&2, &2, Ov.OverlayError, Ov.LookupOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def port_str(+p: Ov.OverlayPortAvailability) -> String:
  match p:
    case Ov.OverlayUnavailable{}:
      "unavailable"
    case Ov.OverlayAvailable{}:
      "available"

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
    case "submit-ok-plain":
      submit_result_str(Ov.submit_body(beef_stub(), False{}))
    case "submit-ok-offchain":
      submit_result_str(Ov.submit_body(offchain_body(), True{}))
    case "submit-ok-empty-offchain":
      submit_result_str(Ov.submit_body(offchain_empty_body(), True{}))
    case "submit-rej-length-beef":
      submit_result_str(Ov.submit_body(beef_too_long_body(), True{}))
    case "submit-rej-beef-magic":
      submit_result_str(Ov.submit_body(no_magic_body(), False{}))
    case "submit-topics-ok":
      topics_str(Ov.topics_ok(Con{"tm_example", Nil{}}))
    case "submit-rej-topic-prefix":
      topics_str(Ov.topics_ok(Con{"xt_example", Nil{}}))
    case "submit-port-topic-admit-unavailable":
      port_str(Ov.topic_admit_availability())
    case "admittance-ok":
      admittance_str(Ov.outputs_admit_ok(topic_admit_tm()))
    case "admittance-ok-empty":
      admittance_str(Ov.outputs_admit_ok(topic_admit_empty()))
    case "admittance-rej-admit-dup":
      admittance_str(Ov.outputs_admit_ok(topic_admit_dup_ou()))
    case "admittance-rej-retain-dup":
      admittance_str(Ov.outputs_admit_ok(topic_admit_dup_ret()))
    case "admittance-rej-remove-dup":
      admittance_str(Ov.outputs_admit_ok(topic_admit_dup_rem()))
    case "admittance-rej-topic-prefix":
      admittance_str(Ov.outputs_admit_ok(topic_admit_bad_prefix()))
    case "lookup-ok-service":
      answer_str(Ov.lookup_request_ok(ls_example()))
    case "lookup-rej-service-prefix":
      answer_str(Ov.lookup_request_ok(xs_example()))
    case "lookup-rej-service-empty":
      answer_str(Ov.lookup_request_ok(""))
    case "lookup-ok-output-list":
      answer_str(Ov.lookup_answer_shape_ok(output_list_ok()))
    case "lookup-rej-output-beef":
      answer_str(Ov.lookup_answer_shape_ok(output_list_bad()))
    case "lookup-ok-compact":
      answer_str(Ov.lookup_answer_shape_ok(compact_ok()))
    case "lookup-rej-compact-txid":
      answer_str(Ov.lookup_answer_shape_ok(compact_bad_txid()))
    case "lookup-rej-compact-count":
      answer_str(Ov.lookup_answer_shape_ok(compact_bad_count()))
    case "lookup-port-lookup-execute-unavailable":
      port_str(Ov.lookup_execute_availability())
    case "admit-port-topic-admit-unavailable":
      port_str(Ov.topic_admit_availability())
    case "deliver-port-unavailable":
      port_str(Ov.overlay_deliver_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: overlay_core_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: overlay_core_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
