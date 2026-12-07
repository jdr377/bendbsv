import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/receive_discovery.bend as D

# Contract-boundary runner for the receive-discovery suite (bsv-plan-cat-receive-discovery).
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

# --- pinned bytes

def src_default() -> +List<U32>:
  [100, 105, 115, 99, 111, 118, 101, 114, 45, 115, 111, 117, 114, 99, 101, 45, 48, 49]

def src_other() -> +List<U32>:
  [100, 105, 115, 99, 111, 118, 101, 114, 45, 115, 111, 117, 114, 99, 101, 45, 48, 50]

def op_seen() -> +List<U32>:
  [170, 187, 1, 2, 3, 4, 5, 6, 7, 8]

def op_fresh() -> +List<U32>:
  [221, 222, 3, 4, 5, 6, 7, 8, 9, 10]

def op_fresh2() -> +List<U32>:
  [251, 252, 9, 8, 7, 6, 5, 4, 3, 2]

# --- state literals

def state_default() -> D.DiscoverySourceState:
  D.DiscoverySourceState{src_default(), U64.U64{5, 0}, U64.U64{100, 0}, Con{op_seen(), Nil{}}}

def state_after_arrival() -> D.DiscoverySourceState:
  D.DiscoverySourceState{src_default(), U64.U64{5, 0}, U64.U64{101, 0}, Con{op_seen(), Nil{}}}

def state_empty_zero() -> D.DiscoverySourceState:
  D.DiscoverySourceState{src_default(), U64.U64{1, 0}, U64.U64{0, 0}, Nil{}}

def event_default(+source: +List<U32>, +generation: U64.U64, +cursor: U64.U64, +outpoint: +List<U32>) -> D.DeliveredEvent:
  D.DeliveredEvent{source, generation, cursor, outpoint, U64.U64{1, 0}}

def port_str(+p: D.ReceiveDiscoveryPortAvailability) -> String:
  match p:
    case D.ReceiveDiscoveryUnavailable{}:
      "unavailable"
    case D.ReceiveDiscoveryAvailable{}:
      "available"

def decision_str(+d: D.DeliveryDecision) -> String:
  match d:
    case D.Accept{_}:
      "accept"
    case D.SkipDuplicate{}:
      "skip-duplicate"
    case D.RejectEvent{reason}:
      D.decision_reason_str(reason)

def decide_str(+event: D.DeliveredEvent, +state: D.DiscoverySourceState) -> String:
  decision_str(D.decide_delivery(event, state))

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
    case "event-accept-fresh":
      decide_str(event_default(src_default(), U64.U64{5, 0}, U64.U64{100, 0}, op_fresh()), state_default())
    case "event-duplicate-at-frontier":
      decide_str(event_default(src_default(), U64.U64{5, 0}, U64.U64{100, 0}, op_seen()), state_default())
    case "event-behind-cursor":
      decide_str(event_default(src_default(), U64.U64{5, 0}, U64.U64{50, 0}, op_fresh()), state_default())
    case "event-old-generation":
      decide_str(event_default(src_default(), U64.U64{3, 0}, U64.U64{100, 0}, op_fresh()), state_default())
    case "event-unknown-generation":
      decide_str(event_default(src_default(), U64.U64{6, 0}, U64.U64{100, 0}, op_fresh()), state_default())
    case "event-source-mismatch":
      decide_str(event_default(src_other(), U64.U64{5, 0}, U64.U64{100, 0}, op_fresh()), state_default())
    case "event-same-generation-advance":
      decide_str(event_default(src_default(), U64.U64{5, 0}, U64.U64{200, 0}, op_fresh2()), state_default())
    case "resume-after-crash-replay":
      decide_str(event_default(src_default(), U64.U64{5, 0}, U64.U64{100, 0}, op_seen()), state_after_arrival())
    case "resume-frontier-duplicate":
      decide_str(event_default(src_default(), U64.U64{5, 0}, U64.U64{100, 0}, op_seen()), state_default())
    case "event-next-index-zero":
      decide_str(event_default(src_default(), U64.U64{1, 0}, U64.U64{0, 0}, op_fresh()), state_empty_zero())
    case "event-gap-allowed":
      decide_str(event_default(src_default(), U64.U64{5, 0}, U64.U64{150, 0}, op_fresh()), state_default())
    case "port-scan-unavailable":
      port_str(D.scan_availability())
    case "port-internalize-unavailable":
      port_str(D.internalize_availability())
    case "port-persistence-unavailable":
      port_str(D.persistence_availability())
    case "port-clock-unavailable":
      port_str(D.clock_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: receive_discovery_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: receive_discovery_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
