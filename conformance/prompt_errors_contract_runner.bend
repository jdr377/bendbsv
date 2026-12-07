import Base
import ../pkgs/protocols/prompt_errors.bend as PE

# Contract-boundary runner for the prompt/error suites
# (bsv-plan-cat-prompt-errors).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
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

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def step(+r: Result<&2, &2, PE.PromptError, PE.PromptPhase>, +e: PE.PromptEvent) -> Result<&2, &2, PE.PromptError, PE.PromptPhase>:
  match r:
    case Done{p}:
      PE.transition(p, e)
    case Fail{x}:
      Fail{x}

def chain.grant_flow() -> Result<&2, &2, PE.PromptError, PE.PromptPhase>:
  step(step(step(step(step(PE.transition(PE.Idle{}, PE.RequestAccepted{}), PE.PromptPresented{}), PE.TimeElapsed{}), PE.TimeElapsed{}), PE.TimeElapsed{}), PE.UserGranted{})

def chain.elapsed_thrice() -> Result<&2, &2, PE.PromptError, PE.PromptPhase>:
  step(step(step(PE.transition(PE.PendingPrompt{}, PE.TimeElapsed{}), PE.TimeElapsed{}), PE.TimeElapsed{}), PE.TimeElapsed{})

def phase_str(+p: PE.PromptPhase) -> String:
  match p:
    case PE.Idle{}:
      "Idle"
    case PE.PendingUnprompted{}:
      "PendingUnprompted"
    case PE.PendingPrompt{}:
      "PendingPrompt"
    case PE.Granted{}:
      "Granted"
    case PE.Denied{}:
      "Denied"
    case PE.Blocked{}:
      "Blocked"
    case PE.Cannot{}:
      "Cannot"
    case PE.Disconnected{}:
      "Disconnected"
    case PE.PromptLostPhase{}:
      "PromptLostPhase"

def class_str(+c: PE.FailureClass) -> String:
  match c:
    case PE.InsufficientFunds{}:
      "InsufficientFunds"
    case PE.Locked{}:
      "Locked"
    case PE.PermissionDenied{}:
      "PermissionDenied"
    case PE.PolicyBlocked{}:
      "PolicyBlocked"
    case PE.Unreachable{}:
      "Unreachable"
    case PE.InvalidRequest{}:
      "InvalidRequest"
    case PE.UncertainDelivery{}:
      "UncertainDelivery"
    case PE.Unavailable{}:
      "Unavailable"
    case PE.Extension{_}:
      "Extension"

def fault_str(+f: PE.FaultParty) -> String:
  match f:
    case PE.User{}:
      "User"
    case PE.Application{}:
      "Application"
    case PE.Wallet{}:
      "Wallet"
    case PE.Counterparty{}:
      "Counterparty"
    case PE.Network{}:
      "Network"
    case PE.NoneFault{}:
      "NoneFault"

def retry_str(+r: PE.RetrySafety) -> String:
  match r:
    case PE.Safe{}:
      "Safe"
    case PE.Unsafe{}:
      "Unsafe"
    case PE.CheckFirst{}:
      "CheckFirst"

def comma() -> String:
  SCon{Chr{44}, SNil{}}

def outcome_str(+o: PE.TerminalOutcome) -> String:
  match o:
    case PE.TerminalOutcome{class, fault, retry}:
      class_str(class) ++ comma() ++ fault_str(fault) ++ comma() ++ retry_str(retry)

def run_phase(r: Result<&2, &2, PE.PromptError, PE.PromptPhase>) -> String:
  match r:
    case Done{p}:
      phase_str(p)
    case Fail{_}:
      "BadEvent"

def run_outcome.go(+t: Maybe<&2, PE.TerminalOutcome>) -> String:
  match t:
    case None{}:
      "None"
    case Some{o}:
      outcome_str(o)

def run_outcome(+phase: PE.PromptPhase) -> String:
  run_outcome.go(PE.terminal_failure(phase))

def terminal_arg(+cap: String) -> PE.PromptPhase:
  match cap:
    case "pe-denied-terminal":
      PE.Denied{}
    case "pe-policy-blocked-terminal":
      PE.Blocked{}
    case "pe-cannot-prompt-terminal":
      PE.Cannot{}
    case "pe-disconnected-terminal":
      PE.Disconnected{}
    case "pe-lost-prompt-defect":
      PE.PromptLostPhase{}
    case _:
      PE.Granted{}

def result_tag(e: PE.PromptError2) -> String:
  match e:
    case PE.BadStatus{}:
      "BadStatus"
    case PE.BadCode{}:
      "BadCode"
    case PE.BadClass{}:
      "BadClass"
    case PE.BadFault{}:
      "BadFault"
    case PE.BadRetry{}:
      "BadRetry"
    case PE.ClassFaultMismatch{}:
      "ClassFaultMismatch"
    case PE.ClassRetryMismatch{}:
      "ClassRetryMismatch"
    case PE.ExtensionBad{}:
      "ExtensionBad"
    case PE.BadDescription{}:
      "BadDescription"

def port_go(p: PE.PromptPort) -> String:
  match p:
    case PE.PortUnavailable{}:
      "PortUnavailable"
    case PE.PortAvailable{}:
      "PortAvailable"

def run_failure(r: Result<&2, &2, PE.PromptError2, PE.WalletFailure>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def status_error() -> +List<U32>:
  [101, 114, 114, 111, 114]

def status_ok() -> +List<U32>:
  [111, 107]

def code_permission_denied() -> +List<U32>:
  [69, 82, 82, 95, 80, 69, 82, 77, 73, 83, 83, 73, 79, 78, 95, 68, 69, 78, 73, 69, 68]

def code_129() -> +List<U32>:
  [65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65]

def code_empty() -> +List<U32>:
  Nil{}

def extension_raw() -> +List<U32>:
  [112, 32, 100, 101, 109, 111, 32, 120]

def extension_no_scheme() -> +List<U32>:
  [112, 32]

def extension_no_prefix() -> +List<U32>:
  [108, 101, 103, 97, 99, 121]

def outcome_fallback_str() -> String:
  outcome_str(PE.fallback_for_missing_class())

def outcome_denial_str() -> String:
  outcome_str(PE.denial_outcome())

def failure_ok_prompt() -> PE.WalletFailure:
  PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.PermissionDenied{}, PE.User{}, PE.Unsafe{}}

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "pe-prompt-grant-flow-ok":
      run_phase(chain.grant_flow())
    case "pe-elapsed-time-prompt-pending":
      run_phase(chain.elapsed_thrice())
    case "pe-pending-unprompted-time-stays":
      run_phase(step(PE.transition(PE.PendingUnprompted{}, PE.TimeElapsed{}), PE.TimeElapsed{}))
    case "pe-policy-blocked-before-prompt":
      run_phase(PE.transition(PE.Idle{}, PE.PolicyDenied{}))
    case "pe-prompt-restored-continuity":
      run_phase(PE.transition(PE.PendingPrompt{}, PE.PromptRestored{}))
    case "pe-out-of-order-grant":
      run_phase(PE.transition(PE.Idle{}, PE.UserGranted{}))
    case "pe-terminal-absorbs-time":
      run_phase(PE.transition(PE.Granted{}, PE.TimeElapsed{}))
    case "pe-denied-terminal":
      run_outcome(terminal_arg(cap))
    case "pe-policy-blocked-terminal":
      run_outcome(terminal_arg(cap))
    case "pe-cannot-prompt-terminal":
      run_outcome(terminal_arg(cap))
    case "pe-disconnected-terminal":
      run_outcome(terminal_arg(cap))
    case "pe-lost-prompt-defect":
      run_outcome(terminal_arg(cap))
    case "pe-granted-not-failure":
      run_outcome(PE.Granted{})
    case "pe-fallback-unavailable-checkfirst":
      outcome_fallback_str()
    case "pe-denial-outcome-ok":
      outcome_denial_str()
    case "pe-failure-ok":
      run_failure(PE.failure_ok(failure_ok_prompt()))
    case "pe-failure-status-not-error":
      run_failure(PE.failure_ok(PE.WalletFailure{status_ok(), code_permission_denied(), None{}, PE.PermissionDenied{}, PE.User{}, PE.Unsafe{}}))
    case "pe-failure-code-too-long":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_129(), None{}, PE.PermissionDenied{}, PE.User{}, PE.Unsafe{}}))
    case "pe-failure-empty-code":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_empty(), None{}, PE.PermissionDenied{}, PE.User{}, PE.Unsafe{}}))
    case "pe-failure-extension-malformed":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Extension{extension_no_prefix()}, PE.Wallet{}, PE.Safe{}}))
    case "pe-failure-extension-missing-scheme":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Extension{extension_no_scheme()}, PE.Wallet{}, PE.Safe{}}))
    case "pe-failure-extension-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Extension{extension_raw()}, PE.Wallet{}, PE.Safe{}}))
    case "pe-failure-unavailable-user":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Unavailable{}, PE.User{}, PE.Safe{}}))
    case "pe-failure-unavailable-counterparty-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Unavailable{}, PE.Counterparty{}, PE.Safe{}}))
    case "pe-failure-unavailable-wallet-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Unavailable{}, PE.Wallet{}, PE.CheckFirst{}}))
    case "pe-failure-permission-denied-wrong-fault":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.PermissionDenied{}, PE.NoneFault{}, PE.Unsafe{}}))
    case "pe-failure-permission-denied-wrong-retry":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.PermissionDenied{}, PE.User{}, PE.CheckFirst{}}))
    case "pe-failure-insufficient-funds-wrong-fault":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.InsufficientFunds{}, PE.Wallet{}, PE.CheckFirst{}}))
    case "pe-failure-uncertain-delivery-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.UncertainDelivery{}, PE.NoneFault{}, PE.CheckFirst{}}))
    case "pe-failure-uncertain-delivery-retry-unsafe":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.UncertainDelivery{}, PE.NoneFault{}, PE.Unsafe{}}))
    case "pe-failure-invalid-request-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.InvalidRequest{}, PE.Application{}, PE.Unsafe{}}))
    case "pe-failure-policy-blocked-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.PolicyBlocked{}, PE.NoneFault{}, PE.Unsafe{}}))
    case "pe-failure-locked-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Locked{}, PE.NoneFault{}, PE.Safe{}}))
    case "pe-failure-locked-wrong-retry":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Locked{}, PE.NoneFault{}, PE.Unsafe{}}))
    case "pe-failure-unreachable-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Unreachable{}, PE.Network{}, PE.Safe{}}))
    case "pe-failure-unreachable-wrong-retry":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Unreachable{}, PE.Network{}, PE.Unsafe{}}))
    case "pe-failure-counterparty-on-other-class":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.InsufficientFunds{}, PE.Counterparty{}, PE.CheckFirst{}}))
    case "pe-failure-unreachable-none-fault-ok":
      run_failure(PE.failure_ok(PE.WalletFailure{status_error(), code_permission_denied(), None{}, PE.Unreachable{}, PE.NoneFault{}, PE.Safe{}}))
    case "pe-port-ui-unavailable":
      port_go(PE.prompt_surface_availability())
    case "pe-clock-port-unavailable":
      port_go(PE.clock_availability())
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
                  expect_value(id, pick_verdicts(cap), value)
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
      IO.bind(Unit, Unit, IO.print("usage: prompt_errors_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: prompt_errors_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
