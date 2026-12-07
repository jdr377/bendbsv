import Base
import ./common.bend as Common

# ==============================================================================
# Wallet permission prompt liveness (BRC-219) and failure presentation
# (BRC-326) contracts (bsv-plan-cat-prompt-errors)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/wallet/0219.md   BRC-219 (Wallet Permission Prompt Liveness Contract)
#   ReferenceRepos/BRCs/wallet/0326.md   BRC-326 (Wallet Failure Presentation)
#   ReferenceRepos/BRCs/wallet/0100.md   BRC-100 ({status, code, description} envelope)
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletError.ts
#
# WHAT THIS MODULE IS
#   A pure state/transition model over CALLER-SUPPLIED events plus a
#   validation boundary for the BRC-326 failure envelope. Nothing here reads
#   a clock, a UI, or a transport — elapsed time and prompt visibility are
#   caller-supplied events, exactly the inputs BRC-219 reasons about.
#
#   BRC-219 PROMPT LIVENESS (§Core Contract, §Mobile Continuity,
#   §Disconnections):
#     * A permission-required request, once accepted, is pending until the
#       user grants or denies it. `TimeElapsed` NEVER resolves a prompt that
#       is active and visible: `PendingPrompt --TimeElapsed--> PendingPrompt`.
#     * Before the prompt is up, `PendingUnprompted` persists across
#       TimeElapsed too; the wallet owes the user a visible prompt or an
#       immediate error, and this model never fabricates either.
#     * The terminal cases are DISTINCT:
#         Granted{}        user decided yes; not a failure
#         Denied{}         user refused; completes with permission-denied
#         Blocked{}        a standing rule refused before asking; policy-blocked
#         Cannot{}         the wallet cannot present a prompt at all;
#                          unavailable (fault wallet)
#         Disconnected{}   the channel was destroyed; unreachable (fault network)
#         PromptLostPhase{}           the prompt was lost while pending (a wallet defect
#                          per BRC-219 §Wallet Developer Requirements);
#                          unavailable (fault wallet, retry check-first:
#                          the outcome is unknown)
#     * The mobile-continuity restore path: `PendingPrompt --PromptRestored-->
#       PendingPrompt` (equivalent prompt restored). `PromptLost` is the
#       distinct defect outcome.
#     * Out-of-order events (e.g. `UserGranted` with no pending prompt) are
#       rejected as `BadEvent{}`; they are never silently absorbed.
#
#   BRC-326 FAILURE PRESENTATION (§3 Envelope, §4 Classes, §7 Extension):
#     * `status` MUST be exactly "error"; `code` MUST be present, 1..128
#       UTF-8 bytes (a conservative local bound; see AMBIGUITY A1);
#       `description` is optional (BRC-326 §5.3 permits omitting it; see
#       AMBIGUITY A2).
#     * `class` is one of the closed eight, or an extension at the reserved
#       dispatch point (`p ` + nonempty space-free scheme id).
#     * `fault` is one of user | application | wallet | counterparty |
#       network | none. `retry` is safe | unsafe | check-first.
#     * Per-class (fault, retry) rules are enforced exactly as the normative
#       table + subsections state (§4):
#         insufficient-funds : none               check-first
#         locked             : none               safe
#         permission-denied  : user               unsafe
#         policy-blocked     : none               unsafe
#         unreachable        : network | none     safe
#         invalid-request    : application        unsafe
#         uncertain-delivery : none               check-first
#         unavailable        : wallet | counterparty  any (remedy is the
#                              wallet's to choose; class alone says nothing)
#       counterparty is legal ONLY on unavailable (§4.8); user only on
#       permission-denied; application only on invalid-request; network only
#       on unreachable; wallet only on unavailable.
#     * An application that receives no class MUST treat the failure as
#       `unavailable` with `retry: check-first` and MUST NOT infer a class by
#       matching on `code` or the text of `description` (§6.4, §6.6). The
#       `fallback_for_missing_class` constant models exactly that outcome.
#
# WHAT THIS MODULE IS NOT
#   * No clock, no timer thread, no UI, no transport, no policy store. The
#     wall clock is the caller's (`TimeElapsed`); the prompt surface is the
#     host's (`PromptPresented`/`PromptRestored`/`PromptLost`).
#   * No localization, no presentation composition, no focus/ARIA/live-region
#     decisions — those are the application's (BRC-326 §6).
#   * No sentence-counting or prose analysis of `description` (uncheckable
#     here); only the envelope's checkable rules are enforced.
#   * Parsing signed bytes never proves authentication; nothing here judges
#     whether a failure claim is true (BRC-326 §What It Buys).
#   * The reserved-dispatch-point extension classes are carried, never
#     interpreted (§7.2); an unknown extension is the APPLICATION's signal to
#     treat the failure as `unavailable` (§6.4/§7.3), which is what
#     `fallback_for_missing_class` returns.
# ==============================================================================

# ==============================================================================
# BRC-219 prompt lifecycle
# ==============================================================================

type PromptPhase is Data:
  Idle{}               # no pending request
  PendingUnprompted{}  # accepted, prompt owed to the user, not yet visible
  PendingPrompt{}      # prompt visible and active; request pending on the user
  Granted{}            # terminal: user granted
  Denied{}             # terminal: user denied -> permission-denied
  Blocked{}            # terminal: standing rule refused before asking -> policy-blocked
  Cannot{}             # terminal: the wallet cannot present a prompt -> unavailable
  Disconnected{}       # terminal: channel destroyed -> unreachable
  PromptLostPhase{}               # terminal: prompt lost while pending (wallet defect) -> unavailable/check-first

type PromptEvent is Data:
  RequestAccepted{}
  PromptPresented{}
  PromptRestored{}
  UserGranted{}
  UserDenied{}
  TimeElapsed{}
  DisconnectedEvent{}
  CannotPrompt{}
  PolicyDenied{}
  PromptLost{}

type PromptError is Data:
  BadEvent{}           # the event is not legal in this phase
  MissingDependency{}

# Required transition table. Total on the product (every phase x event has an
# answer); illegal combinations are rejected as BadEvent{}, never absorbed.
def transition.idle(+event: PromptEvent) -> Result<&2, &2, PromptError, PromptPhase>:
  match event:
    case RequestAccepted{}:
      Done{PendingUnprompted{}}
    case CannotPrompt{}:
      Done{Cannot{}}
    case PolicyDenied{}:
      Done{Blocked{}}
    case TimeElapsed{}:
      Done{Idle{}}
    case PromptLost{}:
      Fail{BadEvent{}}
    case _:
      Fail{BadEvent{}}

def transition.pending_unprompted(+event: PromptEvent) -> Result<&2, &2, PromptError, PromptPhase>:
  match event:
    case PromptPresented{}:
      Done{PendingPrompt{}}
    case PromptRestored{}:
      Fail{BadEvent{}}
    case CannotPrompt{}:
      Done{Cannot{}}
    case PolicyDenied{}:
      Done{Blocked{}}
    case TimeElapsed{}:
      Done{PendingUnprompted{}}
    case PromptLost{}:
      Done{PromptLostPhase{}}
    case DisconnectedEvent{}:
      Done{Disconnected{}}
    case RequestAccepted{}:
      Fail{BadEvent{}}
    case UserGranted{}:
      Fail{BadEvent{}}
    case UserDenied{}:
      Fail{BadEvent{}}

def transition.pending_prompt(+event: PromptEvent) -> Result<&2, &2, PromptError, PromptPhase>:
  match event:
    case PromptRestored{}:
      Done{PendingPrompt{}}
    case UserGranted{}:
      Done{Granted{}}
    case UserDenied{}:
      Done{Denied{}}
    case TimeElapsed{}:
      # BRC-219 §Core Contract: connected + permission request still active
      # => the request may remain pending as long as the user has not decided.
      Done{PendingPrompt{}}
    case PromptLost{}:
      Done{PromptLostPhase{}}
    case DisconnectedEvent{}:
      Done{Disconnected{}}
    case RequestAccepted{}:
      Fail{BadEvent{}}
    case PromptPresented{}:
      Fail{BadEvent{}}
    case CannotPrompt{}:
      Fail{BadEvent{}}
    case PolicyDenied{}:
      Fail{BadEvent{}}

def transition.terminal(+phase: PromptPhase, +event: PromptEvent) -> Result<&2, &2, PromptError, PromptPhase>:
  # Terminal phases absorb nothing: a further event against a closed lifecycle
  # is an out-of-order event, never a silent resurrection.
  match event:
    case TimeElapsed{}:
      Done{phase}
    case _:
      Fail{BadEvent{}}

def transition.go(+phase: PromptPhase, +event: PromptEvent) -> Result<&2, &2, PromptError, PromptPhase>:
  match phase:
    case Idle{}:
      transition.idle(event)
    case PendingUnprompted{}:
      transition.pending_unprompted(event)
    case PendingPrompt{}:
      transition.pending_prompt(event)
    case Granted{}:
      transition.terminal(phase, event)
    case Denied{}:
      transition.terminal(phase, event)
    case Blocked{}:
      transition.terminal(phase, event)
    case Cannot{}:
      transition.terminal(phase, event)
    case Disconnected{}:
      transition.terminal(phase, event)
    case PromptLostPhase{}:
      transition.terminal(phase, event)

def transition(+phase: PromptPhase, +event: PromptEvent) -> Result<&2, &2, PromptError, PromptPhase>:
  transition.go(phase, event)

# ==============================================================================
# Terminal outcome classification (distinct terminal cases)
# ==============================================================================

type FailureClass is Data:
  InsufficientFunds{}
  Locked{}
  PermissionDenied{}
  PolicyBlocked{}
  Unreachable{}
  InvalidRequest{}
  UncertainDelivery{}
  Unavailable{}
  Extension{raw: +List<U32>}     # reserved dispatch point, "p " + space-free scheme id (BRC-326 §7.2)

type FaultParty is Data:
  User{}
  Application{}
  Wallet{}
  Counterparty{}
  Network{}
  NoneFault{}

type RetrySafety is Data:
  Safe{}
  Unsafe{}
  CheckFirst{}

type TerminalOutcome is Data:
  TerminalOutcome{class: FailureClass, fault: FaultParty, retry: RetrySafety}

def terminal_failure.go(+phase: PromptPhase) -> Maybe<&2, TerminalOutcome>:
  match phase:
    case Denied{}:
      Some{TerminalOutcome{PermissionDenied{}, User{}, Unsafe{}}}
    case Blocked{}:
      Some{TerminalOutcome{PolicyBlocked{}, NoneFault{}, Unsafe{}}}
    case Cannot{}:
      Some{TerminalOutcome{Unavailable{}, Wallet{}, Safe{}}}
    case Disconnected{}:
      Some{TerminalOutcome{Unreachable{}, Network{}, Safe{}}}
    case PromptLostPhase{}:
      Some{TerminalOutcome{Unavailable{}, Wallet{}, CheckFirst{}}}
    case Granted{}:
      None{}
    case Idle{}:
      None{}
    case PendingUnprompted{}:
      None{}
    case PendingPrompt{}:
      None{}

def terminal_failure(+phase: PromptPhase) -> Maybe<&2, TerminalOutcome>:
  terminal_failure.go(phase)

# ==============================================================================
# BRC-326 failure envelope validation
# ==============================================================================

type PromptError2 is Data:
  BadStatus{}
  BadCode{}
  BadDescription{}
  BadClass{}
  BadFault{}
  BadRetry{}
  ClassFaultMismatch{}        # fault not allowed for the class (§4 normative table)
  ClassRetryMismatch{}        # retry not allowed for the class (§4 normative table)
  ExtensionBad{}              # extension class malformed (reserved dispatch point rules, §7.2)

type WalletFailure is Data:
  WalletFailure{status: +List<U32>, code: +List<U32>, description: Maybe<&2, +List<U32>>, class: FailureClass, fault: FaultParty, retry: RetrySafety}

def list_len(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), n)

def nbool(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def scheme_content(+raw: +List<U32>, +seen_nonspace: Bool, +stopped: Bool) -> Bool:
  # scans the scheme; `stopped` latches at the first space (the remainder is
  # the scheme's own to define and is not inspected here).
  match raw:
    case Nil{}:
      seen_nonspace
    case +b <> t:
      scheme_content(t, seen_nonspace || (nbool(U32.is_eq(b, 32)) && nbool(stopped)), stopped || U32.is_eq(b, 32))

def extension_valid(+raw: +List<U32>) -> Bool:
  # BRC-326 §7.2: the value `p ` followed by a space-free scheme identifier
  # (the remainder after the scheme is the scheme's own to define).
  match raw:
    case +p <> +rest:
      match rest:
        case +s <> +scheme:
          U32.is_eq(p, 112) && U32.is_eq(s, 32) && Common.bytes_ok(scheme) && scheme_content(scheme, False{}, False{})
        case Nil{}:
          False{}
    case Nil{}:
      False{}

def class_valid.ext(+ok: Bool, +c: FailureClass) -> Result<&2, &2, PromptError2, FailureClass>:
  match ok:
    case True{}:
      Done{c}
    case False{}:
      Fail{ExtensionBad{}}

def class_valid.go(+c: FailureClass) -> Result<&2, &2, PromptError2, FailureClass>:
  match c:
    case Extension{raw}:
      class_valid.ext(extension_valid(raw), c)
    case InsufficientFunds{}:
      Done{c}
    case Locked{}:
      Done{c}
    case PermissionDenied{}:
      Done{c}
    case PolicyBlocked{}:
      Done{c}
    case Unreachable{}:
      Done{c}
    case InvalidRequest{}:
      Done{c}
    case UncertainDelivery{}:
      Done{c}
    case Unavailable{}:
      Done{c}

def class_valid(+c: FailureClass) -> Result<&2, &2, PromptError2, FailureClass>:
  class_valid.go(c)

def is_user(+f: FaultParty) -> Bool:
  match f:
    case User{}:
      True{}
    case _:
      False{}

def is_application(+f: FaultParty) -> Bool:
  match f:
    case Application{}:
      True{}
    case _:
      False{}

def is_wallet(+f: FaultParty) -> Bool:
  match f:
    case Wallet{}:
      True{}
    case _:
      False{}

def is_counterparty(+f: FaultParty) -> Bool:
  match f:
    case Counterparty{}:
      True{}
    case _:
      False{}

def is_network(+f: FaultParty) -> Bool:
  match f:
    case Network{}:
      True{}
    case _:
      False{}

def is_none_fault(+f: FaultParty) -> Bool:
  match f:
    case NoneFault{}:
      True{}
    case _:
      False{}

def is_safe(+r: RetrySafety) -> Bool:
  match r:
    case Safe{}:
      True{}
    case _:
      False{}

def is_unsafe(+r: RetrySafety) -> Bool:
  match r:
    case Unsafe{}:
      True{}
    case _:
      False{}

def is_check_first(+r: RetrySafety) -> Bool:
  match r:
    case CheckFirst{}:
      True{}
    case _:
      False{}


def fault_allowed(+c: FailureClass, +f: FaultParty) -> Bool:
  match c:
    case InsufficientFunds{}:
      is_none_fault(f)
    case Locked{}:
      is_none_fault(f)
    case PermissionDenied{}:
      is_user(f)
    case PolicyBlocked{}:
      is_none_fault(f)
    case Unreachable{}:
      is_network(f) || is_none_fault(f)
    case InvalidRequest{}:
      is_application(f)
    case UncertainDelivery{}:
      is_none_fault(f)
    case Unavailable{}:
      is_wallet(f) || is_counterparty(f)
    case Extension{_}:
      True{}

def retry_allowed(+c: FailureClass, +r: RetrySafety) -> Bool:
  match c:
    case InsufficientFunds{}:
      is_check_first(r)
    case Locked{}:
      is_safe(r)
    case PermissionDenied{}:
      is_unsafe(r)
    case PolicyBlocked{}:
      is_unsafe(r)
    case Unreachable{}:
      is_safe(r)
    case InvalidRequest{}:
      is_unsafe(r)
    case UncertainDelivery{}:
      is_check_first(r)
    case Unavailable{}:
      True{}
    case Extension{_}:
      True{}

def s_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      s_eq.go(xt, yt, eq && U32.is_eq(x, y))

def s_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  s_eq.go(a, b, True{})


def is_error_status(+s: +List<U32>) -> Bool:
  exactly(5n, s) && s_eq(s, [101, 114, 114, 111, 114])

def code_ok(+c: +List<U32>) -> Bool:
  Nat.is_le(1n, list_len(c)) && Nat.is_le(list_len(c), 128n)

def status_gate.go(+ok: Bool) -> Result<&2, &2, PromptError2, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadStatus{}}

def code_gate.go(+ok: Bool) -> Result<&2, &2, PromptError2, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadCode{}}

def class_gate.go(+c: Result<&2, &2, PromptError2, FailureClass>) -> Result<&2, &2, PromptError2, FailureClass>:
  match c:
    case Done{v}:
      Done{v}
    case Fail{e}:
      Fail{e}

def class_fault_gate.go(+ok: Bool) -> Result<&2, &2, PromptError2, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{ClassFaultMismatch{}}

def class_retry_gate.go(+ok: Bool) -> Result<&2, &2, PromptError2, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{ClassRetryMismatch{}}

def failure.combine(+st: Result<&2, &2, PromptError2, Unit>, +cd: Result<&2, &2, PromptError2, Unit>, +cl: Result<&2, &2, PromptError2, FailureClass>, +fm: Result<&2, &2, PromptError2, Unit>, +rm: Result<&2, &2, PromptError2, Unit>) -> Result<&2, &2, PromptError2, Unit>:
  match st:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match cd:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match cl:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match fm:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  match rm:
                    case Fail{e}:
                      Fail{e}
                    case Done{_}:
                      Done{Unit{}}

def failure_ok.go(+combined: Result<&2, &2, PromptError2, Unit>, +f: WalletFailure) -> Result<&2, &2, PromptError2, WalletFailure>:
  match combined:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{f}

def description_bytes_ok(+description: Maybe<&2, +List<U32>>) -> Bool:
  match description:
    case None{}:
      True{}
    case Some{bytes}:
      Common.bytes_ok(bytes)

def failure_ok.description(checked: Bool, +f: WalletFailure) -> Result<&2, &2, PromptError2, WalletFailure>:
  match checked:
    case False{}:
      Fail{BadDescription{}}
    case True{}:
      match f:
        case WalletFailure{status, code, _, class, fault, retry}:
          failure_ok.go(failure.combine(
            status_gate.go(is_error_status(status)),
            code_gate.go(code_ok(code)),
            class_gate.go(class_valid(class)),
            class_fault_gate.go(fault_allowed(class, fault)),
            class_retry_gate.go(retry_allowed(class, retry))), f)

def failure_ok(+f: WalletFailure) -> Result<&2, &2, PromptError2, WalletFailure>:
  match f:
    case WalletFailure{status, code, description, class, fault, retry}:
      failure_ok.description(description_bytes_ok(description), f)

# BRC-326 §6.4/§6.6: no class supplied -> the failure is treated as
# `unavailable` with `retry: check-first`, and no class is ever inferred by
# matching on `code` or the prose of `description`.
def fallback_for_missing_class() -> TerminalOutcome:
  TerminalOutcome{Unavailable{}, Wallet{}, CheckFirst{}}

# The denial path completes the original request with permission-denied —
# never a re-ask, never an automatic retry (§4.3).
def denial_outcome() -> TerminalOutcome:
  TerminalOutcome{PermissionDenied{}, User{}, Unsafe{}}

# ==============================================================================
# Explicit ports with typed unavailable results
# ==============================================================================

type PromptPort is Data:
  PortAvailable{}
  PortUnavailable{}

def prompt_surface_availability() -> PromptPort:
  PortUnavailable{}

def clock_availability() -> PromptPort:
  PortUnavailable{}

def transport_availability() -> PromptPort:
  PortUnavailable{}

def needed_ui_result() -> Result<&2, &2, PromptError, Unit>:
  Fail{MissingDependency{}}
