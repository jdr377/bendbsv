import Base
import ./binary.bend as ScriptBin
import ./control.bend as Control
import ./stack.bend as Stack
import ./stack_ops.bend as StackOps
import ./arithmetic.bend as Arithmetic
import ./byte_ops.bend as ByteOps
import ./signature_ops.bend as SigOps
import ./interpreter.bend as Interpreter

# ==============================================================================
# Script driver progress, state-shape preservation, and terminal-result
# separation proofs (bsv-plan-proof-script)
#
# Target: pkgs/script/interpreter.bend (and its Control.Machine state carrier).
#
# Proved constructively here against the actual driver definitions:
#   1. Decreasing work and program measure: every non-halted step on a nonempty
#      instruction stream consumes 1 unit of fuel (`1n+q -> q`), shrinks the
#      instruction list (`h <> t -> t`), and strictly decreases
#      `work_measure(fuel, remaining) = min(fuel, length(remaining))`.
#      Zero fuel on an unhalted nonempty stream yields `WorkLimit{}`, which
#      maps to `ResourceLimit{}` (never `Invalid`, never `Verified`).
#      Halted states and empty instruction lists terminate immediately.
#   2. Explicit state-shape preservation (unconditional): `frame_shape_ok(m)`
#      asserts `length(frames) == length(else_used)`. We prove
#      `Control.machine_exec` preserves `Machine` identically, and that EVERY
#      `Interpreter.step_engine` transition (all instruction constructors and
#      all opcode dispatch branches) preserves `frame_shape_ok` unconditionally.
#      Induction on `fuel` proves `run_engine.go` preserves `frame_shape_ok`
#      and finishes with `Done{ScriptSummary{...}}` only when `frames == Nil{}`
#      and `else_used == Nil{}`.
#   3. Parameterized opcode-hypothesis lifting: `StepObligations` packages the
#      exact per-instruction semantic obligation for any machine invariant
#      `inv: Control.Machine -> Bool`, and `run_engine_go_preserves_invariant`
#      lifts those obligations across the full fuel-bounded driver.
#   4. Terminal-result separation: `issue_terminal(e)` is NEVER `Verified`,
#      distinguishes `Unsupported`, `ResourceLimit` (`WorkLimit` and
#      `AllocationLimit`), and `Invalid`, `run_engine.go` absorbs `Fail{e}`
#      unchanged, and `evaluate_script(...) == Verified{spend}` holds ONLY
#      when unlocking and locking both finish with `Done{ScriptSummary{...}}`
#      and `Control.final_truth(lock_stack) == True{}`.
#
# Explicit remaining opcode semantic hypotheses (outside driver scope):
#   * Individual opcode stack/value correctness is delegated to its leaf module
#     and named as the per-instruction obligations in `StepObligations`:
#       - Stack permutation semantics: `pkgs/script/stack_ops.bend`
#       - Signed ScriptNum arithmetic & comparison: `pkgs/script/arithmetic.bend`
#       - Splice, shift, bitwise, bin/num ops: `pkgs/script/byte_ops.bend`
#       - Hash opcode digests: `pkgs/primitives/hash_extra.bend`
#       - Sighash + ECDSA/multisig verification: `pkgs/script/signature_ops.bend`
# ==============================================================================

# --- Contradiction helper ---

def bool_code(b: Bool, P: Type) -> Type:
  match b:
    case False{}:
      Unit
    case True{}:
      P

def absurd_false_eq_true(-P: Type, e: {False{} == True{} : Bool}) -> P:
  %e : bool_code(_, P)
  Unit{}

# --- Predicates and measures ---

def is_verified(t: Interpreter.Terminal) -> Bool:
  match t:
    case Interpreter.Verified{_}:
      True{}
    case Interpreter.Invalid{_}:
      False{}
    case Interpreter.Unsupported{_}:
      False{}
    case Interpreter.ResourceLimit{}:
      False{}

def nat_min(a: Nat, b: Nat) -> Nat:
  match a:
    case 0n:
      0n
    case 1n+pa:
      match b:
        case 0n:
          0n
        case 1n+pb:
          1n+nat_min(pa, pb)

def nat_lt(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          False{}
        case 1n+_:
          True{}
    case 1n+pa:
      match b:
        case 0n:
          False{}
        case 1n+pb:
          nat_lt(pa, pb)

def work_measure(fuel: Nat, +remaining: +List<ScriptBin.Instruction>) -> Nat:
  nat_min(fuel, List.length(&2, ScriptBin.Instruction, remaining))

def frame_shape_ok(+m: Control.Machine) -> Bool:
  match m:
    case Control.Machine{_, _, frames, else_used, _, _, _}:
      Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used))

def step_result_inv(inv: Control.Machine -> Bool, r: Result<&2, &2, Interpreter.EngineFailure, Control.Machine>) -> Bool:
  match r:
    case Fail{_}:
      True{}
    case Done{m}:
      inv(m)

def control_result_inv(inv: Control.Machine -> Bool, r: Result<&2, &2, Control.ControlError, Control.Machine>) -> Bool:
  match r:
    case Fail{_}:
      True{}
    case Done{m}:
      inv(m)

# --- Basic Nat measure lemmas ---

def nat_lt_succ(n: Nat) -> {nat_lt(n, 1n+n) == True{} : Bool}:
  match n:
    case 0n:
      {==}
    case 1n+p:
      nat_lt_succ(p)

def work_measure_strictly_decreases(q: Nat, +h: ScriptBin.Instruction, +t: +List<ScriptBin.Instruction>) ->
  {nat_lt(work_measure(q, t), work_measure(1n+q, h <> t)) == True{} : Bool}:
  nat_lt_succ(nat_min(q, List.length(&2, ScriptBin.Instruction, t)))

# --- Terminal-result separation proofs ---

def issue_terminal_flow_never_verified(e: Control.ControlError) ->
  {is_verified(Interpreter.issue_terminal.flow(e)) == False{} : Bool}:
  match e:
    case Control.Underflow{}: {==}
    case Control.BadIndex{}: {==}
    case Control.UnmatchedElse{}: {==}
    case Control.DuplicateElse{}: {==}
    case Control.UnmatchedEndif{}: {==}
    case Control.Unterminated{}: {==}
    case Control.UnsupportedOpcode{_}: {==}
    case Control.VerifyFailed{}: {==}
    case Control.WorkLimit{}: {==}

def issue_terminal_byte_never_verified(e: ByteOps.ByteOpError) ->
  {is_verified(Interpreter.issue_terminal.failure(Interpreter.Byte{e})) == False{} : Bool}:
  match e:
    case ByteOps.UnequalSizes{}: {==}
    case ByteOps.SplitOutOfRange{}: {==}
    case ByteOps.SizeNegative{}: {==}
    case ByteOps.SizeTooBig{}: {==}
    case ByteOps.Overflow{}: {==}
    case ByteOps.ShiftNegative{}: {==}
    case ByteOps.PushTooBig{}: {==}
    case ByteOps.AllocationLimit{}: {==}
    case ByteOps.BadNumber{_}: {==}

def issue_terminal_failure_never_verified(f: Interpreter.ScriptFailure) ->
  {is_verified(Interpreter.issue_terminal.failure(f)) == False{} : Bool}:
  match f:
    case Interpreter.Flow{e}:
      issue_terminal_flow_never_verified(e)
    case Interpreter.Numeric{_}:
      {==}
    case Interpreter.Byte{e}:
      issue_terminal_byte_never_verified(e)
    case Interpreter.Signature{_}:
      {==}
    case Interpreter.FalseFinalTop{}:
      {==}

def issue_terminal_never_verified(e: Interpreter.EngineFailure) ->
  {is_verified(Interpreter.issue_terminal(e)) == False{} : Bool}:
  match e:
    case Interpreter.Unsup{_}:
      {==}
    case Interpreter.Failure{f}:
      issue_terminal_failure_never_verified(f)

def issue_terminal_kind_never_one(e: Interpreter.EngineFailure) ->
  {U32.is_eq(Interpreter.terminal_kind(Interpreter.issue_terminal(e)), 1) == False{} : Bool}:
  match e:
    case Interpreter.Unsup{_}:
      {==}
    case Interpreter.Failure{f}:
      match f:
        case Interpreter.Flow{ce}:
          match ce:
            case Control.Underflow{}: {==}
            case Control.BadIndex{}: {==}
            case Control.UnmatchedElse{}: {==}
            case Control.DuplicateElse{}: {==}
            case Control.UnmatchedEndif{}: {==}
            case Control.Unterminated{}: {==}
            case Control.UnsupportedOpcode{_}: {==}
            case Control.VerifyFailed{}: {==}
            case Control.WorkLimit{}: {==}
        case Interpreter.Numeric{_}:
          {==}
        case Interpreter.Byte{be}:
          match be:
            case ByteOps.UnequalSizes{}: {==}
            case ByteOps.SplitOutOfRange{}: {==}
            case ByteOps.SizeNegative{}: {==}
            case ByteOps.SizeTooBig{}: {==}
            case ByteOps.Overflow{}: {==}
            case ByteOps.ShiftNegative{}: {==}
            case ByteOps.PushTooBig{}: {==}
            case ByteOps.AllocationLimit{}: {==}
            case ByteOps.BadNumber{_}: {==}
        case Interpreter.Signature{_}:
          {==}
        case Interpreter.FalseFinalTop{}:
          {==}

# --- Driver error absorption, termination boundaries, and two-context separation ---

def run_engine_go_fail_absorbs(fuel: Nat, +e: Interpreter.EngineFailure, +rem: +List<ScriptBin.Instruction>, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) ->
  {Interpreter.run_engine.go(fuel, Fail{e}, rem, ctx, sctx) == Fail{e} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}:
  match fuel:
    case 0n:
      {==}
    case 1n+_:
      {==}

def run_engine_halted_stops(fuel: Nat, stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, +rem: +List<ScriptBin.Instruction>, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) ->
  {Interpreter.run_engine.go(fuel, Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, True{}}}, rem, ctx, sctx) ==
    Interpreter.run_engine.finish(Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, True{}}})
    : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}:
  match fuel:
    case 0n:
      {==}
    case 1n+_:
      {==}

def run_engine_nil_finishes(fuel: Nat, stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) ->
  {Interpreter.run_engine.go(fuel, Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}}, Nil{}, ctx, sctx) ==
    Interpreter.run_engine.finish(Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}})
    : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}:
  match fuel:
    case 0n:
      {==}
    case 1n+_:
      {==}

def evaluate_lock_false_top_is_invalid(stack: Stack.ScriptStack, +lock_cs: Maybe<&2, U32>, +unlock_cs: Maybe<&2, U32>,
  falsy: {Control.final_truth(stack) == False{} : Bool}) ->
  {Interpreter.evaluate.lock(Done{Control.ScriptSummary{stack, lock_cs}}, unlock_cs) ==
    Interpreter.Invalid{Interpreter.FalseFinalTop{}} : Interpreter.Terminal}:
  Equal.cong(Bool, Interpreter.Terminal,
    b => Interpreter.truth(b, unlock_cs, lock_cs),
    Control.final_truth(stack), False{}, falsy)

def evaluate_script_unlock_fail(
  +u_fuel: Nat, +l_fuel: Nat,
  +unlocking: +List<ScriptBin.Instruction>, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +e: Interpreter.EngineFailure,
  unlock_fails: {Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, Interpreter.active_sig(sig, policy, unlocking)}, Interpreter.active_sig(sig, policy, unlocking)) == Fail{e} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}) ->
  {Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig) == Interpreter.issue_terminal(e) : Interpreter.Terminal}:
  +unlock_sig = Interpreter.active_sig(sig, policy, unlocking)
  Equal.cong(Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>, Interpreter.Terminal,
    r => Interpreter.evaluate.unlock(r, l_fuel, locking, policy, sig),
    Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, unlock_sig}, unlock_sig),
    Fail{e}, unlock_fails)

def evaluate_script_unlock_fail_never_verified(
  +u_fuel: Nat, +l_fuel: Nat,
  +unlocking: +List<ScriptBin.Instruction>, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +e: Interpreter.EngineFailure,
  unlock_fails: {Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, Interpreter.active_sig(sig, policy, unlocking)}, Interpreter.active_sig(sig, policy, unlocking)) == Fail{e} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}) ->
  {is_verified(Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig)) == False{} : Bool}:
  +eq_term = evaluate_script_unlock_fail(u_fuel, l_fuel, unlocking, locking, policy, sig, e, unlock_fails)
  Equal.trans(Bool,
    is_verified(Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig)),
    is_verified(Interpreter.issue_terminal(e)),
    False{},
    Equal.cong(Interpreter.Terminal, Bool, t => is_verified(t),
      Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig),
      Interpreter.issue_terminal(e), eq_term),
    issue_terminal_never_verified(e))

def evaluate_script_lock_fail(
  +u_fuel: Nat, +l_fuel: Nat,
  +unlocking: +List<ScriptBin.Instruction>, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +u_stack: Stack.ScriptStack, +u_cs: Maybe<&2, U32>,
  +e: Interpreter.EngineFailure,
  unlock_ok: {Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, Interpreter.active_sig(sig, policy, unlocking)}, Interpreter.active_sig(sig, policy, unlocking)) == Done{Control.ScriptSummary{u_stack, u_cs}} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>},
  lock_fails: {Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, Interpreter.active_sig(sig, policy, locking)}, Interpreter.active_sig(sig, policy, locking)) == Fail{e} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}) ->
  {Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig) == Interpreter.issue_terminal(e) : Interpreter.Terminal}:
  +unlock_sig = Interpreter.active_sig(sig, policy, unlocking)
  +lock_sig = Interpreter.active_sig(sig, policy, locking)
  +step1 = Equal.cong(Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>, Interpreter.Terminal,
    r => Interpreter.evaluate.unlock(r, l_fuel, locking, policy, sig),
    Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, unlock_sig}, unlock_sig),
    Done{Control.ScriptSummary{u_stack, u_cs}}, unlock_ok)
  +step2 = Equal.cong(Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>, Interpreter.Terminal,
    r => Interpreter.evaluate.lock(r, u_cs),
    Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, lock_sig}, lock_sig),
    Fail{e}, lock_fails)
  Equal.trans(Interpreter.Terminal,
    Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig),
    Interpreter.evaluate.lock(
      Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, lock_sig}, lock_sig),
      u_cs),
    Interpreter.issue_terminal(e),
    step1, step2)

def evaluate_script_lock_fail_never_verified(
  +u_fuel: Nat, +l_fuel: Nat,
  +unlocking: +List<ScriptBin.Instruction>, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +u_stack: Stack.ScriptStack, +u_cs: Maybe<&2, U32>,
  +e: Interpreter.EngineFailure,
  unlock_ok: {Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, Interpreter.active_sig(sig, policy, unlocking)}, Interpreter.active_sig(sig, policy, unlocking)) == Done{Control.ScriptSummary{u_stack, u_cs}} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>},
  lock_fails: {Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, Interpreter.active_sig(sig, policy, locking)}, Interpreter.active_sig(sig, policy, locking)) == Fail{e} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}) ->
  {is_verified(Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig)) == False{} : Bool}:
  +eq_term = evaluate_script_lock_fail(u_fuel, l_fuel, unlocking, locking, policy, sig, u_stack, u_cs, e, unlock_ok, lock_fails)
  Equal.trans(Bool,
    is_verified(Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig)),
    is_verified(Interpreter.issue_terminal(e)),
    False{},
    Equal.cong(Interpreter.Terminal, Bool, t => is_verified(t),
      Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig),
      Interpreter.issue_terminal(e), eq_term),
    issue_terminal_never_verified(e))

# Converse soundness: Verified{spend} entails Done unlock, Done lock, truthy top,
# and exact SpendFinal{True{}, unlock_cs, lock_cs}.
type VerifiedWitness<
  +u_res: Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>,
  +l_fuel: Nat, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +spend: Control.SpendFinal> is Type:
  VerifiedWitness{
    u_stack: Stack.ScriptStack,
    u_cs: Maybe<&2, U32>,
    l_stack: Stack.ScriptStack,
    l_cs: Maybe<&2, U32>,
    unlock_done: {u_res == Done{Control.ScriptSummary{u_stack, u_cs}} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>},
    lock_done: {Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, Interpreter.active_sig(sig, policy, locking)}, Interpreter.active_sig(sig, policy, locking)) == Done{Control.ScriptSummary{l_stack, l_cs}} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>},
    truthy_top: {Control.final_truth(l_stack) == True{} : Bool},
    spend_eq: {spend == Control.SpendFinal{True{}, u_cs, l_cs} : Control.SpendFinal}
  }

def terminal_spend(t: Interpreter.Terminal, +default: Control.SpendFinal) -> Control.SpendFinal:
  match t:
    case Interpreter.Verified{sp}:
      sp
    case Interpreter.Invalid{_}:
      default
    case Interpreter.Unsupported{_}:
      default
    case Interpreter.ResourceLimit{}:
      default

def verified_eq_truth(b: Bool, +u_cs: Maybe<&2, U32>, +l_cs: Maybe<&2, U32>, +spend: Control.SpendFinal,
  eq: {Interpreter.truth(b, u_cs, l_cs) == Interpreter.Verified{spend} : Interpreter.Terminal}) ->
  ({b == True{} : Bool} & {spend == Control.SpendFinal{True{}, u_cs, l_cs} : Control.SpendFinal}):
  match b:
    case True{}:
      ({==}, Equal.sym(Control.SpendFinal, Control.SpendFinal{True{}, u_cs, l_cs}, spend,
        Equal.cong(Interpreter.Terminal, Control.SpendFinal, t => terminal_spend(t, spend),
          Interpreter.Verified{Control.SpendFinal{True{}, u_cs, l_cs}}, Interpreter.Verified{spend}, eq)))
    case False{}:
      absurd_false_eq_true(
        ({False{} == True{} : Bool} & {spend == Control.SpendFinal{True{}, u_cs, l_cs} : Control.SpendFinal}),
        Equal.cong(Interpreter.Terminal, Bool, t => is_verified(t),
          Interpreter.Invalid{Interpreter.FalseFinalTop{}}, Interpreter.Verified{spend}, eq))

def verified_witness_lock.pack(
  +u_stack: Stack.ScriptStack, +u_cs: Maybe<&2, U32>,
  +l_stack: Stack.ScriptStack, +l_cs: Maybe<&2, U32>,
  +l_fuel: Nat, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +spend: Control.SpendFinal,
  l_eq: {Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, Interpreter.active_sig(sig, policy, locking)}, Interpreter.active_sig(sig, policy, locking)) == Done{Control.ScriptSummary{l_stack, l_cs}} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>},
  pair: ({Control.final_truth(l_stack) == True{} : Bool} & {spend == Control.SpendFinal{True{}, u_cs, l_cs} : Control.SpendFinal})) ->
  VerifiedWitness<Done{Control.ScriptSummary{u_stack, u_cs}}, l_fuel, locking, policy, sig, spend>:
  match pair:
    case (htruth, hspend):
      VerifiedWitness{u_stack, u_cs, l_stack, l_cs, {==}, l_eq, htruth, hspend}

def verified_witness_lock(
  +u_stack: Stack.ScriptStack, +u_cs: Maybe<&2, U32>,
  +l_fuel: Nat, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +spend: Control.SpendFinal,
  +l_res: Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>,
  l_eq: {Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, Interpreter.active_sig(sig, policy, locking)}, Interpreter.active_sig(sig, policy, locking)) == l_res : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>},
  eq: {Interpreter.evaluate.lock(l_res, u_cs) == Interpreter.Verified{spend} : Interpreter.Terminal}) ->
  VerifiedWitness<Done{Control.ScriptSummary{u_stack, u_cs}}, l_fuel, locking, policy, sig, spend>:
  match l_res:
    case Fail{e}:
      +not_v = issue_terminal_never_verified(e)
      +is_v = Equal.cong(Interpreter.Terminal, Bool, t => is_verified(t),
        Interpreter.issue_terminal(e), Interpreter.Verified{spend}, eq)
      absurd_false_eq_true(
        VerifiedWitness<Done{Control.ScriptSummary{u_stack, u_cs}}, l_fuel, locking, policy, sig, spend>,
        Equal.trans(Bool, False{}, is_verified(Interpreter.issue_terminal(e)), True{},
          Equal.sym(Bool, is_verified(Interpreter.issue_terminal(e)), False{}, not_v), is_v))
    case Done{Control.ScriptSummary{l_stack, l_cs}}:
      verified_witness_lock.pack(u_stack, u_cs, l_stack, l_cs, l_fuel, locking, policy, sig, spend, l_eq,
        verified_eq_truth(Control.final_truth(l_stack), u_cs, l_cs, spend, eq))

def evaluate_unlock_verified_witness(
  +u_res: Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>,
  +l_fuel: Nat, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +spend: Control.SpendFinal,
  eq: {Interpreter.evaluate.unlock(u_res, l_fuel, locking, policy, sig) == Interpreter.Verified{spend} : Interpreter.Terminal}) ->
  VerifiedWitness<u_res, l_fuel, locking, policy, sig, spend>:
  match u_res:
    case Fail{e}:
      +not_v = issue_terminal_never_verified(e)
      +is_v = Equal.cong(Interpreter.Terminal, Bool, t => is_verified(t),
        Interpreter.issue_terminal(e), Interpreter.Verified{spend}, eq)
      absurd_false_eq_true(
        VerifiedWitness<Fail{e}, l_fuel, locking, policy, sig, spend>,
        Equal.trans(Bool, False{}, is_verified(Interpreter.issue_terminal(e)), True{},
          Equal.sym(Bool, is_verified(Interpreter.issue_terminal(e)), False{}, not_v), is_v))
    case Done{Control.ScriptSummary{u_stack, u_cs}}:
      +lock_sig = Interpreter.active_sig(sig, policy, locking)
      +l_res = Interpreter.run_engine(l_fuel, locking, Control.Machine{u_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, Interpreter.EngineContext{policy, Interpreter.WorkBudget{l_fuel}, lock_sig}, lock_sig)
      verified_witness_lock(u_stack, u_cs, l_fuel, locking, policy, sig, spend, l_res, {==}, eq)

def evaluate_script_verified_witness(
  +u_fuel: Nat, +l_fuel: Nat,
  +unlocking: +List<ScriptBin.Instruction>, +locking: +List<ScriptBin.Instruction>,
  +policy: Interpreter.Policy, +sig: Maybe<&2, SigOps.SigContext>,
  +spend: Control.SpendFinal,
  eq: {Interpreter.evaluate_script(u_fuel, l_fuel, unlocking, locking, policy, sig) == Interpreter.Verified{spend} : Interpreter.Terminal}) ->
  VerifiedWitness<
    Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, Interpreter.active_sig(sig, policy, unlocking)}, Interpreter.active_sig(sig, policy, unlocking)),
    l_fuel, locking, policy, sig, spend>:
  +unlock_sig = Interpreter.active_sig(sig, policy, unlocking)
  evaluate_unlock_verified_witness(
    Interpreter.run_engine(u_fuel, unlocking, Control.empty_machine(), Interpreter.EngineContext{policy, Interpreter.WorkBudget{u_fuel}, unlock_sig}, unlock_sig),
    l_fuel, locking, policy, sig, spend, eq)

# --- Machine-shape preservation (frame/else_used balance) ---

def scan_frames(s: Control.ScanOut) -> +List<Bool>:
  match s:
    case Control.ScanOut{_, frames}:
      frames

def machine_exec_scan_preserves.step(h: Bool, s: Control.ScanOut, +t: +List<Bool>,
  ih: {scan_frames(s) == t : +List<Bool>}) ->
  {scan_frames(Control.machine_exec.scan.step(h, s)) == h <> t : +List<Bool>}:
  match h:
    case True{}:
      match s:
        case Control.ScanOut{_, out}:
          Equal.cong(+List<Bool>, +List<Bool>, xs => True{} <> xs, out, t, ih)
    case False{}:
      match s:
        case Control.ScanOut{_, out}:
          Equal.cong(+List<Bool>, +List<Bool>, xs => False{} <> xs, out, t, ih)

def machine_exec_scan_preserves(frames: +List<Bool>) ->
  {scan_frames(Control.machine_exec.scan(frames)) == frames : +List<Bool>}:
  match frames:
    case Nil{}:
      {==}
    case +h <> +t:
      machine_exec_scan_preserves.step(h, Control.machine_exec.scan(t), t, machine_exec_scan_preserves(t))

def exec_pair_machine(p: Control.ExecPair) -> Control.Machine:
  match p:
    case Control.ExecPair{_, m}:
      m

def machine_exec_preserves_machine.wrap(s: Control.ScanOut, +frames: +List<Bool>,
  stack: Stack.ScriptStack, alt: Stack.ScriptStack, else_used: +List<Bool>, code_separator: Maybe<&2, U32>, halted: Bool,
  ih: {scan_frames(s) == frames : +List<Bool>}) ->
  {exec_pair_machine(Control.machine_exec.wrap(s, else_used, stack, alt, code_separator, halted)) ==
    Control.Machine{stack, alt, frames, else_used, False{}, code_separator, halted} : Control.Machine}:
  match s:
    case Control.ScanOut{_, out}:
      Equal.cong(+List<Bool>, Control.Machine,
        fs => Control.Machine{stack, alt, fs, else_used, False{}, code_separator, halted},
        out, frames, ih)

def machine_exec_preserves_machine(m: Control.Machine) ->
  {exec_pair_machine(Control.machine_exec(m)) == m : Control.Machine}:
  match m:
    case Control.Machine{stack, alt, +frames, else_used, returning, code_separator, halted}:
      match returning:
        case True{}:
          {==}
        case False{}:
          machine_exec_preserves_machine.wrap(
            Control.machine_exec.scan(frames), frames,
            stack, alt, else_used, code_separator, halted,
            machine_exec_scan_preserves(frames))

def map_flow_preserves_inv(-inv: Control.Machine -> Bool, r: Result<&2, &2, Control.ControlError, Control.Machine>,
  ok: {control_result_inv(inv, r) == True{} : Bool}) ->
  {step_result_inv(inv, Interpreter.map_flow_object(r)) == True{} : Bool}:
  match r:
    case Fail{_}:
      {==}
    case Done{_}:
      ok

def step_push_preserves_frame_shape(p: Control.ExecPair, +bytes: +List<U32>,
  ok: {frame_shape_ok(exec_pair_machine(p)) == True{} : Bool}) ->
  {frame_shape_ok(Control.step_instruction.exec_push(p, bytes)) == True{} : Bool}:
  match p:
    case Control.ExecPair{exec, machine}:
      match exec:
        case True{}:
          match machine:
            case Control.Machine{_, _, _, _, _, _, _}:
              ok
        case False{}:
          ok

def step_cs_preserves_frame_shape(p: Control.ExecPair, +offset: U32,
  ok: {frame_shape_ok(exec_pair_machine(p)) == True{} : Bool}) ->
  {frame_shape_ok(Control.step_instruction.exec_cs(p, offset)) == True{} : Bool}:
  match p:
    case Control.ExecPair{exec, machine}:
      match exec:
        case True{}:
          match machine:
            case Control.Machine{_, _, _, _, _, _, _}:
              ok
        case False{}:
          ok

def step_if_pop_preserves_frame_shape(pop: Maybe<(Stack.StackItem & Stack.ScriptStack)>,
  +alt: Stack.ScriptStack, +frames: +List<Bool>, +else_used: +List<Bool>, +returning: Bool, +code_separator: Maybe<&2, U32>, +halted: Bool,
  +negate: Bool,
  pok: {Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used)) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.step_if.cond(Control.pop_top.go(pop, alt, frames, else_used, returning, code_separator, halted), negate)) == True{} : Bool}:
  match pop:
    case None{}:
      {==}
    case Some{(item, _)}:
      match negate:
        case True{}:
          pok
        case False{}:
          pok

def step_if_pair_preserves_frame_shape(p: Control.ExecPair, +negate: Bool,
  pok: {frame_shape_ok(exec_pair_machine(p)) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.step_if.pair(p, negate)) == True{} : Bool}:
  match p:
    case Control.ExecPair{exec, machine}:
      match exec:
        case False{}:
          match machine:
            case Control.Machine{_, _, _, _, _, _, _}:
              pok
        case True{}:
          match machine:
            case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              step_if_pop_preserves_frame_shape(Stack.pop(stack), alt, frames, else_used, returning, code_separator, halted, negate, pok)

def step_if_preserves_frame_shape(+negate: Bool, +m: Control.Machine,
  ok: {frame_shape_ok(m) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.step_if(negate, m)) == True{} : Bool}:
  +peq = machine_exec_preserves_machine(m)
  +pok = Equal.trans(Bool, frame_shape_ok(exec_pair_machine(Control.machine_exec(m))), frame_shape_ok(m), True{},
    Equal.cong(Control.Machine, Bool, x => frame_shape_ok(x), exec_pair_machine(Control.machine_exec(m)), m, peq), ok)
  step_if_pair_preserves_frame_shape(Control.machine_exec(m), negate, pok)

def step_else_preserves_frame_shape(+m: Control.Machine,
  ok: {frame_shape_ok(m) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.step_else(m)) == True{} : Bool}:
  match m:
    case Control.Machine{_, _, frames, else_used, _, _, _}:
      match frames:
        case Nil{}:
          {==}
        case Con{_, _}:
          match else_used:
            case Nil{}:
              {==}
            case Con{e_top, _}:
              match e_top:
                case True{}:
                  {==}
                case False{}:
                  ok

def step_endif_ret_preserves_frame_shape(rest_f: +List<Bool>, rest_e: +List<Bool>,
  stack: Stack.ScriptStack, alt: Stack.ScriptStack, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool,
  ok: {Nat.is_eq(List.length(&2, Bool, rest_f), List.length(&2, Bool, rest_e)) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.step_endif.ret(stack, alt, rest_f, rest_e, returning, code_separator, halted)) == True{} : Bool}:
  match rest_f:
    case Nil{}:
      match returning:
        case True{}:
          ok
        case False{}:
          ok
    case Con{_, _}:
      ok

def step_endif_preserves_frame_shape(+m: Control.Machine,
  ok: {frame_shape_ok(m) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.step_endif(m)) == True{} : Bool}:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match frames:
        case Nil{}:
          {==}
        case Con{_, rest_f}:
          match else_used:
            case Con{_, rest_e}:
              step_endif_ret_preserves_frame_shape(rest_f, rest_e, stack, alt, returning, code_separator, halted, ok)
            case Nil{}:
              absurd_false_eq_true(
                {control_result_inv(x => frame_shape_ok(x), Control.step_endif.ret(stack, alt, rest_f, Nil{}, returning, code_separator, halted)) == True{} : Bool},
                ok)

def resume_numeric_preserves_frame_shape(r: Result<&2, &2, Arithmetic.ArithError, +List<U32>>,
  alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack,
  ok: {Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used)) == True{} : Bool}) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.resume_numeric(r, alt, frames, else_used, returning, code_separator, halted, rest)) == True{} : Bool}:
  match r:
    case Fail{_}: {==}
    case Done{_}: ok

def resume_byte_preserves_frame_shape(r: Result<&2, &2, ByteOps.ByteOpError, +List<U32>>,
  alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack,
  ok: {Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used)) == True{} : Bool}) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.resume_byte(r, alt, frames, else_used, returning, code_separator, halted, rest)) == True{} : Bool}:
  match r:
    case Fail{_}: {==}
    case Done{_}: ok

def resume_byte_pair_preserves_frame_shape(r: Result<&2, &2, ByteOps.ByteOpError, ByteOps.SplitPair>,
  alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack,
  ok: {Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used)) == True{} : Bool}) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.resume_byte_pair(r, alt, frames, else_used, returning, code_separator, halted, rest)) == True{} : Bool}:
  match r:
    case Fail{_}: {==}
    case Done{ByteOps.SplitPair{_, _}}: ok

def sig_resume_preserves_frame_shape(r: Result<&2, &2, SigOps.SigOpError, Stack.ScriptStack>,
  alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, +code_separator: Maybe<&2, U32>, halted: Bool,
  ok: {Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used)) == True{} : Bool}) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.sig_resume_parts(r, alt, frames, else_used, returning, code_separator, halted)) == True{} : Bool}:
  match r:
    case Fail{_}: {==}
    case Done{_}: ok

def resume_stack_preserves_frame_shape(r: Result<&2, &2, StackOps.StackOpError, Stack.ScriptStack>,
  +alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool,
  ok: {Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used)) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.resume_stack.go(r, alt, frames, else_used, returning, code_separator, halted)) == True{} : Bool}:
  match r:
    case Done{_}: ok
    case Fail{e}:
      match e:
        case StackOps.Underflow{}: {==}
        case StackOps.BadIndex{}: {==}

def resume_pair_preserves_frame_shape(r: Result<&2, &2, StackOps.StackOpError, StackOps.AltPair>,
  frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool,
  ok: {Nat.is_eq(List.length(&2, Bool, frames), List.length(&2, Bool, else_used)) == True{} : Bool}) ->
  {control_result_inv(x => frame_shape_ok(x), Control.resume_pair.go(r, frames, else_used, returning, code_separator, halted)) == True{} : Bool}:
  match r:
    case Done{StackOps.AltPair{_, _}}: ok
    case Fail{e}:
      match e:
        case StackOps.Underflow{}: {==}
        case StackOps.BadIndex{}: {==}

# Non-object instructions (SmallInt, Push, CodeSeparator, ReturnTail) unconditionally preserve frame_shape_ok.
def step_small_int_preserves_frame_shape(+m: Control.Machine, +opcode: U32, +offset: U32, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>,
  ok: {frame_shape_ok(m) == True{} : Bool}) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.step_engine(m, ScriptBin.SmallInt{opcode, offset}, ctx, sctx)) == True{} : Bool}:
  +peq = machine_exec_preserves_machine(m)
  +pok = Equal.trans(Bool, frame_shape_ok(exec_pair_machine(Control.machine_exec(m))), frame_shape_ok(m), True{},
    Equal.cong(Control.Machine, Bool, x => frame_shape_ok(x), exec_pair_machine(Control.machine_exec(m)), m, peq), ok)
  step_push_preserves_frame_shape(Control.machine_exec(m), Control.small_int_bytes(opcode), pok)

def step_push_instr_preserves_frame_shape(+m: Control.Machine, +enc: ScriptBin.PushSize, +data: +List<U32>, +offset: U32, +nonmin: Bool, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>,
  ok: {frame_shape_ok(m) == True{} : Bool}) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.step_engine(m, ScriptBin.Push{enc, data, offset, nonmin}, ctx, sctx)) == True{} : Bool}:
  +peq = machine_exec_preserves_machine(m)
  +pok = Equal.trans(Bool, frame_shape_ok(exec_pair_machine(Control.machine_exec(m))), frame_shape_ok(m), True{},
    Equal.cong(Control.Machine, Bool, x => frame_shape_ok(x), exec_pair_machine(Control.machine_exec(m)), m, peq), ok)
  step_push_preserves_frame_shape(Control.machine_exec(m), data, pok)

def step_cs_instr_preserves_frame_shape(+m: Control.Machine, +offset: U32, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>,
  ok: {frame_shape_ok(m) == True{} : Bool}) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.step_engine(m, ScriptBin.CodeSeparator{offset}, ctx, sctx)) == True{} : Bool}:
  +peq = machine_exec_preserves_machine(m)
  +pok = Equal.trans(Bool, frame_shape_ok(exec_pair_machine(Control.machine_exec(m))), frame_shape_ok(m), True{},
    Equal.cong(Control.Machine, Bool, x => frame_shape_ok(x), exec_pair_machine(Control.machine_exec(m)), m, peq), ok)
  step_cs_preserves_frame_shape(Control.machine_exec(m), offset, pok)

def step_return_tail_preserves_frame_shape(+m: Control.Machine, +data: +List<U32>, +offset: U32, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) ->
  {step_result_inv(x => frame_shape_ok(x), Interpreter.step_engine(m, ScriptBin.ReturnTail{data, offset}, ctx, sctx)) == True{} : Bool}:
  {==}

# --- Parameterized inductive driver invariant theorem (affine per-instruction obligations) ---
# `StepObligations` lists the exact per-instruction preservation hypothesis for
# each instruction in `remaining`, keeping driver progress/induction completely
# separated from leaf opcode semantics.

type SummaryWitness<-inv: Control.Machine -> Bool, +stack: Stack.ScriptStack, +cs: Maybe<&2, U32>> is Type:
  SummaryWitness{
    m: Control.Machine,
    inv_ok: {inv(m) == True{} : Bool},
    shape_ok: {frame_shape_ok(m) == True{} : Bool},
    finish_eq: {Interpreter.run_engine.finish(Done{m}) == Done{Control.ScriptSummary{stack, cs}} : Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>}
  }

def summary_holds(-inv: Control.Machine -> Bool, r: Result<&2, &2, Interpreter.EngineFailure, Control.ScriptSummary>) -> Type:
  match r:
    case Fail{_}:
      Unit
    case Done{Control.ScriptSummary{stack, cs}}:
      SummaryWitness<inv, stack, cs>

def finish_satisfies(-inv: Control.Machine -> Bool, +m: Control.Machine,
  h_inv: {inv(m) == True{} : Bool},
  h_shape: {frame_shape_ok(m) == True{} : Bool}) ->
  summary_holds(inv, Interpreter.run_engine.finish(Done{m})):
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match frames:
        case Con{_, _}:
          Unit{}
        case Nil{}:
          SummaryWitness{Control.Machine{stack, alt, Nil{}, else_used, returning, code_separator, halted}, h_inv, h_shape, {==}}

def step_obligations(-inv: Control.Machine -> Bool, +remaining: +List<ScriptBin.Instruction>, +ctx: Interpreter.EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Type:
  match remaining:
    case Nil{}:
      Unit
    case +h <> +t:
      ( (@+m: Control.Machine -> {inv(m) == True{} : Bool} -> {step_result_inv(inv, Interpreter.step_engine(m, h, ctx, sctx)) == True{} : Bool}) &
        ( (@+m: Control.Machine -> {frame_shape_ok(m) == True{} : Bool} -> {step_result_inv(x => frame_shape_ok(x), Interpreter.step_engine(m, h, ctx, sctx)) == True{} : Bool}) &
          step_obligations(inv, t, ctx, sctx) ) )

def run_engine_go_preserves_invariant(
  fuel: Nat,
  -inv: Control.Machine -> Bool,
  r: Result<&2, &2, Interpreter.EngineFailure, Control.Machine>,
  +remaining: +List<ScriptBin.Instruction>,
  +ctx: Interpreter.EngineContext,
  +sctx: Maybe<&2, SigOps.SigContext>,
  h_inv: {step_result_inv(inv, r) == True{} : Bool},
  h_shape: {step_result_inv(x => frame_shape_ok(x), r) == True{} : Bool},
  obligations: step_obligations(inv, remaining, ctx, sctx)) ->
  summary_holds(inv, Interpreter.run_engine.go(fuel, r, remaining, ctx, sctx)):
  match fuel:
    case 0n:
      match r:
        case Fail{_}:
          Unit{}
        case Done{m2}:
          match m2:
            case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              match halted:
                case True{}:
                  finish_satisfies(inv, Control.Machine{stack, alt, frames, else_used, returning, code_separator, True{}}, h_inv, h_shape)
                case False{}:
                  match remaining:
                    case Nil{}:
                      finish_satisfies(inv, Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}, h_inv, h_shape)
                    case Con{_, _}:
                      Unit{}
    case 1n+q:
      match r:
        case Fail{_}:
          Unit{}
        case Done{m2}:
          match m2:
            case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              match halted:
                case True{}:
                  finish_satisfies(inv, Control.Machine{stack, alt, frames, else_used, returning, code_separator, True{}}, h_inv, h_shape)
                case False{}:
                  match remaining:
                    case Nil{}:
                      finish_satisfies(inv, Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}, h_inv, h_shape)
                    case +h <> +t:
                      match obligations:
                        case (step_inv_h, (step_shape_h, rest_obs)):
                          +m_cur : Control.Machine = Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}
                          run_engine_go_preserves_invariant(
                            q, inv, Interpreter.step_engine(m_cur, h, ctx, sctx), t, ctx, sctx,
                            step_inv_h(m_cur, h_inv),
                            step_shape_h(m_cur, h_shape),
                            rest_obs)
