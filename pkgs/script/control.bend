import Base
import ./stack.bend as Stack
import ./number.bend as Num
import ./stack_ops.bend as StackOps
import ./binary.bend as ScriptBin

# ==============================================================================
# Bitcoin Script control flow and final stack truth (bsv-plan-script-flow)
#
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
#     (#runScript, step(), OP_IF/OP_NOTIF/OP_ELSE/OP_ENDIF/OP_VERIFY/
#      OP_RETURN, #castToBool (negative-zero rule), unlocking -> locking
#      sequencing, #requireTruthyTopStack, context switch clears the
#      alt-stack and code-separator state)
#   ReferenceRepos/BRCs/scripts/0106.md (opcode table; Legacy/Chronicle)
#   pkgs/script/binary.bend (parsed instruction stream; code-separator
#     byte offsets)
#
# Scope (honest, bounded): this module implements the CONTROL layer of the
# Script machine:
#   OP_IF / OP_NOTIF / OP_ELSE / OP_ENDIF frames (nested, skipped branches),
#   OP_VERIFY, OP_RETURN, code-separator tracking (the byte offset of the
#   last EXECUTED OP_CODESEPARATOR — skipped branches never advance it),
#   unlocking -> locking evaluation with an explicit context switch
#   (alt-stack, frame state and code-separator state reset between
#   contexts), and the final stack truth rule: a script that merely runs
#   out of instructions with an empty or falsy top does NOT pass
#   (negative-zero tops are falsy, per Spend.ts #castToBool and
#   Num.bool_from_bytes).
#
# Opcode activation policy (this interpreter is height-free, like
# pkgs/script/binary.bend; upgrade-height selection is interpreter policy,
# owned by whoever deploys this machine with a chain context):
#   * Pre-Chronicle-disabled / Chronicle-restored opcodes (OP_2MUL 0x8d,
#     OP_2DIV 0x8e, OP_VER 0x62, OP_VERIF 0x65, OP_VERNOTIF 0x66,
#     OP_SUBSTR 0xb3, OP_LEFT 0xb4, OP_RIGHT 0xb5, OP_LSHIFTNUM 0xb6,
#     OP_RSHIFTNUM 0xb7) are NOT executed; executing one is
#     Fail{UnsupportedOpcode{opcode}}. Inside a non-executing branch they
#     are skipped like any other opcode (skipped instructions never
#     activate under any consensus).
#   * Reserved and invalid opcodes (0x50, 0x89, 0x8a, 0xff) executing ->
#     Fail{UnsupportedOpcode{opcode}} (fails closed), skipped otherwise.
#   * Every other opcode outside the supported set executing ->
#     Fail{UnsupportedOpcode{opcode}}. Unsupported can never silently
#     succeed. This interpreter certifies the control + stack layers
#     only; hashing, splice, arithmetic and crypto opcodes are NOT
#     executed here.
#   * OP_ELSE may appear at most once per frame (the post-Genesis rule;
#     BSV is post-Genesis everywhere): a second OP_ELSE on one frame is
#     Fail{DuplicateElse{}}. Pre-Genesis consensus is not supported.
#   * MINIMALIF malleability enforcement on IF conditions is NOT performed
#     (malleability policy layer, same doctrine as nonminimal pushes in
#     binary.bend: recorded upstream, never enforced here).
#   * NonminimalPush encodings are accepted as syntax; push policy is NOT
#     enforced (same doctrine).
#
# Result taxonomy (the bead's three-way distinction):
#   * Structural/eval faults  -> Fail{ControlError{...}} (Underflow,
#     BadIndex, UnmatchedElse, DuplicateElse, UnmatchedEndif, Unterminated,
#     UnsupportedOpcode, VerifyFailed)
#   * Work limit              -> Fail{ControlError.WorkLimit{}}
#   * Completed, false/empty top -> Done{SpendFinal{valid: False, ...}}
#   * Completed, truthy top      -> Done{SpendFinal{valid: True, ...}}
#
# Execution fuel counts consumed instructions (like pkgs/script/eval.bend).
# The alt-stack and frame state are per-context; the two-context driver
# resets them for the locking script (Spend.ts #runScript).
#
# Linearity note: Bool is not shareable in Bend, so `returning`/`halted`
# are consumed exactly once per step. `machine_exec` returns an ExecPair
# (the execution bit plus the rebuilt machine) so arms can make their
# decision after a single match on the machine.
# ==============================================================================

type ControlError is Data:
  Underflow{}
  BadIndex{}
  UnmatchedElse{}
  DuplicateElse{}
  UnmatchedEndif{}
  Unterminated{}
  UnsupportedOpcode{opcode: U32}
  VerifyFailed{}
  WorkLimit{}

type ScriptSummary is Data:
  ScriptSummary{stack: Stack.ScriptStack, code_separator: Maybe<&2, U32>}

type SpendFinal is Data:
  SpendFinal{valid: Bool, unlocking_code_separator: Maybe<&2, U32>, locking_code_separator: Maybe<&2, U32>}

type Machine is Data:
  Machine{stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool}

type ExecPair is Data:
  ExecPair{exec: Bool, machine: Machine}

type ScanOut is Data:
  ScanOut{exec: Bool, frames: +List<Bool>}

# Scan the frame list once, threading the list back out for the rebuild.
# Returns exec := !any_false(frames); never consumes anything it does not return.
def machine_exec.scan.step.keep(r: ScanOut) -> ScanOut:
  match r:
    case ScanOut{b, rest}:
      ScanOut{b, True{} <> rest}

def machine_exec.scan.step.neg(r: ScanOut) -> ScanOut:
  match r:
    case ScanOut{b, rest}:
      ScanOut{False{}, False{} <> rest}

def machine_exec.scan.step(h: Bool, r: ScanOut) -> ScanOut:
  match h:
    case True{}:
      machine_exec.scan.step.keep(r)
    case False{}:
      machine_exec.scan.step.neg(r)

def machine_exec.scan(frames: +List<Bool>) -> ScanOut:
  match frames:
    case Nil{}:
      ScanOut{True{}, Nil{}}
    case Con{h, t}:
      machine_exec.scan.step(h, machine_exec.scan(t))

def machine_exec.wrap(scan: ScanOut, else_used: +List<Bool>, stack: Stack.ScriptStack, alt: Stack.ScriptStack, code_separator: Maybe<&2, U32>, halted: Bool) -> ExecPair:
  match scan:
    case ScanOut{b, frames}:
      ExecPair{b, Machine{stack, alt, frames, else_used, False{}, code_separator, halted}}

def machine_exec.returning(returning: Bool, frames: +List<Bool>, else_used: +List<Bool>, stack: Stack.ScriptStack, alt: Stack.ScriptStack, code_separator: Maybe<&2, U32>, halted: Bool) -> ExecPair:
  match returning:
    case True{}:
      ExecPair{False{}, Machine{stack, alt, frames, else_used, True{}, code_separator, halted}}
    case False{}:
      machine_exec.wrap(machine_exec.scan(frames), else_used, stack, alt, code_separator, halted)

def machine_exec(m: Machine) -> ExecPair:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      machine_exec.returning(returning, frames, else_used, stack, alt, code_separator, halted)

def empty_machine() -> Machine:
  Machine{Stack.ScriptStack{Nil{}}, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}

# --------------------------------------------------------------------------
# Small helpers (callees first)
# --------------------------------------------------------------------------

def bool_not_call(b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def bool_flip.top(b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

# small-integer opcode -> its minimal script-number bytes (OP_0 -> empty)
def small_int_bytes(+op: U32) -> +List<U32>:
  match op:
    case 0:
      Nil{}
    case 79:
      [129]
    case _:
      [U32.sub(op, 80)]

def stack_item_bytes(item: Stack.StackItem) -> +List<U32>:
  match item:
    case Stack.StackBytes{bytes}:
      bytes

def push_bytes(+bytes: +List<U32>, m: Machine) -> Machine:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      Machine{Stack.push(stack, Stack.StackBytes{bytes}), alt, frames, else_used, returning, code_separator, halted}

def set_code_separator(marker: U32, m: Machine) -> Machine:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      Machine{stack, alt, frames, else_used, returning, Some{marker}, halted}

def set_returning(m: Machine) -> Machine:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      Machine{stack, alt, frames, else_used, True{}, code_separator, halted}

def set_halted(m: Machine) -> Machine:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      Machine{stack, alt, frames, else_used, returning, code_separator, True{}}

def push_frame(+frame: Bool, m: Machine) -> Machine:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      Machine{stack, alt, frame <> frames, False{} <> else_used, returning, code_separator, halted}

def step_else.go(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match frames:
        case Nil{}:
          Fail{UnmatchedElse{}}
        case Con{f_top, rest_f}:
          match else_used:
            case Nil{}:
              Fail{UnmatchedElse{}}
            case Con{e_top, rest_e}:
              match e_top:
                case True{}:
                  Fail{DuplicateElse{}}
                case False{}:
                  Done{Machine{stack, alt, bool_flip.top(f_top) <> rest_f, True{} <> rest_e, returning, code_separator, halted}}

# --------------------------------------------------------------------------
# Pop helper (result routed through a parameter-matching .go)
# --------------------------------------------------------------------------

def pop_stack.stack(stack: Stack.ScriptStack) -> Maybe<(Stack.StackItem & Stack.ScriptStack)>:
  Stack.pop(stack)

def pop_top.go(r: Maybe<(Stack.StackItem & Stack.ScriptStack)>, +alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Maybe<(Stack.StackItem & Machine)>:
  match r:
    case None{}:
      None{}
    case Some{(item, rest_stack)}:
      Some{(item, Machine{rest_stack, alt, frames, else_used, returning, code_separator, halted})}

def pop_top(m: Machine) -> Maybe<(Stack.StackItem & Machine)>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      pop_top.go(pop_stack.stack(stack), alt, frames, else_used, returning, code_separator, halted)

def push_if_frame.from_condition.go(b: Bool, +negate: Bool, m: Machine) -> Machine:
  match negate:
    case True{}:
      push_frame(bool_not_call(b), m)
    case False{}:
      push_frame(b, m)

def push_if_frame.from_condition(b: Bool, +negate: Bool, m: Machine) -> Machine:
  push_if_frame.from_condition.go(b, negate, m)

# --------------------------------------------------------------------------
# Resume helpers: thread the untouched Machine tail around a StackOps result
# --------------------------------------------------------------------------

def resume_stack.go(r: Result<&2, &2, StackOps.StackOpError, Stack.ScriptStack>, +alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, ControlError, Machine>:
  match r:
    case Done{new_stack}:
      Done{Machine{new_stack, alt, frames, else_used, returning, code_separator, halted}}
    case Fail{e}:
      match e:
        case StackOps.Underflow{}:
          Fail{Underflow{}}
        case StackOps.BadIndex{}:
          Fail{BadIndex{}}

def resume_pair.go(r: Result<&2, &2, StackOps.StackOpError, StackOps.AltPair>, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, ControlError, Machine>:
  match r:
    case Done{pair}:
      match pair:
        case StackOps.AltPair{stack, alt}:
          Done{Machine{stack, alt, frames, else_used, returning, code_separator, halted}}
    case Fail{e}:
      match e:
        case StackOps.Underflow{}:
          Fail{Underflow{}}
        case StackOps.BadIndex{}:
          Fail{BadIndex{}}

# --------------------------------------------------------------------------
# Frame machine (delimiters are processed in EVERY mode; Spend.ts handles
# IF..ENDIF opcodes even when the branch is not executing)
# --------------------------------------------------------------------------

def step_if.cond(r: Maybe<(Stack.StackItem & Machine)>, +negate: Bool) -> Result<&2, &2, ControlError, Machine>:
  match r:
    case None{}:
      Fail{Underflow{}}
    case Some{(item, rest_m)}:
      Done{push_if_frame.from_condition(Num.bool_from_bytes(stack_item_bytes(item)), negate, rest_m)}

def step_if.pair(pair: ExecPair, +negate: Bool) -> Result<&2, &2, ControlError, Machine>:
  match pair:
    case ExecPair{exec, machine}:
      match exec:
        case False{}:
          match machine:
            case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              Done{push_frame(False{}, Machine{stack, alt, frames, else_used, returning, code_separator, halted})}
        case True{}:
          step_if.cond(pop_top(machine), negate)

def step_if(+negate: Bool, m: Machine) -> Result<&2, &2, ControlError, Machine>:
  step_if.pair(machine_exec(m), negate)

def step_else(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  step_else.go(m)

def step_endif.ret(stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, ControlError, Machine>:
  match frames:
    case Nil{}:
      match returning:
        case True{}:
          Done{set_halted(Machine{stack, alt, frames, else_used, returning, code_separator, halted})}
        case False{}:
          Done{Machine{stack, alt, frames, else_used, returning, code_separator, halted}}
    case Con{_, _}:
      Done{Machine{stack, alt, frames, else_used, returning, code_separator, halted}}

def step_endif.go(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match frames:
        case Nil{}:
          Fail{UnmatchedEndif{}}
        case Con{_, rest_f}:
          match else_used:
            case Con{_, rest_e}:
              step_endif.ret(stack, alt, rest_f, rest_e, returning, code_separator, halted)
            case Nil{}:
              step_endif.ret(stack, alt, rest_f, Nil{}, returning, code_separator, halted)

def step_endif(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  step_endif.go(m)

def step_verify.bool(+truthy: Bool, m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match truthy:
    case True{}:
      Done{m}
    case False{}:
      Fail{VerifyFailed{}}

def step_verify.item(r: Maybe<(Stack.StackItem & Machine)>) -> Result<&2, &2, ControlError, Machine>:
  match r:
    case None{}:
      Fail{Underflow{}}
    case Some{(item, rest_m)}:
      step_verify.bool(Num.bool_from_bytes(stack_item_bytes(item)), rest_m)

def step_verify(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  step_verify.item(pop_top(m))

def step_return.ret(stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, ControlError, Machine>:
  match frames:
    case Nil{}:
      Done{set_halted(Machine{stack, alt, frames, else_used, returning, code_separator, halted})}
    case _:
      Done{set_returning(Machine{stack, alt, frames, else_used, returning, code_separator, halted})}

def step_return.go(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      step_return.ret(stack, alt, frames, else_used, returning, code_separator, halted)

def step_return(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  step_return.go(m)

# --------------------------------------------------------------------------
# Stack-family opcodes (executing only)
# --------------------------------------------------------------------------

def depth_bytes(+n: Nat) -> +List<U32>:
  Num.encode_u32(U32.from_nat(n))

type DepthOut is Data:
  DepthOut{count: Nat, items: +List<Stack.StackItem>}

def depth_count.add(item: Stack.StackItem, r: DepthOut) -> DepthOut:
  match r:
    case DepthOut{n, items}:
      DepthOut{Nat.add(n, 1n), item <> items}

def depth_count(items: +List<Stack.StackItem>) -> DepthOut:
  match items:
    case Nil{}:
      DepthOut{0n, Nil{}}
    case Con{h, t}:
      depth_count.add(h, depth_count(t))

def step_depth.push(scan: DepthOut, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, ControlError, Machine>:
  match scan:
    case DepthOut{n, items}:
      Done{push_bytes(depth_bytes(n), Machine{Stack.ScriptStack{items}, alt, frames, else_used, returning, code_separator, halted})}

def step_depth.go(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match stack:
        case Stack.ScriptStack{items}:
          step_depth.push(depth_count(items), alt, frames, else_used, returning, code_separator, halted)

def step_ifdup.item(+t: Bool, +item_bytes: +List<U32>, rest: +List<Stack.StackItem>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, ControlError, Machine>:
  match t:
    case True{}:
      Done{push_bytes(item_bytes, Machine{Stack.ScriptStack{Stack.StackBytes{item_bytes} <> rest}, alt, frames, else_used, returning, code_separator, halted})}
    case False{}:
      Done{Machine{Stack.ScriptStack{Stack.StackBytes{item_bytes} <> rest}, alt, frames, else_used, returning, code_separator, halted}}

def step_ifdup.head(items: +List<Stack.StackItem>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, ControlError, Machine>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{top, rest}:
      +item_bytes = stack_item_bytes(top)
      step_ifdup.item(Num.bool_from_bytes(item_bytes), item_bytes, rest, alt, frames, else_used, returning, code_separator, halted)

def step_ifdup.go(m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match stack:
        case Stack.ScriptStack{items}:
          step_ifdup.head(items, alt, frames, else_used, returning, code_separator, halted)

def step_stack_op(m: Machine, +opcode: U32) -> Result<&2, &2, ControlError, Machine>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match opcode:
        case 107:
          resume_pair.go(StackOps.to_altstack(stack, alt), frames, else_used, returning, code_separator, halted)
        case 108:
          resume_pair.go(StackOps.from_altstack(stack, alt), frames, else_used, returning, code_separator, halted)
        case 109:
          resume_stack.go(StackOps.two_drop(stack), alt, frames, else_used, returning, code_separator, halted)
        case 110:
          resume_stack.go(StackOps.two_dup(stack), alt, frames, else_used, returning, code_separator, halted)
        case 111:
          resume_stack.go(StackOps.three_dup(stack), alt, frames, else_used, returning, code_separator, halted)
        case 112:
          resume_stack.go(StackOps.two_over(stack), alt, frames, else_used, returning, code_separator, halted)
        case 113:
          resume_stack.go(StackOps.two_rot(stack), alt, frames, else_used, returning, code_separator, halted)
        case 114:
          resume_stack.go(StackOps.two_swap(stack), alt, frames, else_used, returning, code_separator, halted)
        case 115:
          step_ifdup.go(Machine{stack, alt, frames, else_used, returning, code_separator, halted})
        case 116:
          step_depth.go(Machine{stack, alt, frames, else_used, returning, code_separator, halted})
        case 117:
          resume_stack.go(StackOps.drop(stack), alt, frames, else_used, returning, code_separator, halted)
        case 118:
          resume_stack.go(StackOps.dup(stack), alt, frames, else_used, returning, code_separator, halted)
        case 119:
          resume_stack.go(StackOps.nip(stack), alt, frames, else_used, returning, code_separator, halted)
        case 120:
          resume_stack.go(StackOps.over(stack), alt, frames, else_used, returning, code_separator, halted)
        case 121:
          resume_stack.go(StackOps.pick(stack), alt, frames, else_used, returning, code_separator, halted)
        case 122:
          resume_stack.go(StackOps.roll(stack), alt, frames, else_used, returning, code_separator, halted)
        case 123:
          resume_stack.go(StackOps.rot(stack), alt, frames, else_used, returning, code_separator, halted)
        case 124:
          resume_stack.go(StackOps.swap(stack), alt, frames, else_used, returning, code_separator, halted)
        case 125:
          resume_stack.go(StackOps.tuck(stack), alt, frames, else_used, returning, code_separator, halted)
        case _:
          Fail{UnsupportedOpcode{opcode}}

# --------------------------------------------------------------------------
# Instruction dispatch (delimiters in every mode; the rest executing only)
# --------------------------------------------------------------------------

def step_executing.opcode(+opcode: U32, m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match opcode:
    case 97:
      Done{m}
    case 105:
      step_verify(m)
    case 106:
      step_return(m)
    case _:
      step_stack_op(m, opcode)

def frame_machine.exec(pair: ExecPair, +opcode: U32) -> Result<&2, &2, ControlError, Machine>:
  match pair:
    case ExecPair{exec, machine}:
      match exec:
        case True{}:
          step_executing.opcode(opcode, machine)
        case False{}:
          match machine:
            case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              Done{Machine{stack, alt, frames, else_used, returning, code_separator, halted}}

def frame_machine.object_code(+opcode: U32, m: Machine) -> Result<&2, &2, ControlError, Machine>:
  match opcode:
    case 99:
      step_if(False{}, m)
    case 100:
      step_if(True{}, m)
    case 103:
      step_else(m)
    case 104:
      step_endif(m)
    case _:
      frame_machine.exec(machine_exec(m), opcode)

def step_instruction.exec_push(pair: ExecPair, +bytes: +List<U32>) -> Machine:
  match pair:
    case ExecPair{exec, machine}:
      match exec:
        case True{}:
          match machine:
            case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              push_bytes(bytes, Machine{stack, alt, frames, else_used, returning, code_separator, halted})
        case False{}:
          machine

def step_instruction.exec_cs(pair: ExecPair, +offset: U32) -> Machine:
  match pair:
    case ExecPair{exec, machine}:
      match exec:
        case True{}:
          match machine:
            case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              set_code_separator(offset, Machine{stack, alt, frames, else_used, returning, code_separator, halted})
        case False{}:
          machine

def step_instruction(m: Machine, instr: ScriptBin.Instruction) -> Result<&2, &2, ControlError, Machine>:
  match instr:
    case ScriptBin.SmallInt{opcode, offset}:
      Done{step_instruction.exec_push(machine_exec(m), small_int_bytes(opcode))}
    case ScriptBin.CodeSeparator{offset}:
      Done{step_instruction.exec_cs(machine_exec(m), offset)}
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      Done{step_instruction.exec_push(machine_exec(m), data)}
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      frame_machine.object_code(opcode, m)
    case ScriptBin.ReturnTail{data, offset}:
      Fail{UnsupportedOpcode{255}}

# --------------------------------------------------------------------------
# The run loop (fuel = remaining instructions) and final truth
# --------------------------------------------------------------------------

def run_finish(m: Machine) -> Result<&2, &2, ControlError, ScriptSummary>:
  match m:
    case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match frames:
        case Con{_, _}:
          Fail{Unterminated{}}
        case Nil{}:
          Done{ScriptSummary{stack, code_separator}}

def run_script.finish(r: Result<&2, &2, ControlError, Machine>) -> Result<&2, &2, ControlError, ScriptSummary>:
  match r:
    case Done{m1}:
      run_finish(m1)
    case Fail{e}:
      Fail{e}

# eval.bend-style single recursive worker: the fuel shrinks left to right;
# a halted machine always finishes with Done, never with WorkLimit, even
# when the fuel is exactly exhausted by the halt.
def run_script.go(fuel: Nat, r: Result<&2, &2, ControlError, Machine>, +remaining: +List<ScriptBin.Instruction>) -> Result<&2, &2, ControlError, ScriptSummary>:
  match fuel:
    case 0n:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{m}:
          match m:
            case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              match halted:
                case True{}:
                  run_script.finish(Done{Machine{stack, alt, frames, else_used, returning, code_separator, halted}})
                case False{}:
                  match remaining:
                    case Nil{}:
                      run_script.finish(Done{Machine{stack, alt, frames, else_used, returning, code_separator, False{}}})
                    case _ <> _:
                      Fail{WorkLimit{}}
    case 1n+q:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{m}:
          match m:
            case Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              match halted:
                case True{}:
                  run_script.finish(Done{Machine{stack, alt, frames, else_used, returning, code_separator, halted}})
                case False{}:
                  match remaining:
                    case Nil{}:
                      run_script.finish(Done{Machine{stack, alt, frames, else_used, returning, code_separator, False{}}})
                    case h <> t:
                      run_script.go(q, step_instruction(Machine{stack, alt, frames, else_used, returning, code_separator, False{}}, h), t)

def run_script(fuel: Nat, +instructions: +List<ScriptBin.Instruction>, m: Machine) -> Result<&2, &2, ControlError, ScriptSummary>:
  run_script.go(fuel, Done{m}, instructions)

def final_truth(stack: Stack.ScriptStack) -> Bool:
  match stack:
    case Stack.ScriptStack{items}:
      match items:
        case Nil{}:
          False{}
        case Con{top, _}:
          match top:
            case Stack.StackBytes{bytes}:
              Num.bool_from_bytes(bytes)

def evaluate_spend.lock(r: Result<&2, &2, ControlError, ScriptSummary>, +unlock_code_separator: Maybe<&2, U32>) -> Result<&2, &2, ControlError, SpendFinal>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{summary_lock}:
      match summary_lock:
        case ScriptSummary{lock_stack, lock_code_separator}:
          Done{SpendFinal{final_truth(lock_stack), unlock_code_separator, lock_code_separator}}

def evaluate_spend.unlock(r: Result<&2, &2, ControlError, ScriptSummary>, +lock_fuel: Nat, +locking: +List<ScriptBin.Instruction>) -> Result<&2, &2, ControlError, SpendFinal>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{summary_unlock}:
      match summary_unlock:
        case ScriptSummary{unlock_stack, unlock_code_separator}:
          evaluate_spend.lock(run_script(lock_fuel, locking, Machine{unlock_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}), unlock_code_separator)

def evaluate_spend(+unlock_fuel: Nat, +lock_fuel: Nat, +unlocking: +List<ScriptBin.Instruction>, +locking: +List<ScriptBin.Instruction>) -> Result<&2, &2, ControlError, SpendFinal>:
  evaluate_spend.unlock(run_script(unlock_fuel, unlocking, empty_machine()), lock_fuel, locking)
