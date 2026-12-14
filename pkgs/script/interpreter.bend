import Base
import ./binary.bend as ScriptBin
import ./control.bend as Control
import ./stack.bend as Stack
import ./stack_ops.bend as StackOps
import ./number.bend as Num
import ./arithmetic.bend as Arithmetic
import ./byte_ops.bend as ByteOps
import ../primitives/hash_extra.bend as HashExtra
import ./signature_ops.bend as SigOps

# ==============================================================================
# composed real Script execution machine (bsv-plan-script-engine)
#
# Composes binary parsing, the control/flow layer (frames, code separators,
# two-context unlocking -> locking sequencing, final truth), stack operations,
# checked signed numeric and comparison opcodes, splice/equality/bitwise
# opcodes, the Script-profile hash opcodes, and the real signature opcodes
# (CHECKSIG/CHECKMULTISIG against an authenticated SigContext) into one pure
# step machine with an explicit engine context.
#
# Engine context (explicit, not scattered):
#   Policy      -- the signature flags and the post-Genesis or Chronicle
#                  numeric profile; PolicyWithMinimal also enables minimal
#                  Script-number decoding
#   WorkBudget  -- instruction budget (fuel), counted in executed instructions
#                  (SmallInt/Push/CodeSeparator/ObjectCode alike); running
#                  out yields the RESOURCELIMIT terminal, never Invalid,
#                  never Verified
#   sig_context -- optional authenticated SigContext; signature opcodes without
#                  it fail UNTERMINAL-typed as Unsup{MissingContext{}},
#                  never as a consensus-invalid spend
#
# Terminal outcomes (constructors, see LAWS bsv_plan_script_engine_terminal_*):
#   Verified{spend}     -- the locking stack ended with a truthy top AFTER the
#                          full unlocking + locking sequence ran; carries the
#                          SpendFinal (both code-separator positions)
#   Invalid{failure}    -- the machine ran and failed verification/execution
#                          (Flow/Numeric/Byte/Signature causes, or
#                          FalseFinalTop{} for a falsy/empty final top)
#   Unsupported{what}   -- missing authenticated transaction context or an
#                          active opcode whose execution is unavailable.
#                          Disabled and unknown executed opcodes are invalid.
#   ResourceLimit{}     -- the budget ran out
#
# An object opcode inside a nonexecuting IF/ELSE branch is skipped. The IF,
# ELSE and ENDIF delimiters still update the frame machine. CODESEPARATOR
# offsets advance only when a separator actually executes.
#
# OP_ROT is dispatched through the canonical stack operation
# (StackOps.rot, i.e. items [x,y,z] -> [z,x,y]; for a top-first stack
# [3,2,1] -> [1,3,2]). The legacy inverse-rotation branch in the toy
# evaluator is NEVER routed here; the toy evaluator (pkgs/script/eval.bend)
# is retained unchanged for existing laws.
#
# BRC-106 enables CAT and INVERT in both profiles. 2MUL and 2DIV
# activate with Chronicle, as do the splice aliases at 179 through 181.
#
# Honest limits:
#   * UPGRADE-HEIGHT SELECTION is NOT implemented: activation is the caller's
#     Policy record; this machine is height-free like the modules it composes.
#   * The instruction budget and NUM2BIN's local output cap are resource
#     limits. Numeric operands also have their era-specific byte-length cap.
#   * Nonminimal pushes and MINIMALIF are separate from Script-number
#     minimality and remain outside this optional numeric policy.
#   * An opcode executing with a Stack.StackItem whose bytes are not legal
#     script numbers fails via the leaf modules' typed errors (Numeric/Byte);
#     those are Invalid-class, not Unsupported.
#   * EQUALVERIFY / NUMEQUALVERIFY raise Flow{VerifyFailed{}} (consensus),
#     like OP_VERIFY.
# ==============================================================================

# --- engine context ---

type Policy is Data:
  Policy{chronicle_enabled: Bool, nullfail: Bool, require_low_s: Bool, null_dummy: Bool}
  PolicyWithMinimal{chronicle_enabled: Bool, nullfail: Bool, require_low_s: Bool, null_dummy: Bool, require_minimal: Bool}

type WorkBudget is Data:
  WorkBudget{remaining: Nat}

type EngineContext is Data:
  EngineContext{policy: Policy, budget: WorkBudget, sig_context: Maybe<&2, SigOps.SigContext>}

# --- terminals and carriers ---

type ScriptFailure is Data:
  Flow{what: Control.ControlError}
  Numeric{what: Arithmetic.ArithError}
  Byte{what: ByteOps.ByteOpError}
  Signature{what: SigOps.SigOpError}
  FalseFinalTop{}

type UnsupportedThing is Data:
  Opcode{opcode: U32}
  MissingContext{}

type Terminal is Data:
  Verified{spend: Control.SpendFinal}
  Invalid{failure: ScriptFailure}
  Unsupported{what: UnsupportedThing}
  ResourceLimit{}

type EngineFailure is Data:
  Failure{failure: ScriptFailure}
  Unsup{what: UnsupportedThing}

type Pop1 is Data:
  Pop1{bytes: +List<U32>, rest: Stack.ScriptStack}

type Pop2 is Data:
  Pop2{deeper: +List<U32>, top: +List<U32>, rest: Stack.ScriptStack}

type Pop3 is Data:
  Pop3{first: +List<U32>, second: +List<U32>, third: +List<U32>, rest: Stack.ScriptStack}

# --- small helpers (callees first) ---

def policy_chron(policy: Policy) -> Bool:
  match policy:
    case Policy{chronicle_enabled, nullfail, require_low_s, null_dummy}:
      chronicle_enabled
    case PolicyWithMinimal{chronicle_enabled, nullfail, require_low_s, null_dummy, require_minimal}:
      chronicle_enabled

def policy_minimal(policy: Policy) -> Bool:
  match policy:
    case Policy{chronicle_enabled, nullfail, require_low_s, null_dummy}:
      False{}
    case PolicyWithMinimal{chronicle_enabled, nullfail, require_low_s, null_dummy, require_minimal}:
      require_minimal

def engine_policy(+ctx: EngineContext) -> Policy:
  match ctx:
    case EngineContext{policy, budget, sig_context}:
      policy

def chronicle_of(+ctx: EngineContext) -> Bool:
  match ctx:
    case EngineContext{policy, budget, sig_context}:
      policy_chron(policy)

def flow_fail(e: Control.ControlError) -> EngineFailure:
  Failure{Flow{e}}

def numeric_fail(e: Arithmetic.ArithError) -> EngineFailure:
  Failure{Numeric{e}}

def byte_fail(e: ByteOps.ByteOpError) -> EngineFailure:
  Failure{Byte{e}}

def sig_fail(e: SigOps.SigOpError) -> EngineFailure:
  Failure{Signature{e}}

def stack_item_bytes(item: Stack.StackItem) -> +List<U32>:
  match item:
    case Stack.StackBytes{bytes}:
      bytes

def unit_bytes(ok: Bool) -> +List<U32>:
  match ok:
    case True{}:
      [1]
    case False{}:
      Nil{}

def stack_of(+rest: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Control.Machine:
  Control.Machine{rest, alt, frames, else_used, returning, code_separator, halted}

def push_bytes(+bs: +List<U32>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack) -> Control.Machine:
  Control.Machine{Stack.push(rest, Stack.StackBytes{bs}), alt, frames, else_used, returning, code_separator, halted}

def push_bool(ok: Bool, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack) -> Control.Machine:
  push_bytes(unit_bytes(ok), alt, frames, else_used, returning, code_separator, halted, rest)

def verify_bool(ok: Bool, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match ok:
    case True{}:
      Done{stack_of(rest, alt, frames, else_used, returning, code_separator, halted)}
    case False{}:
      Fail{flow_fail(Control.VerifyFailed{})}

def arith_unary(+opcode: U32, +a: +List<U32>) -> Result<&2, &2, Arithmetic.ArithError, +List<U32>>:
  match opcode:
    case 139:
      Done{Arithmetic.op_1add(a)}
    case 140:
      Done{Arithmetic.op_1sub(a)}
    case 141:
      Done{Arithmetic.op_2mul(a)}
    case 142:
      Done{Arithmetic.op_2div(a)}
    case 143:
      Done{Arithmetic.op_negate(a)}
    case 144:
      Done{Arithmetic.op_abs(a)}
    case _:
      Done{a}

def arith_binary(+opcode: U32, +a: +List<U32>, +b: +List<U32>) -> Result<&2, &2, Arithmetic.ArithError, +List<U32>>:
  match opcode:
    case 147:
      Done{Arithmetic.op_add(a, b)}
    case 148:
      Done{Arithmetic.op_sub(a, b)}
    case 149:
      Done{Arithmetic.op_mul(a, b)}
    case 150:
      Arithmetic.op_div(a, b)
    case 151:
      Arithmetic.op_mod(a, b)
    case 163:
      Done{Arithmetic.op_min(a, b)}
    case 164:
      Done{Arithmetic.op_max(a, b)}
    case _:
      Done{a}

def resume_numeric(r: Result<&2, &2, Arithmetic.ArithError, +List<U32>>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match r:
    case Done{bs}:
      Done{push_bytes(bs, alt, frames, else_used, returning, code_separator, halted, rest)}
    case Fail{e}:
      Fail{numeric_fail(e)}

def push_pair(+first: +List<U32>, +second: +List<U32>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack) -> Control.Machine:
  Control.Machine{Stack.push(Stack.push(rest, Stack.StackBytes{first}), Stack.StackBytes{second}), alt, frames, else_used, returning, code_separator, halted}

def resume_byte(r: Result<&2, &2, ByteOps.ByteOpError, +List<U32>>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match r:
    case Done{bs}:
      Done{push_bytes(bs, alt, frames, else_used, returning, code_separator, halted, rest)}
    case Fail{e}:
      Fail{byte_fail(e)}

def resume_byte_pair(r: Result<&2, &2, ByteOps.ByteOpError, ByteOps.SplitPair>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, rest: Stack.ScriptStack) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match r:
    case Done{pair}:
      match pair:
        case ByteOps.SplitPair{left, right}:
          Done{push_pair(left, right, alt, frames, else_used, returning, code_separator, halted, rest)}
    case Fail{e}:
      Fail{byte_fail(e)}

# --- pop helpers ---

def stack_pop1.go(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>) -> Maybe<Pop1>:
  match m:
    case None{}:
      None{}
    case Some{pair}:
      match pair:
        case (item, rest):
          Some{Pop1{stack_item_bytes(item), rest}}

def stack_pop1(+stack: Stack.ScriptStack) -> Maybe<Pop1>:
  stack_pop1.go(Stack.pop(stack))

def stack_pop2.third(+rest1: Stack.ScriptStack, +tb: +List<U32>, m: Maybe<(Stack.StackItem & Stack.ScriptStack)>) -> Maybe<Pop2>:
  match m:
    case None{}:
      None{}
    case Some{pair}:
      match pair:
        case (deeper_item, rest2):
          Some{Pop2{stack_item_bytes(deeper_item), tb, rest2}}

def stack_pop2.second(+rest1: Stack.ScriptStack, +tb: +List<U32>) -> Maybe<Pop2>:
  stack_pop2.third(rest1, tb, Stack.pop(rest1))

def stack_pop2.go(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>) -> Maybe<Pop2>:
  match m:
    case None{}:
      None{}
    case Some{pair}:
      match pair:
        case (top_item, rest1):
          stack_pop2.second(rest1, stack_item_bytes(top_item))

def stack_pop2(+stack: Stack.ScriptStack) -> Maybe<Pop2>:
  stack_pop2.go(Stack.pop(stack))

def stack_pop3.fourth(+third: +List<U32>, +second: +List<U32>, m: Maybe<(Stack.StackItem & Stack.ScriptStack)>) -> Maybe<Pop3>:
  match m:
    case None{}:
      None{}
    case Some{pair}:
      match pair:
        case (first_item, rest3):
          Some{Pop3{stack_item_bytes(first_item), second, third, rest3}}

def stack_pop3.third(+rest1: Stack.ScriptStack, +third: +List<U32>, m: Maybe<(Stack.StackItem & Stack.ScriptStack)>) -> Maybe<Pop3>:
  match m:
    case None{}:
      None{}
    case Some{pair}:
      match pair:
        case (second_item, rest2):
          stack_pop3.fourth(third, stack_item_bytes(second_item), Stack.pop(rest2))

def stack_pop3.second(+rest1: Stack.ScriptStack, +third: +List<U32>) -> Maybe<Pop3>:
  stack_pop3.third(rest1, third, Stack.pop(rest1))

def stack_pop3.go(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>) -> Maybe<Pop3>:
  match m:
    case None{}:
      None{}
    case Some{pair}:
      match pair:
        case (third_item, rest1):
          stack_pop3.second(rest1, stack_item_bytes(third_item))

def stack_pop3(+stack: Stack.ScriptStack) -> Maybe<Pop3>:
  stack_pop3.go(Stack.pop(stack))

# --- Chronicle-gated opcodes fail closed to Unsupported ---

# --- numeric exec arms (parts-threaded) ---

def exec_num_unary.arm(alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, pop: Maybe<Pop1>, +opcode: U32) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match pop:
    case None{}:
      Fail{flow_fail(Control.Underflow{})}
    case Some{p}:
      match p:
        case Pop1{bytes, rest}:
          match opcode:
            case 145:
              Done{push_bool(Arithmetic.op_not(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 146:
              Done{push_bool(Arithmetic.op_0notequal(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case _:
              resume_numeric(arith_unary(opcode, bytes), alt, frames, else_used, returning, code_separator, halted, rest)

def gate_num_chron(alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, chron: Bool, pop: Maybe<Pop1>, +opcode: U32) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match chron:
    case True{}:
      exec_num_unary.arm(alt, frames, else_used, returning, code_separator, halted, pop, opcode)
    case False{}:
      Fail{flow_fail(Control.UnsupportedOpcode{opcode})}

def exec_num_unary.go(alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, pop: Maybe<Pop1>, +opcode: U32, chron: Bool) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match opcode:
    case 141:
      gate_num_chron(alt, frames, else_used, returning, code_separator, halted, chron, pop, opcode)
    case 142:
      gate_num_chron(alt, frames, else_used, returning, code_separator, halted, chron, pop, opcode)
    case _:
      exec_num_unary.arm(alt, frames, else_used, returning, code_separator, halted, pop, opcode)

def exec_num_unary(+opcode: U32, m: Control.Machine, +ctx: EngineContext) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      exec_num_unary.go(alt, frames, else_used, returning, code_separator, halted, stack_pop1(stack), opcode, chronicle_of(ctx))

def exec_num_binary.arm(alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, pop: Maybe<Pop2>, +opcode: U32) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match pop:
    case None{}:
      Fail{flow_fail(Control.Underflow{})}
    case Some{p}:
      match p:
        case Pop2{deeper, top, rest}:
          match opcode:
            case 154:
              Done{push_bool(Arithmetic.op_booland(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 155:
              Done{push_bool(Arithmetic.op_boolor(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 156:
              Done{push_bool(Arithmetic.op_numequal(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 157:
              verify_bool(Arithmetic.op_numequal(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 158:
              Done{push_bool(Arithmetic.op_numnotequal(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 159:
              Done{push_bool(Arithmetic.op_lessthan(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 160:
              Done{push_bool(Arithmetic.op_greaterthan(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 161:
              Done{push_bool(Arithmetic.op_lessthanorequal(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 162:
              Done{push_bool(Arithmetic.op_greaterorequal(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case _:
              resume_numeric(arith_binary(opcode, deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)

def exec_num_binary(+opcode: U32, m: Control.Machine) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      exec_num_binary.arm(alt, frames, else_used, returning, code_separator, halted, stack_pop2(stack), opcode)

# OP_WITHIN takes (x, min, max): x deeper, max on top
def exec_num_within.arm(alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, pop: Maybe<Pop3>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match pop:
    case None{}:
      Fail{flow_fail(Control.Underflow{})}
    case Some{p}:
      match p:
        case Pop3{first, second, third, rest}:
          Done{push_bool(Arithmetic.op_within(first, second, third), alt, frames, else_used, returning, code_separator, halted, rest)}

def exec_num_within(m: Control.Machine) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      exec_num_within.arm(alt, frames, else_used, returning, code_separator, halted, stack_pop3(stack))

# --- byte-op exec arms (parts-threaded) ---

def exec_byte_unary.arm(alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, pop: Maybe<Pop1>, +opcode: U32, max_bytes: U32) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match pop:
    case None{}:
      Fail{flow_fail(Control.Underflow{})}
    case Some{p}:
      match p:
        case Pop1{+bytes, rest}:
          match opcode:
            case 129:
              resume_byte(ByteOps.op_bin2num_checked(bytes, max_bytes), alt, frames, else_used, returning, code_separator, halted, rest)
            case 130:
              Done{push_bytes(ByteOps.op_size(bytes), alt, frames, else_used, returning, code_separator, halted, Stack.push(rest, Stack.StackBytes{bytes}))}
            case 131:
              Done{push_bytes(ByteOps.op_invert(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 166:
              Done{push_bytes(HashExtra.op_ripemd160(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 167:
              Done{push_bytes(HashExtra.op_sha1(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 168:
              Done{push_bytes(HashExtra.op_sha256(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 169:
              Done{push_bytes(HashExtra.op_hash160(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 170:
              Done{push_bytes(HashExtra.op_hash256(bytes), alt, frames, else_used, returning, code_separator, halted, rest)}
            case _:
              Fail{flow_fail(Control.UnsupportedOpcode{opcode})}

def exec_byte_unary(+opcode: U32, m: Control.Machine, +ctx: EngineContext) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      exec_byte_unary.arm(alt, frames, else_used, returning, code_separator, halted, stack_pop1(stack), opcode, Num.era_max_bytes(chronicle_of(ctx)))

def exec_byte_binary.arm(alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool, pop: Maybe<Pop2>, +opcode: U32) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match pop:
    case None{}:
      Fail{flow_fail(Control.Underflow{})}
    case Some{p}:
      match p:
        case Pop2{deeper, top, rest}:
          match opcode:
            case 126:
              resume_byte(ByteOps.op_cat(4294967295, deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 127:
              resume_byte_pair(ByteOps.op_split(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 128:
              resume_byte(ByteOps.op_num2bin(top, deeper), alt, frames, else_used, returning, code_separator, halted, rest)
            case 132:
              resume_byte(ByteOps.op_and(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 133:
              resume_byte(ByteOps.op_or(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 134:
              resume_byte(ByteOps.op_xor(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 152:
              resume_byte(ByteOps.op_lshift(top, deeper), alt, frames, else_used, returning, code_separator, halted, rest)
            case 153:
              resume_byte(ByteOps.op_rshift(top, deeper), alt, frames, else_used, returning, code_separator, halted, rest)
            case 180:
              resume_byte(ByteOps.op_left(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 181:
              resume_byte(ByteOps.op_right(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case 135:
              Done{push_bool(ByteOps.op_equal(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)}
            case 136:
              verify_bool(ByteOps.op_equal(deeper, top), alt, frames, else_used, returning, code_separator, halted, rest)
            case _:
              Fail{flow_fail(Control.UnsupportedOpcode{opcode})}

def exec_byte_binary(+opcode: U32, m: Control.Machine) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      exec_byte_binary.arm(alt, frames, else_used, returning, code_separator, halted, stack_pop2(stack), opcode)

def exec_substr.go(pop: Maybe<Pop3>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match pop:
    case None{}:
      Fail{flow_fail(Control.Underflow{})}
    case Some{Pop3{buf, offset, len, rest}}:
      resume_byte(ByteOps.op_substr(buf, offset, len), alt, frames, else_used, returning, code_separator, halted, rest)

def exec_substr(m: Control.Machine) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      exec_substr.go(stack_pop3(stack), alt, frames, else_used, returning, code_separator, halted)

# --- signature arms (require an authenticated SigContext) ---

def sig_resume_parts(r: Result<&2, &2, SigOps.SigOpError, Stack.ScriptStack>, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, +code_separator: Maybe<&2, U32>, halted: Bool) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match r:
    case Done{s}:
      Done{Control.Machine{s, alt, frames, else_used, returning, code_separator, halted}}
    case Fail{e}:
      Fail{sig_fail(e)}

def sig_ctx_with_sep(+sctx: SigOps.SigContext, +code_separator: Maybe<&2, U32>) -> SigOps.SigContext:
  match sctx:
    case SigOps.SigContext{fork_id_enabled, ignore_chronicle, nullfail, require_low_s, chronicle_enabled, null_dummy, version, locktime, inputs, outputs, input_index, script, code_separator_unused, source_satoshis}:
      SigOps.SigContext{fork_id_enabled, ignore_chronicle, nullfail, require_low_s, chronicle_enabled, null_dummy, version, locktime, inputs, outputs, input_index, script, code_separator, source_satoshis}

def carry_cs(+code_separator: Maybe<&2, U32>, stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, halted: Bool, +sctx: SigOps.SigContext) -> Result<&2, &2, EngineFailure, Control.Machine>:
  sig_resume_parts(SigOps.checksig(stack, sig_ctx_with_sep(sctx, code_separator)), alt, frames, else_used, returning, code_separator, halted)

def carry_cv(+code_separator: Maybe<&2, U32>, stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, halted: Bool, +sctx: SigOps.SigContext) -> Result<&2, &2, EngineFailure, Control.Machine>:
  sig_resume_parts(SigOps.checksigverify(stack, sig_ctx_with_sep(sctx, code_separator)), alt, frames, else_used, returning, code_separator, halted)

def carry_ms(+code_separator: Maybe<&2, U32>, stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, halted: Bool, +sctx: SigOps.SigContext, +numbers: SigOps.CountPolicy) -> Result<&2, &2, EngineFailure, Control.Machine>:
  sig_resume_parts(SigOps.msig_flow(stack, sig_ctx_with_sep(sctx, code_separator), False{}, numbers), alt, frames, else_used, returning, code_separator, halted)

def carry_mv(+code_separator: Maybe<&2, U32>, stack: Stack.ScriptStack, alt: Stack.ScriptStack, frames: +List<Bool>, else_used: +List<Bool>, returning: Bool, halted: Bool, +sctx: SigOps.SigContext, +numbers: SigOps.CountPolicy) -> Result<&2, &2, EngineFailure, Control.Machine>:
  sig_resume_parts(SigOps.msig_flow(stack, sig_ctx_with_sep(sctx, code_separator), True{}, numbers), alt, frames, else_used, returning, code_separator, halted)

def exec_sig.cs(m: Control.Machine, +sctx: SigOps.SigContext) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      carry_cs(code_separator, stack, alt, frames, else_used, returning, halted, sctx)

def exec_sig.cv(m: Control.Machine, +sctx: SigOps.SigContext) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      carry_cv(code_separator, stack, alt, frames, else_used, returning, halted, sctx)

def exec_sig.ms(m: Control.Machine, +sctx: SigOps.SigContext, +numbers: SigOps.CountPolicy) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      carry_ms(code_separator, stack, alt, frames, else_used, returning, halted, sctx, numbers)

def exec_sig.mv(m: Control.Machine, +sctx: SigOps.SigContext, +numbers: SigOps.CountPolicy) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      carry_mv(code_separator, stack, alt, frames, else_used, returning, halted, sctx, numbers)

def exec_sig_inner(+opcode: U32, m: Control.Machine, +sctx: SigOps.SigContext, +numbers: SigOps.CountPolicy) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match opcode:
    case 172:
      exec_sig.cs(m, sctx)
    case 173:
      exec_sig.cv(m, sctx)
    case 174:
      exec_sig.ms(m, sctx, numbers)
    case 175:
      exec_sig.mv(m, sctx, numbers)
    case _:
      Fail{flow_fail(Control.UnsupportedOpcode{opcode})}

def exec_sig_maybe(+opcode: U32, m: Control.Machine, +opt: Maybe<&2, SigOps.SigContext>, +numbers: SigOps.CountPolicy) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match opt:
    case None{}:
      Fail{Unsup{MissingContext{}}}
    case Some{sctx}:
      exec_sig_inner(opcode, m, sctx, numbers)

def exec_sig(+opcode: U32, m: Control.Machine, +sctx: Maybe<&2, SigOps.SigContext>, +numbers: SigOps.CountPolicy) -> Result<&2, &2, EngineFailure, Control.Machine>:
  exec_sig_maybe(opcode, m, sctx, numbers)

# --- extended dispatch (executing set; all others fail closed) ---

def is_extended(+opcode: U32) -> Bool:
  match opcode:
    case 98:
      True{}
    case 126:
      True{}
    case 127:
      True{}
    case 128:
      True{}
    case 129:
      True{}
    case 130:
      True{}
    case 131:
      True{}
    case 132:
      True{}
    case 133:
      True{}
    case 134:
      True{}
    case 135:
      True{}
    case 136:
      True{}
    case 139:
      True{}
    case 140:
      True{}
    case 141:
      True{}
    case 142:
      True{}
    case 143:
      True{}
    case 144:
      True{}
    case 145:
      True{}
    case 146:
      True{}
    case 147:
      True{}
    case 148:
      True{}
    case 149:
      True{}
    case 150:
      True{}
    case 151:
      True{}
    case 152:
      True{}
    case 153:
      True{}
    case 154:
      True{}
    case 155:
      True{}
    case 156:
      True{}
    case 157:
      True{}
    case 158:
      True{}
    case 159:
      True{}
    case 160:
      True{}
    case 161:
      True{}
    case 162:
      True{}
    case 163:
      True{}
    case 164:
      True{}
    case 165:
      True{}
    case 166:
      True{}
    case 167:
      True{}
    case 168:
      True{}
    case 169:
      True{}
    case 170:
      True{}
    case 172:
      True{}
    case 173:
      True{}
    case 174:
      True{}
    case 175:
      True{}
    case 179:
      True{}
    case 180:
      True{}
    case 181:
      True{}
    case _:
      False{}

def sig_numbers(+ctx: EngineContext) -> SigOps.CountPolicy:
  +pol = engine_policy(ctx)
  SigOps.CountPolicy{policy_minimal(pol), Num.era_max_bytes(policy_chron(pol))}

def unavailable_version_op(active: Bool, +opcode: U32) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match active:
    case True{}:
      Fail{Unsup{Opcode{opcode}}}
    case False{}:
      Fail{flow_fail(Control.UnsupportedOpcode{opcode})}

def exec_extended(+opcode: U32, m: Control.Machine, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match opcode:
    case 98:
      unavailable_version_op(chronicle_of(ctx), opcode)
    case 126:
      exec_byte_binary(126, m)
    case 127:
      exec_byte_binary(127, m)
    case 128:
      exec_byte_binary(128, m)
    case 129:
      exec_byte_unary(129, m, ctx)
    case 130:
      exec_byte_unary(130, m, ctx)
    case 131:
      exec_byte_unary(131, m, ctx)
    case 132:
      exec_byte_binary(132, m)
    case 133:
      exec_byte_binary(133, m)
    case 134:
      exec_byte_binary(134, m)
    case 135:
      exec_byte_binary(135, m)
    case 136:
      exec_byte_binary(136, m)
    case 139:
      exec_num_unary(139, m, ctx)
    case 140:
      exec_num_unary(140, m, ctx)
    case 141:
      exec_num_unary(141, m, ctx)
    case 142:
      exec_num_unary(142, m, ctx)
    case 143:
      exec_num_unary(143, m, ctx)
    case 144:
      exec_num_unary(144, m, ctx)
    case 145:
      exec_num_unary(145, m, ctx)
    case 146:
      exec_num_unary(146, m, ctx)
    case 147:
      exec_num_binary(147, m)
    case 148:
      exec_num_binary(148, m)
    case 149:
      exec_num_binary(149, m)
    case 150:
      exec_num_binary(150, m)
    case 151:
      exec_num_binary(151, m)
    case 152:
      exec_byte_binary(152, m)
    case 153:
      exec_byte_binary(153, m)
    case 154:
      exec_num_binary(154, m)
    case 155:
      exec_num_binary(155, m)
    case 156:
      exec_num_binary(156, m)
    case 157:
      exec_num_binary(157, m)
    case 158:
      exec_num_binary(158, m)
    case 159:
      exec_num_binary(159, m)
    case 160:
      exec_num_binary(160, m)
    case 161:
      exec_num_binary(161, m)
    case 162:
      exec_num_binary(162, m)
    case 163:
      exec_num_binary(163, m)
    case 164:
      exec_num_binary(164, m)
    case 165:
      exec_num_within(m)
    case 166:
      exec_byte_unary(166, m, ctx)
    case 167:
      exec_byte_unary(167, m, ctx)
    case 168:
      exec_byte_unary(168, m, ctx)
    case 169:
      exec_byte_unary(169, m, ctx)
    case 170:
      exec_byte_unary(170, m, ctx)
    case 172:
      exec_sig(172, m, sctx, sig_numbers(ctx))
    case 173:
      exec_sig(173, m, sctx, sig_numbers(ctx))
    case 174:
      exec_sig(174, m, sctx, sig_numbers(ctx))
    case 175:
      exec_sig(175, m, sctx, sig_numbers(ctx))
    case 179:
      exec_substr(m)
    case 180:
      exec_byte_binary(180, m)
    case 181:
      exec_byte_binary(181, m)
    case _:
      Fail{flow_fail(Control.UnsupportedOpcode{opcode})}

def map_flow_object(r: Result<&2, &2, Control.ControlError, Control.Machine>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match r:
    case Done{m2}:
      Done{m2}
    case Fail{e}:
      Fail{flow_fail(e)}

def checked_operand_count(+opcode: U32) -> Nat:
  match opcode:
    case 121:
      1n
    case 122:
      1n
    case 127:
      1n
    case 128:
      1n
    case 139:
      1n
    case 140:
      1n
    case 141:
      1n
    case 142:
      1n
    case 143:
      1n
    case 144:
      1n
    case 145:
      1n
    case 146:
      1n
    case 152:
      1n
    case 153:
      1n
    case 180:
      1n
    case 181:
      1n
    case 147:
      2n
    case 148:
      2n
    case 149:
      2n
    case 150:
      2n
    case 151:
      2n
    case 154:
      2n
    case 155:
      2n
    case 156:
      2n
    case 157:
      2n
    case 158:
      2n
    case 159:
      2n
    case 160:
      2n
    case 161:
      2n
    case 162:
      2n
    case 163:
      2n
    case 164:
      2n
    case 179:
      2n
    case 165:
      3n
    case _:
      0n

def chronicle_splice(+opcode: U32) -> Bool:
  (U32.is_le(179, opcode) && U32.is_le(opcode, 181))

def is_nop(+opcode: U32, +chronicle: Bool) -> Bool:
  (U32.is_eq(opcode, 97) || (U32.is_le(176, opcode) && U32.is_le(opcode, 188) && Num.bool_not(chronicle && chronicle_splice(opcode))))

def exec_extended.checked(error: Maybe<Num.NumError>, ext: Bool, +opcode: U32, m: Control.Machine, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match error:
    case Some{e}:
      Fail{numeric_fail(Arithmetic.BadNumber{e})}
    case None{}:
      match ext:
        case True{}:
          exec_extended(opcode, m, ctx, sctx)
        case False{}:
          map_flow_object(Control.frame_machine.object_code(opcode, m))

def exec_checked(+opcode: U32, m: Control.Machine, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match m:
    case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
      match stack:
        case Stack.ScriptStack{+items}:
          +pol = engine_policy(ctx)
          +cap = Num.era_max_bytes(policy_chron(pol))
          error = Arithmetic.check_operands(checked_operand_count(opcode), items, policy_minimal(pol), cap)
          exec_extended.checked(error, is_extended(opcode), opcode, Control.Machine{Stack.ScriptStack{items}, alt, frames, else_used, returning, code_separator, halted}, ctx, sctx)

def exec_object.gated(pair: Control.ExecPair, +opcode: U32, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match pair:
    case Control.ExecPair{exec, machine}:
      match exec:
        case True{}:
          exec_checked(opcode, machine, ctx, sctx)
        case False{}:
          Done{machine}

# Chronicle VERIF/VERNOTIF are conditional delimiters. Even a skipped
# instance can change frame structure.
def exec_version_flow(active: Bool, +opcode: U32, m: Control.Machine, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match active:
    case True{}:
      unavailable_version_op(True{}, opcode)
    case False{}:
      exec_object.gated(Control.machine_exec(m), opcode, ctx, sctx)

def exec_object.kind(nop: Bool, +opcode: U32, m: Control.Machine, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match nop:
    case True{}:
      Done{m}
    case False{}:
      match opcode:
        case 99:
          map_flow_object(Control.frame_machine.object_code(opcode, m))
        case 100:
          map_flow_object(Control.frame_machine.object_code(opcode, m))
        case 101:
          exec_version_flow(chronicle_of(ctx), opcode, m, ctx, sctx)
        case 102:
          exec_version_flow(chronicle_of(ctx), opcode, m, ctx, sctx)
        case 103:
          map_flow_object(Control.frame_machine.object_code(opcode, m))
        case 104:
          map_flow_object(Control.frame_machine.object_code(opcode, m))
        case _:
          exec_object.gated(Control.machine_exec(m), opcode, ctx, sctx)

def exec_object(m: Control.Machine, +opcode: U32, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  exec_object.kind(is_nop(opcode, chronicle_of(ctx)), opcode, m, ctx, sctx)

def step_engine(m: Control.Machine, instr: ScriptBin.Instruction, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.Machine>:
  match instr:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      exec_object(m, opcode, ctx, sctx)
    case _:
      map_flow_object(Control.step_instruction(m, instr))

# --- the run loop (budget = remaining instructions) ---

def run_engine.finish(r: Result<&2, &2, EngineFailure, Control.Machine>) -> Result<&2, &2, EngineFailure, Control.ScriptSummary>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{m2}:
      match m2:
        case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
          match frames:
            case Con{_, _}:
              Fail{flow_fail(Control.Unterminated{})}
            case Nil{}:
              Done{Control.ScriptSummary{stack, code_separator}}

def run_engine.go(fuel: Nat, r: Result<&2, &2, EngineFailure, Control.Machine>, +remaining: +List<ScriptBin.Instruction>, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.ScriptSummary>:
  match fuel:
    case 0n:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{m2}:
          match m2:
            case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              match halted:
                case True{}:
                  run_engine.finish(Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}})
                case False{}:
                  match remaining:
                    case Nil{}:
                      run_engine.finish(Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}})
                    case _:
                      Fail{flow_fail(Control.WorkLimit{})}
    case 1n+q:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{m2}:
          match m2:
            case Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}:
              match halted:
                case True{}:
                  run_engine.finish(Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, halted}})
                case False{}:
                  match remaining:
                    case Nil{}:
                      run_engine.finish(Done{Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}})
                    case h <> t:
                      run_engine.go(q, step_engine(Control.Machine{stack, alt, frames, else_used, returning, code_separator, False{}}, h, ctx, sctx), t, ctx, sctx)

def run_engine(fuel: Nat, +instructions: +List<ScriptBin.Instruction>, m: Control.Machine, +ctx: EngineContext, +sctx: Maybe<&2, SigOps.SigContext>) -> Result<&2, &2, EngineFailure, Control.ScriptSummary>:
  run_engine.go(fuel, Done{m}, instructions, ctx, sctx)

# --- terminal mapping ---

def issue_terminal.flow(e: Control.ControlError) -> Terminal:
  match e:
    case Control.WorkLimit{}:
      ResourceLimit{}
    case _:
      Invalid{Flow{e}}

def issue_terminal.failure(f: ScriptFailure) -> Terminal:
  match f:
    case Flow{e}:
      issue_terminal.flow(e)
    case Byte{ByteOps.AllocationLimit{}}:
      ResourceLimit{}
    case _:
      Invalid{f}

def issue_terminal(issue: EngineFailure) -> Terminal:
  match issue:
    case Unsup{u}:
      Unsupported{u}
    case Failure{f}:
      issue_terminal.failure(f)

# --- terminal-kind tags (for constructor-level laws) ---

def terminal_kind(t: Terminal) -> U32:
  match t:
    case Verified{spend}:
      1
    case Invalid{failure}:
      2
    case Unsupported{what}:
      3
    case ResourceLimit{}:
      4

def truth(t: Bool, +unlock_cs: Maybe<&2, U32>, +lock_cs: Maybe<&2, U32>) -> Terminal:
  match t:
    case True{}:
      Verified{Control.SpendFinal{True{}, unlock_cs, lock_cs}}
    case False{}:
      Invalid{FalseFinalTop{}}

def evaluate.lock(r: Result<&2, &2, EngineFailure, Control.ScriptSummary>, +unlock_cs: Maybe<&2, U32>) -> Terminal:
  match r:
    case Fail{e}:
      issue_terminal(e)
    case Done{summary_lock}:
      match summary_lock:
        case Control.ScriptSummary{lock_stack, lock_cs}:
          truth(Control.final_truth(lock_stack), unlock_cs, lock_cs)

def active_sig.flags(+chronicle: Bool, nullfail: Bool, low_s: Bool, null_dummy: Bool, +instructions: +List<ScriptBin.Instruction>, sctx: SigOps.SigContext) -> SigOps.SigContext:
  match sctx:
    case SigOps.SigContext{fork_id_enabled, ignore_chronicle, prior_nullfail, prior_low_s, prior_chronicle, prior_null_dummy, version, locktime, inputs, outputs, input_index, prior_script, code_separator, source_satoshis}:
      SigOps.SigContext{fork_id_enabled, ignore_chronicle, nullfail, low_s, chronicle, null_dummy, version, locktime, inputs, outputs, input_index, ScriptBin.Script{instructions}, None{}, source_satoshis}

def active_sig.policy(policy: Policy, +instructions: +List<ScriptBin.Instruction>, sctx: SigOps.SigContext) -> SigOps.SigContext:
  match policy:
    case Policy{chronicle, nullfail, low_s, null_dummy}:
      active_sig.flags(chronicle, nullfail, low_s, null_dummy, instructions, sctx)
    case PolicyWithMinimal{chronicle, nullfail, low_s, null_dummy, minimal}:
      active_sig.flags(chronicle, nullfail, low_s, null_dummy, instructions, sctx)

def active_sig(sig: Maybe<&2, SigOps.SigContext>, +policy: Policy, +instructions: +List<ScriptBin.Instruction>) -> Maybe<&2, SigOps.SigContext>:
  match sig:
    case None{}:
      None{}
    case Some{ctx}:
      Some{active_sig.policy(policy, instructions, ctx)}

def evaluate.unlock(r: Result<&2, &2, EngineFailure, Control.ScriptSummary>, +lock_fuel: Nat, +locking: +List<ScriptBin.Instruction>, +policy: Policy, +sig: Maybe<&2, SigOps.SigContext>) -> Terminal:
  match r:
    case Fail{e}:
      issue_terminal(e)
    case Done{summary}:
      match summary:
        case Control.ScriptSummary{unlock_stack, unlock_cs}:
          +lock_sig = active_sig(sig, policy, locking)
          evaluate.lock(run_engine(lock_fuel, locking, Control.Machine{unlock_stack, Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}}, EngineContext{policy, WorkBudget{lock_fuel}, lock_sig}, lock_sig), unlock_cs)

def evaluate_script(+u_fuel: Nat, +l_fuel: Nat, +unlocking: +List<ScriptBin.Instruction>, +locking: +List<ScriptBin.Instruction>, +policy: Policy, +sig: Maybe<&2, SigOps.SigContext>) -> Terminal:
  +unlock_sig = active_sig(sig, policy, unlocking)
  evaluate.unlock(run_engine(u_fuel, unlocking, Control.empty_machine(), EngineContext{policy, WorkBudget{u_fuel}, unlock_sig}, unlock_sig), l_fuel, locking, policy, sig)

def parse_script(+bs: +List<U32>) -> Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>:
  ScriptBin.parse_script(bs)
