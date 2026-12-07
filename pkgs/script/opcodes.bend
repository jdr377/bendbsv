import Base
import ./stack.bend as Stack
import ./stack_ops.bend as StackOps
import ./arithmetic.bend as Arithmetic

# ==============================================================================
# Bitcoin Script Opcodes: Stack and Arithmetic Opcodes
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/script/OP.ts
#
# Compatibility enum wrapper delegating OP_ROT to StackOps.rot and OP_ADD/OP_SUB
# to signed ScriptNum Arithmetic.op_add / Arithmetic.op_sub (no Nat value model).
# ==============================================================================

# Adds the signed ScriptNum values of two stack items (deeper a, top b).
def add_items(a: Stack.StackItem, b: Stack.StackItem) -> Stack.StackItem:
  match a b:
    case Stack.StackBytes{ab} Stack.StackBytes{bb}:
      Stack.StackBytes{Arithmetic.op_add(ab, bb)}

# Subtracts the signed ScriptNum value of the top item from the deeper item (a - b).
def sub_items(a: Stack.StackItem, b: Stack.StackItem) -> Stack.StackItem:
  match a b:
    case Stack.StackBytes{ab} Stack.StackBytes{bb}:
      Stack.StackBytes{Arithmetic.op_sub(ab, bb)}

def stack_result_to_maybe(r: Result<&2, &2, StackOps.StackOpError, Stack.ScriptStack>) -> Maybe<Stack.ScriptStack>:
  match r:
    case Done{s}:
      Some{s}
    case Fail{_}:
      None{}

# ----------------------------------------------------------------------------
# Opcodes (OP_DUP 0x76, OP_DROP 0x75, OP_OVER 0x78, OP_ROT 0x7b, OP_SWAP 0x7c,
# OP_ADD 0x93, OP_SUB 0x94)
# ----------------------------------------------------------------------------

type Opcode is Data:
  Dup{}
  Drop{}
  Swap{}
  Over{}
  Rot{}
  Add{}
  Sub{}

def step_items(op: Opcode, items: +List<Stack.StackItem>) -> Maybe<Stack.ScriptStack>:
  match op items:
    case Dup{} Nil{}:
      None{}
    case Dup{} +top <> rest:
      Some{Stack.ScriptStack{top <> top <> rest}}
    case Drop{} Nil{}:
      None{}
    case Drop{} top <> rest:
      Some{Stack.ScriptStack{rest}}
    case Swap{} Nil{}:
      None{}
    case Swap{} top <> Nil{}:
      None{}
    case Swap{} x <> y <> rest:
      Some{Stack.ScriptStack{y <> x <> rest}}
    case Over{} Nil{}:
      None{}
    case Over{} top <> Nil{}:
      None{}
    case Over{} x <> +y <> rest:
      Some{Stack.ScriptStack{y <> x <> y <> rest}}
    case Rot{} xs:
      stack_result_to_maybe(StackOps.rot(Stack.ScriptStack{xs}))
    case Add{} Nil{}:
      None{}
    case Add{} one <> Nil{}:
      None{}
    case Add{} x <> y <> rest:
      Some{Stack.ScriptStack{add_items(y, x) <> rest}}
    case Sub{} Nil{}:
      None{}
    case Sub{} one <> Nil{}:
      None{}
    case Sub{} x <> y <> rest:
      Some{Stack.ScriptStack{sub_items(y, x) <> rest}}

# Executes one opcode on the stack. Underflowing stacks yield None; the step
# function is total and deterministic (a pure function of opcode and stack).
def step(op: Opcode, stack: Stack.ScriptStack) -> Maybe<Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      step_items(op, items)
