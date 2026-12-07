import Base

# ==============================================================================
# Bitcoin Script Stack Machine: Affine Stack Implementation
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/script/Script.ts
# ==============================================================================

type StackItem is Data:
  StackBytes{bytes: +List<U32>}

type ScriptStack is Data:
  ScriptStack{items: +List<StackItem>}

# Pushes an item onto the stack
def push(stack: ScriptStack, item: StackItem) -> ScriptStack:
  match stack:
    case ScriptStack{items}:
      ScriptStack{item <> items}

# Pops an item from the stack
def pop(stack: ScriptStack) -> Maybe<(StackItem & ScriptStack)>:
  match stack:
    case ScriptStack{items}:
      match items:
        case Nil{}:
          None{}
        case Con{top, rest}:
          Some{(top, ScriptStack{rest})}

# Returns the number of items on the stack (push grows it by exactly one)
def depth(stack: ScriptStack) -> Nat:
  match stack:
    case ScriptStack{items}:
      List.length(&2, StackItem, items)
