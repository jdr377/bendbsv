import Base
import ./stack.bend as Stack
import ./number.bend as Num
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated

# ==============================================================================
# Stack and alt-stack operations (bsv-plan-script-stack)
#
# Reference (Spend.ts canonical for operand order):
# ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
# ReferenceRepos/ts-stack/packages/sdk/src/script/OP.ts
#
# Stack model: the TOP is the head of items (pkgs/script/stack.bend).
# Every op is total, deterministic and arity-checked at entry: underflowing
# stacks return Fail{Underflow{}} and PICK/ROLL return Fail{BadIndex{}} for
# negative or out-of-range indices. A bad index never reduces or yields a
# partial stack.
#
# OP_ROT (canonical): [x, y, z | rest] -> [z, x, y | rest].
# pkgs/script/opcodes.bend (Ops.Rot{}) delegates directly to StackOps.rot.
#
# PICK / ROLL: the index is a script number (LE signed-magnitude), decoded
# with fromSm rules WITHOUT a minimality requirement (Spend.ts
# #readScriptNumber does not require minimality for stack indices).
#   * negative index (sign bit of the most-significant byte set) -> BadIndex
#   * index (unsigned comparison of magnitudes) >= post-pop depth -> BadIndex
#   * magnitude bytes are compared whole; NO protocol magnitude is converted
#     to a unary Nat until the post-check bound is established (the only
#     Nat conversion happens on an already-bounded index < depth).
#
# Result pairing: operations that touch both stacks (to/from alt-stack)
# return a caller-supplied or constructed alt-stack alongside the main one;
# OpOk carries the main stack only; AltPair carries both.
# ==============================================================================

type StackOpError is Data:
  Underflow{}
  BadIndex{}

type AltPair is Data:
  AltPair{stack: Stack.ScriptStack, alt: Stack.ScriptStack}

# --------------------------------------------------------------------------
# Small depth <-> minimal magnitude bytes (LE, zeros stripped)
# --------------------------------------------------------------------------

# depth is bounded by the memory-shaped stack; depth >= 2^32 is impossible in
# any real stack (and exceeds script consensus limits many times over),
# so the encode path uses the truncated U32 with binary shifts.
def le_bytes_from_u32(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def le_bytes_of(+n: Nat) -> +List<U32>:
  le_bytes_from_u32(U32.from_nat(n))

# --------------------------------------------------------------------------
# Bounded magnitude bytes -> Nat (only safe after the depth bound)
# O(value) unary accumulation; only ever called with value < stack depth.
# --------------------------------------------------------------------------

def sm_bytes_to_small_nat(+bs: +List<U32>) -> Nat:
  U32.to_nat(Num.bounded_mag_u32(Num.strip_le_zeros(bs)))

def take_nth(n: Nat, +items: +List<Stack.StackItem>) -> Maybe<&2, Stack.StackItem>:
  match n:
    case 0n:
      match items:
        case Con{h, t}:
          Some{h}
        case Nil{}:
          None{}
    case 1n+p:
      match items:
        case Con{h, t}:
          take_nth(p, t)
        case Nil{}:
          None{}

# remove the nth item (0-based from the top); preserves the rest in order
def remove_nth_push(+h: Stack.StackItem, tail: Maybe<&2, +List<Stack.StackItem>>) -> Maybe<&2, +List<Stack.StackItem>>:
  match tail:
    case Some{t}:
      Some{h <> t}
    case None{}:
      None{}

# --------------------------------------------------------------------------
# Index validation (Spend.ts #readScriptNumber without the
# minimality requirement; sign bit is always honored)
# --------------------------------------------------------------------------

def remove_nth(n: Nat, +items: +List<Stack.StackItem>) -> Maybe<&2, +List<Stack.StackItem>>:
  match n:
    case 0n:
      match items:
        case Con{h, t}:
          Some{t}
        case Nil{}:
          None{}
    case 1n+p:
      match items:
        case Con{h, t}:
          remove_nth_push(h, remove_nth(p, t))
        case Nil{}:
          None{}





# --------------------------------------------------------------------------
# 1-item and 2/3-item operations (no callers above this comment)
# --------------------------------------------------------------------------

def drop_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case _ <> rest:
      Done{Stack.ScriptStack{rest}}

def drop(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      drop_go(items)

def dup_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+h, t}:
      Done{Stack.ScriptStack{h <> h <> t}}

def dup(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      dup_go(items)

def swap_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+x, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+y, rest}:
          Done{Stack.ScriptStack{y <> x <> rest}}

def swap(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      swap_go(items)

def over_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+x, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+y, rest}:
          Done{Stack.ScriptStack{y <> x <> y <> rest}}

def over(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      over_go(items)

def nip_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+x, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{y, rest}:
          Done{Stack.ScriptStack{x <> rest}}

def nip(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      nip_go(items)

def tuck_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+x, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+y, rest}:
          Done{Stack.ScriptStack{x <> y <> x <> rest}}

def tuck(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      tuck_go(items)

# OP_ROT (canonical): [x, y, z | rest] -> [z, x, y | rest]
def rot_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+x, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+y, t2}:
          match t2:
            case Nil{}:
              Fail{Underflow{}}
            case Con{+z, rest}:
              Done{Stack.ScriptStack{z <> x <> y <> rest}}

def rot(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      rot_go(items)

def two_drop_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+a, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{b, rest}:
          Done{Stack.ScriptStack{rest}}

def two_drop(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      two_drop_go(items)

def two_dup_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+x, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+y, rest}:
          Done{Stack.ScriptStack{x <> y <> x <> y <> rest}}

def two_dup(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      two_dup_go(items)

def three_dup_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+x, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+y, t2}:
          match t2:
            case Nil{}:
              Fail{Underflow{}}
            case Con{+z, rest}:
              Done{Stack.ScriptStack{x <> y <> z <> x <> y <> z <> rest}}

def three_dup(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      three_dup_go(items)

def two_over_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+a, t}:
      match t:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+b, t2}:
          match t2:
            case Nil{}:
              Fail{Underflow{}}
            case Con{+c, t3}:
              match t3:
                case Nil{}:
                  Fail{Underflow{}}
                case Con{+d, rest}:
                  Done{Stack.ScriptStack{c <> d <> a <> b <> c <> d <> rest}}

def two_over(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      two_over_go(items)

def two_rot_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+a, t1}:
      match t1:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+b, t2}:
          match t2:
            case Nil{}:
              Fail{Underflow{}}
            case Con{+c, t3}:
              match t3:
                case Nil{}:
                  Fail{Underflow{}}
                case Con{+d, t4}:
                  match t4:
                    case Nil{}:
                      Fail{Underflow{}}
                    case Con{+e, t5}:
                      match t5:
                        case Nil{}:
                          Fail{Underflow{}}
                        case Con{+f, rest}:
                          Done{Stack.ScriptStack{e <> f <> a <> b <> c <> d <> rest}}

def two_rot(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      two_rot_go(items)

def two_swap_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{+a, t1}:
      match t1:
        case Nil{}:
          Fail{Underflow{}}
        case Con{+b, t2}:
          match t2:
            case Nil{}:
              Fail{Underflow{}}
            case Con{+c, t3}:
              match t3:
                case Nil{}:
                  Fail{Underflow{}}
                case Con{+d, rest}:
                  Done{Stack.ScriptStack{c <> d <> a <> b <> rest}}

def two_swap(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      two_swap_go(items)

# --------------------------------------------------------------------------
# alt-stack transfer
# --------------------------------------------------------------------------

def alt_push_go(+item: Stack.StackItem, alt: Stack.ScriptStack) -> Stack.ScriptStack:
  match alt:
    case Stack.ScriptStack{a}:
      Stack.ScriptStack{item <> a}

def main_push_go(+item: Stack.StackItem, stack: Stack.ScriptStack) -> Stack.ScriptStack:
  match stack:
    case Stack.ScriptStack{m}:
      Stack.ScriptStack{item <> m}

def to_altstack_go(+items: +List<Stack.StackItem>, alt: Stack.ScriptStack) -> Result<&2, &2, StackOpError, AltPair>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{top, rest}:
      Done{AltPair{Stack.ScriptStack{rest}, alt_push_go(top, alt)}}

def to_altstack(stack: Stack.ScriptStack, alt: Stack.ScriptStack) -> Result<&2, &2, StackOpError, AltPair>:
  match stack:
    case Stack.ScriptStack{items}:
      to_altstack_go(items, alt)

def from_altstack_go(stack: Stack.ScriptStack, +alt_items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, AltPair>:
  match alt_items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{top, rest}:
      Done{AltPair{main_push_go(top, stack), Stack.ScriptStack{rest}}}

def from_altstack(stack: Stack.ScriptStack, alt: Stack.ScriptStack) -> Result<&2, &2, StackOpError, AltPair>:
  match alt:
    case Stack.ScriptStack{a}:
      from_altstack_go(stack, a)

# --------------------------------------------------------------------------
# PICK / ROLL
# --------------------------------------------------------------------------

def pick_n(+rest: +List<Stack.StackItem>, item: Maybe<&2, Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match item:
    case Some{it}:
      Done{Stack.ScriptStack{it <> rest}}
    case None{}:
      Fail{BadIndex{}}

def pick_take(+rest: +List<Stack.StackItem>, +n: Nat) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  pick_n(rest, take_nth(n, rest))

def roll_join(item: Maybe<&2, Stack.StackItem>, rm: Maybe<&2, +List<Stack.StackItem>>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match item:
    case Some{it}:
      match rm:
        case Some{r}:
          Done{Stack.ScriptStack{it <> r}}
        case None{}:
          Fail{BadIndex{}}
    case None{}:
      Fail{BadIndex{}}

def roll_n(+rest: +List<Stack.StackItem>, +n: Nat) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  +it = take_nth(n, rest)
  +rm = remove_nth(n, rest)
  roll_join(it, rm)

def pick_cmp(+idx: +List<U32>, +rest: +List<Stack.StackItem>, cmp: Cmp) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match cmp:
    case LT{}:
      pick_take(rest, sm_bytes_to_small_nat(Num.magnitude.extract(idx)))
    case _:
      Fail{BadIndex{}}

def roll_cmp(+idx: +List<U32>, +rest: +List<Stack.StackItem>, cmp: Cmp) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match cmp:
    case LT{}:
      roll_n(rest, sm_bytes_to_small_nat(Num.magnitude.extract(idx)))
    case _:
      Fail{BadIndex{}}

def pick_ok(+idx: +List<U32>, +rest: +List<Stack.StackItem>, neg: Bool, cmp: Cmp) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match neg:
    case True{}:
      Fail{BadIndex{}}
    case False{}:
      pick_cmp(idx, rest, cmp)

def roll_ok(+idx: +List<U32>, +rest: +List<Stack.StackItem>, neg: Bool, cmp: Cmp) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match neg:
    case True{}:
      Fail{BadIndex{}}
    case False{}:
      roll_cmp(idx, rest, cmp)

def pick_typed(+idx: Stack.StackItem, +rest: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match idx:
    case Stack.StackBytes{bytes}:
      pick_ok(bytes, rest, Num.is_strictly_negative(bytes), Num.compare_mag(Num.magnitude.extract(bytes), le_bytes_of(List.length(&2, Stack.StackItem, rest))))
    case _:
      Fail{BadIndex{}}

def roll_typed(+idx: Stack.StackItem, +rest: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match idx:
    case Stack.StackBytes{bytes}:
      roll_ok(bytes, rest, Num.is_strictly_negative(bytes), Num.compare_mag(Num.magnitude.extract(bytes), le_bytes_of(List.length(&2, Stack.StackItem, rest))))
    case _:
      Fail{BadIndex{}}

def pick_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{idx, rest}:
      pick_typed(idx, rest)

def roll_go(+items: +List<Stack.StackItem>) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match items:
    case Nil{}:
      Fail{Underflow{}}
    case Con{idx, rest}:
      roll_typed(idx, rest)

def pick(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      pick_go(items)

def roll(stack: Stack.ScriptStack) -> Result<&2, &2, StackOpError, Stack.ScriptStack>:
  match stack:
    case Stack.ScriptStack{items}:
      roll_go(items)
