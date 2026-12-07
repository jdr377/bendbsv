import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated

# ==============================================================================
# BRC-74 BSV Unified Merkle Path (BUMP) wire codec (bsv-plan-bump-codec)
#
# Reference: ReferenceRepos/BRCs/transactions/0074.md
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/MerklePath.ts
#
# Wire format (binary):
#   blockHeight  VarInt (CompactSize, 1-9 bytes)
#   treeHeight   1 byte, 1..64
#   then treeHeight levels; each level:
#     nLeaves    VarInt (CompactSize)
#     nLeaves leaves; each leaf:
#       offset   VarInt (CompactSize) -- U64 two-word; NO protocol magnitude
#                  ever travels through a unary Nat
#       flags    1 byte:
#                  00 = data follows (32-byte hash), not a client txid
#                  01 = nothing follows (duplicate working hash), not a txid
#                  02 = data follows (32-byte hash) AND is a client txid
#       hash     32 bytes when flags != 01, zero bytes when flags == 01
#
# Endianness: hashes are wire (internal) byte order exactly as they appear in
# the hex blob; this module never reverses on the wire path. The JSON emitter
# displays hash hex reversed (the txid convention), matching the BRC-74
# example JSON.
#
# Strictness (checked boundary, not a guesser):
#   * treeHeight must be 1..64 (a block has at least one transaction)
#   * nLeaves == 0 at level 0 is rejected
#   * flags must be exactly 00/01/02; hash presence must match
#   * a leaf hash is exactly 32 bytes when present, none when duplicate
#   * CompactSize must be canonical (enforced by pkgs/primitives/compactsize.bend)
#   * input must be consumed exactly; trailing bytes are rejected
#   * offsets and counts never convert to unary Nat
#   * offset legality/order/uniqueness are NOT checked here (bsv-plan-tree-shape
#     / bsv-plan-bump-root own tree-shape semantics); offsets are U64 two-words
#
# Out of scope:
#   * computing or trusting a Merkle root (bsv-plan-bump-root)
#   * JSON parsing (host-adapter concern per pkgs/protocols/common.bend); this
#     module emits canonical JSON only
#   * constant-time anything (conformance reference)
#
# JSON emitted by bump_to_json matches the BRC-74 example shape:
#   {"blockHeight":813706,"path":[[{"offset":3048,"hash":"..."}],
#                                 [{"offset":3051,"duplicate":true}]]}
# Leaf keys in the order offset [,txid] [,hash] [,duplicate]; offset and
# blockHeight are decimal (the emitter refuses two-word values above 2^32-1
# with Unsupported{}; a host adapter handles the full U64 range).
# ==============================================================================

type Leaf is Data:
  Leaf{offset: U64.U64, flags: U32, hash: +List<U32>}

type Bump is Data:
  Bump{block_height: U64.U64, tree_height: U32, levels: +List<+List<Leaf>>}

type BumpError is Data:
  Truncated{}
  BadVarint{}
  DuplicateOffset{}
  BadFlag{}
  BadHashLength{}
  BadHeight{}
  EmptyLevelZero{}
  Trailing{}
  Unsupported{}

type LeafOut is Data:
  LeafOut{leaf: Leaf, rest: Cursor.Cursor}

type LevelOut is Data:
  LevelOut{level: +List<Leaf>, rest: Cursor.Cursor}

type LevelsOut is Data:
  LevelsOut{levels: +List<+List<Leaf>>, rest: Cursor.Cursor}

type HeightOut is Data:
  HeightOut{value: U64.U64, rest: Cursor.Cursor}

type LeavesStep is Data:
  LeavesDone{leaf: Leaf, next: U64.U64, rest: Cursor.Cursor}
  LeavesFail{error: BumpError}

type LevelsStep is Data:
  LevelsDone{level: +List<Leaf>, rest: Cursor.Cursor}
  LevelsFail{error: BumpError}

type StrStep is Data:
  StrDone{value: String}
  StrFail{error: BumpError}

# flag constants (part of the wire contract)
def flag_none() -> U32:
  0

def flag_duplicate() -> U32:
  1

def flag_txid() -> U32:
  2

def tree_height_max() -> U32:
  64

# --------------------------------------------------------------------------
# Parse helpers (referenced by the entry points; everything here is acyclic)
# --------------------------------------------------------------------------

def bump_error.from_compact(e: CompactSize.CompactError) -> BumpError:
  match e:
    case CompactSize.Truncated{}:
      Truncated{}
    case CompactSize.NonMinimal{}:
      BadVarint{}
    case CompactSize.ResourceLimit{}:
      Unsupported{}

def u64_dec.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, BumpError, U64.U64>:
  match r:
    case Done{v}:
      Done{v}
    case Fail{_}:
      Fail{Unsupported{}}

def u64_dec(x: U64.U64) -> Result<&2, &2, BumpError, U64.U64>:
  u64_dec.go(U64.sub(x, U64.U64{1, 0}))

def read_exact_32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, offset: U64.U64, flags: U32) -> Result<&2, &2, BumpError, LeafOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{hash, rest2}:
          Done{LeafOut{Leaf{offset, flags, hash}, rest2}}
    case Fail{_}:
      Fail{Truncated{}}

def read_exact_32(rest: Cursor.Cursor, offset: U64.U64, flags: U32) -> Result<&2, &2, BumpError, LeafOut>:
  read_exact_32.go(Cursor.read_exact(32, 32, rest), offset, flags)

def read_leaf_hash(rest: Cursor.Cursor, offset: U64.U64, flags: U32) -> Result<&2, &2, BumpError, LeafOut>:
  match flags:
    case 1:
      Done{LeafOut{Leaf{offset, flags, Nil{}}, rest}}
    case 0:
      read_exact_32(rest, offset, flags)
    case 2:
      read_exact_32(rest, offset, flags)
    case _:
      Fail{BadFlag{}}

def read_leaf_flags.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, offset: U64.U64) -> Result<&2, &2, BumpError, LeafOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{flags, rest2}:
          read_leaf_hash(rest2, offset, flags)
    case Fail{e}:
      Fail{Truncated{}}

def read_leaf_flags(rest: Cursor.Cursor, offset: U64.U64) -> Result<&2, &2, BumpError, LeafOut>:
  read_leaf_flags.go(Cursor.read_byte(rest), offset)

def read_leaf.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, BumpError, LeafOut>:
  match r:
    case Done{rec}:
      match rec:
        case CompactSize.CompactOut{offset, rest}:
          read_leaf_flags(rest, offset)
    case Fail{e}:
      Fail{bump_error.from_compact(e)}

def read_leaf(c: Cursor.Cursor) -> Result<&2, &2, BumpError, LeafOut>:
  read_leaf.go(CompactSize.decode(c))

def leaf_offset(leaf: Leaf) -> U64.U64:
  match leaf:
    case Leaf{offset, _, _}:
      offset

def offset_le.cmp(order: Cmp) -> Bool:
  match order:
    case GT{}:
      False{}
    case _:
      True{}

def offset_le(a: Leaf, b: Leaf) -> Bool:
  offset_le.cmp(U64.cmp_u64(leaf_offset(a), leaf_offset(b)))

def offsets_asc.cmp(order: Cmp) -> Bool:
  match order:
    case LT{}:
      True{}
    case _:
      False{}

def offsets_strictly_ascending(xs: +List<Leaf>, previous: U64.U64) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Leaf{+offset, _, _} <> rest:
      offsets_asc.cmp(U64.cmp_u64(previous, offset)) && offsets_strictly_ascending(rest, offset)

def canonical_order(xs: +List<Leaf>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Leaf{offset, _, _} <> rest:
      offsets_strictly_ascending(rest, offset)

def sort_level.go(xs: +List<Leaf>, ordered: Bool) -> +List<Leaf>:
  match ordered:
    case True{}:
      xs
    case False{}:
      List.sort(Leaf, offset_le, xs)

def sort_level(+xs: +List<Leaf>) -> +List<Leaf>:
  sort_level.go(xs, canonical_order(xs))

def sort_levels(levels: +List<+List<Leaf>>) -> +List<+List<Leaf>>:
  match levels:
    case Nil{}:
      Nil{}
    case head <> tail:
      sort_level(head) <> sort_levels(tail)

def read_leaves.finish.go(level: +List<Leaf>, rest: Cursor.Cursor, unique: Bool) -> Result<&2, &2, BumpError, LevelOut>:
  match unique:
    case True{}:
      Done{LevelOut{level, rest}}
    case False{}:
      Fail{DuplicateOffset{}}

def read_leaves.finish(+level: +List<Leaf>, rest: Cursor.Cursor) -> Result<&2, &2, BumpError, LevelOut>:
  read_leaves.finish.go(level, rest, canonical_order(level))

def read_leaves.hop.dec(r: Result<&2, &2, BumpError, U64.U64>, c: Cursor.Cursor, +leaf: Leaf, +acc: +List<Leaf>) -> LeavesStep:
  match r:
    case Done{next}:
      LeavesDone{leaf, next, c}
    case Fail{e}:
      LeavesFail{e}

def read_leaves.hop(r: Result<&2, &2, BumpError, LeafOut>, remaining: U64.U64, +acc: +List<Leaf>) -> LeavesStep:
  match r:
    case Done{rec}:
      match rec:
        case LeafOut{leaf, rest}:
          read_leaves.hop.dec(u64_dec(remaining), rest, leaf, acc)
    case Fail{e}:
      LeavesFail{e}

# Leaf loop. Termination: `fuel` is a Nat count on the remaining bytes of the
# input (the same bounded-count idiom as cursor.remaining() in pkgs/primitives/
# cursor.bend); each leaf consumes at least two bytes, so fuel never runs out
# before the level's leaves are read. No protocol magnitude is ever a Nat.
def read_leaves.go(fuel: Nat, step: LeavesStep, c: Cursor.Cursor, +acc: +List<Leaf>) -> Result<&2, &2, BumpError, LevelOut>:
  match fuel:
    case 0n:
      Fail{Unsupported{}}
    case 1n+q:
      match step:
        case LeavesDone{+leaf, next, +rest}:
          match next:
            case U64.U64{0, 0}:
              read_leaves.finish(sort_level(List.reverse(&2, Leaf, leaf <> acc)), rest)
            case _:
              read_leaves.go(q, read_leaves.hop(read_leaf(rest), next, leaf <> acc), rest, leaf <> acc)
        case LeavesFail{e}:
          Fail{e}

def read_leaves(+c: Cursor.Cursor, +remaining: U64.U64, +acc: +List<Leaf>) -> Result<&2, &2, BumpError, LevelOut>:
  match remaining:
    case U64.U64{0, 0}:
      Done{LevelOut{List.reverse(&2, Leaf, acc), c}}
    case _:
      read_leaves.go(Cursor.remaining(c), read_leaves.hop(read_leaf(c), remaining, acc), c, acc)

def read_level.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, BumpError, LevelOut>:
  match r:
    case Done{rec}:
      match rec:
        case CompactSize.CompactOut{+value, rest}:
          read_leaves(rest, value, Nil{})
    case Fail{e}:
      Fail{bump_error.from_compact(e)}

def read_level(c: Cursor.Cursor) -> Result<&2, &2, BumpError, LevelOut>:
  read_level.go(CompactSize.decode(c))

def read_levels.step(r: Result<&2, &2, BumpError, LevelOut>) -> LevelsStep:
  match r:
    case Done{rec}:
      match rec:
        case LevelOut{level, rest}:
          LevelsDone{level, rest}
    case Fail{e}:
      LevelsFail{e}

def read_levels.go2(r: Result<&2, &2, BumpError, LevelsOut>, +level: +List<Leaf>) -> Result<&2, &2, BumpError, LevelsOut>:
  match r:
    case Done{rec}:
      match rec:
        case LevelsOut{levels, rest2}:
          Done{LevelsOut{level <> levels, rest2}}
    case Fail{e}:
      Fail{e}

def read_levels.go(remaining: Nat, step: LevelsStep, c: Cursor.Cursor) -> Result<&2, &2, BumpError, LevelsOut>:
  match remaining:
    case 0n:
      match step:
        case LevelsFail{e}:
          Fail{e}
        case LevelsDone{level, rest}:
          Done{LevelsOut{level <> Nil{}, rest}}
    case 1n+q:
      match step:
        case LevelsFail{e}:
          Fail{e}
        case LevelsDone{level, +rest}:
          read_levels.go2(read_levels.go(q, read_levels.step(read_level(rest)), rest), level)

def read_levels(+c: Cursor.Cursor, remaining: Nat) -> Result<&2, &2, BumpError, LevelsOut>:
  match remaining:
    case 0n:
      Done{LevelsOut{Nil{}, c}}
    case 1n+p:
      read_levels.go(p, read_levels.step(read_level(c)), c)

# --------------------------------------------------------------------------
# Parse entry
# --------------------------------------------------------------------------

def read_block_height.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, BumpError, HeightOut>:
  match r:
    case Done{rec}:
      match rec:
        case CompactSize.CompactOut{value, rest}:
          Done{HeightOut{value, rest}}
    case Fail{e}:
      Fail{bump_error.from_compact(e)}

def read_block_height(c: Cursor.Cursor) -> Result<&2, &2, BumpError, HeightOut>:
  read_block_height.go(CompactSize.decode(c))

def check_height.go(code: Cmp) -> Bool:
  match code:
    case GT{}:
      False{}
    case _:
      True{}

def check_height(h: U32) -> Bool:
  match h:
    case 0:
      False{}
    case _:
      check_height.go(U32.cmp(h, 64))

def level0_ok.not(b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def level0_ok.go(r: Bool) -> Bool:
  match r:
    case True{}:
      False{}
    case False{}:
      True{}

def level0_ok(+levels: +List<+List<Leaf>>) -> Bool:
  match levels:
    case Nil{}:
      False{}
    case l0 <> _:
      level0_ok.not(List.is_empty(&2, Leaf, l0))

def new_cursor_of.go(b: Bool, bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  match b:
    case True{}:
      Some{Cursor.Cursor{bs}}
    case False{}:
      None{}

def new_cursor_of(+bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  new_cursor_of.go(Validated.bytes_ok(bs), bs)

def parse_bump.done.go(ok: Bool, bh: U64.U64, height: U32, levels: +List<+List<Leaf>>) -> Result<&2, &2, BumpError, Bump>:
  match ok:
    case True{}:
      Done{Bump{bh, height, levels}}
    case False{}:
      Fail{EmptyLevelZero{}}

def parse_bump.done(bh: U64.U64, height: U32, +levels: +List<+List<Leaf>>) -> Result<&2, &2, BumpError, Bump>:
  parse_bump.done.go(level0_ok(levels), bh, height, levels)

def parse_bump.finish(rest4: Cursor.Cursor, bh: U64.U64, height: U32, +levels: +List<+List<Leaf>>) -> Result<&2, &2, BumpError, Bump>:
  match rest4:
    case Cursor.Cursor{rest}:
      match rest:
        case Nil{}:
          parse_bump.done(bh, height, levels)
        case h <> t:
          Fail{Trailing{}}

def parse_bump.body.go(r: Result<&2, &2, BumpError, LevelsOut>, bh: U64.U64, height: U32) -> Result<&2, &2, BumpError, Bump>:
  match r:
    case Done{rec}:
      match rec:
        case LevelsOut{levels, rest4}:
          parse_bump.finish(rest4, bh, height, levels)
    case Fail{e}:
      Fail{e}

def parse_bump.body.go2(ok: Bool, rest3: Cursor.Cursor, bh: U64.U64, +height: U32) -> Result<&2, &2, BumpError, Bump>:
  match ok:
    case False{}:
      Fail{BadHeight{}}
    case True{}:
      parse_bump.body.go(read_levels(rest3, U32.to_nat(height)), bh, height)

def parse_bump.body(rest3: Cursor.Cursor, bh: U64.U64, +height: U32) -> Result<&2, &2, BumpError, Bump>:
  parse_bump.body.go2(check_height(height), rest3, bh, height)

def parse_bump.read_height_byte.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, bh: U64.U64) -> Result<&2, &2, BumpError, Bump>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{height, rest2}:
          parse_bump.body(rest2, bh, height)
    case Fail{e}:
      Fail{Truncated{}}

def parse_bump.read_height_byte(rest: Cursor.Cursor, bh: U64.U64) -> Result<&2, &2, BumpError, Bump>:
  parse_bump.read_height_byte.go(Cursor.read_byte(rest), bh)

def parse_bump.read_height.go(r: Result<&2, &2, BumpError, HeightOut>) -> Result<&2, &2, BumpError, Bump>:
  match r:
    case Done{rec}:
      match rec:
        case HeightOut{value, rest}:
          parse_bump.read_height_byte(rest, value)
    case Fail{e}:
      Fail{e}

def parse_bump.read_height(c: Cursor.Cursor) -> Result<&2, &2, BumpError, Bump>:
  parse_bump.read_height.go(read_block_height(c))

def parse_bump.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, BumpError, Bump>:
  match m:
    case Some{c}:
      parse_bump.read_height(c)
    case None{}:
      Fail{Truncated{}}

def parse_bump(bs: +List<U32>) -> Result<&2, &2, BumpError, Bump>:
  parse_bump.go(new_cursor_of(bs))

# --------------------------------------------------------------------------
# Encode (callees first)
# --------------------------------------------------------------------------

def u64_inc.go(r: (U64.U64 & Bool)) -> U64.U64:
  match r:
    case (sum, _):
      sum

def u64_inc(x: U64.U64) -> U64.U64:
  u64_inc.go(U64.add_with_flags(x, U64.U64{1, 0}))

def u64_len(+xs: +List<Leaf>, +acc: U64.U64) -> U64.U64:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      u64_len(t, u64_inc(acc))

def encode_leaf(l: Leaf) -> +List<U32>:
  match l:
    case Leaf{+offset, +flags, +hash}:
      List.append(&2, U32, List.append(&2, U32, CompactSize.encode(offset), [flags]), hash)

def encode_leaves(+leaves: +List<Leaf>) -> +List<U32>:
  match leaves:
    case Nil{}:
      Nil{}
    case l <> rest:
      List.append(&2, U32, encode_leaf(l), encode_leaves(rest))

def encode_levels(+levels: +List<+List<Leaf>>) -> +List<U32>:
  match levels:
    case Nil{}:
      Nil{}
    case lvl <> rest:
      List.append(&2, U32,
        List.append(&2, U32, CompactSize.encode(u64_len(lvl, U64.U64{0, 0})), encode_leaves(lvl)),
        encode_levels(rest))

def encode_bump(b: Bump) -> +List<U32>:
  match b:
    case Bump{+block_height, +tree_height, +levels}:
      List.append(&2, U32,
        List.append(&2, U32, CompactSize.encode(block_height), [tree_height]),
        encode_levels(levels))

def digit_char(d: U32) -> Char:
  Chr{U32.from_nat(Nat.add(48n, U32.to_nat(d)))}

def hex_digit.small(d: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.from_nat(Nat.add(48n, U32.to_nat(d)))}
    case False{}:
      Chr{U32.from_nat(Nat.add(87n, U32.to_nat(d)))}

def hex_digit(+d: U32) -> Char:
  hex_digit.small(d, U32.is_lt(d, 10))

def byte_hex(+b: U32) -> String:
  SCon{hex_digit((b / 16 : U32)), SCon{hex_digit(U32.and(b, 15)), SNil{}}}

def hex_lower(xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case h <> t:
      byte_hex(h) ++ hex_lower(t)

def bump_to_hex(b: Bump) -> String:
  hex_lower(encode_bump(b))

def hex_nibble.go(code: U32) -> Maybe<U32>:
  match code:
    case 48:
      Some{0}
    case 49:
      Some{1}
    case 50:
      Some{2}
    case 51:
      Some{3}
    case 52:
      Some{4}
    case 53:
      Some{5}
    case 54:
      Some{6}
    case 55:
      Some{7}
    case 56:
      Some{8}
    case 57:
      Some{9}
    case 65:
      Some{10}
    case 66:
      Some{11}
    case 67:
      Some{12}
    case 68:
      Some{13}
    case 69:
      Some{14}
    case 70:
      Some{15}
    case 97:
      Some{10}
    case 98:
      Some{11}
    case 99:
      Some{12}
    case 100:
      Some{13}
    case 101:
      Some{14}
    case 102:
      Some{15}
    case _:
      None{}

def hex_nibble(c: Char) -> Maybe<U32>:
  match c:
    case Chr{code}:
      hex_nibble.go(code)

def hex_byte.go(hi: Maybe<U32>, lo: Maybe<U32>) -> Maybe<U32>:
  match hi:
    case Some{h}:
      match lo:
        case Some{l}:
          Some{(h * 16 + l : U32)}
        case None{}:
          None{}
    case None{}:
      None{}

def hex_byte(hi: Char, lo: Char) -> Maybe<U32>:
  hex_byte.go(hex_nibble(hi), hex_nibble(lo))

def hex_bytes.step(r: Maybe<+List<U32>>, b: U32) -> Maybe<+List<U32>>:
  match r:
    case Some{rest}:
      Some{b <> rest}
    case None{}:
      None{}

def hex_bytes.go2(t: String, m: Maybe<U32>) -> Maybe<+List<U32>>:
  match t:
    case SNil{}:
      match m:
        case Some{b}:
          Some{b <> Nil{}}
        case None{}:
          None{}
    case SCon{c1, SCon{c2, t2}}:
      match m:
        case Some{b}:
          hex_bytes.step(hex_bytes.go2(t2, hex_byte(c1, c2)), b)
        case None{}:
          None{}
    case _:
      None{}

def hex_bytes.go(+s: String) -> Maybe<+List<U32>>:
  match s:
    case SNil{}:
      Some{Nil{}}
    case SCon{c1, SCon{c2, t}}:
      hex_bytes.go2(t, hex_byte(c1, c2))
    case _:
      None{}

def hex_to_bump.go(m: Maybe<+List<U32>>) -> Result<&2, &2, BumpError, Bump>:
  match m:
    case Some{bytes}:
      parse_bump(bytes)
    case None{}:
      Fail{Truncated{}}

def hex_to_bump(s: String) -> Result<&2, &2, BumpError, Bump>:
  hex_to_bump.go(hex_bytes.go(s))

# --------------------------------------------------------------------------
# JSON emission (canonical; host adapters construct values, never parse here)
# --------------------------------------------------------------------------

def u32_decimal.go(fuel: Nat, +v: U32) -> String:
  match fuel:
    case 0n:
      SNil{}
    case 1n+p:
      match v:
        case 0:
          SNil{}
        case _:
          u32_decimal.go(p, (v / 10 : U32)) ++ SCon{digit_char((v % 10 : U32)), SNil{}}

def u32_decimal(v: U32) -> String:
  match v:
    case 0:
      "0"
    case _:
      u32_decimal.go(10n, v)

def json_leaf.offset(+off: String, flags: U32, +hash: +List<U32>) -> Result<&2, &2, BumpError, String>:
  match flags:
    case 0:
      Done{"{\"offset\":" ++ off ++ ",\"hash\":\"" ++ hex_lower(Bytes.reverse(hash)) ++ "\"}"}
    case 1:
      Done{"{\"offset\":" ++ off ++ ",\"duplicate\":true}"}
    case 2:
      Done{"{\"offset\":" ++ off ++ ",\"txid\":true,\"hash\":\"" ++ hex_lower(Bytes.reverse(hash)) ++ "\"}"}
    case _:
      Fail{BadFlag{}}

def json_leaf(l: Leaf) -> Result<&2, &2, BumpError, String>:
  match l:
    case Leaf{+offset, +flags, +hash}:
      match offset:
        case U64.U64{lo, hi}:
          match hi:
            case 0:
              json_leaf.offset(u32_decimal(lo), flags, hash)
            case _:
              Fail{Unsupported{}}

def json_elems.step(r: Result<&2, &2, BumpError, String>, rest: +List<Leaf>, acc: String) -> StrStep:
  match r:
    case Done{lf}:
      StrDone{acc ++ "," ++ lf}
    case Fail{e}:
      StrFail{e}

def json_elems.go(+level: +List<Leaf>, step: StrStep, acc: String) -> Result<&2, &2, BumpError, String>:
  match level:
    case Nil{}:
      match step:
        case StrDone{value}:
          Done{value}
        case StrFail{e}:
          Fail{e}
    case l <> rest:
      match step:
        case StrDone{+value}:
          json_elems.go(rest, json_elems.step(json_leaf(l), rest, value), value)
        case StrFail{e}:
          Fail{e}

def json_elems(+level: +List<Leaf>, +acc: String) -> Result<&2, &2, BumpError, String>:
  match level:
    case Nil{}:
      Done{acc}
    case l <> rest:
      json_elems.go(rest, json_elems.step(json_leaf(l), rest, acc), acc)

def json_level.match(r: Result<&2, &2, BumpError, String>) -> Result<&2, &2, BumpError, String>:
  match r:
    case Done{s}:
      Done{"[" ++ s ++ "]"}
    case Fail{e}:
      Fail{e}

def json_level.finish(r: Result<&2, &2, BumpError, String>, +rest: +List<Leaf>) -> Result<&2, &2, BumpError, String>:
  match r:
    case Done{head}:
      json_level.match(json_elems(rest, head))
    case Fail{e}:
      Fail{e}

def json_level(+level: +List<Leaf>) -> Result<&2, &2, BumpError, String>:
  match level:
    case Nil{}:
      Done{"[]"}
    case l <> rest:
      json_level.finish(json_leaf(l), rest)

def json_level_elems.step(r: Result<&2, &2, BumpError, String>, rest: +List<+List<Leaf>>, acc: String) -> StrStep:
  match r:
    case Done{lf}:
      StrDone{acc ++ "," ++ lf}
    case Fail{e}:
      StrFail{e}

def json_level_elems.go(+levels: +List<+List<Leaf>>, step: StrStep, acc: String) -> Result<&2, &2, BumpError, String>:
  match levels:
    case Nil{}:
      match step:
        case StrDone{value}:
          Done{value}
        case StrFail{e}:
          Fail{e}
    case l <> rest:
      match step:
        case StrDone{+value}:
          json_level_elems.go(rest, json_level_elems.step(json_level(l), rest, value), value)
        case StrFail{e}:
          Fail{e}

def json_level_elems(+levels: +List<+List<Leaf>>, +acc: String) -> Result<&2, &2, BumpError, String>:
  match levels:
    case Nil{}:
      Done{acc}
    case l <> rest:
      json_level_elems.go(rest, json_level_elems.step(json_level(l), rest, acc), acc)

def json_levels.match(r: Result<&2, &2, BumpError, String>) -> Result<&2, &2, BumpError, String>:
  match r:
    case Done{s}:
      Done{"[" ++ s ++ "]"}
    case Fail{e}:
      Fail{e}

def json_levels.go(r: Result<&2, &2, BumpError, String>, +rest: +List<+List<Leaf>>) -> Result<&2, &2, BumpError, String>:
  match r:
    case Done{head}:
      json_levels.match(json_level_elems(rest, head))
    case Fail{e}:
      Fail{e}

def json_levels(+levels: +List<+List<Leaf>>) -> Result<&2, &2, BumpError, String>:
  match levels:
    case Nil{}:
      Done{"[]"}
    case l <> rest:
      json_levels.go(json_level(l), rest)

def bump_to_json.go(r: Result<&2, &2, BumpError, String>, +hi_str: String) -> Result<&2, &2, BumpError, String>:
  match r:
    case Done{ls}:
      Done{"{\"blockHeight\":" ++ hi_str ++ ",\"path\":" ++ ls ++ "}"}
    case Fail{e}:
      Fail{e}

def bump_to_json(b: Bump) -> Result<&2, &2, BumpError, String>:
  match b:
    case Bump{+block_height, +tree_height, +levels}:
      match block_height:
        case U64.U64{lo, hi}:
          match hi:
            case 0:
              bump_to_json.go(json_levels(levels), u32_decimal(lo))
            case _:
              Fail{Unsupported{}}

