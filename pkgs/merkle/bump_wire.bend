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
#   * computing or trusting a Merkle root (bsv-plan-bump-root); validate_bump
#     returns a COMPUTED root that a caller must still bind to a trusted
#     chain anchor (SPV layer) before trusting it
#   * constant-time anything (conformance reference)
#
# Serialization boundary (checked, fail-closed):
#   * encode_bump validates the typed record BEFORE emitting bytes:
#     treeHeight 1..64 and equal to the level count (BadHeight), level 0
#     non-empty (EmptyLevelZero), leaf flags exactly 00/01/02 with the
#     coupled hash length (BadFlag/BadHashLength), and strictly ascending
#     offsets per level (DuplicateOffset/BadOrder). Semantic checks (offset
#     width vs treeHeight, marked-txid presence, root folding) belong to
#     bump_validate.bend and are NOT duplicated here.
#   * encode_bump_trusted is the raw serializer for callers that have
#     already parsed/validated the record (e.g. BEEF envelope writing);
#     it performs no checks and must never be fed unvalidated records.
#
# JSON (BRC-74 JSON Encoding) round trip, both directions in pure Bend:
#   * bump_to_json emits the canonical compact shape with EXACT full-U64
#     decimal blockHeight/offsets (no U32 restriction, no float rounding)
#     after the same structural gate as encode_bump.
#   * json_to_bump parses that shape. Bounded domain, precisely: JSON
#     whitespace allowed between tokens; object member order insignificant;
#     duplicate or unknown members rejected (BadJson); leaf keys are exactly
#     offset (required), hash, txid, duplicate; `txid`/`duplicate` values
#     must be JSON booleans (explicit false = absent); a duplicate leaf
#     carries no hash and is not a txid; a non-duplicate leaf requires a
#     hash of exactly 64 hex characters (upper/lowercase accepted, reversed
#     to wire order; BadHashLength otherwise); numbers are unsigned decimal
#     integers only (no sign/fraction/exponent/leading zeros) fitting U64
#     (BadJson on overflow); strings contain no escapes (a backslash is
#     BadJson); levels are sorted at parse (mirroring parse_bump) with
#     duplicate offsets rejected (DuplicateOffset); treeHeight is the path
#     length and must be 1..64 (BadHeight) with a non-empty level 0
#     (EmptyLevelZero); trailing content after the top-level object is
#     BadJson. Hosts must still validate_bump the result and bind its
#     computed root to a trusted anchor.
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
  BadJson{}
  BadOrder{}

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

# --------------------------------------------------------------------------
# Checked-encode validation (structural wire shape only; root semantics are
# bump_validate.bend's job). First-error-wins in this order: BadHeight
# (range, then level count), EmptyLevelZero, then per level in order:
# leaf flag/hash-length (BadFlag/BadHashLength), then duplicate/order
# (DuplicateOffset/BadOrder).
# --------------------------------------------------------------------------

def hash32_err.go(ok: Bool) -> Maybe<BumpError>:
  match ok:
    case True{}:
      None{}
    case False{}:
      Some{BadHashLength{}}

def leaf_shape_err.go(flags: U32, +hash: +List<U32>) -> Maybe<BumpError>:
  match flags hash:
    case 1 Nil{}:
      None{}
    case 1 _:
      Some{BadHashLength{}}
    case 0 _:
      hash32_err.go(Validated.exactly_32(hash) && Validated.bytes_ok(hash))
    case 2 _:
      hash32_err.go(Validated.exactly_32(hash) && Validated.bytes_ok(hash))
    case _ _:
      Some{BadFlag{}}

def leaf_shape_err(l: Leaf) -> Maybe<BumpError>:
  match l:
    case Leaf{offset, flags, hash}:
      leaf_shape_err.go(flags, hash)

def level_shape_err.go2(err_tail: Maybe<BumpError>, err_head: Maybe<BumpError>) -> Maybe<BumpError>:
  match err_head:
    case Some{e}:
      Some{e}
    case None{}:
      err_tail

def level_shape_err(+xs: +List<Leaf>) -> Maybe<BumpError>:
  match xs:
    case Nil{}:
      None{}
    case leaf <> rest:
      level_shape_err.go2(level_shape_err(rest), leaf_shape_err(leaf))

def dup_step.eq(c: Cmp, acc: Bool) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      acc

def dup_step.go(c: Cmp, acc: Bool, seen: Bool) -> Bool:
  match seen:
    case False{}:
      acc
    case True{}:
      dup_step.eq(c, acc)

def level_has_dup.go(+xs: +List<Leaf>, +prev: U64.U64, seen: Bool, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case Leaf{+offset, _, _} <> rest:
      level_has_dup.go(rest, offset, True{}, dup_step.go(U64.cmp_u64(prev, offset), acc, seen))

# True domain (bsv-av1e.33): duplicate detection is over adjacent offset
# pairs. A repeated offset in a non-ascending level still rejects, as
# BadOrder{} via level_order_err below; DuplicateOffset{} is selected
# exactly when an adjacent pair compares EQ. Parser lanes sort each
# level before this check (read_leaves.finish), where adjacent EQ is
# exactly "some offset occurs twice". Quantified reject laws are proposed
# in conformance/core-wave-10/wire/PROPOSED_LAWS_APPEND.bend.
def level_has_dup(+xs: +List<Leaf>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Leaf{+offset, _, _} <> rest:
      level_has_dup.go(rest, offset, True{}, False{})

def level_order_err.go(dup: Bool, ascending: Bool) -> Maybe<BumpError>:
  match dup ascending:
    case True{} _:
      Some{DuplicateOffset{}}
    case False{} False{}:
      Some{BadOrder{}}
    case False{} True{}:
      None{}

def level_order_err(+xs: +List<Leaf>) -> Maybe<BumpError>:
  level_order_err.go(level_has_dup(xs), canonical_order(xs))

def level_err.go(shape: Maybe<BumpError>, order: Maybe<BumpError>) -> Maybe<BumpError>:
  match shape:
    case Some{e}:
      Some{e}
    case None{}:
      order

def level_err(+xs: +List<Leaf>) -> Maybe<BumpError>:
  level_err.go(level_shape_err(xs), level_order_err(xs))

def levels_err.go2(err_tail: Maybe<BumpError>, err_head: Maybe<BumpError>) -> Maybe<BumpError>:
  match err_head:
    case Some{e}:
      Some{e}
    case None{}:
      err_tail

def levels_err(+levels: +List<+List<Leaf>>) -> Maybe<BumpError>:
  match levels:
    case Nil{}:
      None{}
    case lvl <> rest:
      levels_err.go2(levels_err(rest), level_err(lvl))

def encode_shape.go3(ok_level0: Bool, err: Maybe<BumpError>) -> Maybe<BumpError>:
  match ok_level0:
    case False{}:
      Some{EmptyLevelZero{}}
    case True{}:
      err

def encode_shape.go2(ok_len: Bool, ok_level0: Bool, err: Maybe<BumpError>) -> Maybe<BumpError>:
  match ok_len:
    case False{}:
      Some{BadHeight{}}
    case True{}:
      encode_shape.go3(ok_level0, err)

def encode_shape.go(ok_height: Bool, ok_len: Bool, ok_level0: Bool, err: Maybe<BumpError>) -> Maybe<BumpError>:
  match ok_height:
    case False{}:
      Some{BadHeight{}}
    case True{}:
      encode_shape.go2(ok_len, ok_level0, err)

def encode_shape(b: Bump) -> Maybe<BumpError>:
  match b:
    case Bump{block_height, +tree_height, +levels}:
      encode_shape.go(check_height(tree_height), Nat.is_eq(List.length(&2, +List<Leaf>, levels), U32.to_nat(tree_height)), level0_ok(levels), levels_err(levels))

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

# INTERNAL raw serializer: emits the record verbatim with NO validation.
# Only for callers that have already parsed (parse_bump) or validated
# (validate_bump/combine/extract/trim) the record. Public callers must use
# the checked encode_bump below.
def encode_bump_trusted(b: Bump) -> +List<U32>:
  match b:
    case Bump{+block_height, +tree_height, +levels}:
      List.append(&2, U32,
        List.append(&2, U32, CompactSize.encode(block_height), [tree_height]),
        encode_levels(levels))

def encode_bump.go(m: Maybe<BumpError>, b: Bump) -> Result<&2, &2, BumpError, +List<U32>>:
  match m:
    case Some{e}:
      Fail{e}
    case None{}:
      Done{encode_bump_trusted(b)}

# Checked public encoder: validates the documented wire shape (see
# encode_shape) BEFORE serializing; invalid typed records are typed
# BumpErrors, never garbage bytes.
def encode_bump(+b: Bump) -> Result<&2, &2, BumpError, +List<U32>>:
  encode_bump.go(encode_shape(b), b)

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

def bump_to_hex.go(r: Result<&2, &2, BumpError, +List<U32>>) -> Result<&2, &2, BumpError, String>:
  match r:
    case Done{bs}:
      Done{hex_lower(bs)}
    case Fail{e}:
      Fail{e}

def bump_to_hex(b: Bump) -> Result<&2, &2, BumpError, String>:
  bump_to_hex.go(encode_bump(b))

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

# Exact U64 decimal (no U32 narrowing, no float rounding): long division
# by 10 over four 16-bit limbs, most-significant limb first.
def divmod10.go(+lo: U32, +hi: U32) -> (U64.U64 & U32):
  +h1 = U32.shrn(hi, 16n)
  +h0 = U32.and(hi, 65535)
  +l1 = U32.shrn(lo, 16n)
  +l0 = U32.and(lo, 65535)
  +q3 = (h1 / 10 : U32)
  +r2 = (h1 % 10 : U32)
  +c2 = (r2 * 65536 + h0 : U32)
  +q2 = (c2 / 10 : U32)
  +r1 = (c2 % 10 : U32)
  +c1 = (r1 * 65536 + l1 : U32)
  +q1 = (c1 / 10 : U32)
  +r0 = (c1 % 10 : U32)
  +c0 = (r0 * 65536 + l0 : U32)
  +q0 = (c0 / 10 : U32)
  +d = (c0 % 10 : U32)
  (U64.U64{(q0 + q1 * 65536 : U32), (q2 + q3 * 65536 : U32)}, d)

def divmod10(x: U64.U64) -> (U64.U64 & U32):
  match x:
    case U64.U64{lo, hi}:
      divmod10.go(lo, hi)

def u64_decimal.go(fuel: Nat, pair: (U64.U64 & U32), sfx: String) -> String:
  match fuel:
    case 0n:
      sfx
    case 1n+q:
      match pair:
        case (y, d):
          match y:
            case U64.U64{0, 0}:
              SCon{digit_char(d), sfx}
            case U64.U64{lo, hi}:
              u64_decimal.go(q, divmod10(U64.U64{lo, hi}), SCon{digit_char(d), sfx})

def u64_decimal(x: U64.U64) -> String:
  match x:
    case U64.U64{0, 0}:
      "0"
    case U64.U64{lo, hi}:
      u64_decimal.go(20n, divmod10(U64.U64{lo, hi}), SNil{})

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
      json_leaf.offset(u64_decimal(offset), flags, hash)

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

def bump_to_json_body(b: Bump) -> Result<&2, &2, BumpError, String>:
  match b:
    case Bump{+block_height, +tree_height, +levels}:
      bump_to_json.go(json_levels(levels), u64_decimal(block_height))

def bump_to_json.go2(m: Maybe<BumpError>, b: Bump) -> Result<&2, &2, BumpError, String>:
  match m:
    case Some{e}:
      Fail{e}
    case None{}:
      bump_to_json_body(b)

# Checked JSON emission: the same structural gate as encode_bump runs
# first, then the canonical compact form with exact U64 decimals.
def bump_to_json(+b: Bump) -> Result<&2, &2, BumpError, String>:
  bump_to_json.go2(encode_shape(b), b)

# --------------------------------------------------------------------------
# JSON parsing (json_to_bump): the bounded BRC-74 JSON domain documented in
# the module header. Syntax/shape violations are BadJson{}; hash-content
# violations are BadHashLength{}; level-count/emptiness/duplicate-offset
# violations reuse BadHeight{}/EmptyLevelZero{}/DuplicateOffset{} so JSON
# and binary inputs share one error vocabulary.
# --------------------------------------------------------------------------

type DecStep is Data:
  DecMore{acc: U64.U64, rest: String}
  DecStop{acc: U64.U64, rest: String}
  DecFail{}

type LeafState is Data:
  LeafState{off: Maybe<&2, U64.U64>, has_hash: Bool, hash: +List<U32>, txid: Maybe<&2, Bool>, dup: Maybe<&2, Bool>}

type LeafStep is Data:
  LeafMore{st: LeafState, rest: String}
  LeafDone{st: LeafState, rest: String}
  LeafFail{error: BumpError}

type LevelStep is Data:
  LevelMore{acc: +List<Leaf>, rest: String}
  LevelDone{acc: +List<Leaf>, rest: String}
  LevelFail{error: BumpError}

type PathStep is Data:
  PathMore{acc: +List<+List<Leaf>>, rest: String}
  PathDone{acc: +List<+List<Leaf>>, rest: String}
  PathFail{error: BumpError}

type TopState is Data:
  TopState{bh: Maybe<&2, U64.U64>, path: Maybe<&2, +List<+List<Leaf>>>}

type DecOut is Data:
  DecOut{value: U64.U64, rest: String}

type StrOut is Data:
  StrOut{content: String, rest: String}

type BoolOut is Data:
  BoolOut{value: Bool, rest: String}

type JsonLeafOut is Data:
  JsonLeafOut{leaf: Leaf, rest: String}

type JsonLevelOut is Data:
  JsonLevelOut{level: +List<Leaf>, rest: String}

type JsonPathOut is Data:
  JsonPathOut{levels: +List<+List<Leaf>>, rest: String}

type TopStep is Data:
  TopMore{st: TopState, rest: String}
  TopDone{st: TopState, rest: String}
  TopFail{error: BumpError}

def str_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, rest}:
      (1n + str_len(rest) : Nat)

def skip_ws(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{32}, rest}:
      skip_ws(rest)
    case SCon{Chr{9}, rest}:
      skip_ws(rest)
    case SCon{Chr{10}, rest}:
      skip_ws(rest)
    case SCon{Chr{13}, rest}:
      skip_ws(rest)
    case SCon{c, rest}:
      SCon{c, rest}

def json_digit_val(c: U32) -> Maybe<U32>:
  match c:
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
    case _:
      None{}

def mul10_add.e.go(pair: (U64.U64 & Bool)) -> Maybe<U64.U64>:
  match pair:
    case (_, True{}):
      None{}
    case (+sum, False{}):
      Some{sum}

def mul10_add.d.go(pair: (U64.U64 & Bool), d: U32) -> Maybe<U64.U64>:
  match pair:
    case (_, True{}):
      None{}
    case (+x10, False{}):
      mul10_add.e.go(U64.add_with_flags(x10, U64.U64{d, 0}))

def mul10_add.c.go(pair: (U64.U64 & Bool), +x2: U64.U64, d: U32) -> Maybe<U64.U64>:
  match pair:
    case (_, True{}):
      None{}
    case (+x8, False{}):
      mul10_add.d.go(U64.add_with_flags(x8, x2), d)

def mul10_add.b.go(pair: (U64.U64 & Bool), +x2: U64.U64, d: U32) -> Maybe<U64.U64>:
  match pair:
    case (_, True{}):
      None{}
    case (+x4, False{}):
      mul10_add.c.go(U64.add_with_flags(x4, x4), x2, d)

def mul10_add.a.go(pair: (U64.U64 & Bool), +x: U64.U64, d: U32) -> Maybe<U64.U64>:
  match pair:
    case (_, True{}):
      None{}
    case (+x2, False{}):
      mul10_add.b.go(U64.add_with_flags(x2, x2), x2, d)

def mul10_add(+x: U64.U64, d: U32) -> Maybe<U64.U64>:
  mul10_add.a.go(U64.add_with_flags(x, x), x, d)

def digit_add.go(m: Maybe<U32>, +acc: U64.U64) -> Maybe<U64.U64>:
  match m:
    case Some{d}:
      mul10_add(acc, d)
    case None{}:
      None{}

def digit_add(+acc: U64.U64, c: U32) -> Maybe<U64.U64>:
  digit_add.go(json_digit_val(c), acc)

def dec_hop_done.go(m: Maybe<U64.U64>, +rest: String) -> DecStep:
  match m:
    case Some{acc}:
      DecMore{acc, rest}
    case None{}:
      DecFail{}

def dec_hop.go(m: Maybe<U32>, c: U32, +rest: String, +acc: U64.U64) -> DecStep:
  match m:
    case Some{d}:
      dec_hop_done.go(mul10_add(acc, d), rest)
    case None{}:
      DecStop{acc, SCon{Chr{c}, rest}}

def dec_hop(+s: String, +acc: U64.U64) -> DecStep:
  match s:
    case SNil{}:
      DecStop{acc, SNil{}}
    case SCon{Chr{c}, rest}:
      dec_hop.go(json_digit_val(c), c, rest, acc)

def dec_loop(fuel: Nat, step: DecStep) -> Result<&2, &2, BumpError, DecOut>:
  match fuel step:
    case 0n _:
      Fail{BadJson{}}
    case _ DecFail{}:
      Fail{BadJson{}}
    case _ DecStop{acc, rest}:
      Done{DecOut{acc, rest}}
    case 1n+q DecMore{acc, rest}:
      dec_loop(q, dec_hop(rest, acc))

def zero_digit.go(m: Maybe<U32>, +rest: String) -> Result<&2, &2, BumpError, DecOut>:
  match m:
    case Some{_}:
      Fail{BadJson{}}
    case None{}:
      Done{DecOut{U64.U64{0, 0}, rest}}

def parse_u64_zero.go(+rest: String) -> Result<&2, &2, BumpError, DecOut>:
  match rest:
    case SNil{}:
      Done{DecOut{U64.U64{0, 0}, SNil{}}}
    case SCon{Chr{c}, _}:
      zero_digit.go(json_digit_val(c), rest)

def parse_u64_dec.go(+s: String) -> Result<&2, &2, BumpError, DecOut>:
  match s:
    case SNil{}:
      Fail{BadJson{}}
    case SCon{Chr{48}, rest}:
      parse_u64_zero.go(rest)
    case SCon{_, _}:
      dec_loop(str_len(s), dec_hop(s, U64.U64{0, 0}))

def parse_u64_dec(+s: String) -> Result<&2, &2, BumpError, DecOut>:
  parse_u64_dec.go(skip_ws(s))

def string_body.go(+s: String, +acc: String) -> Maybe<StrOut>:
  match s:
    case SNil{}:
      None{}
    case SCon{Chr{34}, rest}:
      Some{StrOut{acc, rest}}
    case SCon{Chr{92}, _}:
      None{}
    case SCon{ch, rest}:
      string_body.go(rest, acc ++ SCon{ch, SNil{}})

def parse_string_lit.go(+s: String) -> Maybe<StrOut>:
  match s:
    case SCon{Chr{34}, rest}:
      string_body.go(rest, SNil{})
    case _:
      None{}

def parse_string_lit(+s: String) -> Maybe<StrOut>:
  parse_string_lit.go(skip_ws(s))

def parse_bool.go(+s: String) -> Maybe<BoolOut>:
  match s:
    case SCon{Chr{116}, SCon{Chr{114}, SCon{Chr{117}, SCon{Chr{101}, rest}}}}:
      Some{BoolOut{True{}, rest}}
    case SCon{Chr{102}, SCon{Chr{97}, SCon{Chr{108}, SCon{Chr{115}, SCon{Chr{101}, rest}}}}}:
      Some{BoolOut{False{}, rest}}

    case _:
      None{}

def parse_bool_lit(+s: String) -> Maybe<BoolOut>:
  parse_bool.go(skip_ws(s))

def expect_colon.go(+s: String) -> Maybe<String>:
  match s:
    case SCon{Chr{58}, rest}:
      Some{rest}
    case _:
      None{}

def expect_colon(+s: String) -> Maybe<String>:
  expect_colon.go(skip_ws(s))

def hex64_len.go(ok: Bool, +bs: +List<U32>) -> Maybe<+List<U32>>:
  match ok:
    case True{}:
      Some{bs}
    case False{}:
      None{}

def hex64_step.go(m: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match m:
    case Some{+bs}:
      hex64_len.go(Nat.is_eq(List.length(&2, U32, bs), 32n), bs)
    case None{}:
      None{}

def hex64_bytes(+s: String) -> Maybe<+List<U32>>:
  hex64_step.go(hex_bytes.go(s))

def require_end.go(+s: String) -> Result<&2, &2, BumpError, Unit>:
  match s:
    case SNil{}:
      Done{Unit{}}
    case _:
      Fail{BadJson{}}

def require_end(+s: String) -> Result<&2, &2, BumpError, Unit>:
  require_end.go(skip_ws(s))

def levels_canonical(+levels: +List<+List<Leaf>>) -> Bool:
  match levels:
    case Nil{}:
      True{}
    case lvl <> rest:
      (canonical_order(lvl) && levels_canonical(rest))

def finish_leaf.dup_hash_none.go(txid: Maybe<&2, Bool>, o: U64.U64) -> Result<&2, &2, BumpError, Leaf>:
  match txid:
    case Some{True{}}:
      Fail{BadJson{}}
    case _:
      Done{Leaf{o, 1, Nil{}}}

def finish_leaf.dup.go(has_hash: Bool, txid: Maybe<&2, Bool>, o: U64.U64) -> Result<&2, &2, BumpError, Leaf>:
  match has_hash:
    case True{}:
      Fail{BadJson{}}
    case False{}:
      finish_leaf.dup_hash_none.go(txid, o)

def finish_leaf.nondup_txid.go(txid: Maybe<&2, Bool>, +h: +List<U32>, o: U64.U64) -> Result<&2, &2, BumpError, Leaf>:
  match txid:
    case Some{True{}}:
      Done{Leaf{o, 2, Bytes.reverse(h)}}
    case _:
      Done{Leaf{o, 0, Bytes.reverse(h)}}

def finish_leaf.nondup.go(has_hash: Bool, +hash: +List<U32>, txid: Maybe<&2, Bool>, o: U64.U64) -> Result<&2, &2, BumpError, Leaf>:
  match has_hash:
    case False{}:
      Fail{BadJson{}}
    case True{}:
      finish_leaf.nondup_txid.go(txid, hash, o)

def finish_leaf.dupflag.go(dup: Maybe<&2, Bool>, has_hash: Bool, +hash: +List<U32>, txid: Maybe<&2, Bool>, o: U64.U64) -> Result<&2, &2, BumpError, Leaf>:
  match dup:
    case Some{True{}}:
      finish_leaf.dup.go(has_hash, txid, o)
    case _:
      finish_leaf.nondup.go(has_hash, hash, txid, o)

def finish_leaf.go(off: Maybe<&2, U64.U64>, has_hash: Bool, +hash: +List<U32>, txid: Maybe<&2, Bool>, dup: Maybe<&2, Bool>) -> Result<&2, &2, BumpError, Leaf>:
  match off:
    case None{}:
      Fail{BadJson{}}
    case Some{o}:
      finish_leaf.dupflag.go(dup, has_hash, hash, txid, o)

def finish_leaf(st: LeafState) -> Result<&2, &2, BumpError, Leaf>:
  match st:
    case LeafState{off, has_hash, hash, txid, dup}:
      finish_leaf.go(off, has_hash, hash, txid, dup)

def leaf_done_result.go(r: Result<&2, &2, BumpError, Leaf>, +rest: String) -> Result<&2, &2, BumpError, JsonLeafOut>:
  match r:
    case Done{leaf}:
      Done{JsonLeafOut{leaf, rest}}
    case Fail{e}:
      Fail{e}

def leaf_offset_value.go(r: Result<&2, &2, BumpError, DecOut>, st: LeafState) -> LeafStep:
  match r st:
    case Fail{e} _:
      LeafFail{e}
    case Done{_} LeafState{Some{_}, _, _, _, _}:
      LeafFail{BadJson{}}
    case Done{DecOut{v, rest}} LeafState{None{}, hh, h, t, d}:
      LeafMore{LeafState{Some{v}, hh, h, t, d}, rest}

def leaf_hash_hex.go(m: Maybe<+List<U32>>, +rest: String, st: LeafState) -> LeafStep:
  match m st:
    case None{} _:
      LeafFail{BadHashLength{}}
    case Some{_} LeafState{_, True{}, _, _, _}:
      LeafFail{BadJson{}}
    case Some{bs} LeafState{o, False{}, _, t, d}:
      LeafMore{LeafState{o, True{}, bs, t, d}, rest}

def leaf_hash_value.go(m: Maybe<StrOut>, st: LeafState) -> LeafStep:
  match m:
    case Some{StrOut{content, rest}}:
      leaf_hash_hex.go(hex64_bytes(content), rest, st)
    case None{}:
      LeafFail{BadJson{}}

def leaf_dup_value.go(m: Maybe<BoolOut>, st: LeafState) -> LeafStep:
  match m st:
    case Some{BoolOut{v, rest}} LeafState{o, hh, h, t, None{}}:
      LeafMore{LeafState{o, hh, h, t, Some{v}}, rest}
    case _ _:
      LeafFail{BadJson{}}

def leaf_txid_value.go(m: Maybe<BoolOut>, st: LeafState) -> LeafStep:
  match m st:
    case Some{BoolOut{v, rest}} LeafState{o, hh, h, None{}, d}:
      LeafMore{LeafState{o, hh, h, Some{v}, d}, rest}
    case _ _:
      LeafFail{BadJson{}}

def leaf_bool_value.go(kind: U32, m: Maybe<BoolOut>, st: LeafState) -> LeafStep:
  match kind:
    case 1:
      leaf_dup_value.go(m, st)
    case 2:
      leaf_txid_value.go(m, st)
    case _:
      LeafFail{BadJson{}}

def leaf_dispatch(key: String, +rest: String, st: LeafState) -> LeafStep:
  match key:
    case "offset":
      leaf_offset_value.go(parse_u64_dec(rest), st)
    case "hash":
      leaf_hash_value.go(parse_string_lit(rest), st)
    case "txid":
      leaf_bool_value.go(2, parse_bool_lit(rest), st)
    case "duplicate":
      leaf_bool_value.go(1, parse_bool_lit(rest), st)
    case _:
      LeafFail{BadJson{}}

def leaf_key.go(mcolon: Maybe<String>, key: String, st: LeafState) -> LeafStep:
  match mcolon:
    case Some{rest}:
      leaf_dispatch(key, rest, st)
    case None{}:
      LeafFail{BadJson{}}

def leaf_member_key.go(m: Maybe<StrOut>, st: LeafState) -> LeafStep:
  match m:
    case Some{StrOut{key, rest}}:
      leaf_key.go(expect_colon(rest), key, st)
    case None{}:
      LeafFail{BadJson{}}

def leaf_member.go2(+s: String, st: LeafState) -> LeafStep:
  match s:
    case SCon{Chr{34}, rest}:
      leaf_member_key.go(parse_string_lit(SCon{Chr{34}, rest}), st)
    case _:
      LeafFail{BadJson{}}

def leaf_member(+s: String, st: LeafState) -> LeafStep:
  leaf_member.go2(skip_ws(s), st)

def leaf_comma.go(first: Bool, +s: String, st: LeafState) -> LeafStep:
  match first:
    case True{}:
      LeafFail{BadJson{}}
    case False{}:
      leaf_member(s, st)

def leaf_first.go(first: Bool, +s: String, st: LeafState) -> LeafStep:
  match first:
    case True{}:
      leaf_member(s, st)
    case False{}:
      LeafFail{BadJson{}}

def leaf_step.go2(+s: String, st: LeafState, first: Bool) -> LeafStep:
  match s:
    case SCon{Chr{125}, rest}:
      LeafDone{st, rest}
    case SCon{Chr{44}, rest}:
      leaf_comma.go(first, rest, st)
    case SCon{Chr{34}, rest}:
      leaf_first.go(first, SCon{Chr{34}, rest}, st)
    case _:
      LeafFail{BadJson{}}

def leaf_step(+s: String, st: LeafState, first: Bool) -> LeafStep:
  leaf_step.go2(skip_ws(s), st, first)

def leaf_loop(fuel: Nat, step: LeafStep) -> Result<&2, &2, BumpError, JsonLeafOut>:
  match fuel step:
    case 0n _:
      Fail{BadJson{}}
    case _ LeafFail{error}:
      Fail{error}
    case _ LeafDone{st, rest}:
      leaf_done_result.go(finish_leaf(st), rest)
    case 1n+q LeafMore{st, rest}:
      leaf_loop(q, leaf_step(rest, st, False{}))

def parse_leaf_object.go(+s: String) -> Result<&2, &2, BumpError, JsonLeafOut>:
  match s:
    case SCon{Chr{123}, rest}:
      leaf_loop(str_len(rest), leaf_step(rest, LeafState{None{}, False{}, Nil{}, None{}, None{}}, True{}))
    case _:
      Fail{BadJson{}}

def parse_leaf_object(+s: String) -> Result<&2, &2, BumpError, JsonLeafOut>:
  parse_leaf_object.go(skip_ws(s))

def level_leaf.go(r: Result<&2, &2, BumpError, JsonLeafOut>, +acc: +List<Leaf>) -> LevelStep:
  match r:
    case Done{JsonLeafOut{leaf, rest}}:
      LevelMore{leaf <> acc, rest}
    case Fail{e}:
      LevelFail{e}

def level_comma.go(first: Bool, +s: String, +acc: +List<Leaf>) -> LevelStep:
  match first:
    case True{}:
      LevelFail{BadJson{}}
    case False{}:
      level_leaf.go(parse_leaf_object(s), acc)

def level_first.go(first: Bool, +s: String, +acc: +List<Leaf>) -> LevelStep:
  match first:
    case True{}:
      level_leaf.go(parse_leaf_object(s), acc)
    case False{}:
      LevelFail{BadJson{}}

def level_step.go2(+s: String, +acc: +List<Leaf>, first: Bool) -> LevelStep:
  match s:
    case SCon{Chr{93}, rest}:
      LevelDone{acc, rest}
    case SCon{Chr{44}, rest}:
      level_comma.go(first, rest, acc)
    case SCon{Chr{123}, rest}:
      level_first.go(first, SCon{Chr{123}, rest}, acc)
    case _:
      LevelFail{BadJson{}}

def level_step(+s: String, +acc: +List<Leaf>, first: Bool) -> LevelStep:
  level_step.go2(skip_ws(s), acc, first)

def level_loop(fuel: Nat, step: LevelStep) -> Result<&2, &2, BumpError, JsonLevelOut>:
  match fuel step:
    case 0n _:
      Fail{BadJson{}}
    case _ LevelFail{error}:
      Fail{error}
    case _ LevelDone{acc, rest}:
      Done{JsonLevelOut{List.reverse(&2, Leaf, acc), rest}}
    case 1n+q LevelMore{acc, rest}:
      level_loop(q, level_step(rest, acc, False{}))

def parse_level.go(+s: String) -> Result<&2, &2, BumpError, JsonLevelOut>:
  match s:
    case SCon{Chr{91}, rest}:
      level_loop(str_len(rest), level_step(rest, Nil{}, True{}))
    case _:
      Fail{BadJson{}}

def parse_level(+s: String) -> Result<&2, &2, BumpError, JsonLevelOut>:
  parse_level.go(skip_ws(s))

def path_level.go(r: Result<&2, &2, BumpError, JsonLevelOut>, +acc: +List<+List<Leaf>>) -> PathStep:
  match r:
    case Done{JsonLevelOut{lvl, rest}}:
      PathMore{lvl <> acc, rest}
    case Fail{e}:
      PathFail{e}

def path_comma.go(first: Bool, +s: String, +acc: +List<+List<Leaf>>) -> PathStep:
  match first:
    case True{}:
      PathFail{BadJson{}}
    case False{}:
      path_level.go(parse_level(s), acc)

def path_first.go(first: Bool, +s: String, +acc: +List<+List<Leaf>>) -> PathStep:
  match first:
    case True{}:
      path_level.go(parse_level(s), acc)
    case False{}:
      PathFail{BadJson{}}

def path_step.go2(+s: String, +acc: +List<+List<Leaf>>, first: Bool) -> PathStep:
  match s:
    case SCon{Chr{93}, rest}:
      PathDone{acc, rest}
    case SCon{Chr{44}, rest}:
      path_comma.go(first, rest, acc)
    case SCon{Chr{91}, rest}:
      path_first.go(first, SCon{Chr{91}, rest}, acc)
    case _:
      PathFail{BadJson{}}

def path_step(+s: String, +acc: +List<+List<Leaf>>, first: Bool) -> PathStep:
  path_step.go2(skip_ws(s), acc, first)

def path_loop(fuel: Nat, step: PathStep) -> Result<&2, &2, BumpError, JsonPathOut>:
  match fuel step:
    case 0n _:
      Fail{BadJson{}}
    case _ PathFail{error}:
      Fail{error}
    case _ PathDone{acc, rest}:
      Done{JsonPathOut{List.reverse(&2, +List<Leaf>, acc), rest}}
    case 1n+q PathMore{acc, rest}:
      path_loop(q, path_step(rest, acc, False{}))

def parse_path.go(+s: String) -> Result<&2, &2, BumpError, JsonPathOut>:
  match s:
    case SCon{Chr{91}, rest}:
      path_loop(str_len(rest), path_step(rest, Nil{}, True{}))
    case _:
      Fail{BadJson{}}

def parse_path(+s: String) -> Result<&2, &2, BumpError, JsonPathOut>:
  parse_path.go(skip_ws(s))

def finish_top_levels.go4(canon: Bool, +bh: U64.U64, +levels: +List<+List<Leaf>>, th: U32) -> Result<&2, &2, BumpError, Bump>:
  match canon:
    case False{}:
      Fail{DuplicateOffset{}}
    case True{}:
      Done{Bump{bh, th, sort_levels(levels)}}

def finish_top_levels.go3(ok_level0: Bool, canon: Bool, +bh: U64.U64, +levels: +List<+List<Leaf>>, th: U32) -> Result<&2, &2, BumpError, Bump>:
  match ok_level0:
    case False{}:
      Fail{EmptyLevelZero{}}
    case True{}:
      finish_top_levels.go4(canon, bh, levels, th)

def finish_top_levels.go2(ok_height: Bool, ok_level0: Bool, canon: Bool, +bh: U64.U64, +levels: +List<+List<Leaf>>, th: U32) -> Result<&2, &2, BumpError, Bump>:
  match ok_height:
    case False{}:
      Fail{BadHeight{}}
    case True{}:
      finish_top_levels.go3(ok_level0, canon, bh, levels, th)

def finish_top_levels(+bh: U64.U64, +levels: +List<+List<Leaf>>) -> Result<&2, &2, BumpError, Bump>:
  finish_top_levels.go2(check_height(U32.from_nat(List.length(&2, +List<Leaf>, levels))), level0_ok(levels), levels_canonical(sort_levels(levels)), bh, levels, U32.from_nat(List.length(&2, +List<Leaf>, levels)))

def finish_top_end.go(r: Result<&2, &2, BumpError, Unit>, +bh: U64.U64, +levels: +List<+List<Leaf>>) -> Result<&2, &2, BumpError, Bump>:
  match r:
    case Done{_}:
      finish_top_levels(bh, levels)
    case Fail{e}:
      Fail{e}

def finish_top.go(bh: Maybe<&2, U64.U64>, path: Maybe<&2, +List<+List<Leaf>>>, +rest: String) -> Result<&2, &2, BumpError, Bump>:
  match bh path:
    case Some{bh2} Some{levels}:
      finish_top_end.go(require_end(rest), bh2, levels)
    case _ _:
      Fail{BadJson{}}

def finish_top(st: TopState, +rest: String) -> Result<&2, &2, BumpError, Bump>:
  match st:
    case TopState{bh, path}:
      finish_top.go(bh, path, rest)

def top_bh_value.go(r: Result<&2, &2, BumpError, DecOut>, st: TopState) -> TopStep:
  match r st:
    case Fail{e} _:
      TopFail{e}
    case Done{_} TopState{Some{_}, _}:
      TopFail{BadJson{}}
    case Done{DecOut{v, rest}} TopState{None{}, p}:
      TopMore{TopState{Some{v}, p}, rest}

def top_path_value.go(r: Result<&2, &2, BumpError, JsonPathOut>, st: TopState) -> TopStep:
  match r st:
    case Fail{e} _:
      TopFail{e}
    case Done{_} TopState{_, Some{_}}:
      TopFail{BadJson{}}
    case Done{JsonPathOut{levels, rest}} TopState{b, None{}}:
      TopMore{TopState{b, Some{levels}}, rest}

def top_dispatch(key: String, +rest: String, st: TopState) -> TopStep:
  match key:
    case "blockHeight":
      top_bh_value.go(parse_u64_dec(rest), st)
    case "path":
      top_path_value.go(parse_path(rest), st)
    case _:
      TopFail{BadJson{}}

def top_key.go(mcolon: Maybe<String>, key: String, st: TopState) -> TopStep:
  match mcolon:
    case Some{rest}:
      top_dispatch(key, rest, st)
    case None{}:
      TopFail{BadJson{}}

def top_member_key.go(m: Maybe<StrOut>, st: TopState) -> TopStep:
  match m:
    case Some{StrOut{key, rest}}:
      top_key.go(expect_colon(rest), key, st)
    case None{}:
      TopFail{BadJson{}}

def top_member.go2(+s: String, st: TopState) -> TopStep:
  match s:
    case SCon{Chr{34}, rest}:
      top_member_key.go(parse_string_lit(SCon{Chr{34}, rest}), st)
    case _:
      TopFail{BadJson{}}

def top_member(+s: String, st: TopState) -> TopStep:
  top_member.go2(skip_ws(s), st)

def top_comma.go(first: Bool, +s: String, st: TopState) -> TopStep:
  match first:
    case True{}:
      TopFail{BadJson{}}
    case False{}:
      top_member(s, st)

def top_first.go(first: Bool, +s: String, st: TopState) -> TopStep:
  match first:
    case True{}:
      top_member(s, st)
    case False{}:
      TopFail{BadJson{}}

def top_step.go2(+s: String, st: TopState, first: Bool) -> TopStep:
  match s:
    case SCon{Chr{125}, rest}:
      TopDone{st, rest}
    case SCon{Chr{44}, rest}:
      top_comma.go(first, rest, st)
    case SCon{Chr{34}, rest}:
      top_first.go(first, SCon{Chr{34}, rest}, st)
    case _:
      TopFail{BadJson{}}

def top_step(+s: String, st: TopState, first: Bool) -> TopStep:
  top_step.go2(skip_ws(s), st, first)

def top_loop(fuel: Nat, step: TopStep) -> Result<&2, &2, BumpError, Bump>:
  match fuel step:
    case 0n _:
      Fail{BadJson{}}
    case _ TopFail{error}:
      Fail{error}
    case _ TopDone{st, rest}:
      finish_top(st, rest)
    case 1n+q TopMore{st, rest}:
      top_loop(q, top_step(rest, st, False{}))

def json_to_bump.go(+s: String) -> Result<&2, &2, BumpError, Bump>:
  match s:
    case SCon{Chr{123}, rest}:
      top_loop(str_len(rest), top_step(rest, TopState{None{}, None{}}, True{}))
    case _:
      Fail{BadJson{}}

# Public JSON parser: see the bounded domain in the module header. The
# result is a typed Bump with sorted levels; callers must still run
# validate_bump and bind the computed root to a trusted anchor.
def json_to_bump(+s: String) -> Result<&2, &2, BumpError, Bump>:
  json_to_bump.go(skip_ws(s))

