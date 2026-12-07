import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ./bump_wire.bend as BumpWire
import ./bump_validate.bend as Validate

# ==============================================================================
# BRC-119 SubTree Unified Merkle Path (STUMP) wire codec and composition
# (bsv-plan-stump-wire)
#
# Reference: ReferenceRepos/BRCs/transactions/0119.md
# Fixture provenance: the two BRC-119 hex examples ("Hex Examples" section,
# tree height 1, two registered txids, each other's siblings), bytes
# transcribed verbatim; the optional block hash example appends 9fd160...fff9.
# The synthetic two-subtree block fixture (block height 12345, second subtree
# over 0xcc.../0xdd...) and the expected composed root were computed with an
# independent Python SHA-256d oracle (.scratch/stump_oracles.py).
#
# Wire format (BRC-119):
#   treeHeight: 1 byte (max 64) — the block-height field of BUMP is omitted
#   levels: exactly treeHeight levels, each: varint nLeaves, leaves
#   leaf: varint offset (subtree-relative) | flags byte (00 data | 01 duplicate |
#         02 client txid) | 32-byte hash iff flags != 01
#   trailing: OPTIONAL block hash — exactly 32 bytes, else reject:
#     0 remaining bytes  -> NoTrailer{}
#     exactly 32         -> BlockTrailer{block_hash}
#     1..31 remaining    -> BadBlockHash{} (wrong-length trailer)
#     more than 32       -> Trailing{}
#
# Design notes:
#   * Level and leaf encoding is identical to BRC-74; this module reuses the
#     BRC-74 level reader/encoder from bump_wire.bend and the checked reducer
#     from bump_validate.bend. Offsets and heights are two-word U64 or U32
#     values; never bridged through unary Nat.
#   * Tree height is 1..64 (BadHeight{} otherwise; level 0 must be non-empty).
#   * Composition (subtree + block path -> one compound BUMP):
#     given a STUMP (subtree proof, height S) and a BUMP path from the
#     subtree root to the block merkle root (tree height B), and the
#     subtree's slot index jj in the block's subtree array (0-based):
#       - jj < 2^B is enforced; S + B <= 64 is enforced; levels.len == S.
#       - at combined level h < S, a subtree-relative offset o maps to
#         abs = (jj << (S - h)) + o; o must satisfy o < 2^(S - h), otherwise
#         the subtree slot boundary is violated and Unsupported{} is returned.
#       - combined levels h >= S pass through unchanged (block-relative).
#       - the composed block_height is the block path's height; tree_height
#         becomes S + B. The STUMP's trailer (block hash) is treated as
#         delivery metadata and is not carried into the composed BUMP.
#     The composed BUMP is returned UNVALIDATED — the caller reduces it
#     against a trusted header (e.g. Validate.validate_bump). Composition
#     itself only enforces the structural boundaries above.
#   * A parsed STUMP is a syntax object; it is not SPV-verified until a
#     caller runs the reducer against a trusted block/subtree root.
# ==============================================================================

type StumpTrailer is Data:
  NoTrailer{}
  BlockTrailer{block_hash: +List<U32>}

type Stump is Data:
  Stump{tree_height: U32, levels: +List<+List<BumpWire.Leaf>>, trailer: StumpTrailer}

type StumpWireError is Data:
  BadHeight{}
  Truncated{}
  Trailing{}
  NonMinimal{}
  BadFlag{}
  BadBlockHash{}
  EmptyLevelZero{}
  Unsupported{}

# --- error mapping (callees first) ---

def stump_error_from_cursor(+e: Cursor.ParseError) -> StumpWireError:
  match e:
    case Cursor.UnexpectedEof{}:
      Truncated{}
    case Cursor.BadByte{}:
      Truncated{}
    case Cursor.ResourceLimit{}:
      Unsupported{}

def stump_error_from_bump(+e: BumpWire.BumpError) -> StumpWireError:
  match e:
    case BumpWire.Truncated{}:
      Truncated{}
    case BumpWire.BadVarint{}:
      NonMinimal{}
    case BumpWire.BadFlag{}:
      BadFlag{}
    case BumpWire.DuplicateOffset{}:
      Unsupported{}
    case BumpWire.EmptyLevelZero{}:
      EmptyLevelZero{}
    case BumpWire.BadHeight{}:
      BadHeight{}
    case _:
      Unsupported{}

def new_cursor_of.go(b: Bool, bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  match b:
    case True{}:
      Some{Cursor.Cursor{bs}}
    case False{}:
      None{}

def new_cursor_of(+bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  new_cursor_of.go(Validated.bytes_ok(bs), bs)

def read_height_byte.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, StumpWireError, Cursor.CursorU32>:
  match r:
    case Fail{e}:
      Fail{stump_error_from_cursor(e)}
    case Done{v}:
      Done{v}

def read_height_byte(+c: Cursor.Cursor) -> Result<&2, &2, StumpWireError, Cursor.CursorU32>:
  read_height_byte.go(Cursor.read_byte(c))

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

def levels_from.go(r: Result<&2, &2, BumpWire.BumpError, BumpWire.LevelsOut>) -> Result<&2, &2, StumpWireError, BumpWire.LevelsOut>:
  match r:
    case Fail{e}:
      Fail{stump_error_from_bump(e)}
    case Done{lo}:
      Done{lo}

def read_levels(+c: Cursor.Cursor, height: U32) -> Result<&2, &2, StumpWireError, BumpWire.LevelsOut>:
  levels_from.go(BumpWire.read_levels(c, U32.to_nat(height)))

def read_exact32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, StumpWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{stump_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_exact32(+c: Cursor.Cursor) -> Result<&2, &2, StumpWireError, Cursor.CursorExact>:
  read_exact32.go(Cursor.read_exact(32, 32, c))

# --- parsing: trailer classification ---

def trailer.hash.go(+levels: +List<+List<BumpWire.Leaf>>, +height: U32, r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, StumpWireError, Stump>:
  match r:
    case Fail{e}:
      Fail{stump_error_from_cursor(e)}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          Done{Stump{height, levels, BlockTrailer{bytes}}}

def trailer.hash(+rest4: Cursor.Cursor, +levels: +List<+List<BumpWire.Leaf>>, +height: U32) -> Result<&2, &2, StumpWireError, Stump>:
  trailer.hash.go(levels, height, Cursor.read_exact(32, 32, rest4))

def trailer.classify(+rest4: Cursor.Cursor, +levels: +List<+List<BumpWire.Leaf>>, +height: U32, gt32: Bool, is32: Bool, is0: Bool) -> Result<&2, &2, StumpWireError, Stump>:
  match gt32:
    case True{}:
      Fail{Trailing{}}
    case False{}:
      match is32:
        case True{}:
          trailer.hash(rest4, levels, height)
        case False{}:
          match is0:
            case True{}:
              Done{Stump{height, levels, NoTrailer{}}}
            case False{}:
              Fail{BadBlockHash{}}

def finish.go(+rest4: Cursor.Cursor, +levels: +List<+List<BumpWire.Leaf>>, +height: U32, gt32: Bool, is32: Bool, is0: Bool) -> Result<&2, &2, StumpWireError, Stump>:
  trailer.classify(rest4, levels, height, gt32, is32, is0)

def finish(+rest4: Cursor.Cursor, +levels: +List<+List<BumpWire.Leaf>>, +height: U32) -> Result<&2, &2, StumpWireError, Stump>:
  finish.go(rest4, levels, height,
    Nat.is_gt(Cursor.remaining(rest4), 32n),
    Nat.is_eq(Cursor.remaining(rest4), 32n),
    Nat.is_eq(Cursor.remaining(rest4), 0n))

def body.level0(+levels: +List<+List<BumpWire.Leaf>>, +height: U32, +rest5: Cursor.Cursor, ok: Bool) -> Result<&2, &2, StumpWireError, Stump>:
  match ok:
    case True{}:
      finish(rest5, levels, height)
    case False{}:
      Fail{EmptyLevelZero{}}

def body.done(r: Result<&2, &2, StumpWireError, BumpWire.LevelsOut>, +height: U32) -> Result<&2, &2, StumpWireError, Stump>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{lo}:
      match lo:
        case BumpWire.LevelsOut{+levels, rest5}:
          body.level0(levels, height, rest5, BumpWire.level0_ok(levels))

def parse.body(+rest3: Cursor.Cursor, +height: U32, ok: Bool) -> Result<&2, &2, StumpWireError, Stump>:
  match ok:
    case False{}:
      Fail{BadHeight{}}
    case True{}:
      body.done(read_levels(rest3, height), height)

def parse.height(r: Result<&2, &2, StumpWireError, Cursor.CursorU32>) -> Result<&2, &2, StumpWireError, Stump>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{+height, rest2}:
          parse.body(rest2, height, check_height(height))

def parse_result(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, StumpWireError, Stump>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{c}:
      parse.height(read_height_byte(c))

def deserialize_checked(+bs: +List<U32>) -> Result<&2, &2, StumpWireError, Stump>:
  parse_result(new_cursor_of(bs))

# --- serialization ---

def trailer_bytes(t: StumpTrailer) -> +List<U32>:
  match t:
    case NoTrailer{}:
      Nil{}
    case BlockTrailer{+block_hash}:
      block_hash

def serialize(+s: Stump) -> +List<U32>:
  match s:
    case Stump{tree_height, +levels, +trailer}:
      List.append(&2, U32, [tree_height],
        List.append(&2, U32, BumpWire.encode_levels(levels), trailer_bytes(trailer)))
# ==========================================================================
# Composition: subtree path + block path -> one compound BUMP
#
# abs(combined_level_h) = (jj << (S - h)) + o, with o < 2^(S - h) enforced;
# combined levels h >= S pass through unchanged (block-relative).
# ==========================================================================

def shl1_u64_n(n: Nat, +x: U64.U64) -> U64.U64:
  match n:
    case 0n:
      x
    case 1n+q:
      shl1_u64_n(q, Validate.shl1(x))

def pow2.go(fuel: Nat, +acc: U64.U64) -> U64.U64:
  match fuel:
    case 0n:
      acc
    case 1n+q:
      pow2.go(q, Validate.shl1(acc))

def pow2(n: Nat) -> U64.U64:
  pow2.go(n, U64.U64{1, 0})

# shift one leaf by delta; offsets >= limit reject (subtree slot boundary)
def shift_leaf.add2(+offset: U64.U64, flags: U32, +hash: +List<U32>, pair: (U64.U64 & Bool)) -> Result<&2, &2, StumpWireError, BumpWire.Leaf>:
  match pair:
    case (sum, True{}):
      Fail{Unsupported{}}
    case (sum, False{}):
      Done{BumpWire.Leaf{sum, flags, hash}}

def shift_leaf.add(+offset: U64.U64, flags: U32, +hash: +List<U32>, +delta: U64.U64) -> Result<&2, &2, StumpWireError, BumpWire.Leaf>:
  shift_leaf.add2(offset, flags, hash, U64.add_with_flags(offset, delta))

def shift_leaf.check(+offset: U64.U64, flags: U32, +hash: +List<U32>, +delta: U64.U64, code: Cmp) -> Result<&2, &2, StumpWireError, BumpWire.Leaf>:
  match code:
    case LT{}:
      shift_leaf.add(offset, flags, hash, delta)
    case _:
      Fail{Unsupported{}}

def shift_leaf(+leaf: BumpWire.Leaf, +delta: U64.U64, +limit: U64.U64) -> Result<&2, &2, StumpWireError, BumpWire.Leaf>:
  match leaf:
    case BumpWire.Leaf{offset, flags, hash}:
      shift_leaf.check(offset, flags, hash, delta, U64.cmp_u64(offset, limit))

def shift_level.go(+lvl: +List<BumpWire.Leaf>, +delta: U64.U64, +limit: U64.U64, +acc: +List<BumpWire.Leaf>, +step: Result<&2, &2, StumpWireError, BumpWire.Leaf>) -> Result<&2, &2, StumpWireError, +List<BumpWire.Leaf>>:
  match lvl:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{newlvl}:
          Done{List.reverse(&2, BumpWire.Leaf, newlvl <> acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          shift_level.go(t, delta, limit, rec <> acc, shift_leaf(h, delta, limit))

def shift_level(+lvl: +List<BumpWire.Leaf>, +delta: U64.U64, +limit: U64.U64) -> Result<&2, &2, StumpWireError, +List<BumpWire.Leaf>>:
  match lvl:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      shift_level.go(t, delta, limit, Nil{}, shift_leaf(h, delta, limit))

def compose_levels.go(+levels: +List<+List<BumpWire.Leaf>>, +jj: U64.U64, +s: Nat, +h: Nat, +acc: +List<+List<BumpWire.Leaf>>, +step: Result<&2, &2, StumpWireError, +List<BumpWire.Leaf>>) -> Result<&2, &2, StumpWireError, +List<+List<BumpWire.Leaf>>>:
  match levels:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{newlvl}:
          Done{List.reverse(&2, +List<BumpWire.Leaf>, newlvl <> acc)}
    case Con{lvl, rest}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{newlvl}:
          compose_levels.go(rest, jj, s, (h + 1n : Nat), newlvl <> acc,
            shift_level(lvl, shl1_u64_n(Nat.sub(s, h), jj), pow2(Nat.sub(s, h))))

def compose_levels.begin(+levels: +List<+List<BumpWire.Leaf>>, +jj: U64.U64, +s: Nat) -> Result<&2, &2, StumpWireError, +List<+List<BumpWire.Leaf>>>:
  match levels:
    case Nil{}:
      Fail{Unsupported{}}
    case Con{lvl0, rest}:
      compose_levels.go(rest, jj, s, 1n, Nil{},
        shift_level(lvl0, shl1_u64_n(Nat.sub(s, 0n), jj), pow2(Nat.sub(s, 0n))))
def compose_levels.go2(+levels: +List<+List<BumpWire.Leaf>>, +jj: U64.U64, s: Nat, s_ok: Bool) -> Result<&2, &2, StumpWireError, +List<+List<BumpWire.Leaf>>>:
  match s_ok:
    case False{}:
      Fail{Unsupported{}}
    case True{}:
      compose_levels.begin(levels, jj, s)

def compose_levels(+levels: +List<+List<BumpWire.Leaf>>, +jj: U64.U64, +s: Nat) -> Result<&2, &2, StumpWireError, +List<+List<BumpWire.Leaf>>>:
  compose_levels.go2(levels, jj, s, Nat.is_gt(s, 0n))


def jj_in_range.go(+jj: U64.U64, code: Cmp) -> Bool:
  match code:
    case LT{}:
      True{}
    case _:
      False{}

def jj_in_range(+jj: U64.U64, b: Nat) -> Bool:
  jj_in_range.go(jj, U64.cmp_u64(jj, pow2(b)))

def demote_subtree_marker.go(offset: U64.U64, flags: U32, hash: +List<U32>, demote: Bool) -> BumpWire.Leaf:
  match demote:
    case True{}:
      BumpWire.Leaf{offset, 0, hash}
    case False{}:
      BumpWire.Leaf{offset, flags, hash}

def demote_subtree_marker(+index: U64.U64, leaves: +List<BumpWire.Leaf>) -> +List<BumpWire.Leaf>:
  match leaves:
    case Nil{}:
      Nil{}
    case BumpWire.Leaf{+offset, +flags, hash} <> rest:
      demote_subtree_marker.go(offset, flags, hash, U32.is_eq(flags, 2) && Validate.u64_eq(offset, index))
        <> demote_subtree_marker(index, rest)

def demote_block_base(index: U64.U64, levels: +List<+List<BumpWire.Leaf>>) -> +List<+List<BumpWire.Leaf>>:
  match levels:
    case Nil{}:
      Nil{}
    case first <> rest:
      demote_subtree_marker(index, first) <> rest

def levels_have_count(n: Nat, levels: +List<+List<BumpWire.Leaf>>) -> Bool:
  match n levels:
    case 0n Nil{}:
      True{}
    case 1n+p Con{_, rest}:
      levels_have_count(p, rest)
    case _ _:
      False{}

# compose(stump, block, subtree_block_index):
#   S = stump.tree_height, B = block.tree_height; requires S >= 1,
#   S + B <= 64, exactly S and B levels, and subtree_block_index < 2^B.
#   A block-level marker for the subtree root moves to internal height S,
#   where it supplies a hash rather than marking a transaction.
def compose.finish(+block_levels: +List<+List<BumpWire.Leaf>>, +block_height: U64.U64, +subtree_block_index: U64.U64, s: Nat, b: Nat, r: Result<&2, &2, StumpWireError, +List<+List<BumpWire.Leaf>>>) -> Result<&2, &2, StumpWireError, BumpWire.Bump>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{shifted}:
      Done{BumpWire.Bump{block_height, U32.from_nat(Nat.add(s, b)), List.append(&2, +List<BumpWire.Leaf>, shifted, demote_block_base(subtree_block_index, block_levels))}}

def compose.go(+levels: +List<+List<BumpWire.Leaf>>, +block_levels: +List<+List<BumpWire.Leaf>>, +block_height: U64.U64, +subtree_block_index: U64.U64, +s: Nat, +b: Nat, jj_ok: Bool) -> Result<&2, &2, StumpWireError, BumpWire.Bump>:
  match jj_ok:
    case False{}:
      Fail{Unsupported{}}
    case True{}:
      compose.finish(block_levels, block_height, subtree_block_index, s, b, compose_levels(levels, subtree_block_index, s))

def compose.check(+levels: +List<+List<BumpWire.Leaf>>, +block_levels: +List<+List<BumpWire.Leaf>>, +block_height: U64.U64, +subtree_block_index: U64.U64, +s: Nat, +b: Nat, lengths_ok: Bool) -> Result<&2, &2, StumpWireError, BumpWire.Bump>:
  match lengths_ok:
    case False{}:
      Fail{Unsupported{}}
    case True{}:
      compose.go(levels, block_levels, block_height, subtree_block_index, s, b, jj_in_range(subtree_block_index, b))

def compose.height(+levels: +List<+List<BumpWire.Leaf>>, +block_levels: +List<+List<BumpWire.Leaf>>, block_height: U64.U64, subtree_block_index: U64.U64, s: U32, b: U32, bounded: Bool) -> Result<&2, &2, StumpWireError, BumpWire.Bump>:
  match bounded:
    case False{}:
      Fail{Unsupported{}}
    case True{}:
      +s_count = U32.to_nat(s)
      +b_count = U32.to_nat(b)
      compose.check(levels, block_levels, block_height, subtree_block_index, s_count, b_count,
        levels_have_count(s_count, levels) && levels_have_count(b_count, block_levels))

def compose(+stump: Stump, +block: BumpWire.Bump, +subtree_block_index: U64.U64) -> Result<&2, &2, StumpWireError, BumpWire.Bump>:
  match stump:
    case Stump{tree_height, +levels, trailer}:
      match block:
        case BumpWire.Bump{block_height, b_tree_height, +block_levels}:
          compose.height(levels, block_levels, block_height, subtree_block_index, tree_height, b_tree_height,
            U32.is_lt(0, tree_height) && U32.is_le(tree_height, 64) && U32.is_le(b_tree_height, U32.sub(64, tree_height)))
# ==========================================================================
# Fixtures and law predicates (closed conformance vectors)
#
# brc119_nohash_fixture / brc119_withhash_fixture are the two BRC-119
# "Hex Examples" (tree height 1, two registered txids), bytes transcribed
# verbatim. The block fixture is a synthetic two-subtree block (height
# 12345, second subtree over 0xcc.../0xdd... subtree), and the expected
# composed root was computed with an independent Python SHA-256d oracle.
# ==========================================================================

def brc119_nohash_fixture() -> +List<U32>:
  [
   1, 2, 0, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113, 1, 2, 186, 173, 244, 152, 160, 12, 165, 164, 77, 28,
   77, 157, 16, 59, 73, 1, 127, 83, 205, 140, 178, 167, 10, 156, 103, 252,
   136, 78, 205, 214, 34, 181
  ]

def brc119_withhash_fixture() -> +List<U32>:
  [
   1, 2, 0, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113, 1, 2, 186, 173, 244, 152, 160, 12, 165, 164, 77, 28,
   77, 157, 16, 59, 73, 1, 127, 83, 205, 140, 178, 167, 10, 156, 103, 252,
   136, 78, 205, 214, 34, 181, 159, 209, 96, 16, 34, 46, 234, 135, 25, 116,
   62, 209, 36, 212, 27, 124, 247, 165, 85, 19, 118, 71, 176, 172, 155, 18,
   17, 67, 57, 178, 255, 249
  ]

def trailer16_fixture() -> +List<U32>:
  [
   1, 2, 0, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113, 1, 2, 186, 173, 244, 152, 160, 12, 165, 164, 77, 28,
   77, 157, 16, 59, 73, 1, 127, 83, 205, 140, 178, 167, 10, 156, 103, 252,
   136, 78, 205, 214, 34, 181, 159, 209, 96, 16, 34, 46, 234, 135, 25, 116,
   62, 209, 36, 212, 27, 124
  ]

def trailer31_fixture() -> +List<U32>:
  [
   1, 2, 0, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113, 1, 2, 186, 173, 244, 152, 160, 12, 165, 164, 77, 28,
   77, 157, 16, 59, 73, 1, 127, 83, 205, 140, 178, 167, 10, 156, 103, 252,
   136, 78, 205, 214, 34, 181, 159, 209, 96, 16, 34, 46, 234, 135, 25, 116,
   62, 209, 36, 212, 27, 124, 247, 165, 85, 19, 118, 71, 176, 172, 155, 18,
   17, 67, 57, 178, 255
  ]

def trailer33_fixture() -> +List<U32>:
  [
   1, 2, 0, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113, 1, 2, 186, 173, 244, 152, 160, 12, 165, 164, 77, 28,
   77, 157, 16, 59, 73, 1, 127, 83, 205, 140, 178, 167, 10, 156, 103, 252,
   136, 78, 205, 214, 34, 181, 159, 209, 96, 16, 34, 46, 234, 135, 25, 116,
   62, 209, 36, 212, 27, 124, 247, 165, 85, 19, 118, 71, 176, 172, 155, 18,
   17, 67, 57, 178, 255, 249, 0
  ]

def zero_height_fixture() -> +List<U32>:
  [
   0, 2, 0, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113, 1, 2, 186, 173, 244, 152, 160, 12, 165, 164, 77, 28,
   77, 157, 16, 59, 73, 1, 127, 83, 205, 140, 178, 167, 10, 156, 103, 252,
   136, 78, 205, 214, 34, 181
  ]

def height65_fixture() -> +List<U32>:
  [
   65, 2, 0, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113, 1, 2, 186, 173, 244, 152, 160, 12, 165, 164, 77, 28,
   77, 157, 16, 59, 73, 1, 127, 83, 205, 140, 178, 167, 10, 156, 103, 252,
   136, 78, 205, 214, 34, 181
  ]

def bad_offset_fixture() -> +List<U32>:
  [
   1, 1, 2, 2, 17, 198, 144, 14, 238, 110, 104, 209, 145, 205, 37, 3,
   74, 95, 135, 46, 210, 158, 59, 105, 39, 57, 6, 161, 14, 2, 31, 57,
   237, 134, 100, 113
  ]

def block_fixture() -> +List<U32>:
  [
   253, 57, 48, 1, 1, 1, 0, 249, 27, 170, 95, 46, 43, 89, 187, 162,
   57, 112, 56, 92, 203, 180, 146, 158, 244, 27, 47, 228, 141, 216, 100, 87,
   174, 223, 179, 210, 174, 94, 1
  ]

def list_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          acc
        case _:
          False{}
    case Con{h, t}:
      match ys:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          list_eq(t, t2, acc && U32.is_eq(h, h2))


def roundtrip.go(r: Result<&2, &2, StumpWireError, Stump>, +fixture: +List<U32>) -> Bool:
  match r:
    case Done{s}:
      list_eq(serialize(s), fixture, True{})
    case Fail{_}:
      False{}


def nohash_roundtrip_ok() -> Bool:
  roundtrip.go(deserialize_checked(brc119_nohash_fixture()), brc119_nohash_fixture())


def withhash_roundtrip_ok() -> Bool:
  roundtrip.go(deserialize_checked(brc119_withhash_fixture()), brc119_withhash_fixture())


def block_bump() -> Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>:
  BumpWire.parse_bump(block_fixture())


def composed_root.root_of(ok: Validate.ValidateOk) -> Bool:
  match ok:
    case Validate.ValidateOk{block_height, tree_height, root}:
      list_eq(root,
        [176, 51, 105, 169, 160, 17, 154, 225, 158, 52, 229, 30, 170, 254, 90, 45,
         237, 212, 239, 37, 189, 210, 39, 134, 2, 90, 235, 31, 11, 115, 197, 74],
        True{})


def composed_root.validate(r: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>) -> Bool:
  match r:
    case Done{ok}:
      composed_root.root_of(ok)
    case Fail{_}:
      False{}



def composed_root.go(r: Result<&2, &2, StumpWireError, BumpWire.Bump>) -> Bool:
  match r:
    case Done{bump}:
      composed_root.validate(Validate.validate_bump(bump))
    case Fail{_}:
      False{}



def bad_offset.is_unsupported(e: StumpWireError) -> Bool:
  match e:
    case Unsupported{}:
      True{}
    case _:
      False{}


def bad_offset.result(r: Result<&2, &2, StumpWireError, BumpWire.Bump>) -> Bool:
  match r:
    case Fail{e}:
      bad_offset.is_unsupported(e)
    case Done{_}:
      False{}



def bad_offset.block(+stump: Stump, r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> Bool:
  match r:
    case Done{block}:
      bad_offset.result(compose(stump, block, U64.U64{0, 0}))
    case Fail{_}:
      False{}



def bad_offset.step(r: Result<&2, &2, StumpWireError, Stump>) -> Bool:
  match r:
    case Done{stump}:
      bad_offset.block(stump, block_bump())
    case Fail{_}:
      False{}



def bad_offset_rejected_ok() -> Bool:
  bad_offset.step(deserialize_checked(bad_offset_fixture()))



def composed_root.block(+stump: Stump, r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> Bool:
  match r:
    case Done{block}:
      composed_root.go(compose(stump, block, U64.U64{0, 0}))
    case Fail{_}:
      False{}


def composed_root.stump(r: Result<&2, &2, StumpWireError, Stump>) -> Bool:
  match r:
    case Done{stump}:
      composed_root.block(stump, block_bump())
    case Fail{_}:
      False{}



def compose_root_ok() -> Bool:
  composed_root.stump(deserialize_checked(brc119_nohash_fixture()))



def jj_range.result(r: Result<&2, &2, StumpWireError, BumpWire.Bump>) -> Bool:
  match r:
    case Fail{e}:
      bad_offset.is_unsupported(e)
    case Done{_}:
      False{}


def jj_range.block(+stump: Stump, r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> Bool:
  match r:
    case Done{block}:
      jj_range.result(compose(stump, block, U64.U64{2, 0}))
    case Fail{_}:
      False{}



def jj_range.step(r: Result<&2, &2, StumpWireError, Stump>) -> Bool:
  match r:
    case Done{stump}:
      jj_range.block(stump, block_bump())
    case Fail{_}:
      False{}



def jj_out_of_range_ok() -> Bool:
  jj_range.step(deserialize_checked(brc119_nohash_fixture()))



