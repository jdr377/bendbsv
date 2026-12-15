import Base
import ../primitives/u64.bend as U64
import ./bump_wire.bend as BumpWire
import ./bump_validate.bend as Validate

# ==============================================================================
# BUMP combine / trim / extract (bsv-plan-bump-merge)
#
# Reference: ReferenceRepos/ts-stack/packages/sdk/src/transaction/MerklePath.ts
#            (combine 526-572, extract 688-746, trim 574-629) and
#            ReferenceRepos/BRCs/transactions/0074.md (BUMP format; merging is
#            "the same algorithm defined in BRC-74 for combining BUMPs" —
#            BRC-119, "Merging STUMPs").
#
# Design notes:
#   * combine only accepts COMPATIBLE proofs: same block height, same tree
#     height, both paths must validate under the checked reducer with equal
#     roots. Anything else rejects before a leaf is merged.
#   * Merging is keyed by (level, offset). A slot present in both inputs:
#       flags 00 vs 02 with the same hash  -> the txid leaf wins (flags 02,
#                                             marked membership is preserved)
#       identical flags, identical hash     -> deduplicated
#       same slot, different hash           -> ConflictingHash{}
#       duplicate marker vs hash leaf       -> ConflictingFlag{}
#     Both inputs must be validated first, and the merged path is re-validated
#     (root equality) before returning; inconsistent merges reject rather than
#     emit a corrupt path.
#   * extract(target_set) builds the minimal compound proof for the given
#     txids: level 0 keeps the requested marked leaves and their siblings;
#     each higher level keeps the sibling slots of the working nodes. Absolute
#     offsets are preserved; all offsets are two-word U64 values. The
#     extracted proof is re-validated (root equality vs the source) before
#     returning. Empty target sets reject as EmptyTargets{}; a target that
#     does not appear as a marked level-0 leaf rejects as TargetNotFound{}.
#   * trim drops only nodes that are reconstructible from below (nodes not on
#     any marked path): trim(bump) == extract(bump, marked_txids). The
#     trimmed proof is re-validated (root equality) before returning.
#   * Levels missing from the output are preserved as empty levels (BRC-74
#     permits empty non-level-0 levels), so level indices never shift.
#   * Offsets never travel through unary Nat.
# ==============================================================================

type BumpOpsError is Data:
  HeightMismatch{}      # block height or tree height differs
  RootMismatch{}        # the validated roots differ (or merge re-validation fails)
  InvalidPath{}         # an input does not pass the checked reducer
  ConflictingHash{}
  ConflictingFlag{}
  EmptyTargets{}
  TargetNotFound{}

# --- helpers (callees first) ---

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

def hash_eq(+xs: +List<U32>, +ys: +List<U32>) -> Bool:
  list_eq(xs, ys, True{})

def offset_of(l: BumpWire.Leaf) -> U64.U64:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      offset

def flags_of(l: BumpWire.Leaf) -> U32:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      flags

def hash_of(l: BumpWire.Leaf) -> +List<U32>:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      hash

def leaf_append(+xs: +List<BumpWire.Leaf>, +ys: +List<BumpWire.Leaf>) -> +List<BumpWire.Leaf>:
  match xs:
    case Nil{}:
      ys
    case Con{h, t}:
      Con{h, leaf_append(t, ys)}

def first_offset(+ys: +List<BumpWire.Leaf>) -> U64.U64:
  match ys:
    case Nil{}:
      U64.U64{4294967295, 4294967295}
    case Con{h, t}:
      offset_of(h)

type EqInfo is Data:
  EqInfo{flag: U32, hashes_match: Bool, hx_txid: Bool, hy_txid: Bool}

def eq_flag.go(hx_dup: Bool, hy_dup: Bool) -> U32:
  match hx_dup:
    case True{}:
      match hy_dup:
        case True{}:
          1
        case False{}:
          2
    case False{}:
      match hy_dup:
        case True{}:
          2
        case False{}:
          0

def eq_flag(hxf: U32, hyf: U32) -> U32:
  eq_flag.go(U32.is_eq(hxf, 1), U32.is_eq(hyf, 1))

def pair_info(+hx: BumpWire.Leaf, +hy: BumpWire.Leaf) -> EqInfo:
  EqInfo{eq_flag(flags_of(hx), flags_of(hy)), hash_eq(hash_of(hx), hash_of(hy)),
         U32.is_eq(flags_of(hx), 2), U32.is_eq(flags_of(hy), 2)}

def merge_leaves.go(+xs: +List<BumpWire.Leaf>, +ys: +List<BumpWire.Leaf>, +acc: +List<BumpWire.Leaf>, +hx: BumpWire.Leaf, code: Cmp, info: EqInfo) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), Nil{})}
        case Con{hy, ty}:
          match ty:
            case Nil{}:
              match code:
                case LT{}:
                  Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), ys)}
                case GT{}:
                  Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hy <> acc), hx <> Nil{})}
                case EQ{}:
                  match info:
                    case EqInfo{flag, hashes_match, hx_txid, hy_txid}:
                      match flag:
                        case 1:
                          Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), Nil{})}
                        case 2:
                          Fail{ConflictingFlag{}}
                        case _:
                          match hashes_match:
                            case False{}:
                              Fail{ConflictingHash{}}
                            case True{}:
                              match hx_txid:
                                case True{}:
                                  Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), Nil{})}
                                case False{}:
                                  match hy_txid:
                                    case True{}:
                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hy <> acc), Nil{})}
                                    case False{}:
                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), Nil{})}
            case Con{hy2, ty2}:
              match code:
                case LT{}:
                  Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), ys)}
                case GT{}:
                  merge_leaves.go(Nil{}, ty, hy <> acc, hx,
                    U64.cmp_u64(offset_of(hx), first_offset(ty)), pair_info(hx, hy2))
                case EQ{}:
                  match info:
                    case EqInfo{flag, hashes_match, hx_txid, hy_txid}:
                      match flag:
                        case 1:
                          Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), ty)}
                        case 2:
                          Fail{ConflictingFlag{}}
                        case _:
                          match hashes_match:
                            case False{}:
                              Fail{ConflictingHash{}}
                            case True{}:
                              match hx_txid:
                                case True{}:
                                  Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), ty)}
                                case False{}:
                                  match hy_txid:
                                    case True{}:
                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hy <> acc), ty)}
                                    case False{}:
                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), ty)}
    case Con{hx2, tx2}:
      match ys:
        case Nil{}:
          Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), hx2 <> tx2)}
        case Con{hy, ty}:
          match ty:
            case Nil{}:
              match code:
                case LT{}:
                  merge_leaves.go(tx2, ys, hx <> acc, hx2,
                    U64.cmp_u64(offset_of(hx2), first_offset(ys)), pair_info(hx2, hy))
                case GT{}:
                  Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hy <> acc), hx <> (hx2 <> tx2))}
                case EQ{}:
                  match info:
                    case EqInfo{flag, hashes_match, hx_txid, hy_txid}:
                      match flag:
                        case 1:
                          Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), hx2 <> tx2)}
                        case 2:
                          Fail{ConflictingFlag{}}
                        case _:
                          match hashes_match:
                            case False{}:
                              Fail{ConflictingHash{}}
                            case True{}:
                              match hx_txid:
                                case True{}:
                                  Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), hx2 <> tx2)}
                                case False{}:
                                  match hy_txid:
                                    case True{}:
                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hy <> acc), hx2 <> tx2)}
                                    case False{}:
                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), hx2 <> tx2)}
            case Con{hy2, ty2}:
              match code:
                case LT{}:
                  merge_leaves.go(tx2, ys, hx <> acc, hx2,
                    U64.cmp_u64(offset_of(hx2), first_offset(ys)), pair_info(hx2, hy))
                case GT{}:
                  merge_leaves.go(hx2 <> tx2, ty, hy <> acc, hx,
                    U64.cmp_u64(offset_of(hx), first_offset(ty)), pair_info(hx, hy2))
                case EQ{}:
                  match info:
                    case EqInfo{flag, hashes_match, hx_txid, hy_txid}:
                      match flag:
                        case 1:
                          merge_leaves.go(tx2, ty, hx <> acc, hx2,
                            U64.cmp_u64(offset_of(hx2), first_offset(ty)), pair_info(hx2, hy2))
                        case 2:
                          Fail{ConflictingFlag{}}
                        case _:
                          match hashes_match:
                            case False{}:
                              Fail{ConflictingHash{}}
                            case True{}:
                              match hx_txid:
                                case True{}:
                                  merge_leaves.go(tx2, ty, hx <> acc, hx2,
                                    U64.cmp_u64(offset_of(hx2), first_offset(ty)), pair_info(hx2, hy2))
                                case False{}:
                                  match hy_txid:
                                    case True{}:
                                      merge_leaves.go(tx2, ty, hy <> acc, hx2,
                                        U64.cmp_u64(offset_of(hx2), first_offset(ty)), pair_info(hx2, hy2))
                                    case False{}:
                                      merge_leaves.go(tx2, ty, hx <> acc, hx2,
                                        U64.cmp_u64(offset_of(hx2), first_offset(ty)), pair_info(hx2, hy2))

def merge_leaves(+xs: +List<BumpWire.Leaf>, +ys: +List<BumpWire.Leaf>, +acc: +List<BumpWire.Leaf>) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  match xs:
    case Nil{}:
      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, acc), ys)}
    case Con{hx, tx}:
      match ys:
        case Nil{}:
          Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), tx)}
        case Con{hy, ty}:
          merge_leaves.go(tx, ys, acc, hx,
            U64.cmp_u64(offset_of(hx), first_offset(ys)), pair_info(hx, hy))

# --- level-wise merge of two BUMP level arrays ---

def merge_levels.go(+xs: +List<+List<BumpWire.Leaf>>, +ys: +List<+List<BumpWire.Leaf>>, +acc: +List<+List<BumpWire.Leaf>>, +step: Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>) -> Result<&2, &2, BumpOpsError, +List<+List<BumpWire.Leaf>>>:
  match xs:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{newlvl}:
          Done{List.append(&2, +List<BumpWire.Leaf>, List.reverse(&2, +List<BumpWire.Leaf>, newlvl <> acc), ys)}
    case Con{hx, tx}:
      match ys:
        case Nil{}:
          match step:
            case Fail{e}:
              Fail{e}
            case Done{newlvl}:
              Done{List.append(&2, +List<BumpWire.Leaf>, List.reverse(&2, +List<BumpWire.Leaf>, newlvl <> acc), tx)}
        case Con{hy, ty}:
          match step:
            case Fail{e}:
              Fail{e}
            case Done{newlvl}:
              merge_levels.go(tx, ty, newlvl <> acc, merge_leaves(hx, hy, Nil{}))

def merge_levels(+xs: +List<+List<BumpWire.Leaf>>, +ys: +List<+List<BumpWire.Leaf>>) -> Result<&2, &2, BumpOpsError, +List<+List<BumpWire.Leaf>>>:
  match xs:
    case Nil{}:
      Done{ys}
    case Con{hx, tx}:
      match ys:
        case Nil{}:
          Done{xs}
        case Con{hy, ty}:
          merge_levels.go(tx, ty, Nil{}, merge_leaves(hx, hy, Nil{}))

# --- root / validity predicates ---

def list_clone_32(+xs: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Con{h, list_clone_32(t)}

def root_of(ok: Validate.ValidateOk) -> +List<U32>:
  match ok:
    case Validate.ValidateOk{block_height, tree_height, root}:
      root

# --- combine (compatible proofs only) ---

type Clone32Out is Data:
  Clone32Out{c1: +List<U32>, c2: +List<U32>}

# Two deep clones of xs in one traversal (one for the reducer, one for the result).
def list_clone2.finish(out: Clone32Out, +h: U32) -> Clone32Out:
  match out:
    case Clone32Out{c1, c2}:
      Clone32Out{h <> c1, h <> c2}

def list_clone2(+xs: +List<U32>) -> Clone32Out:
  match xs:
    case Nil{}:
      Clone32Out{Nil{}, Nil{}}
    case Con{h, t}:
      list_clone2.finish(list_clone2(t), h)

type ClonePair is Data:
  ClonePair{c1: +List<+List<U32>>, c2: +List<+List<U32>>}

# Two independent deep clones of the targets list (one for the scan, one for the presence check).
def targets_clone2.finish(+out: ClonePair, h: Clone32Out) -> ClonePair:
  match out:
    case ClonePair{c1, c2}:
      match h:
        case Clone32Out{x1, x2}:
          ClonePair{x1 <> c1, x2 <> c2}

def targets_clone2(+xs: +List<+List<U32>>) -> ClonePair:
  match xs:
    case Nil{}:
      ClonePair{Nil{}, Nil{}}
    case Con{h, t}:
      targets_clone2.finish(targets_clone2(t), list_clone2(h))


type LeafCloneOut is Data:
  LeafCloneOut{c1: BumpWire.Leaf, c2: BumpWire.Leaf}

def leaf_clone2.finish(+out: Clone32Out, +offset: U64.U64, +flags: U32) -> LeafCloneOut:
  match out:
    case Clone32Out{c1, c2}:
      LeafCloneOut{BumpWire.Leaf{offset, flags, c1}, BumpWire.Leaf{offset, flags, c2}}

def leaf_clone2(+l: BumpWire.Leaf) -> LeafCloneOut:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      leaf_clone2.finish(list_clone2(hash), offset, flags)


type LevelCloneOut is Data:
  LevelCloneOut{c1: +List<BumpWire.Leaf>, c2: +List<BumpWire.Leaf>}

def level_clone2.finish(+out: LevelCloneOut, leaf: LeafCloneOut) -> LevelCloneOut:
  match out:
    case LevelCloneOut{c1, c2}:
      match leaf:
        case LeafCloneOut{l1, l2}:
          LevelCloneOut{l1 <> c1, l2 <> c2}

def level_clone2(+lvl: +List<BumpWire.Leaf>) -> LevelCloneOut:
  match lvl:
    case Nil{}:
      LevelCloneOut{Nil{}, Nil{}}
    case Con{h, t}:
      level_clone2.finish(level_clone2(t), leaf_clone2(h))


type LevelsCloneOut is Data:
  LevelsCloneOut{c1: +List<+List<BumpWire.Leaf>>, c2: +List<+List<BumpWire.Leaf>>}

def levels_clone2.finish(+out: LevelsCloneOut, lvl: LevelCloneOut) -> LevelsCloneOut:
  match out:
    case LevelsCloneOut{c1, c2}:
      match lvl:
        case LevelCloneOut{l1, l2}:
          LevelsCloneOut{l1 <> c1, l2 <> c2}

def levels_clone2(+levels: +List<+List<BumpWire.Leaf>>) -> LevelsCloneOut:
  match levels:
    case Nil{}:
      LevelsCloneOut{Nil{}, Nil{}}
    case Con{h, t}:
      levels_clone2.finish(levels_clone2(t), level_clone2(h))


def combine.check_root(+merged: +List<+List<BumpWire.Leaf>>, +block_height: U64.U64, +tree_height: U32, eq: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match eq:
    case True{}:
      Done{BumpWire.Bump{block_height, tree_height, merged}}
    case False{}:
      Fail{RootMismatch{}}

# The merged proof is re-validated; the reducer must accept it AND land on the
# same root, otherwise the merge is rejected (never silent corruption).
# (A cloned bump is validated since the reducer consumes the bump.)
def combine.revalidate2(r: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>, +merged: +List<+List<BumpWire.Leaf>>, +block_height: U64.U64, +tree_height: U32, +root: +List<U32>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match r:
    case Fail{_}:
      Fail{RootMismatch{}}
    case Done{ok}:
      combine.check_root(merged, block_height, tree_height, hash_eq(root, root_of(ok)))

def combine.revalidate(+clonepack: LevelsCloneOut, +block_height: U64.U64, +tree_height: U32, +root: +List<U32>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match clonepack:
    case LevelsCloneOut{c1, c2}:
      combine.revalidate2(Validate.validate_bump(BumpWire.Bump{block_height, tree_height, c1}), c2, block_height, tree_height, root)

def combine.finish(+block_height: U64.U64, +tree_height: U32, +levels: +List<+List<BumpWire.Leaf>>, +bl: +List<+List<BumpWire.Leaf>>, m: Result<&2, &2, BumpOpsError, +List<+List<BumpWire.Leaf>>>, +root: +List<U32>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{merged}:
      combine.revalidate(levels_clone2(merged), block_height, tree_height, root)

def combine.merge_all(+a: BumpWire.Bump, +b: BumpWire.Bump, +oa: Validate.ValidateOk) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match a:
    case BumpWire.Bump{block_height, tree_height, +levels}:
      match b:
        case BumpWire.Bump{bh, th, +bl}:
          combine.finish(block_height, tree_height, levels, bl, merge_levels(BumpWire.sort_levels(levels), BumpWire.sort_levels(bl)), root_of(oa))

def combine.verify2(+a: BumpWire.Bump, +b: BumpWire.Bump, +root: +List<U32>, eq: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match a:
    case BumpWire.Bump{block_height, tree_height, +levels}:
      match b:
        case BumpWire.Bump{bh, th, +bl}:
          match eq:
            case False{}:
              Fail{RootMismatch{}}
            case True{}:
              combine.finish(block_height, tree_height, levels, bl, merge_levels(BumpWire.sort_levels(levels), BumpWire.sort_levels(bl)), root)

def combine.verify(+a: BumpWire.Bump, +b: BumpWire.Bump, +oa: Validate.ValidateOk, +ob: Validate.ValidateOk) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match oa:
    case Validate.ValidateOk{block_height, tree_height, root}:
      match ob:
        case Validate.ValidateOk{bh2, th2, root2}:
          combine.verify2(a, b, root, hash_eq(list_clone_32(root), root2))

def combine.validate(+a: BumpWire.Bump, +b: BumpWire.Bump, ra: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>, rb: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match ra:
    case Fail{_}:
      Fail{InvalidPath{}}
    case Done{oa}:
      match rb:
        case Fail{_}:
          Fail{InvalidPath{}}
        case Done{ob}:
          combine.verify(a, b, oa, ob)

def combine.heights(+a: BumpWire.Bump, +b: BumpWire.Bump, ok: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match ok:
    case False{}:
      Fail{HeightMismatch{}}
    case True{}:
      combine.validate(a, b, Validate.validate_bump(a), Validate.validate_bump(b))

def combine.heights_ok(+a: BumpWire.Bump, +b: BumpWire.Bump) -> Bool:
  match a:
    case BumpWire.Bump{block_height, tree_height, levels}:
      match b:
        case BumpWire.Bump{bh, th, levels2}:
          U32.is_eq(tree_height, th) && Validate.u64_eq(block_height, bh)

# Combine two compatible compound proofs (same block height and tree height,
# both reducing to the same root): returns the merged compound proof.
# The merge keeps every marked (flags 02) leaf from BOTH inputs; conflicting
# slots reject (see the header notes). The merged proof is re-validated
# against the shared root before returning.
def combine(+a: BumpWire.Bump, +b: BumpWire.Bump) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  combine.heights(a, b, combine.heights_ok(a, b))


# ==========================================================================


# ==============================================================================
# extract / trim: minimal compound path for a target set
#
# The source compound proof is validated first (root r). Each target must
# appear as a marked (flags 02) level-0 leaf, else TargetNotFound{}.
# Level 0 keeps the requested marked leaves plus their offset-sorted sibling
# slots (absolute offsets preserved). Each higher level keeps the sibling
# slot (offset ^ 1) of every active working node; active sets are
# deduplicated by halving. The extracted proof is re-validated against r
# before returning. trim(b) == extract(b, the marked txids of b).
# ==============================================================================










def hash_in_targets_go(+targets: +List<+List<U32>>, +hash: +List<U32>, eq: Bool) -> Bool:
  match targets:
    case Nil{}:
      eq
    case Con{h, t2}:
      match eq:
        case True{}:
          True{}
        case False{}:
          hash_in_targets_go(t2, hash, hash_eq(hash, h))

def hash_in_targets(+hash: +List<U32>, +targets: +List<+List<U32>>) -> Bool:
  match targets:
    case Nil{}:
      False{}
    case Con{h, t}:
      hash_in_targets_go(t, hash, hash_eq(hash, h))

def keep_target_leaf_go(+offset: U64.U64, flags: U32, +hash: +List<U32>, marked: Bool, in_targets: Bool) -> Maybe<BumpWire.Leaf>:
  match marked:
    case False{}:
      None{}
    case True{}:
      match in_targets:
        case False{}:
          None{}
        case True{}:
          Some{BumpWire.Leaf{offset, flags, hash}}

def keep_target_leaf(+l: BumpWire.Leaf, +targets: +List<+List<U32>>) -> Maybe<BumpWire.Leaf>:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      keep_target_leaf_go(offset, flags, hash, U32.is_eq(flags, 2), hash_in_targets(hash, targets))

type KeptStep is Data:
  Kept{leaf: BumpWire.Leaf}
  NoKeep{}

def scan_level0_step_of(m: Maybe<BumpWire.Leaf>) -> KeptStep:
  match m:
    case Some{leaf}:
      Kept{leaf}
    case None{}:
      NoKeep{}

def scan_level0_go(+level0: +List<BumpWire.Leaf>, +targets: +List<+List<U32>>, +acc: +List<BumpWire.Leaf>, +step: KeptStep) -> +List<BumpWire.Leaf>:
  match level0:
    case Nil{}:
      match step:
        case Kept{leaf}:
          List.reverse(&2, BumpWire.Leaf, leaf <> acc)
        case NoKeep{}:
          List.reverse(&2, BumpWire.Leaf, acc)
    case Con{h, t}:
      match step:
        case Kept{leaf}:
          scan_level0_go(t, targets, leaf <> acc, scan_level0_step_of(keep_target_leaf(h, targets)))
        case NoKeep{}:
          scan_level0_go(t, targets, acc, scan_level0_step_of(keep_target_leaf(h, targets)))

def scan_level0_keep(+level0: +List<BumpWire.Leaf>, +targets: +List<+List<U32>>) -> +List<BumpWire.Leaf>:
  match level0:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      scan_level0_go(t, targets, Nil{}, scan_level0_step_of(keep_target_leaf(h, targets)))

def flags_is_txid(flags: U32) -> Bool:
  U32.is_eq(flags, 2)

def target_present_txid(eq: Bool, +hash: +List<U32>, +target: +List<U32>) -> Bool:
  match eq:
    case True{}:
      hash_eq(hash, target)
    case False{}:
      False{}

def target_present_go(flags: U32, +hash: +List<U32>, +target: +List<U32>) -> Bool:
  target_present_txid(flags_is_txid(flags), hash, target)

def target_present_head(l: BumpWire.Leaf, +target: +List<U32>) -> Bool:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      target_present_go(flags, hash, target)

def and_same(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_same(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def target_present(+target: +List<U32>, +level0: +List<BumpWire.Leaf>) -> Bool:
  match level0:
    case Nil{}:
      False{}
    case Con{h, t}:
      or_same(target_present_head(h, target), target_present(target, t))

def all_targets_present(+level0: +List<BumpWire.Leaf>, +targets: +List<+List<U32>>) -> Bool:
  match targets:
    case Nil{}:
      True{}
    case Con{h, t}:
      and_same(target_present(h, level0), all_targets_present(level0, t))

def shr1_u64(+x: U64.U64) -> U64.U64:
  Validate.shr1(x)

def u64_one_xor(+b: U32) -> Bool:
  U32.is_eq(b, 1)

def u64_xor_one_go(eq: Bool, +lo: U32, +hi: U32) -> U64.U64:
  match eq:
    case True{}:
      U64.U64{(lo - 1 : U32), hi}
    case False{}:
      U64.U64{(lo + 1 : U32), hi}

def u64_xor_one(+x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{lo, hi}:
      u64_xor_one_go(U32.is_eq(U32.and(lo, 1), 1), lo, hi)

def sibling_offset(+offset: U64.U64) -> U64.U64:
  u64_xor_one(offset)

def find_by_offset_inner_go(eq: Bool, +l: BumpWire.Leaf) -> Maybe<BumpWire.Leaf>:
  match eq:
    case True{}:
      Some{l}
    case False{}:
      None{}

def find_by_offset_inner(+l: BumpWire.Leaf, +want: U64.U64) -> Maybe<BumpWire.Leaf>:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      find_by_offset_inner_go(Validate.u64_eq(offset, want), BumpWire.Leaf{offset, flags, hash})

def find_by_offset_go(+level: +List<BumpWire.Leaf>, +offset: U64.U64, found: Maybe<BumpWire.Leaf>) -> Maybe<BumpWire.Leaf>:
  match level:
    case Nil{}:
      match found:
        case Some{l}:
          Some{l}
        case None{}:
          None{}
    case Con{h, t}:
      match found:
        case Some{l}:
          Some{l}
        case None{}:
          find_by_offset_go(t, offset, find_by_offset_inner(h, offset))

def find_by_offset(+level: +List<BumpWire.Leaf>, +offset: U64.U64) -> Maybe<BumpWire.Leaf>:
  find_by_offset_go(level, offset, None{})

def append_all(+xs: +List<BumpWire.Leaf>, +ys: +List<BumpWire.Leaf>) -> +List<BumpWire.Leaf>:
  match xs:
    case Nil{}:
      ys
    case Con{h, t}:
      Con{h, append_all(t, ys)}



type SibStep is Data:
  SibFail{error: BumpOpsError}
  SibLeaf{leaf: BumpWire.Leaf}
  SibSkip{}

# True when the level's only leaf is the active node itself: its sibling
# slot lies outside a 1-leaf tree (singleton root), so there is no
# sibling leaf to collect rather than a missing required partner.
def sole_self_leaf(+level: +List<BumpWire.Leaf>, +offset: U64.U64) -> Bool:
  match level:
    case Nil{}:
      False{}
    case Con{h, t}:
      match t:
        case Nil{}:
          Validate.u64_eq(offset_of(h), offset)
        case Con{_, _}:
          False{}

def collect_siblings_begin_step(+level: +List<BumpWire.Leaf>, +offset: U64.U64, m: Maybe<BumpWire.Leaf>, skip: Bool, sole: Bool) -> SibStep:
  match m:
    case Some{leaf}:
      match skip:
        case True{}:
          SibSkip{}
        case False{}:
          SibLeaf{leaf}
    case None{}:
      match sole:
        case True{}:
          SibSkip{}
        case False{}:
          SibFail{TargetNotFound{}}

def collect_siblings_begin(+level: +List<BumpWire.Leaf>, +offset: U64.U64, +exclude: +List<U64.U64>) -> SibStep:
  collect_siblings_begin_step(level, offset, find_by_offset(level, sibling_offset(offset)), Validate.find_in_list(exclude, sibling_offset(offset)), sole_self_leaf(level, offset))

def collect_siblings_go(+active: +List<U64.U64>, +level: +List<BumpWire.Leaf>, +exclude: +List<U64.U64>, +acc: +List<BumpWire.Leaf>, +step: SibStep) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  match active:
    case Nil{}:
      match step:
        case SibFail{e}:
          Fail{e}
        case SibLeaf{leaf}:
          Done{List.reverse(&2, BumpWire.Leaf, leaf <> acc)}
        case SibSkip{}:
          Done{List.reverse(&2, BumpWire.Leaf, acc)}
    case Con{o, t}:
      match step:
        case SibFail{e}:
          Fail{e}
        case SibLeaf{leaf}:
          collect_siblings_go(t, level, exclude, leaf <> acc, collect_siblings_begin(level, o, exclude))
        case SibSkip{}:
          collect_siblings_go(t, level, exclude, acc, collect_siblings_begin(level, o, exclude))

def collect_siblings(+active: +List<U64.U64>, +level: +List<BumpWire.Leaf>, +exclude: +List<U64.U64>, +acc: +List<BumpWire.Leaf>) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  match active:
    case Nil{}:
      Done{List.reverse(&2, BumpWire.Leaf, acc)}
    case Con{o, t}:
      collect_siblings_go(t, level, exclude, acc, collect_siblings_begin(level, o, exclude))

def map_shr1(+xs: +List<U64.U64>) -> +List<U64.U64>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Con{shr1_u64(h), map_shr1(t)}

def acc_head(+ts: +List<U64.U64>) -> U64.U64:
  match ts:
    case Nil{}:
      U64.U64{4294967295, 4294967295}
    case Con{h, t}:
      h

def dedupe_go(+xs: +List<U64.U64>, +acc: +List<U64.U64>, eq: Bool) -> +List<U64.U64>:
  match xs:
    case Nil{}:
      List.reverse(&2, U64.U64, acc)
    case Con{h, t}:
      match eq:
        case True{}:
          dedupe_go(t, acc, Validate.u64_eq(h, acc_head(t)))
        case False{}:
          dedupe_go(t, h <> acc, Validate.u64_eq(h, acc_head(t)))

def dedupe_u64(+xs: +List<U64.U64>) -> +List<U64.U64>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      dedupe_go(t, [h], Validate.u64_eq(h, acc_head(t)))

def active_of(+kept: +List<BumpWire.Leaf>) -> +List<U64.U64>:
  match kept:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      match h:
        case BumpWire.Leaf{offset, flags, hash}:
          Con{offset, active_of(t)}

def next_active(+active: +List<U64.U64>) -> +List<U64.U64>:
  dedupe_u64(map_shr1(active))

def level0_output_then(+kept: +List<BumpWire.Leaf>, r: Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{siblings}:
      Done{BumpWire.sort_level(append_all(kept, siblings))}

def level0_output(+kept: +List<BumpWire.Leaf>, +source: +List<BumpWire.Leaf>) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  # Level-0 siblings that are themselves kept targets are already present
  # as kept leaves; appending them would duplicate the (level, offset) slot.
  level0_output_then(kept, collect_siblings(active_of(kept), source, active_of(kept), Nil{}))

def siblings_output_then(+level: +List<BumpWire.Leaf>, r: Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{out}:
      Done{BumpWire.sort_level(out)}

def siblings_output(+active: +List<U64.U64>, +level: +List<BumpWire.Leaf>) -> Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>:
  siblings_output_then(level, collect_siblings(active, level, Nil{}, Nil{}))

def extract_levels_go(+rest: +List<+List<BumpWire.Leaf>>, +active: +List<U64.U64>, +acc: +List<+List<BumpWire.Leaf>>, step: Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>) -> Result<&2, &2, BumpOpsError, +List<+List<BumpWire.Leaf>>>:
  match rest:
    case Nil{}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{out}:
          Done{List.reverse(&2, +List<BumpWire.Leaf>, out <> acc)}
    case Con{lvl, rest2}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{out}:
          extract_levels_go(rest2, next_active(active), out <> acc, siblings_output(active, lvl))

def extract_levels(+levels: +List<+List<BumpWire.Leaf>>, +active: +List<U64.U64>, +acc: +List<+List<BumpWire.Leaf>>) -> Result<&2, &2, BumpOpsError, +List<+List<BumpWire.Leaf>>>:
  match levels:
    case Nil{}:
      Done{List.reverse(&2, +List<BumpWire.Leaf>, acc)}
    case Con{lvl, rest}:
      extract_levels_go(rest, next_active(active), acc, siblings_output(active, lvl))

def finish_root_done(+merged: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, eq: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match eq:
    case True{}:
      Done{BumpWire.Bump{bh, th, merged}}
    case False{}:
      Fail{RootMismatch{}}

def finish_extract2(r: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>, +merged: +List<+List<BumpWire.Leaf>>, +root: +List<U32>, +bh: U64.U64, +th: U32) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match r:
    case Fail{_}:
      Fail{RootMismatch{}}
    case Done{ok}:
      match ok:
        case Validate.ValidateOk{block_height, tree_height, r2}:
          finish_root_done(merged, bh, th, hash_eq(root, r2))

def finish_extract_step(+clonepack: LevelsCloneOut, +root: +List<U32>, +bh: U64.U64, +th: U32) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match clonepack:
    case LevelsCloneOut{c1, c2}:
      finish_extract2(Validate.validate_bump(BumpWire.Bump{bh, th, c1}), c2, root, bh, th)

def finish_extract(r: Result<&2, &2, BumpOpsError, +List<+List<BumpWire.Leaf>>>, +root: +List<U32>, +bh: U64.U64, +th: U32) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex_levels}:
      finish_extract_step(levels_clone2(ex_levels), root, bh, th)

def extract_then(r: Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>, +rest: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, +root: +List<U32>, +kept: +List<BumpWire.Leaf>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{out0}:
      finish_extract(extract_levels(rest, next_active(active_of(kept)), Con{out0, Nil{}}), root, bh, th)







def kept_head_eq(l: BumpWire.Leaf, +target: +List<U32>) -> Bool:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      and_same(flags_is_txid(flags), hash_eq(hash, target))


def kept_maybe(+kept: +List<BumpWire.Leaf>, +target: +List<U32>) -> Bool:
  match kept:
    case Nil{}:
      False{}
    case Con{h, t}:
      or_same(kept_head_eq(h, target), kept_maybe(t, target))


def all_targets_in_kept(+kept: +List<BumpWire.Leaf>, +targets: +List<+List<U32>>) -> Bool:
  match targets:
    case Nil{}:
      True{}
    case Con{h, t}:
      and_same(kept_maybe(kept, h), all_targets_in_kept(kept, t))


def kept_is_nil(+kept: +List<BumpWire.Leaf>) -> Bool:
  match kept:
    case Nil{}:
      True{}
    case Con{_, _}:
      False{}

def extract_step.go(+lvl0: +List<BumpWire.Leaf>, +rest: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, +root: +List<U32>, +kept: +List<BumpWire.Leaf>, present: Bool, kept_nil: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match present:
    case False{}:
      Fail{TargetNotFound{}}
    case True{}:
      match kept_nil:
        case True{}:
          Fail{EmptyTargets{}}
        case False{}:
          extract_then(level0_output(kept, lvl0), rest, bh, th, root, kept)

def extract_step(+lvl0: +List<BumpWire.Leaf>, +rest: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, +root: +List<U32>, +kept: +List<BumpWire.Leaf>, present: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  extract_step.go(lvl0, rest, bh, th, root, kept, present, kept_is_nil(kept))


def extract_run2(+lvl0: +List<BumpWire.Leaf>, +rest: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, +root: +List<U32>, +targets: +List<+List<U32>>, +kept: +List<BumpWire.Leaf>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  extract_step(lvl0, rest, bh, th, root, kept, all_targets_in_kept(kept, targets))



def targets_clone.entry(+clonepack: ClonePair, +lvl0: +List<BumpWire.Leaf>, +rest: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, +root: +List<U32>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match clonepack:
    case ClonePair{c1, c2}:
      extract_run2(lvl0, rest, bh, th, root, c1, scan_level0_keep(lvl0, c2))

def extract_run(+levels: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, +root: +List<U32>, +targets: +List<+List<U32>>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match levels:
    case Nil{}:
      Fail{EmptyTargets{}}
    case Con{lvl0, rest}:
      targets_clone.entry(targets_clone2(targets), lvl0, rest, bh, th, root)


def extract_then_validate(r: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>, +levels: +List<+List<BumpWire.Leaf>>, +bh: U64.U64, +th: U32, +targets: +List<+List<U32>>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match r:
    case Fail{_}:
      Fail{RootMismatch{}}
    case Done{ok}:
      match ok:
        case Validate.ValidateOk{block_height, tree_height, root}:
          extract_run(levels, bh, th, root, targets)

def extract_source(+clonepack: LevelsCloneOut, +bh: U64.U64, +th: U32, +targets: +List<+List<U32>>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match clonepack:
    case LevelsCloneOut{c1, c2}:
      extract_then_validate(Validate.validate_bump(BumpWire.Bump{bh, th, c1}), c2, bh, th, targets)

def extract(+bump: BumpWire.Bump, +targets: +List<+List<U32>>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match bump:
    case BumpWire.Bump{block_height, tree_height, +levels}:
      extract_source(levels_clone2(levels), block_height, tree_height, targets)

type MarkStep is Data:
  MarkKeep{hash: +List<U32>}
  MarkSkip{}

def mark_step_go(flags: U32, +hash: +List<U32>, ok: Bool) -> MarkStep:
  match ok:
    case True{}:
      MarkKeep{hash}
    case False{}:
      MarkSkip{}

def mark_step_of(+h: BumpWire.Leaf) -> MarkStep:
  match h:
    case BumpWire.Leaf{offset, flags, hash}:
      mark_step_go(flags, hash, flags_is_txid(flags))

def mark_hashes_go(+level0: +List<BumpWire.Leaf>, +acc: +List<+List<U32>>, +step: MarkStep) -> +List<+List<U32>>:
  match level0:
    case Nil{}:
      match step:
        case MarkKeep{hash}:
          List.reverse(&2, +List<U32>, hash <> acc)
        case MarkSkip{}:
          List.reverse(&2, +List<U32>, acc)
    case Con{h, t}:
      match step:
        case MarkKeep{hash}:
          mark_hashes_go(t, hash <> acc, mark_step_of(h))
        case MarkSkip{}:
          mark_hashes_go(t, acc, mark_step_of(h))

def mark_hashes(+level0: +List<BumpWire.Leaf>) -> +List<+List<U32>>:
  match level0:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      mark_hashes_go(t, Nil{}, mark_step_of(h))

def trim.step(+clonepack: LevelCloneOut, +bh: U64.U64, +th: U32, +rest: +List<+List<BumpWire.Leaf>>) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match clonepack:
    case LevelCloneOut{c1, c2}:
      extract(BumpWire.Bump{bh, th, Con{c2, rest}}, mark_hashes(c1))

def trim(+bump: BumpWire.Bump) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:
  match bump:
    case BumpWire.Bump{block_height, tree_height, +levels}:
      match levels:
        case Nil{}:
          Fail{EmptyTargets{}}
        case Con{lvl0, rest}:
          trim.step(level_clone2(lvl0), block_height, tree_height, rest)

# ==========================================================================
# Fixtures for the closed conformance vectors
# ==========================================================================

def fixture_p1() -> +List<U32>:
  [
   100, 2, 2, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 1, 1, 0, 249, 27, 170, 95, 46, 43,
   89, 187, 162, 57, 112, 56, 92, 203, 180, 146, 158, 244, 27, 47, 228, 141,
   216, 100, 87, 174, 223, 179, 210, 174, 94, 1,
  ]
  # len 106

def fixture_p2() -> +List<U32>:
  [
   100, 2, 2, 2, 2, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 3, 0, 221, 221, 221, 221, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 1, 0, 0, 73, 157, 13, 59, 57, 55,
   63, 185, 183, 176, 243, 153, 183, 65, 31, 122, 242, 19, 217, 28, 50, 98,
   66, 128, 233, 149, 174, 15, 142, 183, 118, 251,
  ]
  # len 106

def fixture_p1_alt_sibling() -> +List<U32>:
  [
   100, 2, 2, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 1, 1, 0, 238, 238, 238, 238, 238, 238,
   238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238,
   238, 238, 238, 238, 238, 238, 238, 238, 238, 238,
  ]
  # len 106

def fixture_p1_alt_height() -> +List<U32>:
  [
   200, 2, 2, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 1, 1, 0, 249, 27, 170, 95, 46, 43,
   89, 187, 162, 57, 112, 56, 92, 203, 180, 146, 158, 244, 27, 47, 228, 141,
   216, 100, 87, 174, 223, 179, 210, 174, 94, 1,
  ]
  # len 106

def fixture_upgrade() -> +List<U32>:
  [
   100, 2, 2, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 1, 2, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 1, 1, 0, 249, 27, 170, 95, 46, 43,
   89, 187, 162, 57, 112, 56, 92, 203, 180, 146, 158, 244, 27, 47, 228, 141,
   216, 100, 87, 174, 223, 179, 210, 174, 94, 1,
  ]
  # len 106

def fixture_p_extra() -> +List<U32>:
  [
   100, 3, 8, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 2, 2, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 204, 204, 204, 204, 3, 0, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 4, 0, 238, 238, 238,
   238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238,
   238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 5, 0, 239,
   239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239,
   239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 6,
   0, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240,
   240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240,
   240, 7, 0, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241,
   241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241,
   241, 241, 241, 2, 0, 0, 73, 157, 13, 59, 57, 55, 63, 185, 183, 176,
   243, 153, 183, 65, 31, 122, 242, 19, 217, 28, 50, 98, 66, 128, 233, 149,
   174, 15, 142, 183, 118, 251, 1, 0, 249, 27, 170, 95, 46, 43, 89, 187,
   162, 57, 112, 56, 92, 203, 180, 146, 158, 244, 27, 47, 228, 141, 216, 100,
   87, 174, 223, 179, 210, 174, 94, 1, 1, 1, 0, 159, 149, 158, 49, 235,
   70, 213, 87, 16, 239, 28, 112, 55, 118, 189, 176, 102, 146, 68, 180, 29,
   92, 26, 248, 11, 64, 196, 106, 187, 193, 228, 63,
  ]
  # len 379


def fixture_p_merged() -> +List<U32>:
  [
   100, 2, 4, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 2, 2, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 204, 204, 204, 204, 3, 0, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 2, 0, 0, 73, 157,
   13, 59, 57, 55, 63, 185, 183, 176, 243, 153, 183, 65, 31, 122, 242, 19,
   217, 28, 50, 98, 66, 128, 233, 149, 174, 15, 142, 183, 118, 251, 1, 0,
   249, 27, 170, 95, 46, 43, 89, 187, 162, 57, 112, 56, 92, 203, 180, 146,
   158, 244, 27, 47, 228, 141, 216, 100, 87, 174, 223, 179, 210, 174, 94, 1
  ]
  # len 208

def fixture_trimmed() -> +List<U32>:
  [
   100, 3, 4, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 2, 2, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
   204, 204, 204, 204, 204, 204, 204, 204, 204, 3, 0, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221,
   221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 2, 0, 0, 73, 157,
   13, 59, 57, 55, 63, 185, 183, 176, 243, 153, 183, 65, 31, 122, 242, 19,
   217, 28, 50, 98, 66, 128, 233, 149, 174, 15, 142, 183, 118, 251, 1, 0,
   249, 27, 170, 95, 46, 43, 89, 187, 162, 57, 112, 56, 92, 203, 180, 146,
   158, 244, 27, 47, 228, 141, 216, 100, 87, 174, 223, 179, 210, 174, 94, 1,
   1, 1, 0, 159, 149, 158, 49, 235, 70, 213, 87, 16, 239, 28, 112, 55,
   118, 189, 176, 102, 146, 68, 180, 29, 92, 26, 248, 11, 64, 196, 106, 187,
   193, 228, 63
  ]
  # len 243

def fixture_conflict_hash() -> +List<U32>:
  [
    100, 3, 8, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
    170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
    170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
    187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
    187, 187, 187, 187, 187, 187, 187, 2, 2, 204, 204, 204, 204, 204, 204, 204,
    204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
    204, 204, 204, 204, 204, 204, 204, 204, 204, 3, 0, 221, 221, 221, 221, 221,
    221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221,
    221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 4, 0, 238, 238, 238,
    238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238,
    238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 5, 0, 51,
    51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51,
    51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 6,
    0, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240,
    240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240,
    240, 7, 0, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241,
    241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241,
    241, 241, 241, 2, 0, 0, 73, 157, 13, 59, 57, 55, 63, 185, 183, 176,
    243, 153, 183, 65, 31, 122, 242, 19, 217, 28, 50, 98, 66, 128, 233, 149,
    174, 15, 142, 183, 118, 251, 1, 0, 249, 27, 170, 95, 46, 43, 89, 187,
    162, 57, 112, 56, 92, 203, 180, 146, 158, 244, 27, 47, 228, 141, 216, 100,
    87, 174, 223, 179, 210, 174, 94, 1, 1, 1, 0, 159, 149, 158, 49, 235,
    70, 213, 87, 16, 239, 28, 112, 55, 118, 189, 176, 102, 146, 68, 180, 29,
    92, 26, 248, 11, 64, 196, 106, 187, 193, 228, 63
  ]
  # len 379

def fixture_conflict_flag() -> +List<U32>:
  [
    100, 3, 8, 0, 2, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
    170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
    170, 170, 170, 170, 170, 1, 0, 187, 187, 187, 187, 187, 187, 187, 187, 187,
    187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
    187, 187, 187, 187, 187, 187, 187, 2, 2, 204, 204, 204, 204, 204, 204, 204,
    204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
    204, 204, 204, 204, 204, 204, 204, 204, 204, 3, 0, 221, 221, 221, 221, 221,
    221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221,
    221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 221, 4, 1, 238, 238, 238,
    238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238,
    238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 238, 5, 0, 239,
    239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239,
    239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 6,
    0, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240,
    240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240, 240,
    240, 7, 0, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241,
    241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241, 241,
    241, 241, 241, 2, 0, 0, 73, 157, 13, 59, 57, 55, 63, 185, 183, 176,
    243, 153, 183, 65, 31, 122, 242, 19, 217, 28, 50, 98, 66, 128, 233, 149,
    174, 15, 142, 183, 118, 251, 1, 0, 249, 27, 170, 95, 46, 43, 89, 187,
    162, 57, 112, 56, 92, 203, 180, 146, 158, 244, 27, 47, 228, 141, 216, 100,
    87, 174, 223, 179, 210, 174, 94, 1, 1, 1, 0, 159, 149, 158, 49, 235,
    70, 213, 87, 16, 239, 28, 112, 55, 118, 189, 176, 102, 146, 68, 180, 29,
    92, 26, 248, 11, 64, 196, 106, 187, 193, 228, 63
  ]
  # len 379


# ==========================================================================
# Law-check helpers (bsv-plan-bump-merge): byte-exact / result oracle probes
# for LAWS.bend. Not part of the public wire-ops surface.
# ==========================================================================

def bytes_eq(+a: +List<U32>, +b: +List<U32>, acc: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          acc
        case _:
          False{}
    case Con{h, t}:
      match b:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          bytes_eq(t, t2, acc && U32.is_eq(h, h2))

def fixture_bump_parse(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> BumpWire.Bump:
  match r:
    case Done{b}:
      b
    case Fail{_}:
      BumpWire.Bump{U64.U64{0, 0}, 1, Nil{}}

def fixture_bump(+bytes: +List<U32>) -> BumpWire.Bump:
  fixture_bump_parse(BumpWire.parse_bump(bytes))

def bump_bytes_ok.go(r: Result<&2, &2, BumpWire.BumpError, +List<U32>>, +expected: +List<U32>) -> Bool:
  match r:
    case Done{bs}:
      bytes_eq(bs, expected, True{})
    case Fail{e}:
      False{}

def bump_bytes_ok(r: Result<&2, &2, BumpOpsError, BumpWire.Bump>, +expected: +List<U32>) -> Bool:
  match r:
    case Done{b}:
      bump_bytes_ok.go(BumpWire.encode_bump(b), expected)
    case Fail{e}:
      False{}

def targets_ac() -> +List<+List<U32>>:
  [[170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
    170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170],
   [204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204,
    204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204, 204]]

def targets_unknown() -> +List<+List<U32>>:
  [[153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153,
    153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153, 153]]

def combine_roundtrip_ok() -> Bool:
  bump_bytes_ok(combine(fixture_bump(fixture_p1()), fixture_bump(fixture_p2())), fixture_p_merged())

def combine_roundtrip_reverse_ok() -> Bool:
  bump_bytes_ok(combine(fixture_bump(fixture_p2()), fixture_bump(fixture_p1())), fixture_p_merged())

def combine_singleton_idempotent_ok() -> Bool:
  bump_bytes_ok(combine(fixture_bump(fixture_p1()), fixture_bump(fixture_p1())), fixture_p1())



def combine_upgrade_ok() -> Bool:
  bump_bytes_ok(combine(fixture_bump(fixture_upgrade()), fixture_bump(fixture_p1())), fixture_upgrade())

def combine_upgrade_reverse_ok() -> Bool:
  bump_bytes_ok(combine(fixture_bump(fixture_p1()), fixture_bump(fixture_upgrade())), fixture_upgrade())


def trim_singleton_idempotent_ok() -> Bool:
  bump_bytes_ok(trim(fixture_bump(fixture_p1())), fixture_p1())

def trim_merged_idempotent_ok() -> Bool:
  bump_bytes_ok(trim(fixture_bump(fixture_p_merged())), fixture_p_merged())


def extract_merged_roundtrip_ok() -> Bool:
  bump_bytes_ok(extract(fixture_bump(fixture_p_merged()), targets_ac()), fixture_p_merged())

def leaf_flags_eq2(+l: BumpWire.Leaf) -> Bool:
  match l:
    case BumpWire.Leaf{offset, flags, hash}:
      U32.is_eq(flags, 2)

def single_leaf_flags_eq2(r: Result<&2, &2, BumpOpsError, +List<BumpWire.Leaf>>) -> Bool:
  match r:
    case Done{out}:
      match out:
        case Nil{}:
          False{}
        case Con{h, t}:
          leaf_flags_eq2(h)
    case Fail{e}:
      False{}

def merge_marked_leaf_preserved_ok() -> Bool:
  and_same(
    single_leaf_flags_eq2(merge_leaves([BumpWire.Leaf{U64.U64{0, 0}, 0, [170]}],
      [BumpWire.Leaf{U64.U64{0, 0}, 2, [170]}], Nil{})),
    single_leaf_flags_eq2(merge_leaves([BumpWire.Leaf{U64.U64{0, 0}, 2, [170]}],
      [BumpWire.Leaf{U64.U64{0, 0}, 0, [170]}], Nil{})))
