import Base
import ./bump_ops.bend as BumpOps
import ./bump_validate.bend as Validate
import ./bump_wire.bend as BumpWire
import ../primitives/u64.bend as U64

# The production merge validates both inputs and then the result. Use the
# same checked root as a premise at all three boundaries for an exact self-merge.
def exact_revalidate(+height: U64.U64, +depth: U32, +levels: +List<+List<BumpWire.Leaf>>, +root: +List<U32>,
    checked: {Validate.validate_bump(BumpWire.Bump{height, depth, levels}) == Done{Validate.ValidateOk{height, depth, root}} : Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>},
    match_root: {BumpOps.hash_eq(root, root) == True{} : Bool}) ->
    {BumpOps.combine.revalidate(BumpOps.LevelsCloneOut{levels, levels}, height, depth, root) == Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}:
  %Equal.sym(Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>, Validate.validate_bump(BumpWire.Bump{height, depth, levels}),
    Done{Validate.ValidateOk{height, depth, root}}, checked) :
    {BumpOps.combine.revalidate2(_, levels, height, depth, root) == Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  %Equal.sym(Bool, BumpOps.hash_eq(root, root), True{}, match_root) :
    {BumpOps.combine.check_root(levels, height, depth, _) == Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  {==}

def exact_finish(+height: U64.U64, +depth: U32, +levels: +List<+List<BumpWire.Leaf>>, +root: +List<U32>,
    merged: {BumpOps.merge_levels(BumpWire.sort_levels(levels), BumpWire.sort_levels(levels)) == Done{levels} : Result<&2, &2, BumpOps.BumpOpsError, +List<+List<BumpWire.Leaf>>>},
    cloned: {BumpOps.levels_clone2(levels) == BumpOps.LevelsCloneOut{levels, levels} : BumpOps.LevelsCloneOut},
    reduced: {BumpOps.combine.revalidate(BumpOps.LevelsCloneOut{levels, levels}, height, depth, root) == Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}) ->
    {BumpOps.combine.verify2(BumpWire.Bump{height, depth, levels}, BumpWire.Bump{height, depth, levels}, root, True{}) == Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}:
  %Equal.sym(Result<&2, &2, BumpOps.BumpOpsError, +List<+List<BumpWire.Leaf>>>,
    BumpOps.merge_levels(BumpWire.sort_levels(levels), BumpWire.sort_levels(levels)), Done{levels}, merged) :
    {BumpOps.combine.finish(height, depth, levels, levels, _, root) == Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  %Equal.sym(BumpOps.LevelsCloneOut, BumpOps.levels_clone2(levels), BumpOps.LevelsCloneOut{levels, levels}, cloned) :
    {BumpOps.combine.revalidate(_, height, depth, root) == Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  reduced

def with_result(+bump: BumpWire.Bump, +checked: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>) ->
    Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>:
  BumpOps.combine.validate(bump, bump, checked, checked)

def exact_combine(+bump: BumpWire.Bump, +height: U64.U64, +depth: U32, +root: +List<U32>,
    same_height: {BumpOps.combine.heights_ok(bump, bump) == True{} : Bool},
    checked: {Validate.validate_bump(bump) == Done{Validate.ValidateOk{height, depth, root}} : Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>},
    same_root: {BumpOps.hash_eq(BumpOps.list_clone_32(root), root) == True{} : Bool},
    finish: {BumpOps.combine.verify2(bump, bump, root, True{}) == Done{bump} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}) ->
    {BumpOps.combine(bump, bump) == Done{bump} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}:
  %Equal.sym(Bool, BumpOps.combine.heights_ok(bump, bump), True{}, same_height) :
    {BumpOps.combine.heights(bump, bump, _) == Done{bump} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  %Equal.sym(Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>, Validate.validate_bump(bump),
    Done{Validate.ValidateOk{height, depth, root}}, checked) :
    {with_result(bump, _) == Done{bump} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  %Equal.sym(Bool, BumpOps.hash_eq(BumpOps.list_clone_32(root), root), True{}, same_root) :
    {BumpOps.combine.verify2(bump, bump, root, _) == Done{bump} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  finish

def combine_self_after_validation(+height: U64.U64, +depth: U32, +levels: +List<+List<BumpWire.Leaf>>, +root: +List<U32>,
    same_height: {BumpOps.combine.heights_ok(BumpWire.Bump{height, depth, levels}, BumpWire.Bump{height, depth, levels}) == True{} : Bool},
    +checked: {Validate.validate_bump(BumpWire.Bump{height, depth, levels}) ==
      Done{Validate.ValidateOk{height, depth, root}} : Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>},
    same_root: {BumpOps.hash_eq(BumpOps.list_clone_32(root), root) == True{} : Bool},
    same_merged_root: {BumpOps.hash_eq(root, root) == True{} : Bool},
    merged: {BumpOps.merge_levels(BumpWire.sort_levels(levels), BumpWire.sort_levels(levels)) ==
      Done{levels} : Result<&2, &2, BumpOps.BumpOpsError, +List<+List<BumpWire.Leaf>>>},
    cloned: {BumpOps.levels_clone2(levels) == BumpOps.LevelsCloneOut{levels, levels} : BumpOps.LevelsCloneOut}) ->
    {BumpOps.combine(BumpWire.Bump{height, depth, levels}, BumpWire.Bump{height, depth, levels}) ==
      Done{BumpWire.Bump{height, depth, levels}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}:
  +bump : BumpWire.Bump = BumpWire.Bump{height, depth, levels}
  exact_combine(bump, height, depth, root, same_height, checked, same_root,
    exact_finish(height, depth, levels, root, merged, cloned, exact_revalidate(height, depth, levels, root, checked, same_merged_root)))

# SHA-256d independently calculated from the original P1 wire fixture.
def p1_root() -> +List<U32>:
  [239, 232, 182, 111, 81, 157, 81, 59, 15, 181, 77, 249, 191, 234, 29, 166, 211, 21, 37, 224, 75, 103, 167, 232, 95, 245, 233, 112, 144, 251, 2, 253]

def p1_checked() ->
    {Validate.validate_bump(BumpOps.fixture_bump(BumpOps.fixture_p1())) ==
      Done{Validate.ValidateOk{U64.U64{100, 0}, 2, p1_root()}} : Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>}:
  {==}

# Observe the same target membership decision as the production extraction.
def targets_present(+level0: +List<BumpWire.Leaf>, +pack: BumpOps.ClonePair) -> Bool:
  match pack:
    case BumpOps.ClonePair{left, right}:
      BumpOps.all_targets_in_kept(BumpOps.scan_level0_keep(level0, right), left)

def reject_cloned_targets(+level0: +List<BumpWire.Leaf>, +rest: +List<+List<BumpWire.Leaf>>, +height: U64.U64,
    +depth: U32, +root: +List<U32>, +pack: BumpOps.ClonePair, missing: {targets_present(level0, pack) == False{} : Bool}) ->
    {BumpOps.targets_clone.entry(pack, level0, rest, height, depth, root) == Fail{BumpOps.TargetNotFound{}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}:
  match pack:
    case BumpOps.ClonePair{+left, +right}:
      +kept = BumpOps.scan_level0_keep(level0, right)
      %Equal.sym(Bool, BumpOps.all_targets_in_kept(kept, left), False{}, missing) :
        {BumpOps.extract_step(level0, rest, height, depth, root, kept, _) == Fail{BumpOps.TargetNotFound{}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
      {==}

def extract_rejects_missing_after_validation(+height: U64.U64, +depth: U32, +level0: +List<BumpWire.Leaf>,
    +rest: +List<+List<BumpWire.Leaf>>, +targets: +List<+List<U32>>, +root: +List<U32>,
    cloned: {BumpOps.levels_clone2(Con{level0, rest}) == BumpOps.LevelsCloneOut{Con{level0, rest}, Con{level0, rest}} : BumpOps.LevelsCloneOut},
    checked: {Validate.validate_bump(BumpWire.Bump{height, depth, Con{level0, rest}}) ==
      Done{Validate.ValidateOk{height, depth, root}} : Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>},
    missing: {targets_present(level0, BumpOps.targets_clone2(targets)) == False{} : Bool}) ->
    {BumpOps.extract(BumpWire.Bump{height, depth, Con{level0, rest}}, targets) ==
      Fail{BumpOps.TargetNotFound{}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}:
  +levels : +List<+List<BumpWire.Leaf>> = Con{level0, rest}
  %Equal.sym(BumpOps.LevelsCloneOut, BumpOps.levels_clone2(levels), BumpOps.LevelsCloneOut{levels, levels}, cloned) :
    {BumpOps.extract_source(_, height, depth, targets) == Fail{BumpOps.TargetNotFound{}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  %Equal.sym(Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>,
    Validate.validate_bump(BumpWire.Bump{height, depth, levels}), Done{Validate.ValidateOk{height, depth, root}}, checked) :
    {BumpOps.extract_then_validate(_, levels, height, depth, targets) == Fail{BumpOps.TargetNotFound{}} : Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>}
  reject_cloned_targets(level0, rest, height, depth, root, BumpOps.targets_clone2(targets), missing)
