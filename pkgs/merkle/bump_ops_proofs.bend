import Base
import ./bump_ops.bend as BumpOps
import ./bump_validate.bend as Validate
import ./bump_wire.bend as BumpWire
import ../primitives/u64.bend as U64
import ../primitives/u64_proofs.bend as U64Proofs
import ../primitives/validated.bend as Validated
import ../primitives/word_proofs.bend as WordProofs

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

# --------------------------------------------------------------------------
# BRC-74 (bsv-av1e.52): U64 comparison reflexivity, byte-list equality
# reflexivity, checked encode duplicate/order rejection, singleton self-merge,
# and mark-upgrade (flag 00 + flag 02 -> flag 02) preservation.
# --------------------------------------------------------------------------

def u64_cmp_refl(+x: U64.U64) -> {U64.cmp_u64(x, x) == EQ{} : Cmp}:
  Equal.trans(Cmp,
    U64.cmp_u64(x, x),
    Word.cmp(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(x)),
    EQ{},
    U64Proofs.u64_cmp_eq_word64_pf(x, x),
    WordProofs.word_cmp_refl(64n, U64Proofs.u64_to_word64(x)))

def u32_is_eq_refl_pf(+a: U32) -> {U32.is_eq(a, a) == True{} : Bool}:
  match a:
    case U32{+w}:
      Equal.cong(Cmp, Bool, Cmp.is_eq, Word.cmp(32n, w, w), EQ{},
        WordProofs.word_cmp_refl(32n, w))

def bool_and_true(+a: Bool) -> {Bool.and(a, True{}) == a : Bool}:
  match a:
    case True{}: {==}
    case False{}: {==}

def list_eq_refl_acc(+xs: +List<U32>, +acc: Bool) ->
    {BumpOps.list_eq(xs, xs, acc) == acc : Bool}:
  match xs:
    case Nil{}:
      {==}
    case Con{+h, +t}:
      Equal.trans(Bool,
        BumpOps.list_eq(t, t, Bool.and(acc, U32.is_eq(h, h))),
        Bool.and(acc, U32.is_eq(h, h)),
        acc,
        list_eq_refl_acc(t, Bool.and(acc, U32.is_eq(h, h))),
        Equal.trans(Bool,
          Bool.and(acc, U32.is_eq(h, h)),
          Bool.and(acc, True{}),
          acc,
          Equal.cong(Bool, Bool, c => Bool.and(acc, c),
            U32.is_eq(h, h), True{}, u32_is_eq_refl_pf(h)),
          bool_and_true(acc)))

def leaf_shape_none_flag0(+off: U64.U64, +h: +List<U32>,
    h32: {Validated.exactly_32(h) == True{} : Bool},
    hok: {Validated.bytes_ok(h) == True{} : Bool}) ->
    {BumpWire.leaf_shape_err(BumpWire.Leaf{off, 0, h}) == None{} : Maybe<BumpWire.BumpError>}:
  %Equal.sym(Bool, Validated.exactly_32(h), True{}, h32) :
    {BumpWire.hash32_err.go(Bool.and(_, Validated.bytes_ok(h))) == None{} : Maybe<BumpWire.BumpError>}
  %Equal.sym(Bool, Validated.bytes_ok(h), True{}, hok) :
    {BumpWire.hash32_err.go(_) == None{} : Maybe<BumpWire.BumpError>}
  {==}

def leaf_shape_none_flag2(+off: U64.U64, +h: +List<U32>,
    h32: {Validated.exactly_32(h) == True{} : Bool},
    hok: {Validated.bytes_ok(h) == True{} : Bool}) ->
    {BumpWire.leaf_shape_err(BumpWire.Leaf{off, 2, h}) == None{} : Maybe<BumpWire.BumpError>}:
  %Equal.sym(Bool, Validated.exactly_32(h), True{}, h32) :
    {BumpWire.hash32_err.go(Bool.and(_, Validated.bytes_ok(h))) == None{} : Maybe<BumpWire.BumpError>}
  %Equal.sym(Bool, Validated.bytes_ok(h), True{}, hok) :
    {BumpWire.hash32_err.go(_) == None{} : Maybe<BumpWire.BumpError>}
  {==}

def encode_rejects_dup(+lv: +List<BumpWire.Leaf>,
    hshape: {BumpWire.level_shape_err(lv) == None{} : Maybe<BumpWire.BumpError>},
    hdup: {BumpWire.level_has_dup(lv) == True{} : Bool},
    hne: {List.is_empty(&2, BumpWire.Leaf, lv) == False{} : Bool}) ->
    {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.DuplicateOffset{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}:
  %Equal.sym(Bool, List.is_empty(&2, BumpWire.Leaf, lv), False{}, hne) :
    {BumpWire.encode_bump.go(BumpWire.encode_shape.go3(BumpWire.level0_ok.not(_), BumpWire.levels_err.go2(None{}, BumpWire.level_err.go(BumpWire.level_shape_err(lv), BumpWire.level_order_err.go(BumpWire.level_has_dup(lv), BumpWire.canonical_order(lv))))), BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.DuplicateOffset{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
  %Equal.sym(Maybe<BumpWire.BumpError>, BumpWire.level_shape_err(lv), None{}, hshape) :
    {BumpWire.encode_bump.go(BumpWire.levels_err.go2(None{}, BumpWire.level_err.go(_, BumpWire.level_order_err.go(BumpWire.level_has_dup(lv), BumpWire.canonical_order(lv)))), BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.DuplicateOffset{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
  %Equal.sym(Bool, BumpWire.level_has_dup(lv), True{}, hdup) :
    {BumpWire.encode_bump.go(BumpWire.levels_err.go2(None{}, BumpWire.level_order_err.go(_, BumpWire.canonical_order(lv))), BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.DuplicateOffset{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
  {==}

def encode_rejects_bad_order(+lv: +List<BumpWire.Leaf>,
    hshape: {BumpWire.level_shape_err(lv) == None{} : Maybe<BumpWire.BumpError>},
    hnodup: {BumpWire.level_has_dup(lv) == False{} : Bool},
    hord: {BumpWire.canonical_order(lv) == False{} : Bool},
    hne: {List.is_empty(&2, BumpWire.Leaf, lv) == False{} : Bool}) ->
    {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.BadOrder{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}:
  %Equal.sym(Bool, List.is_empty(&2, BumpWire.Leaf, lv), False{}, hne) :
    {BumpWire.encode_bump.go(BumpWire.encode_shape.go3(BumpWire.level0_ok.not(_), BumpWire.levels_err.go2(None{}, BumpWire.level_err.go(BumpWire.level_shape_err(lv), BumpWire.level_order_err.go(BumpWire.level_has_dup(lv), BumpWire.canonical_order(lv))))), BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.BadOrder{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
  %Equal.sym(Maybe<BumpWire.BumpError>, BumpWire.level_shape_err(lv), None{}, hshape) :
    {BumpWire.encode_bump.go(BumpWire.levels_err.go2(None{}, BumpWire.level_err.go(_, BumpWire.level_order_err.go(BumpWire.level_has_dup(lv), BumpWire.canonical_order(lv)))), BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.BadOrder{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
  %Equal.sym(Bool, BumpWire.level_has_dup(lv), False{}, hnodup) :
    {BumpWire.encode_bump.go(BumpWire.levels_err.go2(None{}, BumpWire.level_order_err.go(_, BumpWire.canonical_order(lv))), BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.BadOrder{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
  %Equal.sym(Bool, BumpWire.canonical_order(lv), False{}, hord) :
    {BumpWire.encode_bump.go(BumpWire.levels_err.go2(None{}, BumpWire.level_order_err.go(False{}, _)), BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.BadOrder{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
  {==}

def merge_leaves_self_flag0(+off: U64.U64, +h: +List<U32>) ->
    {BumpOps.merge_leaves([BumpWire.Leaf{off, 0, h}], [BumpWire.Leaf{off, 0, h}], Nil{}) == Done{[BumpWire.Leaf{off, 0, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}:
  %Equal.sym(Cmp, U64.cmp_u64(off, off), EQ{}, u64_cmp_refl(off)) :
    {BumpOps.merge_leaves.go(Nil{}, [BumpWire.Leaf{off, 0, h}], Nil{}, BumpWire.Leaf{off, 0, h}, _, BumpOps.EqInfo{0, BumpOps.list_eq(h, h, True{}), False{}, False{}}) == Done{[BumpWire.Leaf{off, 0, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}
  %Equal.sym(Bool, BumpOps.list_eq(h, h, True{}), True{}, list_eq_refl_acc(h, True{})) :
    {BumpOps.merge_leaves.go(Nil{}, [BumpWire.Leaf{off, 0, h}], Nil{}, BumpWire.Leaf{off, 0, h}, EQ{}, BumpOps.EqInfo{0, _, False{}, False{}}) == Done{[BumpWire.Leaf{off, 0, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}
  {==}

def merge_leaves_self_flag1(+off: U64.U64) ->
    {BumpOps.merge_leaves([BumpWire.Leaf{off, 1, Nil{}}], [BumpWire.Leaf{off, 1, Nil{}}], Nil{}) == Done{[BumpWire.Leaf{off, 1, Nil{}}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}:
  %Equal.sym(Cmp, U64.cmp_u64(off, off), EQ{}, u64_cmp_refl(off)) :
    {BumpOps.merge_leaves.go(Nil{}, [BumpWire.Leaf{off, 1, Nil{}}], Nil{}, BumpWire.Leaf{off, 1, Nil{}}, _, BumpOps.EqInfo{1, True{}, False{}, False{}}) == Done{[BumpWire.Leaf{off, 1, Nil{}}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}
  {==}

def merge_leaves_self_flag2(+off: U64.U64, +h: +List<U32>) ->
    {BumpOps.merge_leaves([BumpWire.Leaf{off, 2, h}], [BumpWire.Leaf{off, 2, h}], Nil{}) == Done{[BumpWire.Leaf{off, 2, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}:
  %Equal.sym(Cmp, U64.cmp_u64(off, off), EQ{}, u64_cmp_refl(off)) :
    {BumpOps.merge_leaves.go(Nil{}, [BumpWire.Leaf{off, 2, h}], Nil{}, BumpWire.Leaf{off, 2, h}, _, BumpOps.EqInfo{0, BumpOps.list_eq(h, h, True{}), True{}, True{}}) == Done{[BumpWire.Leaf{off, 2, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}
  %Equal.sym(Bool, BumpOps.list_eq(h, h, True{}), True{}, list_eq_refl_acc(h, True{})) :
    {BumpOps.merge_leaves.go(Nil{}, [BumpWire.Leaf{off, 2, h}], Nil{}, BumpWire.Leaf{off, 2, h}, EQ{}, BumpOps.EqInfo{0, _, True{}, True{}}) == Done{[BumpWire.Leaf{off, 2, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}
  {==}

def merge_leaves_mark_upgrade(+off: U64.U64, +h: +List<U32>) ->
    {BumpOps.merge_leaves([BumpWire.Leaf{off, 0, h}], [BumpWire.Leaf{off, 2, h}], Nil{}) == Done{[BumpWire.Leaf{off, 2, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}:
  %Equal.sym(Cmp, U64.cmp_u64(off, off), EQ{}, u64_cmp_refl(off)) :
    {BumpOps.merge_leaves.go(Nil{}, [BumpWire.Leaf{off, 2, h}], Nil{}, BumpWire.Leaf{off, 0, h}, _, BumpOps.EqInfo{0, BumpOps.list_eq(h, h, True{}), False{}, True{}}) == Done{[BumpWire.Leaf{off, 2, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}
  %Equal.sym(Bool, BumpOps.list_eq(h, h, True{}), True{}, list_eq_refl_acc(h, True{})) :
    {BumpOps.merge_leaves.go(Nil{}, [BumpWire.Leaf{off, 2, h}], Nil{}, BumpWire.Leaf{off, 0, h}, EQ{}, BumpOps.EqInfo{0, _, False{}, True{}}) == Done{[BumpWire.Leaf{off, 2, h}]} : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}
  {==}
