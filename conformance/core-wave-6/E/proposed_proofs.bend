import Base
import ../../../pkgs/merkle/tree.bend as Tree
import ../../../pkgs/merkle/bump_wire.bend as BW
import ../../../pkgs/merkle/bump_validate.bend as BV
import ../../../pkgs/merkle/bump_ops.bend as BO
import ../../../pkgs/primitives/hash.bend as Hash
import ../../../pkgs/primitives/u64.bend as U64

# Wave-6 Track E (bsv-av1e.33) E05 proof attempts over the REAL production
# functions. This file is track-local proposal material for the integrator
# (LAWS.bend/PROOF.bend are integrator-owned); everything in it compiles
# with `bend --check-only`. The two induction obligations that remain open
# are recorded verbatim at the bottom with their exact stuck goals.

def h2(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  Hash.hash256(List.append(&2, U32, a, b))

# --- Odd-tail duplication, quantified over hash values (proved by {==}) ---
# The sequential reducer duplicates the last node of an odd level instead
# of dropping it (BRC-74 odd-tail rule; consensus Merkle folding).

def odd_tail_pair_hashes(+x: +List<U32>) -> {Tree.pair_hashes([x]) == [Hash.hash256(List.append(&2, U32, x, x))] : +List<+List<U32>>}:
  {==}

def odd_tail_pair_hashes_3(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>) ->
    {Tree.pair_hashes([a, b, c]) == [h2(a, b), h2(c, c)] : +List<+List<U32>>}:
  {==}

def odd_tail_root_seq_3(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>) ->
    {Tree.root_seq_of([a, b, c]) == Some{h2(h2(a, b), h2(c, c))} : Maybe<+List<U32>>}:
  {==}

def odd_tail_pair_trees(+x: Tree.MerkleTree) ->
    {Tree.pair_trees([x]) == [Tree.Node{x, x}] : +List<Tree.MerkleTree>}:
  {==}

# --- Merge base case (proved by {==}) ---

def merge_levels_nil() ->
    {BO.merge_levels(Nil{}, Nil{}) == Done{Nil{}} : Result<&2, &2, BO.BumpOpsError, +List<+List<BW.Leaf>>>}:
  {==}

# ==========================================================================
# OPEN OBLIGATIONS (preserved verbatim; NOT weakened, NOT in LAWS.bend yet)
# ==========================================================================
#
# (1) BUMP-encoded odd-tail correctness, quantified over 32-byte hashes.
#     Statement attempted (width-3 instance; general form replaces [a,b,c]
#     by a txid list and the two levels by the canonical BUMP builder):
#
#       def width3_bump(a, b, c) -> BW.Bump:  (as in NOTES.md)
#       {BV.validate_bump(width3_bump(a, b, c)) ==
#         Done{BV.ValidateOk{U64.U64{1001, 0}, 2, h2(h2(a, b), h2(c, c))}}}
#
#     Premises required (canonicality): Validated.exactly_32 and
#     Validated.bytes_ok for a, b, c (and a length/byte lemma for
#     Hash.hash256 outputs at the two interior slots).
#
#     Exact stuck goal from `bend --check-only` on the naive {==} proof:
#     the reducer reduces to the expected Done{ValidateOk{..., root}}
#     everywhere EXCEPT the first leaf-ingestion check, which remains
#     symbolic:
#       BV.leaf_level.go([Leaf{1,0,b}, Leaf{2,2,c}, Leaf{3,1,[]}],
#         [], [],
#         BV.leaf_step.go(BV.leaf_to_node.hash({0,0}, 2, a,
#           Bool.and(Bool.and(Validated.count_at_least(32n, a),
#                            Validated.rest_is_nil(Validated.drop_n(32n, a))),
#                    Validated.bytes_ok.go(a, True{}))), [], [], True{}))
#     i.e. progress needs Bool.and congruence rewrites for the ten
#     variable-hash checks (exactly_32/bytes_ok on a, b, c, h2(a,b),
#     h2(c,c)) threaded through leaf_to_node.hash -> leaf_step.go ->
#     leaf_level.go -> validate_bump.seed_of/onel/shape, in the
#     %Equal.sym style of pkgs/merkle/bump_proofs.bend. The root
#     expression itself already matches the Tree.root_seq_of fold, so
#     the remaining work is check-elimination, not new semantics.
#
# (2) Compatible merge idempotence, quantified over canonical levels.
#     Statement attempted:
#       {BO.merge_leaves([l], [l], Nil{}) == Done{[l]}}   for variable l
#     (general form: merge_levels(sort_levels(lv), sort_levels(lv)) ==
#      Done{lv} under canonical-order + leaf-shape premises; the
#      conditional decomposition already in LAWS.bend as
#      bsv_plan_bump_merge_self_after_validation takes this identity as
#      its `merged` premise, so this is the exact remaining lemma).
#
#     Exact stuck goal from `bend --check-only` on {==}:
#       BO.merge_leaves.go([], [l], [], l,
#         U64.cmp_u64(BO.offset_of(l), BO.offset_of(l)),
#         BO.EqInfo{
#           BO.eq_flag.go(Cmp.is_eq(U32.cmp(BO.flags_of(l), 1)),
#                         Cmp.is_eq(U32.cmp(BO.flags_of(l), 1))),
#           BO.list_eq(BO.hash_of(l), BO.hash_of(l), True{}),
#           Cmp.is_eq(U32.cmp(BO.flags_of(l), 2)),
#           Cmp.is_eq(U32.cmp(BO.flags_of(l), 2))}) == Done{[l]}
#     Closing it needs, in order: U64.cmp_u64(x, x) == EQ{} reflexivity;
#     list_eq(xs, xs, True{}) == True{} by list induction (hash length
#     premise exactly_32 bounds the induction); a 3-way flag case split
#     (flags in {0,1,2} canonical premise) evaluating eq_flag(f, f);
#     then merge_leaves.go branch selection. The multi-leaf induction
#     additionally needs sortedness preservation for the merge walk
#     (canonical_order premise), which no current lemma provides.
#
# Both obligations keep their original strength in the proposed law
# texts in NOTES.md; neither is weakened or moved to fixtures.
