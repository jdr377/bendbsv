import Base
import ../primitives/hash.bend as Hash
import ./tree.bend as Tree

# ==============================================================================
# Merkle path / fold proof ledger (bsv-plan-proof-merkle)
#
# Scope: pkgs/merkle/tree.bend (the parallel tree builder + Bitcoin odd-tail
# duplication construction) and this module (an independent fold reducer over
# an extracted path). References:
#   ReferenceRepos/BRCs/transactions/0074.md
#     (Merkle proof structure: a path for a present index is a list of
#      sibling hashes with side markers; folding leaf -> root recomputes the
#      commitment.)
#   pkgs/merkle/tree.bend
#     (builder; two independent implementations cross-checked: parallel
#      (tree_from_txids + root) and sequential (reduce_levels + path_seq))
#   LAWS.bend
#
# Acceptance IDs resolved here:
#   * "Proof relates an independent tree model and reducer, not two aliases."
#       The fold reducer in this module is NOT the tree reducer; laws assert
#       fold_path(path(i)) == root of the parallel tree builder AND == the
#       sequential builder (reduce_levels), two unaliased models.
#   * "The claim is commitment consistency, not unconditional cryptographic
#      membership against adversarial hash collisions."
#       Every law below is a statement about Hash.hash256-equal structures
#       over the same pinned byte lists; nothing about collision resistance
#       is assumed or proved. Collision resistance is kept OUT of the model
#       entirely (any injective fold over the same equation works).
#
# Entry kinds:
#   PROVED : checked by the global gate (isolated law probes); law named
#   CERT   : executor-verified (out of gate budget); recorded, never relabeled
#   OPEN   : an explicit remaining obligation, with its exact statement and
#            the precise gap recorded
#
# ------------------------------------------------------------------------------
# Ledger
# ------------------------------------------------------------------------------
# PROVED (gate laws, isolated probes <= 60 s):
#   bsv_plan_proof_merkle_single_leaf_fold        (0.3 s, 112 MB)
#   bsv_plan_proof_merkle_fold_two_leaf_index0    (16.4 s, 294 MB)
#   bsv_plan_proof_merkle_fold_two_leaf_index1    (18.2 s, 299 MB)
#   bsv_plan_proof_merkle_fold_three_leaf_odd_tail (46.2 s, 663 MB)
#   bsv_plan_proof_merkle_fold_out_of_range_index  (0.4 s, 116 MB)
#
# CERT (ESM lane, node 22.23.4; all equal to the parallel-builder root
# e484d07f5347c53d30f11bc671768f4315dc6ceb97ce0d58b6cac06140037564):
#   bsv_plan_proof_merkle_fold_five_leaf_index0
#   bsv_plan_proof_merkle_fold_five_leaf_index3
#   bsv_plan_proof_merkle_fold_five_leaf_index4
#   bsv_plan_proof_merkle_parallel_seq_five_leaf
#   (each exceeded the ~2 GiB RSS watchdog in the normalizer, wall 60 s at
#   ~1.3-1.4 GB hwm; re-measured executor-side, all PASS)
#
# Quantified statements relate the independent root computations, construct
# a position witness from the original transaction-list index bound, and
# check rejection beyond that bound.
# ==============================================================================

def fold_path.go(+steps: +List<Tree.PathStep>, +acc: +List<U32>) -> +List<U32>:
  match steps:
    case Nil{}:
      acc
    case Con{Tree.PathStep{sibling, on_right}, t}:
      match on_right:
        case True{}:
          fold_path.go(t, Hash.hash256(List.append(&2, U32, acc, sibling)))
        case False{}:
          fold_path.go(t, Hash.hash256(List.append(&2, U32, sibling, acc)))

def fold_path(+acc: +List<U32>, m: Maybe<+List<Tree.PathStep>>) -> Maybe<+List<U32>>:
  match m:
    case None{}:
      None{}
    case Some{steps}:
      Some{fold_path.go(steps, acc)}

def nth(+xs: +List<+List<U32>>, n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      match n:
        case 0n:
          h
        case 1n+p:
          nth(t, p)

def fold_path_of_txids(+txids: +List<+List<U32>>, +i: Nat) -> Maybe<+List<U32>>:
  fold_path(nth(txids, i), Tree.path_of_txids(txids, i))

def root_of_txids.go(m: Maybe<Tree.MerkleTree>) -> Maybe<+List<U32>>:
  match m:
    case None{}:
      None{}
    case Some{t}:
      Some{Tree.root(t)}

def root_of_txids(+txids: +List<+List<U32>>) -> Maybe<+List<U32>>:
  root_of_txids.go(Tree.tree_from_txids(txids))

# ==============================================================================
# Structural leaf-position witness and arbitrary-tree fold laws
# (bsv-plan-merkle-induction)
# ==============================================================================
# witness_of counts the leaves of an arbitrary Tree.MerkleTree by structural
# induction. The witness agrees with Tree.size_of for every tree.
# Hash outputs remain opaque: the fold laws below recurse on structure only,
# never on hash bytes.

def witness_of(tree: Tree.MerkleTree) -> Nat:
  match tree:
    case Tree.Leaf{hash}:
      1n
    case Tree.Node{left, right}:
      Nat.add(witness_of(left), witness_of(right))

# A leaf position certifies the exact branch taken by Tree.path_extract.
# The right witness is indexed by the same adjusted offset as the extractor.
# Digests stay symbolic during induction. Only the selected path is inspected.

def path_hash_pair(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  Hash.hash256(List.append(&2, U32, a, b))

def fold_append(+a: +List<Tree.PathStep>, +b: +List<Tree.PathStep>, +acc: +List<U32>) ->
    {fold_path.go(List.append(&2, Tree.PathStep, a, b), acc) ==
      fold_path.go(b, fold_path.go(a, acc)) : +List<U32>}:
  match a:
    case Nil{}:
      {==}
    case Con{Tree.PathStep{sibling, direction}, tail}:
      match direction:
        case True{}:
          fold_append(tail, b, path_hash_pair(acc, sibling))
        case False{}:
          fold_append(tail, b, path_hash_pair(sibling, acc))

type LeafPosition<t: Tree.MerkleTree, i: Nat, leaf: +List<U32>> is Type:
  AtLeaf{
    tree_ok: {t == Tree.Leaf{leaf} : Tree.MerkleTree},
    index_ok: {i == 0n : Nat}
  }
  InLeft{
    left: Tree.MerkleTree, right: Tree.MerkleTree,
    tree_ok: {t == Tree.Node{left, right} : Tree.MerkleTree},
    branch: {Tree.path_extract.lt(left, i) == True{} : Bool},
    path: LeafPosition<left, i, leaf>
  }
  InRight{
    left: Tree.MerkleTree, right: Tree.MerkleTree,
    tree_ok: {t == Tree.Node{left, right} : Tree.MerkleTree},
    branch: {Tree.path_extract.lt(left, i) == False{} : Bool},
    path: LeafPosition<right, Nat.sub(i, Tree.size_of(left)), leaf>
  }

type Extraction<t: Tree.MerkleTree, i: Nat, leaf: +List<U32>> is Type:
  Extraction{
    steps: +List<Tree.PathStep>,
    extracts: {Tree.path_extract(t, i) == Some{steps} : Maybe<+List<Tree.PathStep>>},
    folds: {fold_path.go(steps, leaf) == Tree.root(t) : +List<U32>}
  }

def at_leaf(-tree: Tree.MerkleTree, -i: Nat, +leaf: +List<U32>,
    tree_ok: {tree == Tree.Leaf{leaf} : Tree.MerkleTree}, index_ok: {i == 0n : Nat}) ->
    Extraction<tree, i, leaf>:
  %Equal.sym(Tree.MerkleTree, tree, Tree.Leaf{leaf}, tree_ok) : Extraction<_, i, leaf>
  %Equal.sym(Nat, i, 0n, index_ok) : Extraction<Tree.Leaf{leaf}, _, leaf>
  Extraction{Nil{}, {==}, {==}}

def path_join(+left: Tree.MerkleTree, +right: Tree.MerkleTree, +i: Nat, gate: Bool) ->
    Maybe<+List<Tree.PathStep>>:
  Tree.path_extract.go.join(gate, Tree.path_extract(left, i),
    Tree.path_extract(right, Nat.sub(i, Tree.size_of(left))), Tree.root(left), Tree.root(right))

def lift_left(+left: Tree.MerkleTree, +right: Tree.MerkleTree, -i: Nat, +leaf: +List<U32>,
    branch: {Tree.path_extract.lt(left, i) == True{} : Bool}, witness: Extraction<left, i, leaf>) ->
    Extraction<Tree.Node{left, right}, i, leaf>:
  match witness:
    case Extraction{+steps, extracts, folds}:
      +right_hash = Tree.root(right)
      +suffix : +List<Tree.PathStep> = [Tree.PathStep{right_hash, True{}}]
      +out = List.append(&2, Tree.PathStep, steps, suffix)
      extract_eq = Equal.trans(Maybe<+List<Tree.PathStep>>,
        Tree.path_extract(Tree.Node{left, right}, i),
        Tree.path_extract.go.left.go(Tree.path_extract(left, i), right_hash),
        Some{out},
        Equal.cong(Bool, Maybe<+List<Tree.PathStep>>, gate => path_join(left, right, i, gate),
          Tree.path_extract.lt(left, i), True{}, branch),
        Equal.cong(Maybe<+List<Tree.PathStep>>, Maybe<+List<Tree.PathStep>>,
          p => Tree.path_extract.go.left.go(p, right_hash), Tree.path_extract(left, i), Some{steps}, extracts))
      fold_eq = Equal.trans(+List<U32>, fold_path.go(out, leaf),
        path_hash_pair(fold_path.go(steps, leaf), right_hash),
        path_hash_pair(Tree.root(left), right_hash),
        fold_append(steps, suffix, leaf),
        Equal.cong(+List<U32>, +List<U32>, l => path_hash_pair(l, right_hash), fold_path.go(steps, leaf), Tree.root(left), folds))
      Extraction{out, extract_eq, fold_eq}

def lift_right(+left: Tree.MerkleTree, +right: Tree.MerkleTree, -i: Nat, +leaf: +List<U32>,
    branch: {Tree.path_extract.lt(left, i) == False{} : Bool},
    witness: Extraction<right, Nat.sub(i, Tree.size_of(left)), leaf>) ->
    Extraction<Tree.Node{left, right}, i, leaf>:
  match witness:
    case Extraction{+steps, extracts, folds}:
      +left_hash = Tree.root(left)
      +suffix : +List<Tree.PathStep> = [Tree.PathStep{left_hash, False{}}]
      +out = List.append(&2, Tree.PathStep, steps, suffix)
      extract_eq = Equal.trans(Maybe<+List<Tree.PathStep>>,
        Tree.path_extract(Tree.Node{left, right}, i),
        Tree.path_extract.go.right.go(Tree.path_extract(right, Nat.sub(i, Tree.size_of(left))), left_hash),
        Some{out},
        Equal.cong(Bool, Maybe<+List<Tree.PathStep>>, gate => path_join(left, right, i, gate),
          Tree.path_extract.lt(left, i), False{}, branch),
        Equal.cong(Maybe<+List<Tree.PathStep>>, Maybe<+List<Tree.PathStep>>,
          p => Tree.path_extract.go.right.go(p, left_hash), Tree.path_extract(right, Nat.sub(i, Tree.size_of(left))), Some{steps}, extracts))
      fold_eq = Equal.trans(+List<U32>, fold_path.go(out, leaf),
        path_hash_pair(left_hash, fold_path.go(steps, leaf)),
        path_hash_pair(left_hash, Tree.root(right)),
        fold_append(steps, suffix, leaf),
        Equal.cong(+List<U32>, +List<U32>, r => path_hash_pair(left_hash, r), fold_path.go(steps, leaf), Tree.root(right), folds))
      Extraction{out, extract_eq, fold_eq}

def extraction(-tree: Tree.MerkleTree, -i: Nat, +leaf: +List<U32>, witness: LeafPosition<tree, i, leaf>) ->
    Extraction<tree, i, leaf>:
  match witness:
    case AtLeaf{tree_ok, index_ok}:
      at_leaf(tree, i, leaf, tree_ok, index_ok)
    case InLeft{+left, +right, tree_ok, branch, child}:
      %Equal.sym(Tree.MerkleTree, tree, Tree.Node{left, right}, tree_ok) : Extraction<_, i, leaf>
      lift_left(left, right, i, leaf, branch, extraction(left, i, leaf, child))
    case InRight{+left, +right, tree_ok, branch, child}:
      %Equal.sym(Tree.MerkleTree, tree, Tree.Node{left, right}, tree_ok) : Extraction<_, i, leaf>
      lift_right(left, right, i, leaf, branch, extraction(right, Nat.sub(i, Tree.size_of(left)), leaf, child))

def fold_extracted(+tree: Tree.MerkleTree, +i: Nat, +leaf: +List<U32>, proof: Extraction<tree, i, leaf>) ->
    {fold_path(leaf, Tree.path_extract(tree, i)) == Some{Tree.root(tree)} : Maybe<+List<U32>>}:
  match proof:
    case Extraction{+steps, extracts, folds}:
      Equal.trans(Maybe<+List<U32>>, fold_path(leaf, Tree.path_extract(tree, i)),
        Some{fold_path.go(steps, leaf)}, Some{Tree.root(tree)},
        Equal.cong(Maybe<+List<Tree.PathStep>>, Maybe<+List<U32>>, p => fold_path(leaf, p),
          Tree.path_extract(tree, i), Some{steps}, extracts),
        Equal.cong(+List<U32>, Maybe<+List<U32>>, h => Some{h}, fold_path.go(steps, leaf), Tree.root(tree), folds))

def extracted_path_folds(+tree: Tree.MerkleTree, +i: Nat, +leaf: +List<U32>, witness: LeafPosition<tree, i, leaf>) ->
    {fold_path(leaf, Tree.path_extract(tree, i)) == Some{Tree.root(tree)} : Maybe<+List<U32>>}:
  fold_extracted(tree, i, leaf, extraction(tree, i, leaf, witness))

# The original leaf list is a prefix of the built tree's leaf sequence.
# Pairing preserves the prefix and can append leaves only at the odd tail.
# The original-list bound then determines the exact production path branch.
def prepend_tree(+tree: Tree.MerkleTree, +suffix: +List<+List<U32>>) -> +List<+List<U32>>:
  match tree:
    case Tree.Leaf{hash}:
      Con{hash, suffix}
    case Tree.Node{left, right}:
      prepend_tree(left, prepend_tree(right, suffix))

def prepend_forest(+trees: +List<Tree.MerkleTree>, +suffix: +List<+List<U32>>) -> +List<+List<U32>>:
  match trees:
    case Nil{}:
      suffix
    case Con{first, rest}:
      prepend_tree(first, prepend_forest(rest, suffix))

def pair_padding(+trees: +List<Tree.MerkleTree>, +suffix: +List<+List<U32>>) -> +List<+List<U32>>:
  match trees:
    case Nil{}:
      suffix
    case first <> Nil{}:
      prepend_tree(first, suffix)
    case _ <> _ <> rest:
      pair_padding(rest, suffix)

def pair_preserves_prefix(+trees: +List<Tree.MerkleTree>, +suffix: +List<+List<U32>>) ->
    {prepend_forest(Tree.pair_trees(trees), suffix) == prepend_forest(trees, pair_padding(trees, suffix)) : +List<+List<U32>>}:
  match trees:
    case Nil{}:
      {==}
    case first <> Nil{}:
      {==}
    case first <> second <> rest:
      Equal.cong(+List<+List<U32>>, +List<+List<U32>>,
        xs => prepend_tree(first, prepend_tree(second, xs)),
        prepend_forest(Tree.pair_trees(rest), suffix),
        prepend_forest(rest, pair_padding(rest, suffix)), pair_preserves_prefix(rest, suffix))

def leaf_prefix(+txids: +List<+List<U32>>, +suffix: +List<+List<U32>>) ->
    {prepend_forest(Tree.leaves_of(txids), suffix) == List.append(&2, +List<U32>, txids, suffix) : +List<+List<U32>>}:
  match txids:
    case Nil{}:
      {==}
    case Con{hash, tail}:
      Equal.cong(+List<+List<U32>>, +List<+List<U32>>, xs => Con{hash, xs},
        prepend_forest(Tree.leaves_of(tail), suffix), List.append(&2, +List<U32>, tail, suffix),
        leaf_prefix(tail, suffix))

def bool_case(b: Bool, P: Type) -> Type:
  match b:
    case False{}:
      Unit
    case True{}:
      P

def impossible(-P: Type, contradiction: {False{} == True{} : Bool}) -> P:
  %contradiction : bool_case(_, P)
  Unit{}

def le_refl(n: Nat) -> {Nat.is_le(n, n) == True{} : Bool}:
  match n:
    case 0n:
      {==}
    case 1n+p:
      le_refl(p)

def le_step(+a: Nat, +b: Nat, proof: {Nat.is_le(a, b) == True{} : Bool}) ->
    {Nat.is_le(a, 1n+b) == True{} : Bool}:
  match a b:
    case 0n _:
      {==}
    case 1n+p 0n:
      impossible({Nat.is_le(1n+p, 1n) == True{} : Bool}, proof)
    case 1n+p 1n+q:
      le_step(p, q, proof)

def le_trans(+a: Nat, +b: Nat, +c: Nat,
    ab: {Nat.is_le(a, b) == True{} : Bool}, bc: {Nat.is_le(b, c) == True{} : Bool}) ->
    {Nat.is_le(a, c) == True{} : Bool}:
  match a b c:
    case 0n _ 0n:
      {==}
    case 0n _ 1n+q:
      {==}
    case 1n+p 0n _:
      impossible({Nat.is_le(1n+p, c) == True{} : Bool}, ab)
    case 1n+p 1n+q 0n:
      bc
    case 1n+p 1n+q 1n+r:
      le_trans(p, q, r, ab, bc)

def forest_len(+trees: +List<Tree.MerkleTree>) -> Nat:
  List.length(&2, Tree.MerkleTree, trees)

def pair_count_le(+trees: +List<Tree.MerkleTree>) ->
    {Nat.is_le(forest_len(Tree.pair_trees(trees)), forest_len(trees)) == True{} : Bool}:
  match trees:
    case Nil{}:
      {==}
    case _ <> Nil{}:
      {==}
    case _ <> _ <> rest:
      le_step(forest_len(Tree.pair_trees(rest)), forest_len(rest), pair_count_le(rest))

type Expanded<tree: Tree.MerkleTree, forest: +List<Tree.MerkleTree>> is Type:
  Expanded{
    padding: +List<+List<U32>>,
    preserves: {prepend_tree(tree, Nil{}) == prepend_forest(forest, padding) : +List<+List<U32>>}
  }

def pair_expansion(+tree: Tree.MerkleTree, +forest: +List<Tree.MerkleTree>,
    expanded: Expanded<tree, Tree.pair_trees(forest)>) -> Expanded<tree, forest>:
  match expanded:
    case Expanded{+padding, preserves}:
      Expanded{pair_padding(forest, padding),
        Equal.trans(+List<+List<U32>>, prepend_tree(tree, Nil{}),
          prepend_forest(Tree.pair_trees(forest), padding),
          prepend_forest(forest, pair_padding(forest, padding)),
          preserves, pair_preserves_prefix(forest, padding))}

def combine_expansion(+fuel: Nat, +forest: +List<Tree.MerkleTree>,
    enough: {Nat.is_le(forest_len(forest), 1n+fuel) == True{} : Bool}) ->
    Expanded<Tree.combine_trees.go(fuel, forest), forest>:
  match fuel forest:
    case 0n Nil{}:
      Expanded{[Nil{}], {==}}
    case 0n first <> Nil{}:
      Expanded{Nil{}, {==}}
    case 0n first <> second <> rest:
      impossible(Expanded<first, Con{first, Con{second, rest}}>, enough)
    case 1n+p Nil{}:
      combine_expansion(p, Nil{}, {==})
    case 1n+p first <> Nil{}:
      Expanded{Nil{}, {==}}
    case 1n+p first <> second <> rest:
      +xs : +List<Tree.MerkleTree> = Con{first, Con{second, rest}}
      +ys : +List<Tree.MerkleTree> = Tree.pair_trees(xs)
      bound = le_trans(forest_len(Tree.pair_trees(rest)), forest_len(rest), p, pair_count_le(rest), enough)
      pair_expansion(Tree.combine_trees.go(p, ys), xs, combine_expansion(p, ys, bound))

def add_assoc(+a: Nat, +b: Nat, +c: Nat) ->
    {Nat.add(Nat.add(a, b), c) == Nat.add(a, Nat.add(b, c)) : Nat}:
  match a:
    case 0n:
      {==}
    case 1n+p:
      Equal.cong(Nat, Nat, n => 1n+n, Nat.add(Nat.add(p, b), c), Nat.add(p, Nat.add(b, c)), add_assoc(p, b, c))

def txid_count(+xs: +List<+List<U32>>) -> Nat:
  List.length(&2, +List<U32>, xs)

def prepend_count(+tree: Tree.MerkleTree, +suffix: +List<+List<U32>>) ->
    {txid_count(prepend_tree(tree, suffix)) == Nat.add(Tree.size_of(tree), txid_count(suffix)) : Nat}:
  match tree:
    case Tree.Leaf{_}:
      {==}
    case Tree.Node{+left, +right}:
      +l = Tree.size_of(left)
      +r = Tree.size_of(right)
      +n = txid_count(suffix)
      +next = prepend_tree(right, suffix)
      Equal.trans(Nat, txid_count(prepend_tree(left, next)), Nat.add(l, txid_count(next)), Nat.add(Nat.add(l, r), n),
        prepend_count(left, next),
        Equal.trans(Nat, Nat.add(l, txid_count(next)), Nat.add(l, Nat.add(r, n)), Nat.add(Nat.add(l, r), n),
          Equal.cong(Nat, Nat, q => Nat.add(l, q), txid_count(next), Nat.add(r, n), prepend_count(right, suffix)),
          Equal.sym(Nat, Nat.add(Nat.add(l, r), n), Nat.add(l, Nat.add(r, n)), add_assoc(l, r, n))))

def add_zero(n: Nat) -> {Nat.add(n, 0n) == n : Nat}:
  match n:
    case 0n:
      {==}
    case 1n+p:
      Equal.cong(Nat, Nat, n => 1n+n, Nat.add(p, 0n), p, add_zero(p))

def tree_count(+tree: Tree.MerkleTree) ->
    {txid_count(prepend_tree(tree, Nil{})) == Tree.size_of(tree) : Nat}:
  Equal.trans(Nat, txid_count(prepend_tree(tree, Nil{})), Nat.add(Tree.size_of(tree), 0n), Tree.size_of(tree),
    prepend_count(tree, Nil{}), add_zero(Tree.size_of(tree)))

def prefix_append(+tree: Tree.MerkleTree, +middle: +List<+List<U32>>, +suffix: +List<+List<U32>>) ->
    {prepend_tree(tree, List.append(&2, +List<U32>, middle, suffix)) ==
      List.append(&2, +List<U32>, prepend_tree(tree, middle), suffix) : +List<+List<U32>>}:
  match tree:
    case Tree.Leaf{_}:
      {==}
    case Tree.Node{+left, +right}:
      +after_right = prepend_tree(right, middle)
      +source = prepend_tree(right, List.append(&2, +List<U32>, middle, suffix))
      +joined = List.append(&2, +List<U32>, after_right, suffix)
      Equal.trans(+List<+List<U32>>, prepend_tree(left, source), prepend_tree(left, joined),
        List.append(&2, +List<U32>, prepend_tree(left, after_right), suffix),
        Equal.cong(+List<+List<U32>>, +List<+List<U32>>, xs => prepend_tree(left, xs),
          source, joined, prefix_append(right, middle, suffix)),
        prefix_append(left, after_right, suffix))

def replace_bound(+i: Nat, +a: Nat, +b: Nat, ok: Bool, same: {a == b : Nat},
    before: {Nat.is_lt(i, a) == ok : Bool}) -> {Nat.is_lt(i, b) == ok : Bool}:
  Equal.trans(Bool, Nat.is_lt(i, b), Nat.is_lt(i, a), ok,
    Equal.cong(Nat, Bool, n => Nat.is_lt(i, n), b, a, Equal.sym(Nat, a, b, same)),
    before)

def lt_prefix(+i: Nat, +size: Nat, +tail: Nat, +in_range: {Nat.is_lt(i, size) == True{} : Bool}) ->
    {Nat.is_lt(i, Nat.add(size, tail)) == True{} : Bool}:
  match i size:
    case 0n 0n:
      impossible({Nat.is_lt(0n, tail) == True{} : Bool}, in_range)
    case 1n+p 0n:
      impossible({Nat.is_lt(1n+p, tail) == True{} : Bool}, in_range)
    case 0n 1n+q:
      {==}
    case 1n+p 1n+q:
      lt_prefix(p, q, tail, in_range)

def lt_suffix(+i: Nat, +head: Nat, +tail: Nat, skips: {Nat.is_lt(i, head) == False{} : Bool},
    +in_range: {Nat.is_lt(i, Nat.add(head, tail)) == True{} : Bool}) ->
    {Nat.is_lt(Nat.sub(i, head), tail) == True{} : Bool}:
  match i head:
    case 0n 0n:
      in_range
    case 1n+p 0n:
      in_range
    case 0n 1n+q:
      impossible({Nat.is_lt(0n, tail) == True{} : Bool}, Equal.sym(Bool, True{}, False{}, skips))
    case 1n+p 1n+q:
      lt_suffix(p, q, tail, skips, in_range)

def nth_in_prefix(+xs: +List<+List<U32>>, +suffix: +List<+List<U32>>, +i: Nat,
    +in_range: {Nat.is_lt(i, txid_count(xs)) == True{} : Bool}) ->
    {nth(List.append(&2, +List<U32>, xs, suffix), i) == nth(xs, i) : +List<U32>}:
  match xs i:
    case Nil{} 0n:
      impossible({nth(suffix, 0n) == Nil{} : +List<U32>}, in_range)
    case Nil{} 1n+p:
      impossible({nth(suffix, 1n+p) == Nil{} : +List<U32>}, in_range)
    case h <> rest 0n:
      {==}
    case _ <> rest 1n+p:
      nth_in_prefix(rest, suffix, p, in_range)

def nth_in_suffix(+xs: +List<+List<U32>>, +suffix: +List<+List<U32>>, +i: Nat,
    skips: {Nat.is_lt(i, txid_count(xs)) == False{} : Bool}) ->
    {nth(List.append(&2, +List<U32>, xs, suffix), i) == nth(suffix, Nat.sub(i, txid_count(xs))) : +List<U32>}:
  match xs i:
    case Nil{} 0n:
      {==}
    case Nil{} 1n+p:
      {==}
    case h <> rest 0n:
      impossible({h == nth(suffix, 0n) : +List<U32>}, Equal.sym(Bool, True{}, False{}, skips))
    case _ <> rest 1n+p:
      nth_in_suffix(rest, suffix, p, skips)

def choose_tree_position(+left: Tree.MerkleTree, +right: Tree.MerkleTree, +suffix: +List<+List<U32>>, +i: Nat, gate: Bool,
    +gate_ok: {Tree.path_extract.lt(left, i) == gate : Bool},
    left_path: {Tree.path_extract.lt(left, i) == True{} : Bool} ->
      LeafPosition<left, i, nth(prepend_tree(left, prepend_tree(right, suffix)), i)>,
    right_path: {Tree.path_extract.lt(left, i) == False{} : Bool} ->
      LeafPosition<right, Nat.sub(i, Tree.size_of(left)), nth(prepend_tree(right, suffix), Nat.sub(i, Tree.size_of(left)))>) ->
    LeafPosition<Tree.Node{left, right}, i, nth(prepend_tree(Tree.Node{left, right}, suffix), i)>:
  match gate:
    case True{}:
      InLeft{left, right, {==}, gate_ok, left_path(gate_ok)}
    case False{}:
      +ls = prepend_tree(left, Nil{})
      +rs = prepend_tree(right, suffix)
      +skip = Nat.sub(i, Tree.size_of(left))
      +count_ok = tree_count(left)
      skips = replace_bound(i, Tree.size_of(left), txid_count(ls), False{},
        Equal.sym(Nat, txid_count(ls), Tree.size_of(left), count_ok), gate_ok)
      +joined = List.append(&2, +List<U32>, ls, rs)
      nth_ok = Equal.trans(+List<U32>, nth(prepend_tree(left, rs), i), nth(joined, i), nth(rs, skip),
        Equal.cong(+List<+List<U32>>, +List<U32>, ids => nth(ids, i),
          prepend_tree(left, rs), joined, prefix_append(left, Nil{}, rs)),
        Equal.trans(+List<U32>, nth(joined, i), nth(rs, Nat.sub(i, txid_count(ls))), nth(rs, skip),
          nth_in_suffix(ls, rs, i, skips),
          Equal.cong(Nat, +List<U32>, n => nth(rs, Nat.sub(i, n)), txid_count(ls), Tree.size_of(left), count_ok)))
      %Equal.sym(+List<U32>, nth(prepend_tree(left, rs), i), nth(rs, skip), nth_ok) :
        LeafPosition<Tree.Node{left, right}, i, _>
      InRight{left, right, {==}, gate_ok, right_path(gate_ok)}

def below_zero(-P: Type, index: Nat, in_range: {Nat.is_lt(index, 0n) == True{} : Bool}) -> P:
  match index:
    case 0n:
      impossible(P, in_range)
    case 1n+_:
      impossible(P, in_range)

def witness_in_tree(+tree: Tree.MerkleTree, +suffix: +List<+List<U32>>, +i: Nat,
    +in_range: {Nat.is_lt(i, Tree.size_of(tree)) == True{} : Bool}) ->
    LeafPosition<tree, i, nth(prepend_tree(tree, suffix), i)>:
  match tree:
    case Tree.Leaf{+hash}:
      match i:
        case 0n:
          AtLeaf{{==}, {==}}
        case 1n+p:
          below_zero(LeafPosition<Tree.Leaf{hash}, 1n+p, nth(suffix, p)>, p, in_range)
    case Tree.Node{+left, +right}:
      choose_tree_position(left, right, suffix, i, Tree.path_extract.lt(left, i), {==},
        takes_left => witness_in_tree(left, prepend_tree(right, suffix), i, takes_left),
        takes_right => witness_in_tree(right, suffix, Nat.sub(i, Tree.size_of(left)),
          lt_suffix(i, Tree.size_of(left), Tree.size_of(right), takes_right, in_range)))

def append_count(+xs: +List<+List<U32>>, +suffix: +List<+List<U32>>) ->
    {txid_count(List.append(&2, +List<U32>, xs, suffix)) == Nat.add(txid_count(xs), txid_count(suffix)) : Nat}:
  match xs:
    case Nil{}:
      {==}
    case _ <> rest:
      Equal.cong(Nat, Nat, n => 1n+n, txid_count(List.append(&2, +List<U32>, rest, suffix)),
        Nat.add(txid_count(rest), txid_count(suffix)), append_count(rest, suffix))

def position_from_prefix(+tree: Tree.MerkleTree, +xs: +List<+List<U32>>, +padding: +List<+List<U32>>, +i: Nat,
    +prefix: {prepend_tree(tree, Nil{}) == List.append(&2, +List<U32>, xs, padding) : +List<+List<U32>>},
    +in_range: {Nat.is_lt(i, txid_count(xs)) == True{} : Bool}) ->
    LeafPosition<tree, i, nth(xs, i)>:
  +flat = prepend_tree(tree, Nil{})
  +expanded = List.append(&2, +List<U32>, xs, padding)
  nth_ok = Equal.trans(+List<U32>, nth(flat, i), nth(expanded, i), nth(xs, i),
    Equal.cong(+List<+List<U32>>, +List<U32>, ids => nth(ids, i), flat, expanded, prefix),
    nth_in_prefix(xs, padding, i, in_range))
  full_count = Equal.trans(Nat, Tree.size_of(tree), txid_count(flat), Nat.add(txid_count(xs), txid_count(padding)),
    Equal.sym(Nat, txid_count(flat), Tree.size_of(tree), tree_count(tree)),
    Equal.trans(Nat, txid_count(flat), txid_count(expanded), Nat.add(txid_count(xs), txid_count(padding)),
      Equal.cong(+List<+List<U32>>, Nat, ids => txid_count(ids), flat, expanded, prefix), append_count(xs, padding)))
  bound = replace_bound(i, Nat.add(txid_count(xs), txid_count(padding)), Tree.size_of(tree), True{},
    Equal.sym(Nat, Tree.size_of(tree), Nat.add(txid_count(xs), txid_count(padding)), full_count),
    lt_prefix(i, txid_count(xs), txid_count(padding), in_range))
  %nth_ok : LeafPosition<tree, i, _>
  witness_in_tree(tree, Nil{}, i, bound)

def position_from_expansion(+tree: Tree.MerkleTree, +xs: +List<+List<U32>>, +i: Nat,
    expanded: Expanded<tree, Tree.leaves_of(xs)>, +in_range: {Nat.is_lt(i, txid_count(xs)) == True{} : Bool}) ->
    LeafPosition<tree, i, nth(xs, i)>:
  match expanded:
    case Expanded{+padding, preserves}:
      +suffix = List.append(&2, +List<U32>, xs, padding)
      position_from_prefix(tree, xs, padding, i,
        Equal.trans(+List<+List<U32>>, prepend_tree(tree, Nil{}), prepend_forest(Tree.leaves_of(xs), padding), suffix,
          preserves, leaf_prefix(xs, padding)), in_range)

def list_position(+xs: +List<+List<U32>>, +i: Nat, +in_range: {Nat.is_lt(i, txid_count(xs)) == True{} : Bool}) ->
    LeafPosition<Tree.tree_from_txids.go(xs), i, nth(xs, i)>:
  +leaves = Tree.leaves_of(xs)
  +n = forest_len(leaves)
  position_from_expansion(Tree.tree_from_txids.go(xs), xs, i,
    combine_expansion(n, leaves, le_step(n, n, le_refl(n))), in_range)

def empty_path(i: Nat, gate: Bool) ->
    {fold_path(nth([], i), Tree.path_of_txids.in_range([], i, gate)) ==
      root_of_txids([]) : Maybe<+List<U32>>}:
  match gate:
    case True{}:
      {==}
    case False{}:
      {==}

def fold_original_path(+txids: +List<+List<U32>>, +index: Nat,
    +in_range: {Nat.is_lt(index, txid_count(txids)) == True{} : Bool}) ->
    {fold_path_of_txids(txids, index) == root_of_txids(txids) : Maybe<+List<U32>>}:
  match txids:
    case Nil{}:
      empty_path(index, Nat.is_lt(index, 0n))
    case Con{+head, +tail}:
      +ids : +List<+List<U32>> = Con{head, tail}
      %Equal.sym(Bool, Nat.is_lt(index, txid_count(ids)), True{}, in_range) :
        {fold_path(nth(ids, index), Tree.path_of_txids.in_range(ids, index, _)) ==
          root_of_txids(ids) : Maybe<+List<U32>>}
      extracted_path_folds(Tree.tree_from_txids.go(ids), index, nth(ids, index), list_position(ids, index, in_range))

def original_path_out_of_range(+txids: +List<+List<U32>>, +index: Nat,
    out_of_range: {Nat.is_lt(index, txid_count(txids)) == False{} : Bool}) ->
    {Tree.path_of_txids(txids, index) == None{} : Maybe<+List<Tree.PathStep>>}:
  %Equal.sym(Bool, Nat.is_lt(index, txid_count(txids)), False{}, out_of_range) :
    {Tree.path_of_txids.in_range(txids, index, _) == None{} : Maybe<+List<Tree.PathStep>>}
  {==}

# The roots of a tree level form the sequential reducer input. Pairing
# commutes with this projection, including duplication of the odd tail.

def tree_roots(+trees: +List<Tree.MerkleTree>) -> +List<+List<U32>>:
  match trees:
    case Nil{}:
      Nil{}
    case Con{head, tail}:
      Con{Tree.root(head), tree_roots(tail)}

def root_pairs(+trees: +List<Tree.MerkleTree>) ->
    {tree_roots(Tree.pair_trees(trees)) == Tree.pair_hashes(tree_roots(trees)) : +List<+List<U32>>}:
  match trees:
    case Nil{}:
      {==}
    case Con{a, Nil{}}:
      {==}
    case Con{+a, Con{+b, +rest}}:
      +hash = Hash.hash256(List.append(&2, U32, Tree.root(a), Tree.root(b)))
      Equal.cong(+List<+List<U32>>, +List<+List<U32>>, xs => Con{hash, xs},
        tree_roots(Tree.pair_trees(rest)), Tree.pair_hashes(tree_roots(rest)), root_pairs(rest))

def leaf_roots(+txids: +List<+List<U32>>) ->
    {tree_roots(Tree.leaves_of(txids)) == txids : +List<+List<U32>>}:
  match txids:
    case Nil{}:
      {==}
    case Con{+id, +tail}:
      Equal.cong(+List<+List<U32>>, +List<+List<U32>>, xs => Con{id, xs},
        tree_roots(Tree.leaves_of(tail)), tail, leaf_roots(tail))

def leaf_count(+txids: +List<+List<U32>>) ->
    {List.length(&2, Tree.MerkleTree, Tree.leaves_of(txids)) == List.length(&2, +List<U32>, txids) : Nat}:
  match txids:
    case Nil{}:
      {==}
    case Con{_, +tail}:
      Equal.cong(Nat, Nat, n => (1n + n : Nat),
        List.length(&2, Tree.MerkleTree, Tree.leaves_of(tail)), List.length(&2, +List<U32>, tail), leaf_count(tail))

def reduce_roots(fuel: Nat, +head: Tree.MerkleTree, +tail: +List<Tree.MerkleTree>) ->
    {Tree.root(Tree.combine_trees.go(fuel, Con{head, tail})) ==
      Tree.reduce_levels.go(fuel, tree_roots(Con{head, tail})) : +List<U32>}:
  match fuel tail:
    case 0n _:
      {==}
    case 1n+_ Nil{}:
      {==}
    case 1n+rest Con{+right, +others}:
      +trees : +List<Tree.MerkleTree> = Con{head, Con{right, others}}
      +paired = Tree.pair_trees(trees)
      Equal.trans(+List<U32>,
        Tree.root(Tree.combine_trees.go(rest, paired)),
        Tree.reduce_levels.go(rest, tree_roots(paired)),
        Tree.reduce_levels.go(rest, Tree.pair_hashes(tree_roots(trees))),
        reduce_roots(rest, Tree.Node{head, right}, Tree.pair_trees(others)),
        Equal.cong(+List<+List<U32>>, +List<U32>, xs => Tree.reduce_levels.go(rest, xs),
          tree_roots(paired), Tree.pair_hashes(tree_roots(trees)), root_pairs(trees)))

def expected_reduce(+fuel: Nat, +head: +List<U32>, +tail: +List<+List<U32>>) ->
    {Tree.root(Tree.combine_trees.go(fuel, Tree.leaves_of(Con{head, tail}))) ==
      Tree.reduce_levels.go(fuel, Con{head, tail}) : +List<U32>}:
  +txids : +List<+List<U32>> = Con{head, tail}
  +trees = Tree.leaves_of(txids)
  Equal.trans(+List<U32>, Tree.root(Tree.combine_trees.go(fuel, trees)),
    Tree.reduce_levels.go(fuel, tree_roots(trees)), Tree.reduce_levels.go(fuel, txids),
    reduce_roots(fuel, Tree.Leaf{head}, Tree.leaves_of(tail)),
    Equal.cong(+List<+List<U32>>, +List<U32>, xs => Tree.reduce_levels.go(fuel, xs),
      tree_roots(trees), txids, leaf_roots(txids)))

def root_reduces(+txids: +List<+List<U32>>) ->
    {root_of_txids(txids) == Tree.root_seq_of(txids) : Maybe<+List<U32>>}:
  match txids:
    case Nil{}:
      {==}
    case Con{+head, +tail}:
      +txids1 : +List<+List<U32>> = Con{head, tail}
      +trees = Tree.leaves_of(txids1)
      +marked_fuel = List.length(&2, Tree.MerkleTree, trees)
      +seq_fuel = List.length(&2, +List<U32>, txids1)
      Equal.cong(+List<U32>, Maybe<+List<U32>>, h => Some{h},
        Tree.root(Tree.combine_trees.go(marked_fuel, trees)),
        Tree.reduce_levels.go(seq_fuel, txids1),
        Equal.trans(+List<U32>,
          Tree.root(Tree.combine_trees.go(marked_fuel, trees)), Tree.root(Tree.combine_trees.go(seq_fuel, trees)),
          Tree.reduce_levels.go(seq_fuel, txids1),
          Equal.cong(Nat, +List<U32>, n => Tree.root(Tree.combine_trees.go(n, trees)),
            marked_fuel, seq_fuel, leaf_count(txids1)),
          expected_reduce(seq_fuel, head, tail)))

# The fixed odd-tail statements keep one SHA-256d checkpoint per concrete
# edge. Independent Python hashlib reduction supplied the intermediate bytes.

def pair_eq(+a: +List<U32>, +b: +List<U32>, +a_next: +List<U32>, +b_next: +List<U32>,
    ea: {a == a_next : +List<U32>}, eb: {b == b_next : +List<U32>}) ->
    {path_hash_pair(a, b) == path_hash_pair(a_next, b_next) : +List<U32>}:
  Equal.trans(+List<U32>, path_hash_pair(a, b), path_hash_pair(a_next, b), path_hash_pair(a_next, b_next),
    Equal.cong(+List<U32>, +List<U32>, x => path_hash_pair(x, b), a, a_next, ea),
    Equal.cong(+List<U32>, +List<U32>, y => path_hash_pair(a_next, y), b, b_next, eb))

def five_shape(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>, +d: +List<U32>, +e: +List<U32>) ->
    {Tree.root_seq_of([a, b, c, d, e]) == Some{path_hash_pair(path_hash_pair(path_hash_pair(a, b), path_hash_pair(c, d)), path_hash_pair(path_hash_pair(e, e), path_hash_pair(e, e)))} : Maybe<+List<U32>>}:
  {==}

def three_fold_shape(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>) ->
    {fold_path_of_txids([a, b, c], 2n) == root_of_txids([a, b, c]) : Maybe<+List<U32>>}:
  {==}

def five_compose(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>, +d: +List<U32>, +e: +List<U32>,
    +ab: +List<U32>, +cd: +List<U32>, +ee: +List<U32>, +left: +List<U32>, +right: +List<U32>, +expected: +List<U32>,
    ab_ok: {path_hash_pair(a,b) == ab : +List<U32>}, cd_ok: {path_hash_pair(c,d) == cd : +List<U32>}, +ee_ok: {path_hash_pair(e,e) == ee : +List<U32>},
    left_ok: {path_hash_pair(ab,cd) == left : +List<U32>}, right_ok: {path_hash_pair(ee,ee) == right : +List<U32>},
    root_ok: {path_hash_pair(left,right) == expected : +List<U32>}) ->
    {Tree.root_seq_of([a,b,c,d,e]) == Some{expected} : Maybe<+List<U32>>}:
  +level_left = path_hash_pair(path_hash_pair(a,b), path_hash_pair(c,d))
  +level_right = path_hash_pair(path_hash_pair(e,e), path_hash_pair(e,e))
  left_eq = Equal.trans(+List<U32>, level_left, path_hash_pair(ab,cd), left, pair_eq(path_hash_pair(a,b),path_hash_pair(c,d),ab,cd,ab_ok,cd_ok), left_ok)
  right_eq = Equal.trans(+List<U32>, level_right, path_hash_pair(ee,ee), right, pair_eq(path_hash_pair(e,e),path_hash_pair(e,e),ee,ee,ee_ok,ee_ok), right_ok)
  root_eq = Equal.trans(+List<U32>, path_hash_pair(level_left,level_right), path_hash_pair(left,right), expected, pair_eq(level_left,level_right,left,right,left_eq,right_eq), root_ok)
  Equal.trans(Maybe<+List<U32>>, Tree.root_seq_of([a,b,c,d,e]), Some{path_hash_pair(level_left,level_right)}, Some{expected},
    five_shape(a,b,c,d,e),
    Equal.cong(+List<U32>, Maybe<+List<U32>>, v => Some{v}, path_hash_pair(level_left,level_right), expected, root_eq))

def hash_ab() -> {path_hash_pair([17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48], [34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65]) == [137, 228, 105, 204, 145, 119, 116, 122, 216, 168, 191, 80, 61, 235, 197, 193, 97, 116, 8, 216, 37, 108, 126, 14, 238, 35, 245, 142, 245, 150, 40, 176] : +List<U32>}:
  {==}

def hash_cd() -> {path_hash_pair([51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82], [68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99]) == [226, 40, 185, 30, 16, 229, 45, 203, 249, 237, 156, 33, 167, 8, 24, 254, 172, 139, 30, 43, 226, 114, 174, 178, 13, 196, 136, 41, 179, 250, 19, 24] : +List<U32>}:
  {==}

def hash_ee() -> {path_hash_pair([85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116], [85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116]) == [171, 228, 71, 90, 11, 193, 51, 131, 21, 85, 128, 66, 58, 164, 181, 40, 198, 90, 246, 10, 80, 254, 35, 193, 144, 1, 88, 22, 185, 29, 222, 31] : +List<U32>}:
  {==}

def hash_left() -> {path_hash_pair([137, 228, 105, 204, 145, 119, 116, 122, 216, 168, 191, 80, 61, 235, 197, 193, 97, 116, 8, 216, 37, 108, 126, 14, 238, 35, 245, 142, 245, 150, 40, 176], [226, 40, 185, 30, 16, 229, 45, 203, 249, 237, 156, 33, 167, 8, 24, 254, 172, 139, 30, 43, 226, 114, 174, 178, 13, 196, 136, 41, 179, 250, 19, 24]) == [50, 72, 59, 187, 151, 40, 168, 125, 120, 34, 110, 122, 15, 121, 252, 234, 250, 228, 66, 151, 172, 92, 156, 106, 90, 149, 96, 20, 84, 25, 141, 202] : +List<U32>}:
  {==}

def hash_right() -> {path_hash_pair([171, 228, 71, 90, 11, 193, 51, 131, 21, 85, 128, 66, 58, 164, 181, 40, 198, 90, 246, 10, 80, 254, 35, 193, 144, 1, 88, 22, 185, 29, 222, 31], [171, 228, 71, 90, 11, 193, 51, 131, 21, 85, 128, 66, 58, 164, 181, 40, 198, 90, 246, 10, 80, 254, 35, 193, 144, 1, 88, 22, 185, 29, 222, 31]) == [113, 106, 47, 17, 17, 15, 213, 63, 58, 196, 38, 247, 254, 181, 168, 210, 234, 30, 31, 12, 121, 102, 212, 32, 220, 9, 23, 6, 120, 192, 1, 59] : +List<U32>}:
  {==}

def hash_root() -> {path_hash_pair([50, 72, 59, 187, 151, 40, 168, 125, 120, 34, 110, 122, 15, 121, 252, 234, 250, 228, 66, 151, 172, 92, 156, 106, 90, 149, 96, 20, 84, 25, 141, 202], [113, 106, 47, 17, 17, 15, 213, 63, 58, 196, 38, 247, 254, 181, 168, 210, 234, 30, 31, 12, 121, 102, 212, 32, 220, 9, 23, 6, 120, 192, 1, 59]) == [228, 132, 208, 127, 83, 71, 197, 61, 48, 241, 27, 198, 113, 118, 143, 67, 21, 220, 108, 235, 151, 206, 13, 88, 182, 202, 192, 97, 64, 3, 117, 100] : +List<U32>}:
  {==}

def five_exact() -> {Tree.root_seq_of([[17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48], [34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65], [51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82], [68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99], [85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116]]) == Some{[228, 132, 208, 127, 83, 71, 197, 61, 48, 241, 27, 198, 113, 118, 143, 67, 21, 220, 108, 235, 151, 206, 13, 88, 182, 202, 192, 97, 64, 3, 117, 100]} : Maybe<+List<U32>>}:
  five_compose([17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48], [34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65], [51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82], [68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99], [85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116], [137, 228, 105, 204, 145, 119, 116, 122, 216, 168, 191, 80, 61, 235, 197, 193, 97, 116, 8, 216, 37, 108, 126, 14, 238, 35, 245, 142, 245, 150, 40, 176], [226, 40, 185, 30, 16, 229, 45, 203, 249, 237, 156, 33, 167, 8, 24, 254, 172, 139, 30, 43, 226, 114, 174, 178, 13, 196, 136, 41, 179, 250, 19, 24], [171, 228, 71, 90, 11, 193, 51, 131, 21, 85, 128, 66, 58, 164, 181, 40, 198, 90, 246, 10, 80, 254, 35, 193, 144, 1, 88, 22, 185, 29, 222, 31], [50, 72, 59, 187, 151, 40, 168, 125, 120, 34, 110, 122, 15, 121, 252, 234, 250, 228, 66, 151, 172, 92, 156, 106, 90, 149, 96, 20, 84, 25, 141, 202], [113, 106, 47, 17, 17, 15, 213, 63, 58, 196, 38, 247, 254, 181, 168, 210, 234, 30, 31, 12, 121, 102, 212, 32, 220, 9, 23, 6, 120, 192, 1, 59], [228, 132, 208, 127, 83, 71, 197, 61, 48, 241, 27, 198, 113, 118, 143, 67, 21, 220, 108, 235, 151, 206, 13, 88, 182, 202, 192, 97, 64, 3, 117, 100], hash_ab(), hash_cd(), hash_ee(), hash_left(), hash_right(), hash_root())

def three_exact() -> {fold_path_of_txids([[17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48], [34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65], [51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82]], 2n) == root_of_txids([[17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48], [34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65], [51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82]]) : Maybe<+List<U32>>}:
  three_fold_shape([17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48], [34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65], [51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82])
