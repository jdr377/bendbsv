import Base
import ../primitives/hash.bend as Hash

# ==============================================================================
# Binary Merkle Tree Construction & Reduction
# Parallel tree reduction using Bend's parallel evaluation
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/MerklePath.ts
# ==============================================================================

type MerkleTree is Data:
  Leaf{hash: +List<U32>}
  Node{left: MerkleTree, right: MerkleTree}

# Computes the 32-byte Merkle root in parallel
def root(tree: MerkleTree) -> +List<U32>:
  match tree:
    case Leaf{hash}:
      hash
    case Node{left, right}:
      a b = root(left) root(right)
      Hash.hash256(List.append(&2, U32, a, b))

# Computes the 32-byte Merkle root sequentially (reference reduction):
# evaluates the left subtree to completion before the right one.
def root_seq(tree: MerkleTree) -> +List<U32>:
  match tree:
    case Leaf{hash}:
      hash
    case Node{left, right}:
      Hash.hash256(List.append(&2, U32, root_seq(left), root_seq(right)))

# ==============================================================================
# List-of-txids builder with Bitcoin's odd-tail duplication
# (bsv-plan-tree-shape)
#
# Rules (BRC text / Bitcoin consensus):
#   * each level pairs consecutive hashes; the last node of an ODD level is
#     duplicated and paired with itself (NOT dropped);
#   * the process repeats until one node remains: the Merkle root;
#   * a single-txid tree's root is the txid itself;
#   * an empty tree has no root (None).
#
# Hash pairing is sha256d(left || right) (double SHA-256 over the raw 32-byte
# hashes), matching ReferenceRepos/ts-stack
# packages/sdk/src/transaction/MerklePath.ts (verify's hashPair) and this
# module's existing arbitrary-tree reducer.
#
# Two independent implementations are kept and cross-checked:
#   * the "parallel" implementation builds a MerkleTree from the list and
#     folds it with the existing `root` definition;
#   * the "sequential" implementation reduces level by level directly on the
#     hash list (`reduce_levels` / `path_seq`), never materialising Node
#     structures.
# They must agree on every input; disagreement is a bug, not a choice.
# Index domain is Nat (count of leaves / level index); out-of-range indices
# are rejected with None{} (path extraction is checked, not guessing).
# ==============================================================================

type PathStep is Data:
  PathStep{sibling: +List<U32>, on_right: Bool}

# --------------------------------------------------------------------------
# Parallel (tree) implementation
# --------------------------------------------------------------------------

def leaves_of(+txids: +List<+List<U32>>) -> +List<MerkleTree>:
  match txids:
    case Nil{}:
      Nil{}
    case h <> t:
      Leaf{h} <> leaves_of(t)

def pair_trees(+level: +List<MerkleTree>) -> +List<MerkleTree>:
  match level:
    case Nil{}:
      Nil{}
    case x <> Nil{}:
      [Node{x, x}]
    case x <> y <> rest:
      Node{x, y} <> pair_trees(rest)

def combine_trees.go(fuel: Nat, +level: +List<MerkleTree>) -> MerkleTree:
  match fuel:
    case 0n:
      # unreachable in practice: a tree from in-memory txid lists nests at
      # most 64 levels (2^64 leaves maximum); returning the head defensively
      # is terminating.
      match level:
        case Nil{}:
          Leaf{[]}
        case x <> _:
          x
    case 1n+p:
      match level:
        case x <> Nil{}:
          x
        case _:
          combine_trees.go(p, pair_trees(level))

def combine_trees(+level: +List<MerkleTree>) -> MerkleTree:
  combine_trees.go(List.length(&2, MerkleTree, level), level)

def tree_from_txids.go(+txids: +List<+List<U32>>) -> MerkleTree:
  combine_trees(leaves_of(txids))

def tree_from_txids(txids: +List<+List<U32>>) -> Maybe<MerkleTree>:
  match txids:
    case Nil{}:
      None{}
    case _:
      Some{tree_from_txids.go(txids)}

# Sizes live in the Nat count domain (in-memory lists are bounded).
def size_of(t: MerkleTree) -> Nat:
  match t:
    case Leaf{hash}:
      1n
    case Node{left, right}:
      Nat.add(size_of(left), size_of(right))

def path_extract.lt(t: MerkleTree, i: Nat) -> Bool:
  Nat.is_lt(i, size_of(t))

def path_extract.go.left.go(r: Maybe<+List<PathStep>>, +right_root: +List<U32>) -> Maybe<+List<PathStep>>:
  match r:
    case Some{steps}:
      Some{List.append(&2, PathStep, steps, [PathStep{right_root, True{}}])}
    case None{}:
      None{}

def path_extract.go.right.go(r: Maybe<+List<PathStep>>, +left_root: +List<U32>) -> Maybe<+List<PathStep>>:
  match r:
    case Some{steps}:
      Some{List.append(&2, PathStep, steps, [PathStep{left_root, False{}}])}
    case None{}:
      None{}

def path_extract.go.join(b: Bool, left_r: Maybe<+List<PathStep>>, right_r: Maybe<+List<PathStep>>, +left_root: +List<U32>, +right_root: +List<U32>) -> Maybe<+List<PathStep>>:
  match b:
    case True{}:
      path_extract.go.left.go(left_r, right_root)
    case False{}:
      path_extract.go.right.go(right_r, left_root)

# Bend reduces by need: the unused subtree call is never evaluated.
def path_extract.go(t: MerkleTree, +i: Nat) -> Maybe<+List<PathStep>>:
  match t:
    case Leaf{hash}:
      match i:
        case 0n:
          Some{Nil{}}
        case _:
          None{}
    case Node{+left, +right}:
      path_extract.go.join(path_extract.lt(left, i),
        path_extract.go(left, i),
        path_extract.go(right, Nat.sub(i, size_of(left))),
        root(left),
        root(right))

def path_extract(t: MerkleTree, i: Nat) -> Maybe<+List<PathStep>>:
  path_extract.go(t, i)

def path_of_txids.go(m: Maybe<MerkleTree>, i: Nat) -> Maybe<+List<PathStep>>:
  match m:
    case Some{t}:
      path_extract(t, i)
    case None{}:
      None{}

def path_of_txids.in_range(txids: +List<+List<U32>>, i: Nat, in_range: Bool) -> Maybe<+List<PathStep>>:
  match in_range:
    case False{}:
      None{}
    case True{}:
      path_of_txids.go(tree_from_txids(txids), i)

def path_of_txids(+txids: +List<+List<U32>>, +i: Nat) -> Maybe<+List<PathStep>>:
  # Duplicated subtrees are needed for hashing but do not add transactions.
  path_of_txids.in_range(txids, i, Nat.is_lt(i, List.length(&2, +List<U32>, txids)))

# --------------------------------------------------------------------------
# Sequential (level-reducer) implementation — independent of the tree shape
# --------------------------------------------------------------------------

def pair_hashes(+level: +List<+List<U32>>) -> +List<+List<U32>>:
  match level:
    case Nil{}:
      Nil{}
    case x <> Nil{}:
      [Hash.hash256(List.append(&2, U32, x, x))]
    case x <> y <> rest:
      Hash.hash256(List.append(&2, U32, x, y)) <> pair_hashes(rest)

def reduce_levels.go(fuel: Nat, +level: +List<+List<U32>>) -> +List<U32>:
  match fuel:
    case 0n:
      # unreachable: in-memory txid lists nest at most 64 levels; a head is
      # returned defensively so the def stays terminating.
      match level:
        case Nil{}:
          [0]
        case x <> _:
          x
    case 1n+p:
      match level:
        case x <> Nil{}:
          x
        case _:
          reduce_levels.go(p, pair_hashes(level))

def reduce_levels(+level: +List<+List<U32>>) -> +List<U32>:
  reduce_levels.go(List.length(&2, List<&2, U32>, level), level)

def root_seq_of(txids: +List<+List<U32>>) -> Maybe<+List<U32>>:
  match txids:
    case Nil{}:
      None{}
    case _:
      Some{reduce_levels(txids)}

def nth(+xs: +List<+List<U32>>, n: Nat) -> Maybe<+List<U32>>:
  match xs:
    case Nil{}:
      None{}
    case h <> t:
      match n:
        case 0n:
          Some{h}
        case 1n+p:
          nth(t, p)

def index_is_even(i: Nat) -> Bool:
  Nat.is_eq(Nat.mod(i, 2n), 0n)

# Sibling of index i in this level; on_right = the sibling is on the right.
# Odd level tail: the index is the last node, so its sibling is itself.
def sibling_of.even.dup(r: Maybe<+List<U32>>) -> Maybe<(+List<U32> & Bool)>:
  match r:
    case Some{s}:
      Some{(s, True{})}
    case None{}:
      None{}

def sibling_of.even.go(r: Maybe<+List<U32>>, +level: +List<+List<U32>>, i: Nat) -> Maybe<(+List<U32> & Bool)>:
  match r:
    case Some{s}:
      Some{(s, True{})}
    case None{}:
      sibling_of.even.dup(nth(level, i))

def sibling_of.even(+level: +List<+List<U32>>, +i: Nat) -> Maybe<(+List<U32> & Bool)>:
  sibling_of.even.go(nth(level, Nat.add(i, 1n)), level, i)

def sibling_of.odd.go(r: Maybe<+List<U32>>) -> Maybe<(+List<U32> & Bool)>:
  match r:
    case Some{s}:
      Some{(s, False{})}
    case None{}:
      None{}

def sibling_of.odd(+level: +List<+List<U32>>, i: Nat) -> Maybe<(+List<U32> & Bool)>:
  match i:
    case 0n:
      None{}
    case 1n+p:
      sibling_of.odd.go(nth(level, p))

def sibling_of.go(even: Bool, +level: +List<+List<U32>>, +i: Nat) -> Maybe<(+List<U32> & Bool)>:
  match even:
    case True{}:
      sibling_of.even(level, i)
    case False{}:
      sibling_of.odd(level, i)

def sibling_of(+level: +List<+List<U32>>, +i: Nat) -> Maybe<(+List<U32> & Bool)>:
  sibling_of.go(index_is_even(i), level, i)

def path_seq.step.go(r: Maybe<(+List<U32> & Bool)>) -> Maybe<PathStep>:
  match r:
    case Some{pair}:
      match pair:
        case (sibling, on_right):
          Some{PathStep{sibling, on_right}}
    case None{}:
      None{}

def path_seq.step(+level: +List<+List<U32>>, i: Nat) -> Maybe<PathStep>:
  path_seq.step.go(sibling_of(level, i))

def path_seq.append(acc: +List<PathStep>, step: Maybe<PathStep>) -> +List<PathStep>:
  match step:
    case Some{step2}:
      List.append(&2, PathStep, acc, [step2])
    case None{}:
      acc

def path_seq.join(step: Maybe<PathStep>, rec: Maybe<+List<PathStep>>) -> Maybe<+List<PathStep>>:
  match step:
    case Some{step2}:
      rec
    case None{}:
      None{}

def path_seq.go(fuel: Nat, +level: +List<+List<U32>>, +i: Nat, +acc: +List<PathStep>) -> Maybe<+List<PathStep>>:
  match fuel:
    case 0n:
      # unreachable: in-memory txid lists nest at most 64 levels
      Some{acc}
    case 1n+q:
      match level:
        case x <> Nil{}:
          Some{acc}
        case _:
          path_seq.join(path_seq.step(level, i),
                        path_seq.go(q, pair_hashes(level), Nat.div(i, 2n),
                                    path_seq.append(acc, path_seq.step(level, i))))

def path_seq.wrap(b: Bool, +txids: +List<+List<U32>>, +i: Nat) -> Maybe<+List<PathStep>>:
  match b:
    case True{}:
      path_seq.go(List.length(&2, List<&2, U32>, txids), txids, i, Nil{})
    case False{}:
      None{}

def path_seq(+txids: +List<+List<U32>>, +i: Nat) -> Maybe<+List<PathStep>>:
  match txids:
    case Nil{}:
      None{}
    case _:
      path_seq.wrap(Nat.is_lt(i, List.length(&2, List<&2, U32>, txids)), txids, i)