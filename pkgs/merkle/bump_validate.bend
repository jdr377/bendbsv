import Base
import ../primitives/validated.bend as Validated
import ./bump_wire.bend as BumpWire
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64

# ==============================================================================
# Compound BUMP validation and root reduction (bsv-plan-bump-root)
#
# Reference: ReferenceRepos/BRCs/transactions/0074.md
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/MerklePath.ts
# Cross-checked against pkgs/merkle/tree.bend for the same txid sets.
#
# Semantics (BRC-74; the 01 flag is "duplicate working hash"):
#   flags 00 = sibling hash (32 bytes follow), not a client txid
#   flags 01 = no data; the node at this slot duplicates slot^1 -- the pair
#             is computed as H(x || x), the odd-tail rule
#   flags 02 = client (marked) txid, 32 bytes follow
#
# Reduction ("reduce each unique node once in a level index"):
#   * every level is a sparse map from slot offset (U64, two limbs) to
#     Node{NodeHash{offset, marked, hash} | NodeDup{offset}}; offsets never
#     travel through a unary Nat.
#   * candidate parent slots at level h+1 are derived from the slots
#     present at level h; every pair is reduced exactly once per level with
#     H(left || right) over raw wire bytes (double SHA-256).
#   * an absent required partner is an error, never an assumed shape; the
#     odd-tail case is only ever represented by a 01 marker in the format.
#   * level 0 must contain at least one flag-02 (marked) txid.
#
# Acceptance (bsv-plan-bump-root):
#   * every marked txid chain must reach the single slot-0 hash at level
#     treeHeight (the root); a missing link at any level rejects.
#   * marked txids all fold to the one root because the reduction is
#     positional and one slot-0 value exists; chains that fail the walk
#     reject, so a root from a different leaf cannot stand in for the
#     marked one.
#
# Hash pairing is Hash.hash256(left || right) over raw 32-byte wire bytes
# (double SHA-256); the root is returned in internal (LE) wire byte order,
# the same order the TS reference exposes as id(). No protocol magnitude is
# a unary Nat.
# ==============================================================================

type BumpValidateError is Data:
  BadShape{}          # height or number of levels is outside the BUMP shape
  BadOffset{}         # a node is outside its level or the root is not unique
  BadLeaf{}           # invalid hash or duplicate marker
  MissingSibling{}    # a required pair partner is absent at a level
  ConflictingHash{}   # two different hashes at the same slot
  DuplicateOffset{}   # one offset encoded twice at a level
  MissingHash{}       # a marker without any paired hash material
  NoMarkedTxid{}      # zero flag-02 leaves at level 0

type Node is Data:
  NodeHash{offset: U64.U64, marked: Bool, hash: +List<U32>}
  NodeDup{offset: U64.U64}

# --------------------------------------------------------------------------
# U64 helpers (two limbs, no Nat magnitudes)
# --------------------------------------------------------------------------

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  match a:
    case U64.U64{alo, ahi}:
      match b:
        case U64.U64{blo, bhi}:
          (U32.is_eq(alo, blo) && U32.is_eq(ahi, bhi))

def shr1(+a: U64.U64) -> U64.U64:
  match a:
    case U64.U64{lo, hi}:
      U64.U64{
        U32.or(U32.shrn(lo, 1n), U32.mul(U32.and(hi, 1), 2147483648)),
        U32.shrn(hi, 1n)
      }

def shl1(+a: U64.U64) -> U64.U64:
  match a:
    case U64.U64{lo, hi}:
      U64.U64{
        U32.or(U32.and(U32.mul(lo, 2), 4294967294), U32.and(U32.shrn(hi, 31n), 1)),
        U32.and(U32.mul(hi, 2), 4294967294)
      }

def u64_inc.go(+lo: U32, +hi: U32, roll: Bool) -> U64.U64:
  match roll:
    case True{}:
      U64.U64{0, U32.add(hi, 1)}
    case False{}:
      U64.U64{U32.add(lo, 1), hi}

def u64_inc(+x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{lo, hi}:
      u64_inc.go(lo, hi, U32.is_eq(lo, 4294967295))

def offset_of(+n: Node) -> U64.U64:
  match n:
    case NodeHash{offset, marked, hash}:
      offset
    case NodeDup{offset}:
      offset

def hash_of(+n: Node) -> +List<U32>:
  match n:
    case NodeHash{offset, marked, hash}:
      hash
    case NodeDup{offset}:
      []

def is_dup(+n: Node) -> Bool:
  match n:
    case NodeDup{offset}:
      True{}
    case NodeHash{offset, marked, hash}:
      False{}

def is_hash(+n: Node) -> Bool:
  match n:
    case NodeHash{offset, marked, hash}:
      True{}
    case NodeDup{offset}:
      False{}

def hash_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          acc
        case h <> t:
          False{}
    case h <> t:
      match ys:
        case Nil{}:
          False{}
        case h2 <> t2:
          hash_eq(t, t2, acc && U32.is_eq(h, h2))

def hash_pair(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  Hash.hash256(List.append(&2, U32, a, b))

# --------------------------------------------------------------------------
# find / insert on the sparse per-level map (list of nodes; tiny levels)
# --------------------------------------------------------------------------

def find_node.first(+nodes: +List<Node>, +offset: U64.U64) -> Cmp:
  match nodes:
    case Nil{}:
      EQ{}
    case n <> rest:
      U64.cmp_u64(offset_of(n), offset)

def find_node.go(+nodes: +List<Node>, +offset: U64.U64, code: Cmp) -> Maybe<Node>:
  match nodes:
    case Nil{}:
      None{}
    case Con{n, rest}:
      match rest:
        case Nil{}:
          match code:
            case EQ{}:
              Some{n}
            case _:
              None{}
        case h2 <> t2:
          match code:
            case EQ{}:
              Some{n}
            case _:
              find_node.go(rest, offset, U64.cmp_u64(offset_of(h2), offset))

def find_node(+nodes: +List<Node>, +offset: U64.U64) -> Maybe<Node>:
  find_node.go(nodes, offset, find_node.first(nodes, offset))

def offsets_eq(+a: Node, +b: Node) -> Bool:
  u64_eq(offset_of(a), offset_of(b))

# insert with plain dedup (any same-offset pair is an error)
def node_insert.found(+nodes: +List<Node>, +node: Node) -> Maybe<Node>:
  find_node(nodes, offset_of(node))

def node_insert.go(+nodes: +List<Node>, +node: Node, found: Maybe<Node>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match found:
    case None{}:
      Done{node <> nodes}
    case Some{old}:
      Fail{DuplicateOffset{}}

def node_insert(+nodes: +List<Node>, +node: Node) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  node_insert.go(nodes, node, node_insert.found(nodes, node))

# merge one computed node into a given map: prefer hash; hash-vs-hash must match
def merge_one.same_head(+rest: +List<Node>, +cnode: Node) -> Bool:
  match rest:
    case Nil{}:
      False{}
    case h <> t:
      offsets_eq(h, cnode)

def merge_one.rest(m: Result<&2, &2, BumpValidateError, +List<Node>>, +old: Node) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match m:
    case Done{out}:
      Done{old <> out}
    case Fail{e}:
      Fail{e}

def replace_at.go(+rest: +List<Node>, +found: Node, +cnode: Node, same: Bool, +h: Node, +acc: +List<Node>) -> +List<Node>:
  match rest:
    case Nil{}:
      match same:
        case True{}:
          List.append(&2, Node, List.reverse(&2, Node, acc), cnode <> Nil{})
        case False{}:
          List.reverse(&2, Node, h <> acc)
    case Con{h2, t2}:
      match same:
        case True{}:
          List.append(&2, Node, List.reverse(&2, Node, acc), cnode <> Con{h2, t2})
        case False{}:
          replace_at.go(t2, found, cnode, offsets_eq(h2, found), h2, h <> acc)

def replace_at(+map: +List<Node>, +found: Node, +cnode: Node) -> +List<Node>:
  match map:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      replace_at.go(t, found, cnode, offsets_eq(h, found), h, Nil{})

def merge_one.same.go(old_hash: Bool, cnode_hash: Bool, hashes_match: Bool, +old: Node, +cnode: Node, +map: +List<Node>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match old_hash:
    case True{}:
      match cnode_hash:
        case True{}:
          match hashes_match:
            case True{}:
              Done{replace_at(map, old, cnode)}
            case False{}:
              Fail{ConflictingHash{}}
        case False{}:
          Done{map}
    case False{}:
      match cnode_hash:
        case True{}:
          Done{replace_at(map, old, cnode)}
        case False{}:
          Done{map}

def merge_one.same(+old: Node, +cnode: Node, +map: +List<Node>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  merge_one.same.go(is_hash(old), is_hash(cnode), hash_eq(hash_of(old), hash_of(cnode), True{}), old, cnode, map)

def merge_one(+map: +List<Node>, +cnode: Node, same: Bool) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match map:
    case Nil{}:
      Done{[cnode]}
    case old <> rest:
      match same:
        case True{}:
          merge_one.same(old, cnode, map)
        case False{}:
          merge_one.rest(merge_one(rest, cnode, merge_one.same_head(rest, cnode)), old)

# --------------------------------------------------------------------------
# leaf ingestion
# --------------------------------------------------------------------------

type LeafLevel is Data:
  LeafLevel{nodes: +List<Node>, marked: +List<U64.U64>}

type LeafStep is Data:
  LeafDone{}
  LeafOk{node: Node, marked: +List<U64.U64>, nodes: +List<Node>, with_marked: Bool}
  LeafFail{error: BumpValidateError}

def leaf_to_node.dup(offset: U64.U64, valid: Bool) -> Result<&2, &2, BumpValidateError, Node>:
  match valid:
    case True{}:
      Done{NodeDup{offset}}
    case False{}:
      Fail{BadLeaf{}}

def leaf_to_node.hash(offset: U64.U64, flags: U32, hash: +List<U32>, valid: Bool) -> Result<&2, &2, BumpValidateError, Node>:
  match valid:
    case True{}:
      Done{NodeHash{offset, U32.is_eq(flags, 2), hash}}
    case False{}:
      Fail{BadLeaf{}}

def leaf_to_node.go(flag: U32, +leaf: BumpWire.Leaf) -> Result<&2, &2, BumpValidateError, Node>:
  match flag:
    case 1:
      match leaf:
        case BumpWire.Leaf{+offset, _, hash}:
          match offset hash:
            case U64.U64{lo, _} Nil{}:
              leaf_to_node.dup(offset, U32.is_eq(U32.and(lo, 1), 1))
            case _ _:
              Fail{BadLeaf{}}
    case _:
      match leaf:
        case BumpWire.Leaf{offset, +flags, +hash}:
          leaf_to_node.hash(offset, flags, hash,
            (U32.is_eq(flags, 0) || U32.is_eq(flags, 2)) && Validated.exactly_32(hash) && Validated.bytes_ok(hash))

def leaf_to_node(+leaf: BumpWire.Leaf) -> Result<&2, &2, BumpValidateError, Node>:
  match leaf:
    case BumpWire.Leaf{offset, flags, hash}:
      leaf_to_node.go(flags, leaf)

def is_hash_marked(+n: Node) -> Bool:
  match n:
    case NodeDup{offset}:
      False{}
    case NodeHash{offset, marked, hash}:
      marked

def leaf_level.mark.push(push: Bool, +n: Node, +marked: +List<U64.U64>) -> +List<U64.U64>:
  match push:
    case True{}:
      match n:
        case NodeHash{offset, imarked, hash}:
          offset <> marked
        case NodeDup{offset}:
          marked
    case False{}:
      marked

def leaf_level.mark(+n: Node, with_marked: Bool, +marked: +List<U64.U64>) -> +List<U64.U64>:
  match n:
    case NodeHash{offset, imarked, hash}:
      match with_marked:
        case True{}:
          leaf_level.mark.push(is_hash_marked(n), n, marked)
        case False{}:
          marked
    case NodeDup{offset}:
      marked

def leaf_step.insert.go(m: Result<&2, &2, BumpValidateError, +List<Node>>, +n: Node, +marked: +List<U64.U64>, with_marked: Bool) -> LeafStep:
  match m:
    case Fail{e}:
      LeafFail{e}
    case Done{n2}:
      match with_marked:
        case True{}:
          LeafOk{n, leaf_level.mark(n, True{}, marked), n2, True{}}
        case False{}:
          LeafOk{n, marked, n2, False{}}

def leaf_step.insert(+nodes: +List<Node>, +n: Node, +marked: +List<U64.U64>, with_marked: Bool) -> LeafStep:
  leaf_step.insert.go(node_insert(nodes, n), n, marked, with_marked)

def leaf_step.go(m: Result<&2, &2, BumpValidateError, Node>, +marked: +List<U64.U64>, +nodes: +List<Node>, with_marked: Bool) -> LeafStep:
  match m:
    case Fail{e}:
      LeafFail{e}
    case Done{n}:
      leaf_step.insert(nodes, n, marked, with_marked)

def leaf_step(+xs: +List<BumpWire.Leaf>, +marked: +List<U64.U64>, +nodes: +List<Node>, with_marked: Bool) -> LeafStep:
  match xs:
    case Nil{}:
      LeafDone{}
    case Con{leaf, t}:
      leaf_step.go(leaf_to_node(leaf), marked, nodes, with_marked)

def leaf_level.go(+xs: +List<BumpWire.Leaf>, +nodes: +List<Node>, +marked: +List<U64.U64>, +step: LeafStep) -> Result<&2, &2, BumpValidateError, LeafLevel>:
  match xs:
    case Nil{}:
      match step:
        case LeafFail{e}:
          Fail{e}
        case LeafDone{}:
          Done{LeafLevel{List.reverse(&2, Node, nodes), List.reverse(&2, U64.U64, marked)}}
        case LeafOk{node, mk, nd, wmk}:
          Done{LeafLevel{List.reverse(&2, Node, nd), List.reverse(&2, U64.U64, mk)}}
    case Con{leaf, t}:
      match step:
        case LeafFail{e}:
          Fail{e}
        case LeafDone{}:
          Fail{DuplicateOffset{}}
        case LeafOk{node, mk, nd, wmk}:
          leaf_level.go(t, nd, mk, leaf_step(xs, mk, nd, wmk))

def leaf_level(+xs: +List<BumpWire.Leaf>, with_marked: Bool) -> Result<&2, &2, BumpValidateError, LeafLevel>:
  match xs:
    case Nil{}:
      Done{LeafLevel{Nil{}, Nil{}}}
    case Con{leaf, t}:
      leaf_level.go(t, Nil{}, Nil{}, leaf_step(xs, Nil{}, Nil{}, with_marked))

# --------------------------------------------------------------------------
# pair reduction (candidate parents derived from the slots present at h)
# --------------------------------------------------------------------------

type PairChoice is Data:
  PairPair{a: +List<U32>, b: +List<U32>}
  PairDupA{a: +List<U32>}     # left hash, right marker
  PairDupB{b: +List<U32>}     # left marker, right hash
  PairNoMaterial{}           # two markers (or none)
  PairMissing{}              # a required partner is absent

def pair_case.inner.go(l_dup: Bool, r_dup: Bool, l_hash: Bool, r_hash: Bool, ln: Node, rn: Node) -> PairChoice:
  match l_dup:
    case True{}:
      match r_dup:
        case True{}:
          PairNoMaterial{}
        case False{}:
          PairDupB{hash_of(rn)}
    case False{}:
      match r_dup:
        case True{}:
          PairDupA{hash_of(ln)}
        case False{}:
          match l_hash:
            case True{}:
              PairPair{hash_of(ln), hash_of(rn)}
            case False{}:
              PairMissing{}

def pair_case.inner(+ln: Node, +rn: Node) -> PairChoice:
  pair_case.inner.go(is_dup(ln), is_dup(rn), is_hash(ln), is_hash(rn), ln, rn)

def pair_case(L: Maybe<Node>, R: Maybe<Node>) -> PairChoice:
  match L:
    case None{}:
      match R:
        case None{}:
          PairNoMaterial{}
        case Some{rn}:
          PairMissing{}
    case Some{ln}:
      match R:
        case None{}:
          PairMissing{}
        case Some{rn}:
          pair_case.inner(ln, rn)

def hash_dup(+x: +List<U32>) -> +List<U32>:
  Hash.hash256(List.append(&2, U32, x, x))

type CandPair is Data:
  CandEnd{}
  CandSkip{rest: +List<U64.U64>}
  CandItem{rest: +List<U64.U64>, node: Node}
  CandAbort{error: BumpValidateError}

def pair_of.go.go(l_dup: Bool, r_dup: Bool, l_hash: Bool, +k: U64.U64, +rest: +List<U64.U64>, +ln: Node, +rn: Node) -> CandPair:
  match l_dup:
    case True{}:
      CandAbort{BadLeaf{}}
    case False{}:
      match r_dup:
        case True{}:
          CandItem{rest, NodeHash{k, False{}, hash_dup(hash_of(ln))}}
        case False{}:
          match l_hash:
            case True{}:
              CandItem{rest, NodeHash{k, False{}, hash_pair(hash_of(ln), hash_of(rn))}}
            case False{}:
              CandAbort{MissingHash{}}

def pair_of.go(+rest: +List<U64.U64>, +k: U64.U64, +ln: Node, +rn: Node) -> CandPair:
  pair_of.go.go(is_dup(ln), is_dup(rn), is_hash(ln), k, rest, ln, rn)

def pair_of.one(+rest: +List<U64.U64>, +k: U64.U64, L: Maybe<Node>, R: Maybe<Node>) -> CandPair:
  match L:
    case None{}:
      match R:
        case None{}:
          CandSkip{rest}
        case Some{rn}:
          CandAbort{MissingSibling{}}
    case Some{ln}:
      match R:
        case None{}:
          CandAbort{MissingSibling{}}
        case Some{rn}:
          pair_of.go(rest, k, ln, rn)

def pair_of(+nodes: +List<Node>, +cand: +List<U64.U64>) -> CandPair:
  match cand:
    case Nil{}:
      CandEnd{}
    case Con{k, rest}:
      pair_of.one(rest, k, find_node(nodes, shl1(k)), find_node(nodes, u64_inc(shl1(k))))

def reduce_candidates.go(fuel: Nat, +cand: +List<U64.U64>, +nodes: +List<Node>, +out: +List<Node>, +item: CandPair) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match fuel:
    case 0n:
      Fail{MissingSibling{}}
    case 1n+q:
      match item:
        case CandEnd{}:
          Done{List.reverse(&2, Node, out)}
        case CandAbort{e}:
          Fail{e}
        case CandSkip{next}:
          reduce_candidates.go(q, next, nodes, out, pair_of(nodes, next))
        case CandItem{next, node}:
          reduce_candidates.go(q, next, nodes, node <> out, pair_of(nodes, next))

def reduce_candidates(+cand: +List<U64.U64>, +nodes: +List<Node>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  reduce_candidates.go((List.length(&2, U64.U64, cand) + 1n : Nat), cand, nodes, Nil{}, pair_of(nodes, cand))

def find_in_list.go(+t: +List<U64.U64>, same: Bool, +k: U64.U64) -> Bool:
  match t:
    case Nil{}:
      same
    case Con{h2, t2}:
      match same:
        case True{}:
          True{}
        case False{}:
          find_in_list.go(t2, u64_eq(h2, k), k)

def find_in_list(+xs: +List<U64.U64>, +k: U64.U64) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{h, t}:
      find_in_list.go(t, u64_eq(h, k), k)

def collect_candidates.acc_of(+acc: +List<U64.U64>, +k: U64.U64, found: Bool) -> +List<U64.U64>:
  match found:
    case True{}:
      acc
    case False{}:
      k <> acc

def collect_candidates.go(+xs: +List<Node>, +acc: +List<U64.U64>) -> +List<U64.U64>:
  match xs:
    case Nil{}:
      acc
    case n <> t:
      collect_candidates.go(t, collect_candidates.acc_of(acc, shr1(offset_of(n)), find_in_list(acc, shr1(offset_of(n)))))

def collect_candidates(+nodes: +List<Node>) -> +List<U64.U64>:
  collect_candidates.go(nodes, Nil{})


type MergeStep is Data:
  MergeStep{map: +List<Node>, ok: Bool}

def merge_step.go(m: Result<&2, &2, BumpValidateError, +List<Node>>) -> MergeStep:
  match m:
    case Fail{e}:
      MergeStep{Nil{}, False{}}
    case Done{map2}:
      MergeStep{map2, True{}}

def merge_step(+given: +List<Node>, +c: Node) -> MergeStep:
  merge_step.go(merge_one(given, c, merge_one.same_head(given, c)))

def merge_computed.go(+rest: +List<Node>, +step: MergeStep, +given: +List<Node>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match rest:
    case Nil{}:
      match step:
        case MergeStep{map2, ok}:
          match ok:
            case True{}:
              Done{map2}
            case False{}:
              Fail{ConflictingHash{}}
    case h <> t:
      match step:
        case MergeStep{map2, ok}:
          match ok:
            case False{}:
              Fail{ConflictingHash{}}
            case True{}:
              merge_computed.go(t, merge_step(map2, h), map2)

def merge_computed(+given: +List<Node>, +computed: +List<Node>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match computed:
    case Nil{}:
      Done{given}
    case c <> rest:
      merge_computed.go(rest, merge_step(given, c), given)

def reduce_level.go(+current: +List<Node>, +given_next: +List<Node>, m: Result<&2, &2, BumpValidateError, +List<Node>>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{computed}:
      merge_computed(given_next, computed)

def reduce_level(+current: +List<Node>, +given_next: +List<Node>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  reduce_level.go(current, given_next, reduce_candidates(collect_candidates(current), current))

def u64_list_is_nil(+xs: +List<U64.U64>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _ <> _:
      False{}

# --------------------------------------------------------------------------
# marked-chain walk and ValidateOk
# --------------------------------------------------------------------------

def shr_repeated(n: Nat, +x: U64.U64) -> U64.U64:
  match n:
    case 0n:
      x
    case 1n+p:
      shr_repeated(p, shr1(x))

def marked_all_present.go(+rest: +List<U64.U64>, +current: +List<Node>, +h: Nat, found: Maybe<Node>) -> Result<&2, &2, BumpValidateError, Bool>:
  match rest found:
    case Nil{} Some{NodeHash{_, _, _}}:
      Done{True{}}
    case Con{m, tail} Some{NodeHash{_, _, _}}:
      marked_all_present.go(tail, current, h, find_node(current, shr_repeated(h, m)))
    case _ _:
      Fail{MissingSibling{}}

def marked_all_present(+marked: +List<U64.U64>, +current: +List<Node>, +h: Nat) -> Result<&2, &2, BumpValidateError, Bool>:
  match marked:
    case Nil{}:
      Done{True{}}
    case Con{m, rest}:
      marked_all_present.go(rest, current, h, find_node(current, shr_repeated(h, m)))

type LevelCheck is Data:
  LevelCheckFail{error: BumpValidateError}
  LevelCheckOk{}

def reduce_tree.check_out(m: Result<&2, &2, BumpValidateError, Bool>) -> LevelCheck:
  match m:
    case Fail{e}:
      LevelCheckFail{e}
    case Done{_}:
      LevelCheckOk{}

def reduce_tree.marked_check_out(fold: Result<&2, &2, BumpValidateError, +List<Node>>, +marked: +List<U64.U64>, h2: Nat) -> LevelCheck:
  match fold:
    case Fail{e}:
      LevelCheckFail{e}
    case Done{map2}:
      reduce_tree.check_out(marked_all_present(marked, map2, h2))

def reduce_tree.level_fold(+cur_map: +List<Node>, m: Result<&2, &2, BumpValidateError, LeafLevel>) -> Result<&2, &2, BumpValidateError, +List<Node>>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{ll}:
      match ll:
        case LeafLevel{nodes, marked}:
          reduce_level(cur_map, nodes)

type ValidateOk is Data:
  ValidateOk{block_height: U64.U64, tree_height: U32, root: +List<U32>}

def reduce_tree.slot0(current: +List<Node>, block_height: U64.U64, tree_height: U32) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match current:
    case NodeHash{U64.U64{0, 0}, _, hash} <> Nil{}:
      Done{ValidateOk{block_height, tree_height, hash}}
    case _:
      Fail{BadOffset{}}

def reduce_tree.go(fuel: Nat, +current: Result<&2, &2, BumpValidateError, +List<Node>>, done: Bool, check: LevelCheck, +levels: +List<+List<BumpWire.Leaf>>, h: Nat, +th: Nat, +block_height: U64.U64, +tree_height: U32, +marked: +List<U64.U64>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match fuel:
    case 0n:
      Fail{MissingSibling{}}
    case 1n+q:
      match current:
        case Fail{e}:
          Fail{e}
        case Done{cur_map}:
          match done:
            case True{}:
              match check:
                case LevelCheckFail{e}:
                  Fail{e}
                case LevelCheckOk{}:
                  reduce_tree.slot0(cur_map, block_height, tree_height)
            case False{}:
              match check:
                case LevelCheckFail{e}:
                  Fail{e}
                case LevelCheckOk{}:
                  match levels:
                    case Nil{}:
                      +h2 = (h + 1n : Nat)
                      +fold = reduce_level(cur_map, Nil{})
                      reduce_tree.go(q, fold, Nat.is_eq(h2, th), reduce_tree.marked_check_out(fold, marked, h2), Nil{}, h2, th, block_height, tree_height, marked)
                    case Con{head, tail}:
                      +h2 = (h + 1n : Nat)
                      +fold = reduce_tree.level_fold(cur_map, leaf_level(head, False{}))
                      reduce_tree.go(q, fold, Nat.is_eq(h2, th), reduce_tree.marked_check_out(fold, marked, h2), tail, h2, th, block_height, tree_height, marked)

def reduce_tree.start(+rest: +List<+List<BumpWire.Leaf>>, +th: Nat, +block_height: U64.U64, +tree_height: U32, +nodes: +List<Node>, +marked: +List<U64.U64>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  reduce_tree.go((th + 1n : Nat), Done{nodes}, Nat.is_eq(0n, th), reduce_tree.check_out(marked_all_present(marked, nodes, 0n)), rest, 0n, th, block_height, tree_height, marked)

def hash_of_node0.go(is_zero: Bool, marked: Bool, +hash: +List<U32>) -> Maybe<+List<U32>>:
  match is_zero:
    case True{}:
      match marked:
        case True{}:
          Some{hash}
        case False{}:
          None{}
    case False{}:
      None{}

def hash_of_node0(+nodes: +List<Node>) -> Maybe<+List<U32>>:
  match nodes:
    case Nil{}:
      None{}
    case NodeHash{offset, marked, hash} <> rest:
      hash_of_node0.go(u64_eq(offset, U64.U64{0, 0}), marked, hash)
    case NodeDup{offset} <> rest:
      None{}

def validate_bump.oneleaf.go(+block_height: U64.U64, +tree_height: U32, +marked: +List<U64.U64>, m: Maybe<+List<U32>>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match marked:
    case Nil{}:
      Fail{NoMarkedTxid{}}
    case _ <> _:
      match m:
        case Some{hash}:
          Done{ValidateOk{block_height, tree_height, hash}}
        case None{}:
          Fail{NoMarkedTxid{}}

def validate_bump.oneleaf(+block_height: U64.U64, +tree_height: U32, +nodes: +List<Node>, +marked: +List<U64.U64>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  validate_bump.oneleaf.go(block_height, tree_height, marked, hash_of_node0(nodes))

def validate_bump.onel.go(+rest: +List<+List<BumpWire.Leaf>>, +th: Nat, +block_height: U64.U64, +tree_height: U32, +nodes: +List<Node>, +marked: +List<U64.U64>, zero: Bool, one: Bool, single: Bool) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match zero:
    case True{}:
      Fail{NoMarkedTxid{}}
    case False{}:
      match one:
        case True{}:
          match single:
            case True{}:
              validate_bump.oneleaf(block_height, tree_height, nodes, marked)
            case False{}:
              reduce_tree.start(rest, th, block_height, tree_height, nodes, marked)
        case False{}:
          reduce_tree.start(rest, th, block_height, tree_height, nodes, marked)

def validate_bump.onel(+rest: +List<+List<BumpWire.Leaf>>, +th: Nat, +block_height: U64.U64, +tree_height: U32, +nodes: +List<Node>, +marked: +List<U64.U64>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  validate_bump.onel.go(rest, th, block_height, tree_height, nodes, marked, u64_list_is_nil(marked), Nat.is_eq(th, 1n), Nat.is_eq(List.length(&2, Node, nodes), 1n))

def validate_bump.fold0(+rest: +List<+List<BumpWire.Leaf>>, +th: Nat, +block_height: U64.U64, +tree_height: U32, +nodes: +List<Node>, +marked: +List<U64.U64>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  reduce_tree.start(rest, th, block_height, tree_height, nodes, marked)

def validate_bump.seed_of(+rest: +List<+List<BumpWire.Leaf>>, +th: Nat, +block_height: U64.U64, +tree_height: U32, m: Result<&2, &2, BumpValidateError, LeafLevel>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{ll}:
      match ll:
        case LeafLevel{nodes, marked}:
          validate_bump.onel(rest, th, block_height, tree_height, nodes, marked)

def validate_bump.seed(+levels: +List<+List<BumpWire.Leaf>>, +tree_height: U32, +block_height: U64.U64) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match levels:
    case Nil{}:
      Fail{MissingSibling{}}
    case Con{given0, rest}:
      validate_bump.seed_of(rest, U32.to_nat(tree_height), block_height, tree_height, leaf_level(given0, True{}))

# At level h, offsets have at most tree_height - h bits. Checking this
# by right shift also handles height 64 without constructing 2^64.
def offsets_fit(+width: Nat, xs: +List<BumpWire.Leaf>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case BumpWire.Leaf{offset, _, _} <> rest:
      u64_eq(shr_repeated(width, offset), U64.U64{0, 0}) && offsets_fit(width, rest)

def check_level_shape(+remaining: Nat, levels: +List<+List<BumpWire.Leaf>>, previous_fits: Bool) -> Result<&2, &2, BumpValidateError, Unit>:
  match remaining levels previous_fits:
    case _ _ False{}:
      Fail{BadOffset{}}
    case 0n Nil{} True{}:
      Done{Unit{}}
    case 1n+n Con{level, rest} True{}:
      check_level_shape(n, rest, offsets_fit(remaining, level))
    case _ _ _:
      Fail{BadShape{}}

def validate_bump.shape(levels: +List<+List<BumpWire.Leaf>>, tree_height: U32, block_height: U64.U64, shape: Result<&2, &2, BumpValidateError, Unit>) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match shape:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      validate_bump.seed(levels, tree_height, block_height)

def validate_bump.height(+levels: +List<+List<BumpWire.Leaf>>, +tree_height: U32, block_height: U64.U64, bounded: Bool) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match bounded:
    case False{}:
      Fail{BadShape{}}
    case True{}:
      validate_bump.shape(levels, tree_height, block_height, check_level_shape(U32.to_nat(tree_height), levels, True{}))

def validate_bump(b: BumpWire.Bump) -> Result<&2, &2, BumpValidateError, ValidateOk>:
  match b:
    case BumpWire.Bump{block_height, +tree_height, levels}:
      validate_bump.height(levels, tree_height, block_height, U32.is_lt(0, tree_height) && U32.is_le(tree_height, 64))
