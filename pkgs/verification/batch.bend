import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate
import ../merkle/spv.bend as Spv
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as TBytes
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/beef_validate.bend as Graph

# ==============================================================================
# Partitioned Batch Verification (bsv-plan-batch-verify)
#
# Batches independent BUMP root verifications, independent BEEF component
# verifications, and shared-ancestor BEEF child verifications over partitioned
# owned slices while sharing an immutable pre-validated chain / ancestor index
# once across the whole batch.
#
# Design invariants:
#   1. Shared immutable context is validated ONCE (`index_chain_view` and
#      `build_shared_beef_index`) — no header chain re-hashing and no
#      whole-graph ancestor clone per batch input.
#   2. Every parallel entrypoint has a matching sequential specification
#      (`*_seq` vs `*_par`). Partitioned tree evaluation uses Bend's natural
#      independent branch syntax (`a b = f(x) f(y)`) without GPU `!` pragmas.
#   3. Exact input and diagnostic ordering (0..N-1) is preserved identically
#      between sequential and partitioned execution; proven universally by
#      `verify_bumps_indexed_par_eq_seq`, `verify_beefs_indexed_par_eq_seq`,
#      and `verify_shared_children_par_eq_seq`.
#   4. Threshold gating (`min_partition_size`) routes small batches directly
#      to the sequential leaf path with zero split/append overhead.
# ==============================================================================

type BatchConfig is Data:
  BatchConfig{min_partition_size: Nat, strict_pow: Bool}

def default_batch_config() -> BatchConfig:
  BatchConfig{8n, True{}}

type IndexedChainContext is Data:
  IndexedChainContext{
    trusted: Bool,
    base_height: U64.U64,
    merkle_roots: +List<+List<U32>>
  }

type SharedBeefIndex is Data:
  SharedBeefIndex{
    chain: IndexedChainContext,
    shared_bumps: +List<BumpWire.Bump>,
    seen: +List<Graph.SeenEntry>,
    spent: +List<+List<U32>>,
    known: +List<+List<U32>>,
    n_records: Nat,
    n_anchored: Nat,
    n_agreement: Nat,
    any_unverified: Bool
  }

type ChildBeefComponent is Data:
  ChildBeefComponent{
    bumps: +List<BumpWire.Bump>,
    records: +List<BeefWire.BeefV2Record>
  }

type BatchSummary is Data:
  BatchSummary{
    total: Nat,
    ok_count: Nat,
    err_count: Nat
  }

# ==============================================================================
# Layer 1: Polymorphic Threshold-Gated Owned-Slice Partitioning
# ==============================================================================

type SplitPair<A: Data> is Data:
  SplitPair{left: +List<A>, right: +List<A>}

type WorkTree<A: Data> is Data:
  WorkLeaf{items: +List<A>}
  WorkSplit{left: WorkTree<A>, right: WorkTree<A>}

def nat_half(n: Nat) -> Nat:
  match n:
    case 0n:
      0n
    case 1n:
      0n
    case 1n+1n+p:
      (1n + nat_half(p) : Nat)

def nat_sub(a: Nat, b: Nat) -> Nat:
  match a b:
    case 0n _:
      0n
    case x 0n:
      x
    case 1n+pa 1n+pb:
      nat_sub(pa, pb)

def nat_double(n: Nat) -> Nat:
  match n:
    case 0n:
      0n
    case 1n+p:
      (1n + (1n + nat_double(p) : Nat) : Nat)

def split_at.cons(-A: Data, h: A, p: SplitPair<A>) -> SplitPair<A>:
  match p:
    case SplitPair{l, r}:
      SplitPair{Con{h, l}, r}

def split_at(-A: Data, n: Nat, xs: +List<A>) -> SplitPair<A>:
  match n:
    case 0n:
      SplitPair{Nil{}, xs}
    case 1n+p:
      match xs:
        case Nil{}:
          SplitPair{Nil{}, Nil{}}
        case Con{h, t}:
          split_at.cons(A, h, split_at(A, p, t))

def split_left(-A: Data, p: SplitPair<A>) -> +List<A>:
  match p:
    case SplitPair{l, _}:
      l

def split_right(-A: Data, p: SplitPair<A>) -> +List<A>:
  match p:
    case SplitPair{_, r}:
      r

def flatten_tree(-A: Data, tree: WorkTree<A>) -> +List<A>:
  match tree:
    case WorkLeaf{items}:
      items
    case WorkSplit{left, right}:
      List.append(&2, A, flatten_tree(A, left), flatten_tree(A, right))

def should_split(+min_chunk: Nat, +len: Nat) -> Bool:
  Nat.is_le(1n, min_chunk) && Nat.is_le(nat_double(min_chunk), len)

def nat_add_if(ok: Bool, rest: Nat) -> Nat:
  match ok:
    case True{}:
      (1n + rest : Nat)
    case False{}:
      0n

def partition_depth.step(fuel: Nat, +min_chunk: Nat, +len: Nat) -> Nat:
  match fuel:
    case 0n:
      0n
    case 1n+rem:
      nat_add_if(should_split(min_chunk, len), partition_depth.step(rem, min_chunk, nat_half(len)))

def partition_depth(+min_chunk: Nat, +len: Nat) -> Nat:
  partition_depth.step(16n, min_chunk, len)

def partition_list(-A: Data, depth: Nat, +len: Nat, +xs: +List<A>) -> WorkTree<A>:
  match depth:
    case 0n:
      WorkLeaf{xs}
    case 1n+ +rem:
      +half = nat_half(len)
      +sp = split_at(A, half, xs)
      WorkSplit{
        partition_list(A, rem, half, split_left(A, sp)),
        partition_list(A, rem, nat_sub(len, half), split_right(A, sp))
      }

# ==============================================================================
# Layer 2: Immutable Pre-Validated Chain Index (validates headers ONCE)
# ==============================================================================

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case Con{ha, ta} Con{hb, tb}:
      U32.is_eq(ha, hb) && bytes_eq(ta, tb)
    case _ _:
      False{}

def u64_eq(a: U64.U64, b: U64.U64) -> Bool:
  match a b:
    case U64.U64{la, ha} U64.U64{lb, hb}:
      U32.is_eq(la, lb) && U32.is_eq(ha, hb)

def header_root(h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, _, merkle_root, _, _, _}:
      merkle_root

def header_prev(h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, prev, _, _, _, _}:
      prev

def header_digest(+h: Spv.BlockHeader, strict_pow: Bool) -> Result<&2, &2, Spv.SpvError, +List<U32>>:
  match strict_pow:
    case True{}:
      Spv.pow_header_id(h)
    case False{}:
      Done{Spv.header_id(h)}

type ChainIndexAcc is Data:
  ChainIndexAcc{prev_id: +List<U32>, rev_roots: +List<+List<U32>>}

def index_chain.step_id(rd: Result<&2, &2, Spv.SpvError, +List<U32>>, +root: +List<U32>, rev_roots: +List<+List<U32>>) -> Result<&2, &2, Spv.SpvError, ChainIndexAcc>:
  match rd:
    case Fail{e}:
      Fail{e}
    case Done{id}:
      Done{ChainIndexAcc{id, Con{root, rev_roots}}}

def index_chain.step_link(linked: Bool, +h: Spv.BlockHeader, rev_roots: +List<+List<U32>>, strict_pow: Bool) -> Result<&2, &2, Spv.SpvError, ChainIndexAcc>:
  match linked:
    case False{}:
      Fail{Spv.BrokenLink{}}
    case True{}:
      index_chain.step_id(header_digest(h, strict_pow), header_root(h), rev_roots)

def index_chain.fold(headers: +List<Spv.BlockHeader>, acc: Result<&2, &2, Spv.SpvError, ChainIndexAcc>, +strict_pow: Bool) -> Result<&2, &2, Spv.SpvError, +List<+List<U32>>>:
  match headers:
    case Nil{}:
      match acc:
        case Fail{e}:
          Fail{e}
        case Done{ChainIndexAcc{_, rev_roots}}:
          Done{List.reverse(&2, +List<U32>, rev_roots)}
    case Con{+h, rest}:
      match acc:
        case Fail{e}:
          Fail{e}
        case Done{ChainIndexAcc{prev_id, rev_roots}}:
          index_chain.fold(rest, index_chain.step_link(bytes_eq(header_prev(h), prev_id), h, rev_roots, strict_pow), strict_pow)

def index_chain.finish(rf: Result<&2, &2, Spv.SpvError, +List<+List<U32>>>, trusted: Bool, base_height: U64.U64) -> Result<&2, &2, Spv.SpvError, IndexedChainContext>:
  match rf:
    case Fail{e}:
      Fail{e}
    case Done{roots}:
      Done{IndexedChainContext{trusted, base_height, roots}}

def index_chain.anchor_ok(ra: Result<&2, &2, Spv.SpvError, Bool>, +base_height: U64.U64, +first_id: +List<U32>, +first_root: +List<U32>, tail: +List<Spv.BlockHeader>, +strict_pow: Bool) -> Result<&2, &2, Spv.SpvError, IndexedChainContext>:
  match ra:
    case Fail{e}:
      Fail{e}
    case Done{trusted}:
      index_chain.finish(index_chain.fold(tail, Done{ChainIndexAcc{first_id, [first_root]}}, strict_pow), trusted, base_height)

def index_chain.check_anchor_bool(ok: Bool) -> Result<&2, &2, Spv.SpvError, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{Spv.AnchorMismatch{}}

def index_chain.check_anchor(anchor: Spv.AnchorOption, +base_height: U64.U64, +first_id: +List<U32>) -> Result<&2, &2, Spv.SpvError, Bool>:
  match anchor:
    case Spv.NoAnchor{}:
      Done{False{}}
    case Spv.Anchor{Spv.TrustedAnchor{ah, aid}}:
      index_chain.check_anchor_bool(u64_eq(ah, base_height) && bytes_eq(aid, first_id))

def index_chain.first_id(rd: Result<&2, &2, Spv.SpvError, +List<U32>>, anchor: Spv.AnchorOption, +base_height: U64.U64, +first_root: +List<U32>, tail: +List<Spv.BlockHeader>, +strict_pow: Bool) -> Result<&2, &2, Spv.SpvError, IndexedChainContext>:
  match rd:
    case Fail{e}:
      Fail{e}
    case Done{+first_id}:
      index_chain.anchor_ok(index_chain.check_anchor(anchor, base_height, first_id), base_height, first_id, first_root, tail, strict_pow)

def index_chain_view(+view: Spv.ChainView, +strict_pow: Bool) -> Result<&2, &2, Spv.SpvError, IndexedChainContext>:
  match view:
    case Spv.CanonicalChainView{_}:
      Fail{Spv.UnknownHeight{}}
    case Spv.ChainView{anchor, base_height, headers}:
      match headers:
        case Nil{}:
          Fail{Spv.UnknownHeight{}}
        case Con{+head, tail}:
          index_chain.first_id(header_digest(head, strict_pow), anchor, base_height, header_root(head), tail, strict_pow)

# Fast root lookup against the immutable pre-validated root table (zero header SHA-256d rehashing)
def pick_root(eq: Bool, hroot: +List<U32>, fallback: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match eq:
    case True{}:
      Some{hroot}
    case False{}:
      fallback

def lookup_root(roots: +List<+List<U32>>, +cur: U64.U64, +target: U64.U64) -> Maybe<&2, +List<U32>>:
  match roots:
    case Nil{}:
      None{}
    case Con{hroot, rest}:
      pick_root(u64_eq(cur, target), hroot, lookup_root(rest, Spv.u64_inc(cur), target))

def verify_bump_indexed.eq(eq: Bool, trusted: Bool, block_height: U64.U64) -> Result<&2, &2, Spv.SpvError, Spv.SpvStatus>:
  match eq:
    case False{}:
      Fail{Spv.RootMismatch{}}
    case True{}:
      match trusted:
        case True{}:
          Done{Spv.VerifiedHeaderChain{block_height}}
        case False{}:
          Done{Spv.UntrustedAnchor{}}

def verify_bump_indexed.found(mr: Maybe<&2, +List<U32>>, +bump_root: +List<U32>, trusted: Bool, block_height: U64.U64) -> Result<&2, &2, Spv.SpvError, Spv.SpvStatus>:
  match mr:
    case None{}:
      Fail{Spv.UnknownHeight{}}
    case Some{hroot}:
      verify_bump_indexed.eq(bytes_eq(hroot, bump_root), trusted, block_height)

def verify_bump_indexed.bump(rb: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +ctx: IndexedChainContext) -> Result<&2, &2, Spv.SpvError, Spv.SpvStatus>:
  match rb:
    case Fail{e}:
      Fail{Spv.Bump{e}}
    case Done{BumpValidate.ValidateOk{+block_height, _, bump_root}}:
      match ctx:
        case IndexedChainContext{trusted, base_height, roots}:
          verify_bump_indexed.found(lookup_root(roots, base_height, block_height), bump_root, trusted, block_height)

def verify_bump_indexed(+ctx: IndexedChainContext, +bump: BumpWire.Bump) -> Result<&2, &2, Spv.SpvError, Spv.SpvStatus>:
  verify_bump_indexed.bump(BumpValidate.validate_bump(bump), ctx)

# ==============================================================================
# Layer 3: Indexed BEEF Component Verification & Shared-Ancestor BEEF Index
# ==============================================================================

def indexed_bump.status(rs: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, n_anchored: Nat, any_unverified: Bool) -> Graph.BumpOutcome:
  match rs:
    case Fail{e}:
      Graph.BumpFail{Graph.Spv{e}}
    case Done{Spv.VerifiedHeaderChain{_}}:
      Graph.BumpOk{(n_anchored + 1n : Nat), any_unverified}
    case Done{Spv.UntrustedAnchor{}}:
      Graph.BumpOk{(n_anchored + 1n : Nat), True{}}

def indexed_bump.has(has: Bool, +bump: BumpWire.Bump, +ctx: IndexedChainContext, n_anchored: Nat, any_unverified: Bool) -> Graph.BumpOutcome:
  match has:
    case False{}:
      Graph.BumpFail{Graph.BumpMissingTxid{}}
    case True{}:
      indexed_bump.status(verify_bump_indexed(ctx, bump), n_anchored, any_unverified)

def indexed_bump.find(mb: Maybe<BumpWire.Bump>, +txid: +List<U32>, +ctx: IndexedChainContext, n_anchored: Nat, any_unverified: Bool) -> Graph.BumpOutcome:
  match mb:
    case None{}:
      Graph.BumpFail{Graph.BumpIndex{}}
    case Some{+bump}:
      indexed_bump.has(Graph.bump_has_txid(bump, txid), bump, ctx, n_anchored, any_unverified)

def indexed_bump_check(bump_index: BeefWire.BumpIndex, +txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +ctx: IndexedChainContext, n_anchored: Nat, any_unverified: Bool) -> Graph.BumpOutcome:
  match bump_index:
    case BeefWire.NoBump{}:
      Graph.BumpOk{n_anchored, any_unverified}
    case BeefWire.BumpAt{index}:
      indexed_bump.find(Graph.bumps_at(bumps, index), txid, ctx, n_anchored, any_unverified)

def indexed_raw.checked(dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +bump_index: BeefWire.BumpIndex,
    +seen: +List<Graph.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +ctx: IndexedChainContext,
    +known: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool) -> Graph.GraphStep:
  match dupe:
    case True{}:
      Graph.GraphStepFail{Graph.DuplicateTxid{}}
    case False{}:
      match tx:
        case TBytes.TransactionBytes{_, inputs, outputs, _}:
          Graph.graph_raw.inputs(
            txid, inputs, seen, spent, known, n_records, n_agreement,
            List.length(&2, TBytes.TxOutBytes, outputs), bump_index,
            indexed_bump_check(bump_index, txid, bumps, ctx, n_anchored, any_unverified))

def indexed_raw.id(shape: Bool, +tx: TBytes.TransactionBytes, +bump_index: BeefWire.BumpIndex,
    +seen: +List<Graph.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +ctx: IndexedChainContext,
    +known: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool) -> Graph.GraphStep:
  match shape:
    case False{}:
      Graph.GraphStepFail{Graph.BadTransaction{}}
    case True{}:
      +txid = Hash.hash256(TBytes.serialize(tx))
      indexed_raw.checked(Graph.seen_contains(seen, txid), tx, txid, bump_index, seen, spent, bumps, ctx, known, n_records, n_anchored, n_agreement, any_unverified)

def indexed_step_of(+rec: BeefWire.BeefV2Record, +seen: +List<Graph.SeenEntry>, +spent: +List<+List<U32>>,
    +bumps: +List<BumpWire.Bump>, +ctx: IndexedChainContext, +known: +List<+List<U32>>, +omitted: +List<+List<U32>>,
    n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool) -> Graph.GraphStep:
  match rec:
    case BeefWire.RawBeefV2{tx, bump_index}:
      indexed_raw.id(TBytes.valid_transaction(tx), tx, bump_index, seen, spent, bumps, ctx, omitted, n_records, n_anchored, n_agreement, any_unverified)
    case BeefWire.TxidOnlyV2{txid}:
      Graph.graph_txid_only(txid, seen, spent, known, n_records, n_anchored, n_agreement, any_unverified)

def indexed_fold(rest: +List<BeefWire.BeefV2Record>, step: Graph.GraphStep, +bumps: +List<BumpWire.Bump>,
    +ctx: IndexedChainContext, +known: +List<+List<U32>>, +omitted: +List<+List<U32>>) -> Graph.GraphStep:
  match rest:
    case Nil{}:
      step
    case Con{h, t}:
      match step:
        case Graph.GraphStepFail{e}:
          Graph.GraphStepFail{e}
        case Graph.GraphStepOk{seen, spent, n_records, n_anchored, n_agreement, any_unverified}:
          indexed_fold(t, indexed_step_of(h, seen, spent, bumps, ctx, known, omitted, n_records, n_anchored, n_agreement, any_unverified), bumps, ctx, known, omitted)

def step_to_graph_result(step: Graph.GraphStep) -> Result<&2, &2, Graph.GraphError, Graph.GraphOk>:
  match step:
    case Graph.GraphStepFail{e}:
      Fail{e}
    case Graph.GraphStepOk{_, _, n_records, n_anchored, n_agreement, any_unverified}:
      Done{Graph.mk_graph_ok(n_records, n_anchored, n_agreement, any_unverified)}

# Verify one BEEF V2 component against an already-validated IndexedChainContext
def verify_beef_indexed(+ctx: IndexedChainContext, +known: +List<+List<U32>>, +beef: BeefWire.BeefV2) -> Result<&2, &2, Graph.GraphError, Graph.GraphOk>:
  match beef:
    case BeefWire.BeefV2{bumps, +txs}:
      match txs:
        case Nil{}:
          Done{Graph.GraphOk{0n, 0n, 0n, Graph.GraphStructural{}}}
        case Con{h, t}:
          +omitted = Graph.omitted_known(txs, known)
          step_to_graph_result(indexed_fold(t, indexed_step_of(h, Nil{}, Nil{}, bumps, ctx, known, omitted, 0n, 0n, 0n, False{}), bumps, ctx, known, omitted))

# Build a SharedBeefIndex by validating the shared ancestor graph ONCE
def build_shared_beef_index.finish(step: Graph.GraphStep, +ctx: IndexedChainContext, +bumps: +List<BumpWire.Bump>, +known: +List<+List<U32>>) -> Result<&2, &2, Graph.GraphError, SharedBeefIndex>:
  match step:
    case Graph.GraphStepFail{e}:
      Fail{e}
    case Graph.GraphStepOk{seen, spent, n_records, n_anchored, n_agreement, any_unverified}:
      Done{SharedBeefIndex{ctx, bumps, seen, spent, known, n_records, n_anchored, n_agreement, any_unverified}}

def build_shared_beef_index(+ctx: IndexedChainContext, +known: +List<+List<U32>>, +shared_ancestors: BeefWire.BeefV2) -> Result<&2, &2, Graph.GraphError, SharedBeefIndex>:
  match shared_ancestors:
    case BeefWire.BeefV2{+bumps, +txs}:
      match txs:
        case Nil{}:
          Done{SharedBeefIndex{ctx, bumps, Nil{}, Nil{}, known, 0n, 0n, 0n, False{}}}
        case Con{h, t}:
          +omitted = Graph.omitted_known(txs, known)
          build_shared_beef_index.finish(
            indexed_fold(t, indexed_step_of(h, Nil{}, Nil{}, bumps, ctx, known, omitted, 0n, 0n, 0n, False{}), bumps, ctx, known, omitted),
            ctx, bumps, known)

# Verify ONLY a child component's delta records against the immutable SharedBeefIndex
# (zero ancestor re-verification and zero whole-graph ancestor cloning per child).
def verify_child_against_shared(+idx: SharedBeefIndex, +child: ChildBeefComponent) -> Result<&2, &2, Graph.GraphError, Graph.GraphOk>:
  match idx child:
    case SharedBeefIndex{ctx, _, seen, spent, +known, n_records, n_anchored, n_agreement, any_unverified} ChildBeefComponent{child_bumps, +child_recs}:
      +omitted = Graph.omitted_known(child_recs, known)
      step_to_graph_result(
        indexed_fold(
          child_recs,
          Graph.GraphStepOk{seen, spent, n_records, n_anchored, n_agreement, any_unverified},
          child_bumps, ctx, known, omitted))

# ==============================================================================
# Layer 4: Public Batch Verification APIs (Sequential Spec & Partitioned Par)
# ==============================================================================

# --- BUMP batches ---

def verify_bumps_indexed_seq(+ctx: IndexedChainContext, bumps: +List<BumpWire.Bump>) -> +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>:
  match bumps:
    case Nil{}:
      Nil{}
    case Con{b, rest}:
      Con{verify_bump_indexed(ctx, b), verify_bumps_indexed_seq(ctx, rest)}

def eval_bumps_tree_par(+ctx: IndexedChainContext, tree: WorkTree<BumpWire.Bump>) -> +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>:
  match tree:
    case WorkLeaf{items}:
      verify_bumps_indexed_seq(ctx, items)
    case WorkSplit{left, right}:
      a b = eval_bumps_tree_par(ctx, left) eval_bumps_tree_par(ctx, right)
      List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, a, b)

def verify_bumps_indexed_par(+min_chunk: Nat, +ctx: IndexedChainContext, +bumps: +List<BumpWire.Bump>) -> +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>:
  +len = List.length(&2, BumpWire.Bump, bumps)
  eval_bumps_tree_par(ctx, partition_list(BumpWire.Bump, partition_depth(min_chunk, len), len, bumps))

def verify_bumps_batch_seq.go(rc: Result<&2, &2, Spv.SpvError, IndexedChainContext>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{ctx}:
      Done{verify_bumps_indexed_seq(ctx, bumps)}

def verify_bumps_batch_seq(+cfg: BatchConfig, +view: Spv.ChainView, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>:
  match cfg:
    case BatchConfig{_, strict_pow}:
      verify_bumps_batch_seq.go(index_chain_view(view, strict_pow), bumps)

def verify_bumps_batch_par.go(rc: Result<&2, &2, Spv.SpvError, IndexedChainContext>, +min_chunk: Nat, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{ctx}:
      Done{verify_bumps_indexed_par(min_chunk, ctx, bumps)}

def verify_bumps_batch_par(+cfg: BatchConfig, +view: Spv.ChainView, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>:
  match cfg:
    case BatchConfig{min_chunk, strict_pow}:
      verify_bumps_batch_par.go(index_chain_view(view, strict_pow), min_chunk, bumps)

# --- Independent BEEF component batches ---

def verify_beefs_indexed_seq(+ctx: IndexedChainContext, +known: +List<+List<U32>>, beefs: +List<BeefWire.BeefV2>) -> +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>:
  match beefs:
    case Nil{}:
      Nil{}
    case Con{b, rest}:
      Con{verify_beef_indexed(ctx, known, b), verify_beefs_indexed_seq(ctx, known, rest)}

def eval_beefs_tree_par(+ctx: IndexedChainContext, +known: +List<+List<U32>>, tree: WorkTree<BeefWire.BeefV2>) -> +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>:
  match tree:
    case WorkLeaf{items}:
      verify_beefs_indexed_seq(ctx, known, items)
    case WorkSplit{left, right}:
      a b = eval_beefs_tree_par(ctx, known, left) eval_beefs_tree_par(ctx, known, right)
      List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, a, b)

def verify_beefs_indexed_par(+min_chunk: Nat, +ctx: IndexedChainContext, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>:
  +len = List.length(&2, BeefWire.BeefV2, beefs)
  eval_beefs_tree_par(ctx, known, partition_list(BeefWire.BeefV2, partition_depth(min_chunk, len), len, beefs))

def verify_beefs_batch_seq.go(rc: Result<&2, &2, Spv.SpvError, IndexedChainContext>, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{ctx}:
      Done{verify_beefs_indexed_seq(ctx, known, beefs)}

def verify_beefs_batch_seq(+cfg: BatchConfig, +view: Spv.ChainView, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>:
  match cfg:
    case BatchConfig{_, strict_pow}:
      verify_beefs_batch_seq.go(index_chain_view(view, strict_pow), known, beefs)

def verify_beefs_batch_par.go(rc: Result<&2, &2, Spv.SpvError, IndexedChainContext>, +min_chunk: Nat, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{ctx}:
      Done{verify_beefs_indexed_par(min_chunk, ctx, known, beefs)}

def verify_beefs_batch_par(+cfg: BatchConfig, +view: Spv.ChainView, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>:
  match cfg:
    case BatchConfig{min_chunk, strict_pow}:
      verify_beefs_batch_par.go(index_chain_view(view, strict_pow), min_chunk, known, beefs)

# --- Shared-ancestor BEEF child batches (no whole-graph clone per child) ---

def verify_shared_children_seq(+idx: SharedBeefIndex, children: +List<ChildBeefComponent>) -> +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>:
  match children:
    case Nil{}:
      Nil{}
    case Con{c, rest}:
      Con{verify_child_against_shared(idx, c), verify_shared_children_seq(idx, rest)}

def eval_children_tree_par(+idx: SharedBeefIndex, tree: WorkTree<ChildBeefComponent>) -> +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>:
  match tree:
    case WorkLeaf{items}:
      verify_shared_children_seq(idx, items)
    case WorkSplit{left, right}:
      a b = eval_children_tree_par(idx, left) eval_children_tree_par(idx, right)
      List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, a, b)

def verify_shared_children_par(+min_chunk: Nat, +idx: SharedBeefIndex, +children: +List<ChildBeefComponent>) -> +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>:
  +len = List.length(&2, ChildBeefComponent, children)
  eval_children_tree_par(idx, partition_list(ChildBeefComponent, partition_depth(min_chunk, len), len, children))

# --- Naive reference paths (re-verify full ChainView per item, for equivalence & benchmark) ---

def verify_bumps_naive_pow(+view: Spv.ChainView, bumps: +List<BumpWire.Bump>) -> +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>:
  match bumps:
    case Nil{}:
      Nil{}
    case Con{b, rest}:
      Con{Spv.spv_verify_pow(b, view), verify_bumps_naive_pow(view, rest)}

def verify_bumps_naive_nopow(+view: Spv.ChainView, bumps: +List<BumpWire.Bump>) -> +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>:
  match bumps:
    case Nil{}:
      Nil{}
    case Con{b, rest}:
      Con{Spv.spv_verify(b, view), verify_bumps_naive_nopow(view, rest)}

def verify_bumps_naive_seq(+view: Spv.ChainView, strict_pow: Bool, +bumps: +List<BumpWire.Bump>) -> +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>:
  match strict_pow:
    case True{}:
      verify_bumps_naive_pow(view, bumps)
    case False{}:
      verify_bumps_naive_nopow(view, bumps)

def verify_beefs_naive_seq(+view: Spv.ChainView, +known: +List<+List<U32>>, +strict_pow: Bool, beefs: +List<BeefWire.BeefV2>) -> +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>:
  match beefs:
    case Nil{}:
      Nil{}
    case Con{b, rest}:
      Con{Graph.graph_verify.mode(b, view, known, strict_pow), verify_beefs_naive_seq(view, known, strict_pow, rest)}

# --- Batch summary helper ---

def summarize_results.go(-E: Data, -O: Data, xs: +List<Result<&2, &2, E, O>>, tot: Nat, oks: Nat, errs: Nat) -> BatchSummary:
  match xs:
    case Nil{}:
      BatchSummary{tot, oks, errs}
    case Con{Done{_}, rest}:
      summarize_results.go(E, O, rest, (tot + 1n : Nat), (oks + 1n : Nat), errs)
    case Con{Fail{_}, rest}:
      summarize_results.go(E, O, rest, (tot + 1n : Nat), oks, (errs + 1n : Nat))

def summarize_results(-E: Data, -O: Data, xs: +List<Result<&2, &2, E, O>>) -> BatchSummary:
  summarize_results.go(E, O, xs, 0n, 0n, 0n)

# ==============================================================================
# Layer 5: Constructive Proof Lemmas (Partitioned == Sequential for ALL inputs)
# ==============================================================================

def split_at_append.cons(-A: Data, h: A, p: SplitPair<A>, xs: +List<A>,
    ih: {List.append(&2, A, split_left(A, p), split_right(A, p)) == xs : +List<A>}) -> {List.append(&2, A, split_left(A, split_at.cons(A, h, p)), split_right(A, split_at.cons(A, h, p))) == Con{h, xs} : +List<A>}:
  match p:
    case SplitPair{l, r}:
      Equal.cong(+List<A>, +List<A>, rest => Con{h, rest}, List.append(&2, A, l, r), xs, ih)

def split_at_append(-A: Data, n: Nat, xs: +List<A>) -> {List.append(&2, A, split_left(A, split_at(A, n, xs)), split_right(A, split_at(A, n, xs))) == xs : +List<A>}:
  match n:
    case 0n:
      {==}
    case 1n+ +p:
      match xs:
        case Nil{}:
          {==}
        case Con{h, +t}:
          split_at_append.cons(A, h, split_at(A, p, t), t, split_at_append(A, p, t))

def flatten_partition(-A: Data, depth: Nat, +len: Nat, +xs: +List<A>) -> {flatten_tree(A, partition_list(A, depth, len, xs)) == xs : +List<A>}:
  match depth:
    case 0n:
      {==}
    case 1n+ +rem:
      +half = nat_half(len)
      +sp = split_at(A, half, xs)
      +l = split_left(A, sp)
      +r = split_right(A, sp)
      +tl = partition_list(A, rem, half, l)
      +tr = partition_list(A, rem, nat_sub(len, half), r)
      s1 = Equal.cong(+List<A>, +List<A>,
        lv => List.append(&2, A, lv, flatten_tree(A, tr)),
        flatten_tree(A, tl), l, flatten_partition(A, rem, half, l))
      s2 = Equal.cong(+List<A>, +List<A>,
        rv => List.append(&2, A, l, rv),
        flatten_tree(A, tr), r, flatten_partition(A, rem, nat_sub(len, half), r))
      s12 = Equal.trans(+List<A>,
        List.append(&2, A, flatten_tree(A, tl), flatten_tree(A, tr)),
        List.append(&2, A, l, flatten_tree(A, tr)),
        List.append(&2, A, l, r),
        s1, s2)
      Equal.trans(+List<A>,
        List.append(&2, A, flatten_tree(A, tl), flatten_tree(A, tr)),
        List.append(&2, A, l, r),
        xs, s12, split_at_append(A, half, xs))

# --- BUMP batch equivalence proofs ---

def bumps_seq_append(+ctx: IndexedChainContext, xs: +List<BumpWire.Bump>, +ys: +List<BumpWire.Bump>) -> {List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, verify_bumps_indexed_seq(ctx, xs), verify_bumps_indexed_seq(ctx, ys)) == verify_bumps_indexed_seq(ctx, List.append(&2, BumpWire.Bump, xs, ys)) : +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, +t}:
      Equal.cong(+List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>,
        rest => Con{verify_bump_indexed(ctx, h), rest},
        List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, verify_bumps_indexed_seq(ctx, t), verify_bumps_indexed_seq(ctx, ys)),
        verify_bumps_indexed_seq(ctx, List.append(&2, BumpWire.Bump, t, ys)),
        bumps_seq_append(ctx, t, ys))

def eval_bumps_tree_par_eq_seq(+ctx: IndexedChainContext, tree: WorkTree<BumpWire.Bump>) -> {eval_bumps_tree_par(ctx, tree) == verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, tree)) : +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>}:
  match tree:
    case WorkLeaf{items}:
      {==}
    case WorkSplit{+left, +right}:
      ihl = eval_bumps_tree_par_eq_seq(ctx, left)
      ihr = eval_bumps_tree_par_eq_seq(ctx, right)
      s1 = Equal.cong(+List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>,
        lv => List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, lv, eval_bumps_tree_par(ctx, right)),
        eval_bumps_tree_par(ctx, left),
        verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, left)), ihl)
      s2 = Equal.cong(+List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>,
        rv => List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, left)), rv),
        eval_bumps_tree_par(ctx, right),
        verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, right)), ihr)
      s12 = Equal.trans(+List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>,
        List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, eval_bumps_tree_par(ctx, left), eval_bumps_tree_par(ctx, right)),
        List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, left)), eval_bumps_tree_par(ctx, right)),
        List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, left)), verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, right))),
        s1, s2)
      s3 = bumps_seq_append(ctx, flatten_tree(BumpWire.Bump, left), flatten_tree(BumpWire.Bump, right))
      Equal.trans(+List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>,
        List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, eval_bumps_tree_par(ctx, left), eval_bumps_tree_par(ctx, right)),
        List.append(&2, Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, left)), verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, right))),
        verify_bumps_indexed_seq(ctx, List.append(&2, BumpWire.Bump, flatten_tree(BumpWire.Bump, left), flatten_tree(BumpWire.Bump, right))),
        s12, s3)

def verify_bumps_indexed_par_eq_seq(+min_chunk: Nat, +ctx: IndexedChainContext, +bumps: +List<BumpWire.Bump>) -> {verify_bumps_indexed_par(min_chunk, ctx, bumps) == verify_bumps_indexed_seq(ctx, bumps) : +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>}:
  +len = List.length(&2, BumpWire.Bump, bumps)
  +d = partition_depth(min_chunk, len)
  +t = partition_list(BumpWire.Bump, d, len, bumps)
  Equal.trans(+List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>,
    eval_bumps_tree_par(ctx, t),
    verify_bumps_indexed_seq(ctx, flatten_tree(BumpWire.Bump, t)),
    verify_bumps_indexed_seq(ctx, bumps),
    eval_bumps_tree_par_eq_seq(ctx, t),
    Equal.cong(+List<BumpWire.Bump>, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>,
      ys => verify_bumps_indexed_seq(ctx, ys),
      flatten_tree(BumpWire.Bump, t), bumps,
      flatten_partition(BumpWire.Bump, d, len, bumps)))

# --- BEEF batch equivalence proofs ---

def beefs_seq_append(+ctx: IndexedChainContext, +known: +List<+List<U32>>, xs: +List<BeefWire.BeefV2>, +ys: +List<BeefWire.BeefV2>) -> {List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_beefs_indexed_seq(ctx, known, xs), verify_beefs_indexed_seq(ctx, known, ys)) == verify_beefs_indexed_seq(ctx, known, List.append(&2, BeefWire.BeefV2, xs, ys)) : +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, +t}:
      Equal.cong(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        rest => Con{verify_beef_indexed(ctx, known, h), rest},
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_beefs_indexed_seq(ctx, known, t), verify_beefs_indexed_seq(ctx, known, ys)),
        verify_beefs_indexed_seq(ctx, known, List.append(&2, BeefWire.BeefV2, t, ys)),
        beefs_seq_append(ctx, known, t, ys))

def eval_beefs_tree_par_eq_seq(+ctx: IndexedChainContext, +known: +List<+List<U32>>, tree: WorkTree<BeefWire.BeefV2>) -> {eval_beefs_tree_par(ctx, known, tree) == verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, tree)) : +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>}:
  match tree:
    case WorkLeaf{items}:
      {==}
    case WorkSplit{+left, +right}:
      ihl = eval_beefs_tree_par_eq_seq(ctx, known, left)
      ihr = eval_beefs_tree_par_eq_seq(ctx, known, right)
      s1 = Equal.cong(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        lv => List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, lv, eval_beefs_tree_par(ctx, known, right)),
        eval_beefs_tree_par(ctx, known, left),
        verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, left)), ihl)
      s2 = Equal.cong(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        rv => List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, left)), rv),
        eval_beefs_tree_par(ctx, known, right),
        verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, right)), ihr)
      s12 = Equal.trans(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, eval_beefs_tree_par(ctx, known, left), eval_beefs_tree_par(ctx, known, right)),
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, left)), eval_beefs_tree_par(ctx, known, right)),
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, left)), verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, right))),
        s1, s2)
      s3 = beefs_seq_append(ctx, known, flatten_tree(BeefWire.BeefV2, left), flatten_tree(BeefWire.BeefV2, right))
      Equal.trans(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, eval_beefs_tree_par(ctx, known, left), eval_beefs_tree_par(ctx, known, right)),
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, left)), verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, right))),
        verify_beefs_indexed_seq(ctx, known, List.append(&2, BeefWire.BeefV2, flatten_tree(BeefWire.BeefV2, left), flatten_tree(BeefWire.BeefV2, right))),
        s12, s3)

def verify_beefs_indexed_par_eq_seq(+min_chunk: Nat, +ctx: IndexedChainContext, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> {verify_beefs_indexed_par(min_chunk, ctx, known, beefs) == verify_beefs_indexed_seq(ctx, known, beefs) : +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>}:
  +len = List.length(&2, BeefWire.BeefV2, beefs)
  +d = partition_depth(min_chunk, len)
  +t = partition_list(BeefWire.BeefV2, d, len, beefs)
  Equal.trans(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
    eval_beefs_tree_par(ctx, known, t),
    verify_beefs_indexed_seq(ctx, known, flatten_tree(BeefWire.BeefV2, t)),
    verify_beefs_indexed_seq(ctx, known, beefs),
    eval_beefs_tree_par_eq_seq(ctx, known, t),
    Equal.cong(+List<BeefWire.BeefV2>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
      ys => verify_beefs_indexed_seq(ctx, known, ys),
      flatten_tree(BeefWire.BeefV2, t), beefs,
      flatten_partition(BeefWire.BeefV2, d, len, beefs)))

# --- Shared-ancestor child batch equivalence proofs ---

def children_seq_append(+idx: SharedBeefIndex, xs: +List<ChildBeefComponent>, +ys: +List<ChildBeefComponent>) -> {List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_shared_children_seq(idx, xs), verify_shared_children_seq(idx, ys)) == verify_shared_children_seq(idx, List.append(&2, ChildBeefComponent, xs, ys)) : +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, +t}:
      Equal.cong(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        rest => Con{verify_child_against_shared(idx, h), rest},
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_shared_children_seq(idx, t), verify_shared_children_seq(idx, ys)),
        verify_shared_children_seq(idx, List.append(&2, ChildBeefComponent, t, ys)),
        children_seq_append(idx, t, ys))

def eval_children_tree_par_eq_seq(+idx: SharedBeefIndex, tree: WorkTree<ChildBeefComponent>) -> {eval_children_tree_par(idx, tree) == verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, tree)) : +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>}:
  match tree:
    case WorkLeaf{items}:
      {==}
    case WorkSplit{+left, +right}:
      ihl = eval_children_tree_par_eq_seq(idx, left)
      ihr = eval_children_tree_par_eq_seq(idx, right)
      s1 = Equal.cong(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        lv => List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, lv, eval_children_tree_par(idx, right)),
        eval_children_tree_par(idx, left),
        verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, left)), ihl)
      s2 = Equal.cong(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        rv => List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, left)), rv),
        eval_children_tree_par(idx, right),
        verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, right)), ihr)
      s12 = Equal.trans(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, eval_children_tree_par(idx, left), eval_children_tree_par(idx, right)),
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, left)), eval_children_tree_par(idx, right)),
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, left)), verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, right))),
        s1, s2)
      s3 = children_seq_append(idx, flatten_tree(ChildBeefComponent, left), flatten_tree(ChildBeefComponent, right))
      Equal.trans(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, eval_children_tree_par(idx, left), eval_children_tree_par(idx, right)),
        List.append(&2, Result<&2, &2, Graph.GraphError, Graph.GraphOk>, verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, left)), verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, right))),
        verify_shared_children_seq(idx, List.append(&2, ChildBeefComponent, flatten_tree(ChildBeefComponent, left), flatten_tree(ChildBeefComponent, right))),
        s12, s3)

def verify_shared_children_par_eq_seq(+min_chunk: Nat, +idx: SharedBeefIndex, +children: +List<ChildBeefComponent>) -> {verify_shared_children_par(min_chunk, idx, children) == verify_shared_children_seq(idx, children) : +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>}:
  +len = List.length(&2, ChildBeefComponent, children)
  +d = partition_depth(min_chunk, len)
  +t = partition_list(ChildBeefComponent, d, len, children)
  Equal.trans(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
    eval_children_tree_par(idx, t),
    verify_shared_children_seq(idx, flatten_tree(ChildBeefComponent, t)),
    verify_shared_children_seq(idx, children),
    eval_children_tree_par_eq_seq(idx, t),
    Equal.cong(+List<ChildBeefComponent>, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>,
      ys => verify_shared_children_seq(idx, ys),
      flatten_tree(ChildBeefComponent, t), children,
      flatten_partition(ChildBeefComponent, d, len, children)))

# Top-level batch equivalence wrappers (including chain-index failure branch)
def verify_bumps_batch_par_eq_seq.go(rc: Result<&2, &2, Spv.SpvError, IndexedChainContext>, +min_chunk: Nat, +bumps: +List<BumpWire.Bump>) -> {verify_bumps_batch_par.go(rc, min_chunk, bumps) == verify_bumps_batch_seq.go(rc, bumps) : Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>}:
  match rc:
    case Fail{e}:
      {==}
    case Done{ctx}:
      Equal.cong(+List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>, Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>,
        xs => Done{xs},
        verify_bumps_indexed_par(min_chunk, ctx, bumps),
        verify_bumps_indexed_seq(ctx, bumps),
        verify_bumps_indexed_par_eq_seq(min_chunk, ctx, bumps))

def verify_bumps_batch_par_eq_seq(+cfg: BatchConfig, +view: Spv.ChainView, +bumps: +List<BumpWire.Bump>) -> {verify_bumps_batch_par(cfg, view, bumps) == verify_bumps_batch_seq(cfg, view, bumps) : Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>}:
  match cfg:
    case BatchConfig{min_chunk, strict_pow}:
      verify_bumps_batch_par_eq_seq.go(index_chain_view(view, strict_pow), min_chunk, bumps)

def verify_beefs_batch_par_eq_seq.go(rc: Result<&2, &2, Spv.SpvError, IndexedChainContext>, +min_chunk: Nat, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> {verify_beefs_batch_par.go(rc, min_chunk, known, beefs) == verify_beefs_batch_seq.go(rc, known, beefs) : Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>}:
  match rc:
    case Fail{e}:
      {==}
    case Done{ctx}:
      Equal.cong(+List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>, Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>,
        xs => Done{xs},
        verify_beefs_indexed_par(min_chunk, ctx, known, beefs),
        verify_beefs_indexed_seq(ctx, known, beefs),
        verify_beefs_indexed_par_eq_seq(min_chunk, ctx, known, beefs))

def verify_beefs_batch_par_eq_seq(+cfg: BatchConfig, +view: Spv.ChainView, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> {verify_beefs_batch_par(cfg, view, known, beefs) == verify_beefs_batch_seq(cfg, view, known, beefs) : Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>}:
  match cfg:
    case BatchConfig{min_chunk, strict_pow}:
      verify_beefs_batch_par_eq_seq.go(index_chain_view(view, strict_pow), min_chunk, known, beefs)
