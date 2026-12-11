import Base
import ./actions100.bend as Actions
import ./nosend177.bend as NoSend
import ./nosend_batch177.bend as Batch
import ./nosend_tokens177.bend as Tokens
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../primitives/u64.bend as U64
import ../protocols/spend_policy.bend as Policy
import ../script/templates.bend as Script
import ../transactions/outpoint.bend as Outpoint
import ../transactions/tx_bytes.bend as Tx
import ../transactions/validate.bend as Value

# Foreign policy is authenticated data, not a local reservation or authority
# to spend an anchor. Processor acceptance is a separate trusted host input.
type ForeignRoot is Data:
  ForeignRoot{tx: Tx.TransactionBytes, statement: Policy.LifecycleStatement, canonical: +List<U32>,
    signer: +List<U32>, signature: +List<U32>, trusted: +List<U32>, accepted: Bool}

def signature_checked(result: Result<&2, &2, Policy.LifecycleError, Policy.LifecycleStatement>) -> Result<&2, &2, NoSend.Error, Unit>:
  match result:
    case Done{_}: Done{Unit{}}
    case Fail{_}: Fail{NoSend.InvalidTransaction{}}

def commits_anchor(inputs: +List<Tx.TxInBytes>, +anchor: Outpoint.Outpoint) -> Bool:
  match inputs:
    case Nil{}: False{}
    case Tx.TxInBytes{point, unlocking, _} <> rest:
      (Actions.outpoint_eq(point, anchor) && NoSend.all_signature(Script.recognize_p2pkh_unlock_bytes(unlocking))) ||
        commits_anchor(rest, anchor)

def root_commits(tx: Tx.TransactionBytes, anchor: Outpoint.Outpoint) -> Bool:
  match tx:
    case Tx.TransactionBytes{_, inputs, [Tx.TxOutBytes{_, locking}], _}:
      commits_anchor(inputs, anchor) && NoSend.lock_ok(Script.recognize_p2pkh_lock_bytes(locking))
    case _: False{}

def p2pkh_anchor(source: Result<&2, &2, Value.TxValueError, Tx.TxOutBytes>) -> Bool:
  match source:
    case Done{Tx.TxOutBytes{_, locking}}: NoSend.lock_ok(Script.recognize_p2pkh_lock_bytes(locking))
    case Fail{_}: False{}

def finite(mode: Policy.LifecycleMode) -> Bool:
  match mode:
    case Policy.LifecycleNever{}: False{}
    case _: True{}

def add_root(+root: ForeignRoot, graph: Batch.Graph, +sources: +List<Value.SourceOutput>,
    network: Policy.LifecycleNetwork, policy: Package.PackagePolicy) -> Result<&2, &2, NoSend.Error, Batch.Graph>:
  match root graph:
    case ForeignRoot{+tx, Policy.LifecycleStatement{net, +id, +point, +mode}, wire, signer, signature, trusted, _} Batch.Graph{+members, +spent}:
      +inputs = Batch.input_points(tx)
      do Result<&2, &2, NoSend.Error, Batch.Graph>:
        _ : Unit <- NoSend.require(finite(mode), NoSend.UnsupportedPolicy{})
        _ : Unit <- signature_checked(Policy.verify_lifecycle_statement(Policy.LifecycleStatement{net, id, point, mode},
          wire, Tx.serialize(tx), signer, signature, network, trusted))
        _ : Unit <- NoSend.require(root_commits(tx, point) && p2pkh_anchor(Value.resolve_input(point, sources)), NoSend.InvalidTransaction{})
        _ : Unit <- NoSend.require(Batch.absent(Batch.lookup(members, id)) && Batch.disjoint(inputs, spent), NoSend.InvalidTransaction{})
        _ : Unit <- Batch.verified(Package.verify_unmined(tx, sources, policy))
        return Batch.Graph{Batch.Member{id, [], [id]} <> members, List.append(&2, Outpoint.Outpoint, inputs, spent)}

def add_roots(roots: +List<ForeignRoot>, graph: Batch.Graph, +sources: +List<Value.SourceOutput>,
    +network: Policy.LifecycleNetwork, +policy: Package.PackagePolicy) -> Result<&2, &2, NoSend.Error, Batch.Graph>:
  match roots:
    case Nil{}: Done{graph}
    case root <> rest:
      do Result<&2, &2, NoSend.Error, Batch.Graph>:
        next : Batch.Graph <- add_root(root, graph, sources, network, policy)
        result : Batch.Graph <- add_roots(rest, next, sources, network, policy)
        return result

def mode_live(mode: Policy.LifecycleMode, now: U64.U64, height: U64.U64) -> Bool:
  match mode:
    case Policy.LifecycleTimestamp{at}: Bool.not(NoSend.deadline_reached(NoSend.Time{at}, now, height))
    case Policy.LifecycleBlockheight{at}: Bool.not(NoSend.deadline_reached(NoSend.Height{at}, now, height))
    case Policy.LifecycleNever{}: False{}

def roots_live(roots: +List<ForeignRoot>, +closure: +List<Batch.Member>, +now: U64.U64, +height: U64.U64) -> Bool:
  match roots:
    case Nil{}: True{}
    case ForeignRoot{_, Policy.LifecycleStatement{_, id, _, mode}, _, _, _, _, accepted} <> rest:
      (Batch.absent(Batch.lookup(closure, id)) || accepted || mode_live(mode, now, height)) && roots_live(rest, closure, now, height)

def independent(roots: +List<ForeignRoot>, +members: +List<Batch.Member>) -> Bool:
  match roots:
    case Nil{}: True{}
    case ForeignRoot{tx, _, _, _, _, _, _} <> rest:
      Batch.independent_inputs(Batch.input_points(tx), members) && independent(rest, members)

def child_ids(children: +List<Tx.TransactionBytes>) -> +List<+List<U32>>:
  match children:
    case Nil{}: []
    case tx <> rest: Tx.txid(tx) <> child_ids(rest)

def local_requests(requested: +List<+List<U32>>, +allowed: +List<+List<U32>>) -> Bool:
  match requested:
    case Nil{}: True{}
    case id <> rest: Actions.mem_ref(allowed, id) && local_requests(rest, allowed)

def validate_plan(graph: Batch.Graph, +roots: +List<ForeignRoot>, +local: +List<NoSend.Record>, requested: +List<+List<U32>>,
    +now: U64.U64, +height: U64.U64) -> Result<&2, &2, NoSend.Error, +List<Batch.Member>>:
  match graph:
    case Batch.Graph{+members, _}:
      +ordered = Batch.closure(members, Batch.Closure{requested, []})
      do Result<&2, &2, NoSend.Error, +List<Batch.Member>>:
        _ : Unit <- NoSend.require(independent(roots, members) && Batch.independent_roots(local, members), NoSend.InvalidTransaction{})
        _ : Unit <- NoSend.require(roots_live(roots, ordered, now, height) && Batch.root_deadlines(local, ordered, now, height), NoSend.Expired{})
        return ordered

def local_ids(records: +List<NoSend.Record>) -> +List<+List<U32>>:
  match records:
    case Nil{}: []
    case NoSend.Record{_, _, tx, _, _, _} <> rest: Tx.txid(tx) <> local_ids(rest)

def build_graph(roots: +List<ForeignRoot>, ancestors: +List<Tx.TransactionBytes>, +children: +List<Tx.TransactionBytes>,
    state: Actions.WalletState, local: +List<NoSend.Record>, beef: +List<U32>, view: Spv.ChainView,
    +policy: Package.PackagePolicy, network: Policy.LifecycleNetwork,
    +sources: +List<Value.SourceOutput>, +tokens: +List<Tokens.Admission>) -> Result<&2, &2, NoSend.Error, Batch.Graph>:
  do Result<&2, &2, NoSend.Error, Batch.Graph>:
    _ : Unit <- NoSend.require(Tokens.distinct(tokens), NoSend.InvalidTransaction{})
    _ : Unit <- Batch.funding(Package.verify_beef_spv(beef, view, policy))
    graph : Batch.Graph <- add_roots(roots, Batch.Graph{[], []}, sources, network, policy)
    foreign : Batch.Graph <- Batch.extend_all(ancestors, graph, sources, policy, tokens)
    joined : Batch.Graph <- Batch.add_roots(local, foreign, state)
    extended : Batch.Graph <- Batch.extend_all(children, joined, sources, policy, tokens)
    return extended

def plan(+roots: +List<ForeignRoot>, ancestors: +List<Tx.TransactionBytes>, +children: +List<Tx.TransactionBytes>,
    state: Actions.WalletState, +local: +List<NoSend.Record>,
    +requested: +List<+List<U32>>, +beef: +List<U32>, view: Spv.ChainView, +policy: Package.PackagePolicy,
    network: Policy.LifecycleNetwork, now: U64.U64, height: U64.U64, tokens: +List<Tokens.Admission>) ->
    Result<&2, &2, NoSend.Error, +List<Batch.Member>>:
  +sources = Actions.extract_beef_bytes_sources(beef)
  do Result<&2, &2, NoSend.Error, +List<Batch.Member>>:
    _ : Unit <- NoSend.require(Batch.nonempty(ForeignRoot, roots) && Batch.nonempty(Tx.TransactionBytes, children) &&
      Batch.nonempty(+List<U32>, requested) && local_requests(requested, Batch.ids_union(local_ids(local), child_ids(children))), NoSend.InvalidTransaction{})
    extended : Batch.Graph <- build_graph(roots, ancestors, children, state, local, beef, view, policy, network, sources, tokens)
    ordered : +List<Batch.Member> <- validate_plan(extended, roots, local, requested, now, height)
    return ordered


def plan_child(+roots: +List<ForeignRoot>, ancestors: +List<Tx.TransactionBytes>, children: +List<Tx.TransactionBytes>,
    state: Actions.WalletState, +local: +List<NoSend.Record>, +draft: Tx.TransactionBytes, stage: Batch.ChildSigning,
    +beef: +List<U32>, view: Spv.ChainView, +policy: Package.PackagePolicy, network: Policy.LifecycleNetwork,
    now: U64.U64, height: U64.U64, held: +List<U32>, +tokens: +List<Tokens.Admission>) ->
    Result<&2, &2, NoSend.Error, Batch.ChildResult>:
  +sources = Actions.extract_beef_bytes_sources(beef)
  do Result<&2, &2, NoSend.Error, Batch.ChildResult>:
    _ : Unit <- NoSend.require(Batch.nonempty(ForeignRoot, roots), NoSend.InvalidTransaction{})
    graph : Batch.Graph <- build_graph(roots, ancestors, children, state, local, beef, view, policy, network, sources, tokens)
    +member : Batch.ChildDraft <- Batch.child_draft(graph, draft, sources, policy, held, tokens)
    _ : +List<Batch.Member> <- validate_plan(Batch.child_graph(member), roots, local, [Tx.txid(draft)], now, height)
    result : Batch.ChildResult <- Batch.finish_child(member, stage, sources, policy)
    return result
