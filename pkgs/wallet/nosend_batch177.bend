import Base
import ./actions100.bend as Actions
import ./nosend177.bend as NoSend
import ./nosend_tokens177.bend as Tokens
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../primitives/u64.bend as U64
import ../protocols/spend_policy.bend as Policy
import ../script/templates.bend as Script
import ../transactions/outpoint.bend as Outpoint
import ../transactions/tx_bytes.bend as Tx
import ../transactions/validate.bend as Value

# A batch child must depend on a registered predecessor. Explicitly admitted
# token inputs may also join the graph. The host retains exact signed bytes
# and scopes roots to an origin before planning and obtaining consent.
type Member is Data:
  Member{id: +List<U32>, inputs: +List<Outpoint.Outpoint>, roots: +List<+List<U32>>}

type Graph is Data:
  Graph{members: +List<Member>, spent: +List<Outpoint.Outpoint>}

def member_id(member: Member) -> +List<U32>:
  match member:
    case Member{id, _, _}: id

def find_member(matches: Bool, member: Member, rest: Maybe<Member>) -> Maybe<Member>:
  match matches:
    case True{}: Some{member}
    case False{}: rest

def lookup(rows: +List<Member>, +id: +List<U32>) -> Maybe<Member>:
  match rows:
    case Nil{}: None{}
    case +row <> rest:
      find_member(Actions.bytes_eq(member_id(row), id), row, lookup(rest, id))

def absent(row: Maybe<Member>) -> Bool:
  match row:
    case None{}: True{}
    case Some{_}: False{}

def add_id(found: Bool, id: +List<U32>, tail: +List<+List<U32>>) -> +List<+List<U32>>:
  match found:
    case True{}: tail
    case False{}: id <> tail

def ids_union(ids: +List<+List<U32>>, +retained: +List<+List<U32>>) -> +List<+List<U32>>:
  match ids:
    case Nil{}: retained
    case +id <> rest:
      ids_union(rest, add_id(Actions.mem_ref(retained, id), id, retained))

def spent_before(points: +List<Outpoint.Outpoint>, +point: Outpoint.Outpoint) -> Bool:
  match points:
    case Nil{}: False{}
    case head <> tail: Actions.outpoint_eq(head, point) || spent_before(tail, point)

def add_parent(hit: Maybe<Member>, external: Bool, roots: +List<+List<U32>>) -> Result<&2, &2, NoSend.Error, +List<+List<U32>>>:
  match hit external:
    case None{} True{}: Done{roots}
    case None{} False{}: Fail{NoSend.InvalidTransaction{}}
    case Some{Member{_, _, inherited}} _: Done{ids_union(inherited, roots)}

def parents(points: +List<Outpoint.Outpoint>, +rows: +List<Member>, +spent: +List<Outpoint.Outpoint>,
    +tokens: +List<Outpoint.Outpoint>, roots: +List<+List<U32>>) -> Result<&2, &2, NoSend.Error, +List<+List<U32>>>:
  match points:
    case Nil{}:
      match roots:
        case Nil{}: Fail{NoSend.InvalidTransaction{}}
        case _ <> _: Done{roots}
    case +point <> rest:
      match point:
        case Outpoint.Outpoint{id, _}:
          do Result<&2, &2, NoSend.Error, +List<+List<U32>>>:
            _ : Unit <- NoSend.require(Bool.not(spent_before(spent, point)), NoSend.InvalidTransaction{})
            inherited : +List<+List<U32>> <- add_parent(lookup(rows, id), spent_before(tokens, point), roots)
            result : +List<+List<U32>> <- parents(rest, rows, point <> spent, tokens, inherited)
            return result

def nonempty(-A: Data, xs: +List<A>) -> Bool:
  match xs:
    case Nil{}: False{}
    case _ <> _: True{}

def committing_inputs(inputs: +List<Tx.TxInBytes>) -> Bool:
  match inputs:
    case Nil{}: True{}
    case Tx.TxInBytes{_, unlocking, _} <> rest:
      NoSend.all_signature(Script.recognize_p2pkh_unlock_bytes(unlocking)) && committing_inputs(rest)

def disjoint(points: +List<Outpoint.Outpoint>, +spent: +List<Outpoint.Outpoint>) -> Bool:
  match points:
    case Nil{}: True{}
    case point <> rest: Bool.not(spent_before(spent, point)) && disjoint(rest, spent)

def input_points(tx: Tx.TransactionBytes) -> +List<Outpoint.Outpoint>:
  match tx:
    case Tx.TransactionBytes{_, inputs, _, _}: Actions.tx_input_outpoints(inputs)

def verified(checked: Result<&2, &2, Package.PackageError, U64.U64>) -> Result<&2, &2, NoSend.Error, Unit>:
  match checked:
    case Fail{error}: Fail{NoSend.InvalidSignature{error}}
    case Done{_}: Done{Unit{}}

def extend(+tx: Tx.TransactionBytes, graph: Graph, +sources: +List<Value.SourceOutput>,
    policy: Package.PackagePolicy, tokens: +List<Tokens.Admission>) -> Result<&2, &2, NoSend.Error, Graph>:
  match tx graph:
    case Tx.TransactionBytes{_, +inputs, +outputs, _} Graph{+rows, +spent}:
      +id = Tx.txid(tx)
      +points = Actions.tx_input_outpoints(inputs)
      do Result<&2, &2, NoSend.Error, Graph>:
        _ : Unit <- NoSend.require(absent(lookup(rows, id)) && nonempty(Outpoint.Outpoint, points) &&
          nonempty(Tx.TxOutBytes, outputs) && committing_inputs(inputs), NoSend.InvalidTransaction{})
        prevouts : +List<Tx.TxOutBytes> <- Tokens.prevouts(Value.resolve_inputs(inputs, sources))
        allowed : +List<Outpoint.Outpoint> <- Tokens.transfer(points, prevouts, outputs, sources, tokens)
        roots : +List<+List<U32>> <- parents(points, rows, spent, allowed, [])
        _ : Unit <- verified(Package.verify_unmined(tx, sources, policy))
        return Graph{Member{id, points, roots} <> rows, List.append(&2, Outpoint.Outpoint, points, spent)}

def signed_root(phase: NoSend.Phase) -> Bool:
  match phase:
    case NoSend.Active{}: True{}
    case NoSend.RootObserved{}: True{}
    case NoSend.Publishing{}: True{}
    case _: False{}

def add_roots(records: +List<NoSend.Record>, +graph: Graph, +state: Actions.WalletState) -> Result<&2, &2, NoSend.Error, Graph>:
  match records:
    case Nil{}: Done{graph}
    case +record <> rest:
      match record graph state:
        case NoSend.Record{point, _, +tx, _, phase, _} Graph{+rows, +spent} Actions.WalletState{_, _, +outputs, _}:
          +id = Tx.txid(tx)
          +inputs = input_points(tx)
          do Result<&2, &2, NoSend.Error, Graph>:
            _ : Unit <- NoSend.require(signed_root(phase) && absent(lookup(rows, id)) &&
              NoSend.anchor_matches(NoSend.find_output(outputs, point), record), NoSend.InvalidAnchor{})
            _ : Unit <- NoSend.require(disjoint(inputs, spent), NoSend.InvalidTransaction{})
            result : Graph <- add_roots(rest, Graph{Member{id, [], [id]} <> rows,
              List.append(&2, Outpoint.Outpoint, inputs, spent)}, state)
            return result

def extend_all(txs: +List<Tx.TransactionBytes>, graph: Graph, +sources: +List<Value.SourceOutput>,
    +policy: Package.PackagePolicy, +tokens: +List<Tokens.Admission>) -> Result<&2, &2, NoSend.Error, Graph>:
  match txs:
    case Nil{}: Done{graph}
    case tx <> rest:
      do Result<&2, &2, NoSend.Error, Graph>:
        next : Graph <- extend(tx, graph, sources, policy, tokens)
        result : Graph <- extend_all(rest, next, sources, policy, tokens)
        return result

def collect_needed(points: +List<Outpoint.Outpoint>, needed: +List<+List<U32>>) -> +List<+List<U32>>:
  match points:
    case Nil{}: needed
    case Outpoint.Outpoint{id, _} <> rest: collect_needed(rest, id <> needed)

type Closure is Data:
  Closure{needed: +List<+List<U32>>, ordered: +List<Member>}

def include_member(hit: Bool, row: Member, needed: +List<+List<U32>>, ordered: +List<Member>) -> Closure:
  match hit row:
    case True{} Member{id, +inputs, roots}:
      Closure{collect_needed(inputs, needed), Member{id, inputs, roots} <> ordered}
    case False{} _:
      Closure{needed, ordered}

def closure(rows: +List<Member>, progress: Closure) -> +List<Member>:
  match rows progress:
    case Nil{} Closure{_, ordered}: ordered
    case +row <> rest Closure{+needed, ordered}:
      closure(rest, include_member(Actions.mem_ref(needed, member_id(row)), row, needed, ordered))

def all_known(ids: +List<+List<U32>>, +rows: +List<Member>) -> Bool:
  match ids:
    case Nil{}: True{}
    case id <> rest: Bool.not(absent(lookup(rows, id))) && all_known(rest, rows)

def live_root(phase: NoSend.Phase, at: NoSend.Deadline, now: U64.U64, height: U64.U64) -> Bool:
  match phase:
    case NoSend.RootObserved{}: True{}
    case NoSend.Active{}: Bool.not(NoSend.deadline_reached(at, now, height))
    case _: False{}

def root_deadlines(records: +List<NoSend.Record>, +rows: +List<Member>, +now: U64.U64, +height: U64.U64) -> Bool:
  match records:
    case Nil{}: True{}
    case NoSend.Record{_, at, tx, _, phase, _} <> rest:
      (absent(lookup(rows, Tx.txid(tx))) || live_root(phase, at, now, height)) && root_deadlines(rest, rows, now, height)

def independent_inputs(inputs: +List<Outpoint.Outpoint>, +rows: +List<Member>) -> Bool:
  match inputs:
    case Nil{}: True{}
    case Outpoint.Outpoint{id, _} <> rest: absent(lookup(rows, id)) && independent_inputs(rest, rows)

def independent_roots(records: +List<NoSend.Record>, +rows: +List<Member>) -> Bool:
  match records:
    case Nil{}: True{}
    case NoSend.Record{_, _, tx, _, _, _} <> rest:
      independent_inputs(input_points(tx), rows) && independent_roots(rest, rows)

def plan.checked(graph: Graph, +requested: +List<+List<U32>>, +records: +List<NoSend.Record>,
    now: U64.U64, height: U64.U64) -> Result<&2, &2, NoSend.Error, +List<Member>>:
  match graph:
    case Graph{+rows, _}:
      +ordered = closure(rows, Closure{requested, []})
      do Result<&2, &2, NoSend.Error, +List<Member>>:
        _ : Unit <- NoSend.require(all_known(requested, rows) && independent_roots(records, rows), NoSend.InvalidTransaction{})
        _ : Unit <- NoSend.require(root_deadlines(records, ordered, now, height), NoSend.Expired{})
        return ordered

def funding(result: Result<&2, &2, Package.PackageError, Package.PackageResult>) -> Result<&2, &2, NoSend.Error, Unit>:
  match result:
    case Fail{error}: Fail{NoSend.InvalidFunding{Policy.PrefundingPackageError{error}}}
    case Done{_}: Done{Unit{}}

def plan(state: Actions.WalletState, +records: +List<NoSend.Record>, children: +List<Tx.TransactionBytes>,
    requested: +List<+List<U32>>, +beef: +List<U32>, view: Spv.ChainView, +policy: Package.PackagePolicy,
    now: U64.U64, height: U64.U64, +tokens: +List<Tokens.Admission>) -> Result<&2, &2, NoSend.Error, +List<Member>>:
  do Result<&2, &2, NoSend.Error, +List<Member>>:
    _ : Unit <- NoSend.require(Tokens.distinct(tokens), NoSend.InvalidTransaction{})
    _ : Unit <- funding(Package.verify_beef_spv(beef, view, policy))
    graph : Graph <- add_roots(records, Graph{[], []}, state)
    extended : Graph <- extend_all(children, graph, Actions.extract_beef_bytes_sources(beef), policy, tokens)
    ordered : +List<Member> <- plan.checked(extended, requested, records, now, height)
    return ordered

type ChildSigning is Data:
  PrepareChild{}
  CompleteChild{commitment: +List<U32>, spends: +List<Actions.InputSpend>}

type ChildResult is Data:
  ChildResult{commitment: +List<U32>, signed: +List<U32>, sources: +List<Tx.TxOutBytes>, roots: +List<+List<U32>>}

def empty_unlocks(inputs: +List<Tx.TxInBytes>) -> Bool:
  match inputs:
    case Nil{}: True{}
    case Tx.TxInBytes{_, Nil{}, _} <> rest: empty_unlocks(rest)
    case _: False{}

def draft_fee(values: Result<&2, &2, Value.TxValueError, Value.SpendContext>, minimum: U64.U64) -> Bool:
  match values:
    case Done{Value.SpendContext{_, _, fee}}: Package.fee_allowed(U64.cmp_u64(fee, minimum))
    case Fail{_}: False{}

def draft_values(+tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, policy: Package.PackagePolicy) -> Bool:
  match policy:
    case Package.PackagePolicy{_, _, _, minimum, _, _}:
      draft_fee(Value.validate_spend(tx, Value.Standard{}, Tx.max_money(), sources), minimum)

def verified_finality(result: Result<&2, &2, Package.PackageError, Unit>) -> Result<&2, &2, NoSend.Error, Unit>:
  match result:
    case Done{_}: Done{Unit{}}
    case Fail{error}: Fail{NoSend.InvalidSignature{error}}

def child_applied(result: Result<&2, &2, Actions.ActionError, Tx.TransactionBytes>, sources: +List<Value.SourceOutput>,
    policy: Package.PackagePolicy) -> Result<&2, &2, NoSend.Error, +List<U32>>:
  match result:
    case Done{+tx}:
      match tx:
        case Tx.TransactionBytes{_, inputs, _, _}:
          do Result<&2, &2, NoSend.Error, +List<U32>>:
            _ : Unit <- NoSend.require(committing_inputs(inputs), NoSend.InvalidTransaction{})
            _ : Unit <- verified(Package.verify_unmined(tx, sources, policy))
            return Tx.serialize(tx)
    case Fail{_}: Fail{NoSend.InvalidTransaction{}}

def child_sign(stage: ChildSigning, +draft: Tx.TransactionBytes, sources: +List<Value.SourceOutput>,
    policy: Package.PackagePolicy) -> Result<&2, &2, NoSend.Error, +List<U32>>:
  match stage:
    case PrepareChild{}: Done{[]}
    case CompleteChild{commitment, +spends}:
      do Result<&2, &2, NoSend.Error, +List<U32>>:
        _ : Unit <- NoSend.require(Actions.bytes_eq(commitment, Tx.txid(draft)) && NoSend.unchanged_sequences(spends) &&
          Nat.is_eq(List.length(&2, Actions.InputSpend, spends), NoSend.input_count(draft)), NoSend.InvalidTransaction{})
        signed : +List<U32> <- child_applied(Actions.apply_spends(draft, spends), sources, policy)
        return signed

type ChildDraft is Data:
  ChildDraft{graph: Graph, tx: Tx.TransactionBytes, prevouts: +List<Tx.TxOutBytes>, roots: +List<+List<U32>>}

def held_source(outputs: +List<Tx.TxOutBytes>, locking: +List<U32>) -> Bool:
  match outputs:
    case Tx.TxOutBytes{_, script} <> _: Actions.bytes_eq(script, locking)
    case Nil{}: False{}

# Authenticate the unsigned member before checking its inherited policies.
def child_draft(graph: Graph, +draft: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>,
    +policy: Package.PackagePolicy, held: +List<U32>, tokens: +List<Tokens.Admission>) -> Result<&2, &2, NoSend.Error, ChildDraft>:
  match graph draft policy:
    case Graph{+members, spent} Tx.TransactionBytes{_, +inputs, +outputs, lock} Package.PackagePolicy{_, _, context, _, _, _}:
      +id = Tx.txid(draft)
      +points = Actions.tx_input_outpoints(inputs)
      do Result<&2, &2, NoSend.Error, ChildDraft>:
        _ : Unit <- NoSend.require(absent(lookup(members, id)) && nonempty(Outpoint.Outpoint, points) &&
          nonempty(Tx.TxOutBytes, outputs) && empty_unlocks(inputs), NoSend.InvalidTransaction{})
        +prevouts : +List<Tx.TxOutBytes> <- Tokens.prevouts(Value.resolve_inputs(inputs, sources))
        allowed : +List<Outpoint.Outpoint> <- Tokens.transfer(points, prevouts, outputs, sources, tokens)
        +inherited : +List<+List<U32>> <- parents(points, members, spent, allowed, [])
        _ : Unit <- verified_finality(Package.check_finality(lock, inputs, context))
        _ : Unit <- NoSend.require(draft_values(draft, sources, policy), NoSend.InvalidTransaction{})
        _ : Unit <- NoSend.require(held_source(prevouts, held), NoSend.InvalidAnchor{})
        return ChildDraft{Graph{Member{id, points, inherited} <> members, []}, draft, prevouts, inherited}

def child_graph(child: ChildDraft) -> Graph:
  match child:
    case ChildDraft{graph, _, _, _}: graph

def finish_child(child: ChildDraft, stage: ChildSigning, sources: +List<Value.SourceOutput>,
    policy: Package.PackagePolicy) -> Result<&2, &2, NoSend.Error, ChildResult>:
  match child:
    case ChildDraft{_, +draft, prevouts, roots}:
      do Result<&2, &2, NoSend.Error, ChildResult>:
        signed : +List<U32> <- child_sign(stage, draft, sources, policy)
        return ChildResult{Tx.txid(draft), signed, prevouts, roots}

def plan_child(state: Actions.WalletState, +records: +List<NoSend.Record>, children: +List<Tx.TransactionBytes>,
    +draft: Tx.TransactionBytes, stage: ChildSigning, +beef: +List<U32>, view: Spv.ChainView, +policy: Package.PackagePolicy,
    now: U64.U64, height: U64.U64, held_script: +List<U32>, +tokens: +List<Tokens.Admission>) ->
    Result<&2, &2, NoSend.Error, ChildResult>:
  +sources = Actions.extract_beef_bytes_sources(beef)
  do Result<&2, &2, NoSend.Error, ChildResult>:
    _ : Unit <- NoSend.require(Tokens.distinct(tokens), NoSend.InvalidTransaction{})
    _ : Unit <- funding(Package.verify_beef_spv(beef, view, policy))
    graph : Graph <- add_roots(records, Graph{[], []}, state)
    extended : Graph <- extend_all(children, graph, sources, policy, tokens)
    +member : ChildDraft <- child_draft(extended, draft, sources, policy, held_script, tokens)
    _ : +List<Member> <- plan.checked(child_graph(member), [Tx.txid(draft)], records, now, height)
    result : ChildResult <- finish_child(member, stage, sources, policy)
    return result
