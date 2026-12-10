import Base
import ./actions100.bend as Actions
import ./tx_builder.bend as Build
import ../protocols/spend_policy.bend as Policy
import ../protocols/common.bend as Common
import ../primitives/u64.bend as U64
import ../transactions/tx_bytes.bend as Tx
import ../transactions/outpoint.bend as Outpoint
import ../transactions/validate.bend as Value
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../script/templates.bend as Script

# Single finite root whose signatures are only returned after the host commits
# its wallet state and its sealed record together. Chain and clock observations
# are supplied by the authoritative wallet.
type Error is Data:
  InvalidRequest{}
  UnsupportedPolicy{}
  Expired{}
  FundingUnaccepted{}
  InvalidFunding{error: Policy.PrefundingError}
  InvalidAnchor{}
  InvalidSignature{error: Package.PackageError}
  InvalidTransaction{}

type Deadline is Data:
  Time{at: U64.U64}
  Height{at: U64.U64}

type Quote is Data:
  Quote{anchor_total: U64.U64, reclaim_total: U64.U64}

type Terms is Data:
  Terms{amount: U64.U64, rate: U32, floor: U64.U64, recipient: +List<U32>, reclaim: +List<U32>}

type Phase is Data:
  Active{}
  Revoking{}
  RootObserved{}
  Signable{}
  Cancelling{}
  Cancelled{}

type Record is Data:
  Record{anchor: Outpoint.Outpoint, deadline: Deadline, root: Tx.TransactionBytes, reclaim: Tx.TransactionBytes, phase: Phase}

type Observation is Data:
  Unknown{}
  AnchorUnspent{}
  RootAccepted{}

type Directive is Data:
  Hold{}
  SubmitReclaim{}
  RootWon{}
  ReclaimWon{}
  OtherWon{}
  AnchorReleased{}

type Transition is Data:
  Transition{state: Actions.WalletState, record: Record, directive: Directive}

def require(ok: Bool, error: Error) -> Result<&2, &2, Error, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def available(result: Result<&2, &2, Actions.ActionError, Unit>) -> Bool:
  match result:
    case Done{_}: True{}
    case Fail{_}: False{}

def time_deadline(result: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, Error, Deadline>:
  match result:
    case Done{value}: Done{Time{value}}
    case Fail{_}: Fail{InvalidRequest{}}

def strictly_future(cmp: Cmp, deadline: Deadline) -> Result<&2, &2, Error, Deadline>:
  match cmp:
    case GT{}: Done{deadline}
    case _: Fail{Expired{}}

def read_deadline(parsed: Policy.NosendExpiryResult, +now: U64.U64, height: U64.U64) -> Result<&2, &2, Error, Deadline>:
  match parsed:
    case Policy.NosendExpiryFail{_}: Fail{InvalidRequest{}}
    case Policy.NosendExpiryOk{Policy.NsNever{}}: Fail{UnsupportedPolicy{}}
    case Policy.NosendExpiryOk{Policy.NsSeconds{duration}}: time_deadline(U64.add(now, duration))
    case Policy.NosendExpiryOk{Policy.NsTimestamp{+at}}:
      strictly_future(U64.cmp_u64(at, now), Time{at})
    case Policy.NosendExpiryOk{Policy.NsBlockHeight{+at}}:
      strictly_future(U64.cmp_u64(at, height), Height{at})

def deadline(label: +List<U32>, now: U64.U64, height: U64.U64) -> Result<&2, &2, Error, Deadline>:
  read_deadline(Policy.parse_nosend_label(label), now, height)

def lock_ok(parsed: Result<&2, &2, Common.Diagnostic, Script.P2pkhLock>) -> Bool:
  match parsed:
    case Done{_}: True{}
    case Fail{_}: False{}

def quote_total(result: Result<&2, &2, U64.AmountError, U64.U64>, reclaim: U64.U64) -> Result<&2, &2, Error, Quote>:
  match result:
    case Done{+total}:
      do Result<&2, &2, Error, Quote>:
        _ : Unit <- require(Tx.money_in_range(total), InvalidRequest{})
        return Quote{total, reclaim}
    case Fail{_}: Fail{InvalidRequest{}}

def checked_quote(ok: Bool, +amount: U64.U64, fee: U64.U64) -> Result<&2, &2, Error, Quote>:
  match ok:
    case False{}: Fail{InvalidRequest{}}
    case True{}:
      quote_total(U64.add(amount, fee), amount)

def quote(terms: Terms) -> Result<&2, &2, Error, Quote>:
  match terms:
    case Terms{+amount, rate, floor, recipient, reclaim}:
      # Single compressed-key P2PKH input (maximum 107-byte scriptSig), one P2PKH output.
      fee = Build.minimum_fee(192, rate)
      checked_quote(Bool.not(U64.is_zero(amount)) && Policy.u64_ge(amount, floor) &&
        lock_ok(Script.recognize_p2pkh_lock_bytes(recipient)) && lock_ok(Script.recognize_p2pkh_lock_bytes(reclaim)) &&
        Tx.money_in_range(amount), amount, fee)

def all_signature(parsed: Result<&2, &2, Common.Diagnostic, Script.P2pkhUnlock>) -> Bool:
  match parsed:
    case Done{Script.P2pkhUnlock{_, mode, _}}: U32.is_eq(mode, 65)
    case Fail{_}: False{}

def unlocking_allowed(signable: Bool, unlocking: +List<U32>) -> Bool:
  match signable:
    case True{}: Actions.bytes_eq(unlocking, [])
    case False{}: all_signature(Script.recognize_p2pkh_unlock_bytes(unlocking))

def exact_payment(signable: Bool, tx: Tx.TransactionBytes, anchor: Outpoint.Outpoint, amount: U64.U64, script: +List<U32>) -> Bool:
  match tx:
    case Tx.TransactionBytes{version, [Tx.TxInBytes{source, unlocking, sequence}], [Tx.TxOutBytes{sats, locking}], locktime}:
      U32.is_eq(version, 2) && U32.is_eq(sequence, 4294967295) && U32.is_eq(locktime, 0) &&
        Actions.outpoint_eq(source, anchor) && Actions.bytes_eq(sats, U64.to_le_bytes(amount)) &&
        Actions.bytes_eq(locking, script) && unlocking_allowed(signable, unlocking)
    case _: False{}

def root_shape(signable: Bool, +root: Tx.TransactionBytes, +reclaim: Tx.TransactionBytes, +anchor: Outpoint.Outpoint,
    amount: U64.U64, return_amount: U64.U64, recipient: +List<U32>, return_script: +List<U32>) -> Bool:
  exact_payment(signable, root, anchor, amount, recipient) && exact_payment(False{}, reclaim, anchor, return_amount, return_script) &&
    Bool.not(Actions.bytes_eq(Tx.txid(root), Tx.txid(reclaim)))

def tracked_anchor(hit: Bool, row: Actions.TrackedOutput, next: Maybe<&2, Actions.TrackedOutput>) -> Maybe<&2, Actions.TrackedOutput>:
  match hit:
    case True{}: Some{row}
    case False{}: next

def find_output(rows: +List<Actions.TrackedOutput>, +point: Outpoint.Outpoint) -> Maybe<&2, Actions.TrackedOutput>:
  match rows:
    case Nil{}: None{}
    case +row <> rest:
      tracked_anchor(Actions.outpoint_eq(Actions.tracked_outpoint_of(row), point), row, find_output(rest, point))

def default_basket(basket: Maybe<&2, +List<U32>>) -> Bool:
  match basket:
    case Some{value}: Actions.bytes_eq(value, Actions.default_basket_bytes())
    case None{}: False{}

def ready_output(found: Maybe<&2, Actions.TrackedOutput>, amount: U64.U64, script: +List<U32>) -> Bool:
  match found:
    case Some{Actions.TrackedOutput{_, sats, locking, basket, _, _, status}}:
      Actions.bytes_eq(U64.to_le_bytes(sats), U64.to_le_bytes(amount)) && Actions.bytes_eq(locking, script) &&
        default_basket(basket) && available(Actions.check_tracked_output_status(status))
    case None{}: False{}

def ready_anchor(state: Actions.WalletState, +anchor: Outpoint.Outpoint, amount: U64.U64, script: +List<U32>) -> Bool:
  match state:
    case Actions.WalletState{_, _, rows, staged}:
      match anchor:
        case Outpoint.Outpoint{+txid, index}:
          Bool.not(Actions.mem_ref(staged, txid)) && ready_output(find_output(rows, Outpoint.Outpoint{txid, index}), amount, script)

def mark_anchor(hit: Bool, binding: +List<U32>, row: Actions.TrackedOutput) -> Actions.TrackedOutput:
  match hit:
    case False{}: row
    case True{}:
      match row:
        case Actions.TrackedOutput{point, sats, script, basket, tags, instructions, status}:
          Actions.TrackedOutput{point, sats, script, basket, Actions.protected_anchor_tag() <> binding <> tags, instructions,
            Actions.replace_local_status(status, Actions.Spent{})}

def mark_anchors(rows: +List<Actions.TrackedOutput>, +point: Outpoint.Outpoint, +binding: +List<U32>) -> +List<Actions.TrackedOutput>:
  match rows:
    case Nil{}: []
    case +row <> rest:
      mark_anchor(Actions.outpoint_eq(Actions.tracked_outpoint_of(row), point), binding, row) <> mark_anchors(rest, point, binding)

def lock_anchor(state: Actions.WalletState, point: Outpoint.Outpoint, binding: +List<U32>) -> Actions.WalletState:
  match state:
    case Actions.WalletState{drafts, released, outputs, pending}:
      Actions.WalletState{drafts, released, mark_anchors(outputs, point, binding), pending}

def verify_root(signable: Bool, tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, policy: Package.PackagePolicy) -> Result<&2, &2, Package.PackageError, U64.U64>:
  match signable:
    case True{}: Done{Build.zero()}
    case False{}: Package.verify_unmined(tx, sources, policy)

def activation_phase(signable: Bool) -> Phase:
  match signable:
    case True{}: Signable{}
    case False{}: Active{}

def deadline_bytes(at: Deadline) -> +List<U32>:
  match at:
    case Time{time}: 0 <> U64.to_le_bytes(time)
    case Height{height}: 1 <> U64.to_le_bytes(height)

def phase_binding(phase: Phase) -> U32:
  match phase:
    case Signable{}: 1
    case Cancelling{}: 2
    case _: 0

def binding_tag(at: Deadline, root: Tx.TransactionBytes, reclaim: Tx.TransactionBytes, phase: Phase) -> +List<U32>:
  List.append(&2, U32, [112, 32, 110, 111, 115, 101, 110, 100, 32, 98, 105, 110, 100],
    phase_binding(phase) <> List.append(&2, U32, deadline_bytes(at), List.append(&2, U32, Tx.txid(root), Tx.txid(reclaim))))

def binding_for(record: Record) -> +List<U32>:
  match record:
    case Record{_, at, root, reclaim, phase}: binding_tag(at, root, reclaim, phase)

def seal.signatures(root_verdict: Result<&2, &2, Package.PackageError, U64.U64>, reclaim_verdict: Result<&2, &2, Package.PackageError, U64.U64>,
    state: Actions.WalletState, +anchor: Outpoint.Outpoint, +at: Deadline, +phase: Phase, +root: Tx.TransactionBytes, +reclaim: Tx.TransactionBytes) -> Result<&2, &2, Error, Transition>:
  match root_verdict reclaim_verdict:
    case Fail{e} _: Fail{InvalidSignature{e}}
    case _ Fail{e}: Fail{InvalidSignature{e}}
    case Done{_} Done{_}:
      Done{Transition{lock_anchor(state, anchor, binding_tag(at, root, reclaim, phase)), Record{anchor, at, root, reclaim, phase}, Hold{}}}

def exact_source.outputs(index: Nat, output: Tx.TxOutBytes) -> +List<Tx.TxOutBytes>:
  match index:
    case 0n: [output]
    case 1n+k: Tx.TxOutBytes{U64.to_le_bytes(Build.zero()), []} <> exact_source.outputs(k, output)

def exact_source(point: Outpoint.Outpoint, amount: U64.U64, locking: +List<U32>) -> +List<Value.SourceOutput>:
  match point:
    case Outpoint.Outpoint{txid, index}:
      [Value.SourceOutput{txid, exact_source.outputs(U32.to_nat(index), Tx.TxOutBytes{U64.to_le_bytes(amount), locking})}]

def seal.verified(evidence: Result<&2, &2, Policy.PrefundingError, Policy.PrefundingEvidence>, +state: Actions.WalletState,
    +signable: Bool, +expected: U64.U64, +locking: +List<U32>, at: Deadline, +root: Tx.TransactionBytes, +reclaim: Tx.TransactionBytes, +policy: Package.PackagePolicy) -> Result<&2, &2, Error, Transition>:
  match evidence:
    case Fail{e}: Fail{InvalidFunding{e}}
    case Done{Policy.PrefundingEvidence{+point, observed}}:
      do Result<&2, &2, Error, Transition>:
        _ : Unit <- require(Policy.u64_ge(expected, observed) && ready_anchor(state, point, expected, locking), InvalidAnchor{})
        +sources : +List<Value.SourceOutput> = exact_source(point, expected, locking)
        next : Transition <- seal.signatures(verify_root(signable, root, sources, policy), Package.verify_unmined(reclaim, sources, policy),
          state, point, at, activation_phase(signable), root, reclaim)
        return next

def seal.quoted(+signable: Bool, result: Quote, state: Actions.WalletState, +point: Outpoint.Outpoint, +locking: +List<U32>, beef: +List<U32>, view: Spv.ChainView,
    +policy: Package.PackagePolicy, at: Deadline, +root: Tx.TransactionBytes, +reclaim: Tx.TransactionBytes,
    amount: U64.U64, recipient: +List<U32>, return_script: +List<U32>) -> Result<&2, &2, Error, Transition>:
  match result:
    case Quote{+anchor_amount, reclaim_amount}:
      do Result<&2, &2, Error, Transition>:
        _ : Unit <- require(root_shape(signable, root, reclaim, point, amount, reclaim_amount, recipient, return_script), InvalidTransaction{})
        next : Transition <- seal.verified(Policy.verify_prefunding_evidence(beef, Policy.PrefundingTerms{point, locking, anchor_amount}, view, policy),
          state, signable, anchor_amount, locking, at, root, reclaim, policy)
        return next

def index_bounded(point: Outpoint.Outpoint) -> Bool:
  match point:
    case Outpoint.Outpoint{_, index}: U32.is_lt(index, 4096)

def activate(signable: Bool, state: Actions.WalletState, accepted: Bool, +point: Outpoint.Outpoint, +locking: +List<U32>, +beef: +List<U32>, +view: Spv.ChainView,
    +policy: Package.PackagePolicy, +terms: Terms, at: Deadline, +root: Tx.TransactionBytes, +reclaim: Tx.TransactionBytes) -> Result<&2, &2, Error, Transition>:
  match terms:
    case Terms{+amount, rate, floor, +recipient, +return_script}:
      do Result<&2, &2, Error, Transition>:
        _ : Unit <- require(accepted, FundingUnaccepted{})
        _ : Unit <- require(index_bounded(point), InvalidAnchor{})
        _ : Unit <- require(lock_ok(Script.recognize_p2pkh_lock_bytes(locking)) && Bool.not(Actions.bytes_eq(locking, return_script)), InvalidAnchor{})
        result : Quote <- quote(Terms{amount, rate, floor, recipient, return_script})
        next : Transition <- seal.quoted(signable, result, state, point, locking, beef, view, policy, at, root, reclaim, amount, recipient, return_script)
        return next

def seal(state: Actions.WalletState, accepted: Bool, point: Outpoint.Outpoint, locking: +List<U32>, beef: +List<U32>, view: Spv.ChainView,
    policy: Package.PackagePolicy, terms: Terms, at: Deadline, root: Tx.TransactionBytes, reclaim: Tx.TransactionBytes) -> Result<&2, &2, Error, Transition>:
  activate(False{}, state, accepted, point, locking, beef, view, policy, terms, at, root, reclaim)

def status_spender(status: Actions.OutputStatus) -> Maybe<&2, Actions.ChainSpend>:
  match status:
    case Actions.ChainObserved{_, _, spender}: spender
    case _: None{}

def anchor_spender(row: Maybe<&2, Actions.TrackedOutput>) -> Maybe<&2, Actions.ChainSpend>:
  match row:
    case Some{Actions.TrackedOutput{_, _, _, _, _, _, status}}: status_spender(status)
    case None{}: None{}

def deadline_reached(at: Deadline, now: U64.U64, height: U64.U64) -> Bool:
  match at:
    case Time{seconds}: Policy.u64_ge(now, seconds)
    case Height{block}: Policy.u64_ge(height, block)

def available_transition(phase: Phase, observation: Observation, expired: Bool) -> Phase:
  match phase observation expired:
    case RootObserved{} _ _: RootObserved{}
    case Active{} RootAccepted{} _: RootObserved{}
    case Revoking{} RootAccepted{} _: RootObserved{}
    case Revoking{} _ _: Revoking{}
    case Active{} _ True{}: Revoking{}
    case Active{} _ False{}: Active{}
    case Signable{} _ True{}: Cancelling{}
    case Signable{} _ False{}: Signable{}
    case Cancelling{} _ _: Cancelling{}
    case Cancelled{} _ _: Cancelled{}

def tick_directive(phase: Phase, observation: Observation) -> Directive:
  match phase observation:
    case Revoking{} AnchorUnspent{}: SubmitReclaim{}
    case _ _: Hold{}

def insert_confirmed(exists: Bool, rows: +List<Actions.TrackedOutput>, id: +List<U32>,
    sats: U64.U64, script: +List<U32>, inclusion: Actions.ChainInclusion) -> +List<Actions.TrackedOutput>:
  match exists:
    case True{}: rows
    case False{}:
      Actions.TrackedOutput{Outpoint.Outpoint{id, 0}, sats, script, Some{Actions.default_basket_bytes()},
        [Actions.reclaim_confirmation_tag()], None{}, Actions.ChainObserved{Actions.Unspent{}, Some{inclusion}, None{}}} <> rows

def on_proof(amount: Maybe<U64.U64>, state: Actions.WalletState, +id: +List<U32>,
    script: +List<U32>, inclusion: Actions.ChainInclusion) -> Actions.WalletState:
  match amount:
    case None{}: state
    case Some{sats}:
      match state:
        case Actions.WalletState{drafts, released, +outputs, pending}:
          Actions.WalletState{drafts, released,
            insert_confirmed(Actions.has_tracked_outpoint(outputs, Outpoint.Outpoint{id, 0}), outputs, id, sats, script, inclusion),
            pending}

def reclaimed_output(tx: Tx.TransactionBytes, state: Actions.WalletState, id: +List<U32>, inclusion: Actions.ChainInclusion) -> Actions.WalletState:
  match tx:
    case Tx.TransactionBytes{_, _, [Tx.TxOutBytes{sats, script}], _}:
      on_proof(U64.from_le_bytes(sats), state, id, script, inclusion)
    case _: state

def with_phase(record: Record, phase: Phase) -> Record:
  match record:
    case Record{anchor, at, root, reclaim, _}: Record{anchor, at, root, reclaim, phase}

def after_reclaim(record: Record) -> Record:
  match record:
    case Record{anchor, at, root, reclaim, RootObserved{}}:
      Record{anchor, at, root, reclaim, RootObserved{}}
    case Record{anchor, at, root, reclaim, _}:
      Record{anchor, at, root, reclaim, Revoking{}}

def settled(root_won: Bool, reclaim_won: Bool, state: Actions.WalletState, +record: Record,
    reclaim: Tx.TransactionBytes, spender: +List<U32>, inclusion: Actions.ChainInclusion) -> Transition:
  match root_won reclaim_won:
    case True{} _: Transition{state, with_phase(record, RootObserved{}), RootWon{}}
    case False{} True{}:
      Transition{reclaimed_output(reclaim, state, spender, inclusion), after_reclaim(record), ReclaimWon{}}
    case False{} False{}: Transition{state, record, OtherWon{}}

def unlock_row(hit: Bool, binding: +List<U32>, row: Actions.TrackedOutput) -> Actions.TrackedOutput:
  match hit:
    case False{}: row
    case True{}:
      match row:
        case Actions.TrackedOutput{point, sats, script, basket, tags, instructions, status}:
          Actions.TrackedOutput{point, sats, script, basket, Actions.remove_txids(tags, [Actions.protected_anchor_tag(), binding]), instructions,
            Actions.replace_local_status(status, Actions.Unspent{})}

def unlock_rows(rows: +List<Actions.TrackedOutput>, +point: Outpoint.Outpoint, +binding: +List<U32>) -> +List<Actions.TrackedOutput>:
  match rows:
    case Nil{}: []
    case +row <> rest:
      unlock_row(Actions.outpoint_eq(Actions.tracked_outpoint_of(row), point), binding, row) <> unlock_rows(rest, point, binding)

def unlock_anchor(state: Actions.WalletState, point: Outpoint.Outpoint, binding: +List<U32>) -> Actions.WalletState:
  match state:
    case Actions.WalletState{drafts, released, outputs, pending}:
      Actions.WalletState{drafts, released, unlock_rows(outputs, point, binding), pending}

def advance_unspent(+phase: Phase, +observation: Observation, state: Actions.WalletState, +record: Record) -> Transition:
  match phase observation:
    case Cancelling{} AnchorUnspent{}:
      match record:
        case Record{point, _, _, _, _}: Transition{unlock_anchor(state, point, binding_for(record)), with_phase(record, Cancelled{}), AnchorReleased{}}
    case _ _:
      Transition{state, with_phase(record, phase), tick_directive(phase, observation)}

def advance_unsigned(proof: Maybe<&2, Actions.ChainSpend>, +observation: Observation, expired: Bool, state: Actions.WalletState, +record: Record, phase: Phase) -> Transition:
  match proof:
    case None{}:
      advance_unspent(available_transition(phase, observation, expired), observation, state, record)
    case Some{_}:
      Transition{state, with_phase(record, Cancelling{}), OtherWon{}}

def advance.result(proof: Maybe<&2, Actions.ChainSpend>, +observation: Observation, expired: Bool, state: Actions.WalletState, +record: Record) -> Transition:
  match proof:
    case None{}:
      match record:
        case Record{_, _, _, _, phase}:
          +next = available_transition(phase, observation, expired)
          advance_unspent(next, observation, state, record)
    case Some{Actions.ChainSpend{+spender, +inclusion}}:
      match record:
        case Record{_, _, _, _, Signable{}}:
          advance_unsigned(Some{Actions.ChainSpend{spender, inclusion}}, observation, expired, state, record, Signable{})
        case Record{_, _, _, _, Cancelling{}}:
          advance_unsigned(Some{Actions.ChainSpend{spender, inclusion}}, observation, expired, state, record, Cancelling{})
        case Record{_, _, root, +reclaim, phase}:
          settled(Actions.bytes_eq(Tx.txid(root), spender), Actions.bytes_eq(Tx.txid(reclaim), spender),
            state, with_phase(record, available_transition(phase, observation, expired)), reclaim, spender, inclusion)

def locally_spent(status: Actions.OutputStatus) -> Bool:
  match status:
    case Actions.Spent{}: True{}
    case Actions.ChainObserved{local, _, _}: locally_spent(local)
    case _: False{}

def legacy_phase(phase: Phase) -> Bool:
  match phase:
    case Signable{}: False{}
    case Cancelling{}: False{}
    case Cancelled{}: False{}
    case _: True{}

def anchor_locked(row: Maybe<&2, Actions.TrackedOutput>, binding: +List<U32>) -> Bool:
  match row:
    case Some{Actions.TrackedOutput{_, _, _, _, tags, _, status}}:
      locally_spent(status) && Actions.mem_ref(tags, binding)
    case None{}: False{}

def binding_prefix(bytes: +List<U32>) -> Bool:
  match bytes:
    case 112 <> 32 <> 110 <> 111 <> 115 <> 101 <> 110 <> 100 <> 32 <> 98 <> 105 <> 110 <> 100 <> _: True{}
    case _: False{}

def has_binding(tags: +List<+List<U32>>) -> Bool:
  match tags:
    case Nil{}: False{}
    case tag <> rest: binding_prefix(tag) || has_binding(rest)

def legacy_anchor(row: Maybe<&2, Actions.TrackedOutput>, allowed: Bool) -> Bool:
  match row:
    case Some{Actions.TrackedOutput{_, _, _, _, +tags, _, status}}:
      allowed && Actions.mem_ref(tags, Actions.protected_anchor_tag()) && Bool.not(has_binding(tags)) && locally_spent(status)
    case None{}: False{}

def anchor_matches(+row: Maybe<&2, Actions.TrackedOutput>, record: Record) -> Bool:
  match record:
    case Record{_, at, root, reclaim, +phase}:
      anchor_locked(row, binding_tag(at, root, reclaim, phase)) || legacy_anchor(row, legacy_phase(phase))

def swap_binding(hit: Bool, row: Actions.TrackedOutput, next: +List<U32>, old: +List<U32>) -> Actions.TrackedOutput:
  match hit:
    case False{}: row
    case True{}:
      match row:
        case Actions.TrackedOutput{point, sats, script, basket, tags, instructions, status}:
          Actions.TrackedOutput{point, sats, script, basket, next <> Actions.remove_txids(tags, [old]), instructions, status}

def swap_bindings(rows: +List<Actions.TrackedOutput>, +point: Outpoint.Outpoint, +next: +List<U32>, +old: +List<U32>) -> +List<Actions.TrackedOutput>:
  match rows:
    case Nil{}: []
    case +row <> rest:
      swap_binding(Actions.outpoint_eq(Actions.tracked_outpoint_of(row), point), row, next, old) <> swap_bindings(rest, point, next, old)

def replace_binding(state: Actions.WalletState, point: Outpoint.Outpoint, next: +List<U32>, old: +List<U32>) -> Actions.WalletState:
  match state:
    case Actions.WalletState{drafts, released, rows, pending}:
      Actions.WalletState{drafts, released, swap_bindings(rows, point, next, old), pending}

def preserve_cancellation(transition: Transition, old: +List<U32>) -> Transition:
  match transition:
    case Transition{state, +record, directive}:
      match record:
        case Record{anchor, _, _, _, Cancelling{}}:
          Transition{replace_binding(state, anchor, binding_for(record), old), record, directive}
        case _:
          Transition{state, record, directive}

def advance.checked(+row: Maybe<&2, Actions.TrackedOutput>, observation: Observation, expired: Bool,
    state: Actions.WalletState, +record: Record) -> Result<&2, &2, Error, Transition>:
  do Result<&2, &2, Error, Transition>:
    _ : Unit <- require(anchor_matches(row, record), InvalidAnchor{})
    return preserve_cancellation(advance.result(anchor_spender(row), observation, expired, state, record), binding_for(record))

def advance(+state: Actions.WalletState, +record: Record, now: U64.U64, height: U64.U64, revoke: Bool,
    observation: Observation) -> Result<&2, &2, Error, Transition>:
  match state:
    case Actions.WalletState{_, _, rows, _}:
      match record:
        case Record{_, _, _, _, Cancelled{}}: Done{Transition{state, record, Hold{}}}
        case Record{point, at, _, _, _}:
          advance.checked(find_output(rows, point), observation, revoke || deadline_reached(at, now, height), state, record)


def can_sign.now(expired: Bool, row: Maybe<&2, Actions.TrackedOutput>, binding: +List<U32>) -> Result<&2, &2, Error, Unit>:
  match expired:
    case True{}: Fail{Expired{}}
    case False{}:
      match row:
        case Some{Actions.TrackedOutput{_, _, _, _, +tags, _, +status}}:
          require(Actions.mem_ref(tags, binding) && Actions.mem_ref(tags, Actions.protected_anchor_tag()) && locally_spent(status) &&
            Bool.not(Actions.observed_spend(status)), InvalidAnchor{})
        case None{}: Fail{InvalidAnchor{}}

def authorize_sign(state: Actions.WalletState, record: Record, now: U64.U64, height: U64.U64) -> Result<&2, &2, Error, Unit>:
  match state record:
    case Actions.WalletState{_, _, outputs, _} Record{point, +at, root, reclaim, Signable{}}:
      can_sign.now(deadline_reached(at, now, height), find_output(outputs, point), binding_tag(at, root, reclaim, Signable{}))
    case _ _: Fail{Expired{}}

def sign.checked(verified: Result<&2, &2, Package.PackageError, U64.U64>, state: Actions.WalletState,
    +anchor: Outpoint.Outpoint, +at: Deadline, +tx: Tx.TransactionBytes, +reclaim: Tx.TransactionBytes, old: +List<U32>) -> Result<&2, &2, Error, Transition>:
  match verified:
    case Fail{error}: Fail{InvalidSignature{error}}
    case Done{_}: Done{Transition{replace_binding(state, anchor, binding_tag(at, tx, reclaim, Active{}), old), Record{anchor, at, tx, reclaim, Active{}}, Hold{}}}

def sign.applied(result: Result<&2, &2, Actions.ActionError, Tx.TransactionBytes>,
    state: Actions.WalletState, +anchor: Outpoint.Outpoint, at: Deadline, +reclaim: Tx.TransactionBytes,
    sources: +List<Value.SourceOutput>, policy: Package.PackagePolicy, unlocking: +List<U32>, old: +List<U32>) -> Result<&2, &2, Error, Transition>:
  match result:
    case Fail{_}: Fail{InvalidTransaction{}}
    case Done{+tx}:
      do Result<&2, &2, Error, Transition>:
        _ : Unit <- require(all_signature(Script.recognize_p2pkh_unlock_bytes(unlocking)) &&
          Bool.not(Actions.bytes_eq(Tx.txid(tx), Tx.txid(reclaim))), InvalidTransaction{})
        next : Transition <- sign.checked(Package.verify_unmined(tx, sources, policy), state, anchor, at, tx, reclaim, old)
        return next

def sign.funded(proof: Result<&2, &2, Policy.PrefundingError, Policy.PrefundingEvidence>, row: Actions.TrackedOutput,
    state: Actions.WalletState, +at: Deadline, +root: Tx.TransactionBytes, +reclaim: Tx.TransactionBytes,
    policy: Package.PackagePolicy, +unlocking: +List<U32>) -> Result<&2, &2, Error, Transition>:
  match proof row:
    case Fail{error} _: Fail{InvalidFunding{error}}
    case Done{_} Actions.TrackedOutput{+anchor, amount, locking, _, _, _, _}:
      sign.applied(Actions.apply_spends(root, [Actions.InputSpend{0, unlocking, None{}}]), state, anchor, at,
        reclaim, exact_source(anchor, amount, locking), policy, unlocking, binding_tag(at, root, reclaim, Signable{}))

def sign.anchor(row: Maybe<&2, Actions.TrackedOutput>, state: Actions.WalletState, at: Deadline,
    root: Tx.TransactionBytes, reclaim: Tx.TransactionBytes, unlocking: +List<U32>, beef: +List<U32>,
    view: Spv.ChainView, +policy: Package.PackagePolicy) -> Result<&2, &2, Error, Transition>:
  match row:
    case Some{+output}:
      match output:
        case Actions.TrackedOutput{+point, amount, locking, _, _, _, _}:
          sign.funded(Policy.verify_prefunding_evidence(beef, Policy.PrefundingTerms{point, locking, amount}, view, policy),
            output, state, at, root, reclaim, policy, unlocking)
    case None{}: Fail{InvalidAnchor{}}

def complete.authorized(+state: Actions.WalletState, record: Record, unlocking: +List<U32>,
    beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, Error, Transition>:
  match state record:
    case Actions.WalletState{_, _, outputs, _} Record{point, at, root, reclaim, _}:
      sign.anchor(find_output(outputs, point), state, at, root, reclaim, unlocking, beef, view, policy)

def complete(+state: Actions.WalletState, +record: Record, now: U64.U64, height: U64.U64, unlocking: +List<U32>,
    beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, Error, Transition>:
  do Result<&2, &2, Error, Transition>:
    _ : Unit <- authorize_sign(state, record, now, height)
    next : Transition <- complete.authorized(state, record, unlocking, beef, view, policy)
    return next
