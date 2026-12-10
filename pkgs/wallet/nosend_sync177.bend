import Base
import ./actions100.bend as Actions
import ./nosend177.bend as Protected
import ../primitives/u64.bend as U64
import ../transactions/outpoint.bend as Outpoint
import ../transactions/tx_bytes.bend as Tx

# A peer contributes protected lifecycle facts. The destination retains its own
# WST, including chain observations, other reservations and pending actions.
type Replica is Data:
  Replica{state: Actions.WalletState, record: Maybe<&2, Protected.Record>, revoke_pending: Bool}

type Merged is Data:
  Merged{state: Actions.WalletState, record: Protected.Record, revoke_pending: Bool}

def find(state: Actions.WalletState, point: Outpoint.Outpoint) -> Maybe<&2, Actions.TrackedOutput>:
  match state:
    case Actions.WalletState{_, _, outputs, _}: Protected.find_output(outputs, point)

def cancelled(phase: Protected.Phase) -> Bool:
  match phase:
    case Protected.Cancelled{}: True{}
    case _: False{}

def cancelling(phase: Protected.Phase) -> Bool:
  match phase:
    case Protected.Cancelling{}: True{}
    case Protected.Cancelled{}: True{}
    case Protected.Revoking{}: True{}
    case _: False{}

def accepted(phase: Protected.Phase) -> Bool:
  match phase:
    case Protected.RootObserved{}: True{}
    case _: False{}

def publishing(phase: Protected.Phase) -> Bool:
  match phase:
    case Protected.Publishing{}: True{}
    case _: False{}

def blank_inputs(inputs: +List<Tx.TxInBytes>) -> +List<Tx.TxInBytes>:
  match inputs:
    case Nil{}: []
    case Tx.TxInBytes{outpoint, _, sequence} <> rest:
      Tx.TxInBytes{outpoint, [], sequence} <> blank_inputs(rest)

def draft_id(tx: Tx.TransactionBytes) -> +List<U32>:
  match tx:
    case Tx.TransactionBytes{ver, inputs, outputs, lock}:
      Tx.txid(Tx.TransactionBytes{ver, blank_inputs(inputs), outputs, lock})

def same_root(+l: Tx.TransactionBytes, +r: Tx.TransactionBytes, l_signed: Bool, r_signed: Bool) -> Bool:
  match l_signed r_signed:
    case True{} True{}: Actions.bytes_eq(Tx.txid(l), Tx.txid(r))
    case True{} False{}: Actions.bytes_eq(draft_id(l), Tx.txid(r))
    case False{} True{}: Actions.bytes_eq(Tx.txid(l), draft_id(r))
    case False{} False{}: Actions.bytes_eq(Tx.txid(l), Tx.txid(r))

def same_terms(left: Protected.Record, right: Protected.Record) -> Bool:
  match left right:
    case Protected.Record{la, ld, lr, lc, lp, lb} Protected.Record{ra, rd, rr, rc, rp, rb}:
      Actions.outpoint_eq(la, ra) && Actions.bytes_eq(Protected.deadline_bytes(ld), Protected.deadline_bytes(rd)) &&
        Actions.bytes_eq(Protected.budget_bytes(lb), Protected.budget_bytes(rb)) && Actions.bytes_eq(Tx.txid(lc), Tx.txid(rc)) &&
        same_root(lr, rr, Protected.lifecycle_signed(lp), Protected.lifecycle_signed(rp))

def matches_record(row: Maybe<&2, Actions.TrackedOutput>, +record: Protected.Record) -> Bool:
  match record:
    case Protected.Record{_, _, _, _, Protected.Cancelled{}, _}: True{}
    case _:
      Protected.anchor_locked(row, Protected.binding_for(record))

def phase(has_acceptance: Bool, in_flight: Bool, signed: Bool, revocation: Bool, local_cancelled: Bool) -> Protected.Phase:
  match has_acceptance in_flight signed revocation local_cancelled:
    case True{} _ _ _ _: Protected.RootObserved{}
    case False{} True{} _ _ _: Protected.Publishing{}
    case False{} False{} True{} True{} _: Protected.Revoking{}
    case False{} False{} True{} False{} _: Protected.Active{}
    case False{} False{} False{} _ True{}: Protected.Cancelled{}
    case False{} False{} False{} True{} False{}: Protected.Cancelling{}
    case False{} False{} False{} False{} False{}: Protected.Signable{}

def select_record(local_signed: Bool, local: Protected.Record, remote: Protected.Record) -> Protected.Record:
  match local_signed:
    case True{}: local
    case False{}: remote

def same_anchor_details(local: Maybe<&2, Actions.TrackedOutput>, remote: Maybe<&2, Actions.TrackedOutput>) -> Bool:
  match local remote:
    case Some{Actions.TrackedOutput{_, a, lock_a, _, _, _, _}} Some{Actions.TrackedOutput{_, b, lock_b, _, _, _, _}}:
      Actions.bytes_eq(U64.to_le_bytes(a), U64.to_le_bytes(b)) && Actions.bytes_eq(lock_a, lock_b)
    case _ _: False{}

def available_local(state: Actions.WalletState, local: Maybe<&2, Actions.TrackedOutput>) -> Bool:
  match local:
    case Some{Actions.TrackedOutput{point, sats, locking, _, _, _, _}}: Protected.ready_anchor(state, point, sats, locking)
    case None{}: False{}

def store_new(state: Actions.WalletState, +record: Protected.Record, revoke: Bool, point: Outpoint.Outpoint) -> Merged:
  Merged{Protected.lock_anchor(state, point, Protected.binding_for(record)), record, revoke}

def from_transition(next: Protected.Transition, revoke: Bool) -> Merged:
  match next:
    case Protected.Transition{next, saved, _}: Merged{next, saved, revoke}

def store_existing(state: Actions.WalletState, record: Protected.Record, revoke: Bool, point: Outpoint.Outpoint,
    old: +List<U32>) -> Merged:
  from_transition(Protected.preserve_binding(Protected.Transition{state, record, Protected.Hold{}}, point, old), revoke)

def save(from_cancelled: Bool, to_cancelled: Bool, local_ready: Bool, state: Actions.WalletState, record: Protected.Record,
    point: Outpoint.Outpoint, old: +List<U32>, revoke: Bool) -> Result<&2, &2, Protected.Error, Merged>:
  match from_cancelled to_cancelled local_ready:
    case _ True{} _: Done{Merged{state, record, False{}}}
    case True{} False{} False{}: Fail{Protected.InvalidAnchor{}}
    case True{} False{} True{}: Done{store_new(state, record, revoke, point)}
    case False{} False{} _: Done{store_existing(state, record, revoke, point, old)}

def merge_known(+state: Actions.WalletState, +local: Protected.Record, +remote: Protected.Record, +point: Outpoint.Outpoint,
    +lrow: Maybe<&2, Actions.TrackedOutput>, rrow: Maybe<&2, Actions.TrackedOutput>, deferred: Bool) -> Result<&2, &2, Protected.Error, Merged>:
  match local remote:
    case Protected.Record{_, _, _, _, +lp, _} Protected.Record{_, _, _, _, +rp, _}:
      +local_cancelled = cancelled(lp)
      +revoke = deferred || cancelling(lp) || cancelling(rp)
      +joined = phase(accepted(lp) || accepted(rp), publishing(lp) || publishing(rp),
        Protected.lifecycle_signed(lp) || Protected.lifecycle_signed(rp), revoke, local_cancelled)
      do Result<&2, &2, Protected.Error, Merged>:
        _ : Unit <- Protected.require(same_terms(local, remote), Protected.InvalidTransaction{})
        _ : Unit <- Protected.require(same_anchor_details(lrow, rrow), Protected.InvalidAnchor{})
        next : Merged <- save(local_cancelled, cancelled(joined), available_local(state, lrow), state,
          Protected.with_phase(select_record(Protected.lifecycle_signed(lp), local, remote), joined),
          point, Protected.binding_for(local), publishing(joined) && revoke)
        return next

def merge_new(+state: Actions.WalletState, +remote: Protected.Record, +point: Outpoint.Outpoint,
    +lrow: Maybe<&2, Actions.TrackedOutput>, rrow: Maybe<&2, Actions.TrackedOutput>, deferred: Bool) -> Result<&2, &2, Protected.Error, Merged>:
  match remote:
    case Protected.Record{_, _, _, _, +rp, _}:
      do Result<&2, &2, Protected.Error, Merged>:
        _ : Unit <- Protected.require(same_anchor_details(lrow, rrow), Protected.InvalidAnchor{})
        next : Merged <- save(True{}, cancelled(rp), available_local(state, lrow), state, remote, point, [], publishing(rp) && deferred)
        return next

# An exposed anchor missing locally is kept as a spent shadow. No confirmation,
# remote spend observation, or spendable value enters the destination WST.
def shadow.signed(ok: Bool, state: Actions.WalletState, remote: Protected.Record, revoke: Bool,
    row: Actions.TrackedOutput) -> Result<&2, &2, Protected.Error, Merged>:
  match ok state:
    case True{} Actions.WalletState{drafts, released, outputs, pending}:
      Done{Merged{Actions.WalletState{drafts, released, row <> outputs, pending}, remote, revoke}}
    case False{} _: Fail{Protected.InvalidAnchor{}}

def shadow(state: Actions.WalletState, +remote: Protected.Record, rrow: Maybe<&2, Actions.TrackedOutput>,
    deferred: Bool) -> Result<&2, &2, Protected.Error, Merged>:
  match remote rrow:
    case Protected.Record{point, _, _, _, +phase, _} Some{Actions.TrackedOutput{_, sats, locking, +basket, _, _, _}}:
      shadow.signed(Protected.lifecycle_signed(phase) && Protected.default_basket(basket), state, remote,
        publishing(phase) && deferred, Actions.TrackedOutput{point, sats, locking, basket,
          [Actions.protected_anchor_tag(), Protected.binding_for(remote)], None{}, Actions.Spent{}})
    case _ None{}: Fail{Protected.InvalidAnchor{}}

def import_new(state: Actions.WalletState, remote: Protected.Record, point: Outpoint.Outpoint,
    lrow: Maybe<&2, Actions.TrackedOutput>, rrow: Maybe<&2, Actions.TrackedOutput>, deferred: Bool) -> Result<&2, &2, Protected.Error, Merged>:
  match lrow:
    case None{}: shadow(state, remote, rrow, deferred)
    case Some{row}: merge_new(state, remote, point, Some{row}, rrow, deferred)

def record_point(record: Protected.Record) -> Outpoint.Outpoint:
  match record:
    case Protected.Record{point, _, _, _, _, _}: point

def merge_at(+state: Actions.WalletState, local: Maybe<&2, Protected.Record>, +remote: Protected.Record,
    +point: Outpoint.Outpoint, +rrow: Maybe<&2, Actions.TrackedOutput>, deferred: Bool) -> Result<&2, &2, Protected.Error, Merged>:
  match local:
    case Some{+lr}:
      +lrow = find(state, record_point(lr))
      do Result<&2, &2, Protected.Error, Merged>:
        _ : Unit <- Protected.require(matches_record(lrow, lr) && matches_record(rrow, remote), Protected.InvalidAnchor{})
        result : Merged <- merge_known(state, lr, remote, point, lrow, rrow, deferred)
        return result
    case None{}:
      do Result<&2, &2, Protected.Error, Merged>:
        _ : Unit <- Protected.require(matches_record(rrow, remote), Protected.InvalidAnchor{})
        result : Merged <- import_new(state, remote, point, find(state, point), rrow, deferred)
        return result

def merge(local: Replica, remote: Replica) -> Result<&2, &2, Protected.Error, Merged>:
  match local remote:
    case Replica{lstate, lr, lp} Replica{rstate, Some{+rr}, rp}:
      +point = record_point(rr)
      merge_at(lstate, lr, rr, point, find(rstate, point), lp || rp)
    case _ _: Fail{Protected.InvalidRequest{}}

# Batch publication facts use exact intent IDs. Uncertainty survives conflicting
# negative reports because a separate attempt may still have been in flight.
# Acceptance is sticky; it does not grant chain credit to any output.
type Submission is Data:
  Queued{}
  Uncertain{}
  Accepted{}
  Rejected{}
  Expired{}

def join_submission(left: Submission, right: Submission) -> Submission:
  match left right:
    case Accepted{} _: Accepted{}
    case _ Accepted{}: Accepted{}
    case Uncertain{} _: Uncertain{}
    case _ Uncertain{}: Uncertain{}
    case Expired{} _: Expired{}
    case _ Expired{}: Expired{}
    case Rejected{} _: Rejected{}
    case _ Rejected{}: Rejected{}
    case Queued{} Queued{}: Queued{}

def join_submissions(left: +List<Submission>, right: +List<Submission>) -> Result<&2, &2, Protected.Error, +List<Submission>>:
  match left right:
    case Nil{} Nil{}: Done{[]}
    case l <> ls r <> rs:
      do Result<&2, &2, Protected.Error, +List<Submission>>:
        tail : +List<Submission> <- join_submissions(ls, rs)
        return join_submission(l, r) <> tail
    case _ _: Fail{Protected.InvalidTransaction{}}

def merge_intent(local_id: +List<U32>, peer_id: +List<U32>, local: +List<Submission>,
    peer: +List<Submission>) -> Result<&2, &2, Protected.Error, +List<Submission>>:
  match local:
    case Nil{}: Done{peer}
    case _ <> _:
      do Result<&2, &2, Protected.Error, +List<Submission>>:
        _ : Unit <- Protected.require(Actions.bytes_eq(local_id, peer_id), Protected.InvalidTransaction{})
        facts : +List<Submission> <- join_submissions(local, peer)
        return facts
