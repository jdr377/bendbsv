import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as Tx
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/beef_ops.bend as BeefOps
import ../transactions/beef_validate.bend as Graph
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/validate.bend as Value
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage
import ../script/templates.bend as Templates
import ../crypto/brc43_contract.bend as Brc43
import ../protocols/common.bend as Common
import ../protocols/brc29_encoding.bend as Brc29Enc

# ==============================================================================
# BRC-100 create/sign/internalize/abort action lifecycle
# (bsv-plan-wallet-brc100-actions)
#
# References:
#   * ReferenceRepos/BRCs/wallet/0100.md (createAction, signAction, abortAction,
#     internalizeAction, noSend, sendWith)
#   * ReferenceRepos/BRCs/payments/0029.md (BRC-29 P2PKH payment derivation)
#   * ReferenceRepos/BRCs/wallet/0046.md (BRC-46 output baskets)
#
# PURE state model over real cryptographic/SPV/Script verification:
#   * No caller-supplied `beef_ok` or `sig_ok` booleans are accepted.
#   * `create_action` verifies any supplied `inputBEEF` via `SpvPackage.verify_beef_spv`,
#     enforces reference uniqueness, forbids duplicate/conflicting reservations across
#     all `Pending{}` drafts and tracked outputs, and marks reserved tracked outputs as
#     `Reserved{ref}`.
#   * `abort_action` marks the pending draft `Aborted{}`, clears its reservation set,
#     records `ref` as released, and restores tracked outputs `Reserved{ref}` to
#     `Unspent{}` without disturbing other drafts' reservations or spent outputs.
#   * `sign_action` applies `InputSpend` unlocking scripts/sequences to the pending
#     draft transaction, verifies finality, values, fee, and every input script/signature
#     via `SpvPackage.verify_unmined` (which invokes `Interpreter.evaluate_script` and
#     `SigOps.SigContext`), marks spent outputs `Spent{}`, inserts newly created outputs
#     into tracked baskets, and honors `noSend` and `sendWith`.
#   * `internalize_action` verifies the supplied BRC-95 Atomic BEEF end-to-end via
#     `SpvPackage.verify_atomic_spv` (Atomic closure + BRC-9/67 PoW/Merkle + Script)
#     before checking BRC-29 `forSelf` child P2PKH derivation (`WalletPayment`) and
#     BRC-46 basket insertion (`BasketInsertion`).
#   * Network broadcast and persistence remain explicit `AdapterEvent` values.
# ==============================================================================

type ActionError is Data:
  DuplicateReference{}
  UnknownReference{}
  ReleasedReference{}
  OutpointAlreadyReserved{}
  OutpointNotSpendable{}
  DuplicateReservedInput{}
  InvalidBeef{error: SpvPackage.PackageError}
  InvalidDraftTransaction{}
  ScriptVerificationFailed{error: SpvPackage.PackageError}
  InvalidSendWith{}
  InvalidTransition{}
  InvalidRemittance{reason: String}
  OutputIndexOutOfRange{}
  Brc29Mismatch{}

type ChainInclusion is Data:
  ChainInclusion{height: U64.U64, block_id: +List<U32>}

type ChainSpend is Data:
  ChainSpend{txid: +List<U32>, inclusion: ChainInclusion}

type OutputStatus is Data:
  Unspent{}
  Reserved{draft_ref: +List<U32>}
  Spent{}
  ChainObserved{local: OutputStatus, funding: Maybe<&2, ChainInclusion>, spending: Maybe<&2, ChainSpend>}

type TrackedOutput is Data:
  TrackedOutput{
    outpoint: Prevout.Outpoint,
    satoshis: U64.U64,
    locking_script: +List<U32>,
    basket: Maybe<&2, +List<U32>>,
    tags: +List<+List<U32>>,
    custom_instructions: Maybe<&2, +List<U32>>,
    status: OutputStatus
  }

type DraftOutputSpec is Data:
  DraftOutputSpec{
    output_index: U32,
    basket: Maybe<&2, +List<U32>>,
    tags: +List<+List<U32>>,
    custom_instructions: Maybe<&2, +List<U32>>
  }

type DraftState is Data:
  Pending{}
  Signed{}
  Aborted{}

type Draft is Data:
  Draft{
    reference: +List<U32>,
    tx: Tx.TransactionBytes,
    sources: +List<Value.SourceOutput>,
    reserved: +List<Prevout.Outpoint>,
    new_outputs: +List<DraftOutputSpec>,
    state: DraftState
  }

type WalletState is Data:
  WalletState{
    drafts: +List<Draft>,
    released: +List<+List<U32>>,
    outputs: +List<TrackedOutput>,
    no_send_txids: +List<+List<U32>>
  }

type AdapterEvent is Data:
  Broadcast{txid: +List<U32>}
  StoreInternalized{txid: +List<U32>}
  NoSend{txid: +List<U32>}
  SendWith{txids: +List<+List<U32>>}

type InputSpend is Data:
  InputSpend{
    input_index: U32,
    unlocking_script: +List<U32>,
    sequence_number: Maybe<&2, U32>
  }

type InternalizeProtocol is Data:
  WalletPayment{
    derivation_prefix: String,
    derivation_suffix: String,
    sender_identity_key: +List<U32>
  }
  BasketInsertion{
    basket: +List<U32>,
    custom_instructions: Maybe<&2, +List<U32>>,
    tags: +List<+List<U32>>
  }

type InternalizeOutputSpec is Data:
  InternalizeOutputSpec{
    output_index: U32,
    protocol: InternalizeProtocol
  }

type CreateResult is Data:
  CreateResult{reference: +List<U32>, events: +List<AdapterEvent>}

type SignResult is Data:
  SignResult{
    reference: +List<U32>,
    txid: +List<U32>,
    tx: Tx.TransactionBytes,
    fee: U64.U64,
    events: +List<AdapterEvent>
  }

type CreateOutcome is Data:
  CreateOutcome{state: WalletState, result: CreateResult}

type SignOutcome is Data:
  SignOutcome{state: WalletState, result: SignResult}

type InternalizeOutcome is Data:
  InternalizeOutcome{state: WalletState, txid: +List<U32>, events: +List<AdapterEvent>}

# ------------------------------------------------------------------------------
# Local boolean, exact byte equality, and outpoint helpers
# ------------------------------------------------------------------------------

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          True{}
        case _:
          False{}
    case +x <> xt:
      match b:
        case Nil{}:
          False{}
        case +y <> yt:
          andb(U32.is_eq(x, y), bytes_eq(xt, yt))

def mem_ref(+xs: +List<+List<U32>>, +ref: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(bytes_eq(h, ref), mem_ref(t, ref))

def outpoint_eq(+a: Prevout.Outpoint, +b: Prevout.Outpoint) -> Bool:
  match a:
    case Prevout.Outpoint{ta, ia}:
      match b:
        case Prevout.Outpoint{tb, ib}:
          andb(bytes_eq(ta, tb), U32.is_eq(ia, ib))

def mem_outpoint(+xs: +List<Prevout.Outpoint>, +op: Prevout.Outpoint) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(outpoint_eq(h, op), mem_outpoint(t, op))

def has_dup_outpoint(+xs: +List<Prevout.Outpoint>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(mem_outpoint(t, h), has_dup_outpoint(t))

def default_basket_bytes() -> +List<U32>:
  [100, 101, 102, 97, 117, 108, 116]

def empty_wallet_state() -> WalletState:
  WalletState{Nil{}, Nil{}, Nil{}, Nil{}}

# ------------------------------------------------------------------------------
# Reservation & tracked output queries and transitions
# ------------------------------------------------------------------------------

def pending_draft_reserves(+d: Draft, +op: Prevout.Outpoint) -> Bool:
  match d:
    case Draft{_, _, _, reserved, _, state}:
      match state:
        case Pending{}:
          mem_outpoint(reserved, op)
        case Signed{}:
          False{}
        case Aborted{}:
          False{}

def any_pending_reserves_op(+drafts: +List<Draft>, +op: Prevout.Outpoint) -> Bool:
  match drafts:
    case Nil{}:
      False{}
    case +d <> rest:
      or_bool(pending_draft_reserves(d, op), any_pending_reserves_op(rest, op))

def any_pending_conflict(+drafts: +List<Draft>, +ops: +List<Prevout.Outpoint>) -> Bool:
  match ops:
    case Nil{}:
      False{}
    case +op <> rest:
      or_bool(any_pending_reserves_op(drafts, op), any_pending_conflict(drafts, rest))

def pending_draft_for_ref(+d: Draft, +ref: +List<U32>) -> Bool:
  match d:
    case Draft{dref, _, _, _, _, state}:
      match state:
        case Pending{}:
          bytes_eq(dref, ref)
        case Signed{}:
          False{}
        case Aborted{}:
          False{}

def has_pending_draft_for(+drafts: +List<Draft>, +ref: +List<U32>) -> Bool:
  match drafts:
    case Nil{}:
      False{}
    case +d <> rest:
      or_bool(pending_draft_for_ref(d, ref), has_pending_draft_for(rest, ref))

def status_reserved_for(status: OutputStatus, +ref: +List<U32>) -> Bool:
  match status:
    case Reserved{dref}:
      bytes_eq(dref, ref)
    case ChainObserved{local, _, _}:
      status_reserved_for(local, ref)
    case _:
      False{}

def output_reserved_for(+o: TrackedOutput, +ref: +List<U32>) -> Bool:
  match o:
    case TrackedOutput{_, _, _, _, _, _, status}:
      status_reserved_for(status, ref)

def has_output_reserved_for(+outputs: +List<TrackedOutput>, +ref: +List<U32>) -> Bool:
  match outputs:
    case Nil{}:
      False{}
    case +o <> rest:
      or_bool(output_reserved_for(o, ref), has_output_reserved_for(rest, ref))

def tx_input_outpoints(+inputs: +List<Tx.TxInBytes>) -> +List<Prevout.Outpoint>:
  match inputs:
    case Nil{}:
      Nil{}
    case Tx.TxInBytes{prevout, _, _} <> rest:
      Con{prevout, tx_input_outpoints(rest)}

# N04/A03: the reserved set drives overlap guards and output reservation while
# the draft transaction decides what is actually spent; they must agree.
def outpoints_match(+a: +List<Prevout.Outpoint>, +b: +List<Prevout.Outpoint>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case Con{+x, xs} Con{+y, ys}:
      outpoint_eq(x, y) && outpoints_match(xs, ys)
    case _ _:
      False{}

def reserved_matches_draft(+draft_tx: Tx.TransactionBytes, +reserved: +List<Prevout.Outpoint>) -> Bool:
  match draft_tx:
    case Tx.TransactionBytes{_, +inputs, _, _}:
      outpoints_match(tx_input_outpoints(inputs), reserved)

def tracked_outpoint_of(+o: TrackedOutput) -> Prevout.Outpoint:
  match o:
    case TrackedOutput{op, _, _, _, _, _, _}:
      op

def has_tracked_outpoint(+outputs: +List<TrackedOutput>, +op: Prevout.Outpoint) -> Bool:
  match outputs:
    case Nil{}:
      False{}
    case +o <> rest:
      or_bool(outpoint_eq(tracked_outpoint_of(o), op), has_tracked_outpoint(rest, op))

def check_tracked_output_status(+status: OutputStatus) -> Result<&2, &2, ActionError, Unit>:
  match status:
    case Unspent{}:
      Done{Unit{}}
    case Reserved{_}:
      Fail{OutpointAlreadyReserved{}}
    case Spent{}:
      Fail{OutpointNotSpendable{}}
    case ChainObserved{local, _, spending}:
      match spending:
        case None{}:
          check_tracked_output_status(local)
        case Some{_}:
          Fail{OutpointNotSpendable{}}

def check_tracked_one_step(hit: Bool, +status: OutputStatus, +rest_res: Result<&2, &2, ActionError, Unit>) -> Result<&2, &2, ActionError, Unit>:
  match hit:
    case True{}:
      check_tracked_output_status(status)
    case False{}:
      rest_res

def check_tracked_for_op(+outputs: +List<TrackedOutput>, +op: Prevout.Outpoint) -> Result<&2, &2, ActionError, Unit>:
  match outputs:
    case Nil{}:
      Done{Unit{}}
    case +o <> rest:
      match o:
        case TrackedOutput{oop, _, _, _, _, _, status}:
          check_tracked_one_step(outpoint_eq(oop, op), status, check_tracked_for_op(rest, op))

def check_tracked_combine(head_res: Result<&2, &2, ActionError, Unit>, +rest_res: Result<&2, &2, ActionError, Unit>) -> Result<&2, &2, ActionError, Unit>:
  match head_res:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      rest_res

def check_tracked_reservable(+outputs: +List<TrackedOutput>, +ops: +List<Prevout.Outpoint>) -> Result<&2, &2, ActionError, Unit>:
  match ops:
    case Nil{}:
      Done{Unit{}}
    case +op <> rest:
      check_tracked_combine(check_tracked_for_op(outputs, op), check_tracked_reservable(outputs, rest))

def replace_local_status(status: OutputStatus, local: OutputStatus) -> OutputStatus:
  match status:
    case ChainObserved{_, funding, spending}:
      ChainObserved{local, funding, spending}
    case _:
      local

def observed_spend(status: OutputStatus) -> Bool:
  match status:
    case ChainObserved{_, _, Some{_}}:
      True{}
    case _:
      False{}

# Reclaim outputs can be selected only with current canonical inclusion.
def protected_anchor_tag() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 97, 110, 99, 104, 111, 114]

def reclaim_confirmation_tag() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 114, 101, 99, 108, 97, 105, 109]

def inclusion_missing(status: OutputStatus) -> Bool:
  match status:
    case ChainObserved{_, Some{_}, _}: False{}
    case _: True{}

def reclaim_needs_confirmation(tags: +List<+List<U32>>, status: OutputStatus) -> Bool:
  mem_ref(tags, reclaim_confirmation_tag()) && inclusion_missing(status)

def any_chain_conflict(outputs: +List<TrackedOutput>, +inputs: +List<Prevout.Outpoint>) -> Bool:
  match outputs:
    case Nil{}:
      False{}
    case TrackedOutput{op, _, _, _, +tags, _, +status} <> rest:
      or_bool((observed_spend(status) || reclaim_needs_confirmation(tags, status) || mem_ref(tags, protected_anchor_tag())) && mem_outpoint(inputs, op),
        any_chain_conflict(rest, inputs))

def draft_conflicts_with_chain(state: WalletState, tx: Tx.TransactionBytes) -> Bool:
  match state tx:
    case WalletState{_, _, outputs, _} Tx.TransactionBytes{_, inputs, _, _}:
      any_chain_conflict(outputs, tx_input_outpoints(inputs))

def reserve_one_output(hit: Bool, +o: TrackedOutput, +ref: +List<U32>) -> TrackedOutput:
  match hit:
    case False{}:
      o
    case True{}:
      match o:
        case TrackedOutput{op, sats, script, basket, tags, ci, status}:
          TrackedOutput{op, sats, script, basket, tags, ci, replace_local_status(status, Reserved{ref})}

def reserve_tracked_outputs(+outputs: +List<TrackedOutput>, +ops: +List<Prevout.Outpoint>, +ref: +List<U32>) -> +List<TrackedOutput>:
  match outputs:
    case Nil{}:
      Nil{}
    case +o <> rest:
      Con{reserve_one_output(mem_outpoint(ops, tracked_outpoint_of(o)), o, ref), reserve_tracked_outputs(rest, ops, ref)}

def release_reserved_pick(is_match: Bool, +dref: +List<U32>) -> OutputStatus:
  match is_match:
    case True{}:
      Unspent{}
    case False{}:
      Reserved{dref}

def release_one_status(+status: OutputStatus, +ref: +List<U32>) -> OutputStatus:
  match status:
    case Unspent{}:
      Unspent{}
    case Spent{}:
      Spent{}
    case Reserved{dref}:
      release_reserved_pick(bytes_eq(dref, ref), dref)
    case ChainObserved{local, funding, spending}:
      ChainObserved{release_one_status(local, ref), funding, spending}

def release_one_output(+o: TrackedOutput, +ref: +List<U32>) -> TrackedOutput:
  match o:
    case TrackedOutput{op, sats, script, basket, tags, ci, status}:
      TrackedOutput{op, sats, script, basket, tags, ci, release_one_status(status, ref)}

def release_tracked_outputs(+outputs: +List<TrackedOutput>, +ref: +List<U32>) -> +List<TrackedOutput>:
  match outputs:
    case Nil{}:
      Nil{}
    case +o <> rest:
      Con{release_one_output(o, ref), release_tracked_outputs(rest, ref)}

def mark_spent_one(hit: Bool, +o: TrackedOutput) -> TrackedOutput:
  match hit:
    case False{}:
      o
    case True{}:
      match o:
        case TrackedOutput{op, sats, script, basket, tags, ci, status}:
          TrackedOutput{op, sats, script, basket, tags, ci, replace_local_status(status, Spent{})}

def mark_outputs_spent(+outputs: +List<TrackedOutput>, +spent_ops: +List<Prevout.Outpoint>) -> +List<TrackedOutput>:
  match outputs:
    case Nil{}:
      Nil{}
    case +o <> rest:
      Con{mark_spent_one(mem_outpoint(spent_ops, tracked_outpoint_of(o)), o), mark_outputs_spent(rest, spent_ops)}

# ------------------------------------------------------------------------------
# Draft lookup and updates
# ------------------------------------------------------------------------------

def draft_ref_of(+d: Draft) -> +List<U32>:
  match d:
    case Draft{ref, _, _, _, _, _}:
      ref

def find_draft.step(+found: Maybe<&2, Draft>, is_match: Bool, +d: Draft) -> Maybe<&2, Draft>:
  match is_match:
    case True{}:
      Some{d}
    case False{}:
      found

def find_draft.go(+drafts: +List<Draft>, +ref: +List<U32>, +found: Maybe<&2, Draft>) -> Maybe<&2, Draft>:
  match drafts:
    case Nil{}:
      found
    case +d <> rest:
      find_draft.go(rest, ref, find_draft.step(found, bytes_eq(draft_ref_of(d), ref), d))

def find_draft(+drafts: +List<Draft>, +ref: +List<U32>) -> Maybe<&2, Draft>:
  find_draft.go(drafts, ref, None{})

def mark_draft_aborted_one(is_match: Bool, +d: Draft) -> Draft:
  match is_match:
    case False{}:
      d
    case True{}:
      match d:
        case Draft{dref, tx, sources, _, new_outputs, _}:
          Draft{dref, tx, sources, Nil{}, new_outputs, Aborted{}}

def mark_draft_aborted(+drafts: +List<Draft>, +ref: +List<U32>) -> +List<Draft>:
  match drafts:
    case Nil{}:
      Nil{}
    case +d <> rest:
      Con{mark_draft_aborted_one(bytes_eq(draft_ref_of(d), ref), d), mark_draft_aborted(rest, ref)}

def mark_draft_signed_one(is_match: Bool, +d: Draft, +signed_tx: Tx.TransactionBytes) -> Draft:
  match is_match:
    case False{}:
      d
    case True{}:
      match d:
        case Draft{dref, _, sources, reserved, new_outputs, _}:
          Draft{dref, signed_tx, sources, reserved, new_outputs, Signed{}}

def mark_draft_signed(+drafts: +List<Draft>, +ref: +List<U32>, +signed_tx: Tx.TransactionBytes) -> +List<Draft>:
  match drafts:
    case Nil{}:
      Nil{}
    case +d <> rest:
      Con{mark_draft_signed_one(bytes_eq(draft_ref_of(d), ref), d, signed_tx), mark_draft_signed(rest, ref, signed_tx)}

def drafts_has_ref(+drafts: +List<Draft>, +ref: +List<U32>) -> Bool:
  match drafts:
    case Nil{}:
      False{}
    case +d <> rest:
      or_bool(bytes_eq(draft_ref_of(d), ref), drafts_has_ref(rest, ref))

# ------------------------------------------------------------------------------
# sendWith validation and noSend txid queue helpers (BRC-100)
# ------------------------------------------------------------------------------

def txid_32_ok(+txid: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, txid), 32n)

def all_send_with_known(+send_with: +List<+List<U32>>, +no_send_txids: +List<+List<U32>>) -> Bool:
  match send_with:
    case Nil{}:
      True{}
    case +tid <> rest:
      andb(andb(txid_32_ok(tid), mem_ref(no_send_txids, tid)), all_send_with_known(rest, no_send_txids))

def send_with_valid(+no_send: Bool, +send_with: +List<+List<U32>>, +no_send_txids: +List<+List<U32>>) -> Bool:
  match no_send:
    case True{}:
      match send_with:
        case Nil{}:
          True{}
        case _ <> _:
          False{}
    case False{}:
      match send_with:
        case Nil{}:
          True{}
        case _ <> _:
          all_send_with_known(send_with, no_send_txids)

def remove_txids_step(+h: +List<U32>, drop: Bool, +rest: +List<+List<U32>>) -> +List<+List<U32>>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{h, rest}

def remove_txids(+xs: +List<+List<U32>>, +to_remove: +List<+List<U32>>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      remove_txids_step(h, mem_ref(to_remove, h), remove_txids(t, to_remove))

# BRC-100 createAction may publish a batch without constructing a transaction.
def distinct_send_with(+txids: +List<+List<U32>>) -> Bool:
  match txids:
    case Nil{}:
      True{}
    case +txid <> tail:
      andb(notb(mem_ref(tail, txid)), distinct_send_with(tail))

def held_parents_in_batch(+inputs: +List<Tx.TxInBytes>, +held: +List<+List<U32>>, +batch: +List<+List<U32>>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Tx.TxInBytes{Prevout.Outpoint{+parent, _}, _, _} <> rest:
      andb(or_bool(notb(mem_ref(held, parent)), mem_ref(batch, parent)), held_parents_in_batch(rest, held, batch))

def held_batch_member(+tx: Tx.TransactionBytes, +held: +List<+List<U32>>, +batch: +List<+List<U32>>) -> Bool:
  match tx:
    case Tx.TransactionBytes{_, +ins, _, _}:
      or_bool(notb(mem_ref(batch, Tx.txid(tx))), held_parents_in_batch(ins, held, batch))

def held_batch_closed(+drafts: +List<Draft>, +held: +List<+List<U32>>, +batch: +List<+List<U32>>) -> Bool:
  match drafts:
    case Nil{}:
      True{}
    case Draft{_, +tx, _, _, _, Signed{}} <> rest:
      andb(held_batch_member(tx, held, batch), held_batch_closed(rest, held, batch))
    case _ <> rest:
      held_batch_closed(rest, held, batch)

def publication_valid(drafts: +List<Draft>, +held: +List<+List<U32>>, +batch: +List<+List<U32>>) -> Bool:
  match batch:
    case Nil{}: True{}
    case _ <> _:
      distinct_send_with(batch) && all_send_with_known(batch, held) && held_batch_closed(drafts, held, batch)

def draft_publication_valid(state: WalletState, tx: Tx.TransactionBytes, no_send: Bool, +batch: +List<+List<U32>>) -> Bool:
  match state tx no_send:
    case _ _ True{}: send_with_valid(True{}, batch, [])
    case WalletState{drafts, _, _, +held} Tx.TransactionBytes{_, inputs, _, _} False{}:
      publication_valid(drafts, held, batch) && held_parents_in_batch(inputs, held, batch)

def release_held.checked(ok: Bool, +drafts: +List<Draft>, +released: +List<+List<U32>>, +outputs: +List<TrackedOutput>, +held: +List<+List<U32>>, +batch: +List<+List<U32>>) -> Result<&2, &2, ActionError, WalletState>:
  match ok:
    case False{}:
      Fail{InvalidSendWith{}}
    case True{}:
      Done{WalletState{drafts, released, outputs, remove_txids(held, batch)}}

def release_held(+state: WalletState, +batch: +List<+List<U32>>) -> Result<&2, &2, ActionError, WalletState>:
  match state batch:
    case _ Nil{}:
      Fail{InvalidSendWith{}}
    case WalletState{+drafts, released, outputs, +held} _:
      +ok = publication_valid(drafts, held, batch)
      release_held.checked(ok, drafts, released, outputs, held, batch)

def sign_delivery_events(+no_send: Bool, +send_with: +List<+List<U32>>, +txid: +List<U32>) -> +List<AdapterEvent>:
  match no_send:
    case True{}:
      [NoSend{txid}]
    case False{}:
      match send_with:
        case Nil{}:
          [Broadcast{txid}]
        case _ <> _:
          [SendWith{List.append(&2, +List<U32>, send_with, [txid])}]

def update_no_send_txids(+no_send: Bool, +send_with: +List<+List<U32>>, +no_send_txids: +List<+List<U32>>, +txid: +List<U32>) -> +List<+List<U32>>:
  match no_send:
    case True{}:
      List.append(&2, +List<U32>, no_send_txids, [txid])
    case False{}:
      remove_txids(no_send_txids, send_with)

# ------------------------------------------------------------------------------
# BEEF source extraction helpers (called only after SpvPackage verification)
# ------------------------------------------------------------------------------

def extract_v2_record_sources(v2: BeefWire.BeefV2) -> +List<Value.SourceOutput>:
  BeefOps.sources(v2)

def extract_v2_sources(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> +List<Value.SourceOutput>:
  match r:
    case Done{v2}:
      extract_v2_record_sources(v2)
    case Fail{_}:
      Nil{}

def extract_v1_sources(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> +List<Value.SourceOutput>:
  match r:
    case Done{v1}:
      extract_v2_record_sources(Graph.project_v1(v1))
    case Fail{_}:
      Nil{}

def extract_beef_bytes_sources(+bytes: +List<U32>) -> +List<Value.SourceOutput>:
  match bytes:
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      extract_v1_sources(BeefWire.deserialize_checked(bytes))
    case _:
      extract_v2_sources(BeefWire.deserialize_v2_checked(bytes))

# ------------------------------------------------------------------------------
# createAction: real inputBEEF verification + reservation exclusion
# ------------------------------------------------------------------------------

def create_action.finalize.correspondence(ok: Bool, +state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match ok:
    case False{}:
      Fail{OutpointNotSpendable{}}
    case True{}:
      match state:
        case WalletState{+drafts, +released, +outputs, +no_send_txids}:
          +outputs2 = reserve_tracked_outputs(outputs, reserved, ref)
          Done{CreateOutcome{WalletState{List.append(&2, Draft, drafts, [Draft{ref, draft_tx, sources, reserved, new_outputs, Pending{}}]), released, outputs2, no_send_txids}, CreateResult{ref, Nil{}}}}

def create_action.finalize(+state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  create_action.finalize.correspondence(reserved_matches_draft(draft_tx, reserved), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

def create_action.chain_gate(conflict: Bool, state: WalletState, ref: +List<U32>, tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, reserved: +List<Prevout.Outpoint>, outputs: +List<DraftOutputSpec>, no_send: Bool, send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match conflict:
    case True{}:
      Fail{OutpointNotSpendable{}}
    case False{}:
      create_action.finalize(state, ref, tx, sources, reserved, outputs, no_send, send_with)

def create_action.tracked_gate(tracked_res: Result<&2, &2, ActionError, Unit>, +state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match tracked_res:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      create_action.chain_gate(draft_conflicts_with_chain(state, draft_tx), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

def create_action.conflict_gate(has_conflict: Bool, +state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match has_conflict:
    case True{}:
      Fail{OutpointAlreadyReserved{}}
    case False{}:
      match state:
        case WalletState{_, _, +outputs, _}:
          create_action.tracked_gate(check_tracked_reservable(outputs, reserved), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

def create_action.dup_reserved_gate(has_dup: Bool, +state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match has_dup:
    case True{}:
      Fail{DuplicateReservedInput{}}
    case False{}:
      match state:
        case WalletState{+drafts, _, _, _}:
          create_action.conflict_gate(any_pending_conflict(drafts, reserved), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

def create_action.dup_ref_gate(is_dup: Bool, +state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match is_dup:
    case True{}:
      Fail{DuplicateReference{}}
    case False{}:
      create_action.dup_reserved_gate(has_dup_outpoint(reserved), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

def create_action.send_with_gate(sw_ok: Bool, +state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match sw_ok:
    case False{}:
      Fail{InvalidSendWith{}}
    case True{}:
      match state:
        case WalletState{+drafts, +released, _, _}:
          create_action.dup_ref_gate(or_bool(drafts_has_ref(drafts, ref), mem_ref(released, ref)), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

def create_action.core(+state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match state:
    case WalletState{_, _, _, +no_send_txids}:
      create_action.send_with_gate(send_with_valid(no_send, send_with, no_send_txids), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

def create_action.beef_checked(spv_res: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, +beef_sources: +List<Value.SourceOutput>, +state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match spv_res:
    case Fail{e}:
      Fail{InvalidBeef{e}}
    case Done{_}:
      create_action.core(state, ref, draft_tx, List.append(&2, Value.SourceOutput, beef_sources, sources), reserved, new_outputs, no_send, send_with)

def create_action(+state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +input_beef: Maybe<&2, +List<U32>>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match input_beef:
    case None{}:
      create_action.core(state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)
    case Some{+beef_bytes}:
      create_action.beef_checked(SpvPackage.verify_beef_spv(beef_bytes, view, policy), extract_beef_bytes_sources(beef_bytes), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)

# Proven funding for a wallet-selected draft. Its inputs determine reservations,
# and only verified BEEF may supply their amounts and locking scripts.
def create_proven.resolved(resolved: Result<&2, &2, Value.TxValueError, +List<Tx.TxOutBytes>>, state: WalletState, ref: +List<U32>, tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, reserved: +List<Prevout.Outpoint>, outputs: +List<DraftOutputSpec>, no_send: Bool, send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match resolved:
    case Fail{e}:
      Fail{InvalidBeef{SpvPackage.ValueFailure{e}}}
    case Done{_}:
      create_action.core(state, ref, tx, sources, reserved, outputs, no_send, send_with)

def create_proven.verified(checked: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, state: WalletState, ref: +List<U32>, tx: Tx.TransactionBytes, beef: +List<U32>, outputs: +List<DraftOutputSpec>, no_send: Bool, send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match checked:
    case Fail{e}:
      Fail{InvalidBeef{e}}
    case Done{_}:
      match tx:
        case Tx.TransactionBytes{ver, +inputs, outs, lock}:
          +sources = extract_beef_bytes_sources(beef)
          create_proven.resolved(Value.resolve_inputs(inputs, sources), state, ref, Tx.TransactionBytes{ver, inputs, outs, lock}, sources, tx_input_outpoints(inputs), outputs, no_send, send_with)

def create_proven_action(state: WalletState, ref: +List<U32>, tx: Tx.TransactionBytes, +beef: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, outputs: +List<DraftOutputSpec>, no_send: Bool, send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  create_proven.verified(SpvPackage.verify_beef_spv(beef, view, policy), state, ref, tx, beef, outputs, no_send, send_with)

# ------------------------------------------------------------------------------
# signAction: apply spends, verify via Interpreter/SigOps/SpvPackage, update
# spent & newly created outputs, honor noSend / sendWith
# ------------------------------------------------------------------------------

def spend_index_of(+sp: InputSpend) -> U32:
  match sp:
    case InputSpend{idx, _, _}:
      idx

def find_spend_step(+found: Maybe<&2, InputSpend>, is_match: Bool, +sp: InputSpend) -> Maybe<&2, InputSpend>:
  match is_match:
    case True{}:
      Some{sp}
    case False{}:
      found

def find_spend.go(+spends: +List<InputSpend>, +idx: U32, +found: Maybe<&2, InputSpend>) -> Maybe<&2, InputSpend>:
  match spends:
    case Nil{}:
      found
    case +sp <> rest:
      find_spend.go(rest, idx, find_spend_step(found, U32.is_eq(spend_index_of(sp), idx), sp))

def find_spend(+spends: +List<InputSpend>, +idx: U32) -> Maybe<&2, InputSpend>:
  find_spend.go(spends, idx, None{})

def mem_spend_idx(+spends: +List<InputSpend>, +idx: U32) -> Bool:
  match spends:
    case Nil{}:
      False{}
    case +sp <> rest:
      or_bool(U32.is_eq(spend_index_of(sp), idx), mem_spend_idx(rest, idx))

def spends_valid_go(+spends: +List<InputSpend>, +input_count: U32) -> Bool:
  match spends:
    case Nil{}:
      True{}
    case +sp <> +rest:
      andb(andb(U32.is_lt(spend_index_of(sp), input_count), notb(mem_spend_idx(rest, spend_index_of(sp)))), spends_valid_go(rest, input_count))

def pick_sequence(orig: U32, +opt: Maybe<&2, U32>) -> U32:
  match opt:
    case None{}:
      orig
    case Some{s}:
      s

def apply_spend_to_input(+msp: Maybe<&2, InputSpend>, +inp: Tx.TxInBytes) -> Tx.TxInBytes:
  match msp:
    case None{}:
      inp
    case Some{InputSpend{_, unlock, seq_opt}}:
      match inp:
        case Tx.TxInBytes{prevout, _, orig_seq}:
          Tx.TxInBytes{prevout, unlock, pick_sequence(orig_seq, seq_opt)}

def apply_spends_inputs(+inputs: +List<Tx.TxInBytes>, +idx: U32, +spends: +List<InputSpend>) -> +List<Tx.TxInBytes>:
  match inputs:
    case Nil{}:
      Nil{}
    case +inp <> rest:
      Con{apply_spend_to_input(find_spend(spends, idx), inp), apply_spends_inputs(rest, U32.add(idx, 1), spends)}

def apply_spends_checked(ok: Bool, +tx: Tx.TransactionBytes, +spends: +List<InputSpend>) -> Result<&2, &2, ActionError, Tx.TransactionBytes>:
  match ok:
    case False{}:
      Fail{InvalidDraftTransaction{}}
    case True{}:
      match tx:
        case Tx.TransactionBytes{version, inputs, outputs, locktime}:
          Done{Tx.TransactionBytes{version, apply_spends_inputs(inputs, 0, spends), outputs, locktime}}

def apply_spends(+tx: Tx.TransactionBytes, +spends: +List<InputSpend>) -> Result<&2, &2, ActionError, Tx.TransactionBytes>:
  match tx:
    case Tx.TransactionBytes{_, +inputs, _, _}:
      apply_spends_checked(spends_valid_go(spends, U32.from_nat(List.length(&2, Tx.TxInBytes, inputs))), tx, spends)

def nth_tx_output_pick(is_match: Bool, +out: Tx.TxOutBytes, +rest_found: Maybe<&2, Tx.TxOutBytes>) -> Maybe<&2, Tx.TxOutBytes>:
  match is_match:
    case True{}:
      Some{out}
    case False{}:
      rest_found

def nth_tx_output_go(+outputs: +List<Tx.TxOutBytes>, +idx: U32, +target: U32) -> Maybe<&2, Tx.TxOutBytes>:
  match outputs:
    case Nil{}:
      None{}
    case +out <> rest:
      nth_tx_output_pick(U32.is_eq(idx, target), out, nth_tx_output_go(rest, U32.add(idx, 1), target))

def nth_tx_output(+outputs: +List<Tx.TxOutBytes>, +target: U32) -> Maybe<&2, Tx.TxOutBytes>:
  nth_tx_output_go(outputs, 0, target)

def build_new_tracked_sat(sat_res: Result<&2, &2, Value.TxValueError, U64.U64>, +txid: +List<U32>, +idx: U32, +script: +List<U32>, +basket: Maybe<&2, +List<U32>>, +tags: +List<+List<U32>>, +ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, ActionError, TrackedOutput>:
  match sat_res:
    case Fail{_}:
      Fail{InvalidDraftTransaction{}}
    case Done{sats}:
      Done{TrackedOutput{Prevout.Outpoint{txid, idx}, sats, script, basket, tags, ci, Unspent{}}}

def build_new_tracked_found(+found: Maybe<&2, Tx.TxOutBytes>, +txid: +List<U32>, +idx: U32, +basket: Maybe<&2, +List<U32>>, +tags: +List<+List<U32>>, +ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, ActionError, TrackedOutput>:
  match found:
    case None{}:
      Fail{OutputIndexOutOfRange{}}
    case Some{+tx_out}:
      match tx_out:
        case Tx.TxOutBytes{_, script}:
          build_new_tracked_sat(Value.sat_u64(tx_out), txid, idx, script, basket, tags, ci)

def build_new_tracked_one(+txid: +List<U32>, +tx_outs: +List<Tx.TxOutBytes>, +spec: DraftOutputSpec) -> Result<&2, &2, ActionError, TrackedOutput>:
  match spec:
    case DraftOutputSpec{+idx, basket, tags, ci}:
      build_new_tracked_found(nth_tx_output(tx_outs, idx), txid, idx, basket, tags, ci)

def build_new_tracked_join(one: Result<&2, &2, ActionError, TrackedOutput>, +rest: Result<&2, &2, ActionError, +List<TrackedOutput>>) -> Result<&2, &2, ActionError, +List<TrackedOutput>>:
  match one:
    case Fail{e}:
      Fail{e}
    case Done{o}:
      match rest:
        case Fail{e}:
          Fail{e}
        case Done{os}:
          Done{Con{o, os}}

def build_new_tracked(+txid: +List<U32>, +tx_outs: +List<Tx.TxOutBytes>, +specs: +List<DraftOutputSpec>) -> Result<&2, &2, ActionError, +List<TrackedOutput>>:
  match specs:
    case Nil{}:
      Done{Nil{}}
    case +sp <> rest:
      build_new_tracked_join(build_new_tracked_one(txid, tx_outs, sp), build_new_tracked(txid, tx_outs, rest))

def sign_action.commit(new_tracked: Result<&2, &2, ActionError, +List<TrackedOutput>>, +state: WalletState, +ref: +List<U32>, +signed_tx: Tx.TransactionBytes, +txid: +List<U32>, +fee: U64.U64, +reserved: +List<Prevout.Outpoint>, +spent_ops: +List<Prevout.Outpoint>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match new_tracked:
    case Fail{e}:
      Fail{e}
    case Done{added_outputs}:
      match state:
        case WalletState{+drafts, +released, +outputs, +no_send_txids}:
          +all_spent = List.append(&2, Prevout.Outpoint, reserved, spent_ops)
          +outputs2 = List.append(&2, TrackedOutput, mark_outputs_spent(outputs, all_spent), added_outputs)
          +drafts2 = mark_draft_signed(drafts, ref, signed_tx)
          +ns2 = update_no_send_txids(no_send, send_with, no_send_txids, txid)
          +events = sign_delivery_events(no_send, send_with, txid)
          Done{SignOutcome{WalletState{drafts2, released, outputs2, ns2}, SignResult{ref, txid, signed_tx, fee, events}}}

def sign_action.verified(v_res: Result<&2, &2, SpvPackage.PackageError, U64.U64>, +state: WalletState, +ref: +List<U32>, +signed_tx: Tx.TransactionBytes, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match v_res:
    case Fail{e}:
      Fail{ScriptVerificationFailed{e}}
    case Done{fee}:
      match signed_tx:
        case Tx.TransactionBytes{_, +inputs, +tx_outs, _}:
          +txid = Tx.txid(signed_tx)
          sign_action.commit(build_new_tracked(txid, tx_outs, new_outputs), state, ref, signed_tx, txid, fee, reserved, tx_input_outpoints(inputs), no_send, send_with)

def sign_action.applied(tx_res: Result<&2, &2, ActionError, Tx.TransactionBytes>, +state: WalletState, +ref: +List<U32>, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match tx_res:
    case Fail{e}:
      Fail{e}
    case Done{+signed_tx}:
      sign_action.verified(SpvPackage.verify_unmined(signed_tx, sources, policy), state, ref, signed_tx, reserved, new_outputs, no_send, send_with)

def sign_action.chain_gate(conflict: Bool, valid: Bool, +state: WalletState, ref: +List<U32>, +tx: Tx.TransactionBytes, spends: +List<InputSpend>, sources: +List<Value.SourceOutput>, reserved: +List<Prevout.Outpoint>, outputs: +List<DraftOutputSpec>, policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match conflict valid:
    case True{} _:
      Fail{OutpointNotSpendable{}}
    case False{} False{}:
      Fail{InvalidSendWith{}}
    case False{} True{}:
      sign_action.applied(apply_spends(tx, spends), state, ref, sources, reserved, outputs, policy, no_send, send_with)

# T07 (bsv-j64p.265): re-check at signing that the reserved set still equals
# the outpoints serialized in the draft transaction about to be signed. The
# createAction finalize gate (reserved_matches_draft) already refuses a
# mismatched pair at reservation time; this re-check closes the sign route
# for a Draft value assembled any other way, so the transaction actually
# committed by signing is the transaction whose inputs were reserved.
def sign_action.reserved_gate(ok: Bool, +state: WalletState, ref: +List<U32>, +tx: Tx.TransactionBytes, spends: +List<InputSpend>, sources: +List<Value.SourceOutput>, reserved: +List<Prevout.Outpoint>, new_outputs: +List<DraftOutputSpec>, policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match ok:
    case False{}:
      Fail{OutpointNotSpendable{}}
    case True{}:
      sign_action.chain_gate(draft_conflicts_with_chain(state, tx), draft_publication_valid(state, tx, no_send, send_with), state, ref, tx, spends, sources, reserved, new_outputs, policy, no_send, send_with)

def sign_action.found(+state: WalletState, +ref: +List<U32>, +spends: +List<InputSpend>, +policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>, +d: Draft) -> Result<&2, &2, ActionError, SignOutcome>:
  match d:
    case Draft{_, +tx, +sources, +reserved, +new_outputs, draft_state}:
      match draft_state:
        case Aborted{}:
          Fail{ReleasedReference{}}
        case Signed{}:
          Fail{InvalidTransition{}}
        case Pending{}:
          sign_action.reserved_gate(reserved_matches_draft(tx, reserved), state, ref, tx, spends, sources, reserved, new_outputs, policy, no_send, send_with)

def sign_action.lookup(+state: WalletState, +ref: +List<U32>, +spends: +List<InputSpend>, +policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>, +md: Maybe<&2, Draft>) -> Result<&2, &2, ActionError, SignOutcome>:
  match md:
    case None{}:
      Fail{UnknownReference{}}
    case Some{d}:
      sign_action.found(state, ref, spends, policy, no_send, send_with, d)

def sign_action.send_with_gate(sw_ok: Bool, +state: WalletState, +ref: +List<U32>, +spends: +List<InputSpend>, +policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match sw_ok:
    case False{}:
      Fail{InvalidSendWith{}}
    case True{}:
      match state:
        case WalletState{+drafts, _, _, _}:
          sign_action.lookup(state, ref, spends, policy, no_send, send_with, find_draft(drafts, ref))

def sign_action.released_gate(already: Bool, +state: WalletState, +ref: +List<U32>, +spends: +List<InputSpend>, +policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match already:
    case True{}:
      Fail{ReleasedReference{}}
    case False{}:
      match state:
        case WalletState{_, _, _, +no_send_txids}:
          sign_action.send_with_gate(send_with_valid(no_send, send_with, no_send_txids), state, ref, spends, policy, no_send, send_with)

def sign_action(+state: WalletState, +ref: +List<U32>, +spends: +List<InputSpend>, +policy: SpvPackage.PackagePolicy, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, SignOutcome>:
  match state:
    case WalletState{_, +released, _, _}:
      sign_action.released_gate(mem_ref(released, ref), state, ref, spends, policy, no_send, send_with)

# ------------------------------------------------------------------------------
# abortAction: releases the draft's reserved outputs and marks the ref released
# ------------------------------------------------------------------------------

def abort_action.finish(+d: Draft, +state: WalletState, +ref: +List<U32>) -> Result<&2, &2, ActionError, WalletState>:
  match d:
    case Draft{_, _, _, _, _, draft_state}:
      match draft_state:
        case Signed{}:
          Fail{InvalidTransition{}}
        case Aborted{}:
          Fail{ReleasedReference{}}
        case Pending{}:
          match state:
            case WalletState{+drafts, +released, +outputs, +no_send_txids}:
              +drafts2 = mark_draft_aborted(drafts, ref)
              +released2 = List.append(&2, +List<U32>, released, [ref])
              +outputs2 = release_tracked_outputs(outputs, ref)
              Done{WalletState{drafts2, released2, outputs2, no_send_txids}}

def abort_action.lookup(+state: WalletState, +ref: +List<U32>, +md: Maybe<&2, Draft>) -> Result<&2, &2, ActionError, WalletState>:
  match md:
    case None{}:
      Fail{UnknownReference{}}
    case Some{d}:
      abort_action.finish(d, state, ref)

def abort_action.released_gate(already: Bool, +state: WalletState, +ref: +List<U32>) -> Result<&2, &2, ActionError, WalletState>:
  match already:
    case True{}:
      Fail{ReleasedReference{}}
    case False{}:
      match state:
        case WalletState{+drafts, _, _, _}:
          abort_action.lookup(state, ref, find_draft(drafts, ref))

def abort_action(+state: WalletState, +ref: +List<U32>) -> Result<&2, &2, ActionError, WalletState>:
  match state:
    case WalletState{_, +released, _, _}:
      abort_action.released_gate(mem_ref(released, ref), state, ref)

# ------------------------------------------------------------------------------
# internalizeAction: real AtomicBeef + SpvPackage verification before
# BRC-29 (forSelf child P2PKH) and BRC-46 basket insertion
# ------------------------------------------------------------------------------

def find_subject_tx_step(is_match: Bool, +tx: Tx.TransactionBytes, +rest_found: Maybe<&2, Tx.TransactionBytes>) -> Maybe<&2, Tx.TransactionBytes>:
  match is_match:
    case True{}:
      Some{tx}
    case False{}:
      rest_found

def find_subject_tx(+records: +List<BeefWire.BeefV2Record>, +subject_txid: +List<U32>) -> Maybe<&2, Tx.TransactionBytes>:
  match records:
    case Nil{}:
      None{}
    case +rec <> rest:
      match rec:
        case BeefWire.RawBeefV2{+tx, _}:
          find_subject_tx_step(bytes_eq(Tx.txid(tx), subject_txid), tx, find_subject_tx(rest, subject_txid))
        case BeefWire.TxidOnlyV2{_}:
          find_subject_tx(rest, subject_txid)

def extract_atomic_subject(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>) -> Maybe<&2, Tx.TransactionBytes>:
  match parsed:
    case Fail{_}:
      None{}
    case Done{Atomic.AtomicParts{+subject_txid, +beef}}:
      match beef:
        case BeefWire.BeefV2{_, records}:
          find_subject_tx(records, subject_txid)

def brc29_eq_gate(ok: Bool) -> Result<&2, &2, ActionError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{Brc29Mismatch{}}

def brc29_verify_script(derived: Result<&2, &2, Common.Diagnostic, +List<U32>>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  match derived:
    case Fail{_}:
      Fail{InvalidRemittance{"BRC-29 key derivation failed"}}
    case Done{child_pub}:
      +expected_script = Templates.p2pkh_lock_bytes(Templates.P2pkhLock{Templates.hash160_of(child_pub)})
      brc29_eq_gate(bytes_eq(actual_script, expected_script))

def brc29_derive_for_self(key_res: Result<&2, &2, Common.Diagnostic, Common.KeyId>, proto_res: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, +wallet_priv: +List<U32>, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  match key_res:
    case Fail{_}:
      Fail{InvalidRemittance{"invalid BRC-29 key ID"}}
    case Done{key_id}:
      match proto_res:
        case Fail{_}:
          Fail{InvalidRemittance{"invalid BRC-29 protocol"}}
        case Done{proto}:
          brc29_verify_script(
            Brc43.derive_public_key_with_target(wallet_priv, Brc43.Invoice43{Brc43.Level2{}, proto, key_id}, Brc43.Explicit{sender_pub}, True{}),
            actual_script)

def brc29_check_output_unchecked.gate(parts_ok: Bool, +wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  match parts_ok:
    case False{}:
      Fail{InvalidRemittance{"invalid BRC-29 derivationPrefix or derivationSuffix"}}
    case True{}:
      brc29_derive_for_self(
        Brc43.make_key_id(String.append(prefix, String.append(" ", suffix))),
        Brc43.make_protocol_name("3241645161d8"),
        wallet_priv, sender_pub, actual_script)

def brc29_check_output_unchecked_profile(+wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  brc29_check_output_unchecked.gate(Brc29Enc.derivation_parts_ok(prefix, suffix), wallet_priv, prefix, suffix, sender_pub, actual_script)

def brc29_check_output_fixed_child.gate(is_197: Bool, +wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  match is_197:
    case False{}:
      Fail{InvalidRemittance{"not a BRC-197 fixed-child remittance"}}
    case True{}:
      brc29_check_output_unchecked_profile(wallet_priv, prefix, suffix, sender_pub, actual_script)

# Explicit opt-in verifier for BRC-197 transparent-listing fixed-child payouts
# (derivationPrefix="brc197", derivationSuffix="authority", counterparty=anyone=1*G).
def brc29_check_output_fixed_child(+wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  brc29_check_output_fixed_child.gate(Brc29Enc.is_brc197_fixed_child(prefix, suffix, sender_pub), wallet_priv, prefix, suffix, sender_pub, actual_script)

def brc29_check_output.gate(is_197: Bool, +wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  match is_197:
    case True{}:
      Fail{InvalidRemittance{"BRC-197 fixed-child output requires explicit opt-in"}}
    case False{}:
      brc29_check_output_unchecked_profile(wallet_priv, prefix, suffix, sender_pub, actual_script)

# Ordinary BRC-29 private-payment receipt check:
#  - enforces non-empty UTF-8 prefix & suffix with combined keyID <= 800 UTF-8 bytes
#    (matching Interface100.derivation_text_parts_ok and 0029.md:34-45,119-121);
#  - enforces BRC-29 (0029.md:32) MUST_NOT: rejects the BRC-197 fixed-child
#    triple ("brc197", "authority", anyone=1*G) unless explicitly verified via
#    brc29_check_output_fixed_child;
#  - preserves BRC-29 (0029.md:56-58): fixed prefix alone, "authority" alone,
#    and anyone (1*G) alone remain valid.
def brc29_check_output(+wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:
  brc29_check_output.gate(Brc29Enc.is_brc197_fixed_child(prefix, suffix, sender_pub), wallet_priv, prefix, suffix, sender_pub, actual_script)

def bytes_len_in_range(+bs: +List<U32>, +min_n: Nat, +max_n: Nat) -> Bool:
  +n = List.length(&2, U32, bs)
  andb(Nat.is_le(min_n, n), Nat.is_le(n, max_n))

def ci_ok(+ci: Maybe<&2, +List<U32>>) -> Bool:
  match ci:
    case None{}:
      True{}
    case Some{bs}:
      Nat.is_le(List.length(&2, U32, bs), 1000n)

def ascii_lower_byte.pick(is_upper: Bool, +b: U32) -> U32:
  match is_upper:
    case True{}:
      U32.add(b, 32)
    case False{}:
      b

def ascii_lower_byte(+b: U32) -> U32:
  ascii_lower_byte.pick(andb(U32.is_ge(b, 65), U32.is_le(b, 90)), b)

def is_ascii_ws(+b: U32) -> Bool:
  or_bool(U32.is_eq(b, 32), or_bool(U32.is_eq(b, 9), or_bool(U32.is_eq(b, 10), U32.is_eq(b, 13))))

def last_byte_not_ws(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +b <> Nil{}:
      notb(is_ascii_ws(b))
    case _ <> t:
      last_byte_not_ws(t)

def basket_head_not_ws(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +b <> _:
      notb(is_ascii_ws(b))

def bytes_starts_with_ci(+pfx: +List<U32>, +bs: +List<U32>) -> Bool:
  match pfx bs:
    case Nil{} _:
      True{}
    case _ <> _ Nil{}:
      False{}
    case +p <> pt +b <> bt:
      andb(U32.is_eq(ascii_lower_byte(b), p), bytes_starts_with_ci(pt, bt))

def bytes_eq_ci(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case +x <> xt +y <> yt:
      andb(U32.is_eq(ascii_lower_byte(x), y), bytes_eq_ci(xt, yt))
    case _ _:
      False{}

def utf8_ok(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

# BRC-46 (0046.md:23-25): 1..300 UTF-8 bytes, trimmed (no leading/trailing ASCII
# whitespace), excluding BRC-99 "p " prefix, internal "admin*" prefix, and
# BRC-29 "default" basket. O(1) prefix/empty checks precede full-list checks.
def brc46_basket_bytes_ok(+basket: +List<U32>) -> Bool:
  andb(basket_head_not_ws(basket),
    andb(notb(bytes_starts_with_ci([112, 32], basket)),
      andb(notb(bytes_starts_with_ci([97, 100, 109, 105, 110], basket)),
        andb(notb(bytes_eq_ci(basket, [100, 101, 102, 97, 117, 108, 116])),
          andb(last_byte_not_ws(basket),
            andb(bytes_len_in_range(basket, 1n, 300n),
              utf8_ok(Common.utf8_decode(basket))))))))

def brc46_ok_gate(ok: Bool) -> Result<&2, &2, ActionError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{InvalidRemittance{"invalid basket or customInstructions length"}}

def check_brc46_insertion(+basket: +List<U32>, +ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, ActionError, Unit>:
  brc46_ok_gate(andb(brc46_basket_bytes_ok(basket), ci_ok(ci)))

def internalize_brc29_checked(chk: Result<&2, &2, ActionError, Unit>, +op: Prevout.Outpoint, +sats: U64.U64, +script: +List<U32>) -> Result<&2, &2, ActionError, TrackedOutput>:
  match chk:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{TrackedOutput{op, sats, script, Some{default_basket_bytes()}, Nil{}, None{}, Unspent{}}}

def internalize_brc46_checked(chk: Result<&2, &2, ActionError, Unit>, +op: Prevout.Outpoint, +sats: U64.U64, +script: +List<U32>, +basket: +List<U32>, +tags: +List<+List<U32>>, +ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, ActionError, TrackedOutput>:
  match chk:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{TrackedOutput{op, sats, script, Some{basket}, tags, ci, Unspent{}}}

def internalize_one_sat(sat_res: Result<&2, &2, Value.TxValueError, U64.U64>, +txid: +List<U32>, +idx: U32, +script: +List<U32>, +protocol: InternalizeProtocol, +wallet_priv: +List<U32>) -> Result<&2, &2, ActionError, TrackedOutput>:
  match sat_res:
    case Fail{_}:
      Fail{InvalidDraftTransaction{}}
    case Done{sats}:
      match protocol:
        case WalletPayment{prefix, suffix, sender_pub}:
          internalize_brc29_checked(brc29_check_output(wallet_priv, prefix, suffix, sender_pub, script), Prevout.Outpoint{txid, idx}, sats, script)
        case BasketInsertion{+basket, +ci, tags}:
          internalize_brc46_checked(check_brc46_insertion(basket, ci), Prevout.Outpoint{txid, idx}, sats, script, basket, tags, ci)

def internalize_one_found(+found: Maybe<&2, Tx.TxOutBytes>, +txid: +List<U32>, +idx: U32, +protocol: InternalizeProtocol, +wallet_priv: +List<U32>) -> Result<&2, &2, ActionError, TrackedOutput>:
  match found:
    case None{}:
      Fail{OutputIndexOutOfRange{}}
    case Some{+tx_out}:
      match tx_out:
        case Tx.TxOutBytes{_, script}:
          internalize_one_sat(Value.sat_u64(tx_out), txid, idx, script, protocol, wallet_priv)

def internalize_one_dup(dup: Bool, +txid: +List<U32>, +tx_outs: +List<Tx.TxOutBytes>, +idx: U32, +protocol: InternalizeProtocol, +wallet_priv: +List<U32>) -> Result<&2, &2, ActionError, TrackedOutput>:
  match dup:
    case True{}:
      Fail{DuplicateReservedInput{}}
    case False{}:
      internalize_one_found(nth_tx_output(tx_outs, idx), txid, idx, protocol, wallet_priv)

def internalize_one_out(+existing: +List<TrackedOutput>, +txid: +List<U32>, +tx_outs: +List<Tx.TxOutBytes>, +wallet_priv: +List<U32>, +spec: InternalizeOutputSpec) -> Result<&2, &2, ActionError, TrackedOutput>:
  match spec:
    case InternalizeOutputSpec{+idx, protocol}:
      internalize_one_dup(has_tracked_outpoint(existing, Prevout.Outpoint{txid, idx}), txid, tx_outs, idx, protocol, wallet_priv)

def internalize_spec_idx(+s: InternalizeOutputSpec) -> U32:
  match s:
    case InternalizeOutputSpec{idx, _}:
      idx

def has_dup_internalize_idx(+specs: +List<InternalizeOutputSpec>, +idx: U32) -> Bool:
  match specs:
    case Nil{}:
      False{}
    case +s <> rest:
      or_bool(U32.is_eq(internalize_spec_idx(s), idx), has_dup_internalize_idx(rest, idx))

def internalize_specs_dup_free(+specs: +List<InternalizeOutputSpec>) -> Bool:
  match specs:
    case Nil{}:
      True{}
    case +s <> +rest:
      andb(notb(has_dup_internalize_idx(rest, internalize_spec_idx(s))), internalize_specs_dup_free(rest))

def internalize_all_join(one: Result<&2, &2, ActionError, TrackedOutput>, +rest: Result<&2, &2, ActionError, +List<TrackedOutput>>) -> Result<&2, &2, ActionError, +List<TrackedOutput>>:
  match one:
    case Fail{e}:
      Fail{e}
    case Done{o}:
      match rest:
        case Fail{e}:
          Fail{e}
        case Done{os}:
          Done{Con{o, os}}

def internalize_all(+existing: +List<TrackedOutput>, +txid: +List<U32>, +tx_outs: +List<Tx.TxOutBytes>, +wallet_priv: +List<U32>, +specs: +List<InternalizeOutputSpec>) -> Result<&2, &2, ActionError, +List<TrackedOutput>>:
  match specs:
    case Nil{}:
      Done{Nil{}}
    case +sp <> rest:
      internalize_all_join(internalize_one_out(existing, txid, tx_outs, wallet_priv, sp), internalize_all(existing, txid, tx_outs, wallet_priv, rest))

def internalize_action.commit(staged: Result<&2, &2, ActionError, +List<TrackedOutput>>, +state: WalletState, +txid: +List<U32>) -> Result<&2, &2, ActionError, InternalizeOutcome>:
  match staged:
    case Fail{e}:
      Fail{e}
    case Done{added}:
      match state:
        case WalletState{+drafts, +released, +outputs, +no_send_txids}:
          Done{InternalizeOutcome{WalletState{drafts, released, List.append(&2, TrackedOutput, outputs, added), no_send_txids}, txid, [StoreInternalized{txid}]}}

def internalize_action.subject(dup_ok: Bool, +msub: Maybe<&2, Tx.TransactionBytes>, +state: WalletState, +txid: +List<U32>, +wallet_priv: +List<U32>, +specs: +List<InternalizeOutputSpec>) -> Result<&2, &2, ActionError, InternalizeOutcome>:
  match dup_ok:
    case False{}:
      Fail{DuplicateReservedInput{}}
    case True{}:
      match msub:
        case None{}:
          Fail{InvalidBeef{SpvPackage.MissingRecords{}}}
        case Some{Tx.TransactionBytes{_, _, tx_outs, _}}:
          match state:
            case WalletState{_, _, +outputs, _}:
              internalize_action.commit(internalize_all(outputs, txid, tx_outs, wallet_priv, specs), state, txid)

def internalize_action.spv_checked(spv_res: Result<&2, &2, SpvPackage.PackageError, SpvPackage.ReceiptResult>, +atomic_bytes: +List<U32>, +state: WalletState, +wallet_priv: +List<U32>, +specs: +List<InternalizeOutputSpec>) -> Result<&2, &2, ActionError, InternalizeOutcome>:
  match spv_res:
    case Fail{e}:
      Fail{InvalidBeef{e}}
    case Done{SpvPackage.ReceiptVerified{+txid, _, _}}:
      internalize_action.subject(internalize_specs_dup_free(specs), extract_atomic_subject(Atomic.atomic_parse(atomic_bytes)), state, txid, wallet_priv, specs)
    case Done{SpvPackage.ConfirmedInclusionVerified{+txid, _}}:
      internalize_action.subject(internalize_specs_dup_free(specs), extract_atomic_subject(Atomic.atomic_parse(atomic_bytes)), state, txid, wallet_priv, specs)

def internalize_action(+state: WalletState, +atomic_beef_bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +wallet_identity_priv: +List<U32>, +outputs: +List<InternalizeOutputSpec>) -> Result<&2, &2, ActionError, InternalizeOutcome>:
  internalize_action.spv_checked(SpvPackage.verify_atomic_internalize_default(atomic_beef_bytes, view, policy), atomic_beef_bytes, state, wallet_identity_priv, outputs)

# ==============================================================================
# BRC-46 relinquishOutput: remove basket tracking without spending the output
# ==============================================================================

type RelinquishStep is Data:
  RelinquishStep{found: Bool, outputs: +List<TrackedOutput>}

def basket_matches_some(mb: Maybe<&2, +List<U32>>, +target: +List<U32>) -> Bool:
  match mb:
    case None{}: False{}
    case Some{b}: bytes_eq(b, target)

def relinquish_scan.hit(hit: Bool, +h: TrackedOutput, +rest: RelinquishStep) -> RelinquishStep:
  match hit h rest:
    case True{} TrackedOutput{op, sats, lock, _, tags, ci, st} RelinquishStep{_, tail}:
      RelinquishStep{True{}, Con{TrackedOutput{op, sats, lock, None{}, tags, ci, st}, tail}}
    case False{} _ RelinquishStep{found, tail}:
      RelinquishStep{found, Con{h, tail}}

def relinquish_scan(+outs: +List<TrackedOutput>, +basket: +List<U32>, +target: Prevout.Outpoint) -> RelinquishStep:
  match outs:
    case Nil{}:
      RelinquishStep{False{}, Nil{}}
    case +h <> t:
      match h:
        case TrackedOutput{op, _, _, mb, _, _, _}:
          relinquish_scan.hit(andb(outpoint_eq(op, target), basket_matches_some(mb, basket)), h, relinquish_scan(t, basket, target))

def relinquish_output.finish(step: RelinquishStep, +drafts: +List<Draft>, +released: +List<+List<U32>>, +no_send: +List<+List<U32>>) -> Result<&2, &2, ActionError, WalletState>:
  match step:
    case RelinquishStep{False{}, _}:
      Fail{InvalidTransition{}}
    case RelinquishStep{True{}, updated}:
      Done{WalletState{drafts, released, updated, no_send}}

def relinquish_output(+state: WalletState, +basket: +List<U32>, +target: Prevout.Outpoint) -> Result<&2, &2, ActionError, WalletState>:
  match state:
    case WalletState{drafts, released, outputs, no_send}:
      relinquish_output.finish(relinquish_scan(outputs, basket, target), drafts, released, no_send)
