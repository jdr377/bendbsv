import Base
import ./actions100.bend as Actions
import ../primitives/u64.bend as U64

# A shared CAS slot represents an anchor (root/reclaim) or a child TXID.
# The processor is called only after the host persists an issued attempt.
type Route is Data:
  Original{}
  Reclaim{}
  Child{}

type Slot is Data:
  Open{}
  InFlight{kind: Route, id: +List<U32>, ticket: +List<U32>, revocation: Bool}
  Accepted{kind: Route, id: +List<U32>, ticket: +List<U32>}
  ReclaimOnly{id: +List<U32>}
  MinedReclaim{id: +List<U32>, height: U64.U64, block: +List<U32>}

type Transfer is Data:
  Transfer{next: Slot, granted: Bool}

def claim_reclaim(ok: Bool, prior: +List<U32>, id: +List<U32>, ticket: +List<U32>) -> Transfer:
  match ok:
    case True{}: Transfer{InFlight{Reclaim{}, id, ticket, True{}}, True{}}
    case False{}: Transfer{ReclaimOnly{prior}, False{}}

def empty(bytes: +List<U32>) -> Bool:
  match bytes:
    case Nil{}: True{}
    case _ <> _: False{}

def claim(slot: Slot, kind: Route, +id: +List<U32>, ticket: +List<U32>) -> Transfer:
  match slot kind:
    case Open{} k: Transfer{InFlight{k, id, ticket, False{}}, True{}}
    case ReclaimOnly{+prior} Reclaim{}: claim_reclaim(empty(prior) || Actions.bytes_eq(prior, id), prior, id, ticket)
    case InFlight{Original{}, prior, attempt, _} Reclaim{}:
      Transfer{InFlight{Original{}, prior, attempt, True{}}, False{}}
    case _ _: Transfer{slot, False{}}

def same_kind(left: Route, right: Route) -> Bool:
  match left right:
    case Original{} Original{}: True{}
    case Reclaim{} Reclaim{}: True{}
    case Child{} Child{}: True{}
    case _ _: False{}

def rejected(kind: Route, revocation: Bool, id: +List<U32>) -> Slot:
  match kind revocation:
    case Reclaim{} _: ReclaimOnly{id}
    case Original{} True{}: ReclaimOnly{[]}
    case _ _: Open{}

def finish_matched(matches: Bool, accepted: Bool, kind: Route, id: +List<U32>, ticket: +List<U32>, revocation: Bool) -> Maybe<Transfer>:
  match matches accepted:
    case True{} True{}: Some{Transfer{Accepted{kind, id, ticket}, False{}}}
    case True{} False{}: Some{Transfer{rejected(kind, revocation, id), False{}}}
    case False{} _: None{}

def finish(slot: Slot, +kind: Route, +id: +List<U32>, +ticket: +List<U32>, accepted: Bool) -> Maybe<Transfer>:
  match slot:
    case InFlight{prior, txid, attempt, revoke}:
      finish_matched(same_kind(prior, kind) && Actions.bytes_eq(txid, id) && Actions.bytes_eq(attempt, ticket),
        accepted, kind, id, ticket, revoke)
    case _ : None{}

def record_mined(matches: Bool, id: +List<U32>, height: U64.U64, block: +List<U32>) -> Maybe<Transfer>:
  match matches:
    case True{}: Some{Transfer{MinedReclaim{id, height, block}, False{}}}
    case False{}: None{}

# This inclusion comes from the caller's locally verified wallet state.
def mined(slot: Slot, +id: +List<U32>, height: U64.U64, block: +List<U32>) -> Maybe<Transfer>:
  match slot:
    case Accepted{Reclaim{}, prior, _}: record_mined(Actions.bytes_eq(prior, id), id, height, block)
    case InFlight{Reclaim{}, prior, _, _}: record_mined(Actions.bytes_eq(prior, id), id, height, block)
    case MinedReclaim{prior, _, _}: record_mined(Actions.bytes_eq(prior, id), id, height, block)
    case ReclaimOnly{prior}: record_mined(Actions.bytes_eq(prior, id), id, height, block)
    case _: None{}

def same_height(left: U64.U64, right: U64.U64) -> Bool:
  Actions.bytes_eq(U64.to_le_bytes(left), U64.to_le_bytes(right))

def retry.checked(ok: Bool, slot: Slot, id: +List<U32>, ticket: +List<U32>) -> Transfer:
  match ok:
    case True{}: Transfer{InFlight{Reclaim{}, id, ticket, True{}}, True{}}
    case False{}: Transfer{slot, False{}}

# A retry consumes the confirmation it invalidates. A competing stale retry
# cannot acquire the replacement attempt, including after processor acceptance.
def retry(slot: Slot, +id: +List<U32>, ticket: +List<U32>, height: U64.U64,
    detached: +List<U32>, canonical: +List<U32>) -> Transfer:
  match slot:
    case MinedReclaim{+prior, +old_height, +block}:
      retry.checked(Actions.bytes_eq(prior, id) && same_height(height, old_height) &&
        Actions.bytes_eq(detached, block) && Bool.not(Actions.bytes_eq(canonical, block)), slot, id, ticket)
    case _: Transfer{slot, False{}}
