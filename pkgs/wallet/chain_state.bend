import Base
import ./actions100.bend as Actions
import ../primitives/u64.bend as U64
import ../transactions/outpoint.bend as Outpoint
import ../transactions/tx_bytes.bend as Tx
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/beef_wire.bend as Wire
import ../transactions/beef_validate.bend as Graph
import ../merkle/bump_wire.bend as Bump
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package

type ChainError is Data:
  InvalidProof{error: Package.PackageError}
  Unconfirmed{}
  MissingCanonicalHeader{}
  InvalidCanonicalHeader{}
  BalanceOverflow{}

type Mined is Data:
  Mined{txid: +List<U32>, inputs: +List<Outpoint.Outpoint>, inclusion: Actions.ChainInclusion}

type Balances is Data:
  Balances{confirmed: U64.U64, pending: U64.U64}

def read_at(entry: Maybe<Spv.CanonicalHeader>, txid: +List<U32>, inputs: +List<Outpoint.Outpoint>) -> Result<&2, &2, ChainError, Mined>:
  match entry:
    case None{}:
      Fail{MissingCanonicalHeader{}}
    case Some{Spv.CanonicalHeader{height, id, _}}:
      Done{Mined{txid, inputs, Actions.ChainInclusion{height, id}}}

def read_at_bump(bump: Maybe<Bump.Bump>, headers: +List<Spv.CanonicalHeader>, txid: +List<U32>, inputs: +List<Outpoint.Outpoint>) -> Result<&2, &2, ChainError, Mined>:
  match bump:
    case None{}:
      Fail{Unconfirmed{}}
    case Some{Bump.Bump{height, _, _}}:
      read_at(Spv.canonical_entry(height, headers), txid, inputs)

def mined_record(index: Wire.BumpIndex, bumps: +List<Bump.Bump>, headers: +List<Spv.CanonicalHeader>, subject: +List<U32>, inputs: +List<Outpoint.Outpoint>) -> Result<&2, &2, ChainError, Mined>:
  match index:
    case Wire.NoBump{}:
      Fail{Unconfirmed{}}
    case Wire.BumpAt{index}:
      read_at_bump(Graph.bumps_at(bumps, index), headers, subject, inputs)

def is_subject(tx: Tx.TransactionBytes, subject: +List<U32>) -> Bool:
  Spv.hash_eq(Tx.txid(tx), subject, True{})

def find_mined(records: +List<Wire.BeefV2Record>, +subject: +List<U32>, +bumps: +List<Bump.Bump>, +headers: +List<Spv.CanonicalHeader>, matched: Bool) -> Result<&2, &2, ChainError, Mined>:
  match records:
    case Wire.RawBeefV2{Tx.TransactionBytes{_, inputs, _, _}, bi} <> _:
      match matched:
        case True{}:
          mined_record(bi, bumps, headers, subject, Actions.tx_input_outpoints(inputs))
        case False{}:
          Fail{Unconfirmed{}}
    case _:
      Fail{Unconfirmed{}}

def scan_mined.matches(records: +List<Wire.BeefV2Record>, subject: +List<U32>) -> Bool:
  match records:
    case Wire.RawBeefV2{tx, _} <> _:
      is_subject(tx, subject)
    case _:
      False{}

def scan_mined(records: +List<Wire.BeefV2Record>, +subject: +List<U32>, +bumps: +List<Bump.Bump>, +headers: +List<Spv.CanonicalHeader>, match_head: Bool) -> Result<&2, &2, ChainError, Mined>:
  match records:
    case Nil{}:
      Fail{Unconfirmed{}}
    case +record <> +rest:
      match match_head:
        case True{}:
          find_mined(record <> rest, subject, bumps, headers, True{})
        case False{}:
          scan_mined(rest, subject, bumps, headers, scan_mined.matches(rest, subject))

def parsed_mined(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, Mined>:
  match parsed:
    case Fail{e}:
      Fail{InvalidProof{Package.AtomicFailure{e}}}
    case Done{Atomic.AtomicParts{+subject, Wire.BeefV2{bumps, +records}}}:
      scan_mined(records, subject, bumps, headers, scan_mined.matches(records, subject))

def replace_funding(hit: Bool, old: Maybe<&2, Actions.ChainInclusion>, inclusion: Actions.ChainInclusion) -> Maybe<&2, Actions.ChainInclusion>:
  match hit:
    case True{}:
      Some{inclusion}
    case False{}:
      old

def replace_spending(hit: Bool, old: Maybe<&2, Actions.ChainSpend>, txid: +List<U32>, inclusion: Actions.ChainInclusion) -> Maybe<&2, Actions.ChainSpend>:
  match hit:
    case True{}:
      Some{Actions.ChainSpend{txid, inclusion}}
    case False{}:
      old

def carry_evidence(funding: Maybe<&2, Actions.ChainInclusion>, spending: Maybe<&2, Actions.ChainSpend>, local: Actions.OutputStatus) -> Actions.OutputStatus:
  match funding spending:
    case None{} None{}:
      local
    case _ _:
      Actions.ChainObserved{local, funding, spending}

def observe_status(status: Actions.OutputStatus, +mined: Mined, add_funding: Bool, add_spending: Bool) -> Actions.OutputStatus:
  match status:
    case Actions.ChainObserved{local, funding, spending}:
      match mined:
        case Mined{txid, _, +inclusion}:
          carry_evidence(replace_funding(add_funding, funding, inclusion), replace_spending(add_spending, spending, txid, inclusion), local)
    case _:
      match mined:
        case Mined{txid, _, +inclusion}:
          carry_evidence(replace_funding(add_funding, None{}, inclusion), replace_spending(add_spending, None{}, txid, inclusion), status)

def observe_outputs(outputs: +List<Actions.TrackedOutput>, +mined: Mined) -> +List<Actions.TrackedOutput>:
  match outputs:
    case Nil{}:
      []
    case Actions.TrackedOutput{Outpoint.Outpoint{+txid, +index}, sats, script, basket, tags, ci, status} <> rest:
      match mined:
        case Mined{+observed_id, +inputs, +inclusion}:
          updated = observe_status(status, Mined{observed_id, inputs, inclusion}, Spv.hash_eq(txid, observed_id, True{}), Actions.mem_outpoint(inputs, Outpoint.Outpoint{txid, index}))
          Actions.TrackedOutput{Outpoint.Outpoint{txid, index}, sats, script, basket, tags, ci, updated} <> observe_outputs(rest, Mined{observed_id, inputs, inclusion})

def apply_observation(mined: Result<&2, &2, ChainError, Mined>, state: Actions.WalletState) -> Result<&2, &2, ChainError, Actions.WalletState>:
  match mined:
    case Fail{e}:
      Fail{e}
    case Done{evidence}:
      match state:
        case Actions.WalletState{drafts, released, outputs, no_send}:
          Done{Actions.WalletState{drafts, released, observe_outputs(outputs, evidence), no_send}}

def observe_verified(receipt: Result<&2, &2, Package.PackageError, Package.ReceiptResult>, state: Actions.WalletState, bytes: +List<U32>, headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, Actions.WalletState>:
  match receipt:
    case Fail{e}:
      Fail{InvalidProof{e}}
    case Done{Package.ReceiptVerified{_, _, _}}:
      Fail{Unconfirmed{}}
    case Done{Package.ConfirmedInclusionVerified{_, _}}:
      apply_observation(parsed_mined(Atomic.atomic_parse(bytes), headers), state)

def observe_mined(state: Actions.WalletState, +bytes: +List<U32>, +headers: +List<Spv.CanonicalHeader>, policy: Package.PackagePolicy) -> Result<&2, &2, ChainError, Actions.WalletState>:
  observe_verified(Package.verify_atomic_internalize_default(bytes, Spv.CanonicalChainView{headers}, policy), state, bytes, headers)

def check_anchor_hash(integrity: Bool, matched: Bool, inclusion: Actions.ChainInclusion) -> Result<&2, &2, ChainError, Maybe<&2, Actions.ChainInclusion>>:
  match integrity matched:
    case False{} _:
      Fail{InvalidCanonicalHeader{}}
    case True{} False{}:
      Done{None{}}
    case True{} True{}:
      Done{Some{inclusion}}

def check_anchor(current: Maybe<Spv.CanonicalHeader>, +inclusion: Actions.ChainInclusion, +id: +List<U32>) -> Result<&2, &2, ChainError, Maybe<&2, Actions.ChainInclusion>>:
  match current:
    case None{}:
      Fail{MissingCanonicalHeader{}}
    case Some{Spv.CanonicalHeader{_, +canonical_id, header}}:
      check_anchor_hash(Spv.hash_eq(canonical_id, Spv.header_id(header), True{}), Spv.hash_eq(canonical_id, id, True{}), inclusion)

def check_retained(beyond_tip: Cmp, +height: U64.U64, +id: +List<U32>, headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, Maybe<&2, Actions.ChainInclusion>>:
  match beyond_tip:
    case GT{}:
      Done{None{}}
    case _:
      check_anchor(Spv.canonical_entry(height, headers), Actions.ChainInclusion{height, id}, id)

def retain_inclusion(inclusion: Maybe<&2, Actions.ChainInclusion>, tip: U64.U64, headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, Maybe<&2, Actions.ChainInclusion>>:
  match inclusion:
    case None{}:
      Done{None{}}
    case Some{Actions.ChainInclusion{+height, id}}:
      check_retained(U64.cmp_u64(height, tip), height, id, headers)

def retain_spend_result(retained: Result<&2, &2, ChainError, Maybe<&2, Actions.ChainInclusion>>, txid: +List<U32>) -> Result<&2, &2, ChainError, Maybe<&2, Actions.ChainSpend>>:
  match retained:
    case Fail{e}:
      Fail{e}
    case Done{None{}}:
      Done{None{}}
    case Done{Some{inclusion}}:
      Done{Some{Actions.ChainSpend{txid, inclusion}}}

def retain_spend(spending: Maybe<&2, Actions.ChainSpend>, tip: U64.U64, headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, Maybe<&2, Actions.ChainSpend>>:
  match spending:
    case None{}:
      Done{None{}}
    case Some{Actions.ChainSpend{txid, inclusion}}:
      retain_spend_result(retain_inclusion(Some{inclusion}, tip, headers), txid)

def join_evidence(funding: Result<&2, &2, ChainError, Maybe<&2, Actions.ChainInclusion>>, spending: Result<&2, &2, ChainError, Maybe<&2, Actions.ChainSpend>>, local: Actions.OutputStatus) -> Result<&2, &2, ChainError, Actions.OutputStatus>:
  match funding spending:
    case Fail{e} _:
      Fail{e}
    case _ Fail{e}:
      Fail{e}
    case Done{inclusion} Done{spent}:
      Done{carry_evidence(inclusion, spent, local)}

def reconcile_status(status: Actions.OutputStatus, +tip: U64.U64, +headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, Actions.OutputStatus>:
  match status:
    case Actions.ChainObserved{local, funding, spending}:
      join_evidence(retain_inclusion(funding, tip, headers), retain_spend(spending, tip, headers), local)
    case _:
      Done{status}

def reconcile_row(status: Result<&2, &2, ChainError, Actions.OutputStatus>, remaining: Result<&2, &2, ChainError, +List<Actions.TrackedOutput>>, point: Outpoint.Outpoint, sats: U64.U64, script: +List<U32>, basket: Maybe<&2, +List<U32>>, tags: +List<+List<U32>>, ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, ChainError, +List<Actions.TrackedOutput>>:
  match status remaining:
    case Fail{e} _:
      Fail{e}
    case _ Fail{e}:
      Fail{e}
    case Done{updated} Done{tail}:
      Done{Actions.TrackedOutput{point, sats, script, basket, tags, ci, updated} <> tail}

def reconcile_rows(outputs: +List<Actions.TrackedOutput>, +tip: U64.U64, +headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, +List<Actions.TrackedOutput>>:
  match outputs:
    case Nil{}:
      Done{[]}
    case Actions.TrackedOutput{point, sats, script, basket, tags, ci, status} <> rest:
      reconcile_row(reconcile_status(status, tip, headers), reconcile_rows(rest, tip, headers), point, sats, script, basket, tags, ci)

def reconciled(outputs: Result<&2, &2, ChainError, +List<Actions.TrackedOutput>>, drafts: +List<Actions.Draft>, released: +List<+List<U32>>, no_send: +List<+List<U32>>) -> Result<&2, &2, ChainError, Actions.WalletState>:
  match outputs:
    case Fail{e}:
      Fail{e}
    case Done{rows}:
      Done{Actions.WalletState{drafts, released, rows, no_send}}

def reconcile(state: Actions.WalletState, tip: U64.U64, headers: +List<Spv.CanonicalHeader>) -> Result<&2, &2, ChainError, Actions.WalletState>:
  match state:
    case Actions.WalletState{drafts, released, outputs, no_send}:
      reconciled(reconcile_rows(outputs, tip, headers), drafts, released, no_send)

def sum_confirmed(total: Result<&2, &2, U64.AmountError, U64.U64>, pending: U64.U64) -> Result<&2, &2, ChainError, Balances>:
  match total:
    case Fail{_}:
      Fail{BalanceOverflow{}}
    case Done{confirmed}:
      Done{Balances{confirmed, pending}}

def sum_pending(confirmed: U64.U64, total: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, ChainError, Balances>:
  match total:
    case Fail{_}:
      Fail{BalanceOverflow{}}
    case Done{pending}:
      Done{Balances{confirmed, pending}}

def balance_add(status: Actions.OutputStatus, sats: U64.U64, total: Balances) -> Result<&2, &2, ChainError, Balances>:
  match status total:
    case Actions.ChainObserved{Actions.Unspent{}, Some{_}, None{}} Balances{confirmed, pending}:
      sum_confirmed(U64.add(confirmed, sats), pending)
    case Actions.ChainObserved{Actions.Unspent{}, None{}, None{}} Balances{confirmed, pending}:
      sum_pending(confirmed, U64.add(pending, sats))
    case Actions.Unspent{} Balances{confirmed, pending}:
      sum_pending(confirmed, U64.add(pending, sats))
    case _ _:
      Done{total}

def basket_matches(filter: Maybe<&2, +List<U32>>, basket: Maybe<&2, +List<U32>>) -> Bool:
  match filter basket:
    case None{} _:
      True{}
    case Some{want} Some{actual}:
      Actions.bytes_eq(want, actual)
    case _ _:
      False{}

def add_balance_if(eligible: Bool, status: Actions.OutputStatus, sats: U64.U64, total: Balances) -> Result<&2, &2, ChainError, Balances>:
  match eligible:
    case False{}:
      Done{total}
    case True{}:
      balance_add(status, sats, total)

def not_sent(sent: Bool) -> Bool:
  match sent:
    case True{}: False{}
    case False{}: True{}

def sum_outputs(outputs: +List<Actions.TrackedOutput>, +filter: Maybe<&2, +List<U32>>, +no_send: +List<+List<U32>>, acc: Result<&2, &2, ChainError, Balances>) -> Result<&2, &2, ChainError, Balances>:
  match outputs acc:
    case Nil{} _:
      acc
    case _ Fail{e}:
      Fail{e}
    case Actions.TrackedOutput{Outpoint.Outpoint{txid, _}, sats, _, basket, tags, _, +status} <> rest Done{total}:
      eligible = basket_matches(filter, basket) && not_sent(Actions.mem_ref(no_send, txid)) && not_sent(Actions.reclaim_needs_confirmation(tags, status))
      sum_outputs(rest, filter, no_send, add_balance_if(eligible, status, sats, total))

def balances(state: Actions.WalletState, basket: Maybe<&2, +List<U32>>) -> Result<&2, &2, ChainError, Balances>:
  match state:
    case Actions.WalletState{_, _, outputs, no_send}:
      sum_outputs(outputs, basket, no_send, Done{Balances{U64.U64{0, 0}, U64.U64{0, 0}}})
