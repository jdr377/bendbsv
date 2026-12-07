import Base
import ../primitives/u64.bend as U64
import ../protocols/common.bend as Common
import ./overlay_core.bend as OverlayCore
import ./overlay_sync.bend as OverlaySync
import ../transactions/outpoint.bend as Prev
import ../transactions/tx_bytes.bend as Tx
import ../transactions/validate.bend as Value
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ./overlay_adverts.bend as OverlayAdverts

# ==============================================================================
# BRC-22/64/76/88/192/193 pure overlay admission and synchronization transitions
# (bsv-plan-overlay-transitions)
# ==============================================================================

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

def source_ok(+source: +List<U32>) -> Bool:
  match source:
    case Nil{}: False{}
    case _: Common.bytes_ok(source)

# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

type OverlayEvent is Data:
  OverlayEvent{
    source: +List<U32>,
    generation: U64.U64,
    sequence: U64.U64,
    txid: +List<U32>
  }

# One live-log position per adapter-authenticated source. Snapshot groups
# sharing a watermark are processed by the snapshot path, outside this type.
type SourcePosition is Data:
  SourcePosition{source: +List<U32>, generation: U64.U64, sequence: U64.U64}

type PositionBatch is Data:
  PositionBatch{
    admissions: +List<OverlayCore.TopicAdmittance>,
    events: +List<OverlayEvent>,
    positions: +List<SourcePosition>
  }

# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

def topic_admission_valid.result(r: Result<&2, &2, OverlayCore.OverlayError, OverlayCore.AdmittanceOk>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def topic_admission_valid(a: OverlayCore.TopicAdmittance) -> Bool:
  match a:
    case OverlayCore.TopicAdmittance{+topic, outputs, retain, removed}:
      +valid = topic_admission_valid.result(OverlayCore.outputs_admit_ok(OverlayCore.TopicAdmittance{topic, outputs, retain, removed}))
      valid && OverlayAdverts.brc87_ok(topic) && OverlaySync.topic_bytes_ok(OverlaySync.string_bytes(topic))

def overlay_event_valid(e: OverlayEvent) -> Bool:
  match e:
    case OverlayEvent{source, _, _, txid}:
      source_ok(source) && Common.hash32_ok(txid)

def admissions_valid(admissions: +List<OverlayCore.TopicAdmittance>) -> Bool:
  match admissions:
    case Nil{}: True{}
    case h <> t: topic_admission_valid(h) && admissions_valid(t)

def source_absent(+source: +List<U32>, positions: +List<SourcePosition>) -> Bool:
  match positions:
    case Nil{}: True{}
    case SourcePosition{other, _, _} <> tail:
      Bool.not(Common.bytes_eq(source, other)) && source_absent(source, tail)

def positions_valid(positions: +List<SourcePosition>) -> Bool:
  match positions:
    case Nil{}: True{}
    case SourcePosition{+source, _, _} <> +tail:
      source_ok(source) && source_absent(source, tail) && positions_valid(tail)

def same_source(a: SourcePosition, b: SourcePosition) -> Bool:
  match a b:
    case SourcePosition{x, _, _} SourcePosition{y, _, _}: Common.bytes_eq(x, y)

def position_advances(old: SourcePosition, next: SourcePosition) -> Bool:
  match old next:
    case SourcePosition{_, +g, s} SourcePosition{_, +gen, seq}:
      Common.u64_lt(g, gen) || (Common.u64_eq(g, gen) && Common.u64_lt(s, seq))

def record_position.accept(forward: Bool, next: SourcePosition, rest: +List<SourcePosition>) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match forward:
    case False{}: Fail{Common.Invalid{"stale live group position"}}
    case True{}: Done{next <> rest}

def prepend_position(old: SourcePosition, result: Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match result:
    case Fail{err}: Fail{err}
    case Done{rest}: Done{old <> rest}

def record_position(same: Bool, +old: SourcePosition, +next: SourcePosition, rest: +List<SourcePosition>, search: Unit -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match same:
    case True{}: record_position.accept(position_advances(old, next), next, rest)
    case False{}: prepend_position(old, search(Unit{}))

def advance_position(positions: +List<SourcePosition>, +next: SourcePosition) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match positions:
    case Nil{}: Done{[next]}
    case +old <> +rest:
      record_position(same_source(old, next), old, next, rest, _ => advance_position(rest, next))

def advance_event(valid: Bool, positions: +List<SourcePosition>, event: OverlayEvent) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match valid:
    case False{}: Fail{Common.Invalid{"invalid live group source or transaction ID"}}
    case True{}:
      match event:
        case OverlayEvent{source, generation, sequence, _}:
          advance_position(positions, SourcePosition{source, generation, sequence})

def apply_events(events: +List<OverlayEvent>, updated: Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match events updated:
    case _ Fail{err}: Fail{err}
    case Nil{} Done{positions}: Done{positions}
    case +event <> rest Done{positions}:
      apply_events(rest, advance_event(overlay_event_valid(event), positions, event))

def advance_live_positions.start(valid: Bool, events: +List<OverlayEvent>, positions: +List<SourcePosition>) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match valid:
    case False{}: Fail{Common.Invalid{"invalid admission name or source checkpoint"}}
    case True{}:
      match events:
        case Nil{}: Fail{Common.Invalid{"empty live transition"}}
        case first <> rest: apply_events(first <> rest, Done{positions})

# The returned positions cover the entire live batch. An invalid suffix
# discards the tentative positions accumulated during this call.
def advance_live_positions(t: PositionBatch) -> Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>:
  match t:
    case PositionBatch{admissions, events, +positions}:
      advance_live_positions.start(admissions_valid(admissions) && positions_valid(positions), events, positions)

def position_batch_valid.result(result: Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>) -> Bool:
  match result:
    case Fail{_}: False{}
    case Done{_}: True{}

def position_batch_valid(t: PositionBatch) -> Bool:
  position_batch_valid.result(advance_live_positions(t))

# BRC-22 step 4, one hosted topic. spent includes all non-coinbase prevouts
# seen by this snapshot. Only the subset requested for history is retained.
type TopicCoins is Data:
  TopicCoins{live: +List<Prev.Outpoint>, retained: +List<Prev.Outpoint>, spent: +List<Prev.Outpoint>}

type TopicState is Data:
  TopicState{topic: String, coins: TopicCoins, positions: +List<SourcePosition>}

type TopicDecision is Data:
  TopicDecision{subject: +List<U32>, instructions: OverlayCore.TopicAdmittance}

type Submission is Data:
  Submission{raw_tx: +List<U32>, beef: +List<U32>, event: OverlayEvent}

type TransitionError is Data:
  InvalidState{reason: String}
  InvalidTransaction{error: Tx.TxWireError}
  EvidenceFailure{error: Package.PackageError}
  PositionFailure{error: Common.Diagnostic}

def has_point(+needle: Prev.Outpoint, points: +List<Prev.Outpoint>) -> Bool:
  match points:
    case Nil{}: False{}
    case h <> t: Value.outpoints_eq(needle, h) || has_point(needle, t)

def points_valid(points: +List<Prev.Outpoint>) -> Bool:
  match points:
    case Nil{}: True{}
    case Prev.Outpoint{+id, +index} <> +t:
      Common.outpoint_ok(id, index) && Bool.not(has_point(Prev.Outpoint{id, index}, t)) && points_valid(t)

def membership.matches(found: Bool, wanted: Bool) -> Bool:
  match wanted:
    case True{}: found
    case False{}: Bool.not(found)

def membership(points: +List<Prev.Outpoint>, +set: +List<Prev.Outpoint>, +wanted: Bool) -> Bool:
  match points:
    case Nil{}: True{}
    case h <> t: membership.matches(has_point(h, set), wanted) && membership(t, set, wanted)

def coins_valid(coins: TopicCoins) -> Bool:
  match coins:
    case TopicCoins{+live, +retained, +spent}:
      points_valid(live) && points_valid(retained) && points_valid(spent) && membership(live, spent, False{}) && membership(retained, spent, True{})

def indices_fit(indices: +List<U32>, +count: U32) -> Bool:
  match indices:
    case Nil{}: True{}
    case h <> t: U32.is_lt(h, count) && indices_fit(t, count)

def drop_point.keep(remove: Bool, point: Prev.Outpoint, rest: +List<Prev.Outpoint>) -> +List<Prev.Outpoint>:
  match remove:
    case True{}: rest
    case False{}: point <> rest

def drop_point(+needle: Prev.Outpoint, points: +List<Prev.Outpoint>) -> +List<Prev.Outpoint>:
  match points:
    case Nil{}: Nil{}
    case +h <> t: drop_point.keep(Value.outpoints_eq(needle, h), h, drop_point(needle, t))

def spend_point.coinbase(selected: Bool, book: TopicCoins) -> Result<&2, &2, TransitionError, TopicCoins>:
  match selected:
    case True{}: Fail{InvalidState{"coinbase input has no predecessor"}}
    case False{}: Done{book}

def spend_point.record(invalid: Bool, retain: Bool, +point: Prev.Outpoint, live: +List<Prev.Outpoint>, history: +List<Prev.Outpoint>, spent: +List<Prev.Outpoint>) -> Result<&2, &2, TransitionError, TopicCoins>:
  match invalid retain:
    case True{} _: Fail{InvalidState{"conflicting spend or unknown topical input"}}
    case False{} True{}: Done{TopicCoins{drop_point(point, live), point <> history, point <> spent}}
    case False{} False{}: Done{TopicCoins{drop_point(point, live), history, point <> spent}}

def spend_point(coinbase: Bool, +point: Prev.Outpoint, +retain: Bool, removed: Bool, coins: TopicCoins) -> Result<&2, &2, TransitionError, TopicCoins>:
  match coinbase coins:
    case True{} book: spend_point.coinbase(retain || removed, book)
    case False{} TopicCoins{+live, history, +spent}:
      +invalid = has_point(point, spent) || ((retain || removed) && Bool.not(has_point(point, live)))
      spend_point.record(invalid, retain, point, live, history, spent)

def spend_inputs(inputs: +List<Tx.TxInBytes>, +index: U32, +retain: +List<U32>, +removed: +List<U32>, result: Result<&2, &2, TransitionError, TopicCoins>) -> Result<&2, &2, TransitionError, TopicCoins>:
  match inputs result:
    case _ Fail{err}: Fail{err}
    case Nil{} Done{book}: Done{book}
    case h <> t Done{book}:
      +point = Value.input_prevout(h)
      +next = spend_point(Value.prevout_is_coinbase(point), point, OverlayCore.indices_contains(retain, index), OverlayCore.indices_contains(removed, index), book)
      spend_inputs(t, U32.add(index, 1), retain, removed, next)

def admit_outputs.one(exists: Bool, point: Prev.Outpoint, live: +List<Prev.Outpoint>, history: +List<Prev.Outpoint>, spent: +List<Prev.Outpoint>) -> Result<&2, &2, TransitionError, TopicCoins>:
  match exists:
    case True{}: Fail{InvalidState{"admission would duplicate or revive a spent output"}}
    case False{}: Done{TopicCoins{point <> live, history, spent}}

def topic_point(id: +List<U32>, index: U32) -> Prev.Outpoint:
  Prev.Outpoint{id, index}

def admit_outputs(indices: +List<U32>, +id: +List<U32>, result: Result<&2, &2, TransitionError, TopicCoins>) -> Result<&2, &2, TransitionError, TopicCoins>:
  match indices result:
    case _ Fail{err}: Fail{err}
    case Nil{} Done{book}: Done{book}
    case index <> rest Done{TopicCoins{+live, history, +spent}}:
      +point = topic_point(id, index)
      admit_outputs(rest, id, admit_outputs.one(has_point(point, live) || has_point(point, spent), point, live, history, spent))

def apply_instructions(ok: Bool, inputs: +List<Tx.TxInBytes>, admit: +List<U32>, retain: +List<U32>, removed: +List<U32>, id: +List<U32>, coins: TopicCoins) -> Result<&2, &2, TransitionError, TopicCoins>:
  match ok:
    case False{}: Fail{InvalidState{"topic, subject or instruction index mismatch"}}
    case True{}: admit_outputs(admit, id, spend_inputs(inputs, 0, retain, removed, Done{coins}))

def finish_state(next: Result<&2, &2, TransitionError, TopicCoins>, topic: String, positions: +List<SourcePosition>) -> Result<&2, &2, TransitionError, TopicState>:
  match next:
    case Fail{err}: Fail{err}
    case Done{coins}: Done{TopicState{topic, coins, positions}}

def apply_subject(raw: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, verified_id: +List<U32>, state: TopicState, event_id: +List<U32>, decision: TopicDecision) -> Result<&2, &2, TransitionError, TopicState>:
  match raw state decision:
    case Fail{err} _ _: Fail{InvalidTransaction{err}}
    case Done{Tx.TransactionBytes{version, +inputs, +outputs, locktime}} TopicState{+hosted, coins, positions} TopicDecision{subject, OverlayCore.TopicAdmittance{topic, +admit, +retain, +removed}}:
      +id = Tx.txid(Tx.TransactionBytes{version, inputs, outputs, locktime})
      +bound = Common.bytes_eq(id, verified_id) && Common.bytes_eq(id, event_id) && Common.bytes_eq(id, subject) && String.eq(hosted, topic)
      +input_count = U32.from_nat(List.length(&2, Tx.TxInBytes, inputs))
      +indices = indices_fit(admit, U32.from_nat(List.length(&2, Tx.TxOutBytes, outputs))) && indices_fit(retain, input_count) && indices_fit(removed, input_count)
      finish_state(apply_instructions(bound && indices, inputs, admit, retain, removed, id, coins), hosted, positions)

def apply_package(result: Result<&2, &2, Package.PackageError, Package.PackageResult>, raw: +List<U32>, state: TopicState, event_id: +List<U32>, decision: TopicDecision) -> Result<&2, &2, TransitionError, TopicState>:
  match result:
    case Fail{err}: Fail{EvidenceFailure{err}}
    case Done{Package.FullSpvVerified{id, _}}:
      apply_subject(Tx.deserialize_transaction(raw), id, state, event_id, decision)

def verify_submission(+beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, Package.PackageError, Package.PackageResult>:
  match beef:
    case 1 <> 1 <> 1 <> 1 <> rest: Package.verify_atomic_spv(1 <> 1 <> 1 <> 1 <> rest, view, policy)
    case other: Package.verify_beef_spv(other, view, policy)

def apply_submission(positions: Result<&2, &2, Common.Diagnostic, +List<SourcePosition>>, topic: String, coins: TopicCoins, raw: +List<U32>, +beef: +List<U32>, event_id: +List<U32>, decision: TopicDecision, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, TransitionError, TopicState>:
  match positions:
    case Fail{err}: Fail{PositionFailure{err}}
    case Done{next}:
      apply_package(verify_submission(beef, view, policy), raw, TopicState{topic, coins, next}, event_id, decision)

# The host supplies its own topic-manager decision and authenticated snapshot.
# The new coin sets and live position become visible together on Done.
def apply_live_transition.start(valid: Bool, batch: PositionBatch, topic: String, coins: TopicCoins, raw: +List<U32>, beef: +List<U32>, id: +List<U32>, decision: TopicDecision, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, TransitionError, TopicState>:
  match valid:
    case False{}: Fail{InvalidState{"invalid topical coin snapshot"}}
    case True{}: apply_submission(advance_live_positions(batch), topic, coins, raw, beef, id, decision, view, policy)

def apply_live_transition(state: TopicState, submission: Submission, decision: TopicDecision, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, TransitionError, TopicState>:
  match state submission decision:
    case TopicState{topic, +coins, +positions} Submission{raw, beef, OverlayEvent{+source, +gen, +seq, +id}} TopicDecision{subject, +instructions}:
      apply_live_transition.start(coins_valid(coins), PositionBatch{[instructions], [OverlayEvent{source, gen, seq, id}], positions}, topic, coins, raw, beef, id, TopicDecision{subject, instructions}, view, policy)

# --------------------------------------------------------------------------
# Samples
# --------------------------------------------------------------------------

def sample_topic_admission_valid() -> OverlayCore.TopicAdmittance:
  OverlayCore.TopicAdmittance{"tm_example", [0], Nil{}, Nil{}}

def sample_topic_admission_invalid() -> OverlayCore.TopicAdmittance:
  OverlayCore.TopicAdmittance{"", [0], Nil{}, Nil{}}

def sample_overlay_event_valid() -> OverlayEvent:
  OverlayEvent{[1, 2, 3], U64.U64{1, 0}, U64.U64{1, 0}, repeat_byte(32n, 4)}

def sample_overlay_event_invalid() -> OverlayEvent:
  OverlayEvent{[1, 2, 3], U64.U64{1, 0}, U64.U64{1, 0}, Nil{}}

def sample_transition_valid() -> PositionBatch:
  PositionBatch{[sample_topic_admission_valid()], [sample_overlay_event_valid()], Nil{}}

def sample_transition_invalid() -> PositionBatch:
  PositionBatch{[sample_topic_admission_invalid()], [sample_overlay_event_valid()], Nil{}}

def sample_transition_duplicate() -> PositionBatch:
  PositionBatch{[sample_topic_admission_valid()], [sample_overlay_event_valid(), sample_overlay_event_valid()], Nil{}}

def sample_transition_stale() -> PositionBatch:
  PositionBatch{[sample_topic_admission_valid()], [OverlayEvent{[1, 2, 3], U64.U64{0, 0}, U64.U64{1, 0}, repeat_byte(32n, 4)}], [SourcePosition{[1, 2, 3], U64.U64{1, 0}, U64.U64{0, 0}}]}
