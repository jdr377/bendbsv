import Base
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/protocols/spend_policy.bend as SP
import ../../../pkgs/transactions/outpoint.bend as Prevout

# Wave-6 Track A06 independent offline caller for the autonomous profile.
# No production caller exists in-tree (library.bend examples pin signatures
# only); this compiled Bend caller drives the production-facing pure entry
# reserve_draft_spend -> signing_authorization_draft -> commit/rollback
# with deterministic clock (now literals) and durable-revision inputs.
# It signs nothing and broadcasts nothing: signing_authorization returns a
# pure effect, and every denied attempt is rolled back by seq.
# Trust premise (same bound as check_spend_freeze_trace.mjs): the envelope
# is built with the test-support builder envelope_with_policy, so this
# proves caller composition over a supplied verified snapshot, never
# signature authenticity. A production caller passes only the output of
# verify_policy_envelope under a pinned issuer.

def agent() -> +List<U32>:
  [97, 103, 101, 110, 116, 45, 97, 49]

def dest_x() -> String:
  "p2pkh:1111111111111111111111111111111111111111"

def pol() -> SP.PolicyRecord:
  SP.PolicyRecord{U64.U64{3000, 0}, U64.U64{1000, 0}, U64.U64{100000, 0}, U64.U64{3600, 0}, U64.U64{100000, 0}, U64.U64{10, 0}, U64.U64{0, 0}, False{}, False{}, False{}, U64.U64{0, 0}, U64.U64{0, 0}}

def env() -> SP.VerifiedPolicyEnvelope:
  SP.envelope_with_policy(pol(), U64.U64{100, 0}, agent(), [dest_x()], [])

def candidate() -> Maybe<&2, SP.PolicyRevision>:
  SP.envelope_revision_candidate(env())

def rev_equal() -> SP.PolicyRevision:
  SP.PolicyRevision{U64.to_le_bytes(U64.U64{7, 0}), agent(), U64.U64{1752710400, 0}, [97, 49, 98, 50, 99, 51, 100, 52, 101, 53, 102, 54, 48, 55, 49, 56], []}

def rev_newer() -> SP.PolicyRevision:
  SP.PolicyRevision{U64.to_le_bytes(U64.U64{7, 0}), agent(), U64.U64{1752710401, 0}, [97, 49, 98, 50, 99, 51, 100, 52, 101, 53, 102, 54, 48, 55, 49, 56], []}

def durable_equal() -> SP.DurableRevision:
  SP.DurableRevisionCurrent{rev_equal()}

def durable_newer() -> SP.DurableRevision:
  SP.DurableRevisionCurrent{rev_newer()}

def draft_bytes() -> +List<U32>:
  [10, 20, 30, 40, 50]

def outputs() -> +List<SP.PolicyOutput>:
  [SP.PolicyOutput{SP.PolicyRawScript{[118, 169, 20, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 136, 172]}, U64.U64{100, 0}}]

def inputs() -> +List<Prevout.Outpoint>:
  [Prevout.Outpoint{[11, 11], 0}]

def ledger0() -> SP.LifecycleLedger:
  SP.lifecycle_ledger_of(SP.LedgerState{False{}, "manual freeze", U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}})

def reserve_at(+ledger: SP.LifecycleLedger, +durable: SP.DurableRevision) -> SP.ReserveOutcome:
  SP.reserve_draft_spend(env(), pol(), outputs(), draft_bytes(), inputs(), agent(), U64.U64{2000, 0}, SP.NoFeeTracking{}, durable, ledger)

def outcome_ledger(+o: SP.ReserveOutcome) -> SP.LifecycleLedger:
  match o:
    case SP.Reserved{_, _, ledger}:
      ledger
    case SP.ReserveRefused{_, ledger}:
      ledger
    case SP.ReserveRefusedOverflow{ledger}:
      ledger

def with_frozen(+l: SP.LifecycleLedger, +frozen: Bool) -> SP.LifecycleLedger:
  match l:
    case SP.LifecycleLedger{SP.LedgerState{_, reason, ps, st, aw, dsd, pnd, bc}, ns, entries}:
      SP.LifecycleLedger{SP.LedgerState{frozen, reason, ps, st, aw, dsd, pnd, bc}, ns, entries}

def sign_at(+ledger: SP.LifecycleLedger, +seq: U64.U64, +now: U64.U64, +durable: SP.DurableRevision) -> String:
  SP.signing_effect_str(SP.signing_authorization_draft(ledger, seq, draft_bytes(), now, U64.U64{3000, 0}, candidate(), durable))

def rollback_str(+ledger: SP.LifecycleLedger, +seq: U64.U64) -> String:
  SP.rollback_effect_str(SP.rollback_result_effect(SP.rollback_reservation(ledger, seq)))

def step1(+l0: SP.LifecycleLedger) -> (String & SP.LifecycleLedger):
  +o = reserve_at(l0, SP.DurableRevisionEmpty{})
  +s = SP.reserve_outcome_str(o) ++ ";" ++ sign_at(outcome_ledger(o), U64.U64{0, 0}, U64.U64{2500, 0}, durable_equal()) ++ ";" ++ SP.signing_effect_str(SP.signing_authorization_draft(with_frozen(outcome_ledger(o), True{}), U64.U64{0, 0}, draft_bytes(), U64.U64{2500, 0}, U64.U64{3000, 0}, candidate(), durable_equal())) ++ ";" ++ rollback_str(with_frozen(outcome_ledger(o), True{}), U64.U64{0, 0})
  +l = with_frozen(SP.rollback_result_ledger(SP.rollback_reservation(with_frozen(outcome_ledger(o), True{}), U64.U64{0, 0})), False{})
  (s, l)

def step2(+l1: SP.LifecycleLedger) -> (String & SP.LifecycleLedger):
  +o = reserve_at(l1, durable_equal())
  +s = SP.reserve_outcome_str(o) ++ ";" ++ sign_at(outcome_ledger(o), U64.U64{1, 0}, U64.U64{3000, 0}, durable_equal()) ++ ";" ++ rollback_str(outcome_ledger(o), U64.U64{1, 0})
  +l = SP.rollback_result_ledger(SP.rollback_reservation(outcome_ledger(o), U64.U64{1, 0}))
  (s, l)

def step3(+l2: SP.LifecycleLedger) -> (String & SP.LifecycleLedger):
  +o = reserve_at(l2, durable_equal())
  +s = SP.reserve_outcome_str(o) ++ ";" ++ sign_at(outcome_ledger(o), U64.U64{2, 0}, U64.U64{2500, 0}, durable_newer()) ++ ";" ++ rollback_str(outcome_ledger(o), U64.U64{2, 0})
  +l = SP.rollback_result_ledger(SP.rollback_reservation(outcome_ledger(o), U64.U64{2, 0}))
  (s, l)

def step4(+l3: SP.LifecycleLedger) -> (String & SP.LifecycleLedger):
  +o = reserve_at(l3, durable_equal())
  +s = SP.reserve_outcome_str(o) ++ ";" ++ sign_at(outcome_ledger(o), U64.U64{3, 0}, U64.U64{2500, 0}, SP.DurableRevisionUnavailable{}) ++ ";" ++ rollback_str(outcome_ledger(o), U64.U64{3, 0})
  +l = SP.rollback_result_ledger(SP.rollback_reservation(outcome_ledger(o), U64.U64{3, 0}))
  (s, l)

def run4(+s123: String, pair: (String & SP.LifecycleLedger)) -> String:
  match pair:
    case (s4, l4):
      s123 ++ ";" ++ s4 ++ ";spent=" ++ SP.u64_decimal(SP.lifecycle_spent_total(l4))

def run3(+s12: String, pair: (String & SP.LifecycleLedger)) -> String:
  match pair:
    case (s3, l3):
      run4(s12 ++ ";" ++ s3, step4(l3))

def run2(+s1: String, pair: (String & SP.LifecycleLedger)) -> String:
  match pair:
    case (s2, l2):
      run3(s1 ++ ";" ++ s2, step3(l2))

def run1(pair: (String & SP.LifecycleLedger)) -> String:
  match pair:
    case (s1, l1):
      run2(s1, step2(l1))

def main() -> String:
  run1(step1(ledger0()))
