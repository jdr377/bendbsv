import Base
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../crypto/brc43_contract.bend as Brc43
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/beef_wire.bend as Wire
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as Tx
import ./common.bend as Common
import ./messages_real.bend as Msg
import ./outpoint_metadata.bend as Metadata
import ./private_remittance.bend as Remittance

# ==============================================================================
# Output knowledge and source adapters (bsv-plan-cat-output-knowledge)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/apps/0192.md   BRC-192 (Application Output Knowledge
#                                    and Source Adapters)
#   ReferenceRepos/ts-stack/packages/application/output-knowledge
#
# WHAT THIS MODULE IS
#   The named, typed boundary for the source-knowledge event surface of
#   BRC-192: the observation kinds an adapter delivers, the per-source
#   generation/sequence membership state machine (withdraw/re-entry), the
#   snapshot/reset staging and publication rules, the store commit/replay
#   revision contract (checked U64 arithmetic, replay-before-compare, explicit
#   limited on overflow), the projector-input presentation ordering (which is
#   NOT an event order and NOT a transaction order), and the record-coherence
#   gates of section 8 for Currentness.
#
# WHAT THIS MODULE IS NOT
#   * It does not verify transactions, fold Merkle trees, check BEEF, or
#     evaluate scripts. Proof verification is delegated to the BEEF/SPV
#     boundaries (DEPENDENCY); ports report Unavailable{}.
#   * It does not reconcile transaction histories (section 10 is
#     out of scope: first-seen/readyAt, finality replacement, spend selection,
#     accepted-chain overrides). The record types that section needs to carry
#     assessments are present; the selection algorithm is absent by design
#     (GAP).
#   * It does not parse JSON or check RFC 8785 (JCS) canonicalization;
#     the host decodes protocol objects and binds trusted provenance. Where
#     the spec names a signed digest over `digest("knowledge-mutation", body)`
#     the host supplies key and body bytes; this module models key/body
#     equivocation on those bytes, never their derivation (DEPENDENCY).
#   * No bounds on byte sizes, counts, queues, concurrency, rates or deadlines
#     are enforced here — those are adapter limits (ADAPTER policy).
#   * Sections 5-8's behavioral port semantics (Source.open iterator
#     management, cancellation plumbing, storage durability, projection
#     gating, account switching) are host concerns; this module pins only the
#     pure state transitions and record rules.
# ==============================================================================

type OutputKnowledgeError is Data:
  BadScope{}            # a batch/observation scope differs from the established session scope (whole batch refused)
  OutOfOrder{}          # group sequence not strictly ascending within a batch / a reset that does not advance the generation
  StaleGeneration{}     # an event tagged with a retired (or staged-pending) generation — the fence
  NoPendingSnapshot{}   # publish requested with no staged snapshot
  WrongKind{}           # an observation kind this path does not carry (not a membership event here)
  MissingDependency{}   # an explicit dependency is not satisfiable inside this module

# ---- Shared checked byte/amount types (two-word U64; no protocol magnitudes as Nat) ----

def u64_eq.chk(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def u64_le.chk(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case LT{}:
      True{}
    case GT{}:
      False{}

def u64_le(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_le.chk(U64.cmp_u64(a, b))

def u64_lt.chk(+c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def u64_lt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_lt.chk(U64.cmp_u64(a, b))

def u64_len_is_zero(+n: U64.U64) -> Bool:
  match n:
    case U64.U64{lo, hi}:
      U32.is_eq(lo, 0) && U32.is_eq(hi, 0)

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_lt.pick(+eq: Bool, +this_lt: Bool, +recurse: Bool) -> Bool:
  match eq:
    case True{}:
      recurse
    case False{}:
      this_lt

def bytes_lt.go(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      False{}
    case Nil{} _:
      True{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_lt.pick(U32.is_eq(x, y), U32.is_lt(x, y), bytes_lt.go(xt, yt))

def bytes_lt(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_lt.go(a, b)

def is_32(+xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), 32n) && Validated.bytes_ok(xs)

def is_nonempty(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _ <> _:
      True{}

def chars_eq(+c1: Char, +c2: Char) -> Bool:
  match c1 c2:
    case Chr{x} Chr{y}:
      U32.is_eq(x, y)

def string_eq.go(+a: String, +b: String, eq: Bool) -> Bool:
  match a b:
    case SNil{} SNil{}:
      eq
    case SNil{} _:
      False{}
    case _ SNil{}:
      False{}
    case SCon{c1, t1} SCon{c2, t2}:
      string_eq.go(t1, t2, eq && chars_eq(c1, c2))

def string_eq(+a: String, +b: String) -> Bool:
  string_eq.go(a, b, True{})

# ==============================================================================
# BRC-192 section 8 — shared representation records
# ==============================================================================

type Chain is Data:
  Chain{network: String, genesisHash: +List<U32>}

type Outpoint is Data:
  Outpoint{chain: Chain, txid: +List<U32>, outputIndex: U32}

type Partition is Data:
  Partition{application: String, account: String, access: String}

type Scope is Data:
  Scope{chain: Chain, provider: String, service: String, queryDigest: +List<U32>, rulesDigest: +List<U32>, access: String, epoch: String}

type Evidence is Data:
  Evidence{txid: +List<U32>, outputIndex: U32, beef: +List<U32>}

type ContextRef is Data:
  ContextRef{schema: String, bytes: +List<U32>}

type ObservationPayload is Data:
  OutputPayload{evidence: Evidence, context: Maybe<&2, ContextRef>}
  SpendPayload{previous: Outpoint, spendingTxid: +List<U32>, beef: +List<U32>}
  WithdrawPayload{outpoint: Outpoint, reason: String}
  AssessmentInvalidatedPayload{contextId: String, reason: String}

type ObservationKind is Data:
  OutputKind{}
  SpendKind{}
  WithdrawKind{}
  AssessmentInvalidatedKind{}

type Observation is Data:
  Observation{id: String, scope: Scope, kind: ObservationKind, payload: ObservationPayload}

type DedupKey is Data:
  DedupKey{partition: Partition, scope: Scope, id: String}

type SourceGroup is Data:
  SourceGroup{id: String, sequence: U64.U64, observations: +List<Observation>}

type CoveragePhase is Data:
  Snapshot{}
  Live{}
  Finite{}

type CoverageStatus is Data:
  PartialCoverage{}
  CompleteCoverage{}
  ResetRequired{}
  UnavailableCoverage{}
  LimitedCoverage{}

type Checkpoint is Data:
  Checkpoint{session: String, cursor: String, expiresAt: U64.U64, replayUntil: U64.U64}

type Coverage is Data:
  Coverage{scope: Scope, phase: CoveragePhase, status: CoverageStatus, through: Maybe<&2, U64.U64>, highWater: Maybe<&2, U64.U64>}

type Authentication is Data:
  Brc103{}
  ConfiguredTransport{}

type Provenance is Data:
  Provenance{partition: Partition, generation: U64.U64, adapter: String, scope: Scope, authentication: Authentication, peer: String, receivedAt: U64.U64}

type SourceBatch is Data:
  SourceBatch{provenance: Provenance, groups: +List<SourceGroup>, coverage: Coverage, checkpoint: Maybe<&2, Checkpoint>}

type CurrentnessState is Data:
  Unknown{}
  ReportedUnspent{}
  Spent{}
  Conflicted{}
  Stale{}

type CurrentOrigin is Data:
  LocalOrigin{}
  SourceOrigin{scope: Scope}

type Currentness is Data:
  Currentness{id: +List<U32>, outpoint: Outpoint, state: CurrentnessState, contextId: String, generation: U64.U64, policyDigest: +List<U32>, origin: CurrentOrigin, evidenceIds: +List<+List<U32>>, expiresAt: Maybe<&2, U64.U64>}

type StoreRevision is Data:
  StoreRevision{received: U64.U64, accepted: U64.U64}

type MutationKind is Data:
  ReceiveKind{}
  AcceptKind{}
  ReconcileKind{}
  InvalidateKind{}
  ContextKind{}

type CommitRecord is Data:
  CommitRecord{key: +List<U32>, body: +List<U32>, revision: StoreRevision}

type CommitOutcome is Data:
  Committed{revision: StoreRevision}
  Replayed{revision: StoreRevision}
  Conflict{}
  Equivocation{}
  Limited{}

type StoreState is Data:
  StoreState{received: U64.U64, accepted: U64.U64, entries: +List<CommitRecord>}

type MembershipEntry is Data:
  MembershipEntry{outpoint: Outpoint, present: Bool, generation: U64.U64, sequence: U64.U64, observationId: String}

type PendingSnapshot is Data:
  PendingSnapshot{generation: U64.U64, through: U64.U64, entries: +List<MembershipEntry>}

type SourceState is Data:
  SourceState{generation: U64.U64, through: U64.U64, entries: +List<MembershipEntry>, pending: Maybe<&2, PendingSnapshot>}

type ApplyOutcome is Data:
  Applied{}
  StaleReplay{}

type ApplyResult is Data:
  ApplyResult{state: SourceState, outcome: ApplyOutcome}

type BytePair is Data:
  BytePair{first: +List<U32>, second: +List<U32>}

type GetMutationOutcome is Data:
  Saved{revision: StoreRevision}
  Absent{}

# ==============================================================================
# Ports with typed unavailable results (never booleans)
# ==============================================================================

type OutputKnowledgePort is Data:
  Available{}
  Unavailable{}

# ==============================================================================
# BRC-192 section 1 — validity of the shared carriers
# ==============================================================================

def chain_32(+c: Chain) -> Bool:
  match c:
    case Chain{_, genesisHash}:
      is_32(genesisHash)

def scope_digests_32(+s: Scope) -> Bool:
  match s:
    case Scope{_, _, _, queryDigest, rulesDigest, _, _}:
      is_32(queryDigest) && is_32(rulesDigest)

def evidence_32(+e: Evidence) -> Bool:
  match e:
    case Evidence{txid, _, beef}:
      is_32(txid) && Validated.bytes_ok(beef)

def outpoint_32(+o: Outpoint) -> Bool:
  match o:
    case Outpoint{chain, txid, _}:
      is_32(txid) && chain_32(chain)

def chain_eq(+a: Chain, +b: Chain) -> Bool:
  match a b:
    case Chain{na, ga} Chain{nb, gb}:
      string_eq(na, nb) && bytes_eq(ga, gb)

def outpoint_eq(+a: Outpoint, +b: Outpoint) -> Bool:
  match a b:
    case Outpoint{ca, ta, ia} Outpoint{cb, tb, ib}:
      chain_eq(ca, cb) && bytes_eq(ta, tb) && U32.is_eq(ia, ib)

def partition_eq(+a: Partition, +b: Partition) -> Bool:
  match a b:
    case Partition{aa, ca, ca2} Partition{ab, cb, cb2}:
      string_eq(aa, ab) && string_eq(ca, cb) && string_eq(ca2, cb2)

def scope_eq(+a: Scope, +b: Scope) -> Bool:
  match a b:
    case Scope{cha, pa, sa, qda, rda, aca, ea} Scope{chb, pb, sb, qdb, rdb, acb, eb}:
      chain_eq(cha, chb) && string_eq(pa, pb) && string_eq(sa, sb) && bytes_eq(qda, qdb) && bytes_eq(rda, rdb) && string_eq(aca, acb) && string_eq(ea, eb)

# ==============================================================================
# BRC-192 section 2 — observations, dedup keys and equivocation
# ==============================================================================

def context_eq.some(+x: ContextRef, +y: ContextRef) -> Bool:
  match x y:
    case ContextRef{sx, bx} ContextRef{sy, by}:
      string_eq(sx, sy) && bytes_eq(bx, by)

def context_eq(+a: Maybe<&2, ContextRef>, +b: Maybe<&2, ContextRef>) -> Bool:
  match a b:
    case None{} None{}:
      True{}
    case None{} _:
      False{}
    case _ None{}:
      False{}
    case Some{x} Some{y}:
      context_eq.some(x, y)

def evidence_eq(+a: Evidence, +b: Evidence) -> Bool:
  match a b:
    case Evidence{txa, ia, ba} Evidence{txb, ib, bb}:
      bytes_eq(txa, txb) && U32.is_eq(ia, ib) && bytes_eq(ba, bb)

def payload_eq(+a: ObservationPayload, +b: ObservationPayload) -> Bool:
  match a b:
    case OutputPayload{ea, ca} OutputPayload{eb, cb}:
      evidence_eq(ea, eb) && context_eq(ca, cb)
    case SpendPayload{pa, sa, ba} SpendPayload{pb, sb, bb}:
      outpoint_eq(pa, pb) && bytes_eq(sa, sb) && bytes_eq(ba, bb)
    case WithdrawPayload{oa, ra} WithdrawPayload{ob, rb}:
      outpoint_eq(oa, ob) && string_eq(ra, rb)
    case AssessmentInvalidatedPayload{ca, ra} AssessmentInvalidatedPayload{cb, rb}:
      string_eq(ca, cb) && string_eq(ra, rb)
    case _ _:
      False{}

def kind_eq(+a: ObservationKind, +b: ObservationKind) -> Bool:
  match a b:
    case OutputKind{} OutputKind{}:
      True{}
    case SpendKind{} SpendKind{}:
      True{}
    case WithdrawKind{} WithdrawKind{}:
      True{}
    case AssessmentInvalidatedKind{} AssessmentInvalidatedKind{}:
      True{}
    case _ _:
      False{}

def observation_eq(+a: Observation, +b: Observation) -> Bool:
  match a b:
    case Observation{ida, sa, ka, pa} Observation{idb, sb, kb, pb}:
      string_eq(ida, idb) && scope_eq(sa, sb) && kind_eq(ka, kb) && payload_eq(pa, pb)

def dedup_key_eq(+a: DedupKey, +b: DedupKey) -> Bool:
  match a b:
    case DedupKey{pa, sa, ia} DedupKey{pb, sb, ib}:
      partition_eq(pa, pb) && scope_eq(sa, sb) && string_eq(ia, ib)

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

# Same (partition, scope, id) key with different normalized observation bytes
# is equivocation; identical replay is a no-op (section 2).
def is_equivocation(+ka: DedupKey, +va: Observation, +kb: DedupKey, +vb: Observation) -> Bool:
  dedup_key_eq(ka, kb) && notb(observation_eq(va, vb))

def is_membership_kind(+k: ObservationKind) -> Bool:
  match k:
    case OutputKind{}:
      True{}
    case SpendKind{}:
      True{}
    case WithdrawKind{}:
      True{}
    case AssessmentInvalidatedKind{}:
      False{}

# ==============================================================================
# BRC-192 section 5/8 — batch scope validation and sequence rules
# ==============================================================================

def payload_scope.ok(+ok: Bool) -> Result<&2, &2, OutputKnowledgeError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadScope{}}

def observation_scope_ok(+session: Scope, +o: Observation) -> Bool:
  match o:
    case Observation{_, scope, _, _}:
      scope_eq(scope, session)

def all_observations_scope_ok(+session: Scope, +obs: +List<Observation>) -> Bool:
  match obs:
    case Nil{}:
      True{}
    case +h <> t:
      observation_scope_ok(session, h) && all_observations_scope_ok(session, t)

def group_scope_ok(+session: Scope, +g: SourceGroup) -> Bool:
  match g:
    case SourceGroup{_, _, observations}:
      all_observations_scope_ok(session, observations)

def groups_scope_ok(+session: Scope, +groups: +List<SourceGroup>) -> Bool:
  match groups:
    case Nil{}:
      True{}
    case +h <> t:
      group_scope_ok(session, h) && groups_scope_ok(session, t)

def groups_ascending.rest(+xs: +List<SourceGroup>, +prev: U64.U64, +ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case SourceGroup{_, sequence, _}:
          groups_ascending.rest(t, sequence, ok && u64_lt(prev, sequence))

def groups_ascending(+groups: +List<SourceGroup>) -> Bool:
  match groups:
    case Nil{}:
      True{}
    case +h <> t:
      match h:
        case SourceGroup{_, sequence, _}:
          groups_ascending.rest(t, sequence, True{})

def phase_zero(+p: CoveragePhase) -> Bool:
  match p:
    case Finite{}:
      True{}
    case _:
      False{}

def finite_groups_zero(+groups: +List<SourceGroup>) -> Bool:
  match groups:
    case Nil{}:
      True{}
    case +h <> t:
      match h:
        case SourceGroup{_, sequence, _}:
          u64_len_is_zero(sequence) && finite_groups_zero(t)

def batch_structure_ok.flag(+finite: Bool, +groups: +List<SourceGroup>) -> Bool:
  match finite:
    case True{}:
      finite_groups_zero(groups)
    case False{}:
      True{}

def batch_structure_ok(+b: SourceBatch) -> Bool:
  match b:
    case SourceBatch{_, groups, coverage, _}:
      match coverage:
        case Coverage{_, phase, _, _, _}:
          batch_structure_ok.flag(phase_zero(phase), groups)

def batch_scope_proof(+session: Scope, +b: SourceBatch) -> Bool:
  match b:
    case SourceBatch{provenance, groups, coverage, _}:
      match provenance:
        case Provenance{_, _, _, pscope, _, _, _}:
          match coverage:
            case Coverage{cscope, _, _, _, _}:
              scope_eq(pscope, session) && scope_eq(cscope, session) && groups_scope_ok(session, groups)

def validate_batch.seq(+b: SourceBatch) -> Bool:
  match b:
    case SourceBatch{_, groups, _, _}:
      groups_ascending(groups) && batch_structure_ok(b)

def validate_batch.go(+b: SourceBatch, +r_scope: Result<&2, &2, OutputKnowledgeError, Unit>, +seq_ok: Bool) -> Result<&2, &2, OutputKnowledgeError, SourceBatch>:
  match r_scope:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match seq_ok:
        case True{}:
          Done{b}
        case False{}:
          Fail{OutOfOrder{}}

def validate_batch(+session: Scope, +b: SourceBatch) -> Result<&2, &2, OutputKnowledgeError, SourceBatch>:
  validate_batch.go(b, payload_scope.ok(batch_scope_proof(session, b)), validate_batch.seq(b))

# ==============================================================================
# BRC-192 section 2/10.5 — per-source membership state machine
# (withdraw/re-entry; source generation and sequence)
# ==============================================================================

def membership_present.pick(+same: Bool, +present: Bool, +rest: Bool) -> Bool:
  match same:
    case True{}:
      present
    case False{}:
      rest

def membership_present.go(+xs: +List<MembershipEntry>, +outpoint: Outpoint) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      match h:
        case MembershipEntry{h_outpoint, present, _, _, _}:
          membership_present.pick(outpoint_eq(h_outpoint, outpoint), present, membership_present.go(t, outpoint))

def bool_or(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def upsert_membership.gate(+same: Bool, +replaced: Bool, +h: MembershipEntry, +new: MembershipEntry, +acc: +List<MembershipEntry>) -> +List<MembershipEntry>:
  match same:
    case True{}:
      match replaced:
        case True{}:
          Con{h, acc}
        case False{}:
          Con{new, acc}
    case False{}:
      Con{h, acc}

def upsert_membership.done(+replaced: Bool, +acc: +List<MembershipEntry>, +new: MembershipEntry) -> +List<MembershipEntry>:
  match replaced:
    case True{}:
      List.reverse(&2, MembershipEntry, acc)
    case False{}:
      List.append(&2, MembershipEntry, List.reverse(&2, MembershipEntry, acc), [new])

def upsert_membership.go(+entries: +List<MembershipEntry>, +new_outpoint: Outpoint, +new: MembershipEntry, +replaced: Bool, +acc: +List<MembershipEntry>) -> +List<MembershipEntry>:
  match entries:
    case Nil{}:
      upsert_membership.done(replaced, acc, new)
    case +h <> t:
      match h:
        case MembershipEntry{h_outpoint, _, _, _, _}:
          upsert_membership.go(t, new_outpoint, new, bool_or(replaced, outpoint_eq(h_outpoint, new_outpoint)), upsert_membership.gate(outpoint_eq(h_outpoint, new_outpoint), replaced, h, new, acc))

def upsert_membership(+entries: +List<MembershipEntry>, +new: MembershipEntry) -> +List<MembershipEntry>:
  match new:
    case MembershipEntry{new_outpoint, _, _, _, _}:
      upsert_membership.go(entries, new_outpoint, new, False{}, Nil{})

# All-or-nothing precheck: a membership event group carries output/withdraw
# kinds with matching payload shapes only; anything else refuses the whole
# group before any entry changes.
def observation_membership_ok(+obs: Observation) -> Bool:
  match obs:
    case Observation{_, _, kind, payload}:
      match kind:
        case OutputKind{}:
          match payload:
            case OutputPayload{_, _}:
              True{}
            case _:
              False{}
        case WithdrawKind{}:
          match payload:
            case WithdrawPayload{_, _}:
              True{}
            case _:
              False{}
        case _:
          False{}

def all_membership_ok(+obs: +List<Observation>) -> Bool:
  match obs:
    case Nil{}:
      True{}
    case +h <> t:
      observation_membership_ok(h) && all_membership_ok(t)

def apply_membership_to_entries(+chain: Chain, +generation: U64.U64, +sequence: U64.U64, +obs: +List<Observation>, +entries: +List<MembershipEntry>) -> +List<MembershipEntry>:
  match obs:
    case Nil{}:
      entries
    case +h <> t:
      match h:
        case Observation{id, _, kind, payload}:
          match kind:
            case OutputKind{}:
              match payload:
                case OutputPayload{evidence, _}:
                  match evidence:
                    case Evidence{txid, outputIndex, _}:
                      apply_membership_to_entries(chain, generation, sequence, t, upsert_membership(entries, MembershipEntry{Outpoint{chain, txid, outputIndex}, True{}, generation, sequence, id}))
                case _:
                  apply_membership_to_entries(chain, generation, sequence, t, entries)
            case WithdrawKind{}:
              match payload:
                case WithdrawPayload{outpoint, _}:
                  apply_membership_to_entries(chain, generation, sequence, t, upsert_membership(entries, MembershipEntry{outpoint, False{}, generation, sequence, id}))
                case _:
                  apply_membership_to_entries(chain, generation, sequence, t, entries)
            case _:
              apply_membership_to_entries(chain, generation, sequence, t, entries)

def apply_group.lt(+lt: Bool, +s_generation: U64.U64, +chain: Chain, +generation: U64.U64, +group: SourceGroup) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match lt:
    case True{}:
      Fail{StaleGeneration{}}
    case False{}:
      Fail{OutOfOrder{}}

def apply_group.publish.checked2(+ok: Bool, +s_generation: U64.U64, +s_entries: +List<MembershipEntry>, +chain: Chain, +sequence: U64.U64, +observations: +List<Observation>) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match ok:
    case True{}:
      Done{ApplyResult{SourceState{s_generation, sequence, apply_membership_to_entries(chain, s_generation, sequence, observations, s_entries), None{}}, Applied{}}}
    case False{}:
      # atomic rejection: the whole group is refused, no entry changes
      Fail{WrongKind{}}

def apply_group.publish.fresh(+s_generation: U64.U64, +s_entries: +List<MembershipEntry>, +chain: Chain, +group: SourceGroup) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match group:
    case SourceGroup{_, sequence, observations}:
      apply_group.publish.checked2(all_membership_ok(observations), s_generation, s_entries, chain, sequence, observations)

def apply_group.publish.check(+le: Bool, +s_generation: U64.U64, +s_through: U64.U64, +s_entries: +List<MembershipEntry>, +chain: Chain, +group: SourceGroup) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match le:
    case True{}:
      Done{ApplyResult{SourceState{s_generation, s_through, s_entries, None{}}, StaleReplay{}}}
    case False{}:
      apply_group.publish.fresh(s_generation, s_entries, chain, group)

def apply_group.publish(+st: SourceState, +chain: Chain, +group: SourceGroup) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match st:
    case SourceState{s_generation, s_through, s_entries, _}:
      match group:
        case SourceGroup{_, sequence, _}:
          apply_group.publish.check(u64_le(sequence, s_through), s_generation, s_through, s_entries, chain, group)

def apply_group.eq(+eq: Bool, +s_generation: U64.U64, +s_through: U64.U64, +s_entries: +List<MembershipEntry>, +s_pending: Maybe<&2, PendingSnapshot>, +chain: Chain, +generation: U64.U64, +group: SourceGroup) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match eq:
    case True{}:
      match s_pending:
        case Some{_}:
          # a snapshot is staged: events for the published generation are fenced
          Fail{StaleGeneration{}}
        case None{}:
          apply_group.publish(SourceState{s_generation, s_through, s_entries, None{}}, chain, group)
    case False{}:
      apply_group.lt(u64_lt(generation, s_generation), s_generation, chain, generation, group)

def apply_group(+st: SourceState, +chain: Chain, +generation: U64.U64, +group: SourceGroup) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match st:
    case SourceState{s_generation, s_through, s_entries, s_pending}:
      apply_group.eq(u64_eq(generation, s_generation), s_generation, s_through, s_entries, s_pending, chain, generation, group)

def stage_snapshot.fresh(+st: SourceState, +generation: U64.U64) -> Result<&2, &2, OutputKnowledgeError, SourceState>:
  match st:
    case SourceState{s_generation, s_through, s_entries, s_pending}:
      match s_pending:
        case Some{_}:
          Fail{OutOfOrder{}}
        case None{}:
          Done{SourceState{s_generation, s_through, s_entries, Some{PendingSnapshot{generation, U64.U64{0, 0}, Nil{}}}}}

# A source reset stages a new snapshot generation: observations tagged with
# the retired generation are refused (the fence). Publication swaps the
# membership atomically; until then the staged entries change nothing.
def stage_snapshot.gate(+le: Bool, +st: SourceState, +generation: U64.U64) -> Result<&2, &2, OutputKnowledgeError, SourceState>:
  match le:
    case True{}:
      Fail{OutOfOrder{}}
    case False{}:
      stage_snapshot.fresh(st, generation)

def stage_snapshot(+st: SourceState, +generation: U64.U64) -> Result<&2, &2, OutputKnowledgeError, SourceState>:
  match st:
    case SourceState{s_generation, s_through, s_entries, s_pending}:
      stage_snapshot.gate(u64_le(generation, s_generation), SourceState{s_generation, s_through, s_entries, s_pending}, generation)

def apply_pending_group.checked(+ok: Bool, +s_generation: U64.U64, +s_through: U64.U64, +s_entries: +List<MembershipEntry>, +chain: Chain, +sequence: U64.U64, +observations: +List<Observation>, +p_generation: U64.U64, +p_entries: +List<MembershipEntry>) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match ok:
    case True{}:
      Done{ApplyResult{SourceState{s_generation, s_through, s_entries, Some{PendingSnapshot{p_generation, sequence, apply_membership_to_entries(chain, p_generation, sequence, observations, p_entries)}}}, Applied{}}}
    case False{}:
      # atomic rejection: the whole group is refused, no staged entry changes
      Fail{WrongKind{}}

def apply_pending_group.go(+st: SourceState, +chain: Chain, +group: SourceGroup, +p: PendingSnapshot) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match st:
    case SourceState{s_generation, s_through, s_entries, _}:
      match group:
        case SourceGroup{_, sequence, observations}:
          match p:
            case PendingSnapshot{p_generation, _, p_entries}:
              apply_pending_group.checked(all_membership_ok(observations), s_generation, s_through, s_entries, chain, sequence, observations, p_generation, p_entries)

def apply_pending_group.replay(+le: Bool, +st: SourceState, +chain: Chain, +group: SourceGroup, +p: PendingSnapshot, +sequence: U64.U64) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match le:
    case True{}:
      Done{ApplyResult{st, StaleReplay{}}}
    case False{}:
      apply_pending_group.go(st, chain, group, p)

def apply_pending_group(+st: SourceState, +chain: Chain, +group: SourceGroup) -> Result<&2, &2, OutputKnowledgeError, ApplyResult>:
  match st:
    case SourceState{s_generation, s_through, s_entries, s_pending}:
      match s_pending:
        case Some{p}:
          match p:
            case PendingSnapshot{_, p_through, _}:
              match group:
                case SourceGroup{_, sequence, _}:
                  apply_pending_group.replay(u64_le(sequence, p_through), st, chain, group, p, sequence)
        case None{}:
          Fail{NoPendingSnapshot{}}

def publish_snapshot(+st: SourceState) -> Result<&2, &2, OutputKnowledgeError, SourceState>:
  match st:
    case SourceState{_, _, _, s_pending}:
      match s_pending:
        case Some{p}:
          match p:
            case PendingSnapshot{p_generation, p_through, p_entries}:
              Done{SourceState{p_generation, p_through, p_entries, None{}}}
        case None{}:
          Fail{NoPendingSnapshot{}}

def membership_present(+st: SourceState, +outpoint: Outpoint) -> Bool:
  match st:
    case SourceState{_, _, entries, _}:
      membership_present.go(entries, outpoint)

# ==============================================================================
# BRC-192 section 8 — store commit/replay revision contract
# Replay lookup precedes revision comparison; checked U64 arithmetic; a
# mismatched revision is conflict with no partial write; overflow is limited
# before any mutation.
# ==============================================================================

def find_record.pick(+acc: Maybe<&2, CommitRecord>, +same: Bool, +h: CommitRecord) -> Maybe<&2, CommitRecord>:
  match acc:
    case Some{r}:
      Some{r}
    case None{}:
      match same:
        case True{}:
          Some{h}
        case False{}:
          None{}

def find_record.go(+entries: +List<CommitRecord>, +key: +List<U32>, +acc: Maybe<&2, CommitRecord>) -> Maybe<&2, CommitRecord>:
  match entries:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case CommitRecord{h_key, _, _}:
          find_record.go(t, key, find_record.pick(acc, bytes_eq(h_key, key), h))

def find_record(+entries: +List<CommitRecord>, +key: +List<U32>) -> Maybe<&2, CommitRecord>:
  find_record.go(entries, key, None{})

def commit_mutation.commit(+st: StoreState, +key: +List<U32>, +body: +List<U32>, +rev: StoreRevision) -> (CommitOutcome & StoreState):
  match st:
    case StoreState{_, _, entries}:
      match rev:
        case StoreRevision{rr, ra}:
          (Committed{rev}, StoreState{rr, ra, List.append(&2, CommitRecord, entries, [CommitRecord{key, body, rev}])})

def commit_mutation.commit_plain(+st: StoreState, +key: +List<U32>, +body: +List<U32>, +r1: U64.U64, +accepted: U64.U64) -> (CommitOutcome & StoreState):
  commit_mutation.commit(st, key, body, StoreRevision{r1, accepted})

def commit_mutation.commit_accepted(+st: StoreState, +key: +List<U32>, +body: +List<U32>, +r1: U64.U64, +r2: Result<&2, &2, U64.AmountError, U64.U64>) -> (CommitOutcome & StoreState):
  match r2:
    case Fail{_}:
      (Limited{}, st)
    case Done{a1}:
      commit_mutation.commit(st, key, body, StoreRevision{r1, a1})

def commit_mutation.commit_advance.kind(+st: StoreState, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>, +r1: U64.U64, +accepted: U64.U64) -> (CommitOutcome & StoreState):
  match kind:
    case ReceiveKind{}:
      commit_mutation.commit_plain(st, key, body, r1, accepted)
    case _:
      commit_mutation.commit_accepted(st, key, body, r1, U64.add(accepted, U64.U64{1, 0}))

def commit_mutation.commit_advance(+st: StoreState, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>, +r1: U64.U64) -> (CommitOutcome & StoreState):
  match st:
    case StoreState{_, accepted, _}:
      commit_mutation.commit_advance.kind(st, kind, key, body, r1, accepted)

def commit_mutation.commit_with_rev(+r: Result<&2, &2, U64.AmountError, U64.U64>, +st: StoreState, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>) -> (CommitOutcome & StoreState):
  match r:
    case Fail{_}:
      (Limited{}, st)
    case Done{r1}:
      commit_mutation.commit_advance(st, kind, key, body, r1)

def commit_mutation.replay.body(+same: Bool, +st: StoreState, +rec_rev: StoreRevision, +rec_body: +List<U32>, +body: +List<U32>) -> (CommitOutcome & StoreState):
  match same:
    case True{}:
      (Replayed{rec_rev}, st)
    case False{}:
      (Equivocation{}, st)

def commit_mutation.replay(+st: StoreState, +rec: CommitRecord, +body: +List<U32>) -> (CommitOutcome & StoreState):
  match rec:
    case CommitRecord{_, rec_body, rec_rev}:
      commit_mutation.replay.body(bytes_eq(rec_body, body), st, rec_rev, rec_body, body)

def commit_mutation.unseen.eq(+st: StoreState, +expected_received: U64.U64, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>) -> (CommitOutcome & StoreState):
  match st:
    case StoreState{received, _, _}:
      commit_mutation.commit_with_rev(U64.add(received, U64.U64{1, 0}), st, kind, key, body)

def commit_mutation.unseen(+eq: Bool, +st: StoreState, +expected_received: U64.U64, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>) -> (CommitOutcome & StoreState):
  match eq:
    case False{}:
      (Conflict{}, st)
    case True{}:
      commit_mutation.unseen.eq(st, expected_received, kind, key, body)

def commit_mutation.found.unseen(+st: StoreState, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>, +expected_received: U64.U64) -> (CommitOutcome & StoreState):
  match st:
    case StoreState{received, _, _}:
      commit_mutation.unseen(u64_eq(received, expected_received), st, expected_received, kind, key, body)

def commit_mutation.found(+found: Maybe<&2, CommitRecord>, +st: StoreState, +expected_received: U64.U64, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>) -> (CommitOutcome & StoreState):
  match found:
    case Some{rec}:
      commit_mutation.replay(st, rec, body)
    case None{}:
      commit_mutation.found.unseen(st, kind, key, body, expected_received)

def commit_mutation(+st: StoreState, +expected_received: U64.U64, +kind: MutationKind, +key: +List<U32>, +body: +List<U32>) -> (CommitOutcome & StoreState):
  match st:
    case StoreState{_, _, entries}:
      commit_mutation.found(find_record(entries, key), st, expected_received, kind, key, body)

# The lost-commit contract: replay returns the saved result, or Absent; only
# Absent permits repeating the operation.
def get_mutation.go(+r: Maybe<&2, CommitRecord>) -> GetMutationOutcome:
  match r:
    case Some{rec}:
      match rec:
        case CommitRecord{_, _, rev}:
          Saved{rev}
    case None{}:
      Absent{}

def get_mutation(+st: StoreState, +key: +List<U32>) -> GetMutationOutcome:
  match st:
    case StoreState{_, _, entries}:
      get_mutation.go(find_record(entries, key))

# ==============================================================================
# BRC-192 section 8 — projector presentation ordering (never an event order)
# Projector inputs are sorted by UTF-8 bytes of JCS(scope), then UTF-8
# observation ID; facts by chain/txid; assessments by ID. Lexicographic byte
# order on caller-supplied key bytes.
# ==============================================================================

def pair_le.tie(+fa: +List<U32>, +fb: +List<U32>, +sa: +List<U32>, +sb: +List<U32>) -> Bool:
  bytes_eq(fa, fb) && (bytes_lt(sa, sb) || bytes_eq(sa, sb))

def pair_le(+a: BytePair, +b: BytePair) -> Bool:
  match a b:
    case BytePair{fa, sa} BytePair{fb, sb}:
      bytes_lt(fa, fb) || pair_le.tie(fa, fb, sa, sb)

def pairs_sorted.rest(+xs: +List<BytePair>, +prev: BytePair, +ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      pairs_sorted.rest(t, h, ok && pair_le(prev, h))

def pairs_sorted(+xs: +List<BytePair>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      pairs_sorted.rest(t, h, True{})

# ==============================================================================
# BRC-192 section 8 — Currentness record-coherence gates
# ==============================================================================

def expired(+now: U64.U64, +expiresAt: U64.U64) -> Bool:
  # an expiry is exclusive: expired when now >= expiresAt
  u64_le(expiresAt, now)

def currentness_expired(+c: Currentness, +now: U64.U64) -> Bool:
  match c:
    case Currentness{_, _, _, _, _, _, _, _, expiresAt}:
      match expiresAt:
        case Some{e}:
          expired(now, e)
        case None{}:
          False{}

# `spent` requires verified spending evidence; the references are evidence IDs
# (variant IDs), and the spend edges themselves are derived from transaction
# inputs (section 10).
def spent_requires_evidence.state(+state: CurrentnessState, +evidenceIds: +List<+List<U32>>) -> Bool:
  match state:
    case Spent{}:
      is_nonempty(evidenceIds)
    case _:
      True{}

def spent_requires_evidence(+c: Currentness) -> Bool:
  match c:
    case Currentness{_, _, state, _, _, _, _, evidenceIds, _}:
      spent_requires_evidence.state(state, evidenceIds)

# A source-reported unspent assessment requires origin.kind=source, its exact
# scope and an expiry (section 8).
def unspent_requires_source_scope.state(+state: CurrentnessState, +origin: CurrentOrigin, +expiresAt: Maybe<&2, U64.U64>) -> Bool:
  match state:
    case ReportedUnspent{}:
      match origin:
        case SourceOrigin{_}:
          match expiresAt:
            case Some{_}:
              True{}
            case None{}:
              False{}
        case LocalOrigin{}:
          False{}
    case _:
      True{}

def unspent_requires_source_scope(+c: Currentness) -> Bool:
  match c:
    case Currentness{_, _, state, _, _, _, origin, _, expiresAt}:
      unspent_requires_source_scope.state(state, origin, expiresAt)

def network_port_availability() -> OutputKnowledgePort:
  Unavailable{}

def storage_port_availability() -> OutputKnowledgePort:
  # the commit contract is modeled pure in this module; real persistence is the host's
  Unavailable{}

def verification_port_availability() -> OutputKnowledgePort:
  Available{}

def needed_backend_result() -> Result<&2, &2, OutputKnowledgeError, Unit>:
  Fail{MissingDependency{}}

# ==============================================================================
# BRC-192 §§1, 2, 8, 9 — Signed packets, variant IDs and verified SPV evidence
# ==============================================================================

type KnowledgeVerifyError is Data:
  KvBadBytes{}
  KvBadPacketType{}
  KvBadSignerKey{}
  KvRequiresAnyoneVerifier{}
  KvSignerRoleMismatch{}
  KvSignatureFailed{error: Msg.MsgError}
  KvUnresolvedTxidOnly{}
  KvEvidenceFailed{error: Metadata.OutpointEvidenceError}
  KvPackageFailed{error: Package.PackageError}
  KvSpendTxidMismatch{}
  KvSpendMissingTx{}
  KvSpendDoesNotConsumeOutpoint{}

type VerifiedPacket is Data:
  VerifiedPacket{digest: +List<U32>, signer: +List<U32>}

type VerifiedOutputEvidence is Data:
  VerifiedOutputEvidence{variant_id: +List<U32>, verified: Metadata.VerifiedOutpoint}

type VerifiedSpendEvidence is Data:
  VerifiedSpendEvidence{variant_id: +List<U32>, spending_txid: +List<U32>, consumed_txid: +List<U32>, consumed_vout: U32}

def commit_record_bytes_ok(+key: +List<U32>, +body: +List<U32>) -> Bool:
  is_32(key) && Validated.bytes_ok(body)

def packet_type_len_ok(ok: Bool, type_bytes: +List<U32>, jcs_body: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
  match ok:
    case False{}: Fail{KvBadPacketType{}}
    case True{}:
      # "BRC-OUTPUT/1/" || UTF8(T) || 0x00 || UTF8(JCS(B))
      Done{List.append(&2, U32, [66, 82, 67, 45, 79, 85, 84, 80, 85, 84, 47, 49, 47],
        List.append(&2, U32, type_bytes, 0 <> jcs_body))}

def packet_preimage.utf8(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, jcs_body: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
  match r:
    case Fail{_}: Fail{KvBadPacketType{}}
    case Done{+tb}:
      +n = List.length(&2, U32, tb)
      packet_type_len_ok(Nat.is_ge(n, 1n) && Nat.is_le(n, 1024n), tb, jcs_body)

def packet_preimage.bytes(ok: Bool, packet_type: String, jcs_body: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
  match ok:
    case False{}: Fail{KvBadBytes{}}
    case True{}: packet_preimage.utf8(Common.utf8_encode(Brc43.codepoints(packet_type)), jcs_body)

# BRC-192 §1: preimage(T, B) = UTF8("BRC-OUTPUT/1/" + T) || 0x00 || UTF8(JCS(B))
def packet_preimage(packet_type: String, +jcs_body: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
  packet_preimage.bytes(Validated.bytes_ok(jcs_body), packet_type, jcs_body)

def packet_digest(packet_type: String, +jcs_body: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
  do Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
    preimage : +List<U32> <- packet_preimage(packet_type, jcs_body)
    Done{Hash.sha256(preimage)}

def kv_is_anyone_verifier(v: +List<U32>) -> Bool:
  match v:
    case +b <> Nil{}: U32.is_eq(b, 0)
    case _: False{}

def verify_signed_packet.done(r: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>, +preimage: +List<U32>, +signer: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, VerifiedPacket>:
  match r:
    case Fail{e}: Fail{KvSignatureFailed{e}}
    case Done{_}: Done{VerifiedPacket{Hash.sha256(preimage), signer}}

def verify_signed_packet.gates(anyone_ok: Bool, role_ok: Bool, +preimage: +List<U32>, env: Msg.SignedEnvelope, +signer: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, VerifiedPacket>:
  match anyone_ok role_ok:
    case False{} _: Fail{KvRequiresAnyoneVerifier{}}
    case True{} False{}: Fail{KvSignerRoleMismatch{}}
    case True{} True{}: verify_signed_packet.done(Msg.verify_signed(preimage, env, Brc43.one_priv_bytes()), preimage, signer)

def verify_signed_packet.parsed(r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, +preimage: +List<U32>, +expected_signer: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, VerifiedPacket>:
  match r:
    case Fail{e}: Fail{KvSignatureFailed{e}}
    case Done{Msg.SignedEnvelope{+signer, +verifier, +kid, +sig}}:
      verify_signed_packet.gates(kv_is_anyone_verifier(verifier), bytes_eq(signer, expected_signer), preimage, Msg.SignedEnvelope{signer, verifier, kid, sig}, signer)

def verify_signed_packet.key(key_ok: Bool, packet_type: String, +jcs_body: +List<U32>, +sig_wire: +List<U32>, +expected_signer: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, VerifiedPacket>:
  match key_ok:
    case False{}: Fail{KvBadSignerKey{}}
    case True{}:
      do Result<&2, &2, KnowledgeVerifyError, VerifiedPacket>:
        preimage : +List<U32> <- packet_preimage(packet_type, jcs_body)
        verify_signed_packet.parsed(Msg.parse_signed(sig_wire), preimage, expected_signer)

# BRC-192 §§1, 9: verify BRC-77 anyone signature over preimage(T, B) and check expected on-curve signer identity.
def verify_signed_packet(packet_type: String, +jcs_body: +List<U32>, +sig_wire: +List<U32>, +expected_signer: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, VerifiedPacket>:
  verify_signed_packet.key(Common.sec_compressed_ok(expected_signer), packet_type, jcs_body, sig_wire, expected_signer)

# BRC-192 §8: variant ID is SHA-256(decoded BEEF bytes); empty BEEF is unresolved.
def evidence_variant_id.bytes(ok: Bool, beef: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
  match ok beef:
    case False{} _: Fail{KvBadBytes{}}
    case True{} Nil{}: Fail{KvUnresolvedTxidOnly{}}
    case True{} +h <> t: Done{Hash.sha256(h <> t)}

def evidence_variant_id(+beef: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, +List<U32>>:
  evidence_variant_id.bytes(Validated.bytes_ok(beef), beef)

def verify_output_evidence.res(r: Result<&2, &2, Metadata.OutpointEvidenceError, Metadata.VerifiedOutpoint>, +variant_id: +List<U32>) -> Result<&2, &2, KnowledgeVerifyError, VerifiedOutputEvidence>:
  match r:
    case Fail{e}: Fail{KvEvidenceFailed{e}}
    case Done{v}: Done{VerifiedOutputEvidence{variant_id, v}}

# BRC-192 §§2, 8: target-specific Atomic BEEF verification for an output Evidence record.
def verify_output_evidence(+ev: Evidence, +claimed_satoshis: U64.U64, +claimed_script: Maybe<&2, +List<U32>>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, KnowledgeVerifyError, VerifiedOutputEvidence>:
  match ev:
    case Evidence{+txid, +vout, +beef}:
      do Result<&2, &2, KnowledgeVerifyError, VerifiedOutputEvidence>:
        variant_id : +List<U32> <- evidence_variant_id(beef)
        verify_output_evidence.res(Metadata.verify_outpoint_evidence(Metadata.OutpointClaim{Prevout.Outpoint{txid, vout}, claimed_satoshis, claimed_script}, beef, view, policy), variant_id)

def inputs_consume_outpoint(inputs: +List<Tx.TxInBytes>, +target_txid: +List<U32>, +target_vout: U32) -> Bool:
  match inputs:
    case Nil{}: False{}
    case Tx.TxInBytes{Prevout.Outpoint{prev_txid, prev_vout}, _, _} <> t:
      bool_or(bytes_eq(prev_txid, target_txid) && U32.is_eq(prev_vout, target_vout), inputs_consume_outpoint(t, target_txid, target_vout))

def verify_spend_evidence.gate(consumed: Bool, +variant_id: +List<U32>, +spending_txid: +List<U32>, +prev_txid: +List<U32>, +prev_vout: U32) -> Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
  match consumed:
    case True{}: Done{VerifiedSpendEvidence{variant_id, spending_txid, prev_txid, prev_vout}}
    case False{}: Fail{KvSpendDoesNotConsumeOutpoint{}}

def verify_spend_evidence.tx(tx_opt: Maybe<&2, Tx.TransactionBytes>, +variant_id: +List<U32>, +spending_txid: +List<U32>, +prev_txid: +List<U32>, +prev_vout: U32) -> Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
  match tx_opt:
    case None{}: Fail{KvSpendMissingTx{}}
    case Some{Tx.TransactionBytes{_, inputs, _, _}}:
      verify_spend_evidence.gate(inputs_consume_outpoint(inputs, prev_txid, prev_vout), variant_id, spending_txid, prev_txid, prev_vout)

def verify_spend_evidence.verified(verified: Result<&2, &2, Package.PackageError, Package.PackageResult>, beef: Wire.BeefV2, +variant_id: +List<U32>, +spending_txid: +List<U32>, +prev_txid: +List<U32>, +prev_vout: U32) -> Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
  match verified beef:
    case Fail{e} _: Fail{KvPackageFailed{e}}
    case Done{Package.FullSpvVerified{subject, _}} Wire.BeefV2{_, records}:
      verify_spend_evidence.tx(Remittance.find_subject_tx(records, subject), variant_id, spending_txid, prev_txid, prev_vout)

def verify_spend_evidence.subject(same: Bool, +parts: Atomic.AtomicParts, +variant_id: +List<U32>, +spending_txid: +List<U32>, +prev_txid: +List<U32>, +prev_vout: U32, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
  match same:
    case False{}: Fail{KvSpendTxidMismatch{}}
    case True{}:
      match parts:
        case Atomic.AtomicParts{_, beef}:
          verify_spend_evidence.verified(Package.verify_atomic_wire(Done{parts}, view, policy), beef, variant_id, spending_txid, prev_txid, prev_vout)

def verify_spend_evidence.parsed(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +variant_id: +List<U32>, +spending_txid: +List<U32>, +prev_txid: +List<U32>, +prev_vout: U32, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
  match parsed:
    case Fail{e}: Fail{KvPackageFailed{Package.AtomicFailure{e}}}
    case Done{Atomic.AtomicParts{+subject, beef}}:
      verify_spend_evidence.subject(bytes_eq(subject, spending_txid), Atomic.AtomicParts{subject, beef}, variant_id, spending_txid, prev_txid, prev_vout, view, policy)

def verify_spend_evidence.ids(ids_ok: Bool, +prev_txid: +List<U32>, +prev_vout: U32, +spending_txid: +List<U32>, +beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
  match ids_ok:
    case False{}: Fail{KvBadBytes{}}
    case True{}:
      do Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
        variant_id : +List<U32> <- evidence_variant_id(beef)
        verify_spend_evidence.parsed(Atomic.atomic_parse(beef), variant_id, spending_txid, prev_txid, prev_vout, view, policy)

# BRC-192 §§8, 10.1: verify Atomic BEEF for spendingTxid and prove an actual input consumes `previous`.
def verify_spend_evidence(+previous: Outpoint, +spending_txid: +List<U32>, +beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, KnowledgeVerifyError, VerifiedSpendEvidence>:
  match previous:
    case Outpoint{chain, +prev_txid, +prev_vout}:
      verify_spend_evidence.ids(chain_32(chain) && is_32(prev_txid) && is_32(spending_txid), prev_txid, prev_vout, spending_txid, beef, view, policy)

