import Base
import ./common.bend as Common
import ../primitives/u64.bend as U64

# ==============================================================================
# BRC-155 — pull-based receipt tracking and local delivery policy
#            (bsv-plan-cat-receive-discovery)
# References: ReferenceRepos/BRCs/wallet/0155.md (BRC-155 Pull-Based Receive Discovery)
#
# WHAT THIS MODULE IS
#   * Typed source records: source id, generation and cursor (both U64) and the
#     set of seen outpoints. All inputs supplied; no network, no clock.
#   * Delivery decision over supplied events: accept a fresh event, skip a
#     duplicate delivery (idempotent by outpoint), or reject a stale event
#     (older generation, unknown generation, cursor behind the resume point,
#     source mismatch).
#   * Local cursors and generations are adapter policy, separate from the
#     BRC-155 nextIndex counter. Admission never acknowledges a delivery.
#   * Outpoint form is exactly the supplied byte string ("txid.vout" ASCII or
#     raw bytes); comparisons are bytewise.
#
# WHAT THIS MODULE IS NOT
#   * No network polling, no explorer queries, no SPV/BEEF verification,
#     no wallet-engine state mutation, no persistence.
#   * No rules about which addresses to hand out or how derivation works;
#     derivations are deterministic and out of this boundary.
#   * Prune/deep-scan/recover/allocation decisions are pure transitions
#     below over host-supplied facts (staleness, fresh-scan funded flags,
#     ingestion outcome, synced counter); scanning, clocks and the
#     save/load calls themselves remain adapter duties.
# ==============================================================================

# --------------------------------------------------------------------------
# Boolean/Nat helpers
# --------------------------------------------------------------------------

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

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def le_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat.go(p, q, acc)

def le_nat(a: Nat, b: Nat) -> Bool:
  le_nat.go(a, b, True{})

def gt_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      False{}
    case 1n+p:
      match b:
        case 0n:
          True{}
        case 1n+q:
          gt_nat.go(p, q, acc)

def gt_nat(a: Nat, b: Nat) -> Bool:
  gt_nat.go(a, b, False{})

def u64_eq.chk(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(a: U64.U64, b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def u64_gt.chk(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def u64_gt(a: U64.U64, b: U64.U64) -> Bool:
  u64_gt.chk(U64.cmp_u64(a, b))

def u64_ge.chk(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case EQ{}:
      True{}
    case LT{}:
      False{}

def u64_ge(a: U64.U64, b: U64.U64) -> Bool:
  u64_ge.chk(U64.cmp_u64(a, b))

def u64_lt.chk(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def u64_lt(a: U64.U64, b: U64.U64) -> Bool:
  u64_lt.chk(U64.cmp_u64(a, b))

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, List.length(&2, U32, bs))

def at_most_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(List.length(&2, U32, bs), t)

# --------------------------------------------------------------------------
# Byte helpers
# --------------------------------------------------------------------------

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_starts_with.go(+bs: +List<U32>, +pre: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      match pre:
        case Nil{}:
          acc
        case Con{_, _}:
          False{}
    case +bh <> bt:
      match pre:
        case Nil{}:
          acc
        case Con{+h, t}:
          bytes_starts_with.go(bt, t, andb(acc, U32.is_eq(bh, h)))

def bytes_starts_with(+bs: +List<U32>, +pre: +List<U32>) -> Bool:
  bytes_starts_with.go(bs, pre, True{})

# --------------------------------------------------------------------------
# Records: source state, delivered event, decision
# --------------------------------------------------------------------------

type DeliveredEvent is Data:
  DeliveredEvent{source_id: +List<U32>, generation: U64.U64, cursor: U64.U64, outpoint: +List<U32>, satoshis: U64.U64}

type DiscoverySourceState is Data:
  DiscoverySourceState{source_id: +List<U32>, generation: U64.U64, next_cursor: U64.U64, seen_outpoints: +List<+List<U32>>}

type DeliveryFailure is Data:
  MalformedEvent{}
  SourceMismatch{}
  OldGeneration{}
  UnknownGeneration{}
  BehindCursor{}

type DeliveryDecision is Data:
  Accept{pending: DeliveredEvent}
  SkipDuplicate{}
  RejectEvent{reason: DeliveryFailure}

def member_bytes(+ys: +List<+List<U32>>, +target: +List<U32>) -> Bool:
  match ys:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(bytes_eq(h, target), member_bytes(t, target))

def gen_kind.pick2(gt: Bool) -> U32:
  match gt:
    case True{}:
      2
    case False{}:
      0

def gen_kind.pick(lt: Bool, gt: Bool) -> U32:
  match lt:
    case True{}:
      1
    case False{}:
      gen_kind.pick2(gt)

def gen_kind.kind(+egen: U64.U64, +generation: U64.U64) -> U32:
  gen_kind.pick(u64_lt(egen, generation), u64_gt(egen, generation))

def gen_kind(+event: DeliveredEvent, +generation: U64.U64) -> U32:
  match event:
    case DeliveredEvent{_, egen, _, _, _}:
      gen_kind.kind(egen, generation)

def eq_u32(a: U32, b: U32) -> Bool:
  U32.is_eq(a, b)

def u64_add_or_max_h.go(a: U64.U64, b: U64.U64, r: Result<&2, &2, U64.AmountError, U64.U64>) -> U64.U64:
  match r:
    case Done{v}:
      v
    case Fail{_}:
      U64.U64{4294967295, 4294967295}

def u64_add_or_max_h(+a: U64.U64, +b: U64.U64) -> U64.U64:
  u64_add_or_max_h.go(a, b, U64.add(a, b))

def decide_delivery.seen2(event: DeliveredEvent, is_dup: Bool) -> DeliveryDecision:
  match is_dup:
    case True{}:
      SkipDuplicate{}
    case False{}:
      Accept{event}

def decide_delivery.seen(+event: DeliveredEvent, +seen_outpoints: +List<+List<U32>>) -> DeliveryDecision:
  match event:
    case DeliveredEvent{_, _, _, outpoint, _}:
      decide_delivery.seen2(event, member_bytes(seen_outpoints, outpoint))

def decide_delivery.cursor2(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>, behind: Bool) -> DeliveryDecision:
  match behind:
    case True{}:
      RejectEvent{BehindCursor{}}
    case False{}:
      decide_delivery.seen(event, seen_outpoints)

def decide_delivery.cursor(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>) -> DeliveryDecision:
  match event:
    case DeliveredEvent{_, _, ecur, _, _}:
      decide_delivery.cursor2(event, source_id, generation, next_cursor, seen_outpoints, u64_lt(ecur, next_cursor))

def decide_delivery.gen3.mx(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>, kind: U32, is_two: Bool) -> DeliveryDecision:
  match is_two:
    case True{}:
      RejectEvent{UnknownGeneration{}}
    case False{}:
      decide_delivery.cursor(event, source_id, generation, next_cursor, seen_outpoints)

def decide_delivery.gen3(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>, +kind: U32) -> DeliveryDecision:
  decide_delivery.gen3.mx(event, source_id, generation, next_cursor, seen_outpoints, kind, eq_u32(kind, 2))

def decide_delivery.gen2.mx(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>, kind: U32, is_one: Bool) -> DeliveryDecision:
  match is_one:
    case True{}:
      RejectEvent{OldGeneration{}}
    case False{}:
      decide_delivery.gen3(event, source_id, generation, next_cursor, seen_outpoints, kind)

def decide_delivery.gen2(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>, +kind: U32) -> DeliveryDecision:
  decide_delivery.gen2.mx(event, source_id, generation, next_cursor, seen_outpoints, kind, eq_u32(kind, 1))

def decide_delivery.gen(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>) -> DeliveryDecision:
  decide_delivery.gen2(event, source_id, generation, next_cursor, seen_outpoints, gen_kind(event, generation))

def decide_delivery.src(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>, same_source: Bool) -> DeliveryDecision:
  match same_source:
    case False{}:
      RejectEvent{SourceMismatch{}}
    case True{}:
      decide_delivery.gen(event, source_id, generation, next_cursor, seen_outpoints)

def decide_delivery.checked(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>, +src: +List<U32>, checked: Bool) -> DeliveryDecision:
  match checked:
    case False{}:
      RejectEvent{MalformedEvent{}}
    case True{}:
      decide_delivery.src(event, source_id, generation, next_cursor, seen_outpoints, bytes_eq(src, source_id))

def decide_delivery.go(+event: DeliveredEvent, +source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, +seen_outpoints: +List<+List<U32>>) -> DeliveryDecision:
  match event:
    case DeliveredEvent{src, egen, ecur, op, _}:
      decide_delivery.checked(event, source_id, generation, next_cursor, seen_outpoints, src, Common.bytes_ok(src) && Common.bytes_ok(op))

def decide_delivery(+event: DeliveredEvent, +state: DiscoverySourceState) -> DeliveryDecision:
  match state:
    case DiscoverySourceState{source_id, generation, next_cursor, seen_outpoints}:
      decide_delivery.go(event, source_id, generation, next_cursor, seen_outpoints)

# Host evidence for this exact receipt. Only the wallet engine can verify
# and durably internalize it. Retry after a crash uses the same outpoint.
type Ingestion is Data:
  VerificationFailed{}
  PersistenceFailed{}
  InternalizedDurably{}

# Revalidate against the latest serialized snapshot, never an admission-time
# copy. Stale generations and duplicate completions cannot overwrite it.
def commit_delivery(decision: DeliveryDecision, +state: DiscoverySourceState) -> DiscoverySourceState:
  match decision state:
    case Accept{DeliveredEvent{_, _, cursor, op, _}} DiscoverySourceState{src, gen, _, seen}:
      DiscoverySourceState{src, gen, u64_add_or_max_h(cursor, U64.U64{1, 0}), Con{op, seen}}
    case _ _:
      state

def finish_delivery(event: DeliveredEvent, +state: DiscoverySourceState, result: Ingestion) -> DiscoverySourceState:
  match result:
    case InternalizedDurably{}:
      commit_delivery(decide_delivery(event, state), state)
    case _:
      state

# BRC-155 Data model and discover/unsee. Only the receipt-related projection
# is passed here. The host keeps address, keyID, timestamps and invoice
# metadata keyed by stable index. next_index is never a delivery cursor.
type ReceiptEntry is Data:
  ReceiptEntry{index: U64.U64, active: Bool, seen: +List<+List<U32>>}

type ReceiptState is Data:
  ReceiptState{next_index: U64.U64, entries: +List<ReceiptEntry>}

type ReceiptChange is Data:
  Ingest{result: Ingestion}
  Unsee{}

def remove_seen.pick(equal: Bool, item: +List<U32>, rest: +List<+List<U32>>) -> +List<+List<U32>>:
  match equal:
    case True{}: rest
    case False{}: Con{item, rest}

def remove_seen(seen: +List<+List<U32>>, +op: +List<U32>) -> +List<+List<U32>>:
  match seen:
    case Nil{}: []
    case +h <> t: remove_seen.pick(bytes_eq(h, op), h, remove_seen(t, op))

def receipt_eligible(entries: +List<ReceiptEntry>, +index: U64.U64, +op: +List<U32>) -> Bool:
  match entries:
    case Nil{}: False{}
    case ReceiptEntry{i, active, seen} <> tail:
      (u64_eq(i, index) && active && notb(member_bytes(seen, op))) || receipt_eligible(tail, index, op)

def can_discover(state: ReceiptState, +index: U64.U64, +op: +List<U32>) -> Bool:
  match state:
    case ReceiptState{next, entries}:
      u64_lt(index, next) && Common.bytes_ok(op) && notb(bytes_eq(op, [])) && receipt_eligible(entries, index, op)

def unsee_entry(present: Bool, +i: U64.U64, active: Bool, +seen: +List<+List<U32>>, +op: +List<U32>) -> ReceiptEntry:
  match present:
    case True{}:
      ReceiptEntry{i, True{}, remove_seen(seen, op)}
    case False{}:
      ReceiptEntry{i, active, seen}

def change_entry(hit: Bool, change: ReceiptChange, +entry: ReceiptEntry, +op: +List<U32>) -> ReceiptEntry:
  match hit change entry:
    case True{} Unsee{} ReceiptEntry{i, active, +seen}:
      unsee_entry(member_bytes(seen, op), i, active, seen, op)
    case True{} Ingest{InternalizedDurably{}} ReceiptEntry{i, True{}, +seen}:
      ReceiptEntry{i, True{}, Con{op, seen}}
    case _ _ _:
      entry

def change_entries(entries: +List<ReceiptEntry>, +index: U64.U64, +op: +List<U32>, +change: ReceiptChange) -> +List<ReceiptEntry>:
  match entries:
    case Nil{}: []
    case ReceiptEntry{+i, active, seen} <> tail:
      Con{change_entry(u64_eq(i, index), change, ReceiptEntry{i, active, seen}, op), change_entries(tail, index, op, change)}

def update_receipts(ok: Bool, +state: ReceiptState, index: U64.U64, op: +List<U32>, change: ReceiptChange) -> ReceiptState:
  match ok state:
    case True{} ReceiptState{next, entries}:
      ReceiptState{next, change_entries(entries, index, op, change)}
    case _ _:
      state

# Precondition: one entry per issued index and a canonical txid.vout supplied
# by the host. Failed verification/storage leaves the entire state untouched.
def discover(+state: ReceiptState, +index: U64.U64, +op: +List<U32>, result: Ingestion) -> ReceiptState:
  match result:
    case InternalizedDurably{}:
      update_receipts(can_discover(state, index, op), state, index, op, Ingest{InternalizedDurably{}})
    case _:
      state

def unsee(state: ReceiptState, index: U64.U64, op: +List<U32>) -> ReceiptState:
  update_receipts(True{}, state, index, op, Unsee{})

def decision_reason_str(e: DeliveryFailure) -> String:
  match e:
    case MalformedEvent{}:
      "reject:malformed-event"
    case SourceMismatch{}:
      "reject:source-mismatch"
    case OldGeneration{}:
      "reject:old-generation"
    case UnknownGeneration{}:
      "reject:unknown-generation"
    case BehindCursor{}:
      "reject:behind-cursor"

def decide_delivery_str(+d: DeliveryDecision) -> String:
  match d:
    case Accept{_}:
      "accept"
    case SkipDuplicate{}:
      "skip-duplicate"
    case RejectEvent{reason}:
      decision_reason_str(reason)

# ==============================================================================
# BRC-155 hand-out, prune, deep-scan, recover, and atomic adoption.
# Pure transitions over supplied host facts. The host owns: deriving
# addresses, scanning (untrusted hints), SPV internalization, clocks,
# the save/load calls and their copy isolation, serialization of
# mutating operations, and multi-device counter policy. A mutating
# operation is: candidate = pure transition on the committed snapshot,
# persist(candidate) by the host, live = adopt_*(saved_ok, candidate,
# live). Failed save keeps the live snapshot; retry recomputes the
# candidate from it and the engine's idempotent internalize makes the
# replay credit exactly once (BRC-155 Durability, lines 91-95).
# ==============================================================================

def counter(state: ReceiptState) -> U64.U64:
  match state:
    case ReceiptState{next, _}:
      next

type AllocateOutcome is Data:
  Allocated{index: U64.U64, state: ReceiptState}
  IndexExhausted{}

# nextAddress allocation: index = next_index, append active entry,
# increment. The maximum counter value is the exhaustion sentinel and
# is never handed out.
def allocate_next.pick(maxed: Bool, +next: U64.U64, +entries: +List<ReceiptEntry>) -> AllocateOutcome:
  match maxed:
    case True{}:
      IndexExhausted{}
    case False{}:
      Allocated{next, ReceiptState{u64_add_or_max_h(next, U64.U64{1, 0}), List.append(&2, ReceiptEntry, entries, [ReceiptEntry{next, True{}, Nil{}}])}}

def allocate_next(+state: ReceiptState) -> AllocateOutcome:
  match state:
    case ReceiptState{next, entries}:
      allocate_next.pick(u64_eq(next, U64.U64{4294967295, 4294967295}), next, entries)

# Prune one entry: retire (status flip only, seen preserved) exactly
# when active, stale, and the fresh scan reports no live UTXOs. A stale
# funded entry stays active here; its absorb-and-record-seen step is
# the discover transition after the host's durable internalize.
def prune_entry(active: Bool, stale: Bool, funded: Bool, +i: U64.U64, +seen: +List<+List<U32>>) -> ReceiptEntry:
  match active stale funded:
    case True{} True{} False{}:
      ReceiptEntry{i, False{}, seen}
    case _ _ _:
      ReceiptEntry{i, active, seen}

def prune_funded_ok(blocked: Bool, result: Ingestion) -> Bool:
  match blocked result:
    case True{} InternalizedDurably{}:
      True{}
    case True{} _:
      False{}
    case False{} _:
      True{}

def prune_one(ok: Bool, active: Bool, stale: Bool, funded: Bool, +i: U64.U64, +seen: +List<+List<U32>>) -> Maybe<&2, ReceiptEntry>:
  match ok:
    case True{}:
      Some{prune_entry(active, stale, funded, i, seen)}
    case False{}:
      None{}

def prune_entries.join(one: Maybe<&2, ReceiptEntry>, rest: Maybe<&2, +List<ReceiptEntry>>) -> Maybe<&2, +List<ReceiptEntry>>:
  match one rest:
    case Some{e} Some{es}:
      Some{Con{e, es}}
    case _ _:
      None{}

def prune_entries.go(+entries: +List<ReceiptEntry>, +stales: +List<Bool>, +fundeds: +List<Bool>, +result: Ingestion) -> Maybe<&2, +List<ReceiptEntry>>:
  match entries:
    case Nil{}:
      match stales fundeds:
        case Nil{} Nil{}:
          Some{Nil{}}
        case _ _:
          None{}
    case ReceiptEntry{+i, active, +seen} <> et:
      match stales:
        case s <> st:
          match fundeds:
            case f <> fu:
              prune_entries.join(prune_one(prune_funded_ok(andb(active, andb(s, f)), result), active, s, f, i, seen), prune_entries.go(et, st, fu, result))
            case Nil{}:
              None{}
        case Nil{}:
          None{}

def prune_state.finish(r: Maybe<&2, +List<ReceiptEntry>>, +next: U64.U64, +entries: +List<ReceiptEntry>) -> ReceiptState:
  match r:
    case Some{out}:
      ReceiptState{next, out}
    case None{}:
      ReceiptState{next, entries}

# stale/funded flag lists are positional per entry. A length mismatch,
# or a stale funded entry without InternalizedDurably, discards the
# whole candidate (state returned unchanged).
def prune_state(+state: ReceiptState, +stale_flags: +List<Bool>, +funded_flags: +List<Bool>, result: Ingestion) -> ReceiptState:
  match state:
    case ReceiptState{next, entries}:
      prune_state.finish(prune_entries.go(entries, stale_flags, funded_flags, result), next, entries)

def deep_entry(hit: Bool, active: Bool, funded: Bool, result: Ingestion, +i: U64.U64, +seen: +List<+List<U32>>) -> ReceiptEntry:
  match hit active funded result:
    case True{} False{} True{} InternalizedDurably{}:
      ReceiptEntry{i, True{}, seen}
    case _ _ _ _:
      ReceiptEntry{i, active, seen}

def deep_entries(+entries: +List<ReceiptEntry>, +index: U64.U64, +funded: Bool, +result: Ingestion) -> +List<ReceiptEntry>:
  match entries:
    case Nil{}:
      []
    case ReceiptEntry{+i, active, +seen} <> tail:
      Con{deep_entry(u64_eq(i, index), active, funded, result, i, seen), deep_entries(tail, index, funded, result)}

def deep_resurrect(+state: ReceiptState, +index: U64.U64, funded: Bool, result: Ingestion) -> ReceiptState:
  match state:
    case ReceiptState{next, entries}:
      ReceiptState{next, deep_entries(entries, index, funded, result)}

def deep_one(active: Bool, +i: U64.U64, +seen: +List<+List<U32>>) -> Maybe<&2, ReceiptEntry>:
  match active:
    case True{}:
      None{}
    case False{}:
      Some{ReceiptEntry{i, False{}, seen}}

def deep_join(one: Maybe<&2, ReceiptEntry>, +rest: +List<ReceiptEntry>) -> +List<ReceiptEntry>:
  match one:
    case Some{e}:
      Con{e, rest}
    case None{}:
      rest

def deep_scan_range.go(+entries: +List<ReceiptEntry>) -> +List<ReceiptEntry>:
  match entries:
    case Nil{}:
      []
    case ReceiptEntry{+i, active, +seen} <> tail:
      deep_join(deep_one(active, i, seen), deep_scan_range.go(tail))

def deep_scan_range(+state: ReceiptState) -> +List<ReceiptEntry>:
  match state:
    case ReceiptState{_, entries}:
      deep_scan_range.go(entries)

def recover_entries.go(n: Nat, +idx: U32, +acc: +List<ReceiptEntry>) -> +List<ReceiptEntry>:
  match n:
    case 0n:
      acc
    case 1n+p:
      recover_entries.go(p, U32.add(idx, 1), List.append(&2, ReceiptEntry, acc, [ReceiptEntry{U64.U64{idx, 0}, True{}, Nil{}}]))

def recover_entries(n: Nat) -> +List<ReceiptEntry>:
  recover_entries.go(n, 0, Nil{})

def recover_full.count_ok(+counter: U64.U64, n: Nat) -> Bool:
  match counter:
    case U64.U64{lo, hi}:
      andb(U32.is_eq(hi, 0), Nat.is_eq(U32.to_nat(lo), n))

def recover_full.has_entries(+entries: +List<ReceiptEntry>) -> Bool:
  match entries:
    case Nil{}:
      False{}
    case _ <> _:
      True{}

def recover_full.nonempty(+state: ReceiptState) -> Bool:
  match state:
    case ReceiptState{next, entries}:
      or_bool(notb(u64_eq(next, U64.U64{0, 0})), recover_full.has_entries(entries))

def recover_full.go(ok: Bool, +counter: U64.U64, n: Nat) -> Maybe<&2, ReceiptState>:
  match ok:
    case True{}:
      Some{ReceiptState{counter, recover_entries(n)}}
    case False{}:
      None{}

# Full-range recovery rebuild: entries 0..counter-1 active with empty
# seen marks (seen/metadata are not reconstructable from chain). The
# host supplies the structural count n, which must equal the synced
# U64 counter (single-word counters only); a non-empty state requires
# force. Gap-scan recovery remains a host scan loop over these facts.
def recover_full(+state: ReceiptState, force: Bool, +counter: U64.U64, +n: Nat) -> Maybe<&2, ReceiptState>:
  recover_full.go(andb(recover_full.count_ok(counter, n), or_bool(force, notb(recover_full.nonempty(state)))), counter, n)

def adopt_receipt(saved: Bool, +candidate: ReceiptState, +live: ReceiptState) -> ReceiptState:
  match saved:
    case True{}:
      candidate
    case False{}:
      live

def adopt_delivery(saved: Bool, +candidate: DiscoverySourceState, +live: DiscoverySourceState) -> DiscoverySourceState:
  match saved:
    case True{}:
      candidate
    case False{}:
      live

# BRC-155 prune staleness over host-supplied clock facts (Sweep 10 T16).
# Strict at both boundaries: "older than pruneAgeMs" (now > created+age)
# and "past expiresAt" (now > expiresAt). Equality is not stale; the pin
# does not say whether equality at expiresAt counts as past, so the host
# policy (which supplies now/pruneAgeMs) decides the boundary inputs.
def is_stale(+created_at: U64.U64, +expires_at: Maybe<&2, U64.U64>, +now: U64.U64, +prune_age_ms: U64.U64) -> Bool:
  match expires_at:
    case Some{exp}:
      or_bool(u64_gt(now, exp), u64_gt(now, u64_add_or_max_h(created_at, prune_age_ms)))
    case None{}:
      u64_gt(now, u64_add_or_max_h(created_at, prune_age_ms))

# BRC-155 gap-scan fallback stop rule over host-supplied funded flags for
# consecutive indices starting at 0. The host performs the real scan and
# SPV internalize; this only implements collection + stop after gap_limit
# consecutive unfunded indices. A gap_limit of 0 stops immediately (host
# tuning parameter; document >= 1). Scanner host port stays external.
def gap_scan.go(+funded: +List<Bool>, stopped: Bool, +gap_limit: Nat, +gap: Nat, +idx: U64.U64, +found: +List<U64.U64>) -> +List<U64.U64>:
  match funded:
    case Nil{}:
      List.reverse(&2, U64.U64, found)
    case f <> rest:
      match f:
        case True{}:
          match stopped:
            case True{}:
              List.reverse(&2, U64.U64, found)
            case False{}:
              gap_scan.go(rest, Nat.is_ge(0n, gap_limit), gap_limit, 0n, u64_add_or_max_h(idx, U64.U64{1, 0}), Con{idx, found})
        case False{}:
          match stopped:
            case True{}:
              List.reverse(&2, U64.U64, found)
            case False{}:
              gap_scan.go(rest, Nat.is_ge((1n + gap : Nat), gap_limit), gap_limit, (1n + gap : Nat), u64_add_or_max_h(idx, U64.U64{1, 0}), found)

def gap_scan(+funded: +List<Bool>, +gap_limit: Nat) -> +List<U64.U64>:
  gap_scan.go(funded, Nat.is_ge(0n, gap_limit), gap_limit, 0n, U64.U64{0, 0}, Nil{})

# Gap-scan recovery decision (BRC-155 line 71, counter-less fallback). The pin
# says the fallback "finds only already-funded addresses", unlike the
# counter-supplied range that re-adds every address funded or not. So the
# recovered discovery entries are exactly the funded indices reported by
# gap_scan, each keeping its durable index identity: no renumbering, no reuse.
#
# The allocation frontier (next_index after recovery) is NOT derivable from
# the text - the pin only says nextIndex is the counter worth syncing - so it
# is an explicit host policy input. It must stay strictly ahead of every
# recovered entry so a later allocation cannot reuse a handed-out identity.
def recover_gap.entries(+indexes: +List<U64.U64>) -> +List<ReceiptEntry>:
  match indexes:
    case Nil{}:
      []
    case i <> rest:
      Con{ReceiptEntry{i, True{}, Nil{}}, recover_gap.entries(rest)}

def recover_gap.ascending.go(+indexes: +List<U64.U64>, first: Bool, prev: U64.U64, ok: Bool) -> Bool:
  match indexes:
    case Nil{}:
      ok
    case i <> rest:
      match first:
        case True{}:
          recover_gap.ascending.go(rest, False{}, i, True{})
        case False{}:
          match ok:
            case False{}:
              False{}
            case True{}:
              recover_gap.ascending.go(rest, False{}, i, u64_gt(i, prev))

# Strictly ascending: rejects duplicates and any reorder/reuse of an index.
def recover_gap.ascending(+indexes: +List<U64.U64>) -> Bool:
  recover_gap.ascending.go(indexes, True{}, U64.U64{0, 0}, True{})

def recover_gap.under.go(+indexes: +List<U64.U64>, ok: Bool, +frontier: U64.U64) -> Bool:
  match indexes:
    case Nil{}:
      ok
    case i <> rest:
      match ok:
        case False{}:
          False{}
        case True{}:
          recover_gap.under.go(rest, u64_lt(i, frontier), frontier)

def recover_gap.under(+indexes: +List<U64.U64>, +frontier: U64.U64) -> Bool:
  recover_gap.under.go(indexes, True{}, frontier)

def recover_gap.go(ok: Bool, +frontier: U64.U64, +indexes: +List<U64.U64>) -> Maybe<&2, ReceiptState>:
  match ok:
    case True{}:
      Some{ReceiptState{frontier, recover_gap.entries(indexes)}}
    case False{}:
      None{}

def recover_gap(+state: ReceiptState, force: Bool, +indexes: +List<U64.U64>, +frontier: U64.U64) -> Maybe<&2, ReceiptState>:
  recover_gap.go(
    andb(
      recover_gap.ascending(indexes),
      andb(recover_gap.under(indexes, frontier), or_bool(force, notb(recover_full.nonempty(state))))),
    frontier, indexes)

# Counter-less wallet entry point: stop rule + sparse identity in one decision.
# gap_limit 0 is host tuning with no funded entry (document >= 1).
def recover_gap_scan(+state: ReceiptState, force: Bool, +funded: +List<Bool>, gap_limit: Nat, +frontier: U64.U64) -> Maybe<&2, ReceiptState>:
  recover_gap(state, force, gap_scan(funded, gap_limit), frontier)

# ==============================================================================
# Host ports (network scanning, internalize, durable persistence, clock)
# ==============================================================================

type ReceiveDiscoveryPortAvailability is Data:
  ReceiveDiscoveryUnavailable{}
  ReceiveDiscoveryAvailable{}

def scan_availability() -> ReceiveDiscoveryPortAvailability:
  ReceiveDiscoveryUnavailable{}

def internalize_availability() -> ReceiveDiscoveryPortAvailability:
  ReceiveDiscoveryUnavailable{}

def persistence_availability() -> ReceiveDiscoveryPortAvailability:
  ReceiveDiscoveryUnavailable{}

def clock_availability() -> ReceiveDiscoveryPortAvailability:
  ReceiveDiscoveryUnavailable{}

def receive_discovery_port_str(+p: ReceiveDiscoveryPortAvailability) -> String:
  match p:
    case ReceiveDiscoveryUnavailable{}:
      "unavailable"
    case ReceiveDiscoveryAvailable{}:
      "available"
