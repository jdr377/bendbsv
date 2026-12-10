# BRC-193: Incremental Lookup and Resumable Live Results — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0193.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `251502458777532a6d8f1b46d5609aca3346e750f86f476eb368d7cf6b1e405b`)
- **Normative dependencies read:** BRC-194 (live profile consumer),
  BRC-103/104 transport (host), BRC-192 snapshot concepts (sibling).
- **Bend modules reviewed:** `pkgs/protocols/live_services.bend`
  (`effective_limits :402`, `lookup_open_ok :472`,
  `lookup_read_ok :504`, `batch_ok :637` — verified). **Not**
  overlay_sync (imports it `:6-8`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded record/limit/deadline grammar; live protocol (snapshot/log/session/transport) absent**).

## 1. What the BRC requires

Profile `lookup-live-v1` requires snapshot+live, finite-only MUST NOT
advertise; session bound identity/chain/service/query/rules/access/epoch;
uncharged only, no per-poll payment (13–15). POST JSON, suffixes on base
path, no auto-redirect (19); Open/Read/Close + Batch/Group shapes
(21–53); requestId 16–128 chars + ≥128-bit entropy, changed params=
conflict (37); effective limits componentwise min, maxima
4MiB/1024obs/25000ms (58). Snapshot+live boundary: atomic S + watermark W,
offset pagination insufficient (62); mandatory snapshot-complete batch
(64); `through≤highWater`, sparse sequences allowed (66); indivisible
groups, oversize=`limited` no cursor advance (68); membership transitions
incl expiry MUST NOT silently disappear (70). Durability: client MUST
commit observations/pending+checkpoint before using cursor (74);
non-destructive replay deduped by identity (76); fixed expiresAt/
replayUntil, loss=`reset-required` (78); long-poll wake race-free (80).
Reset/auth per request + pre-serialization (84–86); finite MUST NOT claim
profile (88); errors/HTTP, 402 MUST NOT trigger funding (92); §8 state/
clock/transport, §9 cross-source reconciliation (102–127).

## 2. Bend implementation map

Header: Open/Read/Close, clamp 4MiB/1024/25000, through≤highWater,
expires≤replay, checked deadlines; live loop/storage/reset NOT here;
"not a clock, not a store, not a network" (`live_services.bend:34-90`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Session/open/read grammar | `lookup_open_ok :472`, `lookup_read_ok :504` (verified), `session_ok`/`request_id_ok` (`:433-437` per research) | Record shapes |
| Limits | `effective_limits :402` (verified) min-clamp; `clamp_profile` 4MiB/1024/25000 (`:410-412`) | Exact maxima |
| Batch/group/sequence | `group_ok`/`sequence_increases` (`:562-583`), `BatchRecord` (`:598-600`), `batch_ok :637` (verified), deadlines (`:666-670`) | through≤highWater + expiry ordering; expiry evaluation = clock duty (`:639`) |
| Snapshot builder S/W | **Absent:** snapshot phase is record field only (`:528,600`) | Atomic snapshot generation host/MVCC |
| Live loop/long-poll/session store/checkpoint/reset | **Absent** by header (`:44-46,89-90`) | Protocol runtime host-side |
| HTTP/auth/402 handling | Absent (transport duties) | |

## 3. Correctness argument

Grammar arithmetic is correct: limit minima/clamps, requestId bounds,
sequence monotonicity, batch through/highWater + deadline ordering
checked with overflow-safe comparisons. Liveness properties (atomic
snapshot boundary, indivisible-group cursor semantics under concurrency,
durable checkpoint-before-cursor) are unrepresentable in record layer —
no state machine exists to violate or satisfy them.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed Open/Read/Batch/Group records | No session/store types |
| Vectors | 103 enumerated shared-suite cases (193 subset spec-oracle §2) | Record predicates |
| General proof | Closed subset laws (`LAWS.bend:8141-8189` "no universal claim"); later quantified laws are BRC-199 eviction's, not 193's | No quantified 193 law |
| Kernel | `kernel_refs:0` recorded (corpus generic); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `193/cl-193-live-service` (`delivered-bounded`,
cites open-ok + deadlines law; assumption transport adapter) accurate
for grammar slice. `fully_conformant:false` correct.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Live protocol absent** (main bound, §2): MVCC snapshot/log, session+fence store, retention clocks, long-poll waiters, HTTP/BRC-103-104, client checkpoint store, reset reconciliation.
2. Host: provider storage, transport, auth enforcement per request.

## 6. Verdict

**PASS-bounded for record/limit/deadline/sequence grammar; full BRC-193
live protocol OPEN.** Cite grammar lanes only; snapshot/live boundary
semantics remain provider/client implementation duties.

## 7. Suggested follow-ups (separate tasks, not done here)

- If live lookup required: provider session/snapshot implementation in adapter layer with boundary lanes.
