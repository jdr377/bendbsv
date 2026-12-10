# BRC-168: Verifiable Time Allocation — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0168.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `5f66b769628d1927e1715b91983bc1cd88c0f6009fe00468dba0dfcfd5e31468`)
- **Normative dependencies read:** BRC-42 weekSecret derivation,
  BRC-48 PushDrop publication, BRC-52 countersignature, BRC-169 handles.
- **Bend modules reviewed:** blended record in
  `pkgs/protocols/app_compute.bend` (`time_allocation_valid :112` —
  verified; header `:7` claims 122/168). Sibling BRC-122 fence applies.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE — blended/misattributed bounded claim; §§2.2–7 construction unimplemented, only local duration shape exists**).

## 1. What the BRC requires

Per-week chain-anchored commitment; 168h structural bound,
non-transferable (7–13); week ISO Monday 00:00 UTC, hours 0–167
(85–87). Conservation ≤168/week, ≤24/day by encoding; verifier checks
256-leaf tree + index<168 (95–103). Commitment signed RFC8785 canonical,
PushDrop BRC-48, height=timestamp (134–136); 256-leaf depth-8 tree,
4 salted commitments/hour, fillers 168–255, salts MUST used (142–158);
weekSecret BRC-42 `[2,"metanet time"]` (154). Corrections higher-counter
+ `replaces` digest supersede, MUST follow chain, reject unresolvable
(166–168); lateness displayed (178–179). Categories closed six (184–188);
label ≤64B (204–206); subject fully-qualified shown (210–214). Transfer
MUST NOT (220–224); countersignature BRC-52 over leaf+root rendered
distinguishably (236–240); delegation marked (246–247); counterparty
request MUST NOT execute (250). Disclosure: position disclosed MUST
state at grant (262–274); grant RFC8785-signed via BRC-169 messagebox,
grantee recomputes→root (293–297); standing listed (303); revocation
cannot retrieve, MUST say at grant (307–309). Interface: preview
(341–345), no scores/streaks (359–361); bound per-handle (369–373).

## 2. Bend implementation map

| Requirement | Bend disposition (`app_compute.bend`) | Notes |
|---|---|---|
| Weekly commitment construction (tree/salts/weekSecret/RFC8785/PushDrop) | **Absent:** zero hits for `weekSecret|metanet-time|countersign|tm_timealloc` beyond header `:7` | Core protocol missing |
| Record shape | `TimeAllocation{job_id,allocated_ms,started_at,finished_at}` (`:38-44`); `time_allocation_valid :112` (verified) = nonempty job + ms≠0 + start<finish | Local duration shape; no handle/week/root/salt/category/leaf fields |
| Supersession/disclosure/countersign/interface | Absent | §§3–6 host duties |
| Clock proof | Typed unavailable port (`:96-97`); receipt signature local policy (BRC-122 §4 disclaimer `:146-147`) | Correctly ported, not 168 evidence |
| Binding context | Job/allocation/evidence binding (122 receipt profile, `:134-144`) | Different protocol's checks |

## 3. Correctness argument

Local predicate (nonzero budget, ordered timestamps) is sound for
job-duration records. Against 168 text nothing is argued: conservation
by encoding, supersession, disclosure, countersignature — none
represented. Name collision (`TimeAllocation`) with unrelated fields
is the risk; ledger concedes weekly budget/proof "remain unverified"
(`app-compute.md:8,51-53,65`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Local record only | No commitment types |
| Vectors | Local batch lanes via sample fns (`app_compute_batch.txt:3-6`); **no pinned 168 vector exercised** (root/leaf/salts spec `:482-502`) | Samples 100ms budget |
| General proof | Closed sample predicates + port-unavailable law (`LAWS.bend:10803-10825`) | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check (**mis-mapped claim**): clause `168/…` ("records validate
allocation bounds and execution evidence", `delivered-bounded`; assumption
clock proofs adapter) cites laws only (no fixture), and describes the
local shape — not 168 commitment conformance. Assumption understates
missing construction (not just clock).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Construction absent** (main finding, §2): tree/salts/secret/publication/supersession/disclosure/countersign/interface all host/other work.
2. Clock evidence port unavailable (correctly typed).
3. Mis-credit traps: BRC-122 receipt binding + local signature in same module.

## 6. Verdict

**Fence — blended/misattributed bounded claim.** Exists: BRC-122-style
job-duration shape sharing `TimeAllocation` name. §§2.2–7 unimplemented.
Do not credit clause as BRC-168 commitment conformance; cite only as
local record validation if at all.

## 7. Suggested follow-ups (separate tasks, not done here)

- Scope clause 168 explicitly to local shape or remove 168 attribution from app_compute header.
- If 168 required: commitment construction (RFC8785+tree+salts) as separate scoped work.
