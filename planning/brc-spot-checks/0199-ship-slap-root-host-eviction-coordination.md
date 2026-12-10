# BRC-199: SHIP and SLAP Root-Host Output Eviction Coordination — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0199.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c90ac902f1515c232c86ae9f5594c9d7d2a26bbfc3d84677d82760ef7b38e0c0`)
- **Normative dependencies read:** BRC-192 signed packets/evidence
  (doc 0192), BRC-194 root-evict profile row, BRC-88 SHIP/SLAP base.
- **Bend modules reviewed:** eviction section of
  `pkgs/protocols/live_services.bend` (`eviction_request_ok :926`,
  `eviction_result_ok :1116`, `verify_eviction_spend :2023`,
  `authenticate_eviction_request :2387` — verified). Profile advertised
  in `overlay_sessions.bend:1994` per research.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded verification fence accurate — substantive implementation beyond narrow clause; serving/store/HTTP absent by design**).

## 1. What the BRC requires

Four operations MUST NOT conflated; exact-outpoint serving suppression
only, no global bans/quorum (13); profile `…/0199#root-eviction-v1`,
service `root-advertisements`, targets ls_ship/ls_slap, admission only
authenticated identities under local policy, default advisory/manual (15).
Request POST `/overlay/v1/root-evictions/request`, BRC-192 signed
`root-eviction-request` v1 with spent/owner-withdrawal/operator-policy
evidence + per-target `advertisement: Evidence` (19–38); signer=caller=
requester, relay only configured policy preserving attribution, recipient
MUST be this root identity (40); targets unique/sorted
`(service,txid,outputIndex)`, `advertisementDigest=digest("root-advertisement",
{service,outpoint,lockingScript})`, `restores` exactly for restore (42);
spent proves exact consumption, owner-withdrawal off-chain suppression
never spend sig, no fetching requester URLs (44); ≤1MiB, 1–64 targets,
expiry≤issuedAt+86400, `(requester,requestId)` reuse different body=
conflict (46). Result signed `root-eviction-result`, all targets exactly
once in order, frozen policyDigest, decisionId iff applied, new decision
digest, blockers sorted decisionId original policyDigests (50–66,96);
status requester/auditor-only immutable history no repeated effects (68).
Serving atomic tombstone+index-removal intent pre-report, all paths
(cache/snapshot/live/GASP/re-feed) MUST consult tombstone/fence (72–74,
102–104); restoration new locally-authorized decision revalidated, spent
cannot go live via complaint withdrawal (80–82); tests incl two divergent
roots legitimate (88).

## 2. Bend implementation map

Header cites 199, boundary `:47-59`, non-goals not-clock/store/network
(`live_services.bend:22-90` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Request grammar | `EvictionTarget`+evidence+restores (`:707-746`), service ok ls_ship/ls_slap (`:730`), sorted-strict (`:790-800`), restores-exact (`:842-848`), 1–64 (`:857`), `eviction_request_ok :926` (verified) v1/requestId/keys/time≤86400/restores (`:926-941`) | Exact-shape |
| Result grammar | Types (`:943-964`), decisionId-iff-applied (`:980-990`), affected binding (`:1013-1023`), blockers sorted-strict (`:1044-1054`), `eviction_result_ok :1116` (verified) | Exact |
| Wire auth | Ingress bound pre-parse ≥1MiB reject (`:2375-2388`), `authenticate_eviction_request :2387` (verified) signer/caller/recipient/relay roles (`:2204-2240`); result auth + decision hash + targets-match (`:2507-2603`); clock window (`:2623-2632`) | Real packet layer |
| Evidence crypto/SPV | `verify_eviction_spend :2023` (verified) consumption-only caveat + exact-input matcher (`:1979-2027`); `verify_eviction_advertisement` + withdrawal owner binding (`:2147-2179`) | Spend-vs-withdrawal distinction honored |
| Serving tombstone/fence, HTTP routes, status lane, revision/restoration store | **Absent** (ledger ADAPTER `:625-682`; "durable mutation/serving fence still need implementation" `:589-591`) | Runtime host-side |
| Two-root divergence | Fixture suite includes divergent-roots cases (recorded) | Verification-level only |

## 3. Correctness argument

Verification fence equalities hold: signed packet role binding (signer=
caller=recipient root, relay policy), sorted-unique target grammar,
restores-exactness, decisionId/policyDigest/blocker ordering, ingress
bounds before parse, spend-consumption vs withdrawal-suppression
separation. Serving suppression itself (tombstone linearization across
cache/snapshot/live/GASP) is provider state Bend cannot prove — verdicts
are *evidence about requests/results*, not serving behavior.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed request/result/packet + verifiers | No store/serving types |
| Vectors | 27 native lanes §§1–3,7 oracles + compiled suites (44 signed-request, advertisement, spend, result incl divergent roots; recorded) | Recorded, not re-run here |
| General proof | Closed request/result/restore laws (`LAWS.bend:8141-8201`) + quantified family: no-inputs spend reject, missing-outcomes, no-op-under-suppress, designated-verifier, expired, oversize-ingress, null-digest, advertisement-index (`:8256-8406`) | Strongest quantified overlay tier with 195 |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `199/…` ("target grammar, restore-vs-suppress,
release hints, blocker ordering", `delivered-bounded`; assumption caller
auth/root policy/durable replay host) **understates** shipped packet/
spend/result verification (cites 1 fixture + 3 laws). Rebind clause to
compiled lanes + quantified family.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Serving layer absent** (main bound, §2): tombstone store, fence consultation all paths, HTTP/status, revision allocation, restoration/reorg evaluation, retention host duties (ledger GAP `:640,672` e2e two-root).
2. Host auth/local policy supply (assumption correctly stated).
3. Citation lag (§4) — documentation defect, not code.

## 6. Verdict

**Delivered-bounded accurate for verification fence; not full-BRC
conformant** (no serving/store/HTTP). Substantive implementation warrants
full doc (this one); refresh clause to credit packet/SPV/quantified tiers.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 199 to compiled suites + quantified laws.
- Provider tombstone/serving implementation in adapter layer with two-root divergence lanes.
