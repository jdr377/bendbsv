# BRC-64: Overlay Network Transaction History Tracking — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0064.md`
  (38 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `0e43dcabb0dfefafef9325c3021f33cc680e2a964d4010c03568c0437fbc4045`)
- **Normative dependencies read:** BRC-22 (submission/admittance),
  BRC-24 (lookup answers — see respective docs).
- **Bend modules reviewed:** `pkgs/protocols/overlay_core.bend`
  (admittance framing, verified lookup), `overlay_validate.bend`
  (coin-set transition).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partially implemented:
  admittance/transition bounded; history service absent**).

## 1. What the BRC requires

Mechanism (line 7): extend BRC-22 result to identify which spent topical
coins to retain for history; extend BRC-24 lookup to return BEEF
preserving source-transaction ancestry so clients traverse lifecycle
from returned data. Topic-manager duties (21–24): verify topic-tagged
inputs' relevance; return `coinsToRetain` indices for spent topical
predecessors that should remain queryable; optional `coinsRemoved`;
preserve enough ancestry to reconstruct source transactions for retained
coins. Lookup duties (30–34): accept previous-rendition queries
(service-defined formats); assemble BEEF sufficient to reconstruct
responsive outputs **and their ancestry**; optional `context` bytes.
Traversal SHOULD: returned BEEF rich enough for `sourceTransaction`
ancestry rebuild. (Older BRC-36-envelope notion historical, line 7.)

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `coinsToRetain`/`coinsRemoved` in admittance result | `TopicAdmittance{topic, outputs_admit, coins_retain, coins_removed}` (`overlay_core.bend:175-176`); per-array dup rejection, namespaces distinct (`:351-365`) | Shape implemented; BRC-196 steak shape-check also carries them (shape only) |
| Relevance verification of topic-tagged inputs (line 21) | **Host:** `TopicDecision` supplied by host (`overlay_validate.bend:170-171, 303`) | No relevance decision in-library |
| Retained coins: leave live set, stay queryable | Real transition: `TopicCoins{live, retained, spent}` (`:162-168`); `spend_point` live→retained+spent, rejects non-live/coinbase retain-remove (`:223-239`); invariants live∩spent=∅, retained⊆spent (`:203-206`) | Pure snapshot transition implemented |
| Preserve ancestry to reconstruct retained sources (24) | **Absent in-library:** transition verifies submitted BEEF then **discards package records** (`:289`); `TopicState` carries only outpoints+positions, no BEEF store. Ledger: host persists BEEF ancestry with accepted state | Host duty (assumption-owned) |
| Lookup returns ancestry-rich BEEF (31, 34) | Verified path exists: `verify_lookup_answer` requires `FullSpvVerified` packages (`overlay_core.bend:484-567`); compact resolves advertised txids against **Raw** records of shared BEEF, txid-only skipped (`:456-463`) | Verification only — no assembly/traversal API; no `sourceTransaction` reconstruction exists in `pkgs/` (grep) |
| Previous-rendition queries (30) | `LookupRequest.query` opaque bytes; only `ls_` prefix checked (`:371-395`). Ledger GAP/ADAPTER (`overlay-core.md:117`) | Absent |
| `context` bytes (32) | Carried + byte-checked only (`:374-382, 451-454`), "carries no chain or admission evidence" | Never interpreted |
| Ports | admit/lookup/deliver all `OverlayUnavailable` (`overlay_core.bend:677-688`) | Host |

Semantic limits: every spent input leaves live set regardless of
`coinsRemoved` (flag is validation-only); retain∩remove overlap and
ordering unpinned by spec and unenforced (ledger-recorded).

## 3. Correctness argument

Admittance/transition correctness is real but snapshot-local: given a
host decision + authenticated snapshot + SPV-verified package, Bend
applies admit/retain/remove consistently (no revival, no duplicates,
retained⊆spent, indices fit). History *service* correctness (ancestry
preserved across admissions, previous-rendition queries, traversal-ready
BEEF assembly) has no Bend counterpart — records are discarded at
transition time and nothing stores or serves them.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed admittance/coin records + closed ports | No history representation exists |
| Vectors | Cited lanes: `admittance-ok` (distinct namespaces), `admittance-rej-retain-dup` (`contract_fixtures.jsonl:9-13`, stub BEEF). Stronger uncited: transition suite `admit-evict-retain` + invalid-index/retention negatives (`topic_state.mjs:39-62`), verified-lookup compact resolving ancestor+subject from one BEEF (`verified_lookup.mjs:81`) | Cited laws test only generic `dedup_indices` helper, not `TopicAdmittance` |
| General proof | Closed: spent-retained move; quantified: unknown-retention ∀point (`LAWS.bend:10862-10869`) | No law for ancestry preservation (no such code) or lookup completeness |
| Kernel | Reflexivity proofs; manifest `fully_conformant: false` | Inspection-level verdict only |

Repo cross-check: clause `64/overlay-history-admittance-validation` is
`delivered-bounded` ("distinct admitted/retained outputs and valid BEEF
framing"; assumption: persistent history graph storage host). Accurate
for admittance/transition; system duties remain host.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No persistent history graph/indexing/storage** — retained state is
   caller snapshot lists only.
2. **Ancestry-preservation duty unenforced:** BEEF discarded after verify;
   nothing links retained coins to stored BEEF (host must persist).
3. **No previous-rendition query service** (opaque query bytes).
4. **Completeness bounded by caller BEEF:** answers authenticate supplied
   package subject only; txid-only ancestors skipped → fail-closed
   `MissingLookupTransaction`, no fetching/reconstruction.
5. **Shape-only layer weaker:** `outputs_admit_ok` checks prefix+dedup
   only (no bounds/membership — those live in transition); cited laws
   test dedup helper, not the admittance record.
6. `coinsRemoved` validation-only (§2); overlap/ordering unpinned.

## 6. Verdict

**Partially implemented — delivered-bounded accurate for
admittance/transition; full history-tracking service not implemented.**
Distinct admitted/retained handling, BEEF framing, snapshot transition
invariants, and package-verified lookup resolution are genuinely
implemented (stronger uncited transition/lookup evidence exists). The
spec's system duties — relevance decisions, ancestry preservation,
previous-rendition queries, BEEF assembly, traversal — are host adapters
or absent, exactly as the clause assumption states.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite transition suite (`topic_state`, quantified retention laws) and
  compact two-transaction lane in clause 64 evidence.
- Host guidance: persist accepted BEEF ancestry atomically with
  `TopicState` commits (ledger obligation), or history queries will
  silently lose retained predecessors.
