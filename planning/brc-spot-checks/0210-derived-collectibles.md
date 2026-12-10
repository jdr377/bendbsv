# BRC-210: Derived Collectibles — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0210.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bebb8400ac636ed5db9261e8ebd79e67ecb2c90d2e8bd18da16718d15b6eff4f`.
  Thesis: "Nothing here is a proof", 91.)
- **Normative dependencies read:** BRC-150 lineage traversal (adapter row),
  BRC-160/159 inscription substrate, RFC8785 canonicalization (host).
- **Bend modules reviewed:** helpers in `pkgs/protocols/onboarding.bend`
  (`derived_collectible_valid :78`, `verify_score_digest :132` —
  verified; suite blended 210/227/300, fence §5).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded numeric/digest/confidence helpers with genuine compiled oracle suite; capability row stale, score derivation/rendering adapter-side**).

## 1. What the BRC requires

Nothing is proof; MUST NOT use proof/proven/verified language for state/
render/provenance/price (91). Scores fixed at mint: inscribed at/before
origin, digest-committed in mint tx, client MUST verify refuse mismatch
(171–175). Score object restricted canonicalization objects/arrays/
strings/integers (no float/null/bool); `scoreDigest=SHA256` RFC8785;
PushDrop fields fixed; MUST recompute refuse mismatch (181–218). Band:
k bands select among k+1 entries else malformed/refuse; repeat
`min(v/divisor,bound)` (211). Ceilings 16 layers/16 entries/repeat64/32
mark slots/1MiB asset/8MiB total; exceed malformed refuse not truncate
(222–233). Type IDs from printed strings fixed b64 MUST use (237–249).
Confidence five classes each derived value exactly one; settlementDepth
100 blocks; weakest-input class wins; unknown MUST asserted (283–298).
Durations blocks never seconds (336,357); MTP not nTime (363–365); score
MUST NOT read holder facts outside §6.1 list (482); marks bounded typed
holder-signed failing ignored (568–614); integers only (690);
seed/rejection sampling (701–707); indexer witness not authority (728–732).

## 2. Bend implementation map

| Requirement | Bend disposition (`onboarding.bend`) | Notes |
|---|---|---|
| Record validator | `DerivedCollectible{score_id,height,lineage_id,confidence}` (`:70-84`): 32B ids + height≠0; confidence destructured **unused**; older 3-class type (`:65-76`, verified via valid fn) | Weak record layer |
| Digest/type helpers (real) | Type-label strings + SHA256 (`:107-117`); `verify_score_digest :132` (verified) over **caller-supplied canonical bytes** (`:119-133`) | Canonicalization itself host-side |
| Bands/repeat/ceilings (real) | Band ≤16, count==k+1 strictly ascending (`:168-173`); repeat divisor>0 bound≤64 (`:201-203`); ceilings 16/32/1MiB/8MiB (`:205-212`) | Numeric helpers exact |
| Confidence (real) | 5-class EpistemicConfidence (`:100-105`); weakest join rank (`:227-229`); depth≥100 settled else probable (`:236-238`) | §3.1 core helpers |
| Score JSON parse/canonicalize, layer/clock/record derivation, marks, PushDrop minting, rendering, lineage walk | **Absent** ADAPTER (ledger `onboarding.md:14` incl RFC8785 + BRC-150 traversal) | Derivation/render host-side |
| Appendix vectors (A.2 1712B canonical score, seed-discard/lineage/mark negatives) | **Unexercised:** oracle uses hand-canonical minimal score empty layers (`verified...mjs:87`) | RFC8785 itself unproven |

## 3. Correctness argument

Helper arithmetic (digest compare over supplied bytes, band selection
bounds, repeat cap, ceilings refuse-not-truncate, weakest-class join with
asserted absorbing, 100-block settlement threshold) is sound and
oracle-pinned per-helper. End-to-end score verification (parse→canonical
RFC8785→digest→derive from clock/records/marks→render) is partitioned
host-side; hand-written canonical bytes in fixtures bypass the riskiest
step (canonicalizer) entirely.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed record + helper predicates | No score/render types |
| Vectors | Compiled Node suite: digest valid/mismatch/nonbyte/short, bands, repeat, ceilings, confidence 99/100+joins, type IDs vs spec b64 — **capability row cites only old record laws, suite unbound** | Helpers only |
| General proof | Closed derived ok/reject + **one quantified** `confidence_join_asserted` ∀c (`LAWS.bend:10598-10624`); no digest/band/repeat/ceiling laws in block | Assertion-case only |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `210/…` ("record structure, nonzero amounts,
settlement invariants", `delivered-bounded`; assumption minting/custody
host) stale vs shipped helpers/suite — rebind.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Derivation/rendering absent** (main bound, §2): inscription retrieval, RFC8785, PushDrop mint, lineage walk, clock/record quantities, marks lifecycle, viewer inputs.
2. Fixture canonical bytes hand-made (§2) — Appendix A.2 vector owed.
3. Fences: onboarding suite blends 227/300 — lanes must be attributed per-BRC; "nothing is proof" language discipline (91) applies to all claims.

## 6. Verdict

**Delivered-bounded numeric/digest/confidence helpers with genuine
compiled oracle suite for those helpers; capability row stale. Not
whole-BRC conformance** — score parsing, state derivation, marks and
rendering are adapter/host work.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind verified_choice_and_collectible suite + quantified confidence law under clause 210.
- Add Appendix A.2 canonical-score vector once canonicalizer lands adapter-side.
