# BRC-214: Wallet Asset Profiles — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0214.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `edee9490c46029631f180ae82de67ae7211943103121082bb1c3557197e5fc7c`)
- **Normative dependencies read:** BRC-46/100 profiles substrate,
  BRC-213 coin ids (table rows, doc 0213), BRC-251 BNT authenticity
  (flag trap §5).
- **Bend modules reviewed:** `pkgs/protocols/wallet_assets.bend`
  (`parse_profile :627` — verified; table/coherence `:117-598` per research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL: closed-table parse + scope/BNT coherence validated; listAssetProfiles method + enforcement absent**).

## 1. What the BRC requires

Profile fixes custody/authenticity/view/move/actions/spending scope
(11–18). Safety: one profile for life, grants never cross, only coin
profiles share payment budget (20–24,99–105) incl refuse-by-profile,
no-profile-no-value. Fields (68–78); registered table bsv + 4×coin:*
=payment; 1sat/bntft/bntnft/iptft/iptnft=per-action (82–95).
`listAssetProfiles()` connected app, no prompt, reveals no balances
(109); payload id/scope/spec/basket/spendLabel/chain/decimals/
minConfirmations/methods/bnt (111–126). Wallet MUST list only profiles
whose full rules it enforces; app MUST treat missing unsupported MUST NOT
probe spending (133); new-profile registration (137).

## 2. Bend implementation map

| Requirement | Bend disposition (`wallet_assets.bend`) | Notes |
|---|---|---|
| Closed table | 10 ids + Unknown (`:117-128`); byte IDs (`:137-165`); `parse_profile :627` (verified) exact-match else ProfileUnknown (`:627-628`) | Fail-closed ✓ |
| Scope/BNT coherence | Payment=bsv+coins (`:251-264`); BNT only bntft/bntnft (`:266-273`); scope/BNT in decide_asset (`:567-598`); CapabilityFields{id,scope,bnt} (`:311-312,520-521`) | Table-consistent |
| listAssetProfiles method/payload | **Absent:** no method in pkgs/wallet; CapabilityFields carries only 3 of 10 payload fields | Listing MUST unimplemented (ledger `:34`) |
| Enforcement (custody/auth/view/move isolation, shared budget, per-action consent) | **Absent dependency/gap** (ledger `:35`) | Safety rules host-side |
| BNT authenticity | `profile_is_bnt` table flag only — not BRC-251 six-test check (55) | Registration claim ≠ verified fact (ledger `:85`) |

## 3. Correctness argument

Table parse/coherence predicates are exact: unknown fail-closed, scope
partition matches registry, BNT flag matches two ids. Profile *safety
rules* (lifetime immutability, grant isolation, budget sharing) are
wallet-enforcement properties with no state/persistence in Bend —
table correctness does not evidence isolation.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed profile/table/coherence records | No listing/enforcement types |
| Vectors | 6 lanes: 1sat/bsv/coin-ltc ok, unknown reject, BNT-mismatch, scope-mismatch | Table predicates |
| General proof | Closed profile_1sat_ok + unknown_reject (`LAWS.bend:6692-6696`) | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `214/…` ("closed table all ten ids; unknown fail
closed; id/scope/BNT coherent", `delivered-bounded`) accurate. No claim
of listing/enforcement — keep scoped.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Listing + enforcement absent** (main bound, §2): listAssetProfiles host method, full payload fields, custody/authenticity/view/move/budget/consent enforcement.
2. BNT flag ≠ authenticity verification (§2).
3. Host: wallet profile registry wiring, app probing discipline, registration governance.

## 6. Verdict

**PARTIAL (delivered-bounded).** Closed-table parse + scope/BNT coherence
validated; no claim wallet enforces profile isolation/budgets or serves
listAssetProfiles. Cite table lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement listAssetProfiles payload (10 fields) in wallet adapter gated by enforcement completeness per profile.
