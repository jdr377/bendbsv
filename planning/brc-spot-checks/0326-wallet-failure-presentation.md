# BRC-326: Wallet Failure Presentation — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0326.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8f20b63fa5f783db284acad4a5b222f2aa38035f5043470a7d0116a8477b2fae`)
- **Normative dependencies read:** BRC-100 error envelope (base shape),
  BRC-219 prompt terminals (shared module, distinct classification layer),
  BRC-185 delivery unknown mapping.
- **Bend modules reviewed:** classification section of
  `pkgs/protocols/prompt_errors.bend` (terminals `:248-267`,
  gates `:420-460`, validator `:541-583` per research; jointly models 219).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded classification contract — strongest UI slice; presentation behaviour adapter-side by spec design**).

## 1. What the BRC requires

Envelope {status,code,description} unchanged; SHOULD add class (8 closed),
fault user|application|wallet|counterparty|network|none, retry
safe|unsafe|check-first (142–152). Table: insufficient-funds(none/check-first),
locked(none/safe), permission-denied(user/unsafe), policy-blocked(none/unsafe),
unreachable(network|none/safe), invalid-request(application/unsafe),
uncertain-delivery(none/check-first), unavailable(wallet|counterparty, retry
MUST supply) (161–170). uncertain-delivery MUST wherever no-effect unprovable;
return ≤~10s not hold open (212–218). description ≤2 sentences no machinery/
unestablished omit>filler (232–247). App MUST NOT raw description alone; compose
class/fault/retry; no class⇒unavailable+check-first MUST NOT string-match;
check-first/unsafe no auto-retry no toast focus AT-identified (251–273).
Extension only reserved p dispatch unknown⇒unavailable (277–283); BRC-185
delivery unknown MUST map uncertain-delivery (291,389).

## 2. Bend implementation map

Joint 219+326 module (`prompt_errors.bend:4-17`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Terminal classification | Denied→PermissionDenied/User/Unsafe, Blocked→PolicyBlocked/None/Unsafe, Cannot→Unavailable/Wallet/Safe, Disconnected→Unreachable/Network/Safe, PromptLost→Unavailable/Wallet/CheckFirst (`:248-259`) | Table rows exact for mapped terminals |
| Fault/retry gates | Per-class gates (`:420-460`); envelope validator failure_ok (`:541-572`); fallback unavailable+check-first (`:577-578`); denial helper (`:582-583`) | Matrix encoded |
| Uncertain-delivery | Class present with retry-reject lane (unsafe rejected fixture) | 10s deadline uncheckable pure-side |
| Description rules | **Not enforced:** no sentence-count/prose analysis (`:78-79`) | §232–247 host-side |
| Presentation (compose UI, focus, AT, no-toast) | Absent: ports Unavailable + MissingDependency UI (`:593-603`) | §6 app duties |
| Extension p dispatch / 185 unknown mapping | Absent composition (classification inputs only) | Adapter wiring missing |
| AMBIGUITY A1/A2 | Code length/description optionality recorded (`:45-48`) | Local interpretations noted |

Note: insufficient-funds/locked/invalid-request classes have validators but
no prompt-terminal source in this module — coverage via failure_ok generic paths.

## 3. Correctness argument

Classification equalities exact: each terminal maps to pinned (class,fault,
retry) triple, invalid combos rejected by gates, missing class defaults
unavailable+check-first per spec fallback. Honesty properties (10s bound,
description prose quality, focus behavior) are timing/UI duties outside
pure predicates — Bend proves taxonomy coherence, not presentation.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed envelope/classification records | No UI types |
| Vectors | 3 fixtures failure-ok / uncertain-retry-unsafe-reject / permission-denied-wrong-fault (spec oracles) | Recorded, not re-run here |
| General proof | Closed terminal/failure/fallback laws (`LAWS.bend:5828-5861`); no quantified ∀class law | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `326/wallet-failure-presentation-classification`
(`delivered-bounded`; assumption localisation/UI host adapters) accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Presentation absent** (main bound, §2): composition from class/fault/retry, focus/AT, no-toast rules, localisation, description prose rules, 10s uncertain bound, p-extension dispatch, 185 mapping composition.
2. Host: wallet error production honesty (347–352 trust assumption), app rendering.
3. Code-length/description-optionality ambiguities (§2) — record resolutions in ledger.

## 6. Verdict

**Delivered-bounded classification contract.** Strongest of UI BRCs:
envelope + fault/retry matrix + fallback faithfully encoded with fixture
and closed-law backing; presentation behaviour (§6) adapter-side by design.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add quantified ∀class-matrix law if budget allows.
- Wire 185 delivery-unknown→uncertain-delivery mapping at wallet adapter boundary.
