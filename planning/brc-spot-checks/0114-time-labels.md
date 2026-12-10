# BRC-114: Time Labels — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0114.md` (114 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `54dd261eca45c0c41861735f1a61c8180ba95757329197d09eb4676870ba90e7`)
- **Normative dependencies read:** BRC-100 `listActions` (extended),
  BRC-65 (labels), BRC-111 sibling (labels doc).
- **Bend modules reviewed:** classifier `pkgs/protocols/labels.bend`
  (`classify_label :543`, `build_filter :594` — verified);
  execution `pkgs/wallet/interface100.bend` (`exec_list_actions :3997`
  — verified), `pkgs/wallet/queries100.bend`. `labels.bend` imported by
  no library module; no 114 capability in `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**classifier delivered-bounded; wallet behaviour entirely unwired — paradoxically the batch's only kernel-record law**).

## 1. What the BRC requires

Reserve only exact forms `action time from <unixMillis>` /
`action time to <unixMillis>`; other `action time …` stay ordinary
(23–28,105). Partition control vs ordinary; control never matched as
ordinary (57–60). Filter on canonical creation timestamp `>=from`,
`<to`, timestamp first then ordinary labels (61–66,93–95). Permissions
unchanged, normal response shape, totals/limit/offset on filtered set
(67–69); no ordinary labels ⇒ "all permitted actions in range" (71).
With `includeLabels`, inject exactly one deduped non-persisted
`action time <millis>` per action, only then (79–89). Validation:
lowercase single-space, ≤1 bound each, unsigned decimal, `from>=to`
error, invalid value on reserved prefix error (99–106).

## 2. Bend implementation map

Classifier (`labels.bend`, header admits "no listActions, no
persistence, no permissions" `:11-13`): prefixes (`:287-294`), millis
parse ≤20-digit cap (`:269-283`), leading-zero strip (`:250-267`),
length-then-lex compare (`:489-503`), `build_filter :594` (verified)
partition + duplicate/`FromGeqTo` errors (`:378-420,551-596`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Recognition/validation/partition (classifier) | **Implemented** in `labels.bend` (above) | Near-miss misclassification below |
| Filter execution (timestamp-first, `>=from`/`<to`, no-timestamp exclusion, filtered totals) | **Absent:** `exec_list_actions :3997` (verified) passes *all* labels as ordinary with `None` bounds (`interface100.bend:3981-4009`) | Opposite of 57–60 publicly |
| Response injection (exactly one, deduped, non-persisted, includeLabels-only) | **Absent }^{** `map_action_row` discards labels/time (`interface100.bend:3937-3940`) | |
| Alternative filter in Queries100 | Different semantics: `created_at_s` seconds, *inclusive* max (`queries100.bend:166,252-253,473-474`) | Not 114 (millis, exclusive to) |
| Near-miss labels | `action time <non-digits>` / bare `action time from` → `Invalid{}`/`ResponseTime` dropped in fold (`labels.bend:415-416,515-518`) instead of ordinary (105) | Divergence |
| Bounds | >20-digit rejected though spec sets none; 20-digit >2⁶⁴ accepted as strings | Local caps |

## 3. Correctness argument

Classifier logic (digit-string compare without overflow, at-most-one
bounds, `FromGeqTo`) is sound as a pure label parser — including the
9-vs-10 digit-length ordering lanes. But correctness of a classifier
that no execution path consults establishes no wallet behaviour:
public `listActions` treats control labels as literal ordinary labels
to match, creation-timestamp source/filter order/injection don't exist
in any engine. The one genuine kernel record in this batch (below)
proves a closed classifier input, not end-to-end behaviour.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed classifier/filter results | No execution/injection types wired |
| Vectors | 16 lanes incl padded-equal/9-vs-10 (`labels/contract_fixtures.jsonl:1-16`), oracle = BRC-114 text | Classifier-level only |
| General proof | All closed (`LAWS.bend:6127-6173`, header "closed vectors") | Single-input pins |
| Kernel | **Recorded:** group 48 `filter_from_ok` passed `--verdict` (2.88s complete group) after fuel/representation repair (`KERNEL-RESULTS.md:80,105-153`) — sole kernel record in 96–115 batch; no capability binds a kernel ref | Closed law only; not re-run here |

Repo cross-check: clause `114/cl-114-time` ("control labels recognized;
millis validated; both bounds at-most-one; FromGeqTo", `delivered-bounded`)
accurately scopes to classifier; assumption text stale (leading-zero
handling now implemented). No library capability entry exists.

## 5. Gaps, divergences, and adapter-delegated parts

1. **End-to-end behaviour missing** (main finding, §2): partition-filter order, timestamp source, injection/dedup/non-persistence, filtered totals.
2. **Near-miss misclassification** vs `:105` ordinary-label rule.
3. **Divergent Queries100 filter** (seconds/inclusive) must not be cited as 114.
4. Host: action-row creation timestamps, persistence layer (non-persistence guarantee), includeLabels plumbing.

## 6. Verdict

**Classifier delivered-bounded; BRC-114 wallet behaviour not delivered.**
The batch's only genuine kernel record proves one closed classifier
input while spec behaviour remains unwired from `listActions`. Cite
classifier lanes/law as parsing evidence only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire `build_filter` into `exec_list_actions` (partition → timestamp filter → ordinary match → injection).
- Fix near-miss classification to ordinary per `:105`; reconcile Queries100 seconds-filter naming.
