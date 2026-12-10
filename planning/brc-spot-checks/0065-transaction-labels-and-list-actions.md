# BRC-65: Transaction Labels and List Actions — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0065.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `88ec490e9665f285fdaee3202c19fd7997978952788e21b09029ffa79104dc27`.
  Supersession line 17–19: use BRC-100 create/internalize/listActions.)
- **Normative dependencies read:** BRC-100 listActions surface,
  BRC-111/116 (P-labels/group permissions, referenced lines 29, 97–99).
- **Bend modules reviewed:** `pkgs/protocols/labels.bend` (classification),
  `pkgs/wallet/interface100.bend` (validation + exec),
  `pkgs/wallet/queries100.bend` (any/all filtering over supplied rows).
- **Review date / mode:** 2026-12-09; inspection only (exec sites
  re-verified: discard patterns, limit fallback). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**partial/bounded-only;
  exec-path defaults and normalization diverge**).

## 1. What the BRC requires

`labels` optional array on BRC-100 create/internalize calls (action-level;
per-output identity is `tags`) (line 25). Grammar: trim + lowercase
normalization, 1–300 UTF-8 bytes; old letters/numbers/underscore-only
restriction no longer current (27). `p `-prefixed labels reserved for
BRC-111 modules — unsupported schemes MUST be rejected, not treated as
normal labels (29). `listActions` fields: labels, labelQueryMode
(any|all, default any), include* flags, limit (defaults 10), offset
(negative counts back from end), seekPermission (default true) (49–63).
Response `ListActionsResult{totalActions, actions[]}` with per-action
txid/satoshis/status/isOutgoing/description/labels (77–95). Permissions
may gate applying/querying labels (97–99).

## 2. Bend implementation map — three disconnected surfaces

**(a) Attachment validation** (`interface100.bend`): labels shape-checked
(1..300 UTF-8, no controls, **must already be trimmed** — rejected, not
trimmed; **never lowercased**) — spec normalization absent. **Exec
discards labels entirely** on both create (`:3801-3805`) and internalize
(`:3856-3861`): validates then throws away; no persistence type carries them.

**(b) Classification** (`labels.bend`): `classify_label`, `ordinary_label_ok`
1..300 predicate — but predicate is **not called by `build_filter`**;
all ports (`list_actions`, tag_query, action_store, reference_decode) =
`LabelUnavailable`. Default limit helper = 10 (matches spec — see §5.2).

**(c) Query execution** (`queries100` via interface exec): any/all
bytewise matching over caller-supplied rows (`labels_match`: None⇒pass,
Some[]⇒nothing, any/all exact-byte, `:421-566` per research), permission
gate first, pagination/total. Response mapping is lossy: row labels
discarded, `description=""`, `isOutgoing=False`, `labels=None`,
inputs/outputs `None` (`map_action_row`, `:3937-3940`) — so
`includeLabels=true` has **no observable effect**; include* flags and
seekPermission destructured as `_` in exec (`:3999`); time/status filters
hard-wired `None` though queries support them.

## 3. Correctness argument

Core any/all semantics over supplied rows are correct (bytewise equality,
empty-query matches nothing at queries layer, permission-first gate,
pagination). Everything around them diverges: labels are never storeduator,
normalization is reject-instead-of-normalize, P-labels pass unchecked,
and exec defaults differ from the classification layer's spec-matching
defaults. A host feeding normalized, persisted rows gets correct
filtering; Bend itself provides no label lifecycle.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed args/filters; permission-gated query entry | No persistence type exists |
| Vectors | Labels lanes `ordinary-ok` (bound recorded as GAP not enforced), `limit-default`→10; wallet-queries `qb-actions-{basic,tagall-empty,first/last-page,unauthorized}`; interface `actions-listactions-valid`, zero-limit reject, engine filtered lane | Exec-path default-10 contradicted by 10000 fallback (§5.2) |
| General proof | Closed vectors over filter construction (time/reference/duplicate/millis) + one port reflexivity law (`LAWS.bend:6131-6173`) | **No law** for 1..300 enforcement, any/all matching, or exec defaults |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `65/cl-65-labels` is `delivered-bounded`
(assumption: execution/storage host; negative offsets caller-side).
Its "defaults to 10" element is **false on the exec path** (§5.2).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Persistence/attachment absent:** validated-then-discarded in exec;
   all store ports unavailable. Host owns label lifecycle entirely.
2. **Limit-default split-brain:** `labels.bend` helper defaults 10
   (spec + clause) but interface exec falls back to **10000**
   (`opt_u32_or(limit,10000)`, `:4004`) — clause claim false end-to-end (same fallback affects listOutputs, 0046 doc §5.4).
3. **Empty-labels divergence:** interface maps `[]`→no-filter (unfiltered
   rows) while queries layer defines `Some[]` = matches nothing and its
   lane expects zero rows — exec contradicts lane semantics.
4. **Normalization missing:** untrimmed rejected (not trimmed), never
   lowercased; bytewise matching — host must store/query pre-normalized.
5. **P-label rejection unwired:** no `p ` check on label path (parser +
   registry exist in `modules.bend`, imported by neither interface nor
   queries) — unsupported schemes treated as ordinary labels, contra spec line 29.
6. **Include/seekPermission inert; response lossy** (§2c): labels always
   `None`, description empty, isOutgoing false, inputs/outputs none.
7. **Negative offset unrepresentable** (plain U32; assumption-owned).
8. 300B bound enforced at interface but predicate-only in labels.bend filter path.

## 6. Verdict

**Partial — bounded-validation claim accurate, BRC-65 conformance NOT
delivered.** Any/all filtering over host rows + interface shape
validation + permission gate are implemented. Persistence/attachment,
trim/lowercase normalization, P-label rejection, negative offsets,
`includeLabels` output, and the spec's limit-default-10 on the exec
path are host duties or gaps. Even under its assumptions, the clause's
"default 10" element contradicts the exec fallback — fix or reword.

## 7. Suggested follow-ups (separate tasks, not done here)

- Align exec limit fallback with spec/clause (10) or record deviation;
  fix `[]`→unfiltered mapping to match queries semantics.
- Normalize labels at ingress (trim+lowercase) or document reject-policy;
  wire P-label registry rejection into label validation.
