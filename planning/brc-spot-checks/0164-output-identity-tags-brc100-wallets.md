# BRC-164: Output Identity Tags for BRC-100 Wallets — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0164.md` (76 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c2fd2bb5a68c27cb657d019d0231fa661cec191520a274030d5d1b016f5dd566`)
- **Normative dependencies read:** BRC-100 tags/listOutputs, BRC-147/165
  (`id:` consumers — docs 0147/0165), BRC-65 labels.
- **Bend modules reviewed:** classifier in `pkgs/protocols/labels.bend`
  (header `:5-13`, prefix `:299-300`, dispatch `:541-544` per research);
  wallet matching in `pkgs/wallet/queries100.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**classifier only; the one MUST — case-insensitive reader equality — unimplemented**).

## 1. What the BRC requires

Tag form `id:<key>`; prefix exactly lowercase `id:` (21–25); key
non-empty writer-chosen (26). Writers SHOULD case-insensitive alphabet;
**readers MUST treat equality case-insensitively** (27). `id:<key>`
identifies held output row only — not global/token/origin/outpoint id
or ownership proof (33–34); writer-defined encoding, writer round-trips
(35); uniqueness SHOULD (36), row-life stability SHOULD (37). Ordinary
BRC-100 tag: no special listOutputs semantics required (41); adopters
SHOULD stamp at custody (45), query full `id:<key>` ordinarily (46),
MAY read via includeTags (49). BRC-165: bare `<key>` in spend labels
resolved via `id:<key>` under basket `1sat` (53).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Prefix/nonempty recognition | `IdTag{key}` (`labels.bend:184`), `prefix_id=[105,100,58]` (`:299-300`), nonempty (`:346-354`), dispatch (`:541-544`) | Classifier only (header `:5-13`) |
| Case-insensitive equality (27 MUST) | **Absent:** fold drops prefix to bare key ordinary (`:417-418`); wallet matching byte-identical `bytes_eq` (`queries100.bend:421-484`) | Load-bearing gap; fixture note concedes no case policy enforced |
| Held-row identity semantics | Not modelled: no stamping/uniqueness/stability enforcement | Wallet duties |
| Query execution | **Absent:** `tag_query_availability=Unavailable` (`labels.bend:622-623`) | listOutputs path generic only |
| 165 bare-key resolution | Axis prefix exists in asset_permissions (`:142-143`) but classifier fold ≠ resolver | Composition adapter-side |

## 3. Correctness argument

Prefix+nonempty classification is exact. The spec's sole reader MUST
(case-insensitive equality) is delegated to caller policy (ledger
`labels.md:69,99` dilemma recorded as AMBIGUITY) — two tags differing
only by case are distinct in Bend matching, so 165 bare-key resolution
via Bend matching directly would miss rows. No ownership-proof confusion
risk in code (no claim constructed), consistent with 33–34.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed IdTag/InvalidIdTag classifier | No query/stamping types |
| Vectors | 4 lanes ok/empty/mixed-case/`uid:`-ordinary, independent oracle (generator `:98-110`); mixed-case lane explicitly notes no case policy | Classifier predicates |
| General proof | 2 closed laws (`LAWS.bend:6163-6169`) | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `164/…` (`delivered-bounded`; assumption admits
byte-identical equality) honest — assumption is the gap, correctly disclosed.
`contract+validated` only in capabilities.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Case-insensitive equality missing** (main finding, §2) — implement fold in queries100 matching or normative caller MUST at API.
2. Host: stamping at custody, uniqueness/stability policy, listOutputs query execution, 165 resolution composition.

## 6. Verdict

**Delivered-bounded classifier only (prefix + non-empty key). Not
whole-BRC conformant:** the one MUST is delegated; all wallet behaviour
adapter-side. `fully_conformant:false` correct.

## 7. Suggested follow-ups (separate tasks, not done here)

- Case-fold `id:` matching in queries100 (lowercase fold for id-prefixed tags) with mixed-case lanes against stored mixed-case rows.
