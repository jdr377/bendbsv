# BRC-87: Standardized Naming Conventions for Topic Managers and Lookup Services — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0087.md`
  (54 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `511896252f1f995a13d3805ec54c530c7c0164901d7913b251ce1f3eab19b571`)
- **Normative dependencies read:** BRC-22/24 (naming consumers).
  Pinned text contains **no reserved-names list** and no segment rules.
- **Bend modules reviewed:** naming validators in
  `pkgs/protocols/overlay_adverts.bend` (`:200-405` per research);
  parallel weaker paths in `overlay_sync.bend` flagged in §5.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**grammar conforms; clause text
  invents a rule; enforcement partial library-wide**).

## 1. What the BRC requires

Operational guidance (negotiate common names, line 17) plus the only
normative grammar — Master Rules (27–30): (1) only `[a-z0-9_]`; (2) no
leading/trailing underscore; (3) no consecutive underscores; (4) ≤256
bytes. Topic managers `tm_<descriptor>`, lookup services
`ls_<descriptor>` (34–48), per-asset forms embed `<txid>_<vout>`
(21–23). Duty: nodes must rename existing services to comply (52).
No reserved names, provider segments, or segment caps exist in text.

## 2. Bend implementation map

| Rule | Bend definition (`file:line`) | Notes |
|---|---|---|
| Charset `[a-z0-9_]` | `name_byte_ok_code` + fold (`overlay_adverts.bend:200-212` per research) | ASCII only (stricter edge: non-ASCII rejected) |
| No consecutive `_` | `brc87_no_double` (`:214-225`) | |
| No edge `_` | `first_not_us`/`last_not_us` (`:227-246`) | Also rejects bare `tm_` (trailing edge) |
| ≤256 (+ nonempty) | `brc87_check` length + EmptyName flag (`:248-284`) | Empty rejected though spec states only a max (local policy) |
| `tm_`/`ls_` prefixes | `tm_name_check`/`ls_name_check` = prefix + full master rules (`:303-324`) | Per-asset descriptor semantics unchecked (`tm_color_anything_y` passes; fixture uses placeholder txid) |
| Downstream reuse | CHIP/CLAP tokens, discovery queries, BRC-180 keys, signed SHIP/SLAP admission all route through these validators | Consistent where used |

## 3. Correctness argument

The four master rules + prefixes are implemented exactly as total
predicates over ASCII strings (loops are general by inspection; laws are
closed single-input pins). Descriptor semantics (valid txid/vout in
per-asset names) are intentionally unchecked — spec gives the form only
as example. Operational duties (negotiation, renaming deployed
services) have no code counterpart anywhere (deployment/host concern).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed closed errors (EmptyName/TooLong/BadChar/DoubleUnderscore/BadEdge/WrongPrefix) | No reserved-name representation (none in spec) |
| Vectors | 14 lanes: ok, exactly-256, 257-reject, upper/dollar/double/leading/trailing rejects, tm ok/perasset/wrong-prefix/ls-namespace, ls ok/wrong-prefix (`contract_fixtures.txt:1-14`) | Canned strings; per-asset txid placeholder |
| General proof | 7 closed laws (name ok/rejects, tm/ls ok, namespace reject) (`LAWS.bend:7767-7792`) | Single-input pins, no quantified grammar theorem |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check (**clause text defective**): `87/cl-87-overlay-names`
claims "provider segment <= 30 lowercase, separator discipline" — no
such rule in spec (no segments at all) or code (no segment splitting).
Validator itself faithful; clause wording invents a constraint.
Cited evidence: 1 fixture + 1 law only.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Clause text wrong** (§4): "provider segment ≤30" exists nowhere —
   correct the capability record.
2. **Enforcement partial library-wide:** `overlay_sync.bend` token/TBA
   paths check prefixes only (`starts_with_tm/ls`) or UTF-8+nonempty —
   `tm_bad$name`, `tm__x`, 300-char names pass there while failing here.
   Signed admission path uses full validators; structural lane does not.
3. **Descriptor semantics unchecked:** per-asset txid/vout form not validated.
4. **Stricter edges (local policy):** empty-name rejection; ASCII-only.
5. **Operational clauses unenforceable in code:** negotiation/renaming duties.
6. No reserved names exist to enforce (spec defines none) — `ls_ship` etc. are ordinary valid names.

## 6. Verdict

**Delivered-bounded, substantiated for the naming grammar** (Master
Rules 1–4 + `tm_`/`ls_` prefixes; 14 lanes + 7 closed laws). The
registered clause text ("provider segment <= 30") is defective and
should be corrected; library-wide enforcement is partial because
overlay_sync token/TBA paths check prefixes/UTF-8 only. No reserved-name
rule exists in either spec or code to conform to.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix clause 87 text; route overlay_sync structural validators through
  `tm_name_ok`/`ls_name_ok` for one enforcement strength.
- Consider per-asset descriptor validation if `tm_color_…` semantics matter.
