# Lane C report - executable evidence integrity

Probe (WSL): node v22.23.5 via wrapper, `cc` present, `bend guide`/`bend base`
ran. Bend rule applied: none of this lane edits Bend source; the AGENTS.md
section 7 purity boundary and section 4 evidence tiers guided the design
(the validator only reads the repo and the pinned text).

## Design

`validate_evidence.py` anchors claims to independent facts: the build
manifest revision (`build-revision-correspondence`), applicable tracked
source hashes read at the claimed tested-source revision with `git show`
(`source-hash-*`; an existing commit alone proves no correspondence), the pin
against the file and coverage, input hashes, retained-artifact justification
for suite-level IDs, actual JSONL receipts (duplicates, cross-lane swaps,
requirement mapping, expected/actual, exit, revisions, input hashes) and
recomputed cohort counts. Build, tested-source and report revisions are
distinguished; unrelated report commits are permitted. Missing receipts are
`UNKNOWN`, never a pass, and suite markers are never promoted to per-case
results.

## Cases (15/15 `VALIDATOR_TESTS_OK`)

Baseline W14 validator prints `DELTA_OK`. Rejected for the intended reason:
zeroed build revision, invented test ID appended to `entries[0].test_ids`,
core replaced by the first root commit `e199657...`, stale patch hash,
inflated counts, dirty source edit, missing case, wrong requirement mapping,
cross-lane swap, duplicate receipt, expected/actual mismatch, failed
subprocess. W14 migration: `EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN
entries=3`, wallet suite-level visible.

Lead integration over lane B's actual receipts: `EVIDENCE_OK entries=2
receipts=36`; one independently altered receipt rejected exactly
(`x14-bend-b-alloc-empty`).

## Limits

Source correspondence needs the applicable source-hash manifest recorded at
intake; without receipts execution cannot be claimed. Historic inventory was
read-only throughout.

First unmet criterion: W14 execution remains UNKNOWN because W14 has no
per-case run receipts.
