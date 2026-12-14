# BRC requirement-level formalization and conformance audit

Independent, requirement-level inventory of every document pinned in
[`planning/brc-coverage.json`](../brc-coverage.json) (250 documents: 231 active
/`planned`, 19 `deferred` at audit start; verify — do not hardcode).

Audit revisions (recorded in `INVENTORY.json`):

- BendBSV: see `git_head` in `INVENTORY.json`
- Downstream wallet (`E:\bendbsv-wallet`, no `AGENTS.md` present there): see `wallet_git_head`
- Pinned specs: SHA-256 per document in `brc-coverage.json` (all 250 verified at start)

## Layout

| File | Owner | Generated? |
|---|---|---|
| `INVENTORY.json`, `assignments.json` | Coordinator | Partly (`scripts/make_inventory.py`) |
| `reviews/NNNN.json` | Subagent (allocated BRCs only) | No — source of truth |
| `reviews/NNNN.md` | Subagent (same allocation) | No |
| `REQUIREMENTS.jsonl`, `COVERAGE.md`, `GAPS.md`, `HOST-CONTRACTS.md`, `CONSUMER-MATRIX.md` | Coordinator | Yes — `scripts/aggregate.py` |
| `FORMALIZATION-ROADMAP.md` | Coordinator | Manual, from GAPS |
| `schema/requirement.schema.json` | Coordinator | No |
| `scripts/validate.py`, `scripts/aggregate.py` | Coordinator | No |

Read `METHODOLOGY.md` before authoring an assessment. Epic: `bsv-j64p`
(prior programmes `bsv-av1e`, `bsv-h1wa` are cross-referenced, not replaced;
`planning/brc-reviews/` and `planning/brc-spot-checks/` are leads to confirm
independently, not exemptions).

## Status

Resumable via `assignments.json`: each BRC lists bead, priority, batch,
agent allocation and status (`UNASSESSED` → `IN_REVIEW` → `COMPLETE` →
`QC_PASSED`). `python scripts/validate.py --allow-incomplete` is valid
mid-programme; without the flag it must pass at completion. Never run
`verify.ps1` for this audit (user-owned gate).
