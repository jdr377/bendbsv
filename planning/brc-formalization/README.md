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
| `REQUIREMENTS.jsonl`, `COVERAGE.md`, `GAPS.md`, `HOST-CONTRACTS.md`, `CONSUMER-MATRIX.md` | Coordinator | Generated in `.scratch/brc-formalization/` |
| `FORMALIZATION-ROADMAP.md` | Coordinator | Manual, from GAPS |
| `schema/requirement.schema.json` | Coordinator | No |
| `scripts/validate.py`, `scripts/aggregate.py` | Coordinator | No |

Read `METHODOLOGY.md` before authoring an assessment. Epic: `bsv-j64p`
(prior programmes `bsv-av1e`, `bsv-h1wa` are cross-referenced, not replaced;
`planning/brc-reviews/` and `planning/brc-spot-checks/` are leads to confirm
independently, not exemptions).

## Reproduce the audit snapshot

The 250 per-document JSON reviews contain all 5,335 assessment rows. Consumers read them directly. From the repository root, generate the merged JSONL and detailed Markdown views on demand.

~~~bash
python -B planning/brc-formalization/scripts/aggregate.py
~~~

Output goes to `.scratch/brc-formalization/`. The small [coverage snapshot](COVERAGE.md) remains for orientation. Historical citations to REQUIREMENTS.jsonl, GAPS.md, HOST-CONTRACTS.md and CONSUMER-MATRIX.md refer to those generated filenames. Their original bytes are also available at Git revision `14b84db`.

Generation checks document membership. Run `python -B planning/brc-formalization/scripts/validate.py` separately to check references. The original assessment passed at intake. Later changes have left stale references. Assessment completion does not establish implementation or conformance.
