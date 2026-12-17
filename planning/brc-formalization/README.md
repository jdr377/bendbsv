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

## Resync checkpoint

Reviewed on 18 December 2026 against core `5e45b40`, wallet `0c2ba70` and the matching consumer inputs of build `04f4256`. [Current work order](../CORE-ASSURANCE.md). The baseline is the local Git tag `resync-pre-sweep-20`. Beads is local and lives outside the tag.

The 15 broken citations led to 30 clause reassessments. Six prior contradictions were repaired in the implementation before this review. Reruns support two at their narrow predicate scope (202 R007 and 370 R014). Four retain host or integration gaps (116 R038, 121 R011, 125 R007 and 166 R013). The other two satisfied rows concern PeerPay grammar and zero amounts. Browser header exposure, paid-request rate limiting and production use of the example identity remain indeterminate. The remaining 23 rows are partial.

Three more references had passed through an unrelated global text match. We inspected caller-supplied field schemas (171 R012), certificate key shape versus provenance (189 R002) and generated frame collection (225 R014). Their verdicts stand. All other assessments carry their original scope and dates. Aggregate counts mix revisions and cannot measure current conformance.

### Offline replay

From the root in Linux or WSL, supply a local clean consumer build and its build output JSON. The sibling source must be checked out beside this repository. The build script emits JSON lines. Use the final manifest object, with revision and artifact hashes.

~~~bash
bash scripts/agent_job.sh job -- python3 -B planning/brc-formalization/scripts/check_resync.py "$BUILD" "$MANIFEST"
~~~

Require exit zero and `RESYNC_OK offline, staged wallet only`. The run checks pinned text and references, 77 identifier and related cases, 53 HTTP payment cases, 28 payment identifier cases, 24 ordinal cases, 23 airgap cases and seven approval controls. The disposable approval mutant must break exactly the two absent-provider controls. No sibling changes, real keys, network, kernel or full gate are involved.

The separate installed check `node ../bendbsv-wallet/test/test_wave6_approval.mjs` failed only `a01-explicit-approval-permits` because the installed package lacks `p2pkhAddressEncode`. Installation remains open under `bsv-av1e.45`. The HTTP cases exercise typed payment checks. The newer settlement stages were inspected only. In particular, a saved invoice plus absent verification returns `record-without-payment`. Require a real stored-payment retry and a wrong-resource rejection before asserting idempotent service.

### Evidence maintenance

For new code evidence, cite a named declaration or a unique executable fixture ID in its own file. Set `lines` to an empty array for these bindings. Keep precise line ranges and hashes for the pinned specification. `binding_sha256` covers the Bend declaration and indented body, the canonical JSON case, or the complete JS module with the cited symbol. Moving a Bend declaration alone preserves its binding. A change to its body requires reassessment. These checks detect drift at the named anchor only. Imported helpers, compiler changes and application wiring still need replay and review. Legacy unbound citations have weaker checks.

## Reproduce the audit snapshot

The 250 per-document JSON reviews contain all 5,335 assessment rows. Consumers read them directly. From the repository root, generate the merged JSONL and detailed Markdown views on demand.

~~~bash
python -B planning/brc-formalization/scripts/aggregate.py
~~~

Output goes to `.scratch/brc-formalization/`. The small [coverage snapshot](COVERAGE.md) remains for orientation. Historical citations to REQUIREMENTS.jsonl, GAPS.md, HOST-CONTRACTS.md and CONSUMER-MATRIX.md refer to those generated filenames. Their original bytes are also available at Git revision `14b84db`.

Generation checks document membership. Run `python -B planning/brc-formalization/scripts/validate.py` separately to check references. Passing checks establish structural consistency. See the dated checkpoint above for the narrower behavioral evidence.
