# Sweep 15 report - wallet single-save publication, ops 59/65 export checks, evidence integrity

Status: **offline integration demonstrated** for all three lanes.
Installed-wallet, live-wallet and power-loss verdicts: **NOT RUN**.
Sibling checkout `0c2ba70`: **untouched** (all wallet changes are a retained
patch applied only to disposable archives). No `verify.ps1`, no `--verdict`,
no push, no network, no live wallets, no real keys, no installations.

## Intake

- Core HEAD `c41f4c8c11f8a56f07a348d22db57e037be9742e` (checked descendant of
  `ae16363`, clean tree, no dirty paths); sibling wallet
  `E:\bendbsv-wallet` HEAD `0c2ba702319e7bc243fb93a7f182d04ce8af745b`
  (clean, never edited). First root commit of core:
  `e199657f336b814cb2d97d7e57b82003b0da6bce`.
- Pin: `ReferenceRepos/BRCs/wallet/0155.md` sha256
  `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`, equal to
  `planning/brc-coverage.json`; the complete pinned text and
  `planning/brc-formalization/reviews/0155.json` were read.
- `bd show bsv-av1e.35` read (still open: BRC-29 UTF-8 parity + BRC-155
  consumer exposure).
- Verified build `.scratch/wallet11/run.WjEcuSc6/build` (manifest
  `41ce288e...47cf`, wallet.mjs `c2917716...c4`, build revision
  `1824326cef3686a911e21376dddf5515ebee06b8`). Consumer inputs did not change
  this sweep, so no rebuild was needed.
- Probe (WSL, `/mnt/e/bendbsv`): node v22.23.5 via the wrapper, `cc`
  `/usr/bin/cc`, `bend guide` and `bend base` ran. Bend rule applied
  (AGENTS.md section 7): "Library modules under `pkgs/` are pure. Only `cli/`
  and `adapters/` use `IO`" - 0006 is confined to the wallet host JS
  (`src/runtime/*.mjs`), no Bend production source changed.

## A - single-save receive publication (patch 0006)

Reproduced the W12 trace on the W14 series (0001-0005) first:
`v2 -> v3 (credit+seen durable, status pruned) -> v4 (adoption) -> v4
(duplicate no-op)`, `RECEIVE_CRASH_OK`. The intermediate version **does
publish discovery state on failure**: at v3 the deposit is credited and the
entry's `seen`/`everFunded` are durable while the receipt status is not
adopted. That is the two-write window - not a protocol MUST about a
particular transaction count; BRC-155 lines 91-95 require atomicity with
respect to durable state and read isolation.

0006 runs the receipt decision on the private candidate inside
`internalizeDeposit` and commits credit+adoption together. On 0006 the trace
is `[2, 3]` - one durable write, status already active. A refusing decision
still commits the credit alone (a verified deposit is never lost). The same
patch guards the follow-up decision against an absent `reactivated`.

| Case | Result |
|---|---|
| `w15-a-trace` | PASS: `[2,3]`, credit+seen+active in one version |
| `w15-a-gated-reader` | PASS: reader at the barrier sees only committed state (line 95) |
| `w15-a-exit-before-publication` | PASS: crash before the write publishes nothing |
| `w15-a-redelivery-original-hint` | PASS: retry with the original hint credits once |
| `w15-a-rejected-final-save` (+retry) | PASS: injected CAS conflict leaves state unchanged; retry adopts |
| `w15-a-second-address-failure` | PASS: first address resurrected, failed second isolated |
| `w15-a-concurrent-allocation` (+retry) | PASS: allocator wins, allocation preserved, no lost update |
| `w15-a-restart-no-hint` | PASS: a pre-0006 durable credit recovers without a new hint |
| `w15-a-duplicate-delivery` | PASS: one credit, no extra version |
| `w15-a-premature-publication-mutant` | PASS: the forced credit-only copy is rejected by the `w15-a-trace` assertion |
| `w15-a-w12-historical-trace` | PASS: `2->3->4->4` on the preserved pre-0006 test |

All nine W14 suites pass on the 0006 tree (`store_writer_ownership`,
`store_writer_exclusion`, `receive_store_contract`, `bend_receive_transitions`,
`receive_projection`, `receive_bridge`, `receive_crash`, `reconciler`,
`recoverable_flow`), and the full sibling `npm test` scope passes.

Limits: power loss **NOT RUN**; by-reference alias isolation is not exercised
in this suite (the W14 store contract covers copy isolation); cross-device and
network filesystems are unsupported (W14 boundary); hosts without
`node:sqlite` fail closed; the mixed-generation recovery is simulated with the
unchanged commit path, while the real pre-0006 writer is exercised by the
preserved historical test. Patch 0006 sha256
`90f2fdbddd5ab23abc9171e2e74e8343d0af5ce0c7b5c3d4df07c49c73f359df`
(7 files, clean-applied on a fresh archive, replay byte-identical).

## B - ops 59/65 through compiled Bend, public JS and C

Dispatch verified first: `wallet_eval` routes `RSV`+59 to
`op_receive_allocate` (fields: state) and 65 to `op_receive_recover` (state,
force byte, exact 8-byte counter, exact 4-byte count); JS
`receiveAllocate`/`receiveRecover`; C `bendbsv_wallet_receive_allocate`/
`_recover`. A 14-case hand-derived corpus (R007 allocation: empty, existing,
repeated, metadata preservation, exhaustion sentinel, malformed; R013
recovery: zero range, nonzero unfunded, nonzero funded-input, refusal,
forced, counter/count mismatch, counter >= 2^32, malformed) ran on the same
verified build: compiled Bend 12/12 applicable, JS 14/14, C 14/14. One-field
mutants per op per lane were rejected on exactly the named case (2 ops x 3
lanes). The W14 JS export lane reruns green as a historical control.

Absent surfaces: the pure lane has no byte-decode boundary (malformed RCV1
cases marked ABSENT). Malformed input is refused as `bad-argument` in JS and
`BENDBSV_BAD_ARGUMENT` in C - matching typed names recorded, not hidden.
Implementation limits (not BRC text): `recover` requires `count == counter`
and a counter below 2^32; allocation stops at the 2^64-1 sentinel. Funding
flags, gap scanning, progress callbacks, derivation and chain facts are host
inputs and are labelled as such in the corpus. No real mismatch was found, so
no fix proposal is needed. Marker `W15_B_EXPORT_OK`.

## C - evidence integrity

`validate_evidence.py` validates a delta against independent facts: the build
manifest revision, tracked source hashes at the claimed tested-source revision
(via `git show`), the pin, input hashes, retained test-ID justification, actual
JSONL run receipts, and recomputed cohort counts. It distinguishes build,
tested-source and report revisions and permits unrelated report commits.

15/15 cases (`VALIDATOR_TESTS_OK`): the baseline W14 validator still prints
`DELTA_OK`; then each of these is rejected for its intended reason - zeroed
build revision (W14 only checks 40-hex shape), invented test ID (W14 only
checks prefixed IDs), core replaced by the first root commit (existence is not
correspondence), stale patch hash, inflated counts, dirty source edit, missing
case, wrong requirement mapping, cross-lane swap, duplicate receipt,
expected/actual mismatch, failed subprocess. The W14 migration reports
`EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN entries=3`: the delta is
structurally validated, but W14 has no per-case receipts, so execution stays
UNKNOWN and the wallet surface stays suite-level - never promoted to per-case
results.

Lead integration: C was run over lane B's actual receipts (2 requirements,
36 receipts, `EVIDENCE_OK`), then one receipt was independently altered and
rejected on the exact case ID (`x14-bend-b-alloc-empty`).

Limit: correspondence depends on the applicable source-hash manifest recorded
at intake; without receipts execution cannot be claimed.

## Lead joins (all on the same verified build)

| Check | Result |
|---|---|
| W13 historical failure replay (separate archive, series 0001-0004) | exit 1, exact `COUNTEREXAMPLE both writers acknowledged version 1, Q update lost` |
| W14 export `EXPORT_OK` | PASS: mutants 3x3, stale evidence rejected, `DELTA_OK` |
| Native S08/S13 replay | PASS: `RESULT ok`, C/JS final equal |
| W10 C/JS demo (no `--skip-c`) | PASS: `RESULT ok`, C/JS DSV1/RCV1 parity, live field NOT RUN |
| Full offline sibling npm scope on 0006 | PASS |
| Inventory validator (Windows) | exactly the 15 known errors, 0 warnings |
| `conformance/core-wave-15/replay --full-npm` | `W15_REPLAY_OK lanes=a,b,c retained=w13,w14,native,w10` |

No project-wide percentage is claimed. Results are separated: patched wallet
(0006 on a disposable archive), installed wallet (nothing installed), pure
transitions (Bend corpus), compiled consumers (JS/C lanes), and host
obligations (documented in the cohort delta).

## Law-change summary

No Bend production source, law or consumer input changed. No `LAWS.bend`
change and no `planning/LEGACY-LAW-SCOPE.md` row is required. Work product is
wallet host JS, retained patches, offline conformance runners and
requirement-level evidence.

## Disposition

`bsv-av1e.35` stays open: BRC-29 UTF-8 parity, remaining BRC-155 consumer
surfaces, power-loss durability, installed/live field validation and the
multi-device writer choices remain open and unclaimed.
