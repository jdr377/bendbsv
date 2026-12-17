# Sweep 15 register

> Core HEAD `c41f4c8c11f8a56f07a348d22db57e037be9742e` (descendant of
> `ae16363`, clean), sibling wallet `0c2ba70` (clean, untouched), verified
> build `1824326` (manifest `41ce288e...47cf`, wallet.mjs `c2917716...c4`).
> Pinned `ReferenceRepos/BRCs/wallet/0155.md` sha256 `ca71bc3b...4fc`, equal
> to `planning/brc-coverage.json`.

## A - single-save receive publication (patch 0006)

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W15-A1 | W12 `2->3->4->4` trace reproduced on W14 | VERIFIED | Pre-0006 archive: v2 -> v3 (credit+seen durable, pruned) -> v4 (active) -> v4; preserved historical test `A/historical/` | Intermediate version publishing discovery state on failure is exactly the defect; not a MUST on transaction count |
| W15-A2 | Single CAS publishes credit+adoption | VERIFIED | `adoptReceipt` runs the deep decision on the private candidate inside `internalizeDeposit`; trace `[2,3]`; patch sha256 `90f2fdbd...59df` clean-applies and replays byte-identical | Power loss NOT RUN |
| W15-A3 | Failure schedules on 0006 | VERIFIED | gated reader, exit before publication, redelivery with original hint, rejected CAS save + retry, second-address isolation, concurrent allocation + retry, no-hint recovery, duplicate delivery, premature-publication mutant | Alias (by-reference adapter) not exercised in this suite |
| W15-A4 | W14 exclusion and killed-owner controls retained | VERIFIED | `STORE_WRITER_EXCLUSION_OK`, `STORE_WRITER_OK` on the 0006 tree; nine W14 suites and full npm scope pass | Cross-device/network FS unsupported |

## B - allocation (R007) and recovery (R013), ops 59/65

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W15-B1 | Dispatch and subdomains verified before cases | VERIFIED | `wallet_eval` RSV+59/65; JS `receiveAllocate`/`receiveRecover`; C `bendbsv_wallet_receive_allocate/_recover`; exact field layouts | - |
| W15-B2 | Hand-derived corpus on three lanes | VERIFIED | 14 cases: Bend 12/12 applicable, JS 14/14, C 14/14 on build `1824326`; `W15_B_EXPORT_OK` | Malformed RCV1 absent on pure lane; gap-scan host loop not exercised |
| W15-B3 | One-field mutants per op per lane | VERIFIED | alloc -> rejected exactly `b-alloc-existing`; recover -> exactly `b-recover-forced`, in Bend, JS and C | - |
| W15-B4 | Historical control | VERIFIED | W14 JS export lane reruns `EXPORT_JS tested=15 failures=0` | - |

## C - evidence integrity

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W15-C1 | Reusable validator | VERIFIED | `C/validate_evidence.py`: manifest revision, source hashes at tested rev, pin, input hashes, test-ID justification, receipts, recomputed counts | Correspondence needs the source-hash manifest |
| W15-C2 | Coordinator substitutions rejected | VERIFIED | zeroed build rev, invented test ID, first-root core each rejected for the intended reason (`VALIDATOR_TESTS_OK 15`) | - |
| W15-C3 | W14 migration | VERIFIED (structure) | `EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN entries=3`; wallet suite-level kept visible | W14 has no per-case receipts, execution UNKNOWN |
| W15-C4 | Actual outputs and one altered receipt | VERIFIED | 36 lane B receipts validated; altered `x14-bend-b-alloc-empty` rejected exactly (`INTEGRATION_C_OK`) | - |

## Lead joins

| ID | Outcome | Status | Evidence |
|---|---|---|---|
| W15-L1 | W13 historical failure replayed separately | VERIFIED | exit 1, exact COUNTEREXAMPLE line |
| W15-L2 | W14 export on the same build | VERIFIED | `EXPORT_OK` mutants 3x3 stale rejected |
| W15-L3 | Native S08/S13 and W10 C/JS demo | VERIFIED | `RESULT ok` both; live field NOT RUN |
| W15-L4 | Full offline sibling npm scope on 0006 | VERIFIED | exit 0 |
| W15-L5 | Inventory validator baseline | VERIFIED | 15 known errors, 0 warnings |
| W15-L6 | One-command wave replay | VERIFIED | `W15_REPLAY_OK lanes=a,b,c retained=w13,w14,native,w10` |

## First unmet criteria

- A: power-loss durability of the single write is not exercised (only
  controlled process death and injected save failures are).
- B: counter-less gap-scan recovery is a host scan loop, not a pure
  transition; no Bend surface exposes `nextAddress` including derivation.
- C: W14 execution remains UNKNOWN (no per-case receipts exist for W14).
