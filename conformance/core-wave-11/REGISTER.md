# Sweep 11 register - wallet integration of BRC-155 receipt decisions

Base: core `4e959c4` (clean), sibling wallet `0c2ba70` (clean, untouched).
Deliverable: a working offline wallet workflow in which the ordinary
`WalletReconciler.prune()` / `deepScan()` actions reach the generated
`@bendbsv/core/wallet` operations 63/64, Bend decides the transition, the
result is persisted atomically, survives a fresh process and rejects an
altered decision.

Sibling changes are delivered as a retained git-compatible patch
(`wallet-receive-bridge.patch`) applied to an isolated snapshot of the exact
sibling SHA. The two pre-existing test failures are corrected by the separate
`planning/brc-reviews/sweep11-wallet-fixtures.patch` (digest
`7edf12250f85ffaf48740c8683064e071a9da70e4f178c4c419350d2c044344c`).

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| I01 | Clean baseline and pinned paths | VERIFIED | Both SHAs clean; intake build at core `4e959c4` (manifest `41ce288e...`, `wallet.mjs` `3152eaf1...`) and final clean build at `1824326` (`wallet.mjs` `c2917716...`, native artifacts unchanged); W10 demo `RESULT ok`; unmodified sibling suites fail exactly at `test_reconciler.mjs:502` (`outpoint-not-spendable`) and `test_recoverable_flow.mjs:408` (`address-network-mismatch`) and pass with the fixture patch | none |
| I02 | Smallest production boundary | VERIFIED | `receivePrune` (63) and `receiveDeepResurrect` (64) on the existing scanner; RCV1 projection keeps index/active/seen only; metadata stays host-side; normal path stale-unfunded retires, counterexample stale-funded stays active | 61-62 not integrated: the wallet scanner has no stable delivery source ID/generation/cursor |
| I03 | Real wallet code | VERIFIED | `WalletReconciler._pruneReceipts` / `_deepScanReceipts` call the public `@bendbsv/core/wallet` API reached from `prune()`/`deepScan()` (the normal entrypoint used by `demo/receive.mjs`); host supplies scan hints, clock, SPV ports and CAS storage; no fallback after a Bend error | ops 57-60/65 still host-side elsewhere |
| I04 | State changes bound to persistence | VERIFIED | `_commitReceiveReceipts` reload-decide-persist-adopt with CAS retry; failed save, competing version, fresh-process `FileCasStore` reload, failed internalize, duplicate and unsee/re-discover all exercised; no premature seen mark, no lost credit, no double credit; projection edge cases `receive-projection-*` (reversed registry, malformed counter/clock) | multi-writer across two live instances remains a host contract |
| I05 | Dependency on Bend proven | VERIFIED | Test-only `receiveBridge` seam records op, count, non-secret input/result hashes; mutant flips one active byte of valid RCV1 and bypass/disabled variants each fail the same wallet assertion `i04-prune-retires-stale`; unmodified rerun passes | none |
| I06 | Recovery and spend offline | VERIFIED | `test_recoverable_flow.mjs` BRC-155 block: deposit -> persist -> restore -> late rediscovery -> duplicate -> verified local spend of the resurrected output; `BRC155_SPEND source=8c4464...659.0 amount=500 fee=23 change=277 changeIndex=0 balance=2277` | no live broadcast (out of scope) |
| I07 | Regression and limited expansion | PARTIAL | Full sibling `npm test` green on the final code; S08/S12/S13 JS normal+altered lanes green with exact mutant IDs (`s08-04-adopt-failed-save-keeps-live`, `s08-08-credit`, `s13-04-identity`); W10 demo C/JS parity green; targeted S08/S13 C callers fail at their first step with the same native artifacts as baseline | S08/S13 C callers pre-existing failure; no G/H lane; ops 61-62 and 65 not expanded |
| I08 | Reproducible handover | VERIFIED | `conformance/core-wave-11/REPORT.md`, `wallet-receive-bridge.patch`, `replay.sh`, retained machine-readable evidence | field observation is a separate user decision |

## Boundary summary

- **Bend decides**: whether a stale entry retires (`prune_state`), whether a
  pruned entry resurrects (`deep_resurrect`), and whether a stale funded entry
  blocks the candidate without a durable ingestion verdict.
- **Host supplies**: clock/staleness, untrusted UTXO scan hints, SPV
  internalize, the durable ingestion verdict, wallet-state and metadata
  persistence, and the CAS version.
- **Host does not decide**: prune/deep status flips. Internalize no longer
  flips a pruned entry to active; only the Bend result does.

## Capability levels (kept separate)

| Capability | Implemented in Bend | Compiled+exercised | Public C/JS | Used by a wallet | Live field |
|---|---|---|---|---|---|
| receive prune (63) | yes | W10 JS+C demo | `wallet.mjs`, `bendbsv_wallet_receive_prune` | yes (sibling `prune()`) | NOT RUN |
| receive deep-resurrect (64) | yes | W10 JS+C demo | `wallet.mjs`, `bendbsv_wallet_receive_deep_resurrect` | yes (sibling `deepScan()`) | NOT RUN |
| receive decide/finish (61-62) | yes | W10 JS+C demo | `wallet.mjs` | no | NOT RUN |
| receive recover (65) | yes | W10 JS+C demo | `wallet.mjs` | no (explicit recovery only) | NOT RUN |
| RCV1 JS codec | n/a (marshalling) | demo round-trip + sibling tests | `wallet.mjs` | yes | n/a |

## Law-change summary

No Bend production source changed in this sweep, so no law was added,
corrected, strengthened, moved or retired and no ledger row was required.
`scripts/check_capability_evidence.py` reports `EVIDENCE CHECK OK` (231 bound
capabilities, 1694 refs).

## Review dispositions (worker C, read-only mapping review)

| Finding | Disposition |
|---|---|
| F1 flag lists positional over registry order while RCV1 is sorted | FIXED: flags are built over the same sorted projection; regression case `receive-projection-positional-flags-reversed-registry` |
| F2 one ingestion token for the whole prune batch | ACCEPTED: this is the pure `prune_state` contract; `null` skipped hints now map to a non-durable verdict |
| F3 staleness rule duplicated host-side | PARTIAL: malformed clock metadata is now rejected as `invalid-format`; `is_stale` remains host policy because no bridge op exposes it |
| F4 deep scan re-internalizes seen outpoints | FIXED: tracked+seen outpoints are skipped while keeping the durable verdict truthful |
| F5 host status flips in unsee/reset | RECORDED: pre-existing BRC-155 unsee path, outside the assigned prune/deep boundary |
| F6 recover projection counter domain | RECORDED: op 65 stays an explicit recovery operation, not ordinary startup |
| F7 nextReceiveIndex not validated before BigInt | FIXED: explicit `invalid-format`; regression cases `projection-fractional-counter` and `projection-missing-created-at` |
| F8 ops 57-60/61-62/65 exported but unused by the runtime | RECORDED: only 63/64 are in this sweep's scope |
| F9 seen encoding | RECORDED: byte equality only; over-long marks fail closed |


