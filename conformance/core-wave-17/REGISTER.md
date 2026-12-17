# Sweep 17 register

> Core HEAD `2fe274e` (checked descendant of `5cd9093`), clean at intake;
> local evidence commit `f2d14b1`. Sibling wallet `0c2ba70` (clean,
> untouched). Pin `ReferenceRepos/BRCs/wallet/0155.md` sha256
> `ca71bc3b...4fc`, equal to `planning/brc-coverage.json` and the review
> inventory. Consumer artifacts rebuilt from `f2d14b1`: 23/23 hashes
> byte-identical to verified build `1824326`.

## A - independently identify the addresses scanned

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W17-A1 | W16 blind spot reproduced unchanged | VERIFIED | `A/repro_blind_spot.sh`: baseline and `'wrong-address'` mutants both exit 0 with `W16_B_GAP_WALLET_OK` (`run/A-repro-3`) | Retained as the historical failure |
| W17-A2 | Oracle keyed by the actual lookup input | VERIFIED | `A/w17_a_address_oracle.mjs`: fixed unique vectors re-derived independently; indexer never reads progress/call count/value | - |
| W17-A3 | Ordered lookups, role, index, unique destinations | VERIFIED | Expected receive `0..8` then change `0..2`; every address unique | - |
| W17-A4 | Progress validated separately | VERIFIED | Progress immediately before every lookup, address/role/index cross-checked; throwing callback does not abort | - |
| W17-A5 | Exact mutant failures | VERIFIED | constant destination, index swap, receive/change confusion, progress-after-lookup, progress-wrong-address (`A/w17_a_check.py`, `run/replay-4/A`) | - |
| W17-A6 | Proof-backed deposit credited once | VERIFIED | Real mined deposit at receive 2: one output, 7000 sats, seen mark, restart, no double credit, next allocation 3 | - |
| W17-A7 | Hint without proof / unrelated output / duplicate | VERIFIED | No-proof hint skipped; unrelated mined output isolated (`brc29-mismatch`) without abort; duplicate row credited once. Before-state aborted, retained | - |

## B - pinned semantics through pure Bend and exports

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W17-B1 | Clause mismatch adjudicated | VERIFIED | `B/SEMANTICS.md`: line 71 distinguishes full range (counter) from funded-only (absent); W16 contiguous fixture was a local extension; frontier is policy | - |
| W17-B2 | Four concepts separated | VERIFIED | Scan history / derivation bookkeeping / allocation frontier / recovered discovery entries documented | - |
| W17-B3 | Missing deterministic logic in pure Bend | VERIFIED | `recover_gap`, `recover_gap_scan` in `pkgs/protocols/receive_discovery.bend`; `bend --check-only` passes | No new quantified law (same as `gap_scan`/`recover_full`); compiled corpus is the evidence |
| W17-B4 | Library export | VERIFIED | `library.bend` exports both decisions; `bend library.bend --check-only` passes; graph 101 modules OK | - |
| W17-B5 | Distinguishing corpus | VERIFIED | `B/recovery-corpus.json`: absent vs explicit zero, sparse `0/2/5` gap 3, stop before hit 9, explicit 6, none funded, forced/refused, frontier reuse, duplicate/reordered, next index, sparse roundtrip, late discover | - |
| W17-B6 | Per-surface execution with fixed denominator | VERIFIED | `B/w17_b_check.py` on `run/replay-4/b-receipts.jsonl`: Bend 12, JS 6, C 5 = 23; cohort guards; sensitivity controls | Gap decision has no C/JS op (op 65 is full-range only) |

## C - wallet adoption and interrupted restore

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W17-C1 | Sparse funded identities + monotonic frontier | VERIFIED | Patch `C/patches/0001-w17-c-...patch` (sha256 `df505c3d...`); `gap-sparse-entries-preserved`, `gap-restart`, `gap-discover-scans-recovered-entries` pass after, fail before | Frontier is documented policy |
| W17-C2 | Per-hint isolation and duplicate handling | VERIFIED | Unrelated output no longer aborts; duplicate credited once | Caller-owned `onError` telemetry |
| W17-C3 | Credit entry/seen mark not discarded | VERIFIED | `proof-seen-only-on-credited-entry`; old code overwrote seen with the contiguous projection | - |
| W17-C4 | Interrupted restore without metadata | VERIFIED | No partial entries, version unchanged, no derivation records; retry yields `[0,2]`/frontier 3 | - |
| W17-C5 | Interrupted restore with existing metadata | VERIFIED | Forced rebuild failure leaves entries and frontier unchanged | - |
| W17-C6 | Interrupted restore with a durable credit | VERIFIED | Credit 7000 and seen mark survive; retry credits nothing twice | Two-write credit/adoption boundary remains a known store limitation |
| W17-C7 | Allocation during forced rebuild preserved | VERIFIED | Allocation at index 6 during the scan survives; frontier 7; unique indices; version advances | - |
| W17-C8 | W15 single-save and W14 exclusion retained | VERIFIED | Full offline sibling npm scope on the W17 archive: all six suite markers |

## Lead joins

| ID | Outcome | Status | Evidence |
|---|---|---|---|
| W17-L1 | One bounded replay | VERIFIED | `W17_REPLAY_OK lanes=a,b,legacy oracle=address-keyed recovery=sparse controls=exact tracked=clean` (`run/replay-4`) |
| W17-L2 | W16 strict controls | VERIFIED | `INTEGRATION_C_OK actual=strict-exact altered=rejected-exact denominator=fixed` (10 negative controls) |
| W17-L3 | Prior validator tests | VERIFIED | `VALIDATOR_TESTS_OK 15` against the retained `1824326` manifest |
| W17-L4 | W15 C/JS export lane | VERIFIED | `W15_B_EXPORT_OK` |
| W17-L5 | Native S08/S13 | VERIFIED | `RESULT ok`, C/JS equal on the rebuilt artifacts |
| W17-L6 | Full offline sibling npm scope | VERIFIED | `WALLET_KIT_JS_OK`, `HEADER_STORE_OK`, `RECONCILER_OK`, `PEER_ADAPTERS_OK`, `RECOVERABLE_FLOW_OK`, `BRC100_OUTPUTS_OK` (`run/wallet-npm-2`) |
| W17-L7 | Proof groups for changed module namespaces | VERIFIED | `PREFLIGHT PASSED` for `bsv_plan_cat_receive_discovery_` (3 groups) and `bsv_av1e_brc155_` (1 group) |
| W17-L8 | Windows inventory validator | VERIFIED | 15 baseline errors, 0 warnings (unchanged) |

## Prompt B audit

| ID | Outcome | Status | Evidence |
|---|---|---|---|
| W17-PB1 | Wrong lookup cannot pass | VERIFIED | W16 mock blind spot reproduced; W17 oracle fails the exact IDs for constant destination, index swap and role confusion |
| W17-PB2 | Sparse vs explicit state directly compared | VERIFIED | B corpus: absent `[0,2,5]` vs explicit 6 `[0..5]`; allocation and roundtrip on sparse state; restart asserted |
| W17-PB3 | Second role failure and force/allocation race | VERIFIED | A scenarios 3/4 with version checks |
| W17-PB4 | Missing case / wrong expectation rejected before selection | VERIFIED | B cohort guards (missing/extra) and mutated-expectation controls; A exact-ID comparison |
| W17-PB5 | Claims match surfaces | VERIFIED | No suite marker equated with case evidence; op 65 gap stated; no law claimed |
| W17-PB6 | Bad bridge reply cannot be ignored | VERIFIED | Trailing-byte and truncated RCV1 rejected by the JS codec/op 59 and the C caller (`run/replay-4/b-receipts.jsonl`) |
| W17-PB7 | Version tables at each boundary | VERIFIED | `0->0` fresh interrupted, `2->2` existing interrupted, `0->1` credit commit only, `6->8` race with allocated index 6 preserved and frontier 7 |
| W17-PB8 | No score increase or denominator shrink | VERIFIED | W16 strict controls: 10/10 rejected with `denominator_unchanged=True` (`run/w16-strict-1/strict.log`) |

Audit repairs made in the wallet patch: legacy change entries without
`seen` are normalized instead of dereferenced; a credited outpoint now
creates or updates its entry and seen mark instead of being dropped by the
later projection.

## First unmet criteria

- Gap recovery has no C/JS consumer operation (library only); a new op and
  rebuild are required.
- The gap frontier is policy, not pin text.
- Power loss, cross-device stores, multiple live writers, installed-wallet and
  live field evidence remain unestablished.
