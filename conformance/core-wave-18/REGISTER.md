# Sweep 18 register

> Core intake HEAD `f933d8b` (clean). HEAD advanced externally to `bfda3f5`
> (README-only commit) during the sweep; the W18 implementation commit is
> `ea48767`. Sibling wallet `0c2ba70` (clean, untouched; every wallet run is a
> disposable archive). Pin `ReferenceRepos/BRCs/wallet/0155.md` sha256
> `ca71bc3b...4fc`, equal to `planning/brc-coverage.json` and the review
> inventory. Final consumer build revision `ea48767`, 23 artifacts.

## A - completion semantics before export

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W18-A1 | 6/8/9 prefix defect reproduced on compiled `bbfb6a9` | VERIFIED | All three cuts returned `recovered`, hits `0,2,5`; only length 9 reached the stop rule (`run/artifact-a-1/before-prefixes.jsonl`, reproduced by `A/w18_a_baseline.py`) | Retained as the historical baseline |
| W18-A2 | Partial collection separated from the final decision | VERIFIED | `GapObservation`/`GapProgress`/`GapDecision`, `gap_begin`/`gap_step`/`gap_fold`/`gap_decide` in `pkgs/protocols/receive_discovery.bend` | - |
| W18-A3 | Incomplete progress distinguishable from completion and refusal | VERIFIED | `GapIncomplete{progress}` vs `GapRecovered{state}` vs `GapRefused{}`; corpus cases `decide-incomplete-prefix-8`, `decide-recovered-prefix-9`, `decide-refused-nonempty` | - |
| W18-A4 | No prefix rescan; host knows when to stop | VERIFIED | `gap_step` is one observation; the returned progress resumes at `next`; `w18-b-resume-8-then-9` drives the real op across two calls | - |
| W18-A5 | Transport failure is never a confirmed empty address | VERIFIED | `GapUnavailable` leaves cursor and miss run unchanged (law `gap_unavailable_preserves`, case `unavailable-keeps-cursor`) | Host owns retry bound and cancellation |
| W18-A6 | Rule implemented once, v2 signatures preserved | VERIFIED | `gap_scan` and `recover_gap_scan` delegate to the state machine; `gap_decide` delegates to `recover_gap`; no existing library signature changed | `recover_gap_scan` is stricter (no partial publish): recorded semantic correction |
| W18-A7 | Ten transition laws proved | VERIFIED | `LAWS.bend`/`PROOF.bend` `bsv_plan_cat_receive_discovery_gap_*`; `PREFLIGHT PASSED (3 groups)` (`run/proof-1/preflight3.log`) | General exact-stop law over arbitrary misses remains unproved (closed boundary + corpus cover it) |
| W18-A8 | Distinguishing corpus with fixed expectations | VERIFIED | `A/w18_a_corpus.json` 18 cases, `A/w18_a_check.py`: 18/18, cohort 18, mutated expectation rejected | - |

## B - public C/JS, independent callers

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W18-B1 | Free opcode allocated without moving op 65 | VERIFIED | Op 69 `OP_WALLET_RECEIVE_GAP`; 66-68 stay reserved; `check_opcode_registry.py` pass + self-test | - |
| W18-B2 | Wire contract specified (domain, bounds, framing, errors, ownership) | VERIFIED | GAP1 fixed layout + reply `[0]`+progress, `[1]`+RCV1, `[2]` refused; comments in `wallet_bridge.bend`, `bendbsv.h`, `wallet.d.ts` | - |
| W18-B3 | Malformed, oversized and trailing inputs rejected before folding | VERIFIED | Exact-end GAP1/RCV1/observation decoders; cases `truncated-progress`, `trailing-progress`, `bad-observation` rejected on JS and C | - |
| W18-B4 | Fresh artifacts, not the W17 baseline | VERIFIED | `run/build-1/manifest.json` revision `ea48767`, 23 artifacts; `wallet_core.mjs` `d760e29d...`, wallet worker `ae5a4d3e...`, `libbendbsv.a` `5136eb76...` | - |
| W18-B5 | Shared expected results through Bend, C and JS | VERIFIED | `B/w18_b_check.py`: 51/51 steps, cohort guards, one mutated expectation per lane; includes prefixes 6/8/9, resume, reset, exact stop, sparse RCV1, explicit full range, next allocation | - |
| W18-B6 | C/JS operation calls Bend and returns its actual state | VERIFIED | Recovered RCV1 decoded by the independent C/Python driver equals the hand-derived sparse state; JS decodes the same bytes | - |

## C - wallet consumes the result

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W18-C1 | Host stop/selection replaced by the exported decision | VERIFIED | Patch `0001-w18-c-wallet-consumes-gap-decision.patch` sha256 `9e337e24...8f`; `scanIndexedRole` calls `wallet.receiveGap` and uses its recovered identities | - |
| W18-C2 | Bridge dependence proved | VERIFIED | Altered decision changes adopted entries; disabled/malformed/lying decisions refuse; W17-only stage fails exactly the four bridge checks (`run/c-check-1/before-bridge-only.log`) | - |
| W18-C3 | Failed lookup retried, never empty | VERIFIED | `gap-lookup-error-retried-not-empty` (3 attempts at index 0, then recovery); `gap-permanent-lookup-error-bounded` (bounded, no commit) | - |
| W18-C4 | Bad indexer cannot scan forever; spent-only rows are activity | VERIFIED | `gap-endless-activity-capped` (20 addresses), `gap-spent-only-rows-are-activity-not-credit` (10 addresses, no credit) | Wider reading documented in `W17 B/SEMANTICS.md` |
| W18-C5 | Failed store cannot look successful | VERIFIED | `gap-failing-store-does-not-publish`: registry version unchanged, retry recovers exactly once | - |
| W18-C6 | Exhausted source cannot publish the 8-prefix | VERIFIED | `gap-source-exhausted-at-8-does-not-publish`: index 8 retried, no registry entries | - |
| W18-C7 | W17 controls retained | VERIFIED | Unchanged W17 oracle: `W17_A_ORACLE_OK mode=all` (destination controls, no-callback deposit, forced allocation race, restart, absent vs explicit 6, duplicate credit) | - |
| W18-C8 | Absent vs explicit 6 and next allocation | VERIFIED | `gap-absent-vs-explicit-six`: sparse `[0,2,5]` vs contiguous `[0..5]`, allocation 6 | - |
| W18-C9 | Audit repair: frontier stays the documented policy | VERIFIED | Mutant `frontier-from-decision-window` fails exactly `gap-absent-vs-explicit-six`, `gap-real-bridge-recovers-sparse`; pristine rerun green (`run/replay-4/C`) | Decision frontier is validation input only |
| W18-C10 | Audit repair: failed lookup on the counter path aborts | VERIFIED | Mutant `transport-swallowed-on-counter-path` fails exactly `restore-credit-interrupted-rejects`, `restore-existing-interrupted-rejects`, `restore-existing-interrupted-unchanged`; pristine W17 oracle green | - |

## Lead joins

| ID | Outcome | Status | Evidence |
|---|---|---|---|
| W18-L1 | One bounded replay | VERIFIED | `W18_REPLAY_OK completion=explicit op69=bend-c-js wallet=adopting bounds=enforced w16=strict w17=baseline-bbfb6a9 tracked=clean` (`run/replay-4`, the final reviewed replay; `replay-3` is the same marker before the repair controls) |
| W18-L2 | Fresh artifacts only | VERIFIED | `PASS artifacts-match-manifest stale=[]`; 23/23 hashes equal the manifest |
| W18-L3 | Strict W16 controls | VERIFIED | `INTEGRATION_C_OK actual=strict-exact altered=rejected-exact denominator=fixed` against the retained W14 delta build `1824326` |
| W18-L4 | W15 validator and export regressions | VERIFIED | `VALIDATOR_TESTS_OK 15`; `W15_B_EXPORT_OK` |
| W18-L5 | Proof groups for changed namespace | VERIFIED | `PREFLIGHT PASSED (3 groups)` for `bsv_plan_cat_receive_discovery_` |
| L6 | Library graph | VERIFIED | `library.bend transitive closure: 101 modules ... OK` (`run/library-1/checks.log`) |
| L7 | Capability evidence | VERIFIED | `EVIDENCE CHECK OK` (231 capabilities, 1694 refs) |
| L8 | Opcode registry inventory drift | VERIFIED | `PASS opcode-registry implemented=[...,69] reserved-not-advertised=[31,66,67,68]`; counts pinned at 150 symbols / 182 declarations |
| L9 | Historical W17 baseline on its own revision | VERIFIED | `W17_BASELINE_OK revision=bbfb6a9 prefixes=3 indistinguishable=3` |
| W18-L10 | Clean-archive replay | VERIFIED | Full local clone of `ca733b3` with the pinned `ReferenceRepos` input and hash-verified build: `W18_REPLAY_OK ... tracked=clean` (`run/replay-audit`) |

## First unmet criteria

- The general exact-stop law over an arbitrary miss count is unproved (needs an
  arithmetic rewrite the proof format cannot express); a closed boundary law
  and the compiled corpus cover the 6/8/9 case.
- Power loss, cross-device/network stores, multiple live writers,
  installed-wallet and live field validation remain unestablished (unchanged
  from W17).
- Kernel verdict: NOT RUN in this sweep.
