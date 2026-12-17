# Sweep 16 register

> Core HEAD `88de8239c3b3e8047c8535448997ac2105b8633f` (descendant of
> `8fdd612`), sibling wallet `0c2ba70` (clean, untouched), verified build
> `1824326` (manifest and `build.json` agree). Pin
> `ReferenceRepos/BRCs/wallet/0155.md` sha256 `ca71bc3b...4fc`, equal to
> `planning/brc-coverage.json`.

## A - evidence collection cannot report false success

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W16-A1 | Failing baseline retained exactly | VERIFIED | Historical `integration_c_check_8fdd612.py` on disposable B receipts with `next_index=999` before selection: `EVIDENCE_OK entries=2 receipts=35` and exit 0 (`A/baseline-false-success.txt` also in `run/replay-4/`) | Historical script is retained read-only; it is not the active path |
| W16-A2 | Fixed cohort derived before results | VERIFIED | Corpus + explicit `lanes`: 14 cases, Bend 12, JS 14, C 14 = 40; malformed errors specified per surface | Derivation lives in the adapter code |
| W16-A3 | Strict validator: exact set, no shrinking denominator | VERIFIED | `--strict`: missing/unexpected/duplicate/typed mismatch/stale revision/bad bind all fail; counts printed on errors; unknown != inapplicable | Correspondence needs the source-hash manifest |
| W16-A4 | Integration passes manifest explicitly, exact verdict | VERIFIED | `--manifest` required; `.scratch` default removed; exact-line verdict parsing | - |
| W16-A5 | Ten negative controls + positive | VERIFIED | Pre/post selection, first/last/all removed, requirement absent, typed error, swapped surface, wrong manifest, copied prior run; all exit 1 with exact reason and `COUNTS expected=40` | - |
| W16-A6 | Prior 15 validator tests retained | VERIFIED | `VALIDATOR_TESTS_OK 15` with explicit manifest | Test driver now requires the manifest input |

## B - BRC-155 R013 recovery

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W16-B1 | Current implementation mapped before writing tests | VERIFIED | Pure `recover_full`/`gap_scan`/`allocate_next`/`discover`; library 398-406; op 65 bridge; wallet `recoverFromChain` | - |
| W16-B2 | Counter supplied, zero, absent, invalid, nonempty | VERIFIED | 18-case corpus: Bend 17, JS 8, C 8 (`W16_B_RECOVERY_OK`) | Counter absence is the separate host gap-scan path |
| W16-B3 | Gap scan: misses, reset, exact stop, only funded | VERIFIED | Pure fixtures for separated funded indices, reset, stop at gapLimit, exclusion, gapLimit 1, all funded, empty | - |
| W16-B4 | Full-range keeps empty entries | VERIFIED | `0..N-1` all active on Bend/JS/C | - |
| W16-B5 | Next allocation, discover, duplicate, force/refusal | VERIFIED | Composed pure cases plus force/refusal on three lanes | - |
| W16-B6 | Actual wallet gap loop and progress | VERIFIED | `W16_B_GAP_WALLET_OK`: funded 0,2,5 scanned through misses 0..8, reset, exact stop, no credit without proof, full range persisted, throwing `onProgress` does not abort, exact counter scan, force, next allocation | - |
| W16-B7 | Forced recovery rebuilds from scratch | VERIFIED (disposable patch) | Before-state fails `wallet-recover-force-range`; patch `c477eab6...dc86` applied to the archive; same test green; mutant rejected; nine wallet suites pass | Not installed in the sibling/installed wallet |

## C - challenge the 0006 candidate

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W16-C1 | Crash before publication sequence retained | VERIFIED | W15-A suite on the unchanged 0001-0006 archive: `SINGLE_SAVE_OK cases=10`, `versions=[2,3] status=[pruned,active]` | Controlled process death only, not power loss |
| W16-C2 | Same-path stale writer refused | VERIFIED | `CAS conflict`, first committed update survives | - |
| W16-C3 | Symlink/hardlink names diverge after rename | VERIFIED | Recorded inode/device effects; both names reach the same version with different content | Deployment assumes one canonical path |
| W16-C4 | Snapshot and supplied-state mutation vs filesystem aliasing | VERIFIED | Returned snapshot mutation and post-commit mutation of the supplied state array/metadata do not reach the durable document; filesystem reads only committed bytes | - |
| W16-C5 | Mixed writer generation | VERIFIED (store layer) | A legacy rename at version+1 is caught by the CAS backstop | No real old binary exercised |
| W16-C6 | Mutant negative control | VERIFIED | CAS version check bypassed in the disposable archive: test fails on `same-path-stale-write-refused` | - |

## Lead joins

| ID | Outcome | Status | Evidence |
|---|---|---|---|
| W16-L1 | One bounded replay | VERIFIED | `W16_REPLAY_OK lanes=a,b,c wallet=0006 baseline=retained integration=strict tracked=clean` (`run/replay-4`, final frozen snapshot, exit 0, zero swap) |
| W16-L2 | Affected wallet suites | VERIFIED | `W16_A_WALLET_OK ... suites=9` |
| W16-L3 | W15 C/JS export lane | VERIFIED | `W15_B_EXPORT_OK` |
| W16-L4 | Native S08/S13 | VERIFIED | `RESULT ok`, C/JS equal |
| W16-L5 | Inventory validator (Windows) | VERIFIED | 15 known baseline errors, 0 warnings |

## Self-audit (Prompt B) - supersedes earlier overclaims

| ID | Outcome | Status | Evidence |
|---|---|---|---|
| W16-PB1 | Fresh disposable clone reproduces the submission | VERIFIED | `git clone` of `c6cb0a8`, 0 modified files; strict integration + all controls pass with the external pinned ReferenceRepos input; without it `pin-hash-file` fails correctly |
| W16-PB2 | File-based pre-selection injection rejected | VERIFIED | Disposable receipts with `next_index=999`: exit 1, `receipt-actual-x14-bend-b-alloc-existing`, `COUNTS expected=40` |
| W16-PB3 | W15 replay remains runnable | VERIFIED (follow-up commit) | W15 replay passes the explicit manifest to the test driver and integration |
| W16-PB4 | Reproducer no longer overwrites tracked baseline by default | VERIFIED (follow-up commit) | `--out` is required to retain; replay writes into the run directory |
| W16-PB5 | Tracked-evidence check corrected | VERIFIED (follow-up commit) | `--untracked-files=no`; `run/replay-2` keeps the pre-fix FAIL, `run/replay-4` the final PASS |
| W16-PB6 | "Progress is host-only" overclaim corrected | VERIFIED | Wallet gap loop and throwing `onProgress` asserted; found the forced-recovery divergence |
| W16-PB7 | Forced-recovery defect repaired in a disposable patch | VERIFIED | Before fails, patch applies, after passes unchanged, mutant rejected, nine suites green |

## First unmet criteria

- A: source-hash correspondence depends on the intake manifest.
- B: the force-rebuild repair is a disposable archive patch, not an installed
  wallet change; counter absence has no single ABI call (op 65 always needs
  the exact counter and absence is the host gap-scan path).
- C: power loss, cross-device/network stores and multiple live writers remain
  unestablished.
