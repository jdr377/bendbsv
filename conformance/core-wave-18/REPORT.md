# Sweep 18 report - explicit gap completion through Bend, C, JS and the wallet

Status: **offline integration demonstrated**. Installed-wallet, live-wallet
and power-loss verdicts: **NOT RUN**. Sibling checkout `0c2ba70`:
**untouched** (read-only; every wallet run is a disposable archive).

## Intake

- Core intake HEAD `f933d8b063ec2006a2a674586da59c576ea3220e`, a checked
  descendant of `bbfb6a9`, clean. HEAD advanced externally to
  `bfda3f512d187e29147b384cba762ae0daf9bf29` (README-only commit) during the
  sweep; the W18 implementation commit is
  `ea4876766c1b0643ea1a2bbc5985c447c3fb62d6`. Both HEADs are recorded; no
  unrelated path was touched by this sweep.
- Sibling wallet `E:\bendbsv-wallet` HEAD
  `0c2ba702319e7bc243fb93a7f182d04ce8af745b`, clean, never edited.
- Pin `ReferenceRepos/BRCs/wallet/0155.md` sha256
  `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`
  equals the `planning/brc-coverage.json` entry for BRC 155 (verified by file
  hash and by walking the coverage JSON). The pinned text, the formalization
  review (`R001-R023`) and the sibling BRC repository guidelines were read;
  the reference repository was not modified.
- Probe in WSL from `/mnt/e/bendbsv`
  (`bash scripts/agent_job.sh probe -- bash -c '... bend guide && bend base'`,
  `run/probe-1/probe.log`): node `v22.23.5`, cc `/usr/bin/cc`, guide and base
  printed, exit 0. Rule applied (AGENTS.md section 8): run Bend from a
  Linux/WSL2 shell with the pinned toolchain on `PATH`, and keep evidence
  outside `.scratch/` (section 4).

## A - completion is a property of the scan, not of the hit list

### Reproduced before-state

On compiled `bbfb6a9`, the first W17 `gap_recover` row (frontier 6,
gap_limit 3, funded cut to lengths 6, 8 and 9) returns `recovered` with hits
`0,2,5` for all three cuts. Only the nine-observation cut reaches three
consecutive misses. The W17 corpus therefore could not distinguish "stopped by
the pin's rule" from "observations ran out", and the forced-nonempty success
row also ends on a hit. The unmodified W17 runner produced
`run/artifact-a-1/before-prefixes.jsonl`; `A/w18_a_baseline.py` reproduces it
from a disposable `bbfb6a9` archive and is part of the replay.

### New pure model (`pkgs/protocols/receive_discovery.bend`)

- `GapObservation`: `GapEmpty` (scan succeeded, no rows - confirmed empty),
  `GapActivity` (scan succeeded with rows - an untrusted hint),
  `GapUnavailable` (scan failed - unknown, never empty).
- `GapProgress`: `GapScanning{next, misses, hits, gap_limit}` or the terminal
  `GapStopped{stop, hits}`.
- `gap_begin`, `gap_step` (one address), `gap_fold` (bounded chunk),
  `gap_next`/`gap_hits`/`gap_misses`/`gap_done`, and the final
  `gap_decide -> GapDecision` (`GapIncomplete{progress}` / `GapRecovered` /
  `GapRefused`).
- `gap_scan` and `recover_gap_scan` are now compositions of that one state
  machine, not parallel rules. `gap_decide` finalizes through the existing
  `recover_gap`, which keeps the ascending/unique, frontier and nonempty
  admission rules in one place.
- A hit resets the miss run; a confirmed empty increments it and stops exactly
  at `gapLimit`; an unavailable scan changes nothing. Once stopped, every
  later observation is ignored, so a hit beyond the gap is never collected.
- Existing `library.bend` signatures are unchanged; `recover_gap_scan` is
  deliberately stricter (an incomplete prefix now returns `None` instead of a
  recovered state). The richer distinction is exported through
  `receive_discovery_gap_{begin,step,fold,next,hits,done,decide}`.

Ten BRC-155 laws were added (`bsv_plan_cat_receive_discovery_gap_*`): hit
resets the run, unavailable preserves the state, terminal state ignores one
observation and a whole suffix, the exact stop boundary, incomplete progress
cannot finalize, a stopped collection delegates to the single admission rule,
zero-limit input, and the compiled 8-observation (incomplete) vs 9-observation
(stopped) prefixes. Proof groups: `PREFLIGHT PASSED (3 groups)`.

## B - public op 69 through Bend, C and JS

Opcode 69 (`OP_WALLET_RECEIVE_GAP`) is the next free number; 66-68 stay
reserved (PayIdent, CHIRP URI, Wallet Document) and op 65 keeps its full-range
semantics unchanged. The op is wired through `wallet_bridge.bend`,
`protocol.h`, `host.c`, `bendbsv.h`, `wallet.mjs`, `wallet.d.ts`,
`wallet_worker.c`, `capabilities.json` and the opcode registry.

Wire contract (documented at each surface):

- Progress `GAP1` = magic | tag (0 scanning, 1 stopped) | u64 cursor |
  u16 misses | u16 gap_limit | u16 n_hits | u64 hits. An empty progress starts
  from `gap_begin(gap_limit)`; otherwise the embedded limit wins. A scanning
  blob must keep `misses < gap_limit`; counts are u16 so a hostile blob cannot
  force an unbounded `Nat -> U32` conversion.
- Observations = one byte per address (0 empty, 1 activity, 2 unavailable).
- Inputs: RCV1 state, force 0/1, GAP1 progress, u32 gap limit,
  observations, u64 frontier. Reply payload: `[0]` + progress, `[1]` + RCV1,
  `[2]` refused. Malformed, truncated or trailing input is bridge status 1.

The fresh build (`run/build-1/manifest.json`, revision `ea48767`, 23
artifacts) was used. `B/w18_b_check.py` runs the shared corpus through
compiled Bend, public JS (`wallet.mjs`, which imports the compiled
`wallet_core.mjs` directly) and an independent C caller (`host.c` entrypoints in
`libbendbsv.a`, spawning the wallet worker at an absolute path): 51/51 steps,
fixed denominator, cohort guards and one mutated expectation rejected on each
lane. Covered: prefixes 6/8/9, resume across two
calls, hit reset, exact stop, sparse RCV1 input, forced nonempty, nonempty
refusal, frontier refusal, zero limit, unavailable-not-empty, truncated and
trailing GAP1, bad observation byte, explicit 6 full range, explicit zero and
next allocation. The recovered RCV1 returned by C and JS is decoded by the
driver and equals the hand-derived sparse state.

## C - the wallet consumes the decision

One ordered patch on the W16/W17 series:
`C/patches/0001-w18-c-wallet-consumes-gap-decision.patch`
(sha256 `9e337e24ae31002186843006bcbed13a4bcbea71463a282eb70e86539e20568f`).

- `scanIndexedRole` keeps a GAP1 progress blob and calls the real
  `wallet.receiveGap` after every address. It continues only on
  `incomplete`, adopts only the `recovered` identities and throws on
  `refused`. The prefix is never rescanned.
- `scanAndAbsorb` now returns an observation: empty (successful lookup, no
  rows), activity (successful lookup with rows - even spent-only, tracked or
  unusable), unavailable (lookup or spend check failed). Rows never credit by
  themselves. Proof/ownership failures are isolated with `onError`; store,
  persistence, permission and unknown errors are rethrown.
- Bounds: `maxGapScanAddresses` (default 10000) and `maxGapScanRetries`
  (default 3). A permanently failing or endlessly active source rejects; it
  cannot spin forever.
- The registry rebuild uses the decision's recovered identities and keeps the
  W17 documented frontier policy, durable seen marks, concurrent allocations
  and full-schema normalization.

Before/after on disposable archives (`run/c-check-1`, final controls in
`run/replay-4/C`): the W17-only host loop
fails exactly `gap-altered-bridge-changes-adopted-entries`,
`gap-disabled-bridge-refuses`, `gap-malformed-bridge-refuses` and
`gap-lying-incomplete-is-bounded`; after the patch the W18 wallet test prints
`W18_C_WALLET_OK` and the unchanged W17 oracle prints `W17_A_ORACLE_OK
mode=all`.

## Lead joins

| Check | Result |
|---|---|
| W18 replay (`run/replay-4`) | `W18_REPLAY_OK completion=explicit op69=bend-c-js wallet=adopting bounds=enforced w16=strict w17=baseline-bbfb6a9 tracked=clean` |
| Artifact freshness | 23/23 build hashes equal `run/build-1/manifest.json`; a stale build fails before any lane |
| Strict W16 controls | `INTEGRATION_C_OK actual=strict-exact altered=rejected-exact denominator=fixed` (retained W14 delta build `1824326`) |
| W15 validator tests | `VALIDATOR_TESTS_OK 15` |
| W15 C/JS export lane | `W15_B_EXPORT_OK` |
| Proof groups (`bsv_plan_cat_receive_discovery_`) | `PREFLIGHT PASSED (3 groups)` |
| `library.bend --check-only` and graph | `ALL PROOFS CHECK`; 101 modules; graph OK |
| `check_capability_evidence.py` | `EVIDENCE CHECK OK` (231 capabilities, 1694 refs) |
| Opcode registry | pass, including `--self-test`; reserved 31/66/67/68 not advertised |
| Historical W17 baseline | `W17_BASELINE_OK revision=bbfb6a9 prefixes=3 indistinguishable=3` |
| Clean-archive replay (`ca733b3` local clone, `run/replay-audit`) | `W18_REPLAY_OK completion=explicit op69=bend-c-js wallet=adopting bounds=enforced w16=strict w17=baseline-bbfb6a9 tracked=clean` |

One bounded replay command (WSL, repository root):

```
python3 -B conformance/core-wave-18/replay \
  --build /mnt/e/bendbsv/.scratch/w18/consumer-build \
  --manifest /mnt/e/bendbsv/conformance/core-wave-18/run/build-1/manifest.json \
  --run-dir /mnt/e/bendbsv/conformance/core-wave-18/run/replay-4
```

## Prompt B audit

Submission SHA at audit start: `ea48767` (core and build revision), wallet
`0c2ba70`. The audit re-ran the full replay after the repairs below; the final
reviewed replay is `run/replay-4` (which includes the repair before-state
controls). The replay was also reproduced from a clean local clone of
`ca733b3` (with the pinned external `ReferenceRepos` input and the same
hash-verified build): `run/replay-audit` is green with the same marker, so the
evidence does not depend on the working tree.

| Question | Answer | Evidence |
|---|---|---|
| 6/8/9 prefix decisions on all public surfaces | 6 and 8 incomplete, 9 stopped; on `bbfb6a9` all three were indistinguishable | `A/w18_a_corpus.json`, `B/w18_b_corpus.json` (bend/js/c), `run/replay-3/.../receipts.jsonl` |
| What prevents an interrupted scan from publishing? | `gap_decide` cannot finalize scanning progress (law), and the wallet throws before the rebuild commit on incomplete/exhausted sources | `gap_incomplete_cannot_finalize`, `gap-source-exhausted-at-8-does-not-publish`, `gap-failing-store-does-not-publish` |
| Which real wallet test fails if the new Bend call disappears and the W17 loop returns? | Exactly the four bridge-dependence checks in the W17-only before run | `run/c-check-1/before-bridge-only.log` |
| Prove a late hit is never queried after completion | Terminal state ignores observations and suffixes; the wallet stops at index 8 after completion | laws `gap_stopped_ignores`, `gap_fold_stopped`; case `prefix-10-trailing-hit-ignored`; W17 oracle `gap-ordered-lookups` |
| Can a bad indexer keep the scan alive or make a failed save look successful? | No: address/retry caps reject, endless activity and spent-only rows are capped, store errors propagate | `gap-endless-activity-capped`, `gap-permanent-lookup-error-bounded`, `gap-lying-incomplete-is-bounded`, `gap-failing-store-does-not-publish` |
| Durable versions and observed lookup identities | Wallet tests assert registry entries/version behaviour; the W17 oracle asserts address-keyed ordered lookups and version tables | `run/replay-3/C/...`, `restore-* version=` lines |
| Remove one receipt before comparison | Verdict degrades while the denominator stays fixed | C driver `CONTROL removed-receipt-degrades denominator=3 kept=2`; W16 strict `control-removed-* denominator_unchanged=True` |

Defects found and repaired during the audit (not described and left standing):

1. Using the decision's returned `next_index` as the wallet frontier inflated
   `nextReceiveIndex` to the end of the scanned window (9 instead of the
   documented last-funded+1 policy). Before-state retained as the exact mutant
   `frontier-from-decision-window`: the unchanged W18 wallet test fails
   exactly `gap-absent-vs-explicit-six` and `gap-real-bridge-recovers-sparse`.
   The rebuild now keeps the W17 frontier policy; the decision frontier is
   validation input only, and the pristine rerun is green.
2. Transport errors on the counter-supplied path were initially swallowed as
   "activity" and regressed three retained W17 restore checks. Before-state
   retained as the exact mutant `transport-swallowed-on-counter-path`: the
   unchanged W17 oracle fails exactly `restore-credit-interrupted-rejects`,
   `restore-existing-interrupted-rejects` and
   `restore-existing-interrupted-unchanged`. A failed lookup on an exact
   full-range recovery now aborts (never recorded as scanned), and the
   pristine oracle is green.

Remaining limitations: the general exact-stop theorem over an arbitrary miss
count is unproved (closed boundary and corpus cover it); `inventory_laws.py`
reports long-standing repository drift unrelated to this sweep and its
regenerated `law-evidence.json` was reverted to keep the change scoped;
power loss, cross-device/multi-writer stores, installed-wallet and live field
evidence remain unestablished; the kernel verdict was not run.

## Evidence tiers

| Tier | State |
|---|---|
| Contract | Pinned BRC-155 lines 65-107, 0155 review inventory, explicit surface applicability |
| Vectors | W18 A corpus (18), W18 B corpus (51 lane steps), W18 C wallet test, retained W17 oracle and W16 strict controls |
| General proof | Ten new BRC-155 transition laws, proof groups passing |
| Kernel | NOT RUN (no `--verdict`) |

## Law-change summary

Added: 10 (`bsv_plan_cat_receive_discovery_gap_*`). Corrected: none.
Strengthened: none. Moved to fixtures: none. Retired: none. One capability
evidence fingerprint (`storage_cursor`) was refreshed mechanically because the
law block boundary moved when the new laws were inserted; its statement text
is unchanged. The ledger row is in `planning/LEGACY-LAW-SCOPE.md`.
