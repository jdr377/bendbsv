# Sweep 16 report - trustworthy results and wallet recovery

Status: **offline integration demonstrated**. Installed-wallet, live-wallet and
power-loss verdicts: **NOT RUN**. Sibling checkout `0c2ba70`: **untouched**
(read-only; every wallet run is a disposable archive).

## Intake

- Core HEAD `88de8239c3b3e8047c8535448997ac2105b8633f` (checked descendant of
  `8fdd612`), working tree clean at intake.
- Sibling wallet `E:\bendbsv-wallet` HEAD
  `0c2ba702319e7bc243fb93a7f182d04ce8af745b`, clean, never edited.
- Pin `ReferenceRepos/BRCs/wallet/0155.md` sha256
  `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`
  equals the `planning/brc-coverage.json` entry (verified by file hash and by
  walking the coverage JSON). `planning/brc-formalization/reviews/0155.json`
  and the complete pinned text were read.
- `bd show bsv-av1e.35` read; the bead stays open (BRC-29 UTF-8 parity,
  remaining BRC-155 consumer surfaces, power loss, installed/live field work).
- Verified build `.scratch/wallet11/run.WjEcuSc6/build`: `build.json` and
  `manifest.json` both record revision
  `1824326cef3686a911e21376dddf5515ebee06b8`; consumer inputs did not change
  this sweep, so no rebuild.
- Probe in WSL from `/mnt/e/bendbsv`:
  `bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'`
  -> node `v22.23.5`, cc `/usr/bin/cc`, `bend guide` and `bend base` ran.
  Relevant rule recorded (AGENTS.md section 4): "Keep runnable evidence and
  fixtures outside `.scratch/`" - the hardcoded `.scratch` manifest was removed
  from the active validation path.

## A - prevent false success in evidence collection

### Retained baseline (before)

`A/reproduce_false_success.py` runs the historical
`A/historical/integration_c_check_8fdd612.py` against a disposable copy of lane
B's receipts, with only `ROOT`/`B` paths redirected. Mutating
`actual.state.next_index` to `"999"` on `w15-b-b-alloc-existing-bend` **before
selection** produced:

```
EVIDENCE_OK entries=2 receipts=35
PASS integration-actual-receipts
PASS integration-altered-receipt-rejected case=x14-bend-b-alloc-empty
INTEGRATION_C_OK actual=validated altered=rejected-exact
```

The adapter dropped the disagreeing row, so the validator saw a consistent
subset and the denominator silently shrank 36 -> 35 while the run exited 0.
The pre-fix control that alters a receipt **after** selection was already
rejected; both behaviours are retained in
`run/replay-1/baseline-false-success.txt` (first capture) and
`run/replay-3/baseline-false-success.txt` (final frozen replay).

### Repair (after)

- `conformance/core-wave-15/integration_c_check.py`: no row is selected by
  result. The fixed cohort is derived first from the pinned corpus and the
  explicit `lanes` applicability (14 cases; Bend 12, JS 14, C 14 = 40), with
  the malformed public-boundary error specified per surface by the bridge
  contract (`bad-argument` for JS and the C normalizer). The manifest is a
  required `--manifest` input (no `.scratch` default). Every receipt is mapped;
  the validator decides. The success marker is parsed as an exact line, so
  `EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN` can never count as success.
- `conformance/core-wave-15/C/validate_evidence.py`: new `--strict` mode with
  an explicit `--cohort`, exact one-receipt-per-expected-pair matching, no
  extra/duplicate rows, exact expected/actual equality, exit 0, tested-source
  and build revision agreement, hash verification of every bound input
  (`--bind` manifest and runner), and per-requirement/per-surface counts that
  are recomputed from the fixed cohort. Counts print before every verdict,
  also on errors. Unknown (no receipt) and inapplicable (surface does not
  apply to the case) stay distinct. Historical structure-only validation is
  unchanged in the default mode.
- `conformance/core-wave-15/C/test_validate_evidence.py`: the manifest is now
  an explicit `--manifest` argument; its 15 cases are unchanged.

### Controls (all rejected with the exact reason, denominator fixed at 40)

| Control | Exact rejection |
|---|---|
| wrong actual before selection (`next_index=999`) | `receipt-actual-x14-bend-b-alloc-existing` |
| wrong actual after selection | `receipt-actual-x14-bend-b-alloc-empty` |
| removed first row | `receipt-missing-x14-bend-b-alloc-empty` |
| removed last row | `receipt-missing-x14-c-b-recover-invalid-state` |
| all receipts removed | `strict-receipts-required` |
| entire requirement removed | `receipt-missing-x14-bend-b-recover-forced` |
| typed-error mismatch | `receipt-actual-x14-js-b-alloc-invalid` |
| swapped surface | `receipt-missing-x14-bend-b-alloc-empty` |
| wrong manifest | `build-revision-correspondence` |
| copied prior-run data | `receipt-revision-core-x14-bend-b-alloc-empty` |

Positive run: `EVIDENCE_OK entries=2 receipts=40`. The prior 15 validator
tests still pass (`VALIDATOR_TESTS_OK 15`).

## B - BRC-155 R013 recovery beyond the known counter

Current implementation mapped before writing tests: pure Bend
`recover_full` (`pkgs/protocols/receive_discovery.bend:607-637`), `gap_scan`
(`:665-690`), `allocate_next` (`:472-482`), `discover` (`:415-420`); library
wrappers `library.bend:398-406`; op 65 `wallet_bridge.bend:4011-4041`; staged
wallet `recoverFromChain` (`wallet_runtime.mjs:1913-2090`). No deterministic
rule for the requested semantics was missing: full-range rebuild, the gap-scan
stop rule and the post-recovery transitions already exist and are exercised
here. **No Bend production source or law changed**, so there is no law-ledger
row; the absence/counter distinction is a boundary fact: op 65 requires an
exact 8-byte counter and structural count, and counter absence is the separate
host-driven `gap_scan` path (never a zero counter).

`B/b16_check.py` executes 18 hand-derived cases on the verified build:
compiled Bend 17 (8 counter cases, 8 gap cases, 2 composed), public JS op 65 8,
independent C op 65 8, plus two comparator-sensitivity controls:
`W16_B_RECOVERY_OK cases=18 pure=17 js=8 c=8 controls=2`.

- Counter supplied / zero supplied / nonempty refusal / force / count mismatch
  / >= 2^32 refusal / malformed RCV1: exact in Bend, JS and C where applicable.
- Gap scan: funded indices separated by misses, reset on a funded index, stop
  exactly at `gapLimit`, unfunded excluded, `gapLimit = 1`, all funded, empty.
- Full-range recovery keeps every empty entry (indices 0..N-1 active) so a
  late payment is still discovered.
- Composition: next allocation after recovery uses the recovered counter;
  subsequent discover credits once, duplicate delivery is a no-op, a failed
  verification keeps retry eligibility, and an index outside the range is
  ineligible.

Pin requirements vs local choices: full range `0..N-1` funded or not, stop
after `gapLimit` consecutive empties, only funded fallback results and
force/refusal are pin text. `count == counter`, `< 2^32` single-word counters,
the exhaustion sentinel and `gapLimit 0` behaviour are implementation limits;
address derivation, funding facts and persistence remain host duties.

### Prompt B completion: the actual wallet loop and a scoped repair

The pure rule was not the only in-scope surface: `recoverFromChain` runs the
real gap loop. `B/w16_b_gap_scan_wallet.mjs` drives it with a synthetic
indexer and records: funded indices 0,2,5 visited with misses in between
(scanned receive indices 0..8), reset on a funded index, stop exactly after
three consecutive misses, no credit without proof, full scanned range
persisted (6 entries, empties included), `onProgress` awaited per index and a
throwing callback does not abort, exact `0..N-1` scan with an explicit counter,
non-empty refusal and force, and the next allocation using the recovered
counter.

The first run exposed a real divergence: a forced recovery with a lower
counter kept the old monotonic counter and entries, while the pin says
`recover` rebuilds from scratch and the pure `recover_full(force)` does.
`B/wallet_gap_check.py` retains the failing before-state, applies the focused
disposable patch
`B/patches/0001-w16-b-recover-force-rebuild-from-scratch.patch` (sha256
`c477eab6...dc86`) to the archive only, reruns the same test unchanged, and
then removes the gap reset to require a failing negative control:
`W16_B_WALLET_OK gap-loop=executed before=reproduced patch=applied
after=green mutant=rejected`. All nine W14 wallet suites and the full
recoverable flow pass with the patch. The sibling checkout is untouched; the
patch is disposable evidence, not an installed wallet change.

## C - challenge the 0006 wallet candidate

`C/c_challenge.py` stages the unchanged series 0001-0006 from `0c2ba70` into a
disposable archive. The retained W15-A single-save suite passes
(`SINGLE_SAVE_OK cases=10`, trace `versions=[2,3] status=[pruned,active]`), and
the new store challenge passes with the exact inode observations:

- same path, stale expected version: refused (`CAS conflict`), first update
  survives - the lost-update shape is prevented;
- symlink name: the lock sidecar path differs and `rename` replaces the link
  itself; both names reach the same version with different content - diverging
  stores, not a lost update;
- hardlink name: same inode before, each rename gives the name its own inode;
  both advance to the same version independently - diverging stores;
- returned snapshot mutation does not alias the durable document, and mutating
  the supplied state array/metadata after `commitCas` does not reach it
  (separately from filesystem aliasing, which reads only committed bytes);
- a legacy writer's rename at version+1 is caught by the modern CAS backstop.

Negative control: bypassing the CAS version check in the disposable archive
makes the same test fail on `same-path-stale-write-refused`
(`CONTROL w16-c-cas-bypass-mutant ... rejected-on=same-path-stale-write-refused`).
Marker `W16_C_OK sequence=retained aliasing=challenged mutant=rejected`.

Power-loss safety is **not** established by process death; the crash sequence is
a controlled process exit only. Cross-device/network filesystems and multiple
live writers on one identity remain unsupported assumptions.

## Lead joins (same verified build)

| Check | Result |
|---|---|
| W16 replay (`conformance/core-wave-16/replay`) | `W16_REPLAY_OK lanes=a,b,c wallet=0006 baseline=retained integration=strict tracked=clean` |
| Affected wallet suites (0006 archive) | `W16_A_WALLET_OK historical=2->3->4->4 single-save=one-write suites=9` |
| W15 C/JS export lane | `W15_B_EXPORT_OK` |
| Native S08/S13 | `RESULT ok`, C/JS equal |
| Windows inventory validator | exactly the 15 known baseline errors, 0 warnings |

One bounded replay command (WSL, from the repository root):

```
python3 -B conformance/core-wave-16/replay \
  --build /mnt/e/bendbsv/.scratch/wallet11/run.WjEcuSc6/build \
  --manifest /mnt/e/bendbsv/.scratch/wallet11/run.WjEcuSc6/manifest.json \
  --run-dir /mnt/e/bendbsv/conformance/core-wave-16/run/replay-4
```

Dependencies: Python 3, Node 22, a C compiler, Bend, the verified build, and
the pinned `ReferenceRepos/BRCs` checkout (an external input; a fresh clone
without it correctly fails `pin-hash-file`). The final run took 378 s with zero
swap and exit 0. Every receipt-producing command is redirected into the run
directory; the replay verifies that tracked conformance evidence is unchanged
(`PASS tracked-evidence-unchanged`). `run/replay-4` is the final frozen
snapshot; `run/replay-1`, `run/replay-2` (the corrected before-state) and
`run/replay-3` are kept as the earlier comparison points.

## Self-audit (Prompt B)

Submitted SHA `c6cb0a841606dbc4965c68d43abfdf41d3b8f1a6`; final SHA
`47c250c` plus the evidence commit. The audit reproduced the submission from a
fresh disposable `git clone` of HEAD (clean, 0 modified files): the strict
integration with all controls passed once the external pinned
`ReferenceRepos/BRCs` input was supplied; without it the run correctly failed
`pin-hash-file`. A file-based injection of `next_index=999` (not the in-memory
control) made the positive run exit 1 with
`receipt-actual-x14-bend-b-alloc-existing` and `COUNTS expected=40`.

Findings repaired in follow-up commits instead of being listed:
1. The W15 wave replay would break because the validator test driver now
   requires an explicit manifest; it now passes `--manifest` to both the
   driver and the strict integration.
2. The false-success reproducer would overwrite tracked baseline text by
   default; it now prints only unless `--out` names a fresh run path.
3. My own tracked-evidence check counted the fresh untracked run directory as a
   change; it now compares tracked files only. `run/replay-2` retains the
   before-state where that check reported `FAIL tracked-evidence-unchanged`
   while every lane passed.

A second review round (Prompt B rerun) challenged the repaired candidate:
4. "Progress/warning is host-only" was an overclaim: the wallet loop is
   testable. `B/w16_b_gap_scan_wallet.mjs` now asserts the real loop and
   `onProgress`, and it found a genuine divergence in forced recovery.
   `B/wallet_gap_check.py` retains the failing before-state, applies the
   scoped disposable patch, and reruns the same test green with a mutant
   control (`W16_B_WALLET_OK ... before=reproduced patch=applied after=green
   mutant=rejected`). All nine wallet suites pass with the patch.
5. Lane C now also mutates the supplied state array and metadata after
   `commitCas` and requires the durable document to be unchanged.

`run/replay-4` is the final frozen snapshot. No achievable in-scope failure
remains in the audited scope. Remaining blockers are the first-unmet criteria
below (power loss, cross-device/network stores, multiple live writers,
source-hash manifest correspondence, and the fact that the force-rebuild is a
disposable patch rather than an installed wallet change).

## Evidence tiers

| Tier | State |
|---|---|
| Contract | Pinned BRC-155 text, 0155 review inventory, explicit surface applicability |
| Vectors | W16 B recovery corpus (Bend/JS/C), W16 C store challenge, retained W15 baseline |
| General proof | Existing quantified BRC-155 laws; no new law this sweep |
| Kernel | NOT RUN (no `--verdict`) |

Separately: historical baseline (retained false success), current execution
(repaired strict run), patched wallet (0006 on disposable archive),
installed wallet (nothing installed), field evidence (NOT RUN).

## Law-change summary

No Bend production source changed. Added: none. Corrected: none.
Strengthened: none. Moved to fixtures: none. Retired: none. No
`planning/LEGACY-LAW-SCOPE.md` row is required.

## First unmet criteria

- A: strict validation is exact for this cohort, but correspondence still
  depends on the source-hash manifest recorded at intake; a new build needs a
  new manifest.
- B: `onProgress` warning/throttling is host-observable only and is not
  asserted in a wallet test this sweep; absence of a counter is not a single
  ABI call (op 65 always needs the exact counter).
- C: power-loss durability, cross-device/network stores and multiple live
  writers remain unestablished; mixed real writer generations are modelled at
  the store layer only.
