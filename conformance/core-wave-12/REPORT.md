# Sweep 12 report - the receive crash window and its durable retry contract

> Follow-up to Sweep 11 (`bbe922f`, core tested `1824326`, sibling `0c2ba70`).
> The prioritized task was to demonstrate the exact window between a durable
> internalize credit and receipt adoption, then correct the persistence
> boundary. Both were done, with the first reproduction and first successful
> repair recorded below. The two-process writer race is included in the same
> retained runner.

Status: **offline integration demonstrated**. Live field observation, live
spending, kernel verdict and the full gate: **NOT RUN**. Sibling checkout:
**untouched** (all patches are applied to disposable snapshots).

## Revisions and artifacts

| Item | Value |
|---|---|
| Core intake | `2d458d03277940ea973912c4d4aa4c1829632525` (clean at start) |
| Sibling intake | `0c2ba702319e7bc243fb93a7f182d04ce8af745b` (clean, untouched) |
| Build revision | `1824326cef3686a911e21376dddf5515ebee06b8` |
| Build manifest sha256 | `41ce288e23d3b6e80ee24d5874171def46e8e03b1948627e7bb21becb9f447cf` |
| Fixture patch sha256 | `7edf12250f85ffaf48740c8683064e071a9da70e4f178c4c419350d2c044344c` |
| Sweep 11 integration patch sha256 | `2a9a4ea6b83b5f1f44be61ea07593df214b605f16d0972f9ef9296e78dbac848` |
| Sweep 12 patch sha256 | `c300adb79f672655bf9ee290e88391af8fa54a3a82ed3b1db1637f73382a845e` |
| `js/esm/wallet.mjs` | `c2917716ab6092e4cb9a2c8671e4fa23e8d0d91c876d15f24b535901b8e734c4` |
| `c/lib/libbendbsv.a` | `06f168153596223bee79c85831bfd17474357ade425f6ce37d906353a64bb7f8` |
| `c/libexec/bendbsv-wallet-worker` | `21977200f9cd2c65100fc4e0eb62cb3ef816dd7207a21ceca79304674ea6352b` |

The cached build `.scratch/wallet11/run.WjEcuSc6` was reused only after
confirming that every consumer input is unchanged between its manifest
revision `1824326` and current HEAD `2d458d0`
(`git diff --name-only 1824326 HEAD -- pkgs adapters/consumer
scripts/build-manifest.json toolchain` is empty). `check_wallet_snapshot.py`
re-verifies the artifact hashes and source status on every run.

## Single replay command

In WSL from the core root, after one bounded build:

```bash
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
bash conformance/core-wave-12/replay.sh <build-dir> <build-json>
```

`replay.sh` runs, in order: the native S08/S13 path regression (relative-path
negative controls, absolute-path pass, C/JS parity), the wallet suites on a
clean sibling snapshot with the Sweep 11 fixtures and receive-bridge patches
plus the Sweep 12 patch, and the W10 C/JS demo (S09 baseline + S10 extension).

Final replay: **exit 0**, retained at
[`evidence/replay.log`](./evidence/replay.log).

## R01 - intake and contracts

- `bd show bsv-av1e.35` was read: BRC-29 UTF-8 parity and BRC-155 consumer/
  library exposure follow-up.
- `ReferenceRepos/BRCs/wallet/0155.md` sha256 is
  `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`,
  identical to the pin in `planning/brc-coverage.json` (BRC 155, wallet,
  disposition `planned`). Lines 59-105 were read for this slice, including
  R009/R010/R015-R020.
- The R009/R010/R015-R020 to code/test mapping is in
  [`../core-wave-11/review-brc155-runtime-mapping.md`](../core-wave-11/review-brc155-runtime-mapping.md)
  rows 36-42 and 45.
- Both patch digests, the build revision and the clean source status are in
  the table above. The sibling is unmodified.

## R02 - first reproduction: crash after durable credit, before adoption

`test/test_receive_crash.mjs` arranges a synthetic SPV-valid late deposit to a
pruned BRC-155 entry on a disk-backed `FileCasStore`, then a disposable child
internalizes it and stops at a deterministic barrier immediately before the
second durable write. A second process reopens the same store. States:

| Phase | Version | Balance | Outputs | Status | Seen | Counter | deepScanRange |
|---|---|---|---|---|---|---|---|
| before | 2 | 0 | 0 | pruned | [] | 1 | [0] |
| at barrier | 3 | 800 | 1 | **pruned** | [8c44...659.0] | 1 | [0] |
| after retry (no hint) | 4 | 800 | 1 | active | [8c44...659.0] | 1 | [] |
| after duplicate | 4 | 800 | 1 | active | [8c44...659.0] | 1 | [] |

The barrier state is the exact window: the credit and seen mark are durable,
the receipt status is not adopted, and the counter is untouched. On the
Sweep 11 implementation the no-hint retry failed at
`r02-retry` / `durable credit must resurrect without a new network hint`
(child `receive_crash_child.mjs`, exit 1): the pruned entry stayed pruned even
though 800 sats were already credited. The retained baseline log is
[`baseline-crash-before-fix.log`](./baseline-crash-before-fix.log).

## R06 - first successful repair

The repair keeps the decision in Bend and makes the retry independent of a new
network hint:

1. The prune/deep decision re-derives funding from the **committed** snapshot:
   a `seen` outpoint still held as unspent by the wallet is durable evidence.
   It keeps a prune target active and resurrects a deep target even when the
   untrusted scan hint is empty.
2. Outpoints the scan reports spent are excluded from that evidence, so a
   drained address still retires.
3. On a CAS conflict the decision reloads and revalidates entry identity,
   freshness and funding before retiring anything. A competing writer's fresh
   allocation, metadata and credit are preserved.
4. `unsee` now routes through the pure Bend op 60 transition instead of a host
   status flip; the host only persists the result.

After the repair the same crash test records `after-retry status=active` with
one credit, and the duplicate pass performs no second credit and no second
decision. `RECEIVE_CRASH_OK
window=credit-before-adoption recovered-without-hint duplicate=single-credit`.

**What still survives a crash:** the internalize credit, seen mark and
`everFunded` flag (one CAS), because internalize is an external idempotent
effect. **What is retried:** the receipt status adoption on the next
prune/deepScan pass, with no new network hint and no duplicate credit. There is
no automatic startup recovery; the entry remains in `deepScanRange` until the
explicit pass. This is a narrowed two-write boundary, not a single-save merge,
and is reported as such.

## R03 - unit of atomicity

- Two pruned addresses, first funded, second scan failing: the funded one
  resurrects, the failed one stays pruned, is reported once and is not decided
  on absent evidence (`i04-multi-address-*`).
- Failed final save: status, counter, deep range and version are unchanged;
  the retry adopts (`store-failed-save-*`, `i04-deep-adoption-failure-*`).
- Mid-save reader: while the adoption save is paused, `listReceiveAddresses`,
  the counter and `deepScanRange` still show the committed pre-adoption state;
  after release the decision is adopted (`i04-mid-save-reader-*`).
- By-reference adapter: mutating values returned by the runtime does not reach
  durable metadata; this holds before and after restart
  (`store-read-is-copy-isolated`, `store-restart-read-is-copy-isolated`).
- Pinned lines 93-95: the candidate registry is local until save; external
  readers see committed state; load/save are copy-isolated.

## R04 - op 64 depends on the actual Bend decision

With a real mined deposit internalized to a pruned entry, the real op 64
resurrects it. Each control starts from a fresh funded/pruned wallet:

| Case | Bend call observed | Wallet outcome |
|---|---|---|
| real | funded=true, ingestion=2 | resurrected |
| mutant (real 64 first, then flip only the selected entry) | real returned active=true; reply altered after | stays pruned |
| bypass (reply = input) | input == output | stays pruned |
| disabled (throws) | error before reply | stays pruned, error reported, no host fallback |
| failed ingestion | funded=true, ingestion=0 | stays pruned, no credit |
| unfunded | funded=false, ingestion=2 | stays pruned |
| already credited, adoption failed | credit+seen survive | retry resurrects once; duplicate is a no-op |

The unrelated pruned entry and the active set are unchanged in every case.
The op 63 controls remain in `test_receive_bridge.mjs`.

## R05 - independent writers

`test_receive_crash.mjs` now runs a second writer **process** at the prune
decision barrier. It allocates a fresh address and credits a deposit to the
entry the first writer scanned as empty. The first writer's CAS commit fails,
reloads, revalidates and keeps the entry. Observed:
`R05_CROSS_PROCESS_OK writer=child target=kept allocation=preserved
credit=single`. `test_receive_store_contract.mjs` adds the by-reference and
restart writer contract in-process.

Unsupported: device-scoped index ranges, leases, and any cross-device
guarantee. The tested contract is CAS arbitration over one shared durable
store with a single-writer deployment assumption.

## R07 - funded, reorg and compiled Bend fixtures

- `test_bend_receive_transitions.mjs` is now run from the retained patch:
  matched flags, mismatched flag counts, funded/unfunded, durable/failed/
  conflict ingestion, batch discard, idempotence, deep index/active/no-op and
  unsee mark reversal. `BEND_RECEIVE_TRANSITIONS_OK`.
- Reorg: the existing reorg block exercises `unsee` through the wallet; it now
  goes through op 60 and asserts the balance is unchanged by unsee alone.
  Redelivery is re-verified and the idempotent internalize credits at most
  once (existing `s09-04-no-double-credit` and the BRC-155 block).
- Ops 61-62 (delivery lane) and 65 (explicit recovery) remain unintegrated in
  the runtime and are kept explicit.

## R08 - clean replay and disposition

[`evidence/replay.log`](./evidence/replay.log) is the full single-command run
against a disposable snapshot of sibling `0c2ba70` with the three patches
applied in order. All commands exited 0:

- Native path regression: S08 relative-path control rejected, absolute path 9
  checks, C/JS final equal; S13 relative rejected, absolute 5 checks, C/JS
  identity equal. No worker-path policy change.
- Wallet snapshot: `reconciler`, `recoverable_flow`, `receive_bridge`,
  `receive_projection`, `receive_crash`, `receive_store_contract`,
  `bend_receive_transitions` all passed;
  `RESULT ok (offline compatibility only)`.
- W10 demo: S09 normal `RESULT ok`, S09 mutant fails exactly `s09-03-credit`;
  S10 phase 1/2 `RESULT ok`, S10 mutant fails exactly `s10-ext-05-decide-accept`;
  C caller passes and DSV1/RCV1 C==JS parity holds.
- G/H checks: not affected. No core Bend production source changed in this
  slice, so no proof group was selected and none was run. This is the actual
  scope, not a green wrapper claim.

## Law-change summary

No core Bend production source changed, so no law was added, corrected,
strengthened, moved or retired, and no `planning/LEGACY-LAW-SCOPE.md` row is
required. The wallet-side change is JS host persistence plus tests.

## Remaining blockers

- Internalize and receipt adoption are still two durable writes. The retry is
  proven safe and hint-independent; a single-save merge was not implemented.
- Recovery is explicit (next prune/deepScan), not automatic on startup.
- Cross-device multi-writer (ranges or lease) is not implemented or tested.
- Ops 61-62 delivery source and op 65 forced recovery are not routed through
  the runtime.
- Live field observation, funding, broadcast, full gate and kernel verdict are
  out of scope and NOT RUN.
