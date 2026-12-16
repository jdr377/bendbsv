# Sweep 11 report - a working wallet workflow over the BRC-155 Bend decisions

> Coordinator follow-up to bbe922f. The historical S08/S13 failures below
> were caused by relative worker paths in both recorded argv lists. host.c
> requires absolute paths. On the same clean 1824326 build, native_replay.py
> reproduced both relative-path failures and passed all 9 S08 and 5 S13 C
> checks with absolute paths. Final receipt bytes and recovery identity
> matched JS. The expanded replay.sh also passed the patched sibling
> reconciler, recoverable_flow, receive_bridge and receive_projection suites
> and W10 C/JS demo. The sibling checkout remains unchanged at 0c2ba70.
> I04 remains partial for the two-write crash window. I05 demonstrates
> dependence on the prune result. The mutant fails before deepScan, so an
> independent funded op 64 control is still needed. See
> [Sweep 12](../../planning/brc-reviews/EMBER-SWEEP-12.md).

Status: **offline integration demonstrated**. Live field observation and live
spending: **NOT RUN**. Sibling checkout: **untouched** (isolated snapshot only).

## Revisions and artifacts

| Item | Value |
|---|---|
| Core intake | `4e959c40e30cc2d07356339a39ad48bb31c9a188` (clean) |
| Sibling intake | `0c2ba702319e7bc243fb93a7f182d04ce8af745b` (clean, untouched) |
| Tested core | `1824326cef3686a911e21376dddf5515ebee06b8` |
| Build manifest sha256 | `41ce288e23d3b6e80ee24d5874171def46e8e03b1948627e7bb21becb9f447cf` |
| Fixture patch sha256 | `7edf12250f85ffaf48740c8683064e071a9da70e4f178c4c419350d2c044344c` |
| Integration patch sha256 | `2a9a4ea6b83b5f1f44be61ea07593df214b605f16d0972f9ef9296e78dbac848` |
| `js/esm/wallet.mjs` | `c2917716ab6092e4cb9a2c8671e4fa23e8d0d91c876d15f24b535901b8e734c4` |
| `js/esm/wallet_core.mjs` | `96ca64fd91c7de581a3f5748782829007b64ecd77fc238a53fd853b6a712ff7c` |
| `js/esm/consumer_core.mjs` | `6c8d7fa8f7133fa6b371c184afed24d781fc03654387bc775b2eec2ba7d29db1` |
| `c/lib/libbendbsv.a` | `06f168153596223bee79c85831bfd17474357ade425f6ce37d906353a64bb7f8` |
| `c/libexec/bendbsv-wallet-worker` | `21977200f9cd2c65100fc4e0eb62cb3ef816dd7207a21ceca79304674ea6352b` |

The native artifacts are unchanged from the intake build (no Bend source was
edited). Only the JS wallet marshalling changed.

## Single replay command (after one bounded build)

In WSL from the core root:

```bash
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
bash scripts/agent_job.sh doctor
work=$(mktemp -d .scratch/wallet11.XXXXXXXX)
bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out "$work/build" > "$work/build.json"
bash conformance/core-wave-11/replay.sh "$work/build" "$work/build.json"
```

`replay.sh` takes the manifest from the final line of `build.json`, then runs
`check_wallet_snapshot.py --fixture-patch --integration-patch` (hash-verified
package, isolated sibling snapshot, all three suites) and the W10 C/JS demo.

## Observed (final clean replay)

At core `1824326` with the sibling snapshot `0c2ba70`:

- `check_wallet_snapshot.py --fixture-patch --integration-patch`: exit 0,
  `RESULT ok (offline compatibility only)`.
  - `RECONCILER_OK lying_broadcaster=rejected forged_bump=rejected reorg_downgrade_repromote=ok abort_guards=ok crash_recovery=ok double_spend=ok browser_safe=ok continuous_poll=ok stream_wakeups=ok`
  - `RECOVERABLE_FLOW_OK ... brc155_discovery=ok browser_safe=ok`
  - `RECEIVE_BRIDGE_OK controls=mutant,bypass,disabled rerun=real-only`
- `conformance/core-wave-10/demo.py`: exit 0, final `RESULT ok`. The S09
  baseline is `RESULT ok` and its mutant exits 1 on `s09-03-credit`; the
  S10 extension phase1/phase2 are `RESULT ok` and the mutant exits 1 on
  `s10-ext-05-decide-accept`; the C caller passes and DSV1/RCV1 parity holds.

Additional retained runs on the same build: the full sibling `npm test`
(WALLET_KIT_JS_OK, HEADER_STORE_OK, RECONCILER_OK, PEER_ADAPTERS_OK,
RECOVERABLE_FLOW_OK with `BRC155_SPEND`, BRC100_OUTPUTS_OK) and the targeted
S08/S12/S13 JS lanes (normal exit 0; altered lanes exit 1 on
`s08-04-adopt-failed-save-keeps-live`, `s08-08-credit` and
`s13-04-identity`). The native S08/S13 callers fail at their first step with
the same native artifact hashes as the intake build (pre-existing).

## Human-readable synthetic transcript

From the extended sibling BRC-155 block (deterministic regtest simulator, no
network):

```
BRC155_SPEND source=8c44642380657c966bf5b3dca3b3d2cdeb499346fcaa042b23c60b6bbc476659.0 amount=500 fee=23 change=277 changeIndex=0 balance=2277
RECOVERABLE_FLOW_OK ... brc155_discovery=ok ...
```

From the bridge-dependency suite (`test_receive_bridge.mjs`):

```
PASS i04-prune-retires-stale pruned=[0,1]
PASS i04-prune-skips-fresh
PASS i04-prune-bend-called count=1
PASS i04-prune-bend-flags stale=010100 funded=000000
PASS i04-prune-bend-ingestion
PASS i04-prune-bend-hashes
PASS i04-prune-status-persisted
PASS i04-deep-unfunded-stays-pruned reactivated=[]
PASS i04-deep-bend-called count=2
PASS i04-deep-bend-not-funded
PASS i04-deep-status-stays-pruned
BEND_CALL {"op":"receivePrune","staleFlags":"010100","fundedFlags":"000000","index":null,"funded":null,"ingestion":2,"input":"875835be8b1cf24ae8d8b05388dd5be5abef98613077fb286c5986aca0964775","output":"29b0b8f0acdd719c8da825f8fd4f5dc8a948ac62a6a30312faf648ce21e2e8af","status":"ok"}
BEND_CALL {"op":"receiveDeepResurrect","staleFlags":null,"fundedFlags":null,"index":"0","funded":false,"ingestion":2,"input":"29b0b8f0acdd719c8da825f8fd4f5dc8a948ac62a6a30312faf648ce21e2e8af","output":"29b0b8f0acdd719c8da825f8fd4f5dc8a948ac62a6a30312faf648ce21e2e8af","status":"ok"}
BEND_CALL {"op":"receiveDeepResurrect","staleFlags":null,"fundedFlags":null,"index":"1","funded":false,"ingestion":2,"input":"29b0b8f0acdd719c8da825f8fd4f5dc8a948ac62a6a30312faf648ce21e2e8af","output":"29b0b8f0acdd719c8da825f8fd4f5dc8a948ac62a6a30312faf648ce21e2e8af","status":"ok"}
PASS i04-save-failure-not-adopted
PASS i04-save-failure-retry pruned=[0,1]
PASS i04-save-failure-final
PASS i04-competing-version-retried pruned=[0,1]
PASS i04-competing-version-kept-writer
PASS i04-competing-version-two-decisions
PASS i04-competing-version-same-decision
PASS i04-restart-fresh-process RESTART_CHILD_OK pruned=2 balance=0
PASS i04-restart-reads-persisted-decision
CONTROL mutant exit=1 FAIL i04-prune-retires-stale
CONTROL bypass exit=1 FAIL i04-prune-retires-stale
CONTROL disabled exit=1 FAIL i04-prune-retires-stale
RECEIVE_BRIDGE_OK controls=mutant,bypass,disabled rerun=real-only
```

## Machine-readable results

`conformance/core-wave-11/evidence/` retains:

- `final-replay.log` - the single replay command above, full transcript.
- `sibling-npm-test-final.json` - full sibling suite on the final code.
- `receive-bridge.log`, `receive-projection.log` - bridge dependency and
  projection edge cases with their exact IDs.
- `s08-s12-s13-targeted.log` plus the per-lane `s08-*.json`, `s12-js.json`,
  `s13-*.json` bounded reports.

## I01-I08

See `REGISTER.md` for the per-ID table. Summary: I01, I02, I03, I04, I05, I06
and I08 are verified offline; I07 is partial only for the pre-existing native
S08/S13 caller failures and the unexpanded ops 61-62/65.

## What the wallet actually does

`WalletReconciler.prune()` ->
`_walkReceiveAddresses('prune')` -> `_pruneReceipts`:
fresh-scans stale active entries, absorbs live UTXOs through the normal SPV
internalize, projects the registry into RCV1, calls
`@bendbsv/core/wallet.receivePrune`, then persists the returned active flags
through the CAS store. `deepScan()` follows the same shape per pruned entry
with `receiveDeepResurrect`. `WalletRuntime.internalizeDeposit` no longer flips
a pruned entry to active; only the Bend result does.

## Host obligations (actual)

- One-write atomic CAS store with a version (`FileCasStore`: temp file,
  `fsync`, rename; wallet state and metadata in one document).
- Untrusted UTXO scan/indexer hint port, and a proof source plus canonical
  header store for SPV.
- Clock (`Date.now`) and prune age; approval provider; entropy.
- A truthful durable-ingestion verdict from the engine after internalize.
- Serialization of mutating operations and the explicit deep-scan interval.

## Remaining failures and smallest next reproducer

- S08 C caller fails at `s08-01-allocate` (status 1) and S13 C caller at
  `s13-01-split` with the same `libbendbsv.a` and wallet-worker hashes as the
  intake build. Pre-existing native lane, not introduced here; next command:
  `bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label s08-c -- /tmp/s08-caller "$NATIVE/libexec/bendbsv-wallet-worker" /tmp/s08-store`
  after compiling `conformance/core-wave-8/S08/receive_caller.c`.
- Ops 61-62 are not integrated into the wallet: the scanner supplies address
  UTXOs, not delivery events with a stable source ID, generation and cursor.
- Op 65 force recovery stays an explicit operation, not ordinary startup.
- Multi-writer across two live instances remains a host deployment contract
  (CAS is the exercised option).

## Field observation

Separate user decision; agents must not run it. A read-only first observation
against a disposable funded test wallet, then a small receive and a change
spend, with stop criteria: any balance mismatch, any unsee that changes a
balance, any adopted save that was not durable, any unexpected network call.
No mainnet readiness is inferred from the simulated peer.
