# Sweep 13 register - wallet store lost update and op 60/64 dependency controls

> Core intake `ba87575`, sibling wallet `0c2ba70` (clean, untouched), verified
> consumer build `1824326` (manifest sha256
> `41ce288e23d3b6e80ee24d5874171def46e8e03b1948627e7bb21becb9f447cf`).
> All wallet patches are applied to disposable snapshots only.

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W01 | Reproduce and retain the original counterexample | VERIFIED | Retained `../core-wave-12/check_store_interleaving.py` on the unpatched sibling: `B committed 1`, `A committed 1`, `child exits [0,0] durable version 1 writer A`, `FAIL same-version double success, one update lost` (`evidence/w01-original-lost-update.log`). The fixed control uses a start barrier before the protected region and deterministic contention while one writer holds ownership (`w03-*` IDs). | The historical probe remains after-check-barrier based and may report inconclusive against a correct lock; it is kept for reproduction, not as a pass criterion. |
| W02 | Implement one supported writer model | VERIFIED | `FileCasStore` now takes `<store>.lock` ownership before initialization and every mutation (`commitCas`, `markDelivered`, allocation, internalization, adoption). Owner record carries pid, host, boot id, process start time and nonce. Every write re-verifies the held inode. A live or unreadable owner is refused (`STORE_BUSY`); a provably dead owner is recovered; age alone never breaks a lock. Documented in the adapter comment. | Supported scope is one local filesystem and one durable writer per wallet directory. Cross-device writers and shared network filesystems are not supported. |
| W03 | Test contention and process death with bounded independent children | VERIFIED | `test_store_writer_ownership.mjs`: init race single document; same-version contention in both spawn orders (observed loser `STORE_BUSY` once and `CAS_CONFLICT` once, never a second success); owner held inside the write refuses a contender; both non-conflicting outbox changes survive reload/retry; no duplicate allocation; `markDelivered` flag and a concurrent deposit both survive; killed owner's lock is recovered; unreadable lock is refused and manually removable. Marker: `STORE_WRITER_OK ...`. Prune-vs-deposit and cross-process writer coverage is retained in `test_receive_crash.mjs` / `test_recoverable_flow.mjs` R05 and passes. | No cross-device or network-filesystem contention claim. |
| W04 | Resolve the discovery transaction boundary | PARTIAL | Pinned BRC-155 lines 93-95 read; sha256 `ca71bc3b...` matches `planning/brc-coverage.json`. Retained `test_receive_crash.mjs`, `test_receive_store_contract.mjs` and the BRC-155 block re-run on the patched package: credit+seen durable before adoption; retry without a new hint; failed final save leaves status/counter/deep range unchanged; mid-save reader sees committed state; by-reference alias isolated; restart and duplicate no-op. | Internalize credit and receipt adoption are still two durable writes. The explicit-recovery alternative is demonstrated and the gap is stated; a single-save merge for the credit and the Bend adoption is not implemented. |
| W05 | Verify reorg unsee (60) and deep resurrection (64) independently | VERIFIED | Op 60: real removal; altered host returns unchanged bytes and is refused `invalid-format` with no adoption; bypass corrupts an unrelated mark and is refused; disabled throws; unrelated mark and balance preserved; duplicate no-op; redelivery re-verified. Op 64: real 63 then real 64 resurrects; the mutant keeps 63/64 genuine, flips only the selected funded decoded entry, and the unchanged funded-success assertion fails exactly on `i04-deep-funded-real-resurrects` while the real reply passes it. All `i04-unsee-*` and `i04-deep-*` IDs pass (`evidence/w05-recoverable-flow-controls.log`). | No native C caller for the op 60/64 lane. |
| W06 | Stage a maintainable wallet implementation | VERIFIED | Disposable ordered series at `patches/series/`: W11 fixtures, W11 bridge, W12 atomicity, W13 ownership/controls; consolidated patch `patches/wallet-sweep13-consolidated.patch` and incremental `patches/wallet-store-ownership.patch`, hashes below. The real sibling install was not modified. Wallet tests resolve the local core from the verified build copied to `node_modules/@bendbsv/core`. | The series is validated against `0c2ba70`, not against arbitrary later sibling revisions. |
| W07 | One clean replay and an offline operator demonstration | PARTIAL | `python -B conformance/core-wave-13/replay.py <build> <build.json>`: all eight suites pass on a fresh staged copy (`evidence/w07-sweep13-replay.log`). Full sibling `npm test` scope passes (`evidence/w07-npm-test.log`). W10 demo JS lanes pass with `--skip-c` and the exact mutant ID `s10-ext-05-decide-accept` (`evidence/w07-w10-demo-skip-c.log`). | Native S08/S13 and the W10 C caller are BLOCKED on this host: the cached workers/library are Linux ELF, WSL has Python but no Node, and the tests need both a Linux `cc` link and a Node reference driver. No green claim is made for them. |
| W08 | Reconcile and close out | VERIFIED | This register and `REPORT.md`; bead `bsv-av1e.35` receives one evidence-based note. No wider BRC-155 closure is requested from a store test. | BRC-155 remains open for ops 61-62/65, cross-device writers and live field validation. |

## Identities

| Item | Value |
|---|---|
| Core intake / tested core | `ba875753e22ad9ae43bea83976b5b40a30db1b2d` |
| Wallet intake / tested wallet | `0c2ba702319e7bc243fb93a7f182d04ce8af745b` |
| Build revision | `1824326cef3686a911e21376dddf5515ebee06b8` |
| Build manifest sha256 | `41ce288e23d3b6e80ee24d5874171def46e8e03b1948627e7bb21becb9f447cf` |
| W11 fixtures patch sha256 | `edda7d9217f36ae2e96ba851898c1a41246312c54867c83091b841dad92aea90` |
| W11 bridge patch sha256 | `fdc4cab1411b508c7a31192e4d708d1071d541f8455c8fddf45d8857488ad7a1` |
| W12 atomicity patch sha256 | `286a0d21723c66cf52ad7de484ad699fe0412f26e28f54ac7f8509c85f9a37f0` |
| W13 ownership/controls patch sha256 | `5f9f7d5caea8385b15483d074ac9cb7ad6c2687702b5205d583c1b53ed807322` |
| Consolidated patch sha256 | `ba6b3f2034aa33b18af52360c561984e297ed023d86bed488a5f31537bf1a712` |
| Standalone ownership patch sha256 | `5421fc873f7d4b987a01387cbe35763f8ae2edbc4f6012ee5607ace46df85155` |

## First unmet criterion

W04's single durable candidate spanning the internalize credit and the receipt
adoption. The current implementation keeps the credit durable and retries the
adoption with no new network hint, which is the documented alternative, not a
single-save merge.

## Exact next commands

```powershell
# Offline package replay (verified build; run from the core root)
python -B conformance/core-wave-13/replay.py .scratch/wallet11/run.WjEcuSc6/build .scratch/wallet11/run.WjEcuSc6/build.json

# Native S08/S13 and W10 C lane: run on a host with WSL Node + cc; NOT RUN here.
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-11/native_replay.py <build> <manifest>
```
