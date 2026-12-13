# Independent checks for transaction packages (BRC-62, BRC-95, BRC-96)

These offline checks independently construct a signed two-transaction chain (mined parent with BRC-74 BUMP at height 1000, unmined BIP-143 child spending it) plus a second independent mined root at height 1001, then verify exact C and JS parity across:

1. BRC-62 V1 (`0100beef`), BRC-96 V2 table order (`0200beef`, `01 || bumpIndex || rawTx`), Atomic V1, Atomic V2, and `beefRequiredHeights`.
2. BRC-96 format-`01` ambiguity: independent prose-literal bytes (`01 || rawTx || bumpIndex` per BRC-96 line 58 prose) rejected in `verifySpv` (BEEF and Atomic) and `beefRequiredHeights`, vs table-order (`01 || bumpIndex || rawTx`) accepted.
3. Missing parent, out-of-order forward reference (`[child, parent]`), duplicate TXID, same-tx duplicate spend, and cross-tx conflicting spend.
4. Multi-root bare BEEF accepted vs Atomic BEEF with an unrelated second root rejected.
5. Atomic wrong subject (mined parent named as subject with child present) and missing subject (absent 32-byte TXID), contrasted with syntax-only `decodeAtomicBeef` and `encodeAtomicBeef`.
6. BRC-96 format-`02` txid-only record rejected under production SPV (`known = empty`), and upgraded to a verified raw+BUMP package via `mergeBeef`.

Run from the repository root on Linux or WSL against a built C/JS consumer prefix:

```sh
python3 -B planning/brc-reviews/transaction-packages/check.py /path/to/core-build node
```

Passing `--emit-spv-fixtures` prints the 8 `spv-package` JSONL rows; passing `--emit-atomic-fixture` prints the mixed anchored + txid-only agreement row for `conformance/fixtures/wire/atomic.jsonl`. For a Windows Node installation under WSL, pass the absolute WSL path to `node.exe`. No network access, real keys, or full verification gate is invoked.

On 13 December 2026, against a fresh WSL2 build of `adapters/consumer/build.py` (`.scratch/av1e-12-consumer`), all 23 C and JS assertions passed with exact C/JS parity (`TRANSACTION_PACKAGES_PARITY_OK`), all 28 fixtures in `conformance/fixtures/wire/atomic.jsonl` passed with an altered-expectation negative control rejected, all 67 fixtures in `conformance/fixtures/spv-package/fixtures.jsonl` passed with an altered-expectation negative control rejected, and the `bsv_av1e_atomic_`, `bsv_av1e_spv_known_`, and `bsv_plan_beef_atomic_` proof groups passed (`group_137`, `group_138`, `group_15`). Offline CLI checks (`cli/verify.mjs op="beef"`) were run against freshly emitted `verify_core.mjs` on the same synthetic vectors, confirming that mixed anchored + txid-only Atomic BEEF now returns `missing-context` (`structural-only`) rather than `valid`, and that `mode="graph"` currently rejects valid BRC-62 V1 bytes (`bsv-av1e.34`). No `--verdict` kernel run or `scripts/verify.ps1` full gate run is claimed here.
