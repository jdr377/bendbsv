# Payment Receipt-to-Spend Harness (`bsv-av1e.13`)

Independent offline C and JS consumer harness for BRC-29 (`0029.md`) and
BRC-155 (`0155.md`).

Generates one synthetic BRC-29 peer payment (`5000` sats) and one synthetic
BRC-155 deterministic receive deposit (`3000` sats, counterparty `anyone`),
two competing blocks at height 1001 (`1001A` and reorg replacement `1001B`),
and unsigned spend drafts, then exercises identical 16-step C and JS runs:

1. Failed imports (`untrusted-anchor`, wrong suffix, wrong sender) leave state unchanged.
2. Simulated persistence drop before CAS commit leaves the import retryable with single credit.
3. Replay of committed BRC-29 and BRC-155 deposits rejects with `duplicate-reference` (zero double credit).
4. `observeMined` (block `1001A`) -> `reconcileChain` (reorg to `1001B` detaches confirmation) -> `observeMined` (`1001B`).
5. Full client restart (`bendbsv_session_close` + fresh `bendbsv_session_open` in C; fresh JSON reload in JS) from only `{WST, derivationMetadata, fundingAtomicBeef, canonicalHeaders}` + root identity key: re-derives both child private keys via `brc43Derive`, runs `createAction` + BIP-143 signing + `signAction` + `actionBeef`, and verifies both later spends with `verifyPayment`.

## Run

```bash
python3 planning/brc-reviews/payment-receipt-spend/check.py <consumer-artifacts-dir> [node-bin]
```
