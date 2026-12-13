# Independent Cross-Wallet C and JS Payment Lifecycle Qualification (`bsv-av1e.16`)

Two genuinely independent wallet clients — C99 (`c_client.c` linked against `libbendbsv.a` + `bendbsv-worker` + `bendbsv-wallet-worker`) and JavaScript ESM (`js_client.mjs` importing `@bendbsv/core/consumer` + `@bendbsv/core/wallet`) — exchange synthetic offline BRC-29 payments across a simulated file mailbox with isolated per-wallet disk directories and zero hidden signing shortcuts.

## Build revisions verified

* **Core (`E:\bendbsv`)**: `cd8ebc1` (consumer bridge artifacts built from `adapters/consumer/` + `pkgs/`).
* **Reference wallet (`E:\bendbsv-wallet`)**: `b0c1df5` (`extension/brc100.mjs` + `src/runtime/wallet_runtime.mjs` + `native-c/wallet_spend.c`).
* **Pinned BRCs**: `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

## What is proved end-to-end

1. **Both C and JS derive signing data purely from the returned op-52 `signableTransaction` packet.** Neither client uses precomputed unlocking scripts. Each calls `signableTransaction` (op 52) on the exact post-`createAction` snapshot, extracts the subject unsigned raw tx (`atomicSubject` op 51) and funding BEEF (`decodeAtomicBeef` op 21), reads the input outpoints (`txInputOutpoints` op 24) and source `(satoshis, lockingScript)` (`beefSourceOutputs` op 25), derives its own BRC-42 child private key (`brc42DerivePrivate`), computes BIP-143 `sighashDigest`, signs low-S DER (`ecdsaSign`), builds `p2pkhUnlockScript`, and finishes `signAction` + `actionBeef`.
2. **Bidirectional cross-wallet payment, restart, clean restore, and spendability.**
   - **Phase 1 (C → JS)**: C boots from synthetic BRC-157 mnemonic A (`m/0'/0'`), rejects an unapproved origin without modifying persisted `WST1`, creates two concurrent pending drafts for distinct origins (`https://shop-a.example` → `draft-a`, `https://shop-b.example` → `draft-b`), confirms op 52 on later snapshot `S2` returns `draft-b` (not `draft-a`) and enforces cross-origin refusal for both origins, aborts `draft-b` (releasing `7000` sats), signs `draft-a` from its op-52 packet, and delivers a `6000`-sat BRC-29 payment (`500` fee) to JS.
   - **Phase 2 (JS → C)**: JS boots from synthetic BRC-157 mnemonic B (`m/0'/0'`) with empty disk storage, rejects changed recipient (`payment-script-mismatch` + `brc29-mismatch`), short amount (`6001` → `payment-amount-short`), and wrong height (`1001` → `invalid-receipt`), verifies the payment (`6000` sats, `500` fee), survives simulated CAS persistence failure + retry (credited once, replay rejected with `bad-argument`), restarts in a fresh Node process from disk files only, enforces origin denial + cross-origin pending-draft isolation, derives signing data from its op-52 packet, and sends `5400` sats (`600` fee) back to C.
   - **Phase 3 (C clean restore & spend)**: C runs all negative controls + positive `verifyPayment` + failed persistence/retry/replay on JS's payment, **wipes its `WST1` file and closes its session**, restores into fresh clean storage from synthetic BRC-157 mnemonic A + persisted derivation metadata + funding BEEF + trusted header, and spends the recovered `5400`-sat output (`4900` sats to merchant, `500` fee) derived purely from op 52.
   - **Phase 4 (JS final verify)**: JS independently verifies C's post-restore spend under BRC-9 `verifyPayment` (`4900` sats, `500` fee) + negative controls.
3. **Independent pure-Python oracle.** `check.py` independently computes every expected root key, child key, locking script, signed transaction byte sequence, txid, fee, and balance without reading Bend outputs as expectations.
4. **Live wallet dual-origin regression (`dual_origin_wallet_test.mjs`).** Exercises `bendbsv-wallet`'s live `extension/brc100.mjs` dispatcher across disk restarts with two concurrent pending drafts from `https://origin-a.example` and `https://origin-b.example`, plus denied origin refusal and symmetric cross-origin `signAction`/`abortAction` refusal.
   - This qualification uncovered and drove two real fixes in `bendbsv-wallet` (`b0c1df5`):
     1. `wallet_runtime.mjs` hardcoded BRC-221 `groupKey = [1]` (and `native-c/wallet_spend.c` passed an empty `group_key`), collapsing all wallet UTXOs into one all-or-nothing group and preventing concurrent pending drafts; fixed to group by `lockingScript`.
     2. The wallet recipes (`node_desktop.mjs`, `browser_extension.mjs`, `companion_signer.mjs`) set `defaultOrigin = allowedOrigins[0]`, and `_preparedSend` treated `defaultOrigin` as able to sign/abort any origin's draft — allowing `allowedOrigins[0]` to sign or abort `allowedOrigins[1]`'s draft; fixed so recipes use a dedicated local `defaultOrigin` and `signPreparedSend` enforces strict `record.origin === origin`.

## Running

```bash
# Cross-wallet C <-> JS qualification (WSL2 / Linux with built consumer artifacts):
python3 planning/brc-reviews/cross-wallet-lifecycle/check.py <consumer-artifacts-dir> [node-bin]

# Live bendbsv-wallet dual-origin concurrent-draft regression (Windows or Linux):
node planning/brc-reviews/cross-wallet-lifecycle/dual_origin_wallet_test.mjs ../bendbsv-wallet
```
