# S09 — receive → spend public example (host contract)

Runnable example: `receive_spend_example.mjs <built-esm-dir> <store-dir> [normal|mutant-balance]`.
Executed against the fresh S07/S08 consumer build: RESULT ok exit 0; mutant-balance FAILs `s09-03-credit` (want 8000, got 7000) exit 1.

## What a new wallet can call today (public surface only)

From `@bendbsv/core/wallet` (built `wallet.mjs`): `receiveAllocate`, `receiveDiscover`, `receiveAdopt`, `receiveUnsee`, `internalizeAction`, `balanceBreakdown`, `createAction`, `signAction`, `actionBeef`, `emptyWalletState`/`encodeWalletState`. From `@bendbsv/core` (`consumer.mjs`): `brc42DerivePrivate`, `publicKeyFromPrivate`, `decodeAtomicBeef`, `sighashDigest`, `ecdsaSign`, `p2pkhUnlockScript`, `verifyPayment`, `scriptFlags`. C equivalents: `bendbsv_wallet_receive_*`, `bendbsv_wallet_internalize_action`, `bendbsv_wallet_balance_breakdown`, `bendbsv_wallet_create_action`/`sign_action`/`action_beef` (+ session variants). No test-only lane, no direct Bend import, no host reimplementation of any decision.

## Trace asserted (exact, per step)

1. `receiveAllocate(RCV1{next=0})` → index 0, next=1 (hand-out).
2. `internalizeAction` (G06 two-output payment, unicode non-base64 derivation) → ok; txid pinned.
3. `receiveDiscover(ingestion=2)` per output outpoint → candidate RCV1 (both seen marks).
4. ONE store write persists `{WST1 candidate, RCV1 candidate, index metadata}`; `receiveAdopt(saved=true)`; restart reloads durable bytes; `balanceBreakdown` pending == 7000 (3000+4000, no double credit).
5. Duplicate discover → byte-identical RCV1; replay internalize → `bad-argument`; balance still 7000.
6. Spend output 0 through public create/sign/actionBeef (fee 500), `verifyPayment` ok, final pending == 4000.

## Host MUST persist atomically (exactly this)

One atomic write / CAS transaction containing, together:
- the WST1 wallet state bytes produced by the successful internalize (`nextStateBytes`),
- the RCV1 receipt blob produced by `receiveDiscover` (candidate, not yet adopted),
- the index→metadata map (address/keyID/createdAt/amount/label/expiresAt keyed by hand-out index; BRC-155 Entry projection is host-owned by design).

Ordering per receive: `candidate_WST1 = internalize(...)` → supply `ingestion=2` only on its success → `candidate_RCV1 = receiveDiscover(...)` → persist all three in ONE write → `live = receiveAdopt(saved=true, ...)`. Interleavings and crash windows:
- Crash before persist: live WST1+RCV1 unchanged; retry recomputes both (internalize is idempotent per outpoint — replay after a crash between internalize-durable and persist lands exactly once, proven by s08-05/s09-04 dup checks).
- Failed save: keep live bytes; never adopt the candidate (`receiveAdopt(saved=false)` returns live — s08-04).
- Mutating operations on one wallet instance must be serialized (BRC-155:99); multi-device counter policy is a host single-writer/CAS duty (:101-105); load/save must copy-isolate (:95). `receiveUnsee` removes only the seen mark — reversing engine credit after a reorg is the host proof-monitor's job (BRC-155:70), not RCV1's.

## Remaining gaps (separate from this trace)

- Concurrency/multi-device: single-writer serialized host assumed; no locking provided by Bend or the wrappers.
- Durable storage: the example's JSON file write stands in for a transactional store; production hosts need fsync/CAS semantics equivalent to "one write".
- Production wallet gaps unchanged: PeerPay/DID consumer ops, BRC-39 Argon2id sealer, NFC normalization in Bend, sibling native UI — none claimed here.
- The outpoint blobs used for discovery are host-chosen opaque `txid.vout` bytes (32-byte txid ++ `.vout`); RCV1 does not parse them.
