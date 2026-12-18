# C99 and JavaScript/TypeScript Consumer Bridge (ABI v1)

The JavaScript package `@bendbsv/core` and the C archive `libbendbsv.a` expose two Bend cores. Deploy the corresponding worker binaries with C applications.

| Surface | Bend source | JS API | Native worker |
|---|---|---|---|
| Primitives and SPV | [bridge.bend](bridge.bend) | [consumer.d.ts](consumer.d.ts) | `bendbsv-worker` |
| Wallet operations | [wallet_bridge.bend](wallet_bridge.bend) | [wallet.d.ts](wallet.d.ts) | `bendbsv-wallet-worker` |

See [bendbsv.h](bendbsv.h) for C signatures. The examples below cover selected operations.

## Included Capabilities (ABI v1 Additive)

### Wave 1 — Cryptographic Primitives, Scripts, Tx Builder, and SPV (`consumer.*`)

| Domain | JS/TS (`consumer.*`) | C99 (`bendbsv_*`) | Standards |
|---|---|---|---|
| **Mainnet header difficulty** | `headerChainVerifyMainnetBatch` | `bendbsv_header_chain_verify_mainnet_batch` | Genesis, legacy retarget, EDA, CW-144 |
| **Raw Tx & SPV** | `inspectRawTx`, `verifyReceipt`, `verifySpv`, `verifyPayment`, `headerChainVerifyBatch`, `headerChainCompareFork` | `bendbsv_inspect_raw_tx`, `bendbsv_verify_receipt`, `bendbsv_verify_spv`, `bendbsv_verify_payment`, `bendbsv_header_chain_verify_batch`, `bendbsv_header_chain_compare_fork` | BRC-9, BRC-12, BRC-62, BRC-67, BRC-74 |
| **Hashing** | `hash`, `sha256`, `hash256`, `hash160`, `ripemd160` | `bendbsv_hash` (`SHA256`, `HASH256`, `HASH160`, `RIPEMD160`) | Bitcoin / BRC |
| **Keys & ECDSA** | `publicKeyFromPrivate`, `ecdsaSign`, `ecdsaVerify` | `bendbsv_public_key_from_private`, `bendbsv_ecdsa_sign`, `bendbsv_ecdsa_verify` | secp256k1, RFC 6979, low-S DER, BRC-3 |
| **BRC-42 signer** | `brc42DerivePublic`, `brc42RecipientPublic`, `brc42SignDigest`, `brc42DerivePrivate` | `bendbsv_brc42_derive_public`, `bendbsv_brc42_recipient_public`, `bendbsv_brc42_sign_digest`, `bendbsv_brc42_derive_private` | BRC-42 |
| **MAC & Encryption** | `hmacSha256`, `aesGcmEncrypt`, `aesGcmDecrypt` | `bendbsv_hmac_sha256`, `bendbsv_aes_gcm_encrypt`, `bendbsv_aes_gcm_decrypt` | RFC 4231, BRC-2 |
| **HD & Mnemonics** | `hdMaster`, `hdDeriveChild`, `hdNeuter`, `mnemonicFromEntropy`, `seedFromMnemonic`, `brc157SeedFromMnemonic`, `brc75KeyFromMnemonic` | `bendbsv_hd_master`, `bendbsv_hd_derive_child`, `bendbsv_hd_neuter`, `bendbsv_mnemonic_from_entropy`, `bendbsv_seed_from_mnemonic`, `bendbsv_brc157_seed_from_mnemonic`, `bendbsv_brc75_key_from_mnemonic` | BRC-32 / BIP-32, BRC-75 / BIP-39, BRC-157 mnemonic import |
| **Scripts & ASM** | `p2pkhLockScript`, `p2pkhUnlockScript`, `asmEncode`, `asmDecode` | `bendbsv_p2pkh_lock_script`, `bendbsv_p2pkh_unlock_script`, `bendbsv_asm_encode`, `bendbsv_asm_decode` | BRC-16, BRC-106 |
| **Sighash & Tx Builder** | `sighashDigest`, `buildTx` | `bendbsv_sighash_digest`, `bendbsv_build_tx` | BIP-143 / FORKID, BRC-221 |

### Wave 2 — BRC-43, BRC-77/78 Messaging, and Scoped BRC-100 Wallet Transitions (`wallet.*`)

| Domain | JS/TS (`wallet.*`) | C99 (`bendbsv_*`) | Standards |
|---|---|---|---|
| **BRC-43 Key Derivation** | `brc43Derive` | `bendbsv_brc43_derive` | BRC-43 (security levels 0/1/2, `self` / `anyone` / explicit counterparty, `forSelf` symmetry) |
| **BRC-77 Signed Messages** | `brc77Sign`, `brc77Verify` | `bendbsv_brc77_sign`, `bendbsv_brc77_verify` | BRC-77 (anyone + designated verifier) |
| **BRC-78 Encrypted Messages** | `brc78Encrypt`, `brc78Decrypt` | `bendbsv_brc78_encrypt`, `bendbsv_brc78_decrypt` | BRC-78 (authenticated counterparty encryption) |
| **BRC-100 Scoped Actions** | `createAction`, `signAction`, `abortAction`, `internalizeAction` | `bendbsv_wallet_create_action`, `bendbsv_wallet_sign_action`, `bendbsv_wallet_abort_action`, `bendbsv_wallet_internalize_action` | BRC-100, BRC-29, BRC-46, BRC-95, BRC-67 |
| **BRC-100 Queries** | `listOutputs` | `bendbsv_wallet_list_outputs` | BRC-100, BRC-73 (permission-gated basket/tag queries) |
| **BRC-46 Basket Release** | `relinquishOutput` | `bendbsv_wallet_relinquish_output` and its session equivalent | Clear the exact basket association and return the next wallet state. The host authorizes the exact origin, basket, and outpoint before the call. |
| **State & Outbox Codecs** | `emptyWalletState`, `encodeWalletState`, `decodeWalletState`, `decodeAdapterEvents` | Canonical `WST1` / `WST2` and `EVS1` binary wire formats | Scoped working-set CAS + durable outbox |

## Mainnet Header Verification

Call `consumer.headerChainVerifyMainnetBatch` with an empty byte array to start after pinned Genesis. The corresponding C functions take `NULL` for the initial state. Each successful batch returns the new tip and the bounded history needed for the next batch. A failure leaves prior state available for retry.

Persist the returned state with its branch tip in authenticated local storage. For a competing branch, resume from the state at its common ancestor or replay from Genesis. `headerChainVerifyBatch` and `headerChainCompareFork` validate linkage and hash against the declared target.

## Proven Multi-Input Funding

`txInputOutpoints` and `bendbsv_tx_input_outpoints` decode a checked transaction's input order. In JS, give `createAction` sparse `canonicalHeaders` and the funding BEEF, or use `bendbsv_wallet_create_action_at_heights` in C. Bend verifies the package, resolves every draft input against it, and derives the reservations. Supply the headers from one authenticated canonical snapshot. Sparse internalization uses the same header representation through `internalizeAction` and `bendbsv_wallet_internalize_action_at_heights`.

## Wallet Distribution Transactions

JS `consumer.buildDistribution` and C `bendbsv_build_distribution` create an unsigned draft over the supplied inputs. Sweep takes one destination. Split takes one input and two or more destinations. Consolidation takes at least two inputs and one destination. Bend rejects duplicate outpoints and outputs below the configured floor, deducts the estimated signed fee, and distributes the remainder in destination order. Use the existing BEEF and wallet action operations to verify funding, reserve inputs, and sign.

## BRC-177 Finite Protected Roots

The single-root adapter supports finite seconds, timestamp, and block-height labels, a single compressed-key P2PKH anchor, and a single P2PKH payment. The wallet monitors the root and anchor and immediately submits the exact presigned reclaim when a deadline or authorized early revoke is applicable and the status services report the anchor unspent. A proved winning reclaim credits a fresh wallet output. That output requires canonical inclusion for subsequent selection.

JS exposes `quoteProtectedPayment`, `sealProtectedPayment`, and `advanceProtectedPayment`. Native callers use `bendbsv_wallet_nosend` or its session equivalent with the following ordered fields. Integers are little-endian, and outpoints use a wire-order transaction ID followed by a four-byte output index.

| Command | Fields | Result |
| --- | --- | --- |
| Quote | payment amount (8), sat/kB (4), output floor (8), recipient script, reclaim script, expiry label, time (8), best height (8) | Anchor value (8) and reclaim output value (8) |
| Seal | WST state, expiry label, time (8), best height (8), processor accepted (1), anchor (36), anchor script, signed root, signed reclaim, amount (8), sat/kB (4), floor (8), recipient script, reclaim script, funding BEEF, sparse SPV policy (5), policy fee (8), finality height (8), finality MTP (8), followed by canonical header triples | Directive (1), WST blob, protected record blob |
| Advance | WST state, protected record, time (8), best height (8), revoke and observation bytes | Directive (1), WST blob, protected record blob |
| Prepare | Same fields as Seal, with an unsigned root and a presigned internal reclaim | Directive (1), WST blob, signable protected record blob |
| Can sign | WST state, protected record, time (8), best height (8) | Empty payload on success |
| Complete | WST state, protected record, time (8), best height (8), input 0 unlocking script, funding BEEF, sparse SPV policy (5), policy fee (8), finality height (8), finality MTP (8), followed by canonical header triples | Directive (1), WST blob, released protected record blob |
| Quote callers | Quote fields, ordered caller input descriptors, WST state, caller BEEF, sparse SPV policy and canonical header triples | Anchor value (8), reclaim value (8), caller input total (8) |
| Prepare callers | Prepare fields, with descriptors in place of the draft and merged anchor and caller BEEF | Directive (1), WST blob, signable protected record blob |
| Complete callers | Complete fields, with the BRC-100 sign payload in place of the input 0 script and merged anchor and caller BEEF | Directive (1), WST blob, released protected record blob |

For advance observations, use 0 for unknown, 1 for a checked unspent anchor with no observed root acceptance, and 2 for root acceptance. Directives 0 through 5 mean hold, submit reclaim, root won, reclaim won, another spend won, and unreleased anchor returned. Blobs use a two-byte length. Commit WST and the opaque record together before releasing root bytes or submitting any reclaim. The record contains the presigned reclaim and belongs in authoritative wallet storage. Feed canonical mined proofs through `observeMined` and reconcile saved chain evidence before advancing. For two-phase signing, call `prepareProtectedPayment`, persist both blobs, and return only the unsigned root and funding evidence. Check `canSignProtectedPayment` before invoking custody and call `completeProtectedPayment` with the resulting unlocking script and fresh evidence. Publish no root or reclaim bytes from the private record during preparation. The host owns the trusted clock, processor observations, approvals, and submission retries.

`beginProtectedPublication` (native subcommand 9) takes WST, record, Unix time, canonical height, requested txid and explicit consent (1 byte). Persist the returned transition with the exact submission intent before calling the processor. The resulting `publishing` phase holds reclaim while the outcome is uncertain. Advance observation 3 represents terminal rejection tied to that exact submission. A timeout or missing transaction status keeps the fence in place.

`planProtectedBatch` (native subcommand 10) takes WST, a list of bound roots, topologically ordered signed children, requested txids, supporting BEEF, Unix time, canonical height and the sparse SPV policy and header fields used above. Each list starts with a one-byte count and uses two-byte-length blobs. The reply contains a two-byte-count blob list. Each member blob holds its 32-byte txid, a two-byte root count and those 32-byte root IDs. This profile supports finite satoshi batches with P2PKH outputs and SIGHASH_ALL child spends. Bend validates the package and returns the requested ancestor closure in submission order. The caller coordinates authorization, CAS persistence and processor observations.

For two-phase local batch children, use `planProtectedChildSigning` (native subcommand 17). Bend checks the exact unsigned P2PKH draft against the retained graph, verified BEEF, inherited deadlines and the wallet-held script at input 0. Preparation returns the draft commitment, proved sources and inherited root IDs. Completion requires the same commitment and an indexed BRC-100 signing payload with `noSend` and empty `sendWith`. Bend verifies every unlocking script and returns the exact signed transaction. In C, pass WST, counted root records, counted signed children, draft, held locking script, commitment, signing payload, BEEF, time, height and sparse SPV fields. Leave the commitment and signing payload empty for preparation. The reply starts with the 32-byte commitment, then a two-byte-length transaction blob, a two-byte count of prevouts (each an eight-byte value and a two-byte-length script blob), and the counted root IDs.

To sign from a foreign delivery or a mixed graph, pass `delivery: { network, roots, ancestors }` to `planProtectedChildSigning`. Bend verifies the signed foreign policies, the signed predecessors and any local roots before checking the draft. Native subcommand 18 inserts the network byte, counted foreign root records, and counted foreign ancestors after the time and height in subcommand 17. The policy input uses the same record format as `planProtectedDelivery`. Preparation and completion return the same fields as subcommand 17.

Protected batch planning, delivery, and child signing accept `tokenAdmissions` for baseline binary 1Color value transfers. The host supplies authenticated overlay facts as exact pairs of source outpoint and asset issuance outpoint. Before obtaining the facts, `describeProtectedTokens` (native subcommand 19) accepts a counted list of explicit source outpoints and BEEF. It returns each source outpoint, its asset outpoint, and its eight-byte token quantity. The planner verifies BEEF against canonical headers and checks the source, fixed deploy, token conservation, carrier satoshis, and inherited deadlines. Subcommands 10 and 15–18 accept the optional counted admission list after the SPV policy fields and before the header triples. Both lists use a one-byte count and two-byte-length rows. Describe rows hold one 36-byte outpoint. Admission rows hold two 36-byte outpoints. Hashes use internal byte order, and outpoint indices use four-byte little-endian encoding.

`protectedLifecycleMessage` (native subcommand 11) takes WST, a bound signed root record, the network byte (0 mainnet or 1 testnet), and optional compressed signer and DER signature fields. Supply empty fields to obtain the canonical message for custody. Supply both completed fields to verify the signature against the same root facts before storing or handing off the statement. Signers use the reserved BRC-42 invoice `2-p nosend lifecycle-1` with counterparty `anyone`.

`mergeProtectedPayment` (native subcommand 12) takes local WST, the local record or an empty field, authenticated peer WST, the peer record, and a one-byte pending revocation flag. The reply holds a one-byte merged revocation flag, a WST blob and a protected record blob. The host authenticates the peer and commits the returned state and record in the same CAS. Bend checks the original deadline, anchor, exact reclaim and either the exact signed root or matching unsigned draft. The merge preserves signature exposure, reclaim intent and unresolved publication. Peer chain observations never grant credit. A peer-supplied exposed anchor missing from the destination is recorded as a spent output without chain evidence. A peer-supplied unsigned root requires a locally available anchor.

`mergeProtectedIntent` (native subcommand 13) takes the local intent digest, local outcomes in ancestor-closure order, peer intent digest and peer outcomes in that same order. The host authenticates both ordered manifests and computes their digests from the immutable batch and the requested and ordered transaction IDs. An empty local outcome vector denotes a new intent. Outcome bytes 0–4 encode queued, uncertain, accepted, rejected and expired. Bend rejects conflicting intent digests and mismatched member counts when both stores have the intent. A peer acceptance is sticky. An uncertain attempt stays uncertain when merged with a queued, rejected or expired attempt. The reply contains one outcome byte per member and carries no chain credit.

`protectedPublisherFence` (native subcommand 14) takes the opaque shared slot, the 32-byte transaction ID, a fresh 32-byte attempt ticket for a claim or the exact retained ticket for resolution, and two command bytes. Commands 0–2 mean claim, accept and reject. Routes 0–2 mean root, reclaim and child. The reply starts with a one-byte grant flag followed by the next opaque slot. Roots and reclaims share an anchor slot. A child claims slots for all of its inputs in one CAS. A denied claim may still record a revocation. Persist every slot change with linearizable CAS. Only a successfully committed claim permits a submission. The host supplies processor evidence tied to the exact transaction and attempt and applies the ordinary Bend lifecycle and proof checks before requesting a claim.

Reclaim commands 3 and 4 record a mined reclaim or claim a retry after its confirming block detaches. Both append an eight-byte little-endian height and a 32-byte canonical block ID to the command. Retry also appends the 32-byte ID of the detached block. The host supplies a spend proved against the canonical archive for command 3. Command 4 uses the verified replacement header at the stored height and the same reclaim transaction. The successful CAS consumes that confirmation and assigns a new ticket. Replaying the detached block cannot reacquire the attempt. Every coordinated publisher uses the same verified header authority.

`planProtectedDelivery` (native subcommand 15) takes the receiver network byte, a list of foreign root carriers, ordered foreign ancestors, ordered local children, requested local TXIDs, supporting BEEF, Unix time, canonical height and the sparse SPV policy and header fields. The lists use the same one-byte count and two-byte-length blobs as subcommand 10. Each carrier contains nine two-byte-length blobs in order: signed root transaction, wire-order root TXID, anchor outpoint, three bytes for statement network/expiry mode/known acceptance, eight-byte deadline, exact canonical JSON statement bytes, compressed signer key, DER signature and independently trusted signer key. The expiry mode is 0 for timestamp, 1 for block height and 2 for the unsupported `never` mode. The boolean acceptance bit comes from the receiver’s trusted processor or canonical verified inclusion. The reply uses the same ordered member and root-ID format as subcommand 10. Bend accepts requests for local children and returns foreign predecessors as evidence in the closure. The host publishes only locally authorized members.

For a mixed delivery, pass `local: { state, rootRecords }` to `planProtectedDelivery`. Native subcommand 16 uses the same fields as subcommand 15 and inserts the local WST and counted list of local root records after canonical height. Bend checks the local anchor bindings, verifies the combined outpoint graph and returns every inherited root ID. Time and height expiries are evaluated separately. Requests may name an owned root or a local child. Foreign ancestors remain evidence, and an already accepted root's deadline no longer blocks its descendants.

Each caller descriptor is a wire-order transaction ID (32), output index (4), and unlocking-size estimate (4). The wallet anchor comes first, followed by the descriptors in request order. Mixed completion takes one indexed script per input without sequence overrides. The payload must set `noSend` and leave `sendWith` empty. Bend validates all scripts against the proved prevouts and checks the final serialized size against the reserved fee budget. Caller inputs must be external to the wallet working set. The fixed payment profile has one recipient and no change, so it rejects contributions greater than the requested amount plus the estimated fee.

## Canonical Spend Observations

- C `bendbsv_wallet_observe_mined` and JS `wallet.observeMined` verify subject-bound Atomic BEEF against the caller's verified canonical headers. Bend records funding inclusion for matching outputs and the mined spender for matching input outpoints.
- C `bendbsv_wallet_reconcile_chain` and JS `wallet.reconcileChain` check saved anchors against the current canonical snapshot. Evidence above the tip or at a replaced block is removed. An omitted header below the tip fails the transition. Local reservations and signed spends survive reorgs.
- C `bendbsv_wallet_balance_breakdown` and JS `wallet.balanceBreakdown` return confirmed and pending totals for available outputs, optionally scoped to a basket. Pending outputs require verified funding evidence at spend time. Callers reconcile against the canonical tip before reading current balances.
- State without evidence retains its `WST1` encoding. Persist `WST2` bytes atomically alongside the normal wallet metadata and outbox whenever observations are present.

## Scoped Working-Set Durability (`WST1`, `WST2`, and `EVS1`)

Wave 2 separates deterministic protocol transitions from host persistence and key custody (see [planning/WALLET-ARCHITECTURE.md](../../planning/WALLET-ARCHITECTURE.md)):

- Callers project only the **scoped working set** (drafts, released references, relevant tracked UTXOs, `noSend` txids) into canonical wallet state bytes. `WST1` covers the original state. `WST2` also stores proved funding and spend observations by block height and ID.
- BendBSV returns `(nextState, response, events_EVS1)` (`Broadcast`, `StoreInternalized`, `NoSend`, `SendWith`) without touching I/O.
- `createAction`, `signAction`, and `abortAction` take **zero private keys**, supporting both local custody and isolated/delegated hardware signers.
- The host wallet runtime persists `nextState` and outbox entries atomically via compare-and-swap (CAS), then drains outbox side effects idempotently across crashes and retries.

## Build and Verify

From the repository root in an x86-64 Ubuntu 24.04 shell (or WSL2) with Bend 2.0.40, Clang 18, and Node 22:

```sh
python3 adapters/consumer/build.py --out .scratch/consumer-wave2
python3 conformance/consumer-artifacts/verify.py \
  --c-prefix .scratch/consumer-wave2/c \
  --js-prefix .scratch/consumer-wave2/js
```

For WSL2 runs using Windows Node, pass `--wsl-node /mnt/<drive>/.../node.exe`.

The external gate checks:
- Exact C archive export table (`104/104` `bendbsv_*` symbols: 50 one-shot, 50 persistent-session, and 4 session lifecycle functions; zero leaked internal symbols).
- `21/21` ABI v1 raw/SPV receipt cases (C == JS parity) + `8/8` C fault controls + `4/4` accounting controls.
- Shared C/JS mainnet difficulty fixtures covering historical retargets, EDA, CW-144, exact chainwork, and rejection of a linked header with an invalid target.
- Wave 1 dual C/JS parity suite (`wave1_c.c` == `wave1_js.mjs`).
- Wave 2 dual C/JS parity suite (`wave2_c.c` == `wave2_js.mjs`) covering BRC-43, BRC-77, BRC-78, and full BRC-100 `createAction`/`abortAction`/`signAction`/`internalizeAction`/`listOutputs`.
- Headless two-wallet end-to-end acceptance harness (`wave2_wallet_e2e.mjs`) verifying local custody, an isolated/delegated signer double, atomic CAS commit, simulated crash/restart with transient broadcast retry, recipient BRC-29 `internalizeAction` + `listOutputs`, and 6 negative controls.
- Wave 4 C99 persistent session suite (`wave4_session_c.c`) verifying persistent worker reuse (`spawns=1`), explicit reset, 6 session fault/deadline controls with buffer preservation, 4-thread concurrent stress (300 calls), and zero leaked file descriptors.

On Windows, `pwsh -NoProfile -File scripts/build.ps1 -Out .scratch/dist -ConsumerArtifacts` stages the modular v2 ESM surface with both `consumer` and `wallet` exports and the C99 package under `native/`, runs the full external gate, and records artifact hashes in `build-report.json`.

## Using the JavaScript / TypeScript Package (0 npm dependencies)

The staged `js/` directory is a self-contained ESM package (`package.json`, `index.mjs`, `index.d.ts`, `esm/consumer.{mjs,d.ts}`, `esm/consumer_core.mjs`, `esm/wallet.{mjs,d.ts}`, `esm/wallet_core.mjs`) with `"dependencies": {}`:

```ts
import { consumer, wallet } from './js/index.mjs';

const pub = wallet.brc43Derive({
  securityLevel: 2,
  protocolName: '3241645161d8',
  keyId: 'pref01 suff02',
  counterparty: recipientPub33,
  forSelf: false,
  wantPrivate: false,
  privateKey: senderIdPriv32,
});
if (pub.status !== 'ok') throw new Error(pub.status);

const lock = consumer.p2pkhLockScript(consumer.hash160(pub.publicKey).digest);
```

Every call returns a discriminated union (`{ status: 'ok', ... } | { status: ErrorStatus }`).

## Using the C99 Package (0 external libraries)

The staged `c/` install contains `include/bendbsv.h`, `lib/libbendbsv.a`, `libexec/bendbsv-worker`, and `libexec/bendbsv-wallet-worker`. Link `libbendbsv.a` with `-pthread` into any C99/C++ application:

```c
#include <bendbsv.h>

uint8_t child_pub[33];
size_t out_len = 0;
bendbsv_status st = bendbsv_brc43_derive(
    wallet_worker_path, 2, "payments", "inv-1",
    BENDBSV_CP_SELF, NULL, 0, 0, 0, priv32,
    child_pub, sizeof child_pub, &out_len);
if (st != BENDBSV_OK) { /* handle typed error */ }
```

- All inputs are borrowed; callers own output buffers (no heap allocations required for one-shot calls).
- Variable-length C entry points report the required size via `*out_len` and return `BENDBSV_BUFFER_TOO_SMALL` when a caller buffer is too small.
- **One-shot calls** (`bendbsv_*`) spawn a fresh isolated child worker with a 5-second monotonic deadline and clean resource reclamation (`waitpid`, zero leaked FDs).
- **Persistent sessions** (`bendbsv_session_open` / `bendbsv_session_*` / `bendbsv_session_reset` / `bendbsv_session_close`) keep one reusable `bendbsv-worker` and/or `bendbsv-wallet-worker` alive across calls to amortize spawn cost on Linux desktop/server wallets while remaining thread-safe, keeping the host store authoritative, enforcing per-call monotonic deadlines, and tearing down poisoned workers cleanly on any fault.

## Release Packaging (npm `.tgz` + C99 `.tar.gz`)

Build deterministic, reproducible release archives (`bendbsv-core-<version>.tgz`, `libbendbsv-<version>-x86_64-linux-gnu.tar.gz`, `SHA256SUMS`, and `release-manifest.json`) and verify them from a clean extracted temp directory outside the repository:

```sh
python3 adapters/consumer/package_release.py \
  --out .scratch/release-v2.0.0 \
  --version 2.0.0 \
  --check-reproducible

python3 conformance/consumer-artifacts/verify_release.py \
  --release-dir .scratch/release-v2.0.0
```

For WSL2 runs using Windows Node, pass `--wsl-node /mnt/<drive>/.../node.exe` to `verify_release.py`.

For a draft with caller-supplied inputs, use JS consumer.buildTxWithRequired or C bendbsv_build_tx_with_required. The first requiredInputCount sources keep their supplied order. Bend selects any supplemental inputs and quotes the fee and change. Use beefSourceOutputs or bendbsv_beef_source_outputs to decode the amount and locking script at specific outpoints in bare BEEF. Verify the package against canonical headers first. The wallet create and sign operations verify the funding and scripts before spending.

Pass `initialSpends` to JS `wallet.createAction` to include supplied unlocking scripts in the stored draft. For C, append an optional little-endian u16 count and the same indexed spend entries used in the sign payload (u32 input index, u16-length script, optional sequence tag and value) after the create payload's send-with list. Existing create payloads remain valid. Bend rejects invalid indices and duplicates during creation, then verifies all scripts and conservation when completing the draft.

### Returning BRC-100 create and sign results

A wallet host prepares a fresh opaque reference, authenticates the caller and owns the state. The low-level Create operation always reserves a draft. The host implements the application result choice from BRC-100 lines 681–780. These operations share the typed engine's [Atomic BEEF constructor](../../pkgs/wallet/action_package100.bend).

1. For deferred signing (explicit `signAndProcess: false` or pending unlocking script length), pass the **exact successful post-create state** and its funding BEEF and chain view to JS `wallet.signableTransaction({ state: created.nextStateBytes, inputBeef, spv })` or C `bendbsv_wallet_signable_transaction` (operation 52). This projects the last appended pending draft before any later transition. The C reply contains a little-endian u16 reference length, binary reference, then partial Atomic BEEF. JS returns `signableTransaction: { reference, tx }` with the same bytes. At the application boundary base64-encode the reference. Retain the state, funding and authenticated owner privately. Do not send the wallet state to the application.
2. The caller can obtain the draft bytes from the partial packet via `atomicSubject`, determine prevouts via `txInputOutpoints`, and obtain amounts and scripts from the decoded BEEF via `beefSourceOutputs`. The host decodes the caller's returned reference and checks ownership before using it with `signAction` or `abortAction`.
3. For immediate completion run Sign on the candidate state in the same atomic wallet operation. On either completion path, `signedTx` is the raw transaction for the outbox. Return its display-order TXID alone if `returnTXIDOnly` is true. Otherwise also return `tx` from JS `wallet.actionBeef({ rawTx: signed.signedTx, inputBeef, spv })` or C `bendbsv_wallet_action_beef` (operation 53). Package only after successful signing. Packet construction alone does not verify signatures. Fail without committing state or outbox if a required projection fails.

JS projection accepts dense or sparse headers. The C projection helper takes dense headers. The internal binary APIs do not decide publication policy or authorization and do not submit transactions. See [the two-wallet client](../../conformance/consumer-artifacts/wave2_wallet_e2e.mjs) for a returned-payload signing example.

Publish an ordinary held BRC-100 batch without creating a transaction using JS `wallet.releaseHeldActions` or C `BENDBSV_NOSEND_RELEASE_HELD` (subcommand 20). Supply WST plus the counted internal-order TXIDs. The native TXID field is a little-endian u16 count followed by 32 bytes per TXID. Bend rejects empty, unknown or duplicate entries and batches that omit a held parent. Persist the returned wallet state atomically with the host's publication intent. This transition releases held state for the named transactions.

### Modular JS/TS Sub-Exports (`@bendbsv/core`)

- `@bendbsv/core` — combined `{ consumer, wallet }` surface.
- `@bendbsv/core/consumer` — core crypto, scripts, tx builder, and SPV only (`0` wallet core bytes loaded).
- `@bendbsv/core/wallet` — BRC-43/44, BRC-77/78, and scoped BRC-100 wallet engine only.
- `@bendbsv/core/capabilities.json` — machine-readable capability, target-limit, and host-assumption manifest.

### C99 `pkg-config` and CMake Integration (`libbendbsv`)

The C99 release archive ships relocatable build metadata under `lib/pkgconfig/bendbsv.pc` and `lib/cmake/BendBSV/BendBSVConfig.cmake`:

```sh
# pkg-config (relocatable to any extracted prefix)
PKG_CONFIG_PATH=/opt/bendbsv/lib/pkgconfig \
  clang -std=c99 -O2 app.c $(PKG_CONFIG_PATH=/opt/bendbsv/lib/pkgconfig pkg-config --cflags --libs bendbsv) -o app
```

```cmake
# CMake (pass -DCMAKE_PREFIX_PATH=/opt/bendbsv)
find_package(BendBSV 2.0 REQUIRED)
target_link_libraries(app PRIVATE BendBSV::bendbsv)
# Worker paths: ${BENDBSV_WORKER_PATH} and ${BENDBSV_WALLET_WORKER_PATH}
```

## Resource Limits & Trust Boundaries

See [CAPABILITIES.md](CAPABILITIES.md) and [capabilities.json](capabilities.json) for the complete capability matrix, target/hardware support limits (including why constrained/no-MMU hardware uses the companion-signer pattern rather than direct-link Bend), and host-adapter obligations.

- **Limits:** `rawBytes`: `65,536`; `receiptBytes`: `131,072`; `dataBytes`: `64,512`; `replyBytes`: `65,024`; `headers`: `256`; `sequences`: `1,024`; `scriptWork`: `4,096`; `buildSources` / `buildRecipients`: `64`.
- **Host responsibilities:** Networking, persistent state storage (CAS + outbox), OS/WebCrypto CSPRNG entropy, authenticated chain anchors/headers, clocks, and key custody remain caller inputs. See [planning/CONSUMER-ARTIFACTS.md](../../planning/CONSUMER-ARTIFACTS.md) and [planning/WALLET-ARCHITECTURE.md](../../planning/WALLET-ARCHITECTURE.md) for the delivery architecture.

### BRC-42 signer boundary

For the same invoice, the sender calls `brc42DerivePublic(a, B, invoice)` and
the recipient calls `brc42RecipientPublic(b, A, invoice)`. Lowercase denotes
a 32-byte master secret and uppercase denotes its SEC public key. Both return
the recipient's compressed child public key. After authorizing the exact
operation, protocol, counterparty and message, the recipient can call
`brc42SignDigest(b, A, invoice, digest)` with the 32-byte digest. It returns
low-S DER without a Bitcoin sighash byte. The C variants take the same
inputs with explicit byte lengths and support persistent sessions. The
invoice limit at these interfaces is 64,512 bytes. Empty text is permitted.
Case, whitespace and Unicode composition are significant. Malformed UTF-8
is rejected. Protocols requiring raw binary data must use their specified
byte-level operation. These primitives do not authorize requests.

The low-level C and JS packages are trusted signer components. A caller that can import them and access secret material can derive private scalars or sign directly. Isolate the key store, worker transport and raw cryptographic functions from applications. Authenticate the application, authorize its protocol and counterparty, and return only the requested public result. Never sign a transaction or message directly with the master identity key. With the public counterparty `anyone`, a single exposed child scalar and its public tweak reveal the master key. Identify the signing child and confirm separation before accepting funds.

Pass well-formed UTF-8 invoice bytes, with explicit length in C. JS also accepts strings and rejects lone surrogates. Embedded NUL is data. The typed Bend signature guard rejects a derived scalar equal to the identity. Hosts using the lower-level signing primitives must enforce separation themselves.

### BRC-100 listing

The typed engine and JS listOutputs helper default to ten results. Pass rows in stable oldest-first order. Bend filters and deduplicates before applying direction and slicing. JS offset -1 starts with the newest result and -2 skips one from that end. The supported skip count is a U32.

The low-level C query packet has a permission byte followed by a mode byte, little-endian U32 limit and little-endian U32 skip count. Mode bit 0 selects all tags instead of any. Bit 1 selects newest-first. Other bits are invalid. For negative offsets set bit 1 and encode the skip count as -(offset + 1). Encode limit 10 and skip 0 by default. Use a matching worker build because older workers interpret the mode differently. This packet format is internal to the bridge.

For typed Bend listOutputs, supply wire-order transaction IDs in output and action rows. Scripts and custom instructions come from tracked wallet outputs, labels from the corresponding action, and tags from the selected row. Set the method context to ListingEvidence containing BEEF v2 and supply a trusted chain view when requesting entire transactions. A nonempty page without the required transactions fails. The returned aggregate contains the page subjects and their dependency closure, with proof indices remapped. A retained Merkle proof can still contain sibling hashes.

For a nonempty authorized page, call JS `pageBeef({ rows, beef, spv })` or C `bendbsv_wallet_page_beef` with the matching worker. Operation 49 takes packed rows (the listOutputs reply from byte offset 12, including the row count), BEEF v2 and the chain view. JS supports dense headers or sparse canonical entries. C takes dense headers. The usual receipt and response size limits apply. The result is a single BEEF package. Skip this operation for an empty page or when entire transactions were omitted.

The host must authorize the page before fetching evidence and maintain a consistent wallet snapshot through delivery. The extractor verifies the selected outputs against supplied evidence. It cannot establish ownership, permission or the freshness of host-supplied anchors.

The typed listActions engine expects the host to supply ActionHistory for each row, including full stored details. It projects optional fields according to the request. For index selection use JS `listActions` or C `bendbsv_wallet_list_actions` with an explicitly authorized, ordered snapshot of unique transaction IDs, unsigned amounts and labels. The host retains real action records and projects fields for the selected IDs from the same snapshot. Time and status predicates are disabled. The bridge returns no synthetic transaction details.

Operation 50 encodes permission (0 authorized, 1 prompt required, 2 denied), a mode byte, U32 limit (default 10), U32 nonnegative offset, filter labels and a U16 row count. Mode bit 0 selects label matching (0 any, 1 all), bit 1 enables the optional per-row createdAtMs column, and bit 2 (value 4) requests BRC-153 labels. Modes 0–7 are valid; modes 0–3 keep the legacy reply byte-for-byte. Each row carries 32 wire-order txid bytes, U64 satoshis and labels, then the createdAtMs flag/field when bit 1 is set, then — when bit 2 is set — the row's stable reference as a blob (U16 byte length + exact bytes; zero length counts as missing). Each label list starts with a U16 count and each UTF-8 label with a U16 byte length. All integers are little endian. The legacy reply contains U32 total matches, U16 page count and the corresponding 32-byte IDs. The bit-2 reply instead contains U32 total matches followed, per selected row, by the 32-byte txid and its projected labels (U16 count + blobs): ordinary labels with any forged `reference ...` entries removed, plus exactly one appended wallet-authored `reference <lowercase hex>` label derived from the supplied reference bytes. If any selected row in bit-2 mode lacks supplied reference bytes, the whole reply is the single status byte 42 (`BENDBSV_MISSING_REFERENCE` / JS status `'missing-reference'`) with no partial rows; unselected incomplete rows do not fail, and label-disabled calls never consult references. Malformed framing (truncated blob, length overrun, trailing bytes) replies with status byte 1. Keep each query within MAX_REPLY_BYTES. Hosts splitting a larger snapshot must preserve global offset, limit and totals. The JS `listActions` helper takes `includeLabels` (default false) and per-row optional `reference` bytes; C callers pass the same packet to `bendbsv_wallet_list_actions` and interpret status 42 via `BENDBSV_MISSING_REFERENCE`.

Operation 51 (`atomicSubject` or `bendbsv_wallet_atomic_subject`) extracts the serialized subject transaction from Atomic BEEF. Use only for presentation after verification. Extraction alone establishes neither chain inclusion nor ownership.

### BRC-43 key IDs and restore compatibility

Use `bendbsv_brc43_derive_bytes` or `bendbsv_session_brc43_derive_bytes` for explicit UTF-8 lengths including embedded NUL. The C string APIs stop at the first NUL. JS callers supply well-formed Unicode. Keep the original key ID unchanged, including case, spaces and composition. Only the protocol name is normalized.

Before upgrading a wallet with historical non-ASCII key IDs, retain backups, derivation metadata and known output scripts. Earlier structured exports encoded each UTF-8 octet again as a Unicode character. In an isolated signer, compare the corrected public script with the recorded script. For legacy recovery, reproduce the old input by mapping each original octet to the corresponding U+0000 through U+00FF character before UTF-8 encoding. Account for truncation in old C string calls. Verify the script before recording the derivation version per output. There is no automatic migration. Restrict raw private derivation to the protected signer.

### BRC-52 certificate lifecycle

Use `certificates` from `@bendbsv/core/wallet` or
`bendbsv_wallet_certificate` from `bendbsv.h`. The wallet host authenticates the
issuer or master-keyring revealer, obtains a current outpoint observation, supplies
fresh entropy, and grants disclosure for the actual origin, exact BRC-52 binary,
verifier and field names. Keep the private key, pending transcript, master
envelope and disclosure grant in trusted wallet custody. Persist the original
binary, the returned envelope and the authenticated revealer together after
successful admission. For issuance, the revealer is the authenticated issuer.
Use the original BRC-52 binary to preserve exact signed field order.

For C, choose a numeric selector and pass the byte fields in the
following order. An empty field uses a zero length. Keys use compressed SEC
form and the private scalar is 32 bytes. Tables use canonical CompactSize for
the entry count, each UTF-8 name length and each value length. An outpoint
observation is one status byte (0 unknown, 1 unspent, 2 spent), four output-index
bytes in little-endian order, then the 32 signed txid bytes. An empty observation
means unknown. The optional disabled type allowance contains the exact 32-byte
type ID.

| C selector | Fields | Success payload |
|---|---|---|
| 0 Inspect | BRC-52 binary | 32-byte type and serial, 33-byte subject and issuer, 32-byte txid, 4-byte LE index, encrypted field table, DER signature |
| 1 Direct | Binary, raw master-wrap table, revealer, authenticated revealer, private scalar, trusted issuer, observation, disabled type allowance | BRC-52 master envelope |
| 2 Prepare issuance | Type, issuer, 16-byte salt, field table, private scalar. Each field value contains 32-byte key, 32-byte field IV, 32-byte wrap IV and UTF-8 plaintext | Type, subject, issuer, raw 48-byte client nonce, CompactSize-length-prefixed encrypted field table, raw master-wrap table |
| 3 Complete issuance | Binary, retained prepare payload, authenticated issuer, raw 48-byte server nonce, private scalar, trusted issuer, observation, disabled type allowance | BRC-52 master envelope |
| 4 Disclose | Binary, master envelope, authenticated revealer from storage, verifier, origin, allowed origin, allowed binary, allowed verifier, requested field table with 32-byte IV values, allowed field table with empty values, private scalar, trusted issuer, observation, disabled type allowance | Raw verifier-wrap table |
| 5 Serialize | Type, serial, subject, issuer, 4-byte LE index plus txid, ordered encrypted field table, signature | BRC-52 binary |

The JS API frames these inputs from typed requests. Its structured certificate
contains Base64 type and serial, hex identity keys and DER signature, the
`txid.vout` outpoint, and the unchanged encrypted field strings. The wallet
host sends only the prepared issuance request to the authenticated issuer.
