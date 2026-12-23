# BendBSV Consumer Bridge — Capabilities, Support Limits, and Host Assumptions

This document specifies the exact capabilities, target/hardware support limits,
resource bounds, and host-adapter obligations for the BendBSV ABI v1 consumer
packages:

- **JavaScript / TypeScript (`@bendbsv/core`):** zero npm runtime dependencies,
  pure ESM + `.d.ts` with modular sub-exports (`@bendbsv/core`,
  `@bendbsv/core/consumer`, `@bendbsv/core/wallet`,
  `@bendbsv/core/capabilities.json`).
- **Native C99 (`libbendbsv`):** pure C99 + POSIX libc (`-pthread`), shipping
  `include/bendbsv.h`, `lib/libbendbsv.a`, `libexec/bendbsv-worker`,
  `libexec/bendbsv-wallet-worker`, `lib/pkgconfig/bendbsv.pc`, and
  `lib/cmake/BendBSV/BendBSVConfig.cmake`.

Both packages execute the exact same pure-Bend implementations checked against
the pinned BRC specifications. For repository-wide formal proof, Lean 4 kernel,
and per-clause assurance ledgers, see
[planning/RELEASE-REVIEW.md](../../planning/RELEASE-REVIEW.md),
[planning/KERNEL-RESULTS.md](../../planning/KERNEL-RESULTS.md), and
[planning/WALLET-ARCHITECTURE.md](../../planning/WALLET-ARCHITECTURE.md).

---

## 1. Capability Matrix (ABI v1 — 141 C99 Symbols: 69 One-Shot + 68 Session + 4 Session Lifecycle)

### 1.1 Core Primitives, Scripts, Tx Builder, and SPV (`@bendbsv/core/consumer` / `bendbsv-worker`)

| Capability | Op | JS/TS (`@bendbsv/core/consumer`) | C99 (`bendbsv.h`) | Pinned BRCs / Specs | Gate Verification |
|---|---:|---|---|---|---|
| Raw tx decode & txid | 1 | `inspectRawTx` | `bendbsv_inspect_raw_tx` | BRC-12 | Oracle vectors, C==JS parity, fault & cap controls |
| Strict SPV receipt check | 2 | `verifyReceipt` | `bendbsv_verify_receipt` | BRC-9, BRC-62, BRC-67 | Positive/negative receipts, C==JS parity, accounting controls |
| General SPV / BEEF check | 15 | `verifySpv` | `bendbsv_verify_spv` | BRC-9, BRC-62, BRC-67 | Mined + unmined SPV vectors, C==JS parity |
| Expected mainnet difficulty | 23 | `headerChainVerifyMainnetBatch` | `bendbsv_header_chain_verify_mainnet_batch` | SV Node mainnet retarget, EDA, CW-144 | Shared historical boundary and invalid-target fixtures |
| PoW header-chain & fork choice | 16, 17 | `headerChainVerifyBatch`, `headerChainCompareFork` | `bendbsv_header_chain_verify_batch`, `bendbsv_header_chain_compare_fork` | BRC-9, Bitcoin PoW | Mainnet blocks 0–3, competing-fork reorg & tie-break, C==JS parity |
| Height-addressed SPV | 18 | `verifySpvAtHeights` | `bendbsv_verify_spv_at_heights` | BRC-9, BRC-62, BRC-74, BRC-95 | Shared multi-height, missing, conflicting, tampered, and reorg-replaced fixtures |
| BEEF proof heights | 19 | `beefRequiredHeights` | `bendbsv_beef_required_heights` | BRC-62/74/95/96 | Checked V1/V2/Atomic input and deduplicated U64 heights |
| BEEF merge and Atomic codec | 20-22 | `mergeBeef`, `decodeAtomicBeef`, `encodeAtomicBeef` | `bendbsv_beef_merge`, `bendbsv_atomic_beef_decode`, `bendbsv_atomic_beef_encode` | BRC-62/95/96 | Common checked wire parser and V2 encoding |
| Cryptographic hashes | 3 | `hash`, `sha256`, `hash256`, `hash160`, `ripemd160` | `bendbsv_hash` | Bitcoin / BRC | Known test vectors, C==JS parity, buffer-size controls |
| secp256k1 public key | 4 | `publicKeyFromPrivate` | `bendbsv_public_key_from_private` | secp256k1, BRC-3 | Generator & invalid-scalar controls, C==JS parity |
| RFC 6979 low-S ECDSA | 5, 6 | `ecdsaSign`, `ecdsaVerify` | `bendbsv_ecdsa_sign`, `bendbsv_ecdsa_verify` | RFC 6979, BIP-62, BRC-3 | Roundtrip, wrong-key/tampered-digest controls, C==JS parity |
| BRC-42 protected signer | 7 (modes 0-3) | `brc42DerivePrivate` (signer only), `brc42DerivePublic`, `brc42RecipientPublic`, `brc42SignDigest` | `bendbsv_brc42_derive_private`, `bendbsv_brc42_derive_public`, `bendbsv_brc42_recipient_public`, `bendbsv_brc42_sign_digest` | BRC-42 | Derivation parity in consumer gate. Standalone `conformance/brc42/replay.sh` checks both roles and wallet signatures. |
| HMAC-SHA256 & AES-256-GCM | 8, 9, 10 | `hmacSha256`, `aesGcmEncrypt`, `aesGcmDecrypt` | `bendbsv_hmac_sha256`, `bendbsv_aes_gcm_encrypt`, `bendbsv_aes_gcm_decrypt` | RFC 4231, BRC-2 | RFC 4231 vectors, tampered-tag rejection, C==JS parity |
| HD keys & mnemonics | 11 | `hdMaster`, `hdDeriveChild`, `hdNeuter`, `mnemonicFromEntropy`, `seedFromMnemonic`, `brc157SeedFromMnemonic`, `brc75KeyFromMnemonic` | `bendbsv_hd_master`, `bendbsv_hd_derive_child`, `bendbsv_hd_neuter`, `bendbsv_mnemonic_from_entropy`, `bendbsv_seed_from_mnemonic`, `bendbsv_brc157_seed_from_mnemonic`, `bendbsv_brc75_key_from_mnemonic` | BRC-32 / BIP-32, BRC-75 / BIP-39, BRC-157 mnemonic import | BIP-32/39 vectors, hardened/neuter controls, C==JS parity |
| P2PKH scripts & ASM | 12 | `p2pkhLockScript`, `p2pkhUnlockScript`, `asmEncode`, `asmDecode` | `bendbsv_p2pkh_lock_script`, `bendbsv_p2pkh_unlock_script`, `bendbsv_asm_encode`, `bendbsv_asm_decode` | BRC-16, BRC-106 | Roundtrip & script vectors, C==JS parity |
| P2PKH Base58Check addresses | 12 (subops 4-7) | `p2pkhAddressEncode`, `p2pkhAddressDecode`, `p2pkhLockingScriptToAddress` | `bendbsv_p2pkh_address_encode`, `bendbsv_p2pkh_address_decode`, `bendbsv_p2pkh_locking_script_to_address` | BRC-16 | Network/checksum/leading-zero vectors, C==JS parity |
| BRC-12 transaction frame | 30 | `txFrameDecodeExact`, `txFrameDecodeStream`, `txFrameEncodeRaw` | `bendbsv_tx_frame_decode_exact`, `bendbsv_tx_frame_decode_stream`, `bendbsv_tx_frame_encode_raw` | BRC-12 | 44-byte header, exact/stream, TXID binding, resource cap, C==JS parity |
| BRC-74 standalone BUMP | 70 | `bumpValidate`, `bumpCombine`, `bumpToJson`, `bumpFromJson`, `bumpTrim` | `bendbsv_bump_validate`, `bendbsv_bump_combine`, `bendbsv_bump_to_json`, `bendbsv_bump_from_json`, `bendbsv_bump_trim` | BRC-74 | Block 813706, full-U64 JSON roundtrip, odd-tail, combine/trim, C==JS parity (`conformance/brc74/replay.sh`) |
| BIP-143 sighash & tx builder | 13, 14 | `sighashDigest`, `buildTx` | `bendbsv_sighash_digest`, `bendbsv_build_tx` | BIP-143 / FORKID, BRC-221 | Real P2PKH spend signing, insufficient-funds control, C==JS parity |

### 1.2 Wallet Engine, BRC-43/44, and BRC-77/78 Messaging (`@bendbsv/core/wallet` / `bendbsv-wallet-worker`)

| Capability | Op | JS/TS (`@bendbsv/core/wallet`) | C99 (`bendbsv.h`) | Pinned BRCs / Specs | Gate Verification |
|---|---:|---|---|---|---|
| BRC-52 certificate lifecycle | 56 | `certificates` | `bendbsv_wallet_certificate` | BRC-52 | Independent C/JS acquisition, challenge substitution and selective disclosure controls. The wallet host supplies storage, authentication, revocation and scope grants. |
| BRC-43/44 key derivation | 32 | `brc43Derive` | `bendbsv_brc43_derive` | BRC-43, BRC-44, BRC-29 | Levels 0/1/2, `self`/`anyone`/explicit, BRC-44 private-export block, C==JS parity |
| BRC-77 signed messages | 33, 34 | `brc77Sign`, `brc77Verify` | `bendbsv_brc77_sign`, `bendbsv_brc77_verify` | BRC-77 | Anyone & designated verifier, tamper & wrong-recipient controls, C==JS parity |
| BRC-78 encrypted messages | 35, 36 | `brc78Encrypt`, `brc78Decrypt` | `bendbsv_brc78_encrypt`, `bendbsv_brc78_decrypt` | BRC-78 | Counterparty roundtrip, `anyone`-key/wrong-recipient/tamper controls, C==JS parity |
| Scoped BRC-100 send lifecycle | 37, 38, 39 | `createAction`, `signAction`, `abortAction` | `bendbsv_wallet_create_action`, `bendbsv_wallet_sign_action`, `bendbsv_wallet_abort_action` | BRC-100, BRC-62, BRC-67 | Real Script + SPV verification, reservation/abort/CAS controls, C==JS parity, headless E2E |
| Scoped BRC-100 receive | 40 | `internalizeAction` | `bendbsv_wallet_internalize_action` | BRC-100, BRC-29, BRC-46, BRC-95 | Real Atomic BEEF SPV + BRC-29 `forSelf` + BRC-46 basket, C==JS parity, headless E2E |
| BRC-155 receive discovery hand-out/seen-marks | 57, 58, 59, 60 | eceiveDiscover\, eceiveAdopt\, eceiveAllocate\, eceiveUnsee\ | \endbsv_wallet_receive_discover\, \endbsv_wallet_receive_adopt\, \endbsv_wallet_receive_allocate\, \endbsv_wallet_receive_unsee\ (and session equivalents) | BRC-155, BRC-29 | Pure Bend transitions over RCV1 blobs; host persists candidate+wallet state atomically then adopts; failed-save/duplicate/reorg trace with altered controls |
| Permission-gated output query | 41 | `listOutputs` | `bendbsv_wallet_list_outputs` | BRC-100, BRC-73 | Basket/tag filter, permission-denied rejection, C==JS parity, headless E2E |
| Host-authorized basket release | 55 | `relinquishOutput` | `bendbsv_wallet_relinquish_output` and session equivalent | BRC-46, BRC-100 | Exact basket/outpoint transition, C/JS state parity and wallet restart controls |
| BRC-177 finite single-root prefund and reclaim | `bendbsv_wallet_nosend` | `quoteProtectedPayment`, `sealProtectedPayment`, `advanceProtectedPayment` | Protected P2PKH anchor, signed reclaim and deadline in Bend | Trusted host supplies processor acceptance, clock and proofs | Shared native and JS lifecycle vectors |
| Explicit input drafts and BEEF source lookup | `bendbsv_build_tx_with_required`, `bendbsv_beef_source_outputs` | `buildTxWithRequired`, `beefSourceOutputs` | Mandatory input order and supplemental selection in Bend | Source decoding, fee and change quote | Shared C and JS funding vectors |
| Sweep, split and consolidation drafts | `bendbsv_build_distribution` | `buildDistribution` | Wallet input selection and fees in Bend | Deterministic fee and output calculation | Shared C and JS distribution vectors |
| Canonical spend observations, reorg reconciliation and balances | `bendbsv_wallet_observe_mined`, `bendbsv_wallet_reconcile_chain`, `bendbsv_wallet_balance_breakdown` | `observeMined`, `reconcileChain`, `balanceBreakdown` | BRC-74/95 inclusion evidence and local wallet policy | Both exports use Bend transitions | M4 shared funding, spend, reorg and persisted state fixtures |
| Working-set & outbox codecs | — | `emptyWalletState`, `encodeWalletState`, `decodeWalletState`, `decodeAdapterEvents` | Canonical `WST1` / `WST2` and `EVS1` wire formats | Local durability contract | Byte-for-byte C==JS state/event parity, crash/restart E2E |

---

## 2. Target and Hardware Support Limits

| Target Profile | Supported Package | Qualified Baseline | Explicit Limits & Notes |
|---|---|---|---|
| **Node.js (Linux / macOS / Windows)** | `@bendbsv/core` (`.tgz`) | Node.js 22.x (`>=20.0.0`) | Pure ESM, `0` npm dependencies, does **not** use C worker binaries. Uses standard JS `BigInt`, `Uint8Array`, `DataView`, `TextEncoder`. |
| **Browser / Web Worker / Extension** | `@bendbsv/core` (`.tgz`) | ES2022+ (`BigInt`, `Uint8Array`, `TextEncoder`) | Pure deterministic computation only. Host supplies IndexedDB/storage, `crypto.getRandomValues`, networking, and UI/approval prompts. Import `@bendbsv/core/consumer` or `@bendbsv/core/wallet` individually to avoid loading unused modules. |
| **Linux Desktop / Server / Appliance (C99)** | `libbendbsv-x86_64-linux-gnu` (`.tar.gz`) | x86-64 GNU/Linux, glibc 2.39, Clang 18 (WSL2 qualified as dev host) | Pure C99 + `-pthread`. Supports both stateless one-shot worker calls and reusable thread-safe `bendbsv_session` handles (`bendbsv_session_open`/`close`/`reset`/`stats` + `bendbsv_session_*` across all 36 ops) with per-call monotonic deadlines, fault teardown, and automatic recovery. Generated Bend worker reserves ~8 GiB virtual address space (CPU only; **no GPU backend**). |
| **Constrained / Bare-Metal Hardware (MCU / No-MMU)** | Companion signer architecture only | Not qualified for direct-link Bend | Direct-link Bend execution is **not supported** on boards without x86-64 Linux POSIX process isolation and multi-GiB virtual address space. Hardware wallets pair as isolated signers with a host running BendBSV (see `wave2_wallet_e2e.mjs` delegated-signer pattern). |

---

## 3. Resource Caps (ABI v1 Local Policy)

| Limit | Value | Purpose |
|---|---:|---|
| `rawBytes` | `65,536` bytes | Upper bound on a single wire transaction (`inspectRawTx`, `sighashDigest`, `draftTx`) |
| `receiptBytes` | `131,072` bytes | Upper bound on multi-input Atomic BEEF / SPV package (`verifyReceipt`, `verifySpv`, `internalizeAction`) |
| `dataBytes` | `64,512` bytes | Upper bound on single message, hash, script, or BRC-77/78/AES-GCM payload |
| `replyBytes` | `65,024` bytes | Upper bound on framed worker reply (wallet state + response + `EVS1`, within `u16` wire frame) |
| `headers` | `256` headers | Maximum 80-byte block headers per SPV or header-chain branch |
| `mainnetStateBytes` | `5,957` bytes | Maximum resumable mainnet difficulty state with 147 header samples |
| `sequences` | `1,024` entries | Maximum explicit sequence terms per receipt check |
| `scriptWork` | `4,096` steps | Bounded BSV Script interpreter work budget |
| `buildSources` / `buildRecipients` | `64` each | Maximum funding sources and recipient outputs per `buildTx` call |
| C worker deadline | `5,000` ms | Monotonic per-call worker timeout in `libbendbsv.a` |

---

## 4. Host Adapter Assumptions (What Callers Must Supply)

BendBSV never performs I/O. Every wallet or application built on `@bendbsv/core`
or `libbendbsv` owns the following host boundaries:

1. **Cryptographic Entropy (CSPRNG):** Callers generate all private keys, BRC-77/78 `keyId`s, AES-GCM/BRC-78 IVs, coin-selection `secret`s, and BRC-29 derivation suffixes using OS/WebCrypto CSPRNG (`crypto.getRandomValues` / `getrandom(2)`).
2. **Scoped Persistence & Atomic CAS:** Callers persist wallet outputs, drafts, and outbox entries in their chosen database (IndexedDB, SQLite, Postgres), project only the bounded working set into `WST1` or `WST2`, and commit `(nextState, outboxEvents)` atomically with compare-and-swap (CAS).
3. **Outbox & Network Transport:** Callers execute emitted `EVS1` events (`Broadcast`, `SendWith`, `StoreInternalized`) idempotently across crashes and network retries.
4. **Authenticated Chain Anchors & Finality Context:** Callers supply trusted block headers, chain anchors, and finality height/MTP from their chosen header service or node. Supplying no anchor causes SPV and `internalizeAction` to fail closed with `untrusted-anchor`.
5. **Key Custody & Approval UI:** Callers own key storage (local encrypted keystore, enclave, or external hardware signer) and user/originator permission decisions passed into `listOutputs` and action creation. `createAction`, `signAction`, and `abortAction` never require private keys.
6. **Wall Clocks:** Any timestamps or locktime finality checks come from explicit caller inputs.

## BRC-207 fixed-deploy adapter

The C functions `bendbsv_wallet_color207` and `bendbsv_session_wallet_color207`
and JS `wallet.color207(fields)` use the same ordered byte fields. Successful JS
calls return `{status: 'ok', bytes}`. This is a **trusted host** API. Keep the
root, fresh decision, eligible inventory, chain state, nonce generation and
submission under wallet control. Never forward an application's fields directly.
The adapter reads a peer's capability. This subset does not entitle a wallet
to advertise revision 4.

Each call starts with two fields. Field 0 contains the method byte followed
by the decision byte (1 for an approved protected request, 0 otherwise).
Field 1 contains the exact BRC-205 version string. The complete attribute section must validate
before `brc207-color=4` enables the operation. Unknown attributes are ignored.
Missing or unsupported revisions and duplicate keys fail closed. Text fields are UTF-8. Binary txids use wire order.
Fields are bounded at 512 bytes except the version (2048 bytes) and source transaction (65536 bytes).

| Method | Fields after the first two | Result bytes |
|---|---|---|
| 0, inspect getVersion | None, decision 0 | Revision byte 4 |
| 1 or 2, getPublicKey | Root scalar (32 bytes), compressed peer (33 bytes), ISSUE prefix, suffix, exact protocol name | Compressed local (1) or peer (2) child. Level 2 and key ID color are fixed |
| 3, listOutputs | Root, peer, ISSUE prefix, suffix, value basket, raw fixed-supply deployment, currently admitted deploy txid | One eligible output at index 0. Txid, carrier satoshis and token units (each amount uint64 LE), then the locking script |
| 4, createAction | Same fields as 3, then recipient token locking script, fresh token change prefix and suffix, BRC-29 change prefix and suffix, fee in uint64 LE | Signed raw transaction. The caller retains the change tuples and processes the result |

For method 4 approve exactly one input and the final payment, change and fee.
The supported transfer pays a positive proper subset of units. Both token
outputs carry one satoshi each. Output 2 returns positive ordinary change.
The host must reserve the input, verify current admission for this wallet
and point, bind authorization to the exact request and persist changes
atomically. The admitted txid is a trusted statement about output zero,
not an overlay proof. Do not credit change before successful processing.
Authority, arbitrary plans, profiled payloads, multiple assets, legacy
issuance, attestation, automatic publication and inventory persistence
are outside this operation.
