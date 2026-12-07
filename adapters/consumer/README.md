# C99 and JavaScript/TypeScript Consumer Bridge (ABI v1 — Wave 1)

A **zero-dependency** JS/TS ESM (`@bendbsv/core` + `consumer.d.ts`) and pure C99 (`bendbsv.h` + `libbendbsv.a` + `bendbsv-worker`) consumer surface backed by a single checked Bend core ([bridge.bend](bridge.bend)).

Both foreign consumers execute the exact same Bend implementations and pass byte-for-byte C/JS parity and negative-control gates.

## Included Capabilities (Wave 1, ABI v1 Additive)

| Domain | JS/TS (`consumer.*`) | C99 (`bendbsv_*`) | Standards |
|---|---|---|---|
| **Raw Tx & SPV** | `inspectRawTx`, `verifyReceipt`, `verifySpv` | `bendbsv_inspect_raw_tx`, `bendbsv_verify_receipt`, `bendbsv_verify_spv` | BRC-9, BRC-12, BRC-62, BRC-67 |
| **Hashing** | `hash`, `sha256`, `hash256`, `hash160`, `ripemd160` | `bendbsv_hash` (`SHA256`, `HASH256`, `HASH160`, `RIPEMD160`) | Bitcoin / BRC |
| **Keys & ECDSA** | `publicKeyFromPrivate`, `ecdsaSign`, `ecdsaVerify` | `bendbsv_public_key_from_private`, `bendbsv_ecdsa_sign`, `bendbsv_ecdsa_verify` | secp256k1, RFC 6979, low-S DER, BRC-3 |
| **BRC-42 Derivation** | `brc42DerivePrivate`, `brc42DerivePublic` | `bendbsv_brc42_derive_private`, `bendbsv_brc42_derive_public` | BRC-42 |
| **MAC & Encryption** | `hmacSha256`, `aesGcmEncrypt`, `aesGcmDecrypt` | `bendbsv_hmac_sha256`, `bendbsv_aes_gcm_encrypt`, `bendbsv_aes_gcm_decrypt` | RFC 4231, BRC-2 |
| **HD & Mnemonics** | `hdMaster`, `hdDeriveChild`, `hdNeuter`, `mnemonicFromEntropy`, `seedFromMnemonic`, `brc75KeyFromMnemonic` | `bendbsv_hd_master`, `bendbsv_hd_derive_child`, `bendbsv_hd_neuter`, `bendbsv_mnemonic_from_entropy`, `bendbsv_seed_from_mnemonic`, `bendbsv_brc75_key_from_mnemonic` | BRC-32 / BIP-32, BRC-75 / BIP-39 |
| **Scripts & ASM** | `p2pkhLockScript`, `p2pkhUnlockScript`, `asmEncode`, `asmDecode` | `bendbsv_p2pkh_lock_script`, `bendbsv_p2pkh_unlock_script`, `bendbsv_asm_encode`, `bendbsv_asm_decode` | BRC-16, BRC-106 |
| **Sighash & Tx Builder** | `sighashDigest`, `buildTx` | `bendbsv_sighash_digest`, `bendbsv_build_tx` | BIP-143 / FORKID, BRC-221 |

## Build and Verify

From the repository root in an x86-64 Ubuntu 24.04 shell (or WSL2) with Bend 2.0.40, Clang 18, and Node 22:

```sh
python3 adapters/consumer/build.py --out .scratch/consumer-wave1
python3 conformance/consumer-artifacts/verify.py \
  --c-prefix .scratch/consumer-wave1/c \
  --js-prefix .scratch/consumer-wave1/js
```

For WSL2 runs using Windows Node, pass `--wsl-node /mnt/<drive>/.../node.exe`.

On Windows, `pwsh -NoProfile -File scripts/build.ps1 -Out .scratch/dist -ConsumerArtifacts` stages the modular v2 ESM surface with the `consumer` export and the C99 package under `native/`, runs the external gate (21 ABI v1 cases, 8 C fault controls, 4 accounting controls, plus the Wave 1 dual C/JS parity suite), and records artifact hashes in `build-report.json`. Both build and gate honor `BSV_WSL_DISTRO` when set (defaulting to the system default WSL distribution).

## Using the JavaScript / TypeScript Package (0 npm dependencies)

The staged `js/` directory is a self-contained ESM package (`package.json`, `index.mjs`, `index.d.ts`, `esm/consumer.mjs`, `esm/consumer.d.ts`, `esm/consumer_core.mjs`) with `"dependencies": {}`:

```ts
import { consumer } from './js/index.mjs';

const pub = consumer.publicKeyFromPrivate(privKey32);
if (pub.status !== 'ok') throw new Error(pub.status);

const child = consumer.brc42DerivePublic(privKey32, counterpartyPub33, '2-test-1');
const lock = consumer.p2pkhLockScript(consumer.hash160(pub.publicKey).digest);
```

Every call returns a discriminated union (`{ status: 'ok', ... } | { status: ConsumerErrorStatus }`).

## Using the C99 Package (0 external libraries)

The staged `c/` install contains `include/bendbsv.h`, `lib/libbendbsv.a`, and `libexec/bendbsv-worker`. Link `libbendbsv.a` with `-pthread` into any C99/C++ application and pass the trusted absolute path to `bendbsv-worker`:

```c
#include <bendbsv.h>

uint8_t pub[33];
bendbsv_status st = bendbsv_public_key_from_private(worker_path, priv32, pub);
if (st != BENDBSV_OK) { /* handle typed error */ }
```

- All inputs are borrowed; callers own output buffers (no heap allocations required).
- Variable-length C entry points report the required size via `*out_len` and return `BENDBSV_BUFFER_TOO_SMALL` when a caller buffer is too small.
- Each C call runs inside an isolated child worker with a 5-second monotonic deadline and clean resource reclamation (`waitpid`, zero leaked FDs).

## Resource Limits & Trust Boundaries

- **Limits:** `rawBytes` / `receiptBytes` / `dataBytes`: `8,192`; `replyBytes`: `16,384`; `headers`: `128`; `sequences`: `1,024`; `scriptWork`: `4,096`; `buildSources` / `buildRecipients`: `64`.
- **Host responsibilities:** Networking, persistent state storage, OS/WebCrypto CSPRNG entropy, authenticated chain anchors/headers, clocks, and key custody remain caller inputs. See [planning/CONSUMER-ARTIFACTS.md](../../planning/CONSUMER-ARTIFACTS.md) for the delivery architecture.
