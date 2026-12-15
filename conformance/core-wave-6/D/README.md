# Track D — BRC-16 P2PKH/Base58Check (bsv-av1e.30)

Clause → symbol → caller → test trace (base 6b079ca).

| Clause (BRC-16 pinned 0016.md) | Bend symbol (new) | Caller | Frozen test |
|---|---|---|---|
| L39 version 0x00 mainnet / 0x6F testnet | `version_byte`, `network_of_version` in `pkgs/script/address.bend` | encode/decode + bridge OP_SCRIPT subops 4-7 | d01-*, d02-wrong-version-*, d04-* |
| L40 20-byte pubkey hash | `Templates.hash160_ok` gate in `p2pkh_address` | bridge encode subop 4 | d01-hash-19/21/empty/byte-256 |
| L41 checksum = first 4 bytes of double-SHA256(version‖hash) | `checksum4` over `Hash.hash256` | encode + decode verify | d01 pinned, d02-checksum/payload-mutation |
| L47/L49 pinned examples | decoded independently in `generate_fixtures.py` | — | d01/d02/d04 pinned rows |
| L18 script `76 a9 14 <20> 88 ac` | `Templates.p2pkh_lock_bytes` + `recognize_p2pkh_lock_bytes` reuse | `p2pkh_address_of_script`, bridge subop 7 | d03-* near misses/truncations |

Pre-existing pieces reused, not duplicated:
- `pkgs/crypto/hd.bend` radix primitives (`radix_step`, `base58_digit`,
  `base58_encode_digits`, alphabet) — HD encode assumes no leading zero
  bytes; the address module adds explicit leading-zero (`'1'`) handling.
- `pkgs/script/templates.bend` P2PKH lock construction/recognition
  (25-byte canonical template, direct-push only).
- `Hash.hash256` (double SHA-256) for the checksum.

Bound: decode rejects text longer than 35 chars before any radix work
(35 = max Base58 length of a 25-byte payload, `ff`*25). Script bytes carry
no network: every script↔address conversion takes an explicit `Network`;
address→script derives the network only from the requested network after
checking the address version byte.

## Integrator notes (delimited bridge hunk)

- `adapters/consumer/bridge.bend`: OP_SCRIPT subops 4 (encode), 5
  (requested-network decode → version‖hash‖script), 6 (detect decode →
  version‖hash), 7 (script → address); new status codes 42/43/44.
- `adapters/consumer/consumer.mjs|consumer.d.ts`, `bendbsv.h`, `host.c`:
  matching `p2pkhAddressEncode/Decode/LockingScriptToAddress` +
  `bendbsv_p2pkh_address_*` (one-shot + session) and status names.
- `library.bend` (integrator-owned, not edited here): import
  `pkgs/script/address.bend as P2pkhAddress`, add examples + update the
  BRC-16 capability note (code 5) to mention Base58Check conversion.
- Proposed law text: `proposed_laws.bend` in this directory (integrator
  folds into LAWS/PROOF + ledger).

## Running

```sh
python -B conformance/core-wave-6/D/check.py --lane bend,altered
# consumer build (WSL/Linux): python3 adapters/consumer/build.py --out .scratch/w6d-consumer
python -B conformance/core-wave-6/D/check.py --consumer-dir .scratch/w6d-consumer
```
