# Recovery and Spendability Offline Witnesses (`bsv-av1e.15`)

Independent offline C and JS parity harness covering BRC-32, BRC-75, and BRC-157 root derivation, negative credential/tamper controls, clean-wallet recovery of BRC-29 and BRC-155 outputs, and later spending verified under BRC-9.

## What is checked identically across C (`libbendbsv.a`) and JS (`@bendbsv/core`)

1. **BRC-75 pinned vector**: `dial tunnel valid cry exhaust stand match purse hope since demand palace` derives exact private key `1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250` and compressed public key `021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db`; bad checksum, unknown word, and wrong word count reject with `invalid-format`; non-empty passphrase derives a distinct key.
2. **BRC-157 worked example & entropy gates**: `0x7f * 16` encodes to `legal winner thank year wave sausage worth useful legal winner thank yellow`; `brc157SeedFromMnemonic` -> `hdMaster` -> `m/0'/0'` derives exact root key `27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55`; profile `m/0'/1'` is distinct; `brc157SeedFromMnemonic` rejects both valid-BIP-39 zero-entropy (`abandon ... about`) and `>= n` 24-word entropy (`zoo ... vote`) while plain BIP-39 `seedFromMnemonic` accepts zero entropy.
3. **BRC-32 HD derivation & refusal boundaries**: `hdNeuter(m/0')` + normal child `1` matches `hdNeuter(hdDeriveChild(m/0', 1))`; hardened derivation from `xpub`, tampered Base58Check checksum, and 15-byte short seed all reject with `invalid-format`.
4. **Clean-wallet restore to spendability (fresh session, synthetic offline artifacts)**:
   - Wrong passphrase (`brc29-mismatch`), tampered derivation suffix (`brc29-mismatch`), and tampered Atomic BEEF (`invalid-receipt`) all fail closed leaving `WST1` empty (`0/0` balance, zero partial commits).
   - Valid restore from synthetic BRC-157 mnemonic + BRC-29/155 metadata internalizes both deposits (`5000` + `3000` = `8000` sats), re-derives the child spending key via `brc42DerivePrivate`, executes `createAction` -> BIP-143 sighash + low-S ECDSA sign -> `signAction` -> `actionBeef`, passes independent BRC-9 `verifyPayment` (`4400` sats to recipient, `600` fee), and leaves the remaining `3000`-sat BRC-155 output intact.

## Running

From WSL2/Linux with built consumer artifacts (e.g. `.scratch/av1e-12-consumer`):

```bash
python3 planning/brc-reviews/recovery/check.py <consumer-artifacts-dir> [node-bin]
```

Pure-Bend BRC-140 threshold share splitting/reconstruction and BRC-39 AES-256-GCM authenticated envelope opening (including BRC-39 §14.1, §14.2 Wallet Toolbox 2.14.4, and §14.3 negative vectors) are verified separately through `conformance/check_receipts_and_positions.mjs` (`recovery` and `outpoint_metadata` suites), since neither BRC-140 nor BRC-38/39 is yet wired into the consumer C/JS ABI (`bsv-c8yt.4.5`).
