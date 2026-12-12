# Threshold shares and entropy-rooted recovery — requirements ledger

The pure [recovery module](../../pkgs/protocols/recovery.bend) implements
BRC-140 threshold backup and recovery, BRC-157 entropy, mnemonic and checksum
processing, and BRC-154-style share-vault operation records. See the
[compiled evidence and boundaries](../evidence/brc-wallet-baselines.md).

## Law evidence

`bsv_plan_cat_recovery_entropy_zero_rejected`,
`bsv_plan_cat_recovery_share_duplicate_index_rejected`,
`bsv_plan_cat_recovery_share_text_dot_count`,
`bsv_plan_cat_recovery_threshold_pair_accepts_2_of_3`,
`bsv_plan_cat_recovery_threshold_rejects_one`,
`bsv_plan_cat_recovery_word_count_ok` and
`bsv_plan_cat_recovery_no_shares` are closed checks for the individual
cases named. The field arithmetic is exercised by compiled fixtures.

## BRC-140 (Threshold backup shares) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Four fields, canonical coordinates | Implemented | `decode_backup` bounds the text, decodes Base58, rejects values outside the field and compares canonical re-encoding. |
| Secret and polynomial | Implemented | `split_shares` takes a checked 32-byte scalar, a 64-byte seed and 32-byte entropy blocks. It uses the field prime, fresh defining points and indexed HMAC-SHA512 coordinates with at most five attempts. |
| Threshold and integrity | Implemented | `reconstruct_shares` checks the entire set for duplicate or zero coordinates, invalid fields and mismatched tags or thresholds. It interpolates the first quorum at zero, validates the resulting scalar and compares compressed-key HASH160. |
| Compiled cases | Executed | [Independent reference and published quorum](../../conformance/fixtures/recovery/threshold.mjs) |

## BRC-157 (Entropy-rooted recovery) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Entropy is a scalar in [1, n−1], with 16/20/24/28/32-byte input widths | IMPLEMENTED / ADAPTER | `entropy_decision` checks every octet and the scalar range. `import_mnemonic` returns the original entropy and a left-padded 32-byte key. The wallet supplies uniform entropy for generation. |
| Zero entropy MUST be rejected even for valid BIP-39 sentences | IMPLEMENTED | `bytes_nonzero` scans actual input bytes. The retained runner tests 32 zero bytes, and the compiled suite tests the valid-checksum all-zero mnemonic. |
| Mnemonic word count MUST be 12, 15, 18, 21, or 24 | IMPLEMENTED | `word_count_ok`/`word_count_decision`; lanes. |
| BIP-39-English encoding/decoding; checksum | IMPLEMENTED | `import_mnemonic` checks the word count, English wordlist and SHA-256 checksum. `recover_mnemonic` encodes checked entropy using the same BIP-39 profile. |
| Root key `m/0'/0'` from the seed with empty passphrase; profile keys at `m/0'/i'` | DEPENDENCY | BIP-32 family; adapter or crypto beads. |
| Re-emission of both artifacts at recovery | IMPLEMENTED / ADAPTER | `recover_mnemonic` re-encodes the restored entropy. Share splitting and export are separate wallet operations. |
| Shorter imported entropy and round-trip fidelity | IMPLEMENTED | Recovery checks that all bytes dropped at the recorded width are zero. Without width metadata it applies `max(16, roundUpToMultipleOf4(32 − leadingZeros))`. |
| Share handoff | Implemented | Pass the successful result from `reconstruct_shares` to the entropy and width checks. |

### Recovery evidence

The compiled conformance driver runs the pinned BRC-157 mnemonic and its
exact recovered entropy, zero-entropy and checksum rejections, the scalar
boundary at n, tag tampering, and padding and width cases.
[Recovery vectors](../../conformance/fixtures/recovery/recovery_vectors.json)
record the original BRC-140 share strings, the candidate independently
interpolated in the secp256k1 field with JavaScript BigInt, and the tag
checked with Node/OpenSSL. The suite verifies the tag against that
candidate and replays the BRC-157 mnemonic with and without recorded width.

## BRC-154-style share-vault operations — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| `/share/enroll`, `/share/retrieve`, `/share/rotate`, `/share/delete` are the defined operations | IMPLEMENTED | `backup_operation_ok` closed set; lanes. |
| Invariant ≤ one share per service; release only after auth; reconstruction local | ADAPTER / GAP | Transport and policy; not checked. |
| Recovery request shape `/share/retrieve` (`{}` body, non-empty auth) | ADAPTER | Body encoding is unspecified for records here; not invented. |

## Ports and adapters

- `RecoveryAvailability` describes availability of external recovery computation.
- HTTP transport, bearer tokens, email OTP, PKI challenge handling,
  enrollment topology, storage, messagebox routing, timers: adapters.
- Fresh randomness, secret custody and backup distribution remain host inputs.

## Transport interoperability

The compiled driver splits public test scalar 1 into three threshold-two
shares and sends each through the BRC-225 encoder. It checks exact recovery
after reversed frames and duplicate delivery, rejects incomplete and mixed
sets and reconstructs the original 32 bytes using each pair. TKQR1 provides
no confidentiality for real backup material.

## Remaining assumptions

1. The wallet records the original entropy width when available. The
   specified fallback can infer a shorter width if the original entropy
   began with four or more zero octets.
2. This profile supports up to 256 shares because the HMAC index occupies one byte.
3. The host must provide independent CSPRNG draws. Failed splits need fresh randomness. The short integrity tag is a checksum.
