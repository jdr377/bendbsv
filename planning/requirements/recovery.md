# Threshold shares and entropy-rooted recovery — requirements ledger

Bead: `bsv-plan-cat-recovery` (Batch XI, main lane). Contract module:
`pkgs/protocols/recovery.bend`. Fixture suite:
`conformance/fixtures/recovery/contract_fixtures.jsonl` (21 retained lanes;
runner `conformance/recovery_contract_runner.bend`) — **21/21 PASS under the
interpreter backend** (`bend 2.0.40`; exit 0; ~433 MB peak RSS; ~4.9 s;
`.scratch/recovery-1.json`); native not run and never relabeled.

**Coverage statement.** Exact clause coverage for the recovery-record
boundary: the BRC-140 backup text envelope (4 dot-separated fields),
per-record share validation, pair-level set consistency, the BRC-157
entropy and mnemonic validation, and BRC-154-style share-vault operation
records. The recovery boundary calls the shared BIP-39, scalar and HASH160
implementations. The clause tables also record share reconstruction, key
derivation, transport and storage dependencies.

## Law evidence

`bsv_plan_cat_recovery_entropy_zero_rejected`,
`bsv_plan_cat_recovery_share_duplicate_index_rejected`,
`bsv_plan_cat_recovery_share_text_dot_count`,
`bsv_plan_cat_recovery_threshold_pair_accepts_2_of_3`,
`bsv_plan_cat_recovery_threshold_rejects_one`,
`bsv_plan_cat_recovery_word_count_ok`
(`{==}` reflexivity; isolated group_73 ALL PROOFS CHECK; 1824 laws / 1824
proofs after this bead). Module itself: ALL PROOFS CHECK under --check-only.
kernel_checked = 0.

## BRC-140 (Threshold backup shares) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Share serialized as `<x>.<y>.<threshold>.<integrity>` (4 dot-separated fields; exactly three `.`) | IMPLEMENTED | `share_text_decision`: dot count == 3, tag `TextDotCount{}`; fields non-empty, no leading/trailing/double separator (`seg_step`); lane pinned. |
| Parser MUST reject text that does not split into exactly 4 fields | IMPLEMENTED | Same lanes. |
| `x`, `y` are Base58 (no checksum) big-endian byte strings | IMPLEMENTED (charset) | `base58_ok`: non-empty + Bitcoin alphabet (excludes `0`, `O`, `I`, `l`); lane `rec-share-x-bad-base58`; note: Base58 *decode* is not performed (record carries the text); recasting to scalars is crypto work. |
| `threshold` is a base-10 integer ≥ 2 (1 disallowed) | IMPLEMENTED | `threshold_ok_text` — non-empty, digits only, first non-zero (no leading zeros), value ≥ 2 enforced; lanes; laws. |
| `threshold` pair rule: n ≥ 2, m ≥ 2, n ≤ m | IMPLEMENTED | `threshold_pair_ok`; lanes; laws. Unary-Nat rendering: validations operate on the small integers involved (≤ 99 shares); a > 99-share vault is structurally impossible in this boundary (GAP, note). |
| `integrity` = first 4 bytes of HASH160 of the compressed public key | IMPLEMENTED | `share_integrity_ok` checks the existing eight-digit lowercase hex profile. `recover_entropy` derives the compressed public key from the reconstructed scalar and compares the first four hash bytes. |
| Parser MUST reject a set of shares whose `threshold` or `integrity` fields are not all equal | IMPLEMENTED | `set_cons_ok` + `SetThresholdMismatch{}`/`SetIntegrityMismatch{}`; lanes. |
| Reconstruction MUST reject two shares with the same x-coordinate | IMPLEMENTED | `set_cons_ok` + `SetDuplicateIndex{}`; law; lane. (Scope: pair-level rule; a set filter over N backups is the wallet-side fold; the rule itself is hereby pinned and proved.) |
| `|S| ≥ n` (more than n permitted; first n used) | DEPENDENCY / GAP | Requires knowing n vs. |S|; this is trivially satisfied by the wallet fold and is not pinned here (GAP, documented). |
| Interpolation in 𝔽_p, inverse, coordinate generation (HMAC-SHA512 master seed, per-attempt randomization, ≤ 5 attempts) | DEPENDENCY | Crypto beads (`secp256k1`/`sha512`/`hmac` family); none of it belongs to this module. |
| Reconstructed `k` and compressed pubkey; integrity tag compare on recovery | IMPLEMENTED / DEPENDENCY | The adapter supplies the fixed-width reconstruction and agreed tag. `recover_entropy` returns typed failures for an invalid key, malformed tag or checksum mismatch. |
| Original backup set and checksum limits | ADAPTER | The 32-bit checksum detects accidental corruption. The adapter establishes the provenance of the backup set and its agreed tag. |
| Tag binding between shares of one key | IMPLEMENTED (shape equality) | Pair consistency checks tag equality. Key recovery checks the agreed tag against the reconstructed scalar. |
| Published (3,5)-share example from the spec | IMPLEMENTED | Lanes `rec-share-ok`, `rec-set-consistent`, `rec-set-threshold-mismatch`, `rec-set-integrity-mismatch`, `rec-set-duplicate-index` pin the published x/y/integrity exactly. |
| Field-generation and share-coordinate uniqueness | DEPENDENCY | Above; not pinned. |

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
| Split and reconstruct dependency | ADAPTER | The caller supplies the reconstructed key to the checksum and width checks. |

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
- The wallet-side fold over N backup strings (count them, verify n ≥ 2,
  n ≤ |S|, all tags/thresholds equal, coordinates distinct): adapter.

## Laws, proofs and gates

1824 laws / 1824 proofs after this bead; isolated group_73 ALL PROOFS
CHECK; `pkgs/protocols/recovery.bend` ALL PROOFS CHECK (--check-only);
suite 21/21 PASS (interpreter). Native not run; native never relabeled.
kernel_checked = 0. No whole-BRC claims.

## Remaining assumptions

1. The wallet records the original entropy width when available. The
   specified fallback can infer a shorter width if the original entropy
   began with four or more zero octets.
2. Pair-level set consistency is the pinned rule; a full-N fold is wallet
   policy (adapter).
3. Unary-Nat arithmetic caps threshold checks at ≤ 99 shares.
4. Binary Base58 *decoding* is not performed; only charset-level form is
   validated.
5. `recover_entropy` takes the output of interpolation as input. Full
   quorum validation, coordinate decoding, reconstruction, root derivation
   and custody remain separate operations.
