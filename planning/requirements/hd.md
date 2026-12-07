# HD key profiles — requirements ledger

Bead: `bsv-plan-cat-hd` (Batch VI, worker lane).
Contract module: `pkgs/protocols/hd.bend`.
Fixture suite: `conformance/fixtures/hd/contract_fixtures.jsonl`
(runner: `conformance/hd_contract_runner.bend`; generator:
`conformance/fixtures/hd/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for
BRC-32 (BIP32) extended-key/paths and BRC-75 mnemonic profile inputs.
**Contract coverage is not whole-BRC conformance.** Every normative statement
is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/hd.bend` and/or cited
  fixtures/laws (exact inputs; no universal claim).
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (transport, KDF,
  storage, UI, clock, normalization happens host-side).
- **GAP** — a normative requirement not implemented; each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A valid extended-key record is **never** a derived key. A valid mnemonic is
**never** a master key. All password/KDF/child-derivation bytes are ports
returning `Unavailable{}` or `Fail{MissingDependency{}}` in this module.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-32/BIP32 | Extended-key record | version ∈ {xprv, xpub}; depth ≤ 255; parent fingerprint exactly 4 bytes; chain code exactly 32; key data exactly 33 (xprv: 0x00 ‖ scalar ∈ [1, n−1] via the in-tree checked `Scalar256.secret_from_bytes`; xpub: 33-byte compressed SEC prefix); depth 0 ⇒ child index 0 ∧ fingerprint all-zero | base58check framing (**GAP G2**); curve equation for xpub points (shape-only; **DEPENDENCY**: public_key codec); SLIP-132 ypub/zpub variants (**GAP G1**) |
| 2 | BRC-32/BIP32 | Root metadata | `depth == 0 ⇒ child_index == 0 ∧ parent_fingerprint == [0,0,0,0]` — enforced after key-data checks pass | a nonzero fingerprint at depth 0 is rejected outright; no other interpretation exists |
| 3 | BRC-32/BIP32 | Derivation-path grammar | `"m"` or `"m"` + slash-separated `digits[']` components; digits-only cores; apostrophe ⇒ hardened bit; each index ≤ 2147483647 (0x7fffffff); no empty/trailing/double segments; empty path legal (no components); total ≤ 255 levels against node depth | component charset beyond ASCII digits + apostrophe (**GAP G4**, TS `h` alias not accepted, deliberately) |
| 4 | BRC-32/BIP32 | Hardened boundary | apostrophe component index ≤ 2147483647; raw child index = index + 0x80000000 (returned as `DerivationStep.index`); hardened steps against a **public** node rejected (`HardenedFromPublic{}`) | child derivation itself (**ADAPTER/backend**: `bsv-plan-hd-keys`); hardened public derivation (impossible in BIP32) |
| 5 | BRC-32/BIP32 | Depth budget | node depth + path segment count ≤ 255, enforced against the **node's depth field** (TS: error "BIP32 derivation depth exceeds 255") | the 4096-char path-length guard of the TS (**GAP G5**) |
| 6 | BRC-75/BIP39 | Mnemonic inputs | word counts 12/15/18/21/24; every word ∈ the pinned English wordlist (embedded verbatim, 2048 words); the BIP39 checksum verified against the entropy's SHA-256 (in-tree `Hash.sha256`); the recovered entropy exposed as a typed record | PBKDF2/KDF execution (**ADAPTER/backend**: `bsv-plan-hd-keys`, port `Unavailable`); NFKD normalization (host's; see A6); passphrase transport |
| 7 | BRC-75 | Master-key scheme distinction | `Bip32MasterDerivation{}` (marker of the HMAC-SHA512("Bitcoin seed") scheme) and `Brc75MasterKey{}` (marker of `SHA-256(PBKDF2(mnemonic, "mnemonic"‖pass, 2048, 64, SHA512))`) are distinct types with no conversion functions; both KDF ports return `Unavailable{}` | the derivations themselves (**ADAPTER/backend**); shared KDF code (nothing shared exists here) |

## 2. Clause ledger

### 2.1 BRC-32 — BIP32 Key Derivation Scheme (key-derivation/0032.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "A derivation path always starts with the letter 'm'… numbers and markers" / hardened marker `'` | **IMPLEMENTED** | `parse_path`; fixtures `hd-path-bip32-ok`, `hd-path-no-m-reject`; law `bsv_plan_cat_hd_parse_path_master_only_fixture` |
| "The index value determines the position… hardened… cannot be derived from the parent public key" | **IMPLEMENTED** | apostrophe ⇒ raw index + 0x80000000; `hardened_from_public` gate; fixture `hd-derivation-request-hardened-from-public-reject`; law `bsv_plan_cat_hd_derivation_request_hardened_from_public_fixture` |
| "A derivation path always starts with the letter 'm'" | **IMPLEMENTED** | `starts_with_m` gate; `n/0` → `BadPathShape{}` |
| BIP32 extended-key fields (version/depth/fingerprint/child/chainCode/keyData) | **IMPLEMENTED** | `extended_key` validation chain; fixtures `hd-extended-key-*` |
| BIP32 root metadata (TS `fromBinary`): depth 0 ⇒ child index 0, zero fingerprint | **IMPLEMENTED** | `root_metadata_gate.go`; fixtures `hd-extended-key-root-metadata-reject`, `hd-extended-key-root-fingerprint-reject`; law `bsv_plan_cat_hd_extended_key_root_metadata_reject_fixture` |
| BIP32 "maximum of 2^31 possible child keys per parent" | **IMPLEMENTED** | component index ≤ 2147483647; fixture/law `bsv_plan_cat_hd_parse_path_hardened_boundary_fixture` (2147483647 accepted, 2147483648 rejected) |
| BIP32 "derivation depth exceeds 255" (TS HD.derive) | **IMPLEMENTED** against node depth | `remaining_depth_ok`; fixture `hd-derivation-request-depth-exceeded-reject` (depth 254 + 2) |
| BIP32 fromSeed KDF (HMAC-SHA512("Bitcoin seed")) | **ADAPTER** | ports `bip32_kdf_derivation_availability()` → `Unavailable{}`; KDF execution is the backend bead `bsv-plan-hd-keys` |
| BRC-42 replacement notice ("BIP32 also permits recovery of a parent private key…") | **ADAPTER** | migration/trust-boundary guidance; recorded, no check invented |
| Base58Check (xprv/xpub text form) | **GAP G2** | no base58 codec in-tree; binary 78-byte record is the typed surface |
| SLIP-132 (ypub/zpub) and other version constants | **GAP G1** | deliberately unaccepted (record says versions supported: xprv/xpub only) |

### 2.2 BRC-75 — Mnemonic For Master Private Key (key-derivation/0075.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "12 to 24 words are used to encode entropy" (Abstract) | **IMPLEMENTED** | word-count gate 12/15/18/21/24; fixture `hd-mnemonic-wrong-word-count`; law `bsv_plan_cat_hd_mnemonic_wrong_word_count_fixture` |
| entropy is 128..256 bits in 32-bit steps (pinned BIP39 profile; TS `entropy2Mnemonic`) | **IMPLEMENTED** | `entropy_input` (16/20/24/28/32 bytes); fixtures `hd-entropy-*`; law `bsv_plan_cat_hd_entropy_bad_size_fixture` |
| "12 to 24 words encode entropy" + pinned English list membership (TS `Mnemonic.check`) | **IMPLEMENTED** | full 2048-word list embedded; `word_index` scan; fixtures `hd-mnemonic-*` incl. the BRC-75 published mnemonic |
| "The private key is a sha256 of the seed bytes" (Overview, Impl JS comment) | **ADAPTER / kept distinct** | the BRC-75 master-key scheme is a separate marker type; the KDF is a port (`brc75_kdf_derivation_availability()` → `Unavailable{}`); no conversion to the BIP32 scheme exists or is permitted |
| "PBKDF2 function to SHA512 hash of the mnemonic sentence concatenated with the passcode" (Implementation notes) | **ADAPTER/DEPENDENCY** | PBKDF2 is the backend KDF bead; `bsv-plan-hd-keys` owns it; this module carries neither the sentence nor the passcode |
| "derived per [BRC-42](…0042" style invoice derivation | **GAP G6** | BIP32/HD derivation of child keys is out of this bead's coherent boundary |
| BRC-75 published vector (`dial tunnel valid cry exhaust stand match purse hope since demand palace` → privKey `1ad0895d…`, pubKey `021c2361…`) | **IMPLEMENTED (checksum path, cited)** | fixture `hd-mnemonic-brc75-published-ok`; the private key value itself is cited, never computed or converted here |
| BIP39 official zero vector (`abandon` ×11 + `about`, entropy all-zero) | **IMPLEMENTED** | fixture `hd-mnemonic-zero-ok`; law `bsv_plan_cat_hd_mnemonic_zero_vector_fixture` |
| BIP39 checksum (CS = first ENT/32 bits of SHA-256(entropy)) | **IMPLEMENTED** | `checksum_ok` over the pinned SHA-256; fixtures `hd-mnemonic-wrong-checksum`, `hd-mnemonic-all-abandon-rejected` |
| NFKD normalization of mnemonic/passphrase before PBKDF2 | **AMBIGUITY A6 / ADAPTER** | host normalizes; this module validates bytes as supplied (the BIP39 vectors above are pure ASCII) |

## 3. External material (script files and fixtures)

| Artifact | Path | Notes |
|---|---|---|
| Module | `pkgs/protocols/hd.bend` | the contract boundary |
| Laws | `LAWS.bend`, block `bsv-plan-cat-hd` | closed-vector laws; mnemonic law runs SHA-256 of 16 zero bytes + wordlist scan (bounded, measured) |
| Proofs | `PROOF.bend`, block `bsv-plan-cat-hd` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/hd/contract_fixtures.jsonl` | runner `conformance/hd_contract_runner.bend` |
| Generator | `conformance/fixtures/hd/generate_contract_fixtures.py` | deterministic; provenance per lane |
| Wordlist | embedded in `pkgs/protocols/hd.bend` verbatim from `bip-39-wordlist-en.ts` (2048 words, 20 KB) | see GAP G3 / license note |

The current 40-lane contract suite passed on native C and JS/ESM. It
checks the exact entropy bytes for the BIP-39 zero vector and the BRC-75
published mnemonic. The original zero-entropy law and its complete proof
group passed the 1.6B kernel verdict after the decoder switched to one
dictionary lookup per word.
[Verification record](../KERNEL-RESULTS.md#first-repairs-at-unchanged-fuel)

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | SLIP-132 ypub/zpub and other HD version constants | BRC-32 pins BIP32's xprv/xpub only; no variant bytes are modelled |
| G2 | Base58Check encoding of extended keys (`xprv…`/`xpub…` text form) | no base58 codec exists in-tree; the binary 78-byte record is the typed boundary |
| G3 | BIP39 wordlist license provenance embedded in-module | the list is the pinned reference corpus (`bip-39-wordlist-en.ts`, MIT-licensed BIP-3/MIT notice chain preserved in the reference repo); it is test data, not protocol semantics |
| G4 | Path component aliases (`h`, `H`, Unicode apostrophes) | BIP32 uses `'` only; the TS reference accepts only `'` in its regex (`^(\d+)('?)$`); nothing else is accepted here either |
| G5 | TS 4096-char path length guard | a string-length bound on the raw path text; the typed path is the structural bound (≤ 255 components by BIP32) |
| G6 | Child-key derivation, hardened/public/private child math | explicitly a separate bead (`bsv-plan-hd-keys`); this module's ports say so |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | xprv requires `key_data[0] == 0x00` and a scalar in [1, n−1]; the n-range check runs the in-tree `Scalar256.secret_from_bytes` (Montgomery-domain compare) **at validation time only** — derivation arithmetic never happens here | module header; `key_data_private_ok`; fixtures `hd-extended-key-zero-scalar-reject`, `…-n-minus-1-ok`, `…-n-reject` |
| A2 | The hardened bit is applied **only** by the apostrophe marker; component index 2147483648 is rejected as a component value, never silently promoted to a hardened flag: the boundary is `0x7fffffff` on the index, `0x80000000` in the stored child index | `digits_fold` (cap 2147483647); `parse_path`; fixtures `hd-path-hardened-boundary-ok`, `hd-path-index-too-big-reject` |
| A3 | Path depth is charged against the **node's own depth field** (as in the TS HD.derive: `e.length - 1 > 0xff - this.depth`), not against a global constant; root master keys can descend 255 levels | `remaining_depth_ok`; fixture `hd-derivation-request-depth-exceeded-reject` |
| A4 | Valid paths return `DerivationStep.index` with the hardened bit baked in (apostrophe ⇒ +0x80000000) — matching BIP32's raw child-index convention | `derivation_steps`; `hardened_bit_set` boundary tests |
| A5 | Public nodes **cannot** request hardened derivations (`HardenedFromPublic{}`) — BIP32's "Cannot do private key derivation without private key"; the check is on the node's `version`, not on a caller's claim | `derivation_request`; fixture `hd-derivation-request-hardened-from-public-reject`; law `bsv_plan_cat_hd_derivation_request_hardened_from_public_fixture` |
| A6 | Mnemonic NFKD/passphrase normalization is the host's; this module validates words/bytes as supplied; the pinned BIP39 vectors are pure ASCII so normalization is a no-op there | module header; §2.2 rows; this row |
| A7 | `MnemonicInput` exposes the recovered entropy, never the derived key or seed; exposing entropy is already a compromise boundary — callers must treat it as secret | `MnemonicInput{entropy}`; module header; this row |
| A8 | xpub points are shape-checked (33 bytes, 02/03 prefix) but NOT curve-validated; on-curve verification is the public_key bead's job (`sec_key` codec) | module header; `key_data_public_ok`; this row |
| A9 | Apostrophe is byte 0x27; no Unicode lookalikes; components never normalize case or alphabet | `is_apostrophe`; this row |
| A10 | The depth budget uses `255 − node_depth` remaining levels, matching BIP32's byte depth; the 255-level ceiling is BIP32's own, not an invention of this module | `remaining_depth_ok`; §2.1 rows; this row |
| A11 | `entropy_input` accepts only byte-aligned sizes 16/20/24/28/32 — the "entropy length = 4 × word_count/3" identity holds only for the legal word counts; 14/18-byte entropies are rejected | `entropy_input`; fixtures; this row |
| A12 | No conversion exists between `Bip32MasterDerivation{}` and `Brc75MasterKey{}`, by construction; even a hint of a cross-encoder would be a silent scheme swap | module header; `bip32_master_scheme`/`brc75_master_scheme`; §7 base decisions; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| xprv version | `0x0488ADE4` = 76066276 (BIP32 mainnet private) |
| xpub version | `0x0488B21E` = 76067358 (BIP32 mainnet public) |
| Generator point G x | `79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798` (public, BRC-182/BRC-189 corpora) — used only as a *shape* fixture |
| n − 1 | `fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140` (secp256k1 group order minus one) |
| BIP39 zero vector | entropy all-zero → `abandon`×11 + `about` (official BIP39 test vector) |
| BRC-75 published mnemonic | `dial tunnel valid cry exhaust stand match purse hope since demand palace` (BRC-75 §Implementation, JS section) |
| BIP39 wordlist | pinned English list from `bip-39-wordlist-en.ts` (2048 words) |

The interpreter remains the contract backend in the batch gate. The
current suite also passes on native C and JS/ESM.

## 7. Base decisions

| Decision | Effect |
|---|---|
| Marker types, no conversions | BIP32 master derivation and the BRC-75 master-key scheme cannot be mistaken or silently swapped; the only bridge is through the backend KDFs, which are unavailable here |
| Checksum verification over the pinned list | `mnemonic_input` is a real BIP39 validator for the pinned profile — not a shape check — with a published vector pinned end-to-end |
| Recovered entropy exposed, never keys | the boundary stops exactly at entropy recovery; no key material beyond the KDF contract is produced |
| Typed records everywhere; no JSON values | the wire formats stay host-side; a malformed wordlist is the one host burden explicitly shared with this module (it's embedded) |

## Runtime implementation for `bsv-plan-hd-keys`

The contract and historical gaps above describe `pkgs/protocols/hd.bend`.
The runtime in `pkgs/crypto/hd.bend` now consumes that checked profile.
It supports the pinned mainnet `xprv` and `xpub` versions.

| Source | Runtime rule | Evidence |
|---|---|---|
| BRC-32 BIP32 Derivation Paths and BIP32 master/child derivation | An explicit 128–512 bit seed gives the BIP32 master. CKDpriv accepts both index domains. CKDpub only accepts non-hardened indices and validated SEC points. Parent fingerprints are the first four bytes of HASH160 of compressed SEC. | Published BIP32 test vector 1, including text keys at `m`, `m/0'`, `m/0'/1`, and `m/0'/1/2'/2/1000000000`. The direct CKDpub lane reaches the published `m/0'/1` xpub. The pinned ts-stack SDK contains the same vector in `compat/__tests__/HD.test.ts`. |
| BIP32 child invalidity | A child tweak at or above the group order is invalid. A zero tweak is allowed. A zero child secret or point at infinity is invalid. `derive_child_retry` advances on an invalid child within the caller's finite attempt limit using the next numeric index. Only private parents can retry across the hardened boundary. | `bsv_plan_hd_keys_zero_tweak_allowed`, `bsv_plan_hd_keys_order_tweak_rejected`, `bsv_plan_hd_keys_invalid_child_zero_sum`, and four `bsv_plan_hd_keys_retry_*` laws. Two native fixture lanes feed a synthetic invalid-child result into the retry continuation and check the published next child and the index-domain boundary. |
| BIP32 extended-key serialization | Canonical 78-byte record, big-endian version and child index, compressed SEC and full curve validation for xpubs, and SHA256d Base58Check text framing. | Binary payload independently decoded from published keys, Base58Check comparison against the published strings, changed-checksum rejection, malformed SEC rejection, and `bsv_plan_hd_keys_binary_parse_truncated`. |
| BRC-75 Overview and Implementation, pinned BIP39 English profile | Explicit 128/160/192/224/256 bit entropy produces mnemonic words. The same English wordlist, counts, and SHA256 checksum apply to recovery. The BIP39 seed uses PBKDF2-HMAC-SHA512 with 2,048 iterations and the `mnemonic` salt prefix. BRC-75 hashes that seed to a checked secp256k1 secret. | Published BRC-75 JavaScript key, published BIP39 English zero and all-ones entropy vectors, TREZOR seed, and an independently computed non-ASCII UTF-8 passphrase vector. Checksum and invalid UTF-8 rejection are retained. |

Unicode passphrase NFKD normalization is an adapter responsibility. The
`*_nfkd` entry points accept normalized UTF-8 bytes and validate the UTF-8
encoding. The English words are already NFKD. The gate checks the historical profile fixtures and compiled native
runtime fixtures as separate stages.
