# Wallet crypto requests/results — requirements ledger

Bead: `bsv-plan-cat-wallet-crypto` (Batch VI, worker lane).
Contract module: `pkgs/protocols/wallet_crypto.bend`.
Fixture suite: `conformance/fixtures/wallet-crypto/contract_fixtures.jsonl`
(runner: `conformance/wallet_crypto_contract_runner.bend`; generator:
`conformance/fixtures/wallet-crypto/generate_contract_fixtures.py`; provenance
recorded in both files).

**Coverage statement.** This ledger records the exact named boundary for the
four BRC-2/BRC-3 request/result pairs. **Contract coverage is not whole-BRC
conformance.** Every normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/wallet_crypto.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing. Nothing is closed by
  this bead.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, RNG, UI, permission prompts, crypto execution). Modeled in the
  module as typed ports / records; never a Boolean a caller can assert into
  existence.
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

## Executable crypto boundary

`execute_crypto` requires a trusted, request-scoped wallet decision before
routing the six BRC-100 crypto requests to the checked wallet engine.
BRC-43 selects the BRC-42 keys. The engine runs AES-256-GCM, HMAC-SHA256
and ECDSA and applies `forSelf` when selecting the verification key.
The caller supplies the key material and a fresh 32-byte IV for encryption.
The framing helpers below validate request and response shapes.

The compiled suite checks the pinned BRC-2 ciphertext, plaintext and MAC,
the pinned BRC-3 public signature, direct-digest peer and self verification,
and rejects changed tags, MACs and messages, a wrong derivation target,
invalid bytes, a short IV, denial and a required permission prompt.
The current BRC-100 success type (wallet/0100.md line 1243) carries
`valid: true`. The executable engine reports cryptographic mismatch as
`ERR_INVALID_SIGNATURE`, while the legacy BRC-3 result-shape helper accepts
both Boolean values. [Compiled vectors](../../conformance/fixtures/wallet-crypto/real_crypto.mjs)

The compiled driver passed all 15 cases and rejected both altered expectations.
The retained interpreter suite passed all 35 cases in 13.0 s at 1590160 KiB
peak RSS. Both module checks and targeted proof group 41 passed. The proof
group took 8.0 s at 811816 KiB peak RSS.


## 1. Boundary implemented (exact quantified scope)

The four pairs, modelled as the checked BRC-100 records from
`pkgs/wallet/interface100.bend` (typed records; reused, not redefined):

| # | Pair | Request shape checked | Result shape checked | Not checked |
|---|------|----------------------|----------------------|-------------|
| 1 | encrypt (BRC-2) | `WalletEncryptArgs`: protocolID `[0|1|2, 5..400 UTF-8 bytes]`, keyID 1..800 UTF-8 bytes, counterparty `self`\|`anyone`\|33-byte on-curve SEC key, privileged⇒reason 5..50 bytes | `WalletEncryptResult`: ciphertext ≥ 48 bytes (`IV(32) ‖ ct ‖ tag(16)`) | plaintext content semantics (opaque bytes); fresh IV generation (caller) |
| 2 | decrypt (BRC-2) | `WalletDecryptArgs`: same head + ciphertext ≥ 48 bytes (BRC-2: shorter is invalid) | `WalletDecryptResult`: plaintext any length (zero-byte legal under GCM) | caller chooses and authorizes key use |
| 3 | createSignature (BRC-3) | `CreateSignatureArgs`: same head + exactly one of `data` / `hashToDirectlySign`; present hash exactly 32 bytes | `CreateSignatureResult`: signature canonical DER, ≤ 72 bytes (in-tree checked `Der.der_parse`) | caller authorizes key use |
| 4 | verifySignature (BRC-3) | `VerifySignatureArgs`: same head + exactly one of `data` / `hashToDirectlyVerify`; present hash exactly 32 bytes + signature required, canonical DER ≤ 72 bytes | `VerifySignatureResult`: `valid` accepts both JSON booleans (BRC-3 text); see AMBIGUITY A2 | caller selects the counterparty and `forSelf` |

## 2. Clause ledger

### 2.1 BRC-2 — Data Encryption and Decryption (wallet/0002.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`IV || ciphertext || authenticationTag`, 32-byte IV, 16-byte tag" (Specification) | **IMPLEMENTED (shape)** | `encrypt_result` requires ≥ 48 bytes; `decrypt_request` rejects shorter ciphertexts (`CiphertextTooShort{}`); the published 86-byte test vector passes |
| "Values shorter than 48 bytes are invalid" (Specification, decryption) | **IMPLEMENTED** | enforced on the decrypt request (and mirrored on the encrypt result); law `bsv_plan_cat_wallet_crypto_decrypt_short_ciphertext_fixture` |
| "The `protocolID` … security level … `[0, "hello world"]` … `[2, "document signing"]`" (Encryption Request) | **IMPLEMENTED** | `level 0|1|2` + name 5..400 UTF-8 bytes (BRC-100/ts-stack rule); published BRC-43 example 1 (level 0, "hello world") is a valid-request fixture |
| "keyID" (BRC-43, ≥1..800 UTF-8 bytes) | **IMPLEMENTED** | `str_len_in(keyID, 1n, 800n)` via the checked BRC-100 rule |
| "counterparty … or `self`" (Encryption/Decryption Request) | **IMPLEMENTED** | `self` \| `anyone` \| 33-byte SEC key, on-curve check through the checked `SecKey` codec (`counterparty_ok`) |
| "the sender derives their own child private key … ECDH … AES-256-GCM" (process) | **IMPLEMENTED** | `execute_crypto` uses BRC-43 derivation and AES-256-GCM through the BRC-100 engine |
| "Authentication failure MUST produce an error; unauthenticated plaintext MUST NOT be returned" | **IMPLEMENTED** | changed tags fail in the compiled vector before any plaintext is returned |
| BRC-2 §Test Vectors (published counterparty, ciphertext, plaintext) | **IMPLEMENTED (cited fixtures)** | fixtures `wc-decrypt-request-ok`, `wc-encrypt-request-ok`; the published ciphertext, plaintext and HMAC are also checked at runtime |
| Legacy BRC-1 framing (Encryption Request messages) | **GAP G2** | BRC-2 Status Note: BRC-1 framing is historical; current surface is BRC-100 (`0100.md`). Not modelled |

### 2.2 BRC-3 — Digital Signature Creation and Verification (wallet/0003.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "Signature Creation Request … protocolID / keyID / counterparty … `anyone` or `self`" | **IMPLEMENTED** | head checks; `wc-create-signature-ok` uses the published legacy key material path (counterparty `anyone`, as in the published vector) |
| "Signature Verification Request … `signature` — the DER-formatted signature" | **IMPLEMENTED** | `signature` required; canonical DER ≤ 72 bytes (`der_sig_bytes_in`, in-tree `Der.der_parse`); `wc-verify-signature-bad-signature` and law `bsv_plan_cat_wallet_crypto_verify_signature_bad_der_fixture` |
| "Signature Verification Response … `result` — the value is `true` if the signature is valid, otherwise `false`" | **IMPLEMENTED (BRC text)** | `verify_signature_result(valid: Bool)` accepts both; the installed TS SDK divergence is recorded as AMBIGUITY A2 |
| "Signature Creation Response … the ECDSA digital signature in DER format" | **IMPLEMENTED (shape)** | `create_signature_result` requires canonical DER ≤ 72 bytes; law `bsv_plan_cat_wallet_crypto_create_signature_result_fixture` |
| "SM-protocol-level permissioning (BRC-43)" | **DEPENDENCY** | the host evaluates grants and supplies an authorization decision before the dispatcher runs |
| data-versus-hash cross-field rule | **IMPLEMENTED** | exactly one of `data` / `hashToDirectlySign` (create) and `data` / `hashToDirectlyVerify` (verify); present hash exactly 32 bytes; fixtures `wc-create-signature-missing-data`, `wc-create-signature-conflicting-modes`, `wc-create-signature-hash-20-bytes`, `wc-verify-signature-conflicting-modes`, `wc-verify-signature-hash-31-bytes`; laws `…_missing_data_`, `…_conflicting_modes_`, `…_hash_not32_` |
| BRC-3 §Test Vectors (published DER signature, message) | **IMPLEMENTED (cited fixtures)** | fixtures `wc-create-signature-ok`, `wc-verify-signature-ok`, `wc-create-signature-result-ok` |

### 2.3 Shared field rules (BRC-100/BRC-43)

| Clause (source) | Status | Where / note |
|---|---|---|
| protocolID tuple `[securityLevel, protocolName]`, level 0\|1\|2 (BRC-100 `validateProtocol`; SecurityLevels Silent/App/Counterparty) | **IMPLEMENTED** | `wp_ok` (interface100): level 0\|1\|2, name 5..400 UTF-8 bytes; law `bsv_plan_cat_wallet_crypto_protocol_level_reject_fixture` |
| protocol name normalization (trim/lowercase), charset, spacing, `specific linkage revelation ` exception, no `p `/`admin` prefixes | **DEPENDENCY** | BRC-43 normalization lives in `pkgs/crypto/brc43_contract.bend` (`make_protocol_name`); this module stores names verbatim and never normalizes (BRC-100 wire behavior); recorded in the module header |
| keyID 1..800 UTF-8 bytes (BRC-43; ts-stack `validateStringLength(…, 'keyID', 1, 800)`) | **IMPLEMENTED** | `str_len_in(keyID, 1n, 800n)`; fixtures `wc-request-key-id-empty`, `wc-request-key-id-too-long` |
| counterparty: `self` \| `anyone` \| 33-byte compressed SEC key, on-curve (ts-stack `validateCounterparty`) | **IMPLEMENTED** | interface100 `counterparty_ok` → `SecKey.decode_sec_pubkey`; fixtures `wc-request-counterparty-bad-prefix`, `wc-request-counterparty-x-geq-p` |
| `privileged` boolean; `privilegedReason` 5..50 UTF-8 bytes, required when privileged (ts-stack `validatePrivilege`) | **IMPLEMENTED** | interface100 `priv_parts`; fixtures `wc-request-privileged-without-reason`, `wc-request-privileged-reason-too-short`, `wc-request-privileged-reason-ok`; law `…_privilege_reason_required_fixture` |
| `seekPermission` boolean, default true (ts-stack `defaultTrue`) | **IMPLEMENTED (carry, no default applied)** | `seekPermission` is stored verbatim; no default is applied in validation (defaults are the host's concern, per the interface100 header rule); see AMBIGUITY A3 |
| protocolID `name` stored as UTF-8 bytes; keyID/counterparty strings are host-JSON boundary concerns | **ADAPTER** | JSON parse/emit is the host adapter; this module sees typed values only |

## 3. External material (script files and fixtures)

| Artifact | Path | Notes |
|---|---|---|
| Module | `pkgs/protocols/wallet_crypto.bend` | the contract boundary |
| Laws | `LAWS.bend`, block `bsv-plan-cat-wallet-crypto` | closed-vector laws; anyone-counterparty vectors (see note) |
| Proofs | `PROOF.bend`, block `bsv-plan-cat-wallet-crypto` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/wallet-crypto/contract_fixtures.jsonl` | runner `conformance/wallet_crypto_contract_runner.bend` |
| Generator | `conformance/fixtures/wallet-crypto/generate_contract_fixtures.py` | deterministic; re-derives lengths (DER 70 ≤ 72, ciphertext 86 ≥ 48) from pinned constants |

`closed-vector laws vs fixture coverage`: the LAWS pin the validator on closed
vectors with the `anyone` counterparty. The published-Explicit-counterparty
path (BRC-2 §Test Vectors key material) executes in the fixture suite under
the **interpreter** backend; it is deliberately absent from LAWS/PROOF because
the on-curve decode is inadmissible in the proof normalizer's budget (one
isolated law exceeded 110 s there). Fixture receipts: 35/35 PASS through the
interpreter backend; `bend pkgs/protocols/wallet_crypto.bend --check-only` →
ALL PROOFS CHECK; a bounded isolated probe (`.scratch/wc_laws_proof.bend`,
laws-only minimization of the committed block) → ALL PROOFS CHECK in ~2.5 s.
Native compilation of the runner deterministically stack-overflows at the
emission stage (`literal too large to expand` class of failure; see §6);
the recorded backend is the interpreter.

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | HMAC creation/verification pairs (`createHmac`/`verifyHmac`; the BRC-2 HMAC test vector) | Implemented through `execute_crypto`; the published MAC and an altered MAC are exercised |
| G2 | Legacy BRC-1 message framing for BRC-2/BRC-3 requests/responses | Both BRCs mark the BRC-1 framing historical (Status Notes); current implementations use BRC-100; nothing to preserve or migrate here |
| G3 | 256 MiB wire-frame bound on byte arrays (`MAX_WALLET_WIRE_FRAME_BYTES`) | A unary-Nat count this large is inadmissible in this tree by arithmetic policy; enforcement belongs to the host adapter; recorded, not approximated |
| G4 | AES-256-GCM / ECDH / ECDSA / HMAC | Implemented through the existing wallet engine; PBKDF2 remains a separate primitive |
| G5 | BRC-2 "Compatibility Clarification" migration policy (earlier X/Y-hashed construction) | Normative application policy, not a boundary check; no codec invented |
| G6 | `seekPermission` default (true) not applied | Defaults are host concerns (interface100 rule: no default is applied inside validation); only shape is checked |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | `Common.protocol_id_or_invalid` restricts security to 1\|2; BRC-43 and the BRC-100/ts-stack wire contract admit 0\|1\|2, and BRC-2's own §Encryption Request example uses level 0. This module reuses the BRC-100 `wp_ok` rule (0\|1\|2), **not** the Common rule; the divergence between Common and the wallet layer is recorded here rather than silently reconciled | module header; this row |
| A2 | BRC-3 §Signature Verification Response allows `result: false`; the installed TS SDK types `VerifySignatureResult.valid` as `true` and result-validation requires literal `true` (`affirmative`). This module follows the BRC text (accepts both booleans). A host that must interoperate with the installed SDK's result validator should enforce literal `true` at its boundary | module header; `verify_signature_result`; fixture `wc-verify-signature-result-false`; this row |
| A3 | `seekPermission` absence (None) vs explicit false: the BRC-100 default is `true`; validation here stores the field verbatim and never substitutes a default, so an omitted field is *distinguishable* from an explicit false | module header; G6 |
| A4 | `privilegedReason` present while `privileged` is absent/false: accepted if it is 5..50 UTF-8 bytes (ts-stack `priv_parts` semantics: length enforced whenever present; presence required only when privileged). This matches the installed validator, not a stricter invented rule | `gate_privilege`; this row |
| A5 | Ciphertext length lower bound (48) enforced on BOTH the decrypt request and the encrypt result. BRC-2 states the rule for decryption inputs; the encrypt-result floor is the symmetric reading of the same `IV ‖ ct ‖ tag` framing (minimum plaintext is zero bytes) | module header; `encrypt_result`; this row |
| A6 | `hashToDirectlySign/Verify` presence rules: BRC-100 requires "exactly one of `data` / hash" and "a present hash must be 32 bytes". BRC-3 predates direct-hash signing and is silent; the rule comes from BRC-100 (`validationHelpers.ts`), applied uniformly | module header; `mode_ok`; this row |
| A7 | protocol name stored as given (no trim/lowercase at this boundary); normalization to BRC-43 form is `brc43_contract.bend`'s duty (DEPENDENCY). Valid requests may carry `"BRC2 Test"` (published case); the normalized form is `brc2 test` | module header; §2.3 row 2; this row |
| A8 | DER signature bounds: BRC-100 requires canonical DER ≤ 72 bytes; BRC-3 says "DER format" without a bound. The 72-byte bound is applied (it is the installed validator's rule); length-only-72 is not a substitute for canonicality | `create_signature_result`, `der_gate`; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| BRC-2 test counterparty | `0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1` (BRC-2 §Test Vectors) |
| BRC-2 published ciphertext | 86 bytes (`[252, 203, 216, …, 72, 124]`, BRC-2 §Test Vectors) |
| BRC-2 plaintext | `BRC-2 Encryption Compliance Validated!` (38 bytes, BRC-2 §Test Vectors) |
| BRC-3 signed message | `BRC-3 Compliance Validated!` (27 ASCII bytes, BRC-3 §Test Vectors) |
| BRC-3 published DER signature | 70 bytes (`48 44 02 20 2b 22 3a 9c …`, BRC-3 §Test Vectors; internally consistent `0x2b…`/`0x76…` positive integers, all r/s leading bytes < 0x80) |
| Level-0 protocolID example | `0`, `"hello world"` (BRC-43 §Examples 1; also BRC-2 request shape) |
| Level-2 protocolIDs | `"BRC2 Test"` (BRC-2 §Test Vectors), `"document signing"` (BRC-43 §Specification example), `"BRC3 Test"` (BRC-3 §Test Vectors) |

Backend: the fixture suite executes under the **interpreter** backend
(`--backend interpreter`); the native backend fails at the emission stage with
`the machine stack overflowed (a deep recursion, or a literal too large to
expand)` (bend 2.0.40). No native-compiled run is claimed. `ESM` was not
attempted. The interpreter report is retained at
`.scratch/wallet-crypto-report.json` (report regenerated per run; not
committed, scratch is gitignored).

## 7. Base decisions

| Decision | Effect |
|---|---|
| Reuse the checked BRC-100 records (`interface100`) instead of re-declaring the four pairs | Zero semantic drift on shared fields; this module adds only the BRC-2/BRC-3-specific framing rules |
| LAWS use the `anyone` counterparty; the published `Explicit` vector path is fixture-only | Keeps the global proof gate within its addition budget; evidence paths are distinct and both recorded |
| No defaults applied inside validation | Defaults (seekPermission=true etc.) are host concerns; validation only checks |
| Ports, never Booleans | No caller can assert an encryption/signing outcome into existence; capability bytes come from closed sums |
| `verify_signature_result` accepts both JSON booleans (BRC-3 text) | Installed-SDK divergence is documented (A2), not silently adopted |

## 8. Scanner & directives for follow-up

- Any future HMAC pair bead should mirror this structure (four-pair boundary,
  `interfaces100` reuse, fixture provenance discipline).
- If the on-curve check is ever required inside LAWS/PROOF for this module's
  vectors, do it in a separate generated proof module with a measured budget,
  not by widening this one.
- A2 should be revisited if the installed SDK ever types `valid: boolean`;
  the fixture `wc-verify-signature-result-false` will then need its expected
  value re-reviewed (it is the canary for this ambiguity).
- The four-pair records below ride `{..}` positional construction against
  `interface100`; field reordering in that module would break this module at
  compile time — acceptable coupling, recorded here.
