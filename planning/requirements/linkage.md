# Protected key-linkage claims — requirements ledger

Bead: `bsv-plan-cat-linkage` (Batch X, main lane). Contract module:
`pkgs/protocols/linkage.bend`. Fixture suite:
`conformance/fixtures/linkage/contract_fixtures.jsonl` (12 lanes; runner
`conformance/linkage_contract_runner.bend`) — **12/12 PASS under the
interpreter backend** (native emission stack-overflows on this host; never
relabeled).

**Coverage statement.** Exact clause coverage for the *claim-context →
transport-record → proof-type envelope* boundary of BRC-69/72/93/94/97:
bind-before-verify ordering, SEC-1 width for record fields, record type,
proof-type-0 semantics (empty payload), unsupported-type result for every
unannounced proof-type, round-trippable self-consistency of the claim context,
and executable BRC-94 Schnorr verification and BRC-2 decryption.
**Contract coverage is not whole-BRC conformance.** Binding `bytes_eq` decides
only byte identity; it never proves the counterparty/prover are who they claim
to be (that is the verifier's task against BRC-42/43 derivation, after
decryption). Normative clauses are assigned to exactly one of: **IMPLEMENTED**
/ **DEPENDENCY** / **ADAPTER** / **GAP** / **AMBIGUITY**.

## Catalog verification

The catalog uses the pinned BRC revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.
`verify_schnorr_claim` checks compressed widths and the byte domain before
verifying both BRC-94 equations. `verify_counterparty_revelation` binds the
expected parties before the BRC-2 decryptor checks the verifier key and the
BRC-43 transport invoice, opens both payloads, and verifies the BRC-94 proof.
The invoice uses the revelation timestamp. Freshness and replay policy remain
with the caller.

`check_specific_revelation` compares the expected parties, level, protocol,
and key ID before decrypting the BRC-72 payloads. BRC-97 proof-type zero returns
`UnverifiedSpecificLinkage` with the claimed offset. The surrounding context
check and authenticated transport do not prove that offset's derivation.
Reserved tags and nonempty proof-type-zero payloads are rejected.

The 17 compiled catalog cases reuse the independent BigInt secp256k1 and
Node AES-GCM oracle from `conformance/fixtures/key-linkage`. They check the
challenge, shared point, proof-type-zero offset, both Schnorr equations,
wrong contexts, tampered ciphertext, and non-byte values. The compiled driver
also rejects the altered valid-revelation and equation-two expectations.
[Compiled catalog cases](../../conformance/fixtures/linkage/verified_claims.mjs)

The retained catalog suite passed 12 cases in 5.5 s at 367924 KiB peak RSS.
The existing backend suite passed all 27 cases and its altered signature
expectation exited 1. The module and runner typechecks passed. Targeted
proof group 67 passed in 3.5 s at 288392 KiB peak group RSS.


## BRC-69 — Revealing Key Linkages

| Clause | Assignment | Notes |
|---|---|---|
| Method 1 returns the root ECDH shared point (not the offsets or derivation universe) | DEPENDENCY | The wallet derives it live; nothing persists here. |
| Method 2 returns the per-invoice offset (HMAC of the derivation universe) | DEPENDENCY | Same. |
| Method 1 scope is neither a bounded grant nor protocol-limited | DEPENDENCY | Permissions/policy is ADAPTER duty at the host. |
| Method 2 scope is not an unconditional confidentiality guarantee | ADAPTER | Host duty for UI copy; the claim context can name the scope; this contract does not verify scope ownership. |
| counterparty must not be `self` for revelation | IMPLEMENTED | `record_ok` rejects before dispatch via `bytes_eq(ctx_prover, ctx_counterparty)`; fixture `linkage-cp-self-linkage`. |
| counterparty `anyone` (pubkey 1) has a public private key revelation serves no purpose | ADAPTER | Wallet policy duty; not enforced here (documented in counterparty_ok fail-closed otherwise). |
| Claim context: Method 1 = counterparty-revelation; Method 2 = specific-revelation | IMPLEMENTED | `LinkageMethod` tags the ClaimContext; dispatch enforces the kind binding (`KindMismatch{}`); fixtures `linkage-cp-*`, `linkage-spc-*`. |
| Claim context: (security_level, protocol, key_id) binding | IMPLEMENTED | Specific-record gates compare each field against the claim; fixtures `linkage-spc-wrong-security-level`, `-wrong-protocol`, `-wrong-key-id`. |
| Claim context: SEC-1 prover/verifier/counterparty from the record | IMPLEMENTED | `sec1_pubkey_ok` every record field; binding before validity so a record for the wrong parties is rejected on binding first. |
| `receiver` (verifier) is arbitrary; not restricted | IMPLEMENTED | No constraint on verifier bytes other than SEC-1 shape at this boundary. |
| Method-2 offset sensitivity; not to be shared outside the verifier | ADAPTER | Host/UI policy duty (REVOKE_ON_REVEAL copy, ledger policy). |
| Primacy of the specific claim's declared context between sessions | ADAPTER | Host duties (caches etc.) out of scope here. |

## BRC-72 — Protecting Linkage in Transit

| Clause | Assignment | Notes |
|---|---|---|
| `counterparty-revelation` record: `type`, `prover`/`verifier`/`counterparty` hex pubkeys, `revelationTime` ISO, `encryptedLinkage` base64 | IMPLEMENTED (shape, widths) | Record validator + binding gates; `revelationTime` presence checked only — grammar (`ISO 8601`) is ADAPTER duty; `encryptedLinkage` must be non-empty; presence + bytes. |
| `specific-revelation` record: same identity fields + `protocolID` (array `[level, protocol]`), `keyID`, `encryptedLinkage` base64 | IMPLEMENTED (shape, widths) | Protocol and key ID carried as ClaimContext strings; the JSON array framing is the adapter's encoding duty. |
| Encryption uses BRC-43 protocol `counterparty linkage revelation`, level 2, key ID = ISO timestamp | DEPENDENCY / ADAPTER | The wallet derives that key ID live; this module carries the time string for the record. |
| Encryption protocol `specific linkage revelation <s> <p>` level 2, key ID = disclosed specific linkage's key ID | DEPENDENCY / ADAPTER | Same. |
| Encryption primitive | IMPLEMENTED | Both encrypted catalog paths use the BRC-2 authenticated decryptor. |
| Decryption by the verifier's private key against the prover's pubkey | IMPLEMENTED | The derived verifier public key must match the record; the caller supplies the private key. |
| Base64 of `encryptedLinkage` | ADAPTER | Carried opaquely as bytes; not re-encoded here. |

## BRC-93 — Limitations of linkage revelation

| Clause | Assignment | Notes |
|---|---|---|
| Verifier cannot confirm shared secret or offset correctness from the record alone | GAP | This is the *design property* of the scheme; no runtime check deletes it. Documented assumption, not a privacy guarantee. |
| Method 1 forces trust in the prover | IMPLEMENTED | BRC-94 verifies the Method-1 shared point when a proof is supplied. |
| Method 2 forces trust in the prover's (protocolID, keyID) claim | GAP | BRC-97 proof type zero carries an unverified claim. |
| BRC-72 encryption protects transit only | ADAPTER / GAP | Plaintext inside `encryptedLinkage` is opaque until verified. No cached-plaintext claims made here. |

## BRC-94 — Verifiable shared secrets (Schnorr)

| Clause | Assignment | Notes |
|---|---|---|
| Proof = `(R (33B), S' (33B), z (big-endian bytes))` | IMPLEMENTED (structural widths) | `schnorr_proof_ok` checks R and S' are SEC-1 compressed and z is a nonempty 1–32-byte value; record gains no claimed trust without valid arithmetic. |
| `e = H(A‖B‖S‖S'‖R) mod n` | IMPLEMENTED | The catalog delegates the transcript hash and scalar reduction to `key_linkage.bend`. |
| Verify `z·G = R + e·A` and `z·B = S' + e·S` | IMPLEMENTED | The catalog calls the existing secp256k1 verifier. A fixture isolates a failure of the second equation. |
| z must be in `[1, n)` scalar field | IMPLEMENTED | The verifier rejects `z ≥ n` and `z = 0`. |
| Not a proof of *authorship* of other bundles | DEPENDENCY | Out of scope of this contract by construction. |

## BRC-97 — Proof-type envelope

| Clause | Assignment | Notes |
|---|---|---|
| Binary format: 1-byte proof-type + variable payload | IMPLEMENTED (structured record) | This contract carries `proof_type: U32` + `proof: +List<U32>` on the record; framing is the adapter's duty on the wire. |
| Proof-type 0: no proof; Proof payload EMPTY | IMPLEMENTED | `proof_type_supported(0) == True{}` gate; non-empty payload → `BadProofPayload{}`; law `bsv_plan_cat_linkage_proof_type_supported_zero`; fixture `linkage-spc-proof-type-unsupported` (type 1) and `linkage-spc-proof-payload` (type 0 non-empty). |
| Proof-types 1–255: reserved for future schemes | IMPLEMENTED (reject) | All currently unsupported → `UnsupportedProofType{}` — the honest typed answer; never silently trusted. |
| Verifier must enforce an empty payload when proof-type is 0 | IMPLEMENTED | Same gate. |
| Future BRCs assign types 1..255 to concrete schemes | DEPENDENCY | No assignment exists in the pinned 2026-11 tree; catalog review will revisit. |
| Encrypted as per BRC-72 alongside the offset | ADAPTER | Host duty. |

## Quantified scope (honest)

- 12 retained fixtures pin: 6 claim/record binding lanes, 1 self-linkage rejection, 1 record-type mismatch, 2 proof-type envelope lanes, 1 Schnorr port lane, 1 empty-encrypted-payload lane (2 Rabin-style port lanes retained on the wallet-math side, this suite is linkage-dedicated).
- Laws: `bsv_plan_cat_linkage_proof_type_supported_zero`, `_reject`, `_record_type_counterparty`, `_record_type_specific`, `_record_type_unknown`, `_schnorr_bad_width` — all reflexivity.
- No privacy guarantee is executable at this boundary; parsing decorated bytes decides syntactic properties only.
- `kernel_checked = 0`; interpreter backend at the gate.

## Real Cryptographic Verification (`bsv-plan-keylink-proofs`, 2026-12-02)

Module: `pkgs/crypto/key_linkage.bend`. Compiled ESM fixture suite: `conformance/fixtures/key-linkage/fixtures.jsonl` (27 lanes; runner `conformance/key_linkage_runner.bend`; driver `conformance/key_linkage_driver.mjs`; wired into `scripts/verify.ps1` with altered-expectation negative control).

- **BRC-94 Schnorr ZKP (IMPLEMENTED):** Full secp256k1 point validation via `Sec.decode_sec_pubkey` on `A`, `B`, `S`, `R`, `S'`; response scalar `z` validated in `[1, n-1]` (1..32 big-endian bytes); exact 165-byte compressed transcript `SHA-256(enc33(A) || enc33(B) || enc33(S) || enc33(S') || enc33(R)) mod n`; real curve equations `z*G == R + e*A` (`Equation1Failed{}`) and `z*B == S' + e*S` (`Equation2Failed{}`) checked via `SecpLimb.CheckedEq`. Verified by 27/27 compiled ESM fixtures including an equation-2 isolation vector where equation 1 holds while equation 2 fails.
- **BRC-97 Proof-Type Envelope (IMPLEMENTED):** Quantified laws prove Proof-Type `0` requires empty payload (`NoProofZero{}` -> explicit `UnverifiedSpecificLinkage`, never conflated with a ZKP) and every reserved Proof-Type `1..255` fails explicitly with `UnsupportedProofType{tag}`.
- **BRC-69 / BRC-72 Transport & Binding (IMPLEMENTED):** Delegates encrypted linkage transport to BRC-2 (`Brc42Limb` + `Aes.aes_gcm_encrypt` / `Aes.aes_gcm_decrypt`, cross-checked against the published BRC-2 official vector in `0002.md`); rejects self-linkage (`A == B`); binds prover/verifier/counterparty identities and normalized BRC-43 protocol/key IDs. Note: the 2023 illustrative base64 strings in `0072.md` predate the 2026-09-30 BRC-2 clarification (`0002.md` §Compatibility Clarification explicitly notes earlier BRC-2 ciphertexts are not automatically compatible).
- **BRC-93 Privacy Limits (DOCUMENTED ASSUMPTION — NOT AN ANONYMITY THEOREM):** A verified BRC-94 proof proves `S = a * B` is authentic; it does not prevent the verifier from deriving all BRC-42 child keys or BRC-2 encryption keys for `(prover, counterparty)` across protocols/key IDs once `S` is revealed. Method-2 revelations under Proof-Type `0` provide no independent cryptographic verification and require trusting the prover. The executable catalog paths above use the same crypto backend.
