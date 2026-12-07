# Identity-linked token records — requirements ledger

Bead: `bsv-plan-cat-identity-tokens` (Batch XIII, contracts lane; real crypto wiring in `bsv-plan-proto-identity-markets-real`). Contract module:
`pkgs/protocols/identity_tokens.bend`. Fixture suites: `conformance/fixtures/identity-tokens/identity_tokens_batch.txt`
(20 lanes; runner `conformance/identity_tokens_runner.bend`) and `conformance/fixtures/identity-markets-real/fixtures.jsonl`
(real-crypto ESM suite).

Pinned references: BRC-107 (`ReferenceRepos/BRCs/tokens/0107.md`) and BRC-108
(`ReferenceRepos/BRCs/tokens/0108.md`). Withdrawn BRC-92 behavior is NOT imported.

**Coverage statement.** Exact clause-level coverage for BRC-107 (Enhanced Mandala Token
Protocol with Cryptographic Commitments) and BRC-108 (Identity-Linked Token Protocol).
**Contract coverage is not whole-BRC conformance.** Every normative statement is assigned to
exactly one of:

- **IMPLEMENTED** — checked by the boundary and/or cited fixtures/laws.
- **DEPENDENCY** — a named module owns the backing.
- **ADAPTER** — an external operation; typed port, never a Boolean.
- **GAP** — known unimplemented gap; recorded with reason.
- **AMBIGUITY** — underspecified; resolution chosen and recorded.

## BRC-107 — Enhanced Mandala Token Protocol

| Clause | Assignment | Notes |
|---|---|---|
| Fungible token output carries assetId, amount, commitment | IMPLEMENTED | `FungibleTokenOutput{asset_id, amount, commitment}`; asset_id non-empty, amount > 0 (U64), commitment 32 bytes. Fixture `fungible-ok`/`fungible-bad`. |
| NFT token output carries assetId, commitment | IMPLEMENTED | `NftTokenOutput{asset_id, commitment}`. Fixture `nft-ok`/`nft-bad`. |
| Commitment = H(assetId \|\| amount \|\| prevTxid \|\| nonce) | AMBIGUITY / GAP | Hash preimage byte encoding of `amount` is unspecified; commitment carried as opaque 32 bytes and length-checked only. No encoding invented. |
| Conservation check sum(inputs) == sum(outputs) | IMPLEMENTED | `transfer_request_valid` checks total_in == total_out and sums match with overflow detection. Fixture `transfer-ok`/`transfer-bad`. |
| SPV / Merkle proof validation | IMPLEMENTED (checked profile) / ADAPTER | Wired via `verify_chain_proof` (`BeefValidate.graph_verify` against a caller-supplied anchored `Spv.ChainView`; see Real Crypto Wiring Update below). Obtaining live chain headers remains an adapter duty. |
| Backward compatibility with BRC-92 | N/A (withdrawn) | BRC-92 is withdrawn; not imported. |

## BRC-108 — Identity-Linked Token Protocol

| Clause | Assignment | Notes |
|---|---|---|
| Genesis output: assetId, issuerCertificateHash, complianceRules, identityCommitment | IMPLEMENTED | `GenesisOutput`; issuer cert hash and commitment 32 bytes; compliance rules validated. Fixture `genesis-ok`/`genesis-bad`. |
| Compliance rules structure (version, requireIdentity, allowedCertificateTypes, requiredFields, restrictions) | IMPLEMENTED (shape) | `ComplianceRules` with version == 1 and non-empty allowed cert types when identity required. Fixture `compliance-ok`/`compliance-bad`. |
| Identity-linked token output: assetId, amount, recipientCertificateHash, identityCommitment | IMPLEMENTED | `IdentityTokenOutput`. Fixture `identity-output-ok`/`identity-output-bad`. |
| Transfer identity checks (sender cert valid, not revoked, recipient cert type allowed, required fields revealed) | IMPLEMENTED (typed + real crypto binding) | `IdentityProof` + `identity_proof_valid` + `verify_identity_certificate_binding` (see updates below). Revocation registry lookup remains an adapter duty. |
| Compliance attestation (rulesVersion, checksPassed, timestamp, attestorSignature) | IMPLEMENTED (shape + real ECDSA) | `ComplianceAttestation` + `verify_compliance_attestation` (`Common.verify_der_ecdsa`; see update below). |
| Identity-aware transfer request validation | IMPLEMENTED | `IdentityTransferRequest` composes base transfer + identity proof + attestation. Fixture `identity-transfer-ok`/`identity-transfer-bad`. |
| Issuer authentication (certificate verification) | IMPLEMENTED (real crypto) | Wired via `verify_issuer_certificate` (`CertificatesReal.verify_certificate_signature`; see update below). |
| Selective field revelation / decryption | ADAPTER | Decryption is a backend duty; only presence/validity of revealed fields is checked here. |
| Identity-based recovery (time-locked) | GAP | Not modeled in this slice. |
| Certificate levels and permissions | GAP | Not modeled in this slice. |
| Zero-knowledge proofs | GAP | Not modeled in this slice. |

## Repair (review findings)

### 1. Byte-domain validation for hash32

- Policy: shared byte-domain validator Validated.bytes_ok (pkgs/primitives/validated.bend)
  requires every element < 256. hash32 now checks length (32n) AND Validated.bytes_ok.
- Rejection: sample_hash32_bad_byte = 32 elements with one element 256 -> hash32 = False.
- Valid: sample_hash32_valid = 32 bytes all 7 -> True.
- Law: bsv_plan_cat_identity_tokens_hash32_valid, bsv_plan_cat_identity_tokens_hash32_bad_byte_reject.

### 2. BRC-108 sender certificate hash binding

- Clause: BRC-108 Verification Protocol - senderCertHash != transfer.transaction.inputs[0].certificateHash -> reject.
- Pure model: IdentityProof.input_cert_hash carries the input's claimed certificate hash explicitly;
  identity_proof_valid requires bytes_eq(sender_cert_hash, input_cert_hash) (plus hash32 on both).
- Supplied adapter evidence: sender_cert_valid, sender_not_revoked, recipient_cert_type_allowed,
  required_fields_revealed, and input_cert_hash are all caller-supplied; cryptographic certificate
  verification, revocation lookups, and chain proof remain behind IssuerAuthOutcome/ChainProofOutcome.
- Matching case: sample_identity_proof_valid (sender=input=sample32(5)) -> True.
- Mismatched case: sample_identity_proof_input_mismatch (sender sample32(5), input sample32(7)) -> False.
- Laws: bsv_plan_cat_identity_tokens_identity_proof_input_match_ok,
  bsv_plan_cat_identity_tokens_identity_proof_input_mismatch_reject,
  bsv_plan_cat_identity_tokens_identity_transfer_input_match_ok,
  bsv_plan_cat_identity_tokens_identity_transfer_input_mismatch_reject.


## Real Crypto Wiring Update (`bsv-plan-proto-identity-markets-real`, 2026-12-02)

- **Removed stubs in place:** Deleted `issuer_authentication`, `issuer_authentication_with_backend(Bool)`, `chain_proof`, and `chain_proof_with_backend(Bool)`.
- **Wired in place:** `verify_issuer_certificate` (`CertificatesReal.verify_certificate_signature`), `verify_chain_proof` (`BeefValidate.graph_verify` requiring `GraphVerified{}` against a caller-supplied anchored `Spv.ChainView`), `verify_compliance_attestation` (`Common.verify_der_ecdsa` with byte-domain & SEC checks), and `verify_identity_certificate_binding` (dual BRC-52 certificate signature verification + `SHA-256(certificate_preimage)` matching `input_cert_hash` + allowed cert type membership).
- **Evidence:**
  - Vectors: 9 real-crypto ESM fixtures (`idtok-issuer-cert-{valid,forged}`, `idtok-chain-proof-{valid,untrusted-anchor}`, `idtok-compliance-{valid,forged}`, `idtok-cert-binding-{valid,hash-mismatch,disallowed-type}`) in `conformance/fixtures/identity-markets-real/fixtures.jsonl` (45/45 PASS, altered-expectation exit 1).
  - Laws: retired `bsv_plan_cat_identity_tokens_issuer_auth_unavailable` and `bsv_plan_cat_identity_tokens_chain_proof_unavailable`; added quantified fail-closed laws `bsv_plan_proto_id_mkt_idtok_compliance_bad_shape_rejected` and `bsv_plan_proto_id_mkt_idtok_cert_binding_bad_hash_rejected`.
