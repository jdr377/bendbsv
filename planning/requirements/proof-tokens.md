# Proof-token records requirements ledger

Bead: bsv-plan-cat-proof-tokens. Module: pkgs/protocols/proof_tokens.bend.
Runner: conformance/proof_tokens_runner.bend (8 lanes).

## BRC-113 Merkle Proof Token

| Clause | Assignment | Notes |
|---|---|---|
| Token ID = SHA-256(genesisTxId || outputIndex LE || immutableChunkBytes) | IMPLEMENTED | token_id_derive uses Hash.sha256. |
| outputIndex starts at 1 | IMPLEMENTED | merkle_token_claim_valid requires output_index > 0. |
| immutableChunkBytes non-empty | IMPLEMENTED | list_nonempty check. |
| Merkle proof / block header verification | DEPENDENCY/ADAPTER | ProofVerifyOutcome, default unavailable. |

## BRC-115 Identity-deterministic token verification

| Clause | Assignment | Notes |
|---|---|---|
| Commitment, identity binding, cert hashes are 32-byte checked | IMPLEMENTED | hash32 (length + byte domain). |
| sender cert hash matches input cert hash | IMPLEMENTED | bytes_eq binding. |

## BRC-117 Proof-of-indexing

| Clause | Assignment | Notes |
|---|---|---|
| Work commitment 32 bytes, dest/nonce non-empty, pow ok | IMPLEMENTED | indexing_mint_claim_valid. |
| PoW verification / indexing attestation | DEPENDENCY/ADAPTER | typed unavailable outcomes. |

## Laws

bsv_plan_cat_proof_tokens_merkle_claim_ok, _merkle_claim_reject,
bsv_plan_cat_proof_tokens_identity_det_ok, _identity_det_reject,
bsv_plan_cat_proof_tokens_indexing_ok, _indexing_reject,
bsv_plan_cat_proof_tokens_proof_verify_unavailable,
bsv_plan_cat_proof_tokens_indexing_attest_unavailable.
'''


## Real Crypto Wiring Update (`bsv-plan-proto-identity-markets-real`, 2026-12-02)

- **Removed stubs in place:** Deleted `proof_verify`, `proof_verify_with_backend(Bool)`, `indexing_attest`, and `indexing_attest_with_backend(Bool)`.
- **Wired in place:** `verify_proof_token_signature` (`merkle_token_claim_valid` + `Common.verify_der_ecdsa`), `verify_identity_det_claim_certs` (dual BRC-52 `CertificatesReal.verify_certificate_signature` + `SHA-256(preimage)` matching `sender_cert_hash`/`recipient_cert_hash`), and `verify_indexing_attestation` (`Common.verify_der_ecdsa` over `SHA-256(work_commitment || dest_address || nonce)`).
- **Evidence:**
  - Vectors: 6 real-crypto ESM fixtures (`pt-merkle-sig-{valid,forged}`, `pt-id-det-certs-{valid,mismatch}`, `pt-indexing-attest-{valid,forged}`) in `conformance/fixtures/identity-markets-real/fixtures.jsonl` (45/45 PASS, altered-expectation exit 1).
  - Laws: retired `bsv_plan_cat_proof_tokens_proof_verify_unavailable` and `bsv_plan_cat_proof_tokens_indexing_attest_unavailable`.
