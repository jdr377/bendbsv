# BRC-108: Identity-Linked Token Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0108.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `666f6143bad608a43ba7bfb8ff78fdb62b7e9cd02b984e506fd19b1ecdea98d2`)
- **Normative dependencies read:** BRC-52/53 (certificates/revelation),
  BRC-107 (token base — doc 0107), BRC-92 (withdrawn predecessor).
- **Bend modules reviewed:** `pkgs/protocols/identity_tokens.bend`
  (`identity_proof_valid :561`, `verify_identity_certificate_binding
  :376`, `identity_transfer_valid :585` — verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**real cert crypto; compliance semantics not delivered**).

## 1. What the BRC requires

Classes Open/Verified/Restricted (23–29). Genesis output carries
`identityCommitment = H(assetId‖issuerCertificate‖complianceRules‖maxSupply)`
(31–46); ComplianceRules JSON: version, requireIdentity,
allowedCertificateTypes, requiredFields, restrictions{countries,
minCertificateLevel, maxAmountPerIdentity, cooldownPeriod} (48–65).
Transfer: `identityCommitment = H(assetId‖amount‖certificateHash‖prevTxid)`
(67–78). Verification MUST (131–172): standard token checks (text says
"from BRC-106" at 133 — cross-ref error, means 107 lane), then identity
checks: verify sender cert, not-revoked `isSpent(revocationOutpoint)`,
`H(senderCert)==inputs[0].certificateHash`, decrypt required fields and
evaluate compliance rules, recipient cert type allowed. Selective
revelation via BRC-52/53 keyring (174–198); recovery script CSV
(200–218); levels/permissions (220–242); ZK support (301–306).
Vectors placeholders.

## 2. Bend implementation map

| Requirement | Bend disposition (`identity_tokens.bend`) | Notes |
|---|---|---|
| Cert verify + hash binding | **Real:** `verify_identity_certificate_binding :376` (verified) — both BRC-52 sigs, type membership, `SHA256(preimage)==input_cert_hash` (`:345-377`) | Strongest part; separate function |
| Not-revoked | **Bool assertion** in `IdentityProof.sender_not_revoked` (`:244-247`); `identity_proof_valid :561` trusts 4 caller Bools + genuine hash equality (`:561-568`, verified) | No `isSpent` lookup |
| Compliance evaluation | **Absent:** `compliance_rules_valid` checks version==1 + nonempty types only (`:398-403`); required_fields/countries/levels/amounts/cooldown carried, never evaluated | Spec `meetsComplianceRules(fields,…)` (160) has no counterpart |
| Attestation sig | Real DER ECDSA (`:309-329`) but over **caller-supplied `payload_digest32`**; timestamp/semantics discarded (`:327`) | Valid sig over arbitrary digest passes — module doesn't bind digest to rules/checks |
| Commitment formulas | Never recomputed (header `:21-24`, opaque) | Same as 107 |
| Wire format | Absent: no `21…` script parse/build; `GenesisOutput` lacks `maxSupply` (`:182-188`); `TokenKind` enum consumed by no validator | |
| Composition | `identity_transfer_valid :585` = shape checks only (verified); real binding/attestation/SPV functions never invoked inside it | Host sequences manually |

## 3. Correctness argument

Certificate-binding crypto is genuinely sound (dual BRC-52 verification +
preimage-hash equality, oracle-pinned). But the *decisive* composed
predicate trusts caller Bools for revocation/type/fields-revealed, and
compliance-rule evaluation — the protocol's compliance core — does not
exist. Attestation verification proves *someone signed some digest*,
not that the digest encodes these rules/checks. So authentication is
real in parts, compliance is assertion.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed records incl. full ComplianceRules fields (`:170-256`) | Fields carried ≠ evaluated |
| Vectors | Real-oracle lanes: issuer-cert valid/forged, binding valid/hash-mismatch/disallowed-type, attestation valid/forged (independent Node secp256k1/BRC-52), contract batch shapes | Negative controls present for crypto parts only |
| General proof | Closed samples + quantified fail-closed (bad-shape attestation reject, bad-hash binding reject) | No law for compliance evaluation (none implemented) |
| Kernel | `kernel_refs:0`, `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause ("verify BRC-52 issuer/sender certs, hash
binding, ECDSA attestations") matches code parts; assumption correctly
excludes revocation registry + ZK. Clause reads stronger than composed
validator delivers — cite component functions, not `identity_transfer_valid`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Compliance evaluation absent** (main finding, §3).
2. **Revocation = Bool assertion**; no UTXO-spent lookup.
3. **Attestation digest unbound** by module (host must construct).
4. **No wire format; commitment recomputation absent** (as 107).
5. **Uncomposed validators:** transfer check never calls real crypto.
6. Host: cert issuance/discovery, revocation status, BRC-53 field
   decrypt/reveal, certifier trust, clocks (attestation/cooldown/recovery).

## 6. Verdict

**Bounded contract with real certificate/attestation cryptography;
compliance semantics not delivered.** Stronger than 107 on authentication,
weaker than its clause reads: fields-revealed⇒rules-satisfied remains
caller assertion in the composed path. `delivered-bounded` stands only
for the component readings.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement compliance evaluation over revealed fields; bind attestation digest construction in-module.
- Compose binding+attestation+SPV+conservation into one transfer verifier; pin commitment preimage (see 0107 follow-up).
