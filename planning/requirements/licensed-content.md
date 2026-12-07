# Licensed content requirements ledger

Beads: `bsv-plan-cat-licensed-content`, `bsv-plan-protocol-content-evidence.6`, `bsv-plan-protocol-content-evidence.7`.
Module: `pkgs/protocols/licensed_content.bend`.
Normative inputs: [BRC-170](../../ReferenceRepos/BRCs/apps/0170.md),
[BRC-190](../../ReferenceRepos/BRCs/apps/0190.md), and
[BRC-198](../../ReferenceRepos/BRCs/apps/0198.md) at pinned BRCs revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

## BRC-170 Locked Content Header (LCH)

| Clause | Assignment | Notes |
|---|---|---|
| §1.1 LCH file framing | IMPLEMENTED | `parse_lch_file` checks byte domain, exact `4c 43 48 01` magic, 8-byte BE header length, and exact header/ciphertext split. `verify_lch_container_ciphertext` requires inline ciphertext length and SHA-256 match, or at least one locator when ciphertext is absent (quantified law). |
| §1.5 Validity intervals | IMPLEMENTED | `lch_interval_active` enforces `notBefore < notAfter` (when bounded) and half-open `notBefore <= now < notAfter` over checked `U64` timestamps. |
| §§2.1–2.2 Object preimages, IDs & BRC-77 signed objects | IMPLEMENTED | `lch_preimage` and `lch_object_id` hash `UTF8("LCH/" \|\| T \|\| "/1") \|\| 0x00 \|\| CBOR(B)` across all 17 registered body types. `verify_lch_signed_object` verifies real BRC-77 signatures (enforcing `anyone` verifier where required and exact expected signer identity). |
| §§8.1–8.2 Segmented AES-256-GCM (`#a256gcm-segmented-v1`) | IMPLEMENTED | `lch_key_id` computes `SHA-256("LCH key id v1" \|\| 0x00 \|\| CEK)`. `validate_lch_descriptor` checks `segmentCount = max(1, ceil(P/S))`, `ciphertextLength = P + 16*segmentCount` with checked U64 arithmetic, and exact contiguous non-empty `keyPeriods` partitioning `[0, segmentCount)`. `open_lch_segment` verifies CEK commitment before decryption, constructs exact 12-byte IV (`noncePrefix \|\| uint64be(i)`) and AAD, checks exact record length (including empty plaintext and shorter final segment), and authenticates/decrypts via `Aes.aes_gcm_decrypt`. |
| §§10.3–10.4 CEK key grants | IMPLEMENTED | `verify_raw_cek_grant` verifies exact 64-byte `keyId \|\| CEK` and CEK commitment. `open_brc78_cek_grant` enforces normative BRC-78 version `42 42 10 33` (rejecting reversed `10 33 42 42`), exact releaser/subject identities, real BRC-78 decryption, and CEK commitment. |
| §§1.2–1.6, 3–7, 9, 11–12 CBOR/ODRL/C2PA/HTTP/wallet | ADAPTER | Deterministic CBOR parsing/re-encoding, ODRL 2.2 policy evaluation, C2PA provenance, UHRP/CHIRP/HTTPS content retrieval, BRC-103/104/105 transport, and BRC-100 wallet payment construction remain host/adapter duties. |

## BRC-198 Overlay Acquisition & Listing Covenants

| Clause | Assignment | Notes |
|---|---|---|
| §§3, 5 Settlement packets (`lch-covenant-settlement`, `lch-lookup-settlement`) | IMPLEMENTED | `verify_brc198_settlement_packet` hashes `UTF8("BRC-OUTPUT/1/" \|\| T) \|\| 0x00 \|\| UTF8(JCS(B))` and verifies BRC-77 `anyone` signature under the expected authorized seller identity. |
| §5 Recovery deadline & cross-field bindings | IMPLEMENTED | `brc198_recovery_window_ok` enforces `recoveryUntil >= cutoff + max(86400, advertisedRecovery, offerRecovery)` with checked `U64` addition. `verify_brc198_binding_coherence` checks buyer, seller, requestId, offerId, assetId, dutyUid, releaseEvidenceDigest, and satoshis equality. |
| §§1–6 Overlay transport, JCS, BRC-195/196/197 lineage execution | ADAPTER | JCS serialization, BRC-195/196/197 private overlay transport and listing-covenant spend submission remain adapter duties. |

## BRC-190 Access Gates for Metanet Rooms

| Clause | Assignment | Notes |
|---|---|---|
| Room access record | IMPLEMENTED | `room_access_valid` checks 32-byte hashes and `granted`. |
| §§2.1, 2.3 Manifest canonical digest, signature & admission | IMPLEMENTED | `gate_manifest_digest` hashes checked canonical bytes (replaying the published 351-byte manifest SHA-256 vector); `verify_gate_manifest_signature` verifies low-S DER ECDSA under the compressed holder public key; `gate_manifest_admission` treats unknown versions or failed signatures as `GateAdmissionIndeterminate` (quantified law) and rejects array length `> 16` or non-increasing counters. |
| §2.1 Exact decimal string arithmetic | IMPLEMENTED | `parse_decimal`, `cmp_decimal`, `decimal_add`, `decimal_ge_str`, and `decimal_sum_ge_str` perform arbitrary-precision decimal arithmetic with zero floating point, replaying `"0.1" + "0.2" >= "0.3"` and `"0.29999999999999998" < "0.3"`. |
| §§3.1, 3.3 Deterministic 7-condition verdict order & disclosure | IMPLEMENTED | `evaluate_gate_conditions` evaluates `ban -> renounce -> vouch -> quorum -> token -> timelock -> fee` in exact order with 3-state outcomes (`GateQualifies`, `GateFails`, `GateIndeterminate`), and strips `shortfall` for all third-party evaluations (`for_self = False`, quantified law). |
| §§2.4–2.5 Strictness partial order & 1,008-block notice | IMPLEMENTED | `vouch_no_stricter` and `renounce_no_stricter` (preserving renounce's opposite-sign semantics) classify manifest changes; `gate_change_notice_ok` requires `effectiveFrom >= signedAt + 1008` (checked `U64` addition) whenever a change is stricter, incomparable, or lowers `ungateBurn`. |
| §4.1 Bidirectional holding-key declaration | IMPLEMENTED | `verify_holding_key_declaration` verifies both the identity key's assertion signature and the holding key's consent signature via real low-S DER ECDSA. |
| §2.4 Provably-unspendable ungating burn | IMPLEMENTED / ADAPTER | `verify_ungate_burn` verifies `claimed_satoshis >= required_burn`, runs `Metadata.verify_outpoint_evidence` over Atomic BEEF against the caller's chain view and package policy, and requires an `OP_RETURN` (`0x6a`) or `OP_FALSE OP_RETURN` (`0x00 0x6a`) locking script (rejecting spendable P2PKH scripts). |
| §§2–8 Handle resolution, indexers, attestation discovery, UI rendering | ADAPTER | BRC-169 handle/attestation lookup, RFC 8785 canonicalization, token/timelock indexer queries, fee collection, and client rendering remain host duties. |

## Retained record summaries & dependencies

- Licensed content record: `licensed_content_valid`, `acquisition_evidence_valid`, `content_acquisition_consistent`.
- Entitlement check: `EntitlementOutcome`, default `EntitlementUnavailable` (external entitlement service/policy).
- Service effect: `ServiceEffectOutcome`, default `ServiceEffectUnavailable` (external service delivery).

## Compiled evidence

[Compiled LCH & BRC-198 cases](../../conformance/fixtures/licensed-content/verified_lch.mjs)
verify 53 cases using independent Node/OpenSSL SHA-256, AES-256-GCM, and BRC-77/BRC-78 crypto.
[Compiled BRC-190 access gate cases](../../conformance/fixtures/licensed-content/verified_gates.mjs)
verify 39 cases replaying all four published BRC-190 test vectors (351-byte manifest SHA-256,
renounce-before-token ordering, exact decimal `0.1+0.2` and `0.29999999999999998`, and third-party
shortfall redaction), plus manifest ECDSA, admission rules, renounce sign inversion, 1,008-block
notice, bidirectional holding-key ECDSA, and Atomic BEEF provably-unspendable burn checks (92 total
cases and 10 altered-expectation controls in `licensed_content`).

## Laws

bsv_plan_cat_licensed_content_licensed_ok, _licensed_reject,
bsv_plan_cat_licensed_content_room_ok, _room_reject,
bsv_plan_cat_licensed_content_acq_ok, _acq_reject,
bsv_plan_cat_licensed_content_binding_ok, _binding_reject,
bsv_plan_cat_licensed_content_lch_empty_periods_rejected,
bsv_plan_cat_licensed_content_lch_detached_requires_locator,
bsv_plan_cat_licensed_content_gate_third_party_redacts_shortfall,
bsv_plan_cat_licensed_content_gate_bad_sig_indeterminate,
bsv_plan_cat_licensed_content_entitlement_unavailable,
bsv_plan_cat_licensed_content_service_unavailable.
