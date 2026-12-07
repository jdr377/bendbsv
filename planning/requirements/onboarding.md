# Onboarding records requirements ledger

Bead: bsv-plan-cat-onboarding. Module: pkgs/protocols/onboarding.bend.

## BRC-210 Derived collectibles

| Clause | Assignment | Notes |
|---|---|---|
| Derived collectible record | IMPLEMENTED | `derived_collectible_valid` checks 32-byte `score_id`, `lineage_id`, and non-zero `height`. |
| §2.7 Derived type identifiers | IMPLEMENTED | `collectible_type_digest` computes `SHA-256("derived collectibles score v1")` and `SHA-256("derived collectibles mark v1")`, matching both published base64 identifiers. |
| §§2.5–2.6 Score digest binding | IMPLEMENTED | `verify_score_digest` validates canonical byte domain and 32-byte expected digest before comparing `SHA-256(canonical_score_bytes)`. |
| §2.6 Band resolution, repeat, ceilings | IMPLEMENTED | `resolve_band_index` enforces ascending bands, `len(entries) == len(bands) + 1` and the 16-entry ceiling. `resolve_repeat_count` computes `min(value / divisor, bound)` without overflow for `divisor > 0` and `bound <= 64`. `score_ceilings_ok` enforces 16 layers, 32 mark slots, 1 MiB asset and 8 MiB total limits. |
| §3.1 Five confidence classes | IMPLEMENTED | `EpistemicConfidence` (`EpSettled`, `EpProbable`, `EpWitnessed`, `EpEstimated`, `EpAsserted`), `confidence_from_depth` (`settlementDepth = 100`), and weakest-link `confidence_join` (quantified law). |
| §§2.6, 4–9 Inscription retrieval, PushDrop minting, lineage walk, rendering | ADAPTER | Fetching inscribed scores/assets, RFC 8785 JSON canonicalization, BRC-150 lineage traversal, viewer settings and client rendering remain host duties. |

## BRC-227 Claimable vouchers

| Clause | Assignment | Notes |
|---|---|---|
| §2 Voucher key preimage | IMPLEMENTED | `derive_voucher_key` checks the publisher scalar and 32-byte collection reference and hashes the exact 68-byte preimage, with the U32 index in little-endian order. A digest outside the secp256k1 scalar range returns a typed error. |
| §2 Index domain | IMPLEMENTED | `claimable_voucher_valid` admits zero through 2^32−1 and rejects larger U64 input. The derivation entry point takes a U32. |
| §3 Issued locking script | IMPLEMENTED | `voucher_public_key` derives the compressed SEC point and `voucher_lock` builds the exact P2PKH script from that key. |
| §3 Funding sufficiency | IMPLEMENTED / ADAPTER | `verify_voucher_funding` checked-adds actual claim fee, bond and covenant fees supplied by the wallet. It checks the claimed minimum, exact subject/outpoint, U64 value and script against verified Atomic BEEF. The wallet supplies trusted chain view and package policy. |
| §§3–6 Batch, claim, recovery and link | ADAPTER | Batch construction, WIF encoding and delivery, fee estimation, claim-side recipient key and transaction creation, live spendability, gap scanning and reclaim are wallet responsibilities. |

[Compiled voucher cases](../../conformance/fixtures/onboarding/verified_voucher.mjs)
use the BRC-227 §2 preimage at pinned BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. Node independently encodes
the index, derives the SHA-256 voucher scalar and compressed public point, and
constructs the P2PKH script. The funding cases build an unmined transaction and
its anchored parent in both Atomic BEEF versions. They exercise exact funding,
checked costs, subject, amount, script, byte domain and trust. Fixture scalars
are public test material.

## BRC-300 Sponsored onboarding / wallet choice

| Clause | Assignment | Notes |
|---|---|---|
| Campaign record byte bounds | IMPLEMENTED | `sponsored_campaign_valid` checks 32-byte hashes and non-empty checked-byte `wallet_vendor_id`. |
| §A.1 Derived type identifiers | IMPLEMENTED | `choice_type_digest` derives all four BRC-300 type hashes (`offer`, `receipt`, `campaign`, `settlement`), matching Appendix A.1 base64 values. |
| §4.5 Commitment batch & opening | IMPLEMENTED | `derive_bounty_salt` hashes `"wallet choice salt" \|\| sponsorPrivKey \|\| campaignRef \|\| uint32LE(i)` (domain-separated from BRC-227 voucher keys); `compute_bounty_commitment` hashes `uint64BE(bountySats) \|\| salt_i`; `verify_bounty_opening` checks exact opening and rejects tampered values or invalid bytes. |
| §§4.3, 4.4, 4.7, 6.2, 6.3, 7.5 BRC-3/42/52 signatures | IMPLEMENTED | `verify_choice_signature` derives the counterparty-`anyone` BRC-42 signing key for the exact role (`campaign`, `offer`, `settlement`, `claim <auctionId>`, `retention <auctionId>`, or BRC-52 receipt `2-certificate signature-<receiptType> <serial>`) and verifies canonical low-S DER ECDSA over `SHA-256(canonical_bytes)`. |
| §§3.1, 3.4, 4.3, 4.4, 7.5, 8.4 Pure numeric bounds | IMPLEMENTED | `choice_campaign_bounds_ok` (`siteShareSats <= bountySats`, budget minima with checked addition, `maturityBlocks >= 6`, `retentionBlocks >= 1008` when `siteShareSats > 0`, `startHeight < endHeight`), `choice_offer_expiry_ok` (`<= height + 144`), `choice_opening_delay_ok` (`>= auctionHeight + max(maturity, 144)`), `choice_chooser_slots_ok` (`chooser >= 2`, `sponsored <= floor(chooser/2)`). |
| §§2–8 UI, auction house, catalog, BRC-68/104 attribution, BAP/BRC-52 predicates | ADAPTER | Connect UI, chooser rendering, catalog resolution, RFC 8785 canonicalization, auction bidding/pacing, HTTP origin/BRC-104 attribution, local BAP/BRC-52 predicate evaluation, and BRC-29 settlement execution remain application/wallet/service responsibilities. |

[Compiled choice and collectible cases](../../conformance/fixtures/onboarding/verified_choice_and_collectible.mjs)
replay all published BRC-300 Appendix A vectors at pinned BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6` (A.1 type IDs, A.2 salts/commitments/voucher-key separation,
A.3 negative commitment, A.4 offer signature and tamper, A.5 BRC-52 receipt signature and origin tamper,
A.6 claim signature, A.7 retention signature and flipped-bit tamper), plus BRC-300 bounds and BRC-210
type IDs, score digest, band resolution, repeat count, ceilings and confidence checks.

## Dependencies

- Signer authorization: SignerAuthOutcome, default unavailable.
- Sponsor settlement: SponsorSettleOutcome, default unavailable.

## Laws

bsv_plan_cat_onboarding_derived_ok, _derived_reject,
bsv_plan_cat_onboarding_voucher_ok, _voucher_reject, _voucher_all_u32_indices,
bsv_plan_cat_onboarding_campaign_ok, _campaign_reject,
bsv_plan_cat_onboarding_confidence_join_asserted,
bsv_plan_cat_onboarding_chooser_slots_rejects_one,
bsv_plan_cat_onboarding_signer_unavailable,
bsv_plan_cat_onboarding_sponsor_unavailable.