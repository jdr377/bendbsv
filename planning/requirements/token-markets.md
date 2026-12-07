# Token markets requirements ledger

Bead: bsv-plan-cat-token-markets. Module: pkgs/protocols/token_markets.bend.

## BRC-79/197/226/254

| Boundary | Assignment | Notes |
|---|---|---|
| Exchange offer: offer_id, asset_id, price, seller/buyer cert hashes | IMPLEMENTED | exchange_offer_valid; seller != buyer. |
| Accumulating offer: offer_id, asset_id, accumulated, target, participants | IMPLEMENTED | accumulating_offer_valid; accumulated <= target. |
| Royalty listing: listing_id, asset_id, rate bps (<=10000), beneficiary | IMPLEMENTED | royalty_listing_valid. |

## Dependencies

- Market signing: MarketSignOutcome, default unavailable.
- Market settlement: MarketSettleOutcome, default unavailable.

## Laws

bsv_plan_cat_token_markets_exchange_ok, _exchange_reject,
bsv_plan_cat_token_markets_accumulating_ok, _accumulating_reject,
bsv_plan_cat_token_markets_royalty_ok, _royalty_reject,
bsv_plan_cat_token_markets_sign_unavailable,
bsv_plan_cat_token_markets_settle_unavailable.
'''


## Real Crypto Wiring Update (`bsv-plan-proto-identity-markets-real`, 2026-12-02)

- **Removed stubs in place:** Deleted `market_sign`, `market_sign_with_backend(Bool)`, `market_settle`, and `market_settle_with_backend(Bool)`.
- **Wired in place:** `offer_digest` (canonical `SHA-256`), `verify_signed_exchange_offer` (`Common.verify_der_ecdsa`), `verify_market_settlement` (dual seller + buyer `Common.verify_der_ecdsa` + `Common.outpoint_ok` + overflow-checked `Common.u64_add_checked` conservation & price threshold), and `verify_accumulating_contribution` (`Common.u64_add_checked` + target bound + contributor ECDSA).
- **Evidence:**
  - Vectors: 7 real-crypto ESM fixtures (`tm-offer-sig-{valid,forged}`, `tm-settlement-{valid,u64-overflow,forged-buyer}`, `tm-accum-{valid,exceeds-target}`) in `conformance/fixtures/identity-markets-real/fixtures.jsonl` (45/45 PASS, altered-expectation exit 1).
  - Laws: retired `bsv_plan_cat_token_markets_sign_unavailable` and `bsv_plan_cat_token_markets_settle_unavailable`; added quantified `bsv_plan_proto_id_mkt_tm_settle_overflow_rejected`.
