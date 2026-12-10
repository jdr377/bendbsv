# BRC-254: Market Offers and Direct Swaps for Wallet Assets — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0254.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `45c239838299b6a32ad0de592551ffbad23ab7daeb36d1cc5b3e7615f858fb7c`)
- **Normative dependencies read:** BRC-79 exchange (file host — doc 0079),
  BRC-197/226 slices (same file, distinct — fences §2), BRC-253 IPT
  acceptor countersignature (settlement dependency).
- **Bend modules reviewed:** lumped records in
  `pkgs/protocols/token_markets.bend` (`ExchangeOffer :57-75`,
  `offer_digest :152-159` per research). **No 254 mechanism exists.**
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT conformant as BRC-254: only invented ExchangeOffer record validation shared with BRC-79; clause overclaims**).

## 1. What the BRC requires

Seller MUST sign listed input 0xC3 (SINGLE|ANYONECANPAY|FORKID); wallet MUST
refuse other sighash, MUST check bound output pays full price (69–82).
Listing tx out0/1 listed asset/offer token (88–94); seller listing/payout
BRC-29 keys MUST differ (96–101). Offer token 21 pushed fields minimal pushes
(113–141), field-19 listing key + BRC-42 `[2,"1sat market offer"]` verifier
(143), buyer MUST pay token fee terms never index-reported (144); v1 MUST NOT
write (146). Listing proof canonical-JSON hash MUST recompute (150–158);
settlement token-v2/ordinal-v2 layouts fee floor(price×bps/10000) seller
price−fee+deposit (164–186), unlocks MUST end 0xC3 (205). IPT settlement
acceptor countersignature sender-funded trade (221–229); cancel spends 0+1
0x41 (233–241); overlay index never decides validity buyer MUST self-verify
(245–272); intent/receipt non-gating (276–283). Direct offers two different
assets MUST (319), IPT want MUST wantLinkage or refuse (321), non-1sat/BNT/IPT
MUST NOT offer (323); every sell/buy/cancel explicit approval (328–330).

## 2. Bend implementation map

Sole claimant lumped file (`token_markets:9`); no sighash/overlay/tx imports (0079 doc).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Seller 0xC3 bound-output sig | **Absent:** zero sighash refs; substituted DER over invented `SHA256(id‖asset‖LE8(price)‖sh‖bh)` (`:152-179`) | Core mechanism replaced |
| Offer token 21-field/minimal/derived-key | **Absent:** `ExchangeOffer{offer_id,asset_id,price,seller_cert_hash,buyer_cert_hash}` one asset/price shape only (`:57-75`) | Record invented (79 slice) |
| Settlement layouts/fees/cancel/IPT countersig | **Absent:** pooled caller U64 lists dual-sig (`:198-232`) — verdict consistent with no tx existing (0079 doc) | Atomicity absent |
| Listing proof hash recompute | Absent | Index-trust check missing |
| Direct offers/wantLinkage/approval | Absent | Wallet duties |
| Royalty/accumulating slices | BRC-226/197 respectively — **not 254 evidence** (fences in docs 0197/0226) | Cross-credit trap |

## 3. Correctness argument

Invented-record ECDSA + pooled-sum arithmetic is internally sound.
254 invariants (0xC3 binds seller to exact bound output/price, token-carried
fee terms authoritative over index, settlement layout conservation,
cancel spend, IPT acceptor equation) have no representation: a valid
Bend verdict is consistent with no listing, no outputs, and wrong fees.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Invented ExchangeOffer record | No token/listing types |
| Vectors | tm-offer-sig valid/forged + settlement valid/overflow/forged-buyer (Node oracle over **invented digest**, abstract U64s) | Wrong-protocol oracle |
| General proof | Closed exchange samples + quantified overflow-branch only (`LAWS.bend:10640-10656,15385-15392` shared 79) | No 254 law |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `254/wallet-asset-market-offer-validation` ("signed
offer signatures verify, forged rejected", `delivered-bounded`; assumption
orderbook relay + UTXO custody host) **overclaims relative to spec mechanism**
— signatures verified are over invented digest, not 0xC3 bound outputs.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Protocol absent** (main finding, §2): 0xC3 seller signing, listing tx, 21-field token + derived key, proof hash, v2 layouts/pad returns, cancel, overlay lifecycle, intent/receipts, direct-offer JSON/wantLinkage/IPT countersig, approvals, custody.
2. Host/index: overlay topic/lookup, messagebox, broadcast, UTXO custody (245–272; assumption).
3. Fences: 197 accumulating + 226 royalty slices in same file must not credit.

## 6. Verdict

**Not conformant as BRC-254.** Evidence supports only bounded validation of
invented `ExchangeOffer` record (DER over invented digest + pooled U64),
shared with BRC-79. Clause overclaims vs spec mechanism. Cite as 79-file
record slice only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rescope clause 254 to invented-record or implement 0xC3/token-v2 mechanism (major work reusing 253 countersign + 215 templates substrate).
