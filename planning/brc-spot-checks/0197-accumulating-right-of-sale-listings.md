# BRC-197: Accumulating Right-of-Sale Listings and Purchase Orders — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0197.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3a8a809c755078d00b651067a7493436e128af66ea58138eb04d0eaebcc6088c.
  Two frozen hand-authored Scripts are conformance boundary, 9.`)
- **Normative dependencies read:** BRC-29/42 derivation (fixed child),
  BRC-196 purchase flow (consumer commitment), BRC-79 file host (trap §2).
- **Bend modules reviewed:** accumulating slice of
  `pkgs/protocols/token_markets.bend`
  (`verify_accumulating_contribution :268` — verified; record `:81-105`
  per research). Only `0197#` string in pkgs/ is 196 profile IRI check.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT conformant as BRC-197: generic delta arithmetic vs invented cap only; covenant core entirely absent, capability assumption understates**).

## 1. What the BRC requires

Reusable listing UTXO; buyer adds **exactly one price increment** +
recipient receipt; anyone withdraw whole quanta w/o seller; seller
split/retire early protected publicly-derived child; after committed
height anyone retires distributes all; identity root never signs/pays (7).
One family `…/0197#revenue-listing-v1`; **two frozen Scripts boundary**;
reserve-only activation verifies root→child links once on-chain pre-
purchase; routes purchase(1) split(2) payout(4) retirement(5); merge/
amendment outside v1 (9). Script alone proves neither authority/seller/
inclusion/unspent/fulfillment — §6 lineage mandatory (11). Descriptor
price/reserve positive ≤2.1e15 sat; expiryHeight 1–499,999,999 pre-funding;
listingId digest("sale-listing",descriptor); schedule 1–8 distinct sorted
keys weights1–10000 sum≤10000 (27–29). Derivation `Q=R+tG` proto
`[2,"3241645161d8"]` keyID `brc197 authority` cp anyone/G; public linkage
no privacy; child contained leaked reveals root — protected signer returns
sigs only (31–44). Genesis consumes lineageAnchor input0, exactly one
activation output at reserve, seller-signed sale-genesis; activation spends
with external funding to one active identical metadata/reserve; direct
active bypass fails (46–48). Frozen locking `4dcd02‖metadata[717]‖75‖
program`; activation 33,406B SHA256 `5152517f…`, active 4,906B `5aff3505…`;
any byte change new family (52–60). Programs auth full 0x41 preimage,
two fixed-nonce ECDSA binders, linkage slope witnesses (74–76). Purchase
op1: no seller sig; out0 identical old+price; out1 1-sat 171B receipt
listing/acquisition/request/buyer/terms; domain match prepared 196 buyer
(82–90); reject at/beyond expiryHeight, timely survive (92). Split seller-
child 0x41 two outputs ≥reserve sum exactly old (105). Payout permissionless
`P=qW` retained old−P≥reserve P2PKH/recipient q×weight HASH160(child) (107).
Retirement seller-early or anyone nLockTime≥expiry, topup P−old (0…W−1)
full distribute (109). Every op listing input0 + ≥1 external, ≤8 inputs,
≤1 P2PKH change; balance cannot pay fees (115). ABI active 15/stage 114
pushes exact unused rules; purchase by full SHA256d commitment not z; aliases
independently satisfy all (119–136). Two-phase BRC-100 (138). Lineage UTF-8
JCS package descriptor/genesis/target/sorted-unique BEEF; verify genesis→
activation→predecessors; 256tx/2MiB; unresolved invalid; script+domain both
required (142–154). Qualification examples only, not production/audit (158).

## 2. Bend implementation map

File lumps 79/197/226/254 (`token_markets.bend:9`); 197 slice per 0079 doc.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Listing descriptor/state | `AccumulatingOffer{offer_id,asset_id,accumulated,target,participant_count}` (`:81-88`) — **no** seller/price/reserve/expiry/metadata digests/lineageAnchor/family/recipients/weights/listingId | Invented generic record |
| Contribution validity | hash32+nonempty+target≠0+`accumulated<=target` (`:97-105`) | **Invented cap:** spec has no target/accumulation ceiling (purchase increases reusable listing, payout decreases) |
| Contribution verify | `verify_accumulating_contribution :268` (verified): checked acc+delta/cnt+1, reject >target, DER ECDSA SHA256(oid‖aid‖LE8(delta)) (`:234-272`) | Real ECDSA over invented preimage |
| Frozen Scripts/interpreter, genesis/activation, routes 1/2/4/5, receipts, commitment SHA256d derivation, lineage, expiry/currentness | **Absent entirely** (no covenant artifact to "deploy") | Core missing |
| 0197# string | Only 196 domain-profile IRI check (`overlay_sessions:5744-5745`) | Name check ≠ family verification (196 doc) |

## 3. Correctness argument

Checked-add + target-reject + ECDSA arithmetic is internally sound for
the invented record. Against spec it proves nothing: no script bytes,
no descriptor binding, no child-derivation containment, no lineage —
a passing contribution is consistent with no listing existing on-chain.
Capability assumption ("live covenant deployment host adapter") understates:
there is no covenant artifact in Bend to deploy.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Generic accumulating record | No descriptor/script/lineage types |
| Vectors | tm-accum-valid (500+250≤1000) / exceeds-target (800+250) Node-oracle lines — oracle signs invented digest with test key | Generic arithmetic proof only |
| General proof | Closed offer-shape laws (`LAWS.bend:10646-10650`) — **do not exercise verify_contribution**, not quantified | Weakest tier |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `197/…` ("listings validate contribution targets,
reject exceeding accumulation", `delivered-bounded`; assumption covenant
deployment host) narrows spec to invented arithmetic — clause-accurate,
spec-false as conformance.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Covenant absent** (main finding, §2): frozen activation/active programs + interpreter, descriptor/schedule validation, Q=R+tG derivation + protected signing, genesis/activation construction, purchase/split/payout/retirement construction, receipt/commitment, lineage verification, expiry/chain checks, broadcast/settlement.
2. **Invented target cap diverges** (§2) — remove/rename slice to BRC-79-file generic record or label local policy.
3. Host: wallet fixed-child signing (signAndProcess:false layout preservation), indexer/lineage assembly, chain views.

## 6. Verdict

**Not conformant as BRC-197.** Evidence proves only ECDSA-signed generic
delta arithmetic vs invented cap under narrowed clause. None of normative
core implemented in token_markets.bend. Do not cite tm-accum-*/laws as
revenue-listing evidence; at most BRC-79-file accumulating slice.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rename/rescope slice honestly (generic record) or implement frozen-family interpreter + descriptor/lineage as major scoped work.
- Correct capability assumption (no deployment artifact exists).
