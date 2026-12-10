# BRC-256: Cross-Chain Atomic Swaps Between Wallets — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0256.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c0bfabba234f1006787d6584b43065e3561a265b7a50ff677b234ffa247ba026`)
- **Normative dependencies read:** BRC-213 coin bindings (depth-D burial —
  absent, doc 0213), BRC-175 offline bundle (same module — fence §5),
  BRC-42 swap derivations.
- **Bend modules reviewed:** Profile-2 + helpers in
  `pkgs/protocols/offline_swaps.bend` (header `:10-86`, helpers
  `:199-2144` per research; `htlc_script_availability :559` verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded record/arithmetic slice: offer/take/fee/message/outcome shapes + generic helpers; HTLC/burial/derivation/settlement absent — NOT atomic swap**).

## 1. What the BRC requires

Assets bsv/ltc/bch/btc/doge (51); secret 32B hash SHA256 T1>T2 (55–56);
buried depth D own chain (213) or 67 merkle BSV (57). Offer signed JSON parts
filling ≤24h; sig over `"handcash swap offer v1\n"∥[v,maker,give,get,…]`
BRC-42 `[2,"swap order"]` (84–94); wallet MUST shape/expiry/≤5min-future/24h/
signature (96–102); cancel/fill-report domains (104–106). Locks BRC-213
OP_IF…SHA256…ELSE locktime CLTV (114–123); BSV self-proving nLockTime-preimage
refund (125–156); per-asset P2WSH/P2SH/raw table (158–163); claim/refund spends
secret hash-checked (165–173). Keys BRC-42 `[2,"swap settle"]` per-swap, secret
SHA256 of `[2,"swap secret"]` child (177–181). Take receive=floor(pay×price.
give/price.get) t1=takenAt+72h t2=+48h (205–207); maker MUST refuse 9 checks
incl wrong-key/nothing-left (211–221). Legs taker locks first (1h fund 72h),
maker after burial before t2−20h, taker claims before t2−3h (242–254); journal
SHOULD durable (256). Messages BRC-78 sealed BRC-33 box swap-settle ack after
recording (260–273); five outcomes (279–285), watchtower tickets (291–301);
fee 0.5% leg taker-iff-get=bsv (305–312); reserved protocols app-inaccessible
(318); v1 MUST NOT propose (322–327).

## 2. Bend implementation map

Header cites 175+256 (`:10-12`); Profile-2 offers/take/fee/message/outcome
exact decimal arithmetic; NOT-list no BEEF/derivation/clock/network ordering
ack host (`:40-86` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Coin ids/fee leg | `asset_known_ok` bsv/ltc/bch/btc/doge (`:693-694`); fee-leg taker-iff-get=bsv (`:199-205`) | Vocabulary exact |
| Offer/take records | Typed records decimal-string arithmetic floor-receive, t1/t2 bounds, cancel/fill strings (`:195-210` + Profile-2) | Shape only; signed-offer verification vs derived keys port/shape (ledger `:117,131-134`) |
| HTLC helpers (real) | Preimage SHA256+HASH160 match (`:2095-2110`); generic DER over SHA256(msg) caller pub (`:2112-2125`); timelock conservation 500000000≤t2<t1 ∧ pay+fee=total (`:2127-2144`); availability Available asserted (`LAWS:15437-15438`) | Helpers generic — **no HTLC script built/evaluated any chain** |
| Lock scripts per asset / BSV refund branch / claim-refund spends | **Absent:** helper checks preimage hash only (`:2104-2106`); no P2WSH/P2SH/raw construction, no nLockTime search | Atomicity mechanism missing |
| Burial/SPV funded-leg/deadlines | **Absent GAP** (ledger §5 `:156-162`, maker deadline `:150`): no 213 depth-D, no 67 SPV, no BEEF funded proof | Settlement evidence missing |
| Key/secret derivation composition | Ports/shape: BRC-42 swap-settle/secret not derived in-module | §177–181 unimplemented |
| Messages/journal/watchtower/fee-claimer/settlement runner | Absent GAPs (ledger `:173-192`) | Transport host-side |
| State/idempotency/sender identity filled records | Host-owned (ledger `:152-153`) | Composition missing |

## 3. Correctness argument

Record arithmetic exact (floor receive division, deadline additions checked,
fee-leg selection, timelock conservation conjunction) and generic helpers
(preimage hash, DER, timelock bounds) sound in isolation. Atomicity —
hash-locked scripts on two chains with burial-gated sequencing and secret
revealing claims — has no executable form: passing helpers are consistent
with no locks existing on any chain.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed offer/take/message/outcome records | No HTLC/chain types |
| Vectors | 70-lane contract suite (offer-ok/nonce-garbage/take-ok/funded-leg-reject…) synthesized keys disclosed + real lanes HTLC valid/wrong-preimage, cancel-sig, timelock (Node oracle, 8 ESM recorded) | Recorded, not re-run here |
| General proof | Overwhelmingly closed vectors (`LAWS.bend:9687-9818` "closed-vector law" ×42 ledger); **one quantified** timelock-overflow (`:15492-15498`); no universal swap law | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `256/cl-256-offer` ("offer/take/evidence fields and
bindings", `delivered-bounded`; assumption settlement/sigs/timelocks external
capabilities) accurate. Bind real HTLC-helper lanes explicitly (currently contract-tier).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Swap absent** (main finding, §2): HTLC construction/evaluation all chains, burial/header engines, BRC-42 compositions, counterparty messaging, settlement runner.
2. Host/chain adapters: ltc/bch/btc/doge + BSV signing/broadcast/fees/block clocks, journal/watchtower.
3. Fence: BRC-175 bundle lanes same module ≠ 256 evidence (and vice versa).

## 6. Verdict

**Delivered-bounded record/arithmetic slice — not a cross-chain atomic swap.**
Offer/take shape, exact floor-receive, fee-leg/amount, t1/t2, message/outcome
vocabulary, coin-id set, generic helpers real; HTLC scripts/burial/derivation/
messaging/settlement absent/host duties.

## 7. Suggested follow-ups (separate tasks, not done here)

- Build HTLC script constructors per asset table + burial verifier (213 dependency) before any swap claim.
- Bind swaps-brc256-* real lanes under clause 256.
