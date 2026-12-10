# BRC-79: Token Exchange Protocol for UTXO-based Overlay Networks — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0079.md`
  (35 lines, conceptual by its own statement line 15 — no wire format,
  topic, field encodings, or error codes defined; pinned SHA-256 in
  `planning/brc-coverage.json`: `034053844bb2b0c2f4d105c7e6185074ef45282d7f475f618fcd472f90c7a216`)
- **Normative dependencies read:** BRC-22/24 (overlay registration/
  topical membership the flow presupposes), BRC-33 (contact info in
  offer), sighash SINGLE/ALL semantics.
- **Bend modules reviewed:** `pkgs/protocols/token_markets.bend`
  (sole claimant, lumped with BRC-197/226/254; no sighash/overlay/tx
  imports — imports `:2-6` verified). Outside public `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**NOT conformant as a
  token-exchange protocol; invented record validation only**).

## 1. What the BRC requires

Six-step conceptual flow (Alice sells 5 apples for 3 USD, lines 17–27):
(1) Alice creates overlay transaction moving apples into new output
carrying exchange request + BRC-33 contact + asset ID; (2) revocation
by spending offer output; (3) Bob verifies offered UTXOs registered on
overlay, conditionally signs USD→Alice with `SIGHASH_SINGLE` valid only
over *all inputs from both parties*, single output paying Bob the apples;
(4) presentation to Alice; (5) Alice verifies Bob's outpoints on overlay
+ signature + tx validity, may reject; (6) Alice `SIGHASH_ALL`-signs her
inputs, adds USD output, broadcasts to Bob + overlay. Applicability
(31): security from sighash stipulation + broadcast + topical-membership
verification. Recovery deferred to future specs (35).

Atomicity load-bearers: sighash binding to both parties' inputs,
overlay registration checks both sides, settlement by spend+broadcast.

## 2. Bend implementation map (`token_markets.bend`)

| Spec step | Bend disposition | Notes |
|---|---|---|
| 1 Offer creation on overlay | **Absent.** Invented `ExchangeOffer{offer_id, asset_id, price, seller_hash, buyer_hash}` (`:57-64`, verified) — one asset_id + price only: no offered amount, desired-asset ID, contact info, output, or publication | Shape validator `exchange_offer_valid` (`:66-75`, verified): 32B ids/hashes, nonempty asset, price≠0, seller≠buyer |
| 2 Revocation | **Absent** — no spend/revoke function in module | |
| 3 Registration verify + SIGHASH_SINGLE acceptance | **Absent/substituted.** Zero sighash references; no overlay import. Substituted: both parties DER-ECDSA over invented `offer_digest = SHA256(id‖asset‖LE8(price)‖sh‖bh)` (`:152-224`) | Signature bound to no tx/input/output/script/amount |
| 4 Presentation | **Absent** (no messaging/transport) | |
| 5 Counterparty verification | Shape-only partial: settlement outpoint = 32B txid shape (`common.bend:811-814`); sig over offer digest; **keys never bound to cert hashes** (`hash(pub)==cert_hash` unchecked) | No existence/ownership/membership/SPV/script check |
| 6 SIGHASH_ALL settlement + broadcast | **Absent.** "Settlement" = caller-supplied amount lists sum-equal ∧ ≥price (`:198-232`, verified `:226`) | Pooled single-asset arithmetic cannot express apples-for-USD two-ledger swap; verdict consistent with no transaction existing |

Module imports only Bytes/U64/Validated/Hash/Common — no sighash, overlay,
or tx machinery reachable. Generic overlay admission exists elsewhere but
is never called here. Same file also carries BRC-197 accumulating and
BRC-226/254 royalty slices (not BRC-79 evidence).

## 3. Correctness argument

Delivered predicates: invented-record shape, one DER-ECDSA check over
invented digest (offer) / dual checks (settlement), checked-U64 pooled
conservation. These are internally correct arithmetic/signature checks —
over records connected to no transaction, chain state, or overlay.
Atomicity, the protocol's entire security content, comes from sighash
binding + broadcast, both absent; substituting record-digest signatures
provides no atomicity whatsoever (either party can sign/refuse freely,
amounts are caller-asserted lists).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `ExchangeOffer` + validators (`token_markets.bend:57-232`) | No tx/overlay representation exists |
| Vectors | Shape lane: 6 sample-boolean rows (pos control + flipped-expectation "negative" — no forged tx/sig). Real-crypto synthetic: offer sig valid/forged, settlement valid (600+400=700+300 abstract U64s), overflow reject, forged-buyer reject (`identity-markets-real/fixtures.jsonl:36-40`) | Runner hard-codes 2-element amount lists; amounts never parsed from a tx. Offer-sig lanes cited under BRC-254, not 79 |
| General proof | Closed: exchange ok/reject samples (`LAWS.bend:10640-10644`); quantified: settlement overflow branch only (`:15385-15392`) | No law for sighash, registration, settlement semantics |
| Kernel | Reflexivity proofs; manifest `wire_compatible: false, fully_conformant: false` | Inspection-level verdict only |

Repo cross-check: clause `79/overlay-token-exchange-validation` is
`delivered-bounded` ("records validate order terms, settlement arithmetic
without overflow, and real ECDSA signatures"; assumption: orderbook +
overlay transport host adapters). Accurate for the invented-record slice;
the BRC-79 flow itself is missing.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Entire flow absent** (main finding): offer creation/revocation,
   SIGHASH_SINGLE acceptance, registration/membership checks both sides,
   presentation, SIGHASH_ALL settlement, broadcast — none implemented.
2. **Invented protocol substituted:** offer digest/encoding appears
   nowhere in spec (which defines no encoding); dual record signatures
   replace tx-bound sighash signatures with no atomicity.
3. **Key↔cert-hash binding missing:** anyone's keypair passes sig gates.
4. **Two-asset conservation inexpressible:** one asset_id + pooled sum.
5. **Verdict vacuity:** `MarketSettleValid` consistent with no transaction
   existing; amounts/scripts/ownership all caller-asserted.
6. Spec underspecification compounds: with no wire format, conformance
   could only mean implementing the UTXO flow — precisely what's absent.
7. Outside public graph; `offline_swaps.bend` (BRC-175/256) is a different protocol.

## 6. Verdict

**Not conformant as a BRC-79 token-exchange protocol.** Delivered-bounded
validation of invented typed records + DER-ECDSA + U64 sums only
(evidence: sample/overflow laws + synthetic fixtures). The on-overlay
offer/accept/settle flow — SIGHASH_SINGLE conditional acceptance,
SIGHASH_ALL settlement, registration/topical-membership verification,
broadcast, revocation — is absent from Bend code. `fully_conformant:
false` is correct; do not cite settlement verdicts as exchange atomicity.

## 7. Suggested follow-ups (separate tasks, not done here)

- If token exchange is ever required, build it on real tx construction +
  sighash SINGLE/ALL signing + overlay admission (existing machinery in
  sighash/spv_package/overlay_validate) with end-to-end fixtures.
- Bind pubkeys to cert hashes in `verify_signed_exchange_offer` meanwhile.
