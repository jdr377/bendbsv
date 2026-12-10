# BRC-166: P2PKH Payments for HTTP 402 — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0166.md` (555 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3f575c28bd2bc71ba943a3f6d7f3f795bab5ecf40f570e1e25f2877f8b81c386`)
- **Normative dependencies read:** BRC-120 x402 designation (doc 0120 —
  frozen spec external; 166 defines BSV profile *here*), BRC-121 simple
  profile (distinct verifier, doc 0121).
- **Bend modules reviewed:** third verifier in
  `pkgs/protocols/http402.bend` (`verify_p2pkh402_signed_payment :880`
  — verified). Kept distinct from 120 presence-only + 121 verifier.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial-bounded shape+sum core; invented receipt signature load-bearing; settlement machine adapter-side**).

## 1. What the BRC requires

`scheme="exact"` MUST advertise, different `accepted.scheme` MUST reject
(144–147); discriminator `extra.payloadFormat.kind="p2pkh-rawtx"` +
`lockingScriptHex` MUST, derivation fields MUST NOT carry, unrecognized
decline, separate accepts entries (154–164). Network
`bsv:mainnet|testnet` (182–183); bip122 MUST NOT emit (189–192);
asset BSV + chain bsv MUST (194). 402 + `PAYMENT-REQUIRED` b64(JSON)
MUST (202–204); x402Version 2, resource, accepts≥1 (206–208);
invoiceId/lockingScriptHex exact/kind/expiresAt/chain/unit REQUIRED
(233–245). Fresh address/invoice, MUST NOT reuse (259–260). Retransmit
identical + `PAYMENT-SIGNATURE` (276–281); outputs to lockingScriptHex
sum≥amount MUST (296–297); script payload-or-extra case-insensitive
MUST (300–305). Settlement order MUST (309–347): 400 malformed →
unknown invoice 402 → resource match **before** idempotency → settled
re-serve regardless expiry → expired 402 → sum<amount 402, overpay
accept → origin broadcasts (known=success, rejected 402
broadcast_rejected/retryable:false, unreachable 500 retryable:true) →
mark settled; concurrent serialize. `PAYMENT-RESPONSE` success/failure
shapes (359–379); error taxonomy (452–458).

## 2. Bend implementation map

| Requirement | Bend disposition (`http402.bend`) | Notes |
|---|---|---|
| Requirements shape | Records/profiles x402=1/simple=2/p2pkh=3 (`:79-106,268-275`); chain scheme/network/amount/asset/payTo/chain/unit/invoice/hex/expiry-RFC3339/kind (`:384-707`); version/resource/accepts≥1 (`:742-785`) | Shape tier (evidence-tag gate) |
| Payment shape | Version/scheme/network/rawtx-parse/script ci-compare (`bytes_eq_ci :314-327`)/output-sum (`tx_paid_sum`, `:612-766`) | Script ci ✓ (300–305) |
| Real verifier | `verify_p2pkh402_signed_payment :880` (verified): deserialize+hex+decimal, checked-U64 exact-script sum (`:832-868`), then **DER ECDSA over sha256d(rawtx) by payer_pub** (`:851-854`) | **Invented receipt sig:** spec payload `{lockingScriptHex,rawtx}` (289–293) has no detached sig; spec-conforming payload fails this gate; fixture must add it |
| Expiry/invoice semantics | Shape-only expiry check; records lack invoiceId payload path (single requirements record) | Settlement order absent |
| Settlement machine (resource-before-idempotency, re-serve, broadcast codes, serialize, PAYMENT-RESPONSE) | **Absent** adapter (`http402.md:84-91`); execution `Unavailable` (`:164-167`); fresh-address/Base58Check unverified | Protocol core host-side |
| Input sigs/SPV/broadcast validity | Explicit non-claim (`:55-56`); fixture rawtx is OP_1-placeholder spend | Verifier ≠ mineability |

## 3. Correctness argument

Output-sum-to-exact-script (checked U64, case-insensitive hex compare)
is the genuine core and matches 296–305. The load-bearing signature
gate is a local invention with inverted interop: it demands evidence
the spec doesn't define while checking none of the spec's settlement
invariants (invoice binding, idempotency order, broadcast outcomes).
Shape tier additionally gates on caller-supplied verified evidence
tags (echo hazard as 120/121).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed requirements/payment + profile gate | No settlement-state types |
| Vectors | 16 shape lanes (independent generator oracle) + real valid(2500≥2000)/forged-sig lanes (Node oracle, runner hardcodes requirements varying amount/script/rawtx/pub/sig) | Real lanes encode invented-sig convention |
| General proof | Closed shape laws (`LAWS.bend:8677-8713`); quantified gate-false only (`:15470-15479` ∀ amt/scr/raw/sig/pub gate(False)→Fail); no quantified positive sum/script/sig theorem | Gate wiring tier |
| Kernel | `kernel_refs:0` recorded; not re-run here (corpus pass generic only) | Inspection-level verdict only |

Repo cross-check: clause `166/…` says "`assets` dictionary, mainnet only"
(inaccurate vs 182–183,233–245) + assumptions stale ("signature ADAPTER"
vs real verifier). `quantified:false` despite gate law. Refresh binding.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Invented receipt signature** (main divergence, §2) — remove/optionalize or label local profile; regenerate fixtures spec-conformingly.
2. **Settlement machine absent:** invoice lifecycle, idempotency ordering, broadcast taxonomy, concurrency, response headers, JSON/b64 header layer, accepts selection — all adapter.
3. Host: HTTP server/client, wallet broadcast, chain/SPV, invoice store.
4. Clause inaccuracies (§4) — correct network/asset wording + assumptions.

## 6. Verdict

**Partial-bounded (shape + output-sum + invented receipt-sig layer);
not BRC-166 conformant.** Profile genuinely distinct from 120/121 and
amount/script core real, but HTTP/invoice/broadcast settlement protocol
adapter-side and signature gate is local invention. Fix clause + sig policy.

## 7. Suggested follow-ups (separate tasks, not done here)

- Drop/label detached-sig requirement; add invoice-id binding + settlement-order lanes in adapter layer.
- Refresh clause 166 binding (network literals, quantified gate law citation).
