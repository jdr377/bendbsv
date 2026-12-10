# BRC-105: HTTP Service Monetization Framework — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0105.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7671c78f15a8eb74e192569cdbf99ed428aea12a3ebeb9e9d1ad3edb9759dabf`)
- **Normative dependencies read:** BRC-103/104 (auth substrate, docs
  0103/0104), BRC-29 derivation (`[2,"3241645161d8"]`, 193), BRC-118
  multipart (host framing).
- **Bend modules reviewed:** `pkgs/protocols/http_payments.bend`
  (`challenge_decision :524`, `settlement_decision :586`,
  `verify_brc105_payment :623` — verified). No `Capability{…,105,…}`
  in `library.bend`; no HTTP in `adapters/` (search-verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**two-tier bounded: contract records credited + real verifier uncredited; 402 flow unimplemented**).

## 1. What the BRC requires

On BRC-103/104 substrate reusing identityKey/nonce prefixes/402
(47–51). Flow: authenticate (57–58) → server prices (60–61) → 402 with
`x-bsv-payment-version` 1.0, `-satoshis-required`, `-auth-identity-key`,
`-derivation-prefix` (63–68); client MUST NOT pay unsupported version
(93) or absent/invalid identity (103). Client submits `x-bsv-payment`
JSON {derivationPrefix, derivationSuffix, transaction=base64
AtomicBEEF/BEEF} (73–80,180–191). Optional known-txids: payee MUST
declare only held+validated session-scoped txids (120–130); payer MUST
ignore-if-unimplemented, parse leniently (trim/case/dedupe/discard),
SHOULD cap (SDK 256), MUST NOT infer (134–138). Server verification:
prefix matches+unused, pays ≥required, no replay/double-spend via
`internalizeAction()` (199–205); valid ⇒ MUST proceed (205). Duties:
single-use prefix store (255), underpayment rejection (261),
declared-ancestor resolvability (270–273). Pricing/refunds out of scope.

## 2. Bend implementation map

Header explicit: "No HTTP, no JSON parsing, no wallet… No 402 server"
(`http_payments.bend:42-47`).

| Layer/clause | Bend disposition | Notes |
|---|---|---|
| Challenge record (402 fields) | `challenge_decision :524` (verified): version `"1.0"`, decimal-u64 sats, nonempty prefix, valid compressed identity (`:399-527`) | Contract tier |
| Payment record + binding | `payment_decision` prefix+base64 check; `binding_decision` payment prefix == challenge prefix (`:322-462`) | |
| Settlement (contract tier) | `settlement_decision :586` (verified): `funded` only if binding ✓ **and caller-supplied `SettlementVerified` evidence** (`:60-65,187-194`) | Echo hazard: caller assertion suffices at this tier |
| Known-txids parsing (§5.3) | Trim/lowercase/dedupe/discard-malformed, cap 256 (`:20-23,521-593`) | Declaration scoping/resolvability + wallet hand-off **not modelled** |
| Real verifier (uncredited tier) | `verify_brc105_payment :623` (verified): binding+keys, base64 AtomicBEEF decode, BRC-29 P2PKH derive from prefix/suffix (`:605-611`), ≥required + SPV/Atomic (`:600-627`) | Stricter: rejects missing suffix (`:614`) though spec marks suffix optional (185) |
| HTTP 402 flow, client pay construction/broadcast, server internalize orchestration, prefix replay store | **Absent** (no matches in adapters/) | End-to-end monetization unimplemented |

## 3. Correctness argument

Two tiers with different trust: contract tier proves record/binding
*shape* consistency but its settlement verdict can be produced by a
caller echo — sound only as a decision *type*. Real tier is sound
crypto-spending verification: BRC-29-derived script + AtomicBEEF SPV +
amount≥required bind payment to challenge prefix. Neither tier
implements flow duties (402 emission, single-use store, internalize) —
replay protection exists nowhere in Bend.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed challenge/payment/evidence, closed decisions | Settlement echo possible (contract tier) |
| Vectors | Credited: challenge/payment/binding ok+mismatch, known-txids/settlement lanes (§5.2/6.3/6.4 oracles). **Uncredited:** real verifier valid(1500)/underpaid/sig-valid/forged, independent Node oracle (`payments-swaps-real/fixtures.jsonl:5-8`) | Strongest lanes not bound to clause |
| General proof | Closed contract laws (`LAWS.bend:8650-8665`, "no universal claim") + quantified real-layer fail-closed bound (`:15455-15468`, uncited) ⇒ `quantified:false` recorded despite existing law | Citation lag |
| Kernel | `kernel_checked:false` recorded; `payment_verify_availability` now Available (ledger stale `:59`); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `105/cl-105-payment-record` (`delivered-bounded`;
assumption warns settlement evidence was supplied echoes) accurate for
tier (a) but omits tier (b) entirely. Re-cite.

## 5. Gaps, divergences, and adapter-delegated parts

1. **402 flow absent** (main gap): HTTP fetch/TLS, 402 retry, JSON parsing, pay construction/broadcast, internalize + replay DB host-side.
2. **Suffix strictness divergence:** real verifier requires suffix spec marks optional.
3. **Known-txids duties partial:** parsing only; scoping/resolvability/wallet wiring host.
4. **Evidence re-citation needed:** credit real verifier + quantified law; fix ledger availability text.
5. Contract-tier "funded" must never be quoted without naming echo evidence.

## 6. Verdict

**Bounded, in two tiers:** (a) credited contract records/binding (closed
laws/fixtures, echo-settlement hazard) and (b) uncredited real
BRC-29+AtomicBEEF-SPV verifier (oracle fixtures, quantified fail-closed
law). End-to-end 402 monetization (HTTP, internalize, replay store) has
no implementation. Re-cite evidence to tier (b) and note suffix strictness.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind `http-pay-brc105-*` + quantified law under clause 105; refresh ledger availability line.
- Decide suffix-optionality (accept None per spec or label stricter local policy).
