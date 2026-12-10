# BRC-147: 1Sat Ordinals Basket Profile for BRC-46/BRC-100 — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0147.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `e9505bac0e1c175480f3c741cc6a2c74b2c85fdbfcc38be0f3eedb46d5007a80`)
- **Normative dependencies read:** BRC-46 (normalization substrate),
  BRC-99 `p ` scheme (distinct: `p 1sat` is BRC-165 routing, §2),
  BRC-150 (provenance payload, doc 0150), BRC-123 registry row.
- **Bend modules reviewed:** `pkgs/protocols/ordinal_provenance.bend`
  (`basket_1sat :405` — verified), `pkgs/wallet/amounts.bend`,
  `pkgs/protocols/asset_permissions.bend` (165 fence).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded record-shape profile; tags/flows/writer/store-forward/payment policy adapter duties**).

## 1. What the BRC requires

Basket exactly `1sat` after BRC-46 trim+lowercase, no `p ` prefix
(28–30). Eligibility: SHOULD only if sats===1 + tip intent + belief in
1Sat origin; MUST NOT place ordinary change merely for tags; ineligible
MAY appear, receivers SHOULD treat malformed, MUST NOT present verified
from membership alone (34–42). Outpoints dot≡underscore (64hex +
nonneg decimal); CI origin/content + tag values MUST underscore,
readers normalize (46–49). Tags non-authoritative (53); vocabulary
ordinal/origin/content:/type:/name:/app:/collection:/creator: +
`id:` wallet-local MUST ignore counterparty; unknown preserved (57–75);
bare `origin`=this-is-origin vs `origin:<u>` later tip (68–72).
Tags=filter keys vs CI single remittance object case-preserving
(81–95). CI MUST UTF-8 JSON object string; SHOULD emit
origin/content/name/app/provenance; extras permitted, unknown ignored,
not-understood MUST store-and-forward unchanged; spend fields MUST NOT
be required (99–119); derivative content preserve-on-rebuild, display
claim only (125–127); claimed origin MUST NOT be treated proven (131–133).
Flows hold/list/transfer/import + payment separation (distinct auth,
pay grant ≠ 1sat spend) (137–213); non-implementers store/forward (213).

## 2. Bend implementation map

| Requirement | Bend disposition (`ordinal_provenance.bend`) | Notes |
|---|---|---|
| Basket name | `basket_1sat :405` (verified) = normalize (trim/lowercase substrate `amounts.bend:216-219`) + exact `"1sat"` else reject (`:97,405-408`) | Generic names also reject `p ` (`amounts:258-271`) |
| 1-sat predicate | `one_sat` exact U64{1,0} (`:375-392`) | Eligibility belief/policy still caller (§5) |
| Outpoints | Dot/underscore parse same record, byte equality, canonical decimal, U32 vout (`:251-369`) | Reader normalization ✓ |
| CI reader | `remittance.check` (`:493-543`): origin/content parse (either form), embedded provenance rechecked, name/app case-preserved pass-through | Writer underscore MUST + JSON framing absent (adapter) |
| Tags vocabulary/rewrite/preserve, flows, payment separation | **Absent:** header excludes tags/permissioning/payment as wallet jobs (`:75-76`); `baskets.bend` is 66/112 not this profile | Whole §§57–213 behavioral layer host-side |
| `OriginClaim` | Shape-only data (`:200-209`) — correctly never proven | Matches 131–133 MUST-NOT |
| BRC-165 fence | `p 1sat <scope>` routing scheme (`asset_permissions.bend:7-28`) — storage always plain `1sat`; ports unavailable | Distinct BRC, not 147 evidence |

## 3. Correctness argument

Record-shape predicates are exact: normalized-name equality, satoshi
equality, dot/underscore canonical equality (parsed-byte compare, no
leading zeros), CI reader pass-through with embedded recheck. Claim
discipline honored structurally — no verdict constructs "proven".
Behavioral MUSTs (tag semantics, store-and-forward GAP G1, writer
rules, flow/payment policy) have no code to argue about.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed basket/remittance/outpoint records | No tag/flow types |
| Vectors | `op-one-sat-*`, basket ok/reject, outpoint, remittance lanes — collective oracle citing 147 sections (`ordinal-provenance/generate...:19-26,52-162`) | Record predicates |
| General proof | Closed laws (`LAWS.bend:6293-6334` "no universal claim"): one_sat, basket ok/reject, dot-normalize | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `147/…` ("PROFILE validation: exact 1sat;
remittance passes when both valid outpoints", `delivered-bounded`;
assumption 150 structural, graph validator ancestry authority)
accurate. Only 1 fixture + 2 laws cited — lanes exist uncited.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Behavioral layer absent** (main bound): tags + origin rewrite + preservation, CI framing, writer underscore, store-and-forward (G1), derivative resolution, list/create/internalize flows, payment separation, eligibility intent/policy, burn (GAP).
2. Host: wallet storage/listing/transfers, tag indexing, CI JSON serialization, authorization prompts.
3. Provenance truth deferred to BRC-150/graph (§0150 doc) — membership ≠ verified (spec 42 honored by absence of claim).

## 6. Verdict

**Delivered-bounded record-shape profile (basket, 1-sat, outpoint
normalization, CI reader). Not whole-BRC conformance:** tags, wallet
flows, writer rules, store-and-forward, payment policy are adapter
duties; identity proof deferred to 150/graph validator.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind remaining op-* lanes under clause 147; implement tag preservation + store-and-forward in wallet layer if profile required end-to-end.
