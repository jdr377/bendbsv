# BRC-209: 1Color Minimal Resource Profile — Spot Check

> Follow-up on 2026-12-12. See [compiled coverage and remaining limits](../evidence/brc-wallet-baselines.md) for changes since this spot check.

- **BRC text:** `ReferenceRepos/BRCs/wallet/0209.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7fd05598b0b80567f3f372873b75bcab31fac6ecc5ca7e222a11fbda4e788678`.
  Optional profile; unsupported wallets MUST fail closed, 14–15.)
- **Normative dependencies read:** BRC-162 codec (doc 0162 — profile not
  enforced there), BRC-207 wallet capability rev3 (required consumer).
- **Bend modules reviewed:** `pkgs/protocols/wallet_assets.bend`
  (`decide_resource :555` — verified; record `:185-200` per research).
  Codec explicitly excludes profile (`onecolor.bend:31-52`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**mis-specified bounded validator, not the profile: descriptor params + size bound both diverge from pinned text**).

## 1. What the BRC requires

Identifier exactly `https://brc.dev/209`; descriptor exactly
`{"version":1,"params":null}` in original deploy `req` map (19–28);
other versions/params fail; declaration MUST binary deploy (161 JSON
cannot select); later outputs cannot add/remove; profile `ext` MUST
absent (30–38). Evidence per assetId: leaf exactly
`{"declarationTx":"<lowercase raw tx hex>"}`, nonempty/even/one complete
tx (42–46); wallet MUST recompute TXID=assetId (48–49), require binary
deploy idx0 (50–51), strictly decode payload verify descriptor + every
required profile (52–54), reject conflicting req maps (55–56); MUST NOT
describe as issuance/supply/provenance proof (60–64). ISSUE empty leaf
`{}` from proposed tx (66–73); repeats MUST agree (75–78). Transport only
`profileData["https://brc.dev/209"][assetId]` (85–89). `p color`
customInstructions MAY exceed 1000B but MUST NOT exceed **16MiB**
aggregate likewise; count actual encoded incl overhead pre-allocation;
smaller host limits error never truncate (91–99). Processing: ancestry/
overlay/conservation/mint-authority MUST NOT be required for profile
alone (106–116); ordinary auth/signing/consent remain (131–164). Plans
exactly one `{assetId,operation:"resource"}`/ID (175–177); MUST NOT auto-
select/merge/split (183–185); unreserved spendable:false
color_state_restricted balances "0" (198–205); no netting (209–215).
Requires BRC-207 rev3, descriptor checked each op, no stripping/fallback
(226–230). Appendix A 1665B example is example not bound (430); A.11
rejects >16MiB receipt (732), v2/non-null params (724).

## 2. Bend implementation map

| Requirement | Bend disposition (`wallet_assets.bend`) | Notes |
|---|---|---|
| Descriptor params | Header claims `{"version":1,"notEk":bool}` (`:26-27`); record `{profile_url,asset_id,declaration_tx,params_version,instruction_bytes}` has **no params/null field** (`:185-186`) | **Divergence:** pinned params null unmodeled |
| Size bound | `profile_209_instruction_limit()==1665n` (`:199-200`) vs spec 16MiB example-misread (430) — ledger calls larger bound AMBIGUITY, pinned text clear | **Load-bearing wrong bound:** spec-valid 1666B–16MiB evidence rejected |
| URL/version/presence | URL byte-pinned (`:193-194`); `decide_resource :555` (verified) URL∧v1∧nonempty decl/asset∧caller-measured bytes≤limit (`:505-511`) | Caller-measured length, not encoded reconstruction |
| TXID/deploy/DAG-CBOR req-ext/conflict checks | **Absent** (adapter ledger `:49`); codec opaque payload (`onecolor:51-52`) | Declaration authentication missing |
| Plans/spendable/baskets/consent/signing (207 rev3) | Absent host duties | Wallet profile unimplemented |
| Explicit non-scope | Header: not conservation/SPV/burial/approval/custody/issuance/JSON (`:29-34`) | Honest but narrow |

## 3. Correctness argument

Record predicate arithmetic (URL equality, version==1, nonempty fields,
byte-count ≤ local limit) is internally consistent — against the *wrong*
spec constants. Descriptor-shape divergence (notEk bool vs params null)
plus example-as-maximum bound make acceptance/rejection disagree with
pinned profile on spec-valid inputs in (1665B, 16MiB] and on descriptor
validation generally. This is a mis-specification defect, not merely
missing features.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed declaration record | No params/evidence types |
| Vectors | 1665-ok / 1666-reject lanes citing "A.11" (bound is 16MiB there) with synthetic 21×121 declaration bytes; no Appendix A tx/sig vectors replayed | Encodes wrong bound |
| General proof | 2 closed laws 1665-ok/1666-limit (`LAWS.bend:6698-6702`) | Pins divergence |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `209/…` (URL pinned, v1, bound **1665 inclusive**,
`delivered-bounded`; assumption BEEF/sig auth separate) encodes the same
divergence in claim text — fix clause + code + lanes together.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wrong bound + wrong descriptor** (main findings, §2) — correct to 16MiB aggregate + params-null exactness before any conformance reading.
2. **Whole wallet profile absent:** profileData leaf parse/hex/TXID check, binary-deploy+idx0, strict DAG-CBOR req/ext, ISSUE, resource plans, p-color baskets/restricted state, consent, signing/SPV/reservations (207 duties).
3. Host: envelope reconstruction for instruction_bytes (caller-measured now), decode-before-alloc enforcement.

## 6. Verdict

**Mis-specified bounded record validator, not the BRC-209 profile.**
Codec imposes no 209 constraints (by design); wallet_assets diverges on
params + bound. Capability status must not be read as conformance to
pinned 209 text. Fix constants first, then evidence authentication.

## 7. Suggested follow-ups (separate tasks, not done here)

- Correct limit to 16MiB aggregate encoding count; model params=null exact-match; regenerate lanes (1666-ok cases).
- Wire declaration TXID/deploy checks with Appendix A vectors.
