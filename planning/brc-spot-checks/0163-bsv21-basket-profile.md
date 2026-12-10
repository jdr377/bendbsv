# BRC-163: BSV-21 Basket Profile for BRC-46/BRC-100 — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0163.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `a7c98a08828ef8a9369a044c4269abf09b2d736feff0206f4ed2cae0ec22b4cc`)
- **Normative dependencies read:** BRC-46 normalization, BRC-100
  list/internalize flows, BRC-161 token semantics (doc 0161).
- **Bend modules reviewed:** `bsv21.bend` (`basket_check :651`,
  `basket_eligible :726` — verified) + validate-layer gate in
  `bsv21_validate.bend:2282-2340` per research. Grouped cap 33.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**eligibility gate only; remittance/flows/Sigma/lock policy unimplemented; CI content dropped in validate layer**).

## 1. What the BRC requires

Basket exactly `bsv21` after trim+lowercase (28–30). Eligibility:
sats===1, BSV-21 **value** op only (deploy+mint/mint/transfer, not
auth/burn), belief in valid id/amt; MUST NOT file change/collectables/
authority (34–42); 1Color MAY share (46). Encodings: BRC-100 dot vs
token-id underscore; writers MUST underscore ids, readers normalize
(50–53). Tags exact-match filters lowercased ≤300B vs CI load-bearing
case-preserved ≤1000B internalize; priority CI→tags→script (57–72);
tag table `bsv21:<tokenId>`… (78–90); CI UTF-8 JSON with
id/amt/op/sym/dec/icon+derivation triple, stored/forwarded unchanged
(94–126). Icon via BEEF not HTTP (130–136); Sigma normative-when-claimed
optional, tags/CI not proof (142–154); non-plain/cosigner locks MUST
fail closed (158–162); hold/list/transfer/import flows with conservation
(166–212); payment separation from BRC-29/default (216–221).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Basket name/1-sat/value-kind | `basket_check :651` (verified) normalize exact `bsv21`; `basket_eligible :726` (verified) sats==1 + value-kind (`bsv21.bend:651-727`); validate gate name∧sats∧kind∧CI≤1000∧tags≤300 (`bsv21_validate.bend:2282-2340`) | Gate exact; **validate layer lowercases without trim** (diverges from trim+lowercase spec/basket_check — two-layer strictness fork) |
| CI content | **Dropped:** `BasketMetadata` carries CI *length only* (`:154-160`); fixtures cross length only → CI id/amt matching untested | Load-bearing remittance unparsed |
| Tags/priority | No tag/CI parsing or CI→tags→script priority in library scope | Wallet duties |
| Flows (list/internalize/create), Sigma, icon-BEEF, cosigner-lock detection, payment separation | **Absent:** Sigma `Unavailable{}`; validate layer requires already-proven subject (`:56-57`) so membership≠admission ✓ | Behavioral layer host-side |

## 3. Correctness argument

Eligibility predicate (exact normalized name, 1-sat, value-only ops,
size bounds) is sound fail-closed, with quantified kind-exclusion laws
in validate namespace (Auth/Burn/DeployAuth always ineligible) —
though those laws are uncited by 163 binding. Everything downstream
(remittance parsing/priority, flows, attestation/lock policy) is
absent; length-only CI crossing means cross-field consistency
(CI id vs token id) is unchecked.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed basket/metadata gates, grouped cap 33 | CI content unrepresented |
| Vectors | Basket lanes + validate lanes (valid/2-sat/deploy-auth/CI-1001/wrong-name); no published vectors (schematic examples) | Length-only CI crossing |
| General proof | Closed basket/eligibility laws (`LAWS.bend:6467-6480`) cited; quantified kind-exclusion laws exist uncited (`:12584-12608`) | Citation lag |
| Kernel | Corpus-recorded generic; per-BRC false; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `163/cl-163-basket` (`delivered-bounded`;
assumptions lookups not executed, conservation not rechecked) accurate.
No separate 163 descriptor (grouped 33).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Remittance/flows absent** (main bound, §2): CI/tags parsing, reader priority, list/internalize/create execution, Sigma, icon decode, lock detection, payment authorization.
2. **Trim fork:** validate gate lowercases only vs spec trim+lowercase — align layers.
3. Host: wallet custody flows, BEEF icon fetch, cosigner handling, separation prompts.

## 6. Verdict

**Delivered-bounded eligibility gate only; remittance/transfer/import
flows unimplemented in library scope.** Bind quantified kind-exclusion
laws under clause 163; carry CI content (not length) before any
remittance-consistency claim.

## 7. Suggested follow-ups (separate tasks, not done here)

- Unify normalization (trim+lowercase) across layers; add CI-content lanes with id/amt cross-checks.
