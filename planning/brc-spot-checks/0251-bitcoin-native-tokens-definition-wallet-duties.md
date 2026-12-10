# BRC-251: Bitcoin Native Tokens (BNT) — Definition and Wallet Duties — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0251.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bb40aad4f823060606ccb94e48dae217b1ad3b89b2e156611d5606f0d9a79413`)
- **Normative dependencies read:** BRC-255 compact format (doc 0255 —
  codec substrate), BRC-207 wallet module (duties consumer — absent),
  BRC-252 short proofs (walk-skip consumer).
- **Bend modules reviewed:** codec in `pkgs/protocols/native_assets.bend`
  (`asset_id_derive :669` — verified), walk in
  `native_assets_validate.bend` (`validate_bnt_proof_package :1716` —
  verified), registry rows in `wallet_assets.bend`/`modules.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL delivered-bounded: marker/clause/id structure + real walk exist; wallet duties (the BRC's second half) unimplemented, no six-test law**).

## 1. What the BRC requires

Asset id HASH160(deploy txid‖index) 20B/40hex (49); marker first 3 bytes
bnt vs ipt clause alone differs (50–51). Six tests: (1) id+amount in locking
script nothing outside adds/changes (65); (2) validity function tx bodies→
deploy no issuer/overlay/indexer/oracle share (66); (3) holder sig alone
moves (67); (4) rules fixed deploy (68); (5) settled Bitcoin/SPV no reversal
(69); (6) evidence travels payment named txid (70). Layout
`<marker‖asset id> <amount> OP_2DROP <clause>` (86–90); marker 626e74/697074
(92); wrong clause under marker=no asset (94); class from marker before
payload/clause/tag (95). Wallet MUSTs: never conflate separate bntft/bntnft
vs IPT filings (102); credit only checked incl remittance derivation (103);
honest finality (104); wallet-only moves apps view via BRC-99 (105); grants
never cross (106); keep remittance (107); other code must not spend/count
asset outputs (108); no silent formats (109). Security mined≠valid walk
decides (114). (Full wire/deploy/conservation rules are BRC-255's — doc 0255.)

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| ID/marker/clause structure | Codec header forms/markers/clause (`native_assets:26-35`); `asset_id_derive :669` (verified) HASH160 pins; `class_of_bytes`; `asset_output_check` (`:549-1842` per research) | Structure exact |
| Class dispatch | BNT holder `<key>OP_CHECKSIG` exact vs IPT variants structurally checked (clause `:5234`); quantified walk-rejects-IPT-policy law | Class-from-marker honored in validator |
| Walk (tests 1–3,5 substrate) | `validate_bnt_proof_package :1716` (verified) EF lineage→signed deploy, Script/ECDSA, parent binding, 128-bit conservation, caps (`native_assets_validate:38-41`) | Real walk (see 0255 doc) |
| Six-test as law | **Absent:** definition CONTEXT/never-a-law (ledger `native-assets.md:84-86`); no quantified six-test law | Tests are wallet/process duties |
| Wallet duties (all 8) | **Absent G9:** balances/labels/filings, crediting, BRC-99/100 moves, remittance custody, backups host wallet work (ledger `:209-210`; 014 doc) | Registry rows only (`wallet_assets:155-159,266-273`; modules constants `:556-572`) |
| BNT flag authenticity | `profile_is_bnt` table flag only — not six-test authenticity (0147/0214 docs) | Registration claim ≠ verified |

Correction to hint: six-test lives nowhere in bsv21_validate (that's 161/176);
BNT walk is native_assets_validate.

## 3. Correctness argument

Structural equalities (HASH160 id derivation pinned constants, marker-first
classification, exact BNT clause shape) and walk conservation are sound
where invoked. Definition-level guarantees (tests 2/4 locality/fixed-rules,
5 finality honesty, 6 evidence carriage) decompose into walk predicates
(partially enforced) + wallet process duties (unenforced): a Bend-held
output classification does not prove wallet filing/crediting correctness.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed codec/walk records, public grouped cap33-adjacent | No wallet-duty types |
| Vectors | id-derive pins + held-ok lanes (BRC-251 Terms oracle) + walk vectors 2hop/capped-mint | Recorded, not re-run here |
| General proof | Closed id-derive laws (`LAWS.bend:6578-6594` "no universal claim") + quantified walk-rejects-IPT-policy (`:15077-15094`) class-only; **no six-test law** | Structure pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `251/…` ("id=HASH160 constants; held outputs
deploy/authority/capped/held; BNT clause exact; IPT structurally checked;
claims ascend unknown rejected", `delivered-bounded`; assumption wallet
duties not recomputed) accurate. Keep assumption verbatim.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet duties absent** (main bound, §2): separate filings, credit-only-what-checks, honest finality, wallet-only moves/BRC-99 view, grant isolation, remittance retention, no-spend-by-others, no-silent-formats — all host wallet work (G9).
2. Host: BRC-207 module composition (absent doc 0207), remittance delivery (78/246), indexer-free walk assembly (EF packages).
3. Registry draft rows (bntft/bntnft draft BRC-255 per 123 doc) — constants only, refresh on freeze.

## 6. Verdict

**PARTIAL (delivered-bounded).** Marker/clause/id structure and real
bnt-walk exist, but BRC-251 as wallet-duties conformance not delivered;
BNT flag is registry claim, not authenticity verification. Cite codec/walk
lanes; duties remain wallet-host responsibility.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement wallet filing/crediting duties in 207-module work (blocked on 0207 absence).
- Consider quantified class-dispatch law if proof budget allows (marker-first classification ∀scripts).
