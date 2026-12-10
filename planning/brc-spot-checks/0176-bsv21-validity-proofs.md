# BRC-176: BSV-21 Validity Proofs — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0176.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c6e2d621b10fd5bdc862048a2f05778ba2ba3670747d1c97720b8a93d2cd7aa1`)
- **Normative dependencies read:** BRC-62/96 BEEF bodies, BRC-233 Subject
  BEEF, BRC-158 Outpoint BEEF (doc 0158), BRC-161/162 token rules,
  BRC-95 Atomic (explicitly never — §1).
- **Bend modules reviewed:** catalog envelope in `bsv21.bend`
  (`envelope_check` per research `:769`) + checked verifier in
  `bsv21_validate.bend` (`verify_bsv21_packet :2231`,
  `prove_single_outpoint :2073`, `evaluate_indexer_claim :2238` —
  verified). Public cap 33 grouped.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded verification correctly scoped in two clauses; no packet construction, Sigma port, SPV flag caller-trusted**).

## 1. What the BRC requires

Packet = one BRC-62 BEEF (V1/V2) + scope of subject outpoints: Subject
(`0x5709beef`+txid embedded), Outpoint (`0x16a7beef`+txid+vout embedded
single), Bare (caller scope); result always scope-bound (56–64).
**Never Atomic** MUST NOT validate/strip/round-trip as BRC-95 (66);
txid-only not a body (68). Completeness: full bodies every subject +
same-token recursive sources to deploy; non-token/funding need not
present; extras MAY, MUST NOT fail (74–83). Decode binary 1Color wins
over JSON, unrecognized ignored (87–106). Order: structural fail⇒
unproven; BEEF MUST valid 62/233/158 **before any token rule**; limits
fail closed (110–114). `prove()` backward: deploy=genesis; same-id input
counts only if prove succeeds; missing body only reduces I; re-entry⇒
malformed (116–122); conservation `I>=O`, authority `hasAuth` (151–170).
Scope: local lineage only, not global issuance/UTXO membership (44–46);
proven values from verified packet script (173); BRC-207 attested
evidence MUST NOT report as 176 packet (48–52).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Catalog envelope | `bsv21.bend` prefix framing only (`envelope_check :769` per research; body discarded endpoint `:688-691`); header excludes prove/conservation (`:48-55`) | Clause 1 scope honest |
| Envelope parse (checked) | Subject/Outpoint/Bare parse, Atomic reject (`bsv21_validate.bend:28-35,1561-1563`) | Distinct from catalog |
| BEEF/SPV before token rules | `verify_bsv21_packet :2231` (verified) → V1/V2 checked body → `graph_verify` (`:2222`) → SPV gate (`:1595-1600`) | **Caveat:** `require_trusted_spv=False` ⇒ gate Done unconditional (caller flag) |
| Decode precedence | Binary first, JSON fallback (`:1420-1432`) | ✓ |
| DAG prove | `prove_single_outpoint :2073` (verified): deploy shortcut (`:2026`), cycle fail, memo, fuel→ResourceLimit, same-id output sums, burn=0/auth flag (`:1781-2074`); txid-only/missing set flags not counted (`:1980-1985`) | Conservation/authority per 151–170 |
| Scope resolution | Outpoint singleton / Bare caller nonempty / Subject subset-or-all (`:2154-2165`) | Local-lineage only ✓ |
| Indexer claims | `evaluate_indexer_claim :2238` (verified) always `UnverifiedClaimRejected` — claims checked *against* packet only (`:2266-2269`) | Anti-indexer boundary ✓ |
| Packet construction | **Absent in Bend:** deserializers only; construction is fixture-oracle Python | Completeness-gathering adapter-side |
| Sigma (163) | Port `Unavailable` (`bsv21.bend:592-646`) — 176 itself needs none | Correctly separate |

## 3. Correctness argument

Checked pipeline ordering is spec-exact: envelope→BEEF graph/SPV→token
DAG, with memoized backward prove (deploy base, cycle fail-closed,
fuel limits, missing-body only reduces I, auth/burn accounting) and
quantified laws for indexer/Atomic/overflow/cycle/fuel/dedup/conservation-
gates. Trust boundary explicit: caller supplies ChainView/known/fuel and
the trusted-SPV flag — with flag false, unanchored DAGs pass gate (caller
misconfiguration possible, documented). Local-lineage scope honored:
no global-supply/UTXO claims constructible.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed envelope/packet/proof records, two clauses | Catalog ≠ checked tier (name tiers) |
| Vectors | Catalog: 5 envelope lanes. Checked: deploy-mint Outpoint V2, diamond Subject V2 (memo), Bare V1 extras, Atomic reject + untrusted/known-assumed/forged-BUMP/txid-only rejects; Python oracle real SHA256d/BUMP/PoW headers | Synthetic wire-faithful, no published vectors |
| General proof | Quantified family (`LAWS.bend:12466-12565`: indexer, Atomic, Sum128-overflow, cycle, fuel, dedup, auth-relaxes-never, burn-zero); core I≥O closed gate (`:12521-12522`) | Strongest quantified token tier with 161 |
| Kernel | PROOF wrappers exist; recorded aggregate only, no per-law 176 verdict; not re-run here | Inspection-level verdict only |

Repo cross-check: clauses `176/cl-176-envelope` (framing only) +
`cl-176-supplied-proof-real` (complete decode+DAG+Atomic reject+trusted
SPV+indexer reject; assumption caller anchors, Sigma separate) both
`delivered-bounded` and accurate. Cite clause tier per claim.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No packet construction** (§2): assembly/completeness-gathering fixture/adapter-side; Bend verification only.
2. **SPV trust flag caller-owned:** `require_trusted_spv=False` bypasses anchored gate — callers must set true for spec order (110–114).
3. Host: ChainView/known-txids/fuel supply, BEEF gathering, basket layer (163 Sigma port).
4. Out-of-scope correctly absent: UTXO membership, global supply (177–180).

## 6. Verdict

**Delivered-bounded verification, correctly scoped.** Catalog framing +
checked envelope→BEEF/SPV→memoized DAG prove match the two clauses.
Not delivered: Bend packet construction, Sigma, any UTXO/global claim.
Always name clause tier + trusted-SPV flag setting.

## 7. Suggested follow-ups (separate tasks, not done here)

- Document/default require_trusted_spv=True at public entrypoints; bind packet-construction lanes when builder lands.
