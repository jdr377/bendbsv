# BRC-158: Outpoint BEEF — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0158.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `dd050f7a44377f09d9c5f3bc791c5a9c4c2acaf76f4c69f8ed42b3182f773c79`)
- **Normative dependencies read:** BRC-95 Atomic BEEF (contrast §1),
  BRC-62/96 V1/V2 bodies, BRC-150 (alternative-envelope role + nesting ban).
- **Bend modules reviewed:** `pkgs/protocols/subject_evidence.bend`
  (`envelope_matches_outpoint :453`, `verify_outpoint_beef :561` —
  verified), bodies in `pkgs/transactions/beef_wire.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded envelope+checked verifier delivered; capability mis-bound to BRC-233; completeness profile-defined adapter duty**).

## 1. What the BRC requires

Outpoint BEEF = Atomic BEEF with **subject outpoint** instead of subject
txid; encoding/inclusion/validation follow BRC-95 except table (7).
Prefix `0x16a7beef` (vs Atomic `0x01010101`); subject TXID32 + vout u32LE;
body standard BRC-62/96 BEEF; graph = proofs needed for subject
**outpoint** (profile-defined, not tx-ancestor-limited); fail if any
required tx missing (13–17,20–24). Non-ancestors MAY present (29);
"Completeness is profile-defined. Alone does not define sat ordering,
inscription rules, or BSV-21 admission" (30); "Do not nest inside BRC-150
`beefB64`" (32). Contrast 95: subject-only/ancestors allowed, unrelated
⇒ fail (0095:41–56) — 158 deliberately drops ancestry restriction.

## 2. Bend implementation map

| Requirement | Bend disposition (`subject_evidence.bend`) | Notes |
|---|---|---|
| Framing | Header (`:33-35`): `16a7beef`+TXID32+LEvout+V1/V2 body; type `OutpointBeef{txid,vout,version,body}` (`:98-99`); prefix `[22,167,190,239]` (`:228-229`); version gate admits V1+V2 (`:273-279`, unlike Subject BEEF V2-only); parser (`:352-415`), re-encode (`:429-432`) | Exact; Atomic prefix refused by parser |
| Binding | `envelope_matches_outpoint :453` (verified): txid/vout mismatch ⇒ `OutpointMismatch{}` (`:446-456`) | |
| Checked verifier | `verify_outpoint_beef :561` (verified): decode exact body (V1 project/V2 checked `:504-516`), select raw record by txid, strict SPV package verify, return output@vout or `OutputMissing` (`:528-562`) | Real SPV core; caller view/policy |
| Txid-only subject | Skipped ⇒ `SubjectMissing{}` (`:476-483`; txid-only cannot invent amounts/scripts `beef_wire:883-906`) | Honest limitation |
| Completeness (profile graph) | **Absent:** envelope asserts none (ledger GAP G6/profile ADAPTER; fail-if-missing DEPENDENCY wiring) | Spec profile-defined by design |
| Nesting in 150 beefB64 | Unrepresentable (ledger `:89`) ✓ matches 32 | |

## 3. Correctness argument

Framing/binding/checked-body equalities are exact (LE vout, version
dispatch, record selection, SPV-verified output return incl wrong/max
vout ⇒ OutputMissing). Completeness — *which* bundle satisfies a profile
— is definitionally external; Bend verifier proves decoded body +
named output, never profile sufficiency or unspent/provenance status
(ledger `:42-44`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed OutpointBeef + closed errors | No profile-completeness types |
| Vectors | 8 contract lanes (ok/roundtrip/V1/bad-prefix/truncated/binding/mismatch×2, oracles cite 158) + checked lanes (Python SPV oracle, independent txids, wrong/max vout) | Recorded, not re-run here |
| General proof | Closed parse/roundtrip/truncated/binding laws (`LAWS.bend:6877-6925` "no universal claim"); no quantified law | Single-input pins |
| Kernel | `kernel_refs:0` recorded (native stack-overflow recorded not relabeled); not re-run here | Inspection-level verdict only |

Repo cross-check (**mis-binding defect**): capability `"158"` titled
"Subject BEEF claim binding" cites Subject-BEEF (233) clause/lanes;
actual Outpoint clause sits under `"233"`. Triage already flags swap
(`law-triage/protocols-c.md:29-33`). `capabilities.json` cites only
subject-ok lane, flags validated/wire false — understates shipped
outpoint verifier. Correct bindings owed.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Capability mis-binding** (main documentation defect, §4).
2. Profile completeness adapter duty: graph requirement definition, missing-tx failure wiring, text form.
3. Host: chain view/policy supply, current-unspent/provenance determination (explicitly not established by valid output proof).

## 6. Verdict

**Bounded envelope framing, txid+vout binding, and checked V1/V2 body
verification returning named output implemented; `fully_conformant:false`
stands.** BRC-150 alternative-envelope role correctly fenced (never
inside beefB64). Fix 158/233 capability swap to credit outpoint evidence.

## 7. Suggested follow-ups (separate tasks, not done here)

- Swap/correct 158↔233 capability bindings per triage note; cite checked-verifier lanes under 158.
