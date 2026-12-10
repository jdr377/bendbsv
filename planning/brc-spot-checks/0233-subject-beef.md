# BRC-233: Subject BEEF — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0233.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `45988d07f91b0db0f9e12f964c092f63192d5bbb560a7d3ebb38cc7663e85aa5`)
- **Normative dependencies read:** BRC-95 Atomic (ancestor rule explicitly
  *not* applied, 28), BRC-96 V2 body, BRC-158 Outpoint BEEF (doc 0158 —
  capability swap twin), BRC-176 packets (subject scope consumer).
- **Bend modules reviewed:** `pkgs/protocols/subject_evidence.bend`
  (Subject sections per research: prefix `:225-226`, V2 gate `:258-271`,
  binding `:434-444`, verifier `:476-509`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded envelope+checked verifier delivered; capability swapped with BRC-158 — documentary defect only**).

## 1. What the BRC requires

Subject BEEF Atomic-shaped prefix+subject TXID before BEEF V2 "without
BRC-95's restriction to subject's ancestors"; anything else allowed,
"a profile decides what must be present" (7). Table: prefix `0x5709beef`,
subject TXID 32B, body BEEF V2 (BRC-96), graph any transactions, fail if
subject tx missing (13–17). Example `5709beef`+TXID+`0200beef` (20–23).
Notes informative (26): reader MUST NOT apply ancestor rule/strip bodies
(28); completeness profile-defined, alone only names subject (29);
distinct prefix lets strict Atomic reader fail cleanly (30); scope output
use Outpoint BEEF/158 (31). Sole MUST is line-28 MUST NOT.

## 2. Bend implementation map

| Requirement | Bend disposition (`subject_evidence.bend`) | Notes |
|---|---|---|
| Framing | Header (`:29-32`); type `{txid,version,body}` (`:94-96`); prefix `[87,9,190,239]` (`:225-226`); parse TXID+version (`:312-350`); re-encode (`:424-427`) | Atomic prefix refused BadPrefix ✓ (clean-fail 30) |
| V2-only body | `v2_version [2,0,190,239]` (`:234-235`); `subject_v2_only` V1⇒UnsupportedBody (`:258-271`) | Unlike 158 V1+V2 — correct per table |
| Scope binding | `StatementSelector.SubjectOnly` txid-only (`:101-104`); `envelope_matches_selector` byte-equal else SubjectMismatch (`:434-444`) | No vout/ancestor test ✓ |
| Checked verifier | `verify_subject_beef` parse→version+body reconstruct→`deserialize_v2_checked`→select raw record txid (skip txid-only `:476-483`)→absent SubjectMissing (`:492-497`)→`Package.verify_beef_v2` (`:504-509`); port Available (`:564-565`) | Real SPV core, caller view/policy |
| No ancestor rule | Absent by design (ledger absence IMPLEMENTED `:58,100,104`); non-terminal subject w/ descendant verified lane | MUST-NOT honored |
| Structural parser alone | Body drained opaque (`:296-301`) — presence/content only in checked verifier | Tier naming required |
| Completeness | Profile-defined adapter/external (29; ledger `:105`) | Correctly external |

## 3. Correctness argument

Framing/prefix/V2-gate/binding equalities exact; checked verifier
correctly requires raw subject record + full V2 package SPV before
token/profile consumers. Ancestor non-application is both spec MUST-NOT
and implementation absence — verified by descendant-bag lane (non-terminal
subject passes where Atomic would reject unrelated descendant).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed SubjectBeef/selector records | No profile-completeness types |
| Vectors | Structural: ok/roundtrip/bad-prefix(Atomic refused)/V1-reject/truncated/binding/mismatch. Checked: Python-oracle 3-tx chain subject valid, descendant-bag, V1 reject, missing, txid-only-missing, unanchored/invalid-script/trailing/invalid-byte negatives | Recorded, not re-run here |
| General proof | Closed parse/roundtrip/truncated/bad-prefix/V1-reject/binding laws (`LAWS.bend:6866-6917` "no universal claim"); no quantified Subject law | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check (**swap defect**, twin of 0158 doc): capability `"158"`
titles Subject BEEF clause; `"233"` titles Outpoint clause — verbatim in
evidence + capabilities (158 cites se-subject-ok, 233 cites outpoint-mismatch).
Code/docs are correct; bindings swapped. Fix per triage note.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Capability swap** (main defect, §4) — documentary only, fix owed jointly with 158.
2. Profile completeness host duty: caller chain anchor/policy + profile requirements (ledger `:44,105`); valid proof ≠ unspent/provenance.
3. Text selector form ADAPTER (ledger `:57`).

## 6. Verdict

**Bounded envelope framing with exact prefix, V2-only gate, txid binding,
checked verifier requiring raw subject + no Atomic ancestor rule delivered;
`fully_conformant:false` stands.** Load-bearing defect is documentary
158/233 swap. Swap bindings; do not relabel outpoint lanes as 233 evidence.

## 7. Suggested follow-ups (separate tasks, not done here)

- Correct 158↔233 capability bindings (shared with 0158 follow-up); cite checked lanes under 233.
