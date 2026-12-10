# BRC-120: x402 Stateless Settlement-Gated HTTP Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0120.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `fd8b7e009f5c58eb95795d80a991c8b09449b4fed0e224ceac2efe6aea045493`)
- **Normative dependencies read:** frozen external `merkleworks-x402-spec`
  v1.0 (**NOT in this repo** — decisive, §1), BRC-121/166 siblings.
- **Bend modules reviewed:** `pkgs/protocols/http402.bend` x402 section
  (opaque records `:66-70`, decisions `:367-375` per research; shared
  file verified via 121 entry `:826`). No x402 verifier exists.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT CONFORMANT — designation boundary only; spec forbids representing this as compliance**).

## 1. What the BRC requires

Designation, not wire spec: claiming compliance MUST satisfy frozen
x402 **v1.0** in external spec (11–13); MUST NOT claim compliance from
behavior not in `spec/x402.md` (27–28). Explicitly does **not** specify
challenge JSON, proof structure, header encodings, tx shape, UTXO
selection, verification pseudocode (30). Role compliance MUST include
all frozen requirements: 402 challenge/proof/retry (42), deterministic
request binding (43), canonical JSON RFC 8785 (44), nonce-UTXO replay
protection (45), proof verification (46), settlement-gated execution
(47). MUST NOT represent as compliant if diverging from any MUST (49);
compliance = **full** v1.0, not reduced/alternate profile (68); frozen
spec prevails (72); test vectors external (78).

## 2. Bend implementation map

Module states frozen spec "NOT in this repo", boundary "only checks
presence/shape + profile-tagged evidence" (`http402.bend:20-24`); header
names sourced from BRC-166 §2 (21–22).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Challenge/proof records | Opaque strings `X402Challenge{challenge}`/`X402Proof{proof}` (`:66-70`) | No JSON structure |
| Presence decisions | Non-empty only (`:367-375`) | |
| Settlement gate | Profile tags (x402=tag1 `:581-582`), verified-status check (`:277-284`), chain profile→challenge→proof→evidence (`:439-516`) | Evidence is caller-supplied verified tag |
| Frozen verification (binding/RFC8785/nonce-UTXO/proof) | **Absent by explicit non-scope** (`:49-54`): "lives ONLY in frozen repository"; no `verify_x402_*` (contrast 121/166 verifiers in same file) | Every substantive MUST external |
| Execution port | Unavailable (`:164-167`) | |

## 3. Correctness argument

Presence/shape + profile-gate logic is internally consistent as a
*boundary*, but conformance to 120 is definitionally impossible from
this code: the spec incorporated by reference a frozen external spec
whose vectors/mechanisms are absent, and §49/68 forbid reduced-profile
compliance claims. Ledger says so plainly ("not a BRC-120-compliance
claim", `http402.md:40,109-111`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Opaque records + profile gate | No challenge/proof structure |
| Vectors | 7 shape lanes (challenge/proof ok/missing, grant/missing/wrong-profile), oracle cites 120 §3.1+166 §2 "(shape only)" — **not** frozen-spec vectors (78) | Derived, not frozen |
| General proof | Closed toy-string laws (`LAWS.bend:8677-8695`), supplied verified evidence | No quantified law |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `120/…` ("X402-Challenge emits agreed challenge;
Proof consumed by verifier; profile distinct", `delivered-bounded`;
assumptions verifier/nonce-signing adapter, execution unavailable)
accurate as boundary. Real-crypto suite lines for 121/166 must not be
credited to 120 (none exists).

## 5. Gaps, divergences, and adapter-delegated parts

1. **All frozen requirements external** (main finding): binding, RFC8785, nonce-UTXO replay, proof verification, retry/HTTP model — GAP per ledger (`http402.md:32-37`).
2. **Compliance representation forbidden** (§3) — any doc citing boundary as "x402 compliant" would violate spec itself.
3. Host: entire HTTP/JSON/wallet/SPV execution.

## 6. Verdict

**NOT CONFORMANT — designation boundary only.** Only presence/shape +
profile-matched evidence gate over supplied records delivered. Per
`0120.md:49,68` this must not be represented as BRC-120 compliance;
`fully_conformant:false` correct.

## 7. Suggested follow-ups (separate tasks, not done here)

- Keep clause scoped to boundary (already); never upgrade wording toward compliance.
- If x402 required: vendor frozen spec + vectors, then implement binding/RFC8785/nonce-UTXO/proof verification as separate scoped work.
