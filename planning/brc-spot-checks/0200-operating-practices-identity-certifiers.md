# BRC-200: Operating Practices for Identity Certifiers — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0200.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `b1726aedd21cc0a472722271b793abc07cb86ee7b5b6ae9668172894f614071f`.
  Operator profile: "defines no new certificate field, endpoint, status
  token, signature preimage, or cryptographic proof" (29); closing: "No
  implementation change is specified" (171).)
- **Normative dependencies read:** BRC-52 revocation/sentinel substrate
  (doc 0052), BRC-189 trust separation (doc 0189).
- **Bend modules reviewed:** adjacency only in `certificates.bend`
  (explicit exclusion `:57-58` per research) + `certificates_real.bend`
  supplied-policy trust. No 200 module exists.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE — guidance correctly fenced in code/ledger; capability accurate only as BRC-52 adjacency, not 200 conformance**).

## 1. What the BRC requires

Conforming certifier = operator claiming conformance for identified
types/keys incl delegated services (18); no new fields/endpoints/tokens/
preimages/proofs (29). Duties: publish operating statement w/o client
credentials covering responsibility/types/evidence/revocation/operations/
SLAs (37–49); statement MUST NOT silently change type meaning, policy
version governs issuance (51–53); evidence MUST bind values+subject+type+
decision, freshness enforced, unavailable≠success (61–65); subject auth
distinct from publication/wallet permission, MUST NOT demand root privkey
(69–73); unique serials, plaintext↔ciphertext correspondence, complete
master keyring direct delivery, signature≠receipt (77–81); key protection,
role separation, traceable records (85–91); non-sentinel revocation output
under operator control pre-issuance, sentinel disclosed disabled (97–101);
revocation channels/incident/termination (105–127); conformance cases
recorded with policy version+gaps (135–158).

## 2. Bend implementation map

Module fence explicit: does NOT judge certifier trust/revocation
(`certificates.bend:24-29`); "BRC-200/201 operating practices… explicit
adapter/profile obligations, not code" (`:57-58`).

| Requirement area | Bend disposition | Notes |
|---|---|---|
| Operating statement/versioning | **Absent** (documentation/operator duty) | Unimplementable in validators |
| Evidence binding/freshness | **Absent** (issuer workflow) | Host process |
| Serial/keyring/signature≠receipt | Generic substrate only: trusted-policy records + is_revoked supplied policy (`certificates:360-746`), crypto counterpart never-infer-trust (`certificates_real:23-130`) | BRC-52 adjacency, not practices |
| Revocation sentinel | `revocation_is_disabled` + sentinel text parse (`:688-697`) | Shape predicate only |
| Key custody/incident/SLA/conformance recording | Absent | Operator duties |

## 3. Correctness argument

Nothing to verify: practices are conduct obligations on operators, not
computable predicates. Bend's supplied-policy separation (signature
validity never implies trust/revocation status) is *consistent* with
200's spirit but evidences none of its duties (statements, evidence
freshness, custody, incident handling).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | BRC-52 sentinel/trust-policy records | No practice types |
| Vectors | revocation-disabled-sentinel lanes — oracle cited **BRC-52**, not 200 | Adjacency only |
| General proof | Closed trust/revoked/proof-request laws under no-universal header (`LAWS.bend:5244-5329`) | Substrate pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `200/…` ("validate sentinels, trust policies,
proof-request failures", `delivered-bounded`; assumption governance/SLA/
HTTP host) accurate only as adjacency. Ledger GAP G4: "nothing here
simulates them" (`certificates.md:123-127,179-180`).

## 5. Gaps, divergences, and adapter-delegated parts

1. **All normative content operator conduct** (main bound, §2): statements, evidence, custody, revocation execution, incidents, SLAs — host/org duties.
2. Trap: generic certificate checks must not be cited as operating-practice conformance.

## 6. Verdict

**Guidance/operator profile — correctly fenced in module + ledger;
capability accurate only as BRC-52 adjacency.** Short fence (this doc):
sentinel/trust shape credited to 52 substrate; 200 practices unimplemented
and largely unimplementable in pure Bend. No code work owed.

## 7. Suggested follow-ups (separate tasks, not done here)

- Scope clause 200 wording to sentinel/trust adjacency explicitly (avoid practices-conformance reading).
