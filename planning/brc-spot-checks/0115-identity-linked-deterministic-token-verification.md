# BRC-115: Identity-Linked Deterministic Token Verification Framework — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0115.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `f7708134a539a153c9ff7fc36f9cd8de2f13e5bb8a7771d3cce0cc241fbcb5cf`)
- **Normative dependencies read:** BRC-42 (derivation MUST), BRC-92
  (withdrawn, required at line 10!), BRC-107/108 (commitments/identity),
  BRC-43/67 optional (14–16).
- **Bend modules reviewed:** `pkgs/protocols/proof_tokens.bend`
  (`identity_det_claim_valid :109`,
  `verify_identity_det_claim_certs :208` — verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**GAP: claiming module exists; spec's distinguishing MUSTs absent**).

## 1. What the BRC requires

§1 Applies iff output has BRC-108 cert hash **AND** spending signature
uses BRC-42-derived key from cert root; else SHALL NOT apply (83–90).
§2 All operational keys **MUST** be `BRC-0042(master_certificate_entropy,
assetId, purposeId)`; BIP32/SLIP10/hardened forbidden (93–99).
§3 Transfers **MUST** sign `SIGHASH_SINGLE|ANYONECANPAY`; exceptions
only (custodial batch/mint/time-locked recovery) explicitly signaled
(102–114). §4 Hybrid signaling implicit or explicit `0115`/`0115.1`
metadata; explicit supersedes (117–124). §5 Mandatory ordered
verification: 1 encoding(92) → 2 commitment(107) → 3 SPV/Merkle →
4 cert presence/authenticity(108) → 5 derivation match(42) →
6 compliance evaluation; any failure MUST reject (127–143). Profiles
Open/Identity-Present/Restricted/Regulated/Recovery-Capable (148–156).
Vectors name-only (Accept/Reject), machine-readable promised (193–204).

## 2. Bend implementation map

Entire 115 surface is `proof_tokens.bend:96-118` plus cert matcher.

| Requirement | Bend disposition | Notes |
|---|---|---|
| §1 applicability (cert hash + BRC-42 signing key) | **Untestable/absent:** claim record has no signature, derivation, assetId, purposeId fields (`:103-118`); `identity_det_claim_valid :109` (verified) = 5×`hash32` + sender==input hash | |
| §2 deterministic BRC-42 keys | **Absent** (search-verified: no derivation call in proof/identity token modules) | Spec's headline MUST |
| §3 SIGHASH_SINGLE‖ANYONECANPAY | **Absent** (no sighash handling anywhere in modules) | Second headline MUST |
| §4 signaling/profiles | **Absent:** no `0115` metadata, no profile type | |
| §5 six-stage ordered flow | **Absent as flow:** only step-4-piece exists — `verify_identity_det_claim_certs :208` (verified) does real dual BRC-52 sig + `SHA256(preimage)` vs claimed hashes | Steps 1–3,5,6 none; no sequencing code |
| `identity_binding` field | Opaque 32B, never recomputed (`:103,113`) | |

Ledger confirms scope verbatim (`proof-tokens.md:19-20`): 32B checks +
sender/input hash match only.

## 3. Correctness argument

Dual-cert matching is real crypto: `SHA256(cert preimage)` must equal
claimed sender/recipient hashes and both cert signatures verify —
sound for that sub-claim. Everything that makes 115 *115* — derivation
determinism (§2), sighash discipline (§3), signaling precedence (§4),
ordered six-stage rejection (§5) — has no representation, so conforming
vs non-conforming transfers are indistinguishable to this module.
Inherited tension: 115 requires withdrawn BRC-92 (line 10) while Bend
explicitly excludes 92 and implements no 92 encoding anywhere.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Opaque claim record + hash-shape gates | No derivation/sighash/signaling/profile types exist |
| Vectors | `pt-id-det-certs-{valid,mismatch}` (independent Node oracle): dual-cert match + hash-mismatch negative | Neither exercises derivation, sighash, commitment, SPV, compliance |
| General proof | 2 closed checks (`LAWS.bend:10582-10586`): all-equal sample passes, mismatch fails | Single-input pins |
| Kernel | `kernel_refs:0`, `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause ("checks record invariants and dual BRC-52
certificate matching") was written down to code — accurate, `delivered-bounded`
honest only under that narrowing. It does not claim §§1–6. Assumption
(wallet discovery/storage host) understates missing derivation/sighash duties.

## 5. Gaps, divergences, and adapter-delegated parts

1. **§§2–4 entirely absent** (main finding): derivation, sighash, signaling.
2. **§5 ordered flow absent:** step-4 fragment only, no sequencing/reject semantics.
3. **92 dependency contradiction** (§3).
4. Host: key custody/master entropy + BRC-42 inputs, SPV packaging,
   selective-revelation encryption, cert discovery/storage, metadata signaling.

## 6. Verdict

**GAP against §§1–5 normative text; weakest of the 106–115 group.**
What exists is shape invariants + dual-cert matching (a subset of §5
step 4). `delivered-bounded` is accurate only because the clause was
scoped to the code rather than the spec's MUSTs. Do not cite as
deterministic-verification conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- If 115 is required: add derivation-match + sighash checks and six-stage sequencer; resolve BRC-92 dependency (successor encoding).
- Otherwise reclassify clause to shape-only explicitly in ledger.
