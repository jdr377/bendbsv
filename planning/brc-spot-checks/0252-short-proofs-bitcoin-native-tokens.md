# BRC-252: Short Proofs for Bitcoin Native Tokens — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0252.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3f753e10f75a85b2d243553fecc4b197e600af08f3024fd43e5bcbe8e97b5c53`.
  SP1 key unpinned ⇒ "no proof skips a walk", 90.)
- **Normative dependencies read:** BRC-255 walk (fallback evidence),
  BRC-257 proving service (consumer/producer — doc 0257).
- **Bend modules reviewed:** framing in `native_assets.bend`
  (`step_claim_check :1600` — verified), commitment-only verify in
  `native_assets_validate.bend` (per research `:46-52,1789-1866`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL fail-closed framing only: commitment binding checked, walk-skip always refused — matching spec's own unpinned-key rule**).

## 1. What the BRC requires

§1 txs served by txid accepted only if hash to it (32); still validated
255§7 (34). §2 frontier omission sender MAY omit behind delivery record;
wrong guess costs fetch (42–46). §3 SHOULD spend least-history inputs (52).
§4 Claim wire txid32‖count u16LE‖asset* asset id20‖flags u8‖[max u64LE]‖
[size u64LE] flags 1item2auth4max8size ascending id (60–68). Step program
batch commits vk digest + claims unspent members parent only same digest
(70); checks neither scripts nor deploys (72). Accept step requires ALL:
(1) proof verifies pinned vk pv begins digest (76); (2) committed claim
txid=P names A (77); (3) recipient holds P checks script/sats (78);
(4) P mined/SPV or spender accepted (79); (5) recipient holds deploy reading
asset (80). Delivery steps map (84); walk limit SHOULD ≥1000 sender MUST
attach within limit (86); type bnt-step-1 SP1 Groth16 BN254 u16LE len‖pv‖
proof key unpinned⇒no skip (90); MUST ignore unregistered/rejected walk
instead (92).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Claim grammar | Codec framing (`native_assets:36-41`); `step_claim_check :1600` (verified) ascending/flags exactly as §4 (`LAWS:6625-6638` claim lanes) | Grammar exact |
| Envelope framing | `step_envelope_check`, `proof_package_check` v1/32B subject (`:1642-1728` per research); errors BadStepClaim/BadStepEnvelope (`:85-86`) | Shape only |
| Commitment binding | Validator: type string (`:1853-1855`), vk nonzero32 (`:1850`), pv split vk[:32]==pinned (`:1824-1826`), txid match (`:1809`), asset membership (skip=False `:1789-1794`) → VerifiedStepCommitment{can_skip_walk} (`:158-166`) | **Commitment only by design** (`:46-52`) |
| Groth16/SP1 verification | **Absent:** capability `bnt-step-1-commitment-only`, `step_groth16_walk_skip_supported:False` (`:110-117`); `request_step_proof_walk_skip` always Fail StepProofVerifierUnavailable (`:1857-1866`) | Correct fail-closed until key pins |
| Acceptance (1)–(5) incl SPV/deploy/script-sats | (1) partially (vk prefix only), (2) partial txid, (3)–(5) **absent** (walk fallback instead) | Step acceptance unimplementable pre-pin |
| §§1–3 serving/frontier/least-history/limit | Absent host/prover duties (ledger G1 `:189-190`) | Service-side missing (see 0257) |
| Ignored-proof⇒walk (92) | Walk path exists (255 validator) | Fallback honest |

## 3. Correctness argument

Fail-closed logic is exactly spec-compliant for unpinned-key state:
commitment checks (type/vk-prefix/txid/ascending/membership) verified,
skip refused unconditionally with typed unavailable — no false accepts
possible. Positive proof verification (Groth16 soundness, pv semantics
beyond prefix, program statement coverage) has no code; acceptance
conditions (3)–(5) unchecked because skip never granted.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed claim/envelope/commitment records | No proof-system types |
| Vectors | Codec claim-ok lane §4 oracle + compiled commitment lanes valid⇒skip=false, skip-request⇒Unavailable, rejects type/zero-vk/mismatch/txid/missing/unsorted (test vk=SHA256(string) unpinned) | Recorded, not re-run here |
| General proof | Closed claim/envelope laws (`LAWS.bend:6625-6638`) + quantified fail-closed family: unsupported-type, walk-skip-fails, zero-vk (`:15117-15152`) | Negative ∀ pockets |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `252/…` ("envelope shape; subject/beef framing v=1;
claim ascending unknown rejected; issuer-null distinct", `delivered-bounded`;
assumption SP1 port never verified) — beef/bump/issuer-null wording looser
than §4 wire/code; rewrite clause to claim/commitment scope.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Verification absent** (main bound, §2): Groth16/SP1 + pinned program/vk (spec-unfrozen 90); acceptance (3)–(5); §§1–3 serving/frontier/coin-choice/limit/prover (257).
2. Host: prover service, wallet walk fallback (255 validator), chain/SPV for (4).
3. Clause wording fix (§4).

## 6. Verdict

**PARTIAL — fail-closed framing only (delivered-bounded).** Commitment
binding checked and walk-skip correctly always refused, matching spec's
own "until pinned" rule; no BRC-252 step proof can currently be accepted.
Cite commitment lanes + quantified refusals only.

## 7. Suggested follow-ups (separate tasks, not done here)

- When VK pins: implement SP1 verify + acceptance composition (shared with 0257).
- Rewrite clause 252 to claim/commitment scope.
