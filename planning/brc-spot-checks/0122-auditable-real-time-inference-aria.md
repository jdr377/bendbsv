# BRC-122: Auditable Real-time Inference Architecture (ARIA) — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/apps/0122.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `0445d287d4f25d2db81fe049219b0854f5ac562e057572a01f9d8bd86fb9bff3`)
- **Normative dependencies read:** BRC-168 (blended in same Bend module —
  must not credit its evidence to ARIA).
- **Bend modules reviewed:** `pkgs/protocols/app_compute.bend`
  (`compute_job_valid :103`, `inference_run :79` — verified). Search
  proof: `EPOCH_OPEN|EPOCH_CLOSE|model_hashes|records_merkle_root|
  aria_version|state_hash|41524941` → zero hits in `pkgs/`+`conformance/`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**short fence: §§2–12 unimplemented; only local BRC-168-blended shape profile exists, accurately bounded**).

## 1. What the BRC requires

Pre-commitment: OP_RETURN committing model/state before inference, then
tx sealing batch Merkle root (12–14). §2 format
`OP_FALSE OP_RETURN PUSH4(0x41524941) PUSHDATA(json)` no-whitespace,
verifier inspects all outputs (54–69). §3 EPOCH_OPEN: version `"1.0"`,
type, monotonic `ep_<ms>_<seq>`, `model_hashes` complete `"sha256:<hex>"`,
state_hash no-PII, nonce 32 hex, broadcast before records (92–104).
§4 AuditRecord local-only: epoch/model binding, input/output sha256 of
canonical JSON (PII removed *before* hashing MUST), unique sequence
(108–143). §5 EPOCH_CLOSE: `prev_txid` link, sequence-ordered root,
empty=`sha256:e3b0…b855`, count (163–169). §§6–7 canonical JSON exact
field order, sorted keys, float rules, NaN/Inf reject (173–213).
§8 RFC6962 Merkle `0x00/0x01` domains (220–236). §9 lifecycle,
§10 verification MUST (prev_txid/epoch equality else TAMPERED, root
reconstruction), §11 structured result, §12 optional ZK tiers.
Non-guarantee: input correctness undetectable (399); queue/retry if
BSV unavailable MUST (405).

## 2. Bend implementation map

Only claimant `app_compute.bend` (BRC-122/168 blended) — local checker:

| Spec area | Bend disposition | Notes |
|---|---|---|
| §§2,3,5,9–11 wire/schemas/lifecycle/verify/result | **Absent** (zero-hit search proof) | No OP_RETURN/ARIA script, epoch types, lifecycle |
| §4-ish shape | `ComputeJob{job_id,model_hash,input/output_commitment}` (`:30-36`); `compute_job_valid :103` (verified) = nonempty + 3×hash32 | Single model_hash, no map/epoch/sequence/confidence fields |
| Binding (local) | `AuditRecord{job,allocation,evidence}` (`:54-59`); IDs byte-equal, output==result, elapsed≤budget (`:134-144`) | Real binding, different domain (BRC-168 allocation) |
| §§6–8 canonical hashing/Merkle | **Absent** (only canonical emitter in repo is another protocol's) | No RFC6962 tree |
| Execution | `inference_run :79` (verified) = `InferenceUnavailable`; receipt ECDSA over local digest (`:148-166`, module: "BRC-122 §4 does not define this signature") | Typed refusal correct |
| §12 ZK | Absent (optional — no breach, no claim possible) | |

## 3. Correctness argument

Local binding arithmetic (ID equality, elapsed≤budget) is sound for its
own profile. Against ARIA text there is nothing to argue: no wire,
canonicalization, Merkle, or verification code exists. Type-name
collision (`AuditRecord`) invites misreading — fields share almost
nothing with §4.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Local job/audit types | No ARIA representation |
| Vectors | 17-case local batch + signed-receipt suite (local profile) | None is ARIA §Test-Vectors (422–480); capability cites no fixtures |
| General proof | Closed samples (`LAWS.bend:10797-10860`) | Single-input pins |
| Kernel | `kernel_checked:false`, `fully_conformant:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `122/…` ("jobs/evidence/audit enforce ID binding",
`delivered-bounded`; assumption execution adapter) accurate for local
profile; ledger concedes ARIA fields/bindings unverified
(`app-compute.md:7,65`). `wire_compatible:false` correct.

## 5. Gaps, divergences, and adapter-delegated parts

1. **ARIA unimplemented** (main finding): §§2–12 entirely absent.
2. Mis-credit risks: `AuditRecord` name, BRC-168 TimeAllocation laws, local receipt signature, other-protocol canonical JSON.
3. Host: broadcast/confirmation, block-time trust, close lookup, inference engine, PII removal, storage, queue/retry, ZK.

## 6. Verdict

**Does not conform to BRC-122 as written; bounded local claim accurate.**
Proportionate record is this fence: credit only delivered-bounded local
validation (`app-compute.md:7-9,51-53`); revisit to full doc only if
ARIA tx/canonical/Merkle code lands.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rename local `AuditRecord` or prefix comments to prevent ARIA confusion.
- If ARIA required: scoped implementation (wire → canonical → RFC6962 → verifier) with spec test vectors.
