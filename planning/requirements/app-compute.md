# App compute contracts (Batch XIV)

## Historical Batch XIV coverage

| Pinned clause | Behavior at the Batch XIV gate | Open at that gate |
|---|---|---|
| BRC-122 §§2–4, Transaction Format, EPOCH_OPEN Payload Schema and AuditRecord Schema | compute_job_valid checks nonempty job ID and 32-element model, input and output commitments. execution_evidence_valid checks ID, result-hash shape, signature presence and positive elapsed time. Laws compute_job_ok/reject and execution_evidence_ok/reject. | These are local record shape checks. Required transaction/schema fields, exact bindings, byte-domain validation and authenticated execution remain unverified. |
| BRC-168 §§1–2, Terminology and The Week and the Budget | time_allocation_valid checks nonempty job ID, positive duration and increasing times. Laws time_allocation_ok/reject. | The weekly budget, accounting and proof requirements remain unverified. Supplied timestamps do not establish elapsed time. |
| BRC-122 §4 and BRC-168 time-allocation context | audit_record_valid conjoins component checks. Laws audit_record_ok/reject. | The three job IDs are not compared. Inference and time proof ports remain unavailable. |

BRC revision: 99ee33ea5980313a5c2b01a02a1e42569d981fd6.
The names above refer to closed fixture laws added by Batch XIV. The
[combined gate record](../evidence/batch-xiv-gate-combined-2026-11-23.md)
covers those cases. This ledger records the implemented checks and remaining
obligations. It does not grant conformance credit for unchecked behavior.

## Reopened Batch XIV obligations (base a712f26)

| Acceptance item | Pinned clause | Bend entry point | Expected test | Status |
|---|---|---|---|---|
| Reconcile record fields with pinned schemas | BRC-122 SS2-4 (AuditRecord fields) | AppCompute.compute_job_valid, execution_evidence_valid | compute-job-ok/reject, execution-evidence-ok/reject | retained |
| Bind job, allocation, evidence to same job | BRC-122 SS4 and BRC-168 SS1-2 | AppCompute.audit_record_valid | audit-record-ok / audit-record-mismatched-job | implemented below |
| Test well-formed mismatched job ID | BRC-122 SS4 | AppCompute.audit_record_valid | audit-record-mismatched-job | implemented below |
| Record time-budget and execution claims | BRC-168 SS1-2 | AppCompute.audit_record_valid (elapsed <= allocated) | audit-record-ok / audit-record-mismatched-job | implemented below |

Local policy: all three job IDs must be byte-equal and execution elapsed time must not exceed allocated time. Adapter assumption: inference and time proof remain unavailable ports.

## Receipt consistency for bsv-plan-proto-state-docs-compute-real

Pinned BRC-122 §4 defines the inference output hash and an optional latency
in milliseconds. The local job, allocation and evidence types require a
positive elapsed duration. Local policy requires matching byte-valued job
identifiers, the committed output hash, and an exact checked U64 difference
between the supplied finish and start times, within the allocated budget.
A 50 ms receipt from 1 to 51 passes. A different valid hash, a finish of 2,
reversed timestamps, an over-budget duration, or a non-byte identifier or
signature fails. Subtraction across the low-word boundary must work.
The signature verifier accepts an expected provider public key from the
caller. The local receipt profile applies SHA-256 to this byte sequence,
then verifies a DER secp256k1 ECDSA signature over the digest.

```text
ASCII("bend-bsv/compute-receipt/v1") || 00 || SHA256(job_id) ||
model_hash || input_commitment || output_commitment ||
LE64(allocated_ms) || LE64(started_at) || LE64(finished_at) || LE64(elapsed_ms)
```

The job IDs and result commitment must agree before signature verification.
All three commitment fields are 32 bytes. Invalid fields produce a typed
error. A well-formed signature over different bytes returns false.
BRC-122 §4 specifies an audit record committed in an epoch Merkle tree.
The signature format above is local policy. Model execution, independent
clock evidence, epoch inclusion and the BRC-168 weekly commitment remain open.

The retained compute runner passed 17 cases in the 40-case catalog batch.
The positive cross-word elapsed-time control failed when its expectation
was reversed. The compiled receipt suite passed 13 cases, including the
digest and signature generated with Node's OpenSSL backend, substitution
of a different provider key, and mutations of signed fields. Reversing the
accepted receipt expectation failed only that case. Both stages exited 0.
`bend --check-only` passed on the module and runner. The
`bsv_plan_cat_app_compute_` proof preflight passed groups 104 and 105 in
1.8 and 2.6 seconds. No law statements or proofs changed.

The bead closure rechecked all 13 compiled receipt cases and all 17 retained compute cases. The receipt signature authenticates the provider's stated result and timing under the local profile. Epoch anchoring and independent clock evidence remain open.
