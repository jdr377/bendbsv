import Base
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../protocols/common.bend as Common

# ==============================================================================
# BRC-122 / BRC-168 auditable inference and time-allocation records
# (bsv-plan-cat-app-compute)
# ==============================================================================

def nonempty_bytes(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}: False{}
    case _: Common.bytes_ok(xs)

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

type ComputeJob is Data:
  ComputeJob{
    job_id: +List<U32>,
    model_hash: +List<U32>,
    input_commitment: +List<U32>,
    output_commitment: +List<U32>
  }

type TimeAllocation is Data:
  TimeAllocation{
    job_id: +List<U32>,
    allocated_ms: U64.U64,
    started_at: U64.U64,
    finished_at: U64.U64
  }

type ExecutionEvidence is Data:
  ExecutionEvidence{
    job_id: +List<U32>,
    result_hash: +List<U32>,
    provider_signature: +List<U32>,
    elapsed_ms: U64.U64
  }

type AuditRecord is Data:
  AuditRecord{
    job: ComputeJob,
    allocation: TimeAllocation,
    evidence: ExecutionEvidence
  }

# --------------------------------------------------------------------------
# Explicit dependency outcomes
# --------------------------------------------------------------------------

type InferenceOutcome is Data:
  InferenceUnavailable{why: String}
  InferenceValid{}
  InferenceInvalid{why: String}

def inference_name(o: InferenceOutcome) -> String:
  match o:
    case InferenceUnavailable{_}:
      "InferenceUnavailable"
    case InferenceValid{}:
      "InferenceValid"
    case InferenceInvalid{_}:
      "InferenceInvalid"

def inference_run() -> InferenceOutcome:
  InferenceUnavailable{"inference engine not wired"}

type TimeProofOutcome is Data:
  TimeProofUnavailable{why: String}
  TimeProofValid{}
  TimeProofInvalid{why: String}

def time_proof_name(o: TimeProofOutcome) -> String:
  match o:
    case TimeProofUnavailable{_}:
      "TimeProofUnavailable"
    case TimeProofValid{}:
      "TimeProofValid"
    case TimeProofInvalid{_}:
      "TimeProofInvalid"

def time_proof() -> TimeProofOutcome:
  TimeProofUnavailable{"time proof backend not wired"}

# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

def compute_job_valid(+j: ComputeJob) -> Bool:
  match j:
    case ComputeJob{job_id, model_hash, input_commitment, output_commitment}:
      +a = nonempty_bytes(job_id)
      +b = Common.hash32_ok(model_hash)
      +c = Common.hash32_ok(input_commitment)
      +d = Common.hash32_ok(output_commitment)
      (a && b && c && d)

def time_allocation_valid(+t: TimeAllocation) -> Bool:
  match t:
    case TimeAllocation{job_id, allocated_ms, started_at, finished_at}:
      +a = nonempty_bytes(job_id)
      +b = Bool.not(U64.is_zero(allocated_ms))
      +c = Common.u64_lt(started_at, finished_at)
      (a && b && c)

def execution_evidence_valid(+e: ExecutionEvidence) -> Bool:
  match e:
    case ExecutionEvidence{job_id, result_hash, provider_signature, elapsed_ms}:
      +a = nonempty_bytes(job_id)
      +b = Common.hash32_ok(result_hash)
      +c = nonempty_bytes(provider_signature)
      +d = Bool.not(U64.is_zero(elapsed_ms))
      (a && b && c && d)

def elapsed_matches(delta: Result<&2, &2, U64.AmountError, U64.U64>, elapsed: U64.U64) -> Bool:
  match delta:
    case Fail{_}: False{}
    case Done{duration}: Common.u64_eq(duration, elapsed)

def receipt_fields_match(job: ComputeJob, allocation: TimeAllocation, evidence: ExecutionEvidence) -> Bool:
  match job allocation evidence:
    case ComputeJob{+id, _, _, output} TimeAllocation{allocation_id, budget, start, finish} ExecutionEvidence{evidence_id, result, _, +elapsed}:
      +same_job = Common.bytes_eq(id, allocation_id) && Common.bytes_eq(id, evidence_id)
      +time_ok = elapsed_matches(U64.sub(finish, start), elapsed) && Common.u64_le(elapsed, budget)
      same_job && Common.bytes_eq(output, result) && time_ok

def audit_record_valid(a: AuditRecord) -> Bool:
  match a:
    case AuditRecord{+job, +allocation, +evidence}:
      compute_job_valid(job) && time_allocation_valid(allocation) && execution_evidence_valid(evidence) && receipt_fields_match(job, allocation, evidence)

# Local receipt v1. BRC-122 section 4 does not define this signature.
# Hash the variable-width job ID so that every field after the domain is fixed width.
def receipt_digest(job: ComputeJob, allocation: TimeAllocation, elapsed: U64.U64) -> +List<U32>:
  match job allocation:
    case ComputeJob{id, model, input, output} TimeAllocation{_, budget, start, finish}:
      # ASCII "bend-bsv/compute-receipt/v1" followed by NUL.
      domain : +List<U32> = [98, 101, 110, 100, 45, 98, 115, 118, 47, 99, 111, 109, 112, 117, 116, 101, 45, 114, 101, 99, 101, 105, 112, 116, 47, 118, 49, 0]
      Hash.sha256(List.concat(&2, U32, [domain, Hash.sha256(id), model, input, output, U64.to_le_bytes(budget), U64.to_le_bytes(start), U64.to_le_bytes(finish), U64.to_le_bytes(elapsed)]))

def verify_compute_receipt.bound(valid: Bool, record: AuditRecord, provider: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match valid:
    case False{}: Fail{Common.Invalid{"inconsistent receipt fields or invalid provider key bytes"}}
    case True{}:
      match record:
        case AuditRecord{job, allocation, ExecutionEvidence{_, _, sig, elapsed}}:
          digest = receipt_digest(job, allocation, elapsed)
          Common.verify_der_ecdsa(digest, sig, provider, False{})

# Provider identity is selected by the caller from trusted configuration.
def verify_compute_receipt(+record: AuditRecord, +provider: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  verify_compute_receipt.bound(audit_record_valid(record) && Common.bytes_ok(provider), record, provider)

# --------------------------------------------------------------------------
# Samples
# --------------------------------------------------------------------------

def sample_hash32() -> +List<U32>:
  repeat_byte(32n, 3)

def sample_compute_job_valid() -> ComputeJob:
  ComputeJob{sample_hash32(), sample_hash32(), sample_hash32(), sample_hash32()}

def sample_compute_job_invalid() -> ComputeJob:
  ComputeJob{Nil{}, sample_hash32(), sample_hash32(), sample_hash32()}

def sample_time_allocation_valid() -> TimeAllocation:
  TimeAllocation{sample_hash32(), U64.U64{100, 0}, U64.U64{1, 0}, U64.U64{51, 0}}

def sample_time_allocation_invalid() -> TimeAllocation:
  TimeAllocation{sample_hash32(), U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{2, 0}}

def sample_execution_evidence_valid() -> ExecutionEvidence:
  ExecutionEvidence{sample_hash32(), sample_hash32(), sample_hash32(), U64.U64{50, 0}}

def sample_execution_evidence_invalid() -> ExecutionEvidence:
  ExecutionEvidence{sample_hash32(), sample_hash32(), Nil{}, U64.U64{50, 0}}

def sample_audit_record_valid() -> AuditRecord:
  AuditRecord{sample_compute_job_valid(), sample_time_allocation_valid(), sample_execution_evidence_valid()}

def sample_audit_record_invalid() -> AuditRecord:
  AuditRecord{sample_compute_job_invalid(), sample_time_allocation_valid(), sample_execution_evidence_valid()}
def sample_audit_record_mismatched_job() -> AuditRecord:
  AuditRecord{sample_compute_job_valid(), sample_time_allocation_valid(), ExecutionEvidence{repeat_byte(32n, 9), sample_hash32(), sample_hash32(), U64.U64{50, 0}}}
