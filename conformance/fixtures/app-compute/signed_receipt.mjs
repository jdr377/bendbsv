// OpenSSL via node:crypto.sign('sha256', preimage, secp256k1 fixture key 1).
// The local receipt v1 preimage is specified in planning/requirements/app-compute.md.
const key = Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex')
const signature = Buffer.from('30450220299e567880a5b40f0a6e5019801cfd3af3acaef2feb0b00bcfc1d9dc644b29ca022100ceae8660625f73df1be9ab33dd6ee3906f4956c97748631024d1a68e2fae1b5f', 'hex')
const digest = '70ce59c0b1c0223ed4a12d69c8031bbd21ef5e0447f90f579785ddc2d0fa4200'

export function cases(bend, { list, items, u64 }) {
  const hash = octet => list(Buffer.alloc(32, octet))
  const id = list([7])
  const job = { $: 'ComputeJob', job_id: id, model_hash: hash(1), input_commitment: hash(2), output_commitment: hash(3) }
  const allocation = { $: 'TimeAllocation', job_id: id, allocated_ms: u64(50), started_at: u64(4294967295), finished_at: u64(4294967345) }
  const evidence = { $: 'ExecutionEvidence', job_id: id, result_hash: hash(3), provider_signature: list(signature), elapsed_ms: u64(50) }
  function check(j = job, a = allocation, e = evidence, pk = key) {
    const result = bend.verify_compute_receipt({ $: 'AuditRecord', job: j, allocation: a, evidence: e }, list(pk))
    return result.$ === 'Done' ? result.value : result.error.$
  }
  const differentId = list([8])
  return [
    ['digest', Buffer.from(items(bend.receipt_digest(job, allocation, evidence.elapsed_ms))).toString('hex'), digest],
    ['signed-receipt', check(), true],
    ['different-job', check({...job, job_id: differentId}, {...allocation, job_id: differentId}, {...evidence, job_id: differentId}), false],
    ['different-model', check({...job, model_hash: hash(4)}), false],
    ['different-input', check({...job, input_commitment: hash(4)}), false],
    ['different-output', check({...job, output_commitment: hash(4)}, allocation, {...evidence, result_hash: hash(4)}), false],
    ['different-budget', check(job, {...allocation, allocated_ms: u64(51)}), false],
    ['shifted-interval', check(job, {...allocation, started_at: u64(4294967296), finished_at: u64(4294967346)}), false],
    ['shorter-interval', check(job, {...allocation, finished_at: u64(4294967344)}, {...evidence, elapsed_ms: u64(49)}), false],
    ['wrong-provider', check(job, allocation, evidence, [3, ...key.subarray(1)]), false],
    ['inconsistent-result', check(job, allocation, {...evidence, result_hash: hash(4)}), 'Invalid'],
    ['malformed-signature', check(job, allocation, {...evidence, provider_signature: list([48])}), 'Invalid'],
    ['nonbyte-provider', check(job, allocation, evidence, [258, ...key.subarray(1)]), 'Invalid'],
  ]
}
