import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

export function stepLookupCases(bend, { list, items, u64 }) {
  // Independent SPV wire, Script and PoW evidence from the Python package oracle.
  const rows = readFileSync(new URL('../spv-package/fixtures.jsonl', import.meta.url), 'utf8')
    .trim().split(/\r?\n/).map(JSON.parse)
  const sample = rows.find(row => row.id === 'spv-multi-hop-beef-v2')
  const packageBytes = Buffer.from(sample.bytes, 'hex')
  const header = Buffer.from(sample.view.headers_hex[0], 'hex')
  const anchor = Buffer.from(sample.view.anchor.id, 'hex')
  const txid = Buffer.from(sample.expected.txid, 'hex')
  const id = Buffer.from(txid).reverse()
  const wireFunding = Buffer.from(packageBytes.subarray(12, 44)).reverse()
  const forged = Buffer.from(rows.find(row => row.id === 'spv-script-first-input-invalid').bytes, 'hex')
  const view = key => chainView(header, key, Number(sample.view.base_height), { list, u64 })
  const out = (context, index = 0, bytes = packageBytes) => ({
    $: 'LookupOutput', beef: list(bytes), output_index: index,
    context: context == null ? { $: 'None' } : { $: 'Some', value: list(context) },
  })
  // This is a framed placeholder for a proof. Transaction evidence validates
  // independently, and this suite deliberately makes no proof-validity claim.
  const proofPayload = Buffer.concat([Buffer.of(32, 0), Buffer.alloc(32, 7), Buffer.of(9)])
  const ctx = (name, proof = proofPayload) => Buffer.concat([Buffer.of(name.length), Buffer.from(name), proof])
  const bnt = ctx('bnt-step-1')
  const sat = ctx('1sat-step-1')
  const hex = read => Buffer.from(items(read)).toString('hex')
  function run({ service = 'ls_bnt_step', ids = [id], entries = [out()], answer, selected = anchor } = {}) {
    const req = { $: 'ProofLookupRequest', service, txids: list(ids.map(list)) }
    const result = bend.verify_step_lookup(req, answer ?? { $: 'LookupOutputList', outputs: list(entries) },
      view(selected), packagePolicy(u64))
    if (result.$ === 'Fail') {
      const names = []
      for (let e = result.error; e; e = e.error) names.push(e.$)
      return names.join('/')
    }
    return items(result.value).map(entry => [hex(entry.output.txid), entry.output.output_index,
      entry.step.$, entry.step.type_name ?? null, entry.step.proof ? hex(entry.step.proof) : null])
  }
  const internal = txid.toString('hex')
  const pending = [internal, 0, 'StepPending', null, null]
  const named = name => [internal, 0, 'StepProofBytes', name, proofPayload.toString('hex')]
  const compact = {
    $: 'LookupCompact', count: 2, shared_beef: list(packageBytes),
    outputs: list([wireFunding, id].map((item, index) => ({
      $: 'LookupCompactEntry', txid: list(item), output_index: 0,
      context: index === 0 ? { $: 'None' } : { $: 'Some', value: list(bnt) },
    }))),
  }
  return [
    ['step-lookup-pending', run(), [pending]],
    ['step-lookup-empty-context', run({ entries: [out([])] }), [pending]],
    ['step-lookup-absent', run({ entries: [] }), []],
    ['step-lookup-bnt-proof-bytes', run({ entries: [out(bnt)] }), [named('bnt-step-1')]],
    ['step-lookup-one-sat-proof-bytes', run({ service: 'ls_1sat_step', entries: [out(sat)] }), [named('1sat-step-1')]],
    ['step-lookup-shared-compact-beef', run({ ids: [wireFunding, id], answer: compact }),
      [[Buffer.from(wireFunding).reverse().toString('hex'), 0, 'StepPending', null, null], named('bnt-step-1')]],
    ['step-lookup-wrong-proof-type', run({ entries: [out(sat)] }), 'StepLookupWrongProofType'],
    ['step-lookup-reject-audit-query', run({ service: 'ls_ipt_audit' }), 'StepLookupRequestInvalid/BadService'],
    ['step-lookup-missing-request-txid', run({ ids: [] }), 'StepLookupRequestInvalid/BadTxid'],
    ['step-lookup-nonbyte-request-txid', run({ ids: [[256, ...id.subarray(1)]] }), 'StepLookupRequestInvalid/BadTxid'],
    ['step-lookup-reject-unrequested-result', run({ ids: [wireFunding] }), 'StepLookupUnexpectedTxid'],
    ['step-lookup-reject-duplicate-result', run({ entries: [out(), out(bnt)] }), 'StepLookupDuplicateTxid'],
    ['step-lookup-bad-output-index', run({ entries: [out(bnt, 1)] }), 'StepLookupPackageInvalid/MissingLookupOutput'],
    ['step-lookup-untrusted-anchor', run({ selected: null }), 'StepLookupPackageInvalid/LookupPackageFailed/UntrustedAnchor'],
    ['step-lookup-invalid-spend', run({ entries: [out(bnt, 0, forged)] }), 'StepLookupPackageInvalid/LookupPackageFailed/ScriptInvalid'],
    ['step-lookup-missing-proof-tail', run({ entries: [out(ctx('bnt-step-1', Buffer.of(32, 0, 7)))] }), 'StepLookupContextInvalid/BadProofContext'],
    ['step-lookup-zero-type-length', run({ entries: [out([0, 7])] }), 'StepLookupContextInvalid/BadProofContext'],
    ['step-lookup-nonbyte-context', run({ entries: [out([256, 7])] }), 'StepLookupPackageInvalid/InvalidLookupContext'],
  ]
}
