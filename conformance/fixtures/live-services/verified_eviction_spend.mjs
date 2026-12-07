import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

export function evictionSpendCases(bend, { list, items, u64 }) {
  const rows = new Map(readFileSync(new URL('../spv-package/fixtures.jsonl', import.meta.url), 'utf8')
    .trim().split(/\r?\n/).map(line => {
      const row = JSON.parse(line)
      return [row.id, row]
    }))
  const data = name => Buffer.from(rows.get(name).bytes, 'hex')
  const row = rows.get('spv-multi-hop-beef-v2')
  const beef = data(row.id)
  const display = raw => Buffer.from(raw).reverse()
  const subject = display(Buffer.from(row.expected.txid, 'hex'))
  const funding = display(beef.subarray(12, 44))
  // The oracle's 248-byte last transaction consumes vouts 0 and 1 of middle.
  const middle = display(beef.subarray(-243, -211))
  const header = Buffer.from(row.view.headers_hex[0], 'hex')
  const trust = Buffer.from(row.view.anchor.id, 'hex')
  const genesis = list(Buffer.alloc(32, 3))
  const chain = { $: 'Chain', network: 'fixture-net', genesis_hash: genesis }
  const forge = data('spv-script-first-input-invalid')
  const hex = bytes => Buffer.from(items(bytes)).toString('hex')
  function run({ txid = middle, index = 0, spender = subject, proof = beef, anchor = trust, service = 'ls_ship',
    network = chain.network, genesisHash = genesis, evidence = { $: 'EvidenceSpent', txid: list(spender), beef: list(proof) } } = {}) {
    const target = {
      $: 'EvictionTarget', service, outpoint: { $: 'Outpoint', network, genesis_hash: genesisHash, txid: list(txid), output_index: index },
      advertisement: { $: 'AdvertisementEvidence', txid: list(txid), output_index: index, beef: list([1]) }, advertisement_digest: list(Buffer.alloc(32, 2)), evidence, restores: { $: 'None' },
    }
    const result = bend.verify_eviction_spend(chain, target, chainView(header, anchor, Number(row.view.base_height), { list, u64 }), packagePolicy(u64))
    if (result.$ === 'Fail') {
      const names = []
      for (let error = result.error; error; error = error.error) names.push(error.$)
      return names.join('/')
    }
    return [hex(result.value.spent.txid), result.value.spent.output_index, hex(result.value.spending_txid)]
  }
  const exact = [middle.toString('hex'), 0, subject.toString('hex')]
  return [
    ['eviction-spend-v2', run(), exact],
    ['eviction-spend-v1', run({ proof: data('spv-multi-hop-beef-v1') }), exact],
    ['eviction-spend-atomic-v1', run({ proof: data('spv-multi-hop-atomic-v1') }), exact],
    ['eviction-spend-atomic-v2', run({ proof: data('spv-multi-hop-atomic-v2') }), exact],
    ['eviction-spend-second-input', run({ index: 1, service: 'ls_slap' }), [exact[0], 1, exact[2]]],
    ['eviction-spend-intermediate', run({ txid: funding, spender: middle }), [funding.toString('hex'), 0, middle.toString('hex')]],
    ['eviction-spend-wrong-index', run({ index: 2 }), 'EvictionTargetNotSpent'],
    ['eviction-spend-transitive-only', run({ txid: funding }), 'EvictionTargetNotSpent'],
    ['eviction-spend-unavailable-spender', run({ spender: Buffer.alloc(32, 5) }), 'EvictionSpendingTransactionMissing'],
    ['eviction-spend-wrong-network', run({ network: 'different-net' }), 'EvictionSpendChainMismatch'],
    ['eviction-spend-wrong-genesis', run({ genesisHash: list(Buffer.alloc(32, 4)) }), 'EvictionSpendChainMismatch'],
    ['eviction-spend-wrong-service', run({ service: 'ls_other' }), 'InvalidEvictionSpendTarget'],
    ['eviction-spend-nonbyte-target', run({ txid: [256, ...middle.subarray(1)] }), 'InvalidEvictionSpendTarget'],
    ['eviction-spend-nonbyte-spender', run({ spender: [256, ...subject.subarray(1)] }), 'InvalidEvictionSpendTxid'],
    ['eviction-spend-no-proof', run({ evidence: { $: 'EvidenceOperatorPolicy', policy: 'local', detail_digest: list(Buffer.alloc(32)) } }), 'MissingEvictionSpentEvidence'],
    ['eviction-spend-wrong-anchor', run({ anchor: null }), 'EvictionSpendPackageFailed/LookupPackageFailed/UntrustedAnchor'],
    ['eviction-spend-invalid-signature', run({ proof: forge, spender: display(forge.subarray(4, 36)) }), 'EvictionSpendPackageFailed/LookupPackageFailed/ScriptInvalid'],
    ['eviction-spend-trailing-data', run({ proof: [...beef, 0] }), 'EvictionSpendPackageFailed/LookupPackageFailed/WireFailure/Trailing'],
  ]
}
