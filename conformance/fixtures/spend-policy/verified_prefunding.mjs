import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'

function output(amount, script) {
  const value = Buffer.alloc(8)
  value.writeBigUInt64LE(BigInt(amount))
  return Buffer.concat([value, Buffer.of(script.length), script])
}

// paymentFixture independently makes a PoW-anchored coinbase, its BUMP,
// and a spend with a dedicated output and ordinary change. The separate
// mined fixture takes its header and transaction from the Bitcoin genesis
// vector and constructs the BEEF record and singleton Merkle path here.
export function prefundingCases(bend, { list, u64 }) {
  const script = Buffer.from('76a9143b203228cf0f1037bae1bc73905b7b409fbcfafa88ac', 'hex')
  const change = Buffer.of(81)
  const exact = paymentFixture([output(500, change), output(1500, script)])
  const greater = paymentFixture([output(500, change), output(1501, script)])
  const less = paymentFixture([output(500, change), output(1499, script)])
  const badSpend = paymentFixture([output(500, change), output(1500, script)], Buffer.of(0, 105))
  const fixtures = readFileSync(new URL('../wire/fixtures.jsonl', import.meta.url), 'utf8')
  const genesis = fixtures.trim().split('\n').map(JSON.parse).find(row => row.id === 'tsc-root-genesis-full-tx-singleton')
  const proof = Buffer.from(genesis.args[0], 'hex')
  const minedTx = proof.subarray(3, 3 + proof[2])
  const header = proof.subarray(3 + minedTx.length, -1)
  const minedTxid = Buffer.from(genesis.expected.value, 'hex')
  const headerId = Buffer.from('6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000', 'hex')
  const minedScript = minedTx.subarray(minedTx.length - 71, minedTx.length - 4)
  const minedBeef = Buffer.concat([Buffer.of(2, 0, 190, 239, 1, 0, 1, 1, 0, 2),
    minedTxid, Buffer.of(1, 1, 0), minedTx])
  function verify({ vector = exact, bytes = vector.v2, id = vector.id, index = 1,
    lock = script, minimum = 1500, trust = vector.anchor,
    view = chainView(vector.header, trust, 100, { list, u64 }) } = {}) {
    const terms = { $: 'PrefundingTerms', anchor: { $: 'Outpoint', txid: list(id), vout: index },
      locking_script: list(lock), minimum_satoshis: u64(minimum) }
    const result = bend.verify_prefunding_evidence(list(bytes), terms, view, packagePolicy(u64))
    if (result.$ === 'Done') {
      return [result.value.$, result.value.anchor.vout, result.value.satoshis.lo, result.value.satoshis.hi]
    }
    const errors = []
    for (let error = result.error; error; error = error.error) errors.push(error.$)
    return errors.join('/')
  }
  const valid = ['PrefundingEvidence', 1, 1500, 0]
  return [
    ['prefunding-available', bend.spend_policy_port_str(bend.funding_chain_verify_availability()), 'available'],
    ['prefunding-atomic-v2', verify(), valid],
    ['prefunding-atomic-v1', verify({ bytes: exact.v1 }), valid],
    ['prefunding-beef-v2', verify({ bytes: exact.v2.subarray(36) }), valid],
    ['prefunding-beef-v1', verify({ bytes: exact.v1.subarray(36) }), valid],
    ['prefunding-mined-singleton', verify({ bytes: minedBeef, id: minedTxid, index: 0, lock: minedScript,
      minimum: 5000000000, view: chainView(header, headerId, 0, { list, u64 }) }),
    ['PrefundingEvidence', 0, 705032704, 1]],
    ['prefunding-over-minimum', verify({ vector: greater }), ['PrefundingEvidence', 1, 1501, 0]],
    ['prefunding-under-minimum', verify({ vector: less }), 'PrefundingInsufficientValue'],
    ['prefunding-insufficient-by-policy', verify({ minimum: 1501 }), 'PrefundingInsufficientValue'],
    ['prefunding-wrong-atomic-subject', verify({ id: exact.parent }), 'PrefundingWrongSubject'],
    ['prefunding-wrong-plain-subject', verify({ bytes: exact.v2.subarray(36), id: exact.parent }), 'PrefundingWrongSubject'],
    ['prefunding-wrong-vout-script', verify({ index: 0 }), 'PrefundingWrongScript'],
    ['prefunding-missing-vout', verify({ index: 2 }), 'PrefundingMissingOutput'],
    ['prefunding-huge-vout', verify({ index: 0xffffffff }), 'PrefundingMissingOutput'],
    ['prefunding-bad-outpoint-bytes', verify({ id: [256, ...exact.id.subarray(1)] }), 'PrefundingInvalidTerms'],
    ['prefunding-bad-lock-bytes', verify({ lock: [256] }), 'PrefundingInvalidTerms'],
    ['prefunding-empty-lock', verify({ lock: [] }), 'PrefundingInvalidTerms'],
    ['prefunding-untrusted-chain', verify({ trust: null }), 'PrefundingPackageError/UntrustedAnchor'],
    ['prefunding-corrupt-wire', verify({ bytes: [256, ...exact.v2.subarray(37)] }), 'PrefundingPackageError/WireFailure/BadVersion'],
    ['prefunding-invalid-unmined-script', verify({ vector: badSpend }).split('/').slice(0, 2).join('/'), 'PrefundingPackageError/ScriptInvalid'],
  ]
}
