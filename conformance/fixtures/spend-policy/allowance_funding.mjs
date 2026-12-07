import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'

function output(amount, script) {
  const value = Buffer.alloc(8)
  value.writeBigUInt64LE(BigInt(amount))
  return Buffer.concat([value, Buffer.of(script.length), script])
}

// The published §3.2/§3.3 opcode layouts are constructed independently.
// paymentFixture creates an anchored source and the unmined funding spend.
export function allowanceFundingCases(bend, { list, u64 }) {
  const owner = Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex')
  const agent = Buffer.from('03e9a2463c5ecaaaac49dc3ac382cae02cec513d342ee9a6c18e842c344f7b2bfb', 'hex')
  const lock = Buffer.concat([Buffer.of(99, 33), agent, Buffer.of(172, 103, 33), owner, Buffer.of(172, 104)])
  const revoke = Buffer.concat([Buffer.of(33), owner, Buffer.of(172)])
  const outputs = [output(1200, lock), output(1, revoke), output(1300, lock)]
  const valid = paymentFixture(outputs)
  const changedLock = Buffer.from(lock); changedLock[0] = 100
  const wrongRevocationKey = Buffer.concat([Buffer.of(33), agent, Buffer.of(172)])
  function verify({ tx = valid, v1 = false, raw = v1 ? tx.v1 : tx.v2, listed = [[2, 1300], [0, 1200]],
    revIndex = 1, revId = tx.id, targetId = tx.id, ownerKey = owner, agentKey = agent, anchor = tx.anchor } = {}) {
    const outpoint = (txid, vout) => ({ $: 'Outpoint', txid: list(txid), vout })
    const terms = { $: 'AllowanceFundingTerms', owner_key: list(ownerKey), agent_key: list(agentKey),
      outputs: list(listed.map(([i, n]) => ({ $: 'AllowanceFundingOutput', outpoint: outpoint(targetId, i), satoshis: u64(n) }))),
      revocation: outpoint(revId, revIndex) }
    const result = bend.verify_allowance_funding(list(raw), terms, chainView(tx.header, anchor, 100, { list, u64 }), packagePolicy(u64))
    if (result.$ === 'Done') return [result.value.lo, result.value.hi]
    return [result.error.$, result.error.error?.$].filter(Boolean).join('/')
  }
  return [
    ['allowance-funding-atomic-v2', verify(), [2500, 0]],
    ['allowance-funding-atomic-v1', verify({ v1: true }), [2500, 0]],
    ['allowance-funding-must-be-atomic', verify({ raw: valid.v2.subarray(36) }).split('/')[0], 'AllowanceFundingPackageError'],
    ['allowance-funding-wrong-listed-outpoint', verify({ targetId: valid.parent }), 'AllowanceFundingWrongSubject'],
    ['allowance-funding-wrong-revocation-outpoint', verify({ revId: valid.parent }), 'AllowanceFundingWrongSubject'],
    ['allowance-funding-index-missing', verify({ listed: [[3, 1200]] }), 'AllowanceFundingMissingOutput'],
    ['allowance-funding-duplicate-output', verify({ listed: [[0, 1200], [2, 1300], [0, 1200]] }), 'AllowanceFundingDuplicateOutput'],
    ['allowance-funding-revocation-as-allowance', verify({ listed: [[1, 1]] }), 'AllowanceFundingDuplicateOutput'],
    ['allowance-funding-wrong-lock', verify({ tx: paymentFixture([output(1200, changedLock), ...outputs.slice(1)]) }), 'AllowanceFundingWrongScript'],
    ['allowance-funding-wrong-amount', verify({ listed: [[0, 1201]] }), 'AllowanceFundingWrongAmount'],
    ['allowance-funding-revocation-amount', verify({ tx: paymentFixture([outputs[0], output(2, revoke), outputs[2]]) }), 'AllowanceFundingWrongAmount'],
    ['allowance-funding-agent-cannot-revoke', verify({ tx: paymentFixture([outputs[0], output(1, wrongRevocationKey), outputs[2]]) }), 'AllowanceFundingWrongScript'],
    ['allowance-funding-signer-keys-must-differ', verify({ agentKey: owner }), 'AllowanceFundingInvalidTerms'],
    ['allowance-funding-untrusted-chain', verify({ anchor: null }), 'AllowanceFundingPackageError/UntrustedAnchor'],
  ]
}
