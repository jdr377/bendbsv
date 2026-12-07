import { createHash } from 'node:crypto'

function scriptDestination(bytes) {
  return 'script:' + createHash('sha256').update(bytes).digest('hex')
}

// The first four expectations are verbatim from pinned BRC-181 Vector C.
// SHA-256 expectations for the extensions come from Node, independently of Bend.
export function outputFactCases(bend, { list, items, u64 }) {
  const p2pkh = Buffer.from('76a914' + '11'.repeat(20) + '88ac', 'hex')
  const multisig = Buffer.from('52210300ff210300ee52ae', 'hex')
  const short = '52210300aa88ac'
  const data = Buffer.from('6a04deadbeef', 'hex')
  const falseReturn = Buffer.concat([Buffer.of(0), data])
  const p2pkhDest = 'p2pkh:1111111111111111111111111111111111111111'
  const multisigDest = 'script:76649d1560a19192282962c83a535b543b544dcf4da3d7ef89d428083435479f'
  const shortDest = 'script:a0d411a4e1302e346978e9d905c9819548530cdba29850942e827aab8538303b'
  const nonminimal = Buffer.concat([p2pkh.subarray(0, 2), Buffer.of(76), p2pkh.subarray(2)])
  const wrongOpcode = Buffer.concat([p2pkh.subarray(0, 24), Buffer.of(0xad)])
  const extraOpcode = Buffer.concat([p2pkh, Buffer.of(0x51)])
  const large = Buffer.from(Array.from({ length: 16000 }, (_, i) => (i * 13 + 81) & 255))
  const largeDest = scriptDestination(large)
  const maxAmount = { $: 'U64', lo: 0xffffffff, hi: 0xffffffff }
  function output(source, amount) {
    const script = typeof source === 'string'
      ? { $: 'PolicyEncodedScript', text: source }
      : { $: 'PolicyRawScript', bytes: list(source) }
    const satoshis = typeof amount === 'number' ? u64(amount) : amount
    return { $: 'PolicyOutput', script, satoshis }
  }
  function facts(...outputs) {
    const result = bend.parse_policy_outputs(list(outputs))
    if (result.$ === 'Fail') return result.error.$
    if (result.$ !== 'Done' || result.value.$ !== 'PolicyOutputFacts') throw Error('unexpected spend facts result')
    const { payout, destinations } = result.value
    return [payout.lo, payout.hi, items(destinations)]
  }
  function one(source, amount = 1) {
    return facts(output(source, amount))
  }
  const zeroData = output(data, 0)
  const atLimit = Array(1023).fill(zeroData)
  return [
    ['outputs-vector-c-p2pkh', one(p2pkh.toString('hex')), [1, 0, [p2pkhDest]]],
    ['outputs-vector-c-multisig', one(multisig.toString('hex')), [1, 0, [multisigDest]]],
    ['outputs-vector-c-wrong-length', one(short), [1, 0, [shortDest]]],
    ['outputs-vector-c-data', one(data.toString('hex'), 0), [0, 0, []]],
    ['outputs-p2pkh-raw', one(p2pkh), [1, 0, [p2pkhDest]]],
    ['outputs-p2pkh-array', one([...p2pkh]), [1, 0, [p2pkhDest]]],
    ['outputs-p2pkh-uppercase', one(p2pkh.toString('hex').toUpperCase()), [1, 0, [p2pkhDest]]],
    ['outputs-p2pkh-base64', one(p2pkh.toString('base64')), [1, 0, [p2pkhDest]]],
    ['outputs-hex-first', one('4141'), [1, 0, [scriptDestination(Buffer.of(0x41, 0x41))]]],
    ['outputs-nonminimal-push', one(nonminimal), [1, 0, [scriptDestination(nonminimal)]]],
    ['outputs-wrong-opcode', one(wrongOpcode), [1, 0, [scriptDestination(wrongOpcode)]]],
    ['outputs-trailing-opcode', one(extraOpcode), [1, 0, [scriptDestination(extraOpcode)]]],
    ['outputs-empty-script', one(''), [1, 0, [scriptDestination(Buffer.alloc(0))]]],
    ['outputs-nonzero-bare-return', one(data, 1), 'ValueOnDataOutput'],
    ['outputs-nonzero-false-return', one(falseReturn, 2 ** 32), 'ValueOnDataOutput'],
    ['outputs-false-return-base64', one(falseReturn.toString('base64'), 0), [0, 0, []]],
    ['outputs-invalid-byte-after-return', one([106, 256], 0), 'MalformedPolicyScript'],
    ['outputs-invalid-text', one('76a!'), 'MalformedPolicyScript'],
    ['outputs-invalid-base64-padbits', one('Zh=='), 'MalformedPolicyScript'],
    ['outputs-total-carry-and-order', facts(output(multisig, 0xffffffff), zeroData, output(p2pkh, 1), output(multisig, 2)),
      [2, 1, [multisigDest, p2pkhDest, multisigDest]]],
    ['outputs-total-max-u64', one(p2pkh, maxAmount), [0xffffffff, 0xffffffff, [p2pkhDest]]],
    ['outputs-total-overflow', facts(output(p2pkh, maxAmount), output(multisig, 1)), 'PolicyPayoutOverflow'],
    ['outputs-none', facts(), [0, 0, []]],
    ['outputs-count-limit', facts(...atLimit, output(p2pkh, 1)), [1, 0, [p2pkhDest]]],
    ['outputs-count-precedes-decode', facts(output('!', 1), ...atLimit, zeroData), 'TooManyPolicyOutputs'],
    ['outputs-large-raw', one(large), [1, 0, [largeDest]]],
    ['outputs-large-hex', one(large.toString('hex')), [1, 0, [largeDest]]],
    ['outputs-large-base64', one(large.toString('base64')), [1, 0, [largeDest]]],
  ]
}
