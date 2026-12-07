import { createHash } from 'node:crypto'

const hex = bytes => Buffer.from(bytes).toString('hex')
const hash = (algorithm, bytes) => createHash(algorithm).update(bytes).digest()
const sha = bytes => hash('sha256', bytes)
const pattern = size => Buffer.from(Array.from({ length: size }, (_, i) => (i * 141 + 7) & 255))

export function largeHashCases(bend, { list, items }) {
  const wire = pattern(65536)
  const input = list(wire)
  const checked = result => result.$ === 'Done' ? hex(items(result.value)) : result.error.$
  const beforePaddingBoundary = pattern(65591)
  const crossesPaddingBoundary = pattern(65592)
  const carry = bend.count_bits(list([7]), list([]), 0xfffffff8, 1)
  return [
    ['large-hash-sha256', checked(bend.sha256_checked(input)), hex(sha(wire))],
    ['large-hash-hash256', checked(bend.hash256_checked(input)), hex(sha(sha(wire)))],
    ['large-hash-ripemd160', checked(bend.ripemd160_checked(input)), hex(hash('ripemd160', wire))],
    ['large-hash-last-nonbyte', checked(bend.sha256_checked(list([...wire, 256]))), 'BadByte'],
    ['large-hash-input-ends-at-padding-55', checked(bend.sha256_checked(list(beforePaddingBoundary))), hex(sha(beforePaddingBoundary))],
    ['large-hash-input-ends-at-padding-56', checked(bend.sha256_checked(list(crossesPaddingBoundary))), hex(sha(crossesPaddingBoundary))],
    ['hash-bit-count-low-word-carry', [carry.bits.lo, carry.bits.hi], [0, 2]],
  ]
}

export function largeScriptHashCases(bend, { list, items }) {
  const wire = pattern(32769)
  return [
    ['large-script-sha1', hex(items(bend.op_sha1(list(wire)))), hex(hash('sha1', wire))],
    ['large-script-hash160', hex(items(bend.op_hash160(list(wire)))), hex(hash('ripemd160', sha(wire)))],
  ]
}

export function largeBase64Cases(bend, { list, items }) {
  const wire = pattern(65535)
  const extended = Buffer.concat([wire, Buffer.of(0x21, 0x72)])
  const encoded = wire.toString('base64')
  const decode = value => {
    const result = bend.b64_decode(value)
    return result.$ === 'Done' ? hex(items(result.value)) : result.error.$
  }
  return [
    ['large-base64-full-quantum', bend.b64_encode(list(wire)), encoded],
    ['large-base64-double-pad', bend.b64_encode(list(extended.subarray(0, -1))), extended.subarray(0, -1).toString('base64')],
    ['large-base64-single-pad', bend.b64_encode(list(extended)), extended.toString('base64')],
    ['large-base64-decode', decode(extended.toString('base64')), hex(extended)],
    ['large-base64-invalid-last-quantum', decode(encoded.slice(0, -1) + '$'), 'Invalid'],
    ['large-base64-nonzero-padding-bits', decode(encoded + 'AQJ='), 'Invalid'],
    ['large-base64-interior-padding', decode(encoded + 'AQI=AQID'), 'Invalid'],
  ]
}

export function largeRawCases(bend, { list, items }) {
  // Same raw transaction layout as consumer-artifacts/verify.py. The
  // ABI-facing adapters enforce their own 8 KiB cap before this bridge.
  const prefix = Buffer.from('0100000001' + '00'.repeat(32) + 'ffffffff020101ffffffff01', 'hex')
  const amount = Buffer.from('0001000000000000', 'hex')
  const size = Buffer.from('fd803e', 'hex')
  const wire = Buffer.concat([prefix, amount, size, Buffer.alloc(16000, 0x61), Buffer.alloc(4)])
  if (wire.length !== 16064) throw Error('unexpected raw transaction fixture size')
  const inspect = bytes => hex(items(bend.consumer_eval(list([list(bytes)]))))
  return [
    ['large-raw-txid-and-amount', inspect(wire), '00' + hex(sha(sha(wire))) + hex(amount)],
    ['large-raw-truncated', inspect(wire.subarray(0, -1)), '03'],
    ['large-raw-trailing', inspect([...wire, 0]), '04'],
    ['large-raw-last-nonbyte', inspect([...wire.subarray(0, -1), 256]), '02'],
  ]
}
