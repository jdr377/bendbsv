import { createHash } from 'node:crypto'

// BRC-12 raw transaction reserialization through the original
// TxBytes.serialize and TxBytes.txid entry points. The oracle is an
// independent Buffer encoder in this file plus Node's SHA-256; it does not
// call Bend. Wire layout: version(4 LE) | varint(n_in) | inputs |
// varint(n_out) | outputs | locktime(4 LE).

const hex = bytes => Buffer.from(bytes).toString('hex')
const sha = bytes => createHash('sha256').update(bytes).digest()
const txidOf = wire => hex(sha(sha(wire)))
const pattern = (size, seed) => Buffer.from(Array.from({ length: size }, (_, i) => (i * 141 + seed) & 255))

function u32le(n) {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(n >>> 0)
  return b
}

function varint(n) {
  if (n < 0xfd) return Buffer.of(n)
  if (n <= 0xffff) return Buffer.concat([Buffer.of(0xfd), Buffer.from([n & 255, n >>> 8])])
  return Buffer.concat([Buffer.of(0xfe), u32le(n)])
}

// Independent encoder for { version, inputs: [{ txid, vout, script, sequence }],
// outputs: [{ satoshis (8 bytes), script }], locktime }.
function encode(tx) {
  const parts = [u32le(tx.version), varint(tx.inputs.length)]
  for (const input of tx.inputs) {
    parts.push(input.txid, u32le(input.vout), varint(input.script.length), input.script, u32le(input.sequence))
  }
  parts.push(varint(tx.outputs.length))
  for (const output of tx.outputs) parts.push(output.satoshis, varint(output.script.length), output.script)
  parts.push(u32le(tx.locktime))
  return Buffer.concat(parts)
}

function satoshis(n) {
  const b = Buffer.alloc(8)
  b.writeBigUInt64LE(BigInt(n))
  return b
}

function record(tx, list) {
  const inputs = tx.inputs.map(input => ({
    $: 'TxInBytes',
    prevout: { $: 'Outpoint', txid: list(input.txid), vout: input.vout },
    script_sig: list(input.script),
    sequence: input.sequence,
  }))
  const outputs = tx.outputs.map(output => ({ $: 'TxOutBytes', satoshis: list(output.satoshis), script_pubkey: list(output.script) }))
  return { $: 'TransactionBytes', version: tx.version, inputs: list(inputs), outputs: list(outputs), locktime: tx.locktime }
}

export function largeTransactionCases(bend, { list, items }) {
  const bytes = xs => hex(items(xs))
  const decoded = wire => {
    const result = bend.deserialize_checked(list(wire))
    return result.$ === 'Done' ? result.value : result.error.$
  }
  const reserialize = wire => {
    const tx = decoded(wire)
    return typeof tx === 'string' ? tx : bytes(bend.serialize(tx))
  }
  const decodedTxid = wire => {
    const tx = decoded(wire)
    return typeof tx === 'string' ? tx : bytes(bend.txid(tx))
  }

  // Same 16,064-byte layout as the consumer bridge fixture: one null-prevout
  // input with a two-byte script and one output with a 16,000-byte script.
  const bridge = {
    version: 1,
    inputs: [{ txid: Buffer.alloc(32), vout: 0xffffffff, script: Buffer.of(1, 1), sequence: 0xffffffff }],
    outputs: [{ satoshis: satoshis(256), script: Buffer.alloc(16000, 0x61) }],
    locktime: 0,
  }
  const bridgeWire = encode(bridge)
  if (bridgeWire.length !== 16064) throw Error('unexpected bridge transaction fixture size')

  // CompactSize 0xfe prefix on a 70,000-byte locking script and 0xfd on a
  // 16,385-byte unlocking script, constructed as a record without decoding.
  const wide = {
    version: 2,
    inputs: [{ txid: pattern(32, 3), vout: 7, script: pattern(16385, 11), sequence: 0xfffffffe }],
    outputs: [
      { satoshis: satoshis(2100000000000000), script: pattern(70000, 5) },
      { satoshis: satoshis(0), script: Buffer.alloc(0) },
    ],
    locktime: 0x1d5,
  }
  const wideWire = encode(wide)

  // 4,000 inputs and 6,000 outputs, constructed as a record without decoding.
  const many = {
    version: 1,
    inputs: Array.from({ length: 4000 }, (_, i) => ({ txid: pattern(32, i), vout: i, script: pattern(i % 3, i), sequence: 0xffffffff - i })),
    outputs: Array.from({ length: 6000 }, (_, i) => ({ satoshis: satoshis(i + 1), script: pattern(i % 26, i) })),
    locktime: 500000000,
  }
  const manyWire = encode(many)

  const script = Buffer.from(bridge.outputs[0].script)
  script[15999] ^= 1
  const tampered = { ...bridge, outputs: [{ ...bridge.outputs[0], script }] }
  const tamperedId = bytes(bend.txid(record(tampered, list)))

  // Direct record serialization emits opaque fields as supplied. The checked
  // decoder and transaction validation are separate entry points.
  const malformed = {
    ...bridge,
    inputs: [{ ...bridge.inputs[0], txid: pattern(16000, 1) }],
    outputs: [{ ...bridge.outputs[0], satoshis: pattern(16000, 2) }],
  }

  return [
    ['large-tx-script-16000-reserialize', reserialize(bridgeWire), hex(bridgeWire)],
    ['large-tx-script-16000-txid', decodedTxid(bridgeWire), txidOf(bridgeWire)],
    ['large-tx-wide-record-serialize', bytes(bend.serialize(record(wide, list))), hex(wideWire)],
    ['large-tx-wide-record-txid', bytes(bend.txid(record(wide, list))), txidOf(wideWire)],
    ['large-tx-wide-reserialize', reserialize(wideWire), hex(wideWire)],
    ['large-tx-many-record-serialize', bytes(bend.serialize(record(many, list))), hex(manyWire)],
    ['large-tx-many-record-txid', bytes(bend.txid(record(many, list))), txidOf(manyWire)],
    ['large-tx-many-reserialize', reserialize(manyWire), hex(manyWire)],
    ['large-tx-tampered-record-txid', [tamperedId === txidOf(bridgeWire), tamperedId === txidOf(encode(tampered))], [false, true]],
    ['large-tx-opaque-fields-preserved', bytes(bend.serialize(record(malformed, list))), hex(encode(malformed))],
    ['large-tx-truncated', reserialize(bridgeWire.subarray(0, -1)), 'Truncated'],
    ['large-tx-trailing', reserialize(Buffer.concat([bridgeWire, Buffer.of(0)])), 'Trailing'],
    ['large-tx-nonbyte', reserialize([...bridgeWire.subarray(0, -1), 256]), 'BadByte'],
  ]
}
