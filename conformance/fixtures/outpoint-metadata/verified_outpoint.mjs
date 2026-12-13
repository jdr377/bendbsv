import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'

const digest = bytes => createHash('sha256').update(createHash('sha256').update(bytes).digest()).digest()

function output(amount, script) {
  const amountLE = Buffer.alloc(8)
  amountLE.writeBigUInt64LE(BigInt(amount))
  return Buffer.concat([amountLE, Buffer.of(script.length), script])
}

function compactSize(value) {
  const n = BigInt(value)
  if (n < 0xfdn) return Buffer.of(Number(n))
  if (n <= 0xffffn) {
    const b = Buffer.alloc(3)
    b[0] = 0xfd
    b.writeUInt16LE(Number(n), 1)
    return b
  }
  if (n <= 0xffffffffn) {
    const b = Buffer.alloc(5)
    b[0] = 0xfe
    b.writeUInt32LE(Number(n), 1)
    return b
  }
  const b = Buffer.alloc(9)
  b[0] = 0xff
  b.writeBigUInt64LE(n, 1)
  return b
}

function encodeBrc36BinaryIndependent({ txid, vout, satoshis, script, tx }) {
  const displayTxid = Buffer.from(txid).reverse()
  const scriptPart = script === null
    ? Buffer.alloc(9, 0xff)
    : Buffer.concat([compactSize(script.length), script])
  return Buffer.concat([
    displayTxid,
    compactSize(vout),
    compactSize(satoshis),
    scriptPart,
    compactSize(tx.length),
    tx,
  ])
}

function u64Big(n) {
  const b = BigInt(n)
  return { $: 'U64', lo: Number(b & 0xffffffffn), hi: Number((b >> 32n) & 0xffffffffn) }
}

function u64ToBigInt(v) {
  return (BigInt(v.hi >>> 0) << 32n) | BigInt(v.lo >>> 0)
}

export function brc36Cases(bend, { list, items, u64 }) {
  const first = Buffer.of(0x51)
  const second = Buffer.of(0x52)
  const outputs = [output(1000, first), output(1000, second), output(0, Buffer.alloc(0))]
  const ordinary = paymentFixture(outputs)
  const badSpend = paymentFixture(outputs, Buffer.of(0, 0x69))
  const rows = readFileSync(new URL('../wire/fixtures.jsonl', import.meta.url), 'utf8').trim().split(/\r?\n/).map(JSON.parse)
  const genesis = rows.find(row => row.id === 'tsc-root-genesis-full-tx-singleton')
  const proof = Buffer.from(genesis.args[0], 'hex')
  const raw = proof.subarray(3, 3 + proof[2])
  const header = proof.subarray(3 + raw.length, -1)
  const id = digest(raw)
  if (header.length !== 80 || id.toString('hex') !== genesis.expected.value ||
      !header.subarray(36, 68).equals(id)) throw Error('invalid pinned genesis fixture')
  const mined = Buffer.concat([Buffer.of(1, 1, 1, 1), id,
    Buffer.of(2, 0, 190, 239, 1, 0, 1, 1, 0, 2), id, Buffer.of(1, 1, 0), raw])
  const genesisScript = raw.subarray(raw.length - 71, raw.length - 4)

  const errTag = (result) => {
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 2).join('/')
  }
  const unwrapVerified = (result) => {
    if (result.$ === 'Fail') return errTag(result)
    const value = result.value
    return [value.$, Buffer.from(items(value.outpoint.txid)).toString('hex'), value.outpoint.vout,
      value.satoshis.lo, value.satoshis.hi, Buffer.from(items(value.locking_script)).toString('hex')]
  }
  const makeRecord = ({ txid = ordinary.id, vout = 1, satoshis = 1000n, script = second, tx = ordinary.v2 } = {}) => ({
    $: 'Brc36Record',
    outpoint: { $: 'Outpoint', txid: list(txid), vout },
    satoshis: u64Big(satoshis),
    locking_script: script === null ? { $: 'None' } : { $: 'Some', value: list(script) },
    tx: list(tx),
  })
  const unpackRecord = (result) => {
    if (result.$ === 'Fail') return errTag(result)
    const r = result.value
    return {
      txid: Buffer.from(items(r.outpoint.txid)).toString('hex'),
      vout: r.outpoint.vout,
      satoshis: u64ToBigInt(r.satoshis).toString(),
      script: r.locking_script.$ === 'None' ? null : Buffer.from(items(r.locking_script.value)).toString('hex'),
      tx: Buffer.from(items(r.tx)).toString('hex'),
    }
  }
  const encodeBin = (spec) => {
    const res = bend.brc36_encode_binary(makeRecord(spec))
    return res.$ === 'Fail' ? errTag(res) : Buffer.from(items(res.value))
  }
  const encodeJson = (spec) => {
    const res = bend.brc36_encode_json(makeRecord(spec))
    return res.$ === 'Fail' ? errTag(res) : res.value
  }
  const decodeBin = (buf) => unpackRecord(bend.brc36_decode_binary(list(buf)))
  const decodeJson = (str) => unpackRecord(bend.brc36_decode_json(str))

  function check({ tx = ordinary, wire = tx.v2, txid = tx.id, vout = 1, satoshis = 1000,
    script = second, anchor = tx.anchor, height = 100 } = {}) {
    const claim = { $: 'OutpointClaim', outpoint: { $: 'Outpoint', txid: list(txid), vout },
      satoshis: u64(satoshis),
      locking_script: script === null ? { $: 'None' } : { $: 'Some', value: list(script) } }
    const result = bend.verify_outpoint_evidence(claim, list(wire),
      chainView(tx.header, anchor, height, { list, u64 }), packagePolicy(u64))
    return unwrapVerified(result)
  }
  const expected = (txid, vout, amount, script) => [
    'VerifiedOutpoint', txid.toString('hex'), vout, amount >>> 0, Math.floor(amount / 2 ** 32), script.toString('hex'),
  ]
  const good = expected(ordinary.id, 1, 1000, second)
  const txidOnly = Buffer.concat([Buffer.of(1, 1, 1, 1), ordinary.id,
    Buffer.of(2, 0, 190, 239, 0, 1, 2), ordinary.id])

  const displayOrd = Buffer.from(ordinary.id).reverse().toString('hex')
  const tinyTx = Buffer.of(0x01, 0x01, 0x01, 0x01)
  const binPresent = encodeBin({})
  const binPresentExpected = encodeBrc36BinaryIndependent({
    txid: ordinary.id, vout: 1, satoshis: 1000n, script: second, tx: ordinary.v2,
  })
  const binAbsent = encodeBin({ script: null })
  const binAbsentExpected = encodeBrc36BinaryIndependent({
    txid: ordinary.id, vout: 1, satoshis: 1000n, script: null, tx: ordinary.v2,
  })
  const binEmpty = encodeBin({ vout: 2, satoshis: 0n, script: Buffer.alloc(0) })
  const binEmptyExpected = encodeBrc36BinaryIndependent({
    txid: ordinary.id, vout: 2, satoshis: 0n, script: Buffer.alloc(0), tx: ordinary.v2,
  })

  const voutBoundaries = [0, 1, 252, 253, 65535, 65536, 0xffffffff]
  const satBoundaries = [0n, 252n, 253n, 65535n, 65536n, 4294967296n, 2100000000000000n]

  const nonMinVout = Buffer.concat([
    Buffer.from(ordinary.id).reverse(),
    Buffer.of(0xfd, 0xfc, 0x00),
    compactSize(1000n),
    Buffer.of(0x00),
    compactSize(tinyTx.length),
    tinyTx,
  ])
  const nonMinSats = Buffer.concat([
    Buffer.from(ordinary.id).reverse(),
    compactSize(1),
    Buffer.of(0xfd, 0xfc, 0x00),
    Buffer.of(0x00),
    compactSize(tinyTx.length),
    tinyTx,
  ])
  const emptyTxBin = Buffer.concat([
    Buffer.from(ordinary.id).reverse(),
    compactSize(1),
    compactSize(1000n),
    Buffer.of(0x00),
    Buffer.of(0x00),
  ])
  const overU32VoutBin = Buffer.concat([
    Buffer.from(ordinary.id).reverse(),
    Buffer.of(0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00),
    compactSize(1000n),
    Buffer.of(0x00),
    compactSize(tinyTx.length),
    tinyTx,
  ])
  const overMaxSatsBin = Buffer.concat([
    Buffer.from(ordinary.id).reverse(),
    compactSize(1),
    compactSize(2100000000000001n),
    Buffer.of(0x00),
    compactSize(tinyTx.length),
    tinyTx,
  ])
  const badScriptSentinelBin = Buffer.concat([
    Buffer.from(ordinary.id).reverse(),
    compactSize(1),
    compactSize(1000n),
    Buffer.of(0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
    compactSize(tinyTx.length),
    tinyTx,
  ])

  const jsonPresent = encodeJson({})
  const jsonPresentExpected = `{"outpoint":"${displayOrd}.1","satoshis":1000,"lockingScript":"52","tx":"${ordinary.v2.toString('hex')}"}`
  const jsonAbsent = encodeJson({ script: null })
  const jsonAbsentExpected = `{"outpoint":"${displayOrd}.1","satoshis":1000,"tx":"${ordinary.v2.toString('hex')}"}`
  const jsonEmpty = encodeJson({ vout: 2, satoshis: 0n, script: Buffer.alloc(0) })
  const jsonEmptyExpected = `{"outpoint":"${displayOrd}.2","satoshis":0,"lockingScript":"","tx":"${ordinary.v2.toString('hex')}"}`
  const reorderedMaxJson = ` { "tx" : "${tinyTx.toString('hex').toUpperCase()}" , "lockingScript" : "AAbb" , "satoshis" : 2100000000000000 , "outpoint" : "${displayOrd.toUpperCase()}.4294967295" } `

  const verifyBin = (buf, { tx = ordinary, anchor = tx.anchor, height = 100 } = {}) =>
    unwrapVerified(bend.verify_brc36_binary(list(buf), chainView(tx.header, anchor, height, { list, u64 }), packagePolicy(u64)))
  const verifyJson = (str, { tx = ordinary, anchor = tx.anchor, height = 100 } = {}) =>
    unwrapVerified(bend.verify_brc36_json(str, chainView(tx.header, anchor, height, { list, u64 }), packagePolicy(u64)))

  const genesisRec = { txid: id, vout: 0, satoshis: 5000000000n, script: genesisScript, tx: mined }
  const genesisView = { tx: { header, id, anchor: digest(header) }, height: 0 }

  return [
    ['outpoint-atomic-v2', check(), good],
    ['outpoint-atomic-v1', check({ wire: ordinary.v1 }), good],
    ['outpoint-script-omitted', check({ script: null }), good],
    ['outpoint-zero-value-empty-script', check({ vout: 2, satoshis: 0, script: Buffer.alloc(0) }),
      expected(ordinary.id, 2, 0, Buffer.alloc(0))],
    ['outpoint-mined-genesis', check({ tx: { header, id, anchor: digest(header) }, vout: 0, wire: mined,
      satoshis: 5000000000, script: genesisScript, height: 0 }), expected(id, 0, 5000000000, genesisScript)],
    ['outpoint-subject-mismatch-parent-present', check({ txid: ordinary.parent }), 'OutpointEvidenceWrongSubject'],
    ['outpoint-subject-mismatch-byte-order', check({ txid: Buffer.from(ordinary.id).reverse() }), 'OutpointEvidenceWrongSubject'],
    ['outpoint-vout-past-end', check({ vout: 3 }), 'OutpointEvidenceMissingOutput'],
    ['outpoint-vout-u32-max', check({ vout: 0xffffffff }), 'OutpointEvidenceMissingOutput'],
    ['outpoint-equal-amount-wrong-output-script', check({ vout: 0 }), 'OutpointEvidenceWrongScript'],
    ['outpoint-amount-mismatch', check({ satoshis: 999 }), 'OutpointEvidenceWrongSatoshis'],
    ['outpoint-nonbyte-txid', check({ txid: [256, ...ordinary.id.subarray(1)] }), 'OutpointEvidenceBadClaim'],
    ['outpoint-short-txid', check({ txid: ordinary.id.subarray(1) }), 'OutpointEvidenceBadClaim'],
    ['outpoint-nonbyte-claimed-script', check({ script: [256] }), 'OutpointEvidenceBadClaim'],
    ['outpoint-nonbyte-beef', check({ wire: [256, ...ordinary.v2.subarray(1)] }), 'OutpointEvidenceBadBytes'],
    ['outpoint-ordinary-beef-rejected', check({ wire: ordinary.v2.subarray(36) }), 'OutpointEvidencePackage/AtomicFailure'],
    ['outpoint-txid-only-does-not-prove-output', check({ wire: txidOnly }), 'OutpointEvidencePackage/MissingParentOutput'],
    ['outpoint-untrusted-anchor', check({ anchor: null }), 'OutpointEvidencePackage/UntrustedAnchor'],
    ['outpoint-ancestry-rejects-failed-script', check({ tx: badSpend }), 'OutpointEvidencePackage/ScriptInvalid'],

    // BRC-36 binary codec & VarInt boundary cases
    ['brc36-binary-exact-layout-present-script', [binPresent.equals(binPresentExpected), decodeBin(binPresent)],
      [true, { txid: ordinary.id.toString('hex'), vout: 1, satoshis: '1000', script: '52', tx: ordinary.v2.toString('hex') }]],
    ['brc36-binary-absent-script-sentinel', [binAbsent.equals(binAbsentExpected), decodeBin(binAbsent).script],
      [true, null]],
    ['brc36-binary-empty-script-zero-len', [binEmpty.equals(binEmptyExpected), decodeBin(binEmpty).script],
      [true, '']],
    ['brc36-binary-vout-varint-boundaries', voutBoundaries.map(vout => {
      const enc = encodeBin({ vout, satoshis: 1n, script: null, tx: tinyTx })
      const exp = encodeBrc36BinaryIndependent({ txid: ordinary.id, vout, satoshis: 1n, script: null, tx: tinyTx })
      return [enc.equals(exp), decodeBin(enc).vout]
    }), voutBoundaries.map(vout => [true, vout])],
    ['brc36-binary-satoshis-varint-boundaries', satBoundaries.map(satoshis => {
      const enc = encodeBin({ vout: 0, satoshis, script: null, tx: tinyTx })
      const exp = encodeBrc36BinaryIndependent({ txid: ordinary.id, vout: 0, satoshis, script: null, tx: tinyTx })
      return [enc.equals(exp), decodeBin(enc).satoshis]
    }), satBoundaries.map(satoshis => [true, satoshis.toString()])],
    ['brc36-binary-reject-nonminimal-vout', decodeBin(nonMinVout), 'OutpointEvidenceBadBytes'],
    ['brc36-binary-reject-nonminimal-satoshis', decodeBin(nonMinSats), 'OutpointEvidenceBadBytes'],
    ['brc36-binary-reject-trailing-bytes', decodeBin(Buffer.concat([binPresent, Buffer.of(0)])), 'OutpointEvidenceBadBytes'],
    ['brc36-binary-reject-truncated', decodeBin(binPresent.subarray(0, binPresent.length - 1)), 'OutpointEvidenceBadBytes'],
    ['brc36-binary-reject-empty-tx-encode', encodeBin({ tx: Buffer.alloc(0) }), 'OutpointEvidenceBadClaim'],
    ['brc36-binary-reject-empty-tx-decode', decodeBin(emptyTxBin), 'OutpointEvidenceBadBytes'],
    ['brc36-binary-reject-vout-over-u32', decodeBin(overU32VoutBin), 'OutpointEvidenceBadBytes'],
    ['brc36-binary-reject-satoshis-over-max', [encodeBin({ satoshis: 2100000000000001n, tx: tinyTx }), decodeBin(overMaxSatsBin)],
      ['OutpointEvidenceBadClaim', 'OutpointEvidenceBadBytes']],
    ['brc36-binary-reject-invalid-script-sentinel', decodeBin(badScriptSentinelBin), 'OutpointEvidenceBadBytes'],

    // BRC-36 JSON codec cases
    ['brc36-json-exact-layout-present-script', [jsonPresent === jsonPresentExpected, decodeJson(jsonPresent)],
      [true, { txid: ordinary.id.toString('hex'), vout: 1, satoshis: '1000', script: '52', tx: ordinary.v2.toString('hex') }]],
    ['brc36-json-absent-script-omitted', [jsonAbsent === jsonAbsentExpected, decodeJson(jsonAbsent).script],
      [true, null]],
    ['brc36-json-empty-script-empty-string', [jsonEmpty === jsonEmptyExpected, decodeJson(jsonEmpty).script],
      [true, '']],
    ['brc36-json-max-boundaries-and-reordered-keys', decodeJson(reorderedMaxJson),
      { txid: ordinary.id.toString('hex'), vout: 4294967295, satoshis: '2100000000000000', script: 'aabb', tx: tinyTx.toString('hex') }],
    ['brc36-json-reject-extra-wallet-field',
      decodeJson(`{"outpoint":"${displayOrd}.1","satoshis":1000,"basket":"default","tx":"01010101"}`),
      'OutpointEvidenceBadBytes'],
    ['brc36-json-reject-duplicate-field',
      decodeJson(`{"outpoint":"${displayOrd}.1","satoshis":1000,"satoshis":1000,"tx":"01010101"}`),
      'OutpointEvidenceBadBytes'],
    ['brc36-json-reject-missing-tx',
      decodeJson(`{"outpoint":"${displayOrd}.1","satoshis":1000}`),
      'OutpointEvidenceBadBytes'],
    ['brc36-json-reject-empty-tx',
      decodeJson(`{"outpoint":"${displayOrd}.1","satoshis":1000,"tx":""}`),
      'OutpointEvidenceBadBytes'],
    ['brc36-json-reject-leading-zero-and-overflow', [
      decodeJson(`{"outpoint":"${displayOrd}.01","satoshis":1000,"tx":"01010101"}`),
      decodeJson(`{"outpoint":"${displayOrd}.1","satoshis":01000,"tx":"01010101"}`),
      decodeJson(`{"outpoint":"${displayOrd}.1","satoshis":2100000000000001,"tx":"01010101"}`),
      decodeJson(`{"outpoint":"${displayOrd}.4294967296","satoshis":1000,"tx":"01010101"}`),
    ], ['OutpointEvidenceBadBytes', 'OutpointEvidenceBadBytes', 'OutpointEvidenceBadBytes', 'OutpointEvidenceBadBytes']],
    ['brc36-json-reject-trailing-garbage',
      decodeJson(`${jsonAbsent} x`),
      'OutpointEvidenceBadBytes'],

    // End-to-end verified BRC-36 binary & JSON decoding
    ['brc36-verify-binary-present-absent-empty', [
      verifyBin(binPresent),
      verifyBin(binAbsent),
      verifyBin(binEmpty),
      verifyBin(encodeBin(genesisRec), genesisView),
    ], [good, good, expected(ordinary.id, 2, 0, Buffer.alloc(0)), expected(id, 0, 5000000000, genesisScript)]],
    ['brc36-verify-json-present-absent-empty', [
      verifyJson(jsonPresent),
      verifyJson(jsonAbsent),
      verifyJson(jsonEmpty),
      verifyJson(encodeJson(genesisRec), genesisView),
    ], [good, good, expected(ordinary.id, 2, 0, Buffer.alloc(0)), expected(id, 0, 5000000000, genesisScript)]],
    ['brc36-verify-binary-mutations-rejected', [
      verifyBin(encodeBin({ txid: ordinary.parent })),
      verifyBin(encodeBin({ vout: 3 })),
      verifyBin(encodeBin({ satoshis: 999n })),
      verifyBin(encodeBin({ vout: 0, script: second })),
      verifyBin(binPresent, { anchor: null }),
      verifyBin(encodeBin({ txid: badSpend.id, tx: badSpend.v2 }), { tx: badSpend }),
      verifyBin(encodeBin({ tx: ordinary.v2.subarray(36) })),
    ], [
      'OutpointEvidenceWrongSubject',
      'OutpointEvidenceMissingOutput',
      'OutpointEvidenceWrongSatoshis',
      'OutpointEvidenceWrongScript',
      'OutpointEvidencePackage/UntrustedAnchor',
      'OutpointEvidencePackage/ScriptInvalid',
      'OutpointEvidencePackage/AtomicFailure',
    ]],
    ['brc36-verify-json-mutations-rejected', [
      verifyJson(encodeJson({ txid: ordinary.parent })),
      verifyJson(encodeJson({ vout: 3 })),
      verifyJson(encodeJson({ satoshis: 999n })),
      verifyJson(encodeJson({ vout: 0, script: second })),
      verifyJson(jsonPresent, { anchor: null }),
      verifyJson(encodeJson({ txid: badSpend.id, tx: badSpend.v2 }), { tx: badSpend }),
      verifyJson(encodeJson({ tx: ordinary.v2.subarray(36) })),
    ], [
      'OutpointEvidenceWrongSubject',
      'OutpointEvidenceMissingOutput',
      'OutpointEvidenceWrongSatoshis',
      'OutpointEvidenceWrongScript',
      'OutpointEvidencePackage/UntrustedAnchor',
      'OutpointEvidencePackage/ScriptInvalid',
      'OutpointEvidencePackage/AtomicFailure',
    ]],
  ]
}
