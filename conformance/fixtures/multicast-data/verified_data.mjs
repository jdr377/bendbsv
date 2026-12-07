import { createHash } from 'node:crypto'

const MAGIC = Buffer.from([0xe3, 0xe1, 0xf3, 0xe8])
const PROTO = Buffer.from([0x02, 0xbf])
const sha256 = b => createHash('sha256').update(b).digest()
const sha256d = b => sha256(sha256(b))

function buildRawTx(locktime = 0) {
  const b = Buffer.alloc(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 4, 0)
  let o = 0
  b.writeUInt32LE(1, o); o += 4
  b[o++] = 1
  b.fill(0x33, o, o + 32); o += 32
  b.writeUInt32LE(0, o); o += 4
  b[o++] = 0
  b.writeUInt32LE(0xffffffff, o); o += 4
  b[o++] = 1
  b.writeBigUInt64LE(5000n, o); o += 8
  b[o++] = 0
  b.writeUInt32LE(locktime, o); o += 4
  return b
}

function buildEfTx(locktime = 7) {
  // BRC-30 EF: version(4) | 00 00 00 00 00 EF | nIn(1) | prev(32)+vout(4)+scriptSigLen(1)+seq(4)+prevSat(8)+prevScriptLen(1) | nOut(1) | sat(8)+scriptLen(1) | locktime(4)
  const raw = buildRawTx(locktime)
  const parts = [
    raw.subarray(0, 4),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0xef]),
    Buffer.from([1]), // 1 input
    raw.subarray(5, 5 + 32 + 4 + 1 + 4),
    Buffer.from([0xe8, 0x03, 0, 0, 0, 0, 0, 0]), // prev satoshis = 1000
    Buffer.from([0]), // prev locking script len = 0
    raw.subarray(5 + 32 + 4 + 1 + 4), // outputs + locktime
  ]
  return { raw, ef: Buffer.concat(parts) }
}

function frame92(ver, b7, a32, b32, payload) {
  const h = Buffer.alloc(92, 0)
  MAGIC.copy(h, 0)
  PROTO.copy(h, 4)
  h[6] = ver
  h[7] = b7
  a32.copy(h, 8)
  b32.copy(h, 56)
  h.writeUInt32BE(payload.length, 88)
  return Buffer.concat([h, payload])
}

function buildBundle(flags, members, groupIdx = 2, shardBits = 4) {
  const payload = Buffer.concat(members)
  const h = Buffer.alloc(66, 0)
  MAGIC.copy(h, 0)
  PROTO.copy(h, 4)
  h[6] = 0x08
  h[7] = flags
  // Subtree(8..39), HashKey(40..47), SeqNum(48..55)
  h.writeUInt16BE(groupIdx, 56)
  h[58] = shardBits
  h[59] = 0
  h.writeUInt16BE(members.length, 60)
  h.writeUInt32BE(payload.length, 62)
  return Buffer.concat([h, payload])
}

function buildMember(txBytes, txidOrNull) {
  const len = Buffer.alloc(2)
  len.writeUInt16BE(txBytes.length, 0)
  return txidOrNull ? Buffer.concat([len, txidOrNull, txBytes]) : Buffer.concat([len, txBytes])
}

function buildSubmissionRecord(topics, objBytes) {
  const parts = [Buffer.from([0xbe, 0xef, 0x01, topics.length])]
  for (const t of topics) {
    const tb = Buffer.from(t, 'utf8')
    parts.push(Buffer.from([tb.length]), tb)
  }
  const olen = Buffer.alloc(4)
  olen.writeUInt32BE(objBytes.length, 0)
  parts.push(olen, objBytes)
  return Buffer.concat(parts)
}

function buildBeefV1(rawTx) {
  // 01 00 BE EF | nBUMPs=0 | nTxs=1 | rawTx | hasBump=0
  return Buffer.concat([Buffer.from([0x01, 0x00, 0xbe, 0xef, 0x00, 0x01]), rawTx, Buffer.from([0x00])])
}

function buildBeefV2(rawTx) {
  // 02 00 BE EF | nBUMPs=0 | nTxs=1 | format=0x00 (raw tx) | rawTx
  return Buffer.concat([Buffer.from([0x02, 0x00, 0xbe, 0xef, 0x00, 0x01, 0x00]), rawTx])
}

function buildAtomicBeef(rawTx) {
  const txid = sha256d(rawTx)
  return Buffer.concat([Buffer.from([0x01, 0x01, 0x01, 0x01]), txid, buildBeefV2(rawTx)])
}

export function multicastDataCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const zero32 = Buffer.alloc(32, 0)
  const rawTx = buildRawTx(11)
  const rawTxid = sha256d(rawTx)
  const { raw: efRaw, ef: efBytes } = buildEfTx(22)
  const efRawTxid = sha256d(efRaw)
  const efWrongBytesHash = sha256d(efBytes)

  const f124Valid = frame92(0x02, 0x00, rawTxid, zero32, rawTx)
  const f124BadHash = frame92(0x02, 0x00, Buffer.alloc(32, 0x99), zero32, rawTx)
  const f124NonByte = [256, ...f124Valid.subarray(1)]

  const f128Valid = frame92(0x02, 0x00, efRawTxid, zero32, efBytes)
  const f128WrongHash = frame92(0x02, 0x00, efWrongBytesHash, zero32, efBytes)

  const b142Valid = buildBundle(1, [buildMember(rawTx, rawTxid), buildMember(efBytes, efRawTxid)])
  const b142BadTxid = buildBundle(1, [buildMember(rawTx, rawTxid), buildMember(efBytes, efWrongBytesHash)])
  const b142NoTxids = buildBundle(0, [buildMember(rawTx, null), buildMember(efBytes, null)])

  const beefV1 = buildBeefV1(rawTx)
  const beefV2 = buildBeefV2(rawTx)
  const atomicBeef = buildAtomicBeef(rawTx)
  const corruptBeefV1 = Buffer.from([0x01, 0x00, 0xbe, 0xef, 0x05]) // claims 5 BUMPs then EOF

  const topic0 = 'tm_alpha'
  const topic0Id = sha256(Buffer.from(topic0, 'utf8'))
  const recV1 = buildSubmissionRecord([topic0, 'tm_beta'], beefV1)
  const recV1Cid = sha256d(recV1)
  const f149RecV1 = frame92(0x09, 0x01, recV1Cid, topic0Id, recV1)
  const f149RecBadCid = frame92(0x09, 0x01, Buffer.alloc(32, 0x55), topic0Id, recV1)
  const f149RecBadTopic = frame92(0x09, 0x01, recV1Cid, sha256(Buffer.from('tm_other', 'utf8')), recV1)

  const recCorrupt = buildSubmissionRecord([topic0], corruptBeefV1)
  const f149RecCorruptBeef = frame92(0x09, 0x01, sha256d(recCorrupt), topic0Id, recCorrupt)

  const f149BareV2 = frame92(0x09, 0x01, sha256d(beefV2), zero32, beefV2)
  const f149BareAtomic = frame92(0x09, 0x01, sha256d(atomicBeef), zero32, atomicBeef)

  return [
    ['mc-data-124-valid', unwrap(bend.verify_mc124_tx_frame(list(f124Valid)), xs => Buffer.from(items(xs)).toString('hex')), rawTxid.toString('hex')],
    ['mc-data-124-hash-mismatch', unwrap(bend.verify_mc124_tx_frame(list(f124BadHash)), () => 'ok'), 'HashMismatch'],
    ['mc-data-124-nonbyte', unwrap(bend.verify_mc124_tx_frame(list(f124NonByte)), () => 'ok'), 'InvalidByteDomain'],
    ['mc-data-128-ef-valid', unwrap(bend.verify_mc128_ef_frame(list(f128Valid)), xs => Buffer.from(items(xs)).toString('hex')), efRawTxid.toString('hex')],
    ['mc-data-128-ef-raw-vs-ef-hash-rejected', unwrap(bend.verify_mc128_ef_frame(list(f128WrongHash)), () => 'ok'), 'HashMismatch'],
    ['mc-data-142-bundle-txids-valid', unwrap(bend.verify_mc142_bundle_frame(list(b142Valid)), n => n), 2],
    ['mc-data-142-bundle-txid-mismatch', unwrap(bend.verify_mc142_bundle_frame(list(b142BadTxid)), () => 'ok'), 'HashMismatch'],
    ['mc-data-142-bundle-no-txids', unwrap(bend.verify_mc142_bundle_frame(list(b142NoTxids)), n => n), 2],
    ['mc-data-149-record-beefv1-valid', unwrap(bend.verify_mc149_beef_frame(list(f149RecV1)), xs => Buffer.from(items(xs)).toString('hex')), recV1Cid.toString('hex')],
    ['mc-data-149-bare-beefv2-valid', unwrap(bend.verify_mc149_beef_frame(list(f149BareV2)), xs => Buffer.from(items(xs)).toString('hex')), sha256d(beefV2).toString('hex')],
    ['mc-data-149-bare-atomic-valid', unwrap(bend.verify_mc149_beef_frame(list(f149BareAtomic)), xs => Buffer.from(items(xs)).toString('hex')), sha256d(atomicBeef).toString('hex')],
    ['mc-data-149-corrupt-beef-rejected', unwrap(bend.verify_mc149_beef_frame(list(f149RecCorruptBeef)), () => 'ok'), 'BadBeefObject'],
    ['mc-data-149-cid-mismatch', unwrap(bend.verify_mc149_beef_frame(list(f149RecBadCid)), () => 'ok'), 'HashMismatch'],
    ['mc-data-149-topic-mismatch', unwrap(bend.verify_mc149_beef_frame(list(f149RecBadTopic)), () => 'ok'), 'BadTopicId'],
  ]
}
