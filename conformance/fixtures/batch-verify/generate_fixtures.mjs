#!/usr/bin/env node
/**
 * Independent Node 22 oracle generating real PoW-mined 80-byte headers,
 * BRC-74 BUMPs, BRC-96 BEEF V2 components, and shared-ancestor batches for
 * pkgs/verification/batch.bend conformance & parity testing.
 */
import crypto from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))

const sha256 = (b) => crypto.createHash('sha256').update(b).digest()
const sha256d = (b) => sha256(sha256(b))
const u16le = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n, 0); return b }
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b }
const u64le = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n), 0); return b }
const hex = (b) => b.toString('hex')
const u32Hex = (n) => hex(u32le(n))

function varint(n) {
  if (n < 0xfd) return Buffer.from([n])
  if (n <= 0xffff) return Buffer.concat([Buffer.from([0xfd]), u16le(n)])
  return Buffer.concat([Buffer.from([0xfe]), u32le(n)])
}

function hashPair(a, b) {
  return sha256d(Buffer.concat([a, b]))
}

// Check Bitcoin compact target (header hash as little-endian unsigned 256-bit integer <= target)
function compactTarget(bits) {
  const exp = bits >>> 24
  const mant = BigInt(bits & 0x007fffff)
  if (exp <= 3) return mant >> BigInt(8 * (3 - exp))
  return mant << BigInt(8 * (exp - 3))
}
function hashToLeBigInt(h32) {
  let acc = 0n
  for (let i = 31; i >= 0; i--) acc = (acc << 8n) | BigInt(h32[i])
  return acc
}

function mineHeader(prevHash32, merkleRoot32, timestamp, bits = 0x207fffff) {
  const target = compactTarget(bits)
  for (let nonce = 0; nonce < 100000; nonce++) {
    const hdr = Buffer.concat([u32le(1), prevHash32, merkleRoot32, u32le(timestamp), u32le(bits), u32le(nonce)])
    const id = sha256d(hdr)
    if (hashToLeBigInt(id) <= target) return { hdr, id }
  }
  throw new Error('mining failed')
}

// Build a 4-leaf Merkle tree and a BRC-74 BUMP proving leaf `targetIdx` (0..3)
function makeBump4(blockHeight, leaves4, targetIdx, overrideFlags = 2) {
  const h01 = hashPair(leaves4[0], leaves4[1])
  const h23 = hashPair(leaves4[2], leaves4[3])
  const root = hashPair(h01, h23)
  const sib0 = targetIdx ^ 1
  const lvl0 = targetIdx < sib0
    ? [{ off: targetIdx, flags: overrideFlags, hash: leaves4[targetIdx] }, { off: sib0, flags: 0, hash: leaves4[sib0] }]
    : [{ off: sib0, flags: 0, hash: leaves4[sib0] }, { off: targetIdx, flags: overrideFlags, hash: leaves4[targetIdx] }]
  const sib1 = (targetIdx >> 1) ^ 1
  const lvl1 = [{ off: sib1, flags: 0, hash: sib1 === 0 ? h01 : h23 }]
  const parts = [varint(blockHeight), Buffer.from([2])]
  for (const lvl of [lvl0, lvl1]) {
    parts.push(varint(lvl.length))
    for (const leaf of lvl) {
      parts.push(varint(leaf.off), Buffer.from([leaf.flags]))
      if (leaf.flags !== 1) parts.push(leaf.hash)
    }
  }
  return { root, bytes: Buffer.concat(parts) }
}

function makeRawTx(inputs, outputs, locktime = 0) {
  const parts = [u32le(1), varint(inputs.length)]
  for (const inp of inputs) {
    const s = inp.scriptSig ?? Buffer.alloc(0)
    parts.push(inp.prevTxid, u32le(inp.vout), varint(s.length), s, u32le(inp.sequence ?? 0xffffffff))
  }
  parts.push(varint(outputs.length))
  for (const out of outputs) {
    parts.push(u64le(out.satoshis), varint(out.scriptPubKey.length), out.scriptPubKey)
  }
  parts.push(u32le(locktime))
  const bytes = Buffer.concat(parts)
  return { bytes, txid: sha256d(bytes) }
}

function makeBeefV2(bumps, records) {
  const parts = [Buffer.from([2, 0, 0xbe, 0xef]), varint(bumps.length), ...bumps, varint(records.length)]
  for (const r of records) {
    if (r.kind === 'raw') {
      parts.push(Buffer.from([0]), r.rawBytes)
    } else if (r.kind === 'raw_bump') {
      parts.push(Buffer.from([1]), varint(r.bumpIndex), r.rawBytes)
    } else if (r.kind === 'txid_only') {
      parts.push(Buffer.from([2]), r.txid)
    }
  }
  return Buffer.concat(parts)
}

// ---- Build 16 linked PoW headers (heights 1000..1015) ----
const BASE = 1000
const dummyScript = Buffer.from([0x51]) // OP_1
const nullTxid = Buffer.alloc(32, 0)

// Build deterministic coinbase/base txs for each block height 1000..1015
const blocks = []
let prevId = Buffer.from('00'.repeat(32), 'hex')
for (let i = 0; i < 16; i++) {
  const height = BASE + i
  const txs = [0, 1, 2, 3].map(j =>
    makeRawTx(
      [{ prevTxid: nullTxid, vout: 0xffffffff, scriptSig: Buffer.from([i + 1, j + 1]) }],
      [
        { satoshis: 1000 + i * 10 + j, scriptPubKey: dummyScript },
        { satoshis: 500 + j, scriptPubKey: dummyScript },
      ],
      height
    )
  )
  const leaves = txs.map(t => t.txid)
  const bump0 = makeBump4(height, leaves, 0)
  const bump1 = makeBump4(height, leaves, 1)
  const { hdr, id } = mineHeader(prevId, bump0.root, 1700000000 + i * 600)
  blocks.push({ height, txs, leaves, bump0, bump1, hdr, id })
  prevId = id
}

const headersHex = blocks.map(b => hex(b.hdr))
const anchorIdHex = hex(blocks[0].id)

const badRootBump = makeBump4(BASE + 1, [sha256(Buffer.from('bad0')), sha256(Buffer.from('bad1')), sha256(Buffer.from('bad2')), sha256(Buffer.from('bad3'))], 0)
const unknownHeightBump = makeBump4(BASE + 99, blocks[0].leaves, 0)
const unmarkedBump = makeBump4(BASE + 2, blocks[2].leaves, 0, 0)

const fixtures = []
const addFix = (id, capability, args, value) => fixtures.push({ id, capability, args, expected: { kind: 'value', value } })

function bumpBatchArgs(mode, minChunk, strict, hasAnchor, baseLo, anchorHex, hdrsHex, bumpsBufs) {
  return [
    u32Hex(mode), u32Hex(minChunk), u32Hex(strict), u32Hex(hasAnchor), u32Hex(baseLo),
    anchorHex, u32Hex(hdrsHex.length), ...hdrsHex, ...bumpsBufs.map(hex),
  ]
}

// 1. Small batch N=1 (below threshold)
const expN1 = `ok:V:${u32Hex(BASE).match(/../g).reverse().join('')}`
// Wait: runner formats u32_hex8(lo) in big-endian hex! e.g. 1000 = 0x000003e8
const hStr = (h) => `V:${(h >>> 0).toString(16).padStart(8, '0')}`

for (const [m, name] of [[0, 'par'], [1, 'seq'], [2, 'naive']]) {
  addFix(`bumps-small-n1-${name}`, 'bumps_batch',
    bumpBatchArgs(m, 8, 1, 1, BASE, anchorIdHex, headersHex, [blocks[0].bump0.bytes]),
    `ok:${hStr(BASE)}`)
}

// 2. Small mixed batch N=4 (below threshold, preserves diagnostic ordering!)
const mixed4Bumps = [blocks[0].bump0.bytes, badRootBump.bytes, unknownHeightBump.bytes, blocks[3].bump1.bytes]
const expMixed4 = `ok:${hStr(BASE)},E:RootMismatch,E:UnknownHeight,${hStr(BASE + 3)}`
for (const [m, name] of [[0, 'par'], [1, 'seq'], [2, 'naive']]) {
  addFix(`bumps-small-n4-mixed-${name}`, 'bumps_batch',
    bumpBatchArgs(m, 8, 1, 1, BASE, anchorIdHex, headersHex, mixed4Bumps),
    expMixed4)
}

// 3. Larger mixed batch N=16 (multi-level partitioning with minChunk=4)
const mixed16Bumps = [
  blocks[0].bump0.bytes, blocks[1].bump1.bytes, badRootBump.bytes, blocks[3].bump0.bytes,
  blocks[4].bump1.bytes, unknownHeightBump.bytes, blocks[6].bump0.bytes, blocks[7].bump1.bytes,
  unmarkedBump.bytes, blocks[9].bump0.bytes, blocks[10].bump1.bytes, blocks[11].bump0.bytes,
  blocks[12].bump1.bytes, badRootBump.bytes, blocks[14].bump0.bytes, blocks[15].bump1.bytes,
]
const expMixed16 = 'ok:' + [
  hStr(BASE), hStr(BASE + 1), 'E:RootMismatch', hStr(BASE + 3),
  hStr(BASE + 4), 'E:UnknownHeight', hStr(BASE + 6), hStr(BASE + 7),
  'E:Bump', hStr(BASE + 9), hStr(BASE + 10), hStr(BASE + 11),
  hStr(BASE + 12), 'E:RootMismatch', hStr(BASE + 14), hStr(BASE + 15),
].join(',')
for (const [m, name] of [[0, 'par'], [1, 'seq'], [2, 'naive']]) {
  addFix(`bumps-large-n16-mixed-${name}`, 'bumps_batch',
    bumpBatchArgs(m, 4, 1, 1, BASE, anchorIdHex, headersHex, mixed16Bumps),
    expMixed16)
}

// 4. Untrusted anchor (hasAnchor=0)
for (const [m, name] of [[0, 'par'], [1, 'seq']]) {
  addFix(`bumps-untrusted-anchor-${name}`, 'bumps_batch',
    bumpBatchArgs(m, 2, 1, 0, BASE, '00'.repeat(32), headersHex, [blocks[0].bump0.bytes, blocks[1].bump0.bytes]),
    'ok:U,U')
}

// 5. Chain fail-fast: BrokenLink & AnchorMismatch
const brokenHeadersHex = [...headersHex]
const brokenHdr1 = Buffer.from(blocks[1].hdr)
brokenHdr1[5] ^= 0xff // corrupt prev_block
brokenHeadersHex[1] = hex(brokenHdr1)
for (const [m, name] of [[0, 'par'], [1, 'seq']]) {
  addFix(`bumps-chain-broken-link-${name}`, 'bumps_batch',
    bumpBatchArgs(m, 2, 0, 1, BASE, anchorIdHex, brokenHeadersHex, [blocks[0].bump0.bytes]),
    'chain_err:BrokenLink')
}
const badAnchorHex = 'ff'.repeat(32)
for (const [m, name] of [[0, 'par'], [1, 'seq']]) {
  addFix(`bumps-chain-anchor-mismatch-${name}`, 'bumps_batch',
    bumpBatchArgs(m, 2, 1, 1, BASE, badAnchorHex, headersHex, [blocks[0].bump0.bytes]),
    'chain_err:AnchorMismatch')
}

// ---- 6. Independent BEEF V2 batch (N=8, mixed valid & errors, minChunk=2) ----
const txA0 = blocks[0].txs[0]
const txA1 = blocks[1].txs[0]
const childOfA0 = makeRawTx([{ prevTxid: txA0.txid, vout: 0 }], [{ satoshis: 900, scriptPubKey: dummyScript }])
const badVoutChild = makeRawTx([{ prevTxid: txA0.txid, vout: 5 }], [{ satoshis: 900, scriptPubKey: dummyScript }])
const orphanChild = makeRawTx([{ prevTxid: sha256(Buffer.from('missing-parent')), vout: 0 }], [{ satoshis: 900, scriptPubKey: dummyScript }])
const knownTxid = sha256(Buffer.from('caller-known-tx'))
const childOfKnown = makeRawTx([{ prevTxid: knownTxid, vout: 0 }], [{ satoshis: 800, scriptPubKey: dummyScript }])

const beef0ValidAnchored = makeBeefV2([blocks[0].bump0.bytes], [{ kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes }])
const beef1ParentChild = makeBeefV2([blocks[0].bump0.bytes], [
  { kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes },
  { kind: 'raw', rawBytes: childOfA0.bytes },
])
const beef2DupTxid = makeBeefV2([blocks[0].bump0.bytes], [
  { kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes },
  { kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes },
])
const beef3MissingDep = makeBeefV2([], [{ kind: 'raw', rawBytes: orphanChild.bytes }])
const beef4OutOfRangeVout = makeBeefV2([blocks[0].bump0.bytes], [
  { kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes },
  { kind: 'raw', rawBytes: badVoutChild.bytes },
])
const beef5BumpMissingTxid = makeBeefV2([blocks[1].bump0.bytes], [
  { kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes }, // txA0 is in block 0, not block 1's bump!
])
const beef6RootMismatch = makeBeefV2([makeBump4(BASE + 1, blocks[0].leaves, 0).bytes], [
  { kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes }, // valid bump for txA0 claimed at wrong height BASE+1!
])
const beef7KnownTx = makeBeefV2([], [
  { kind: 'txid_only', txid: knownTxid },
  { kind: 'raw', rawBytes: childOfKnown.bytes },
])

const beefBatch8 = [
  beef0ValidAnchored, beef1ParentChild, beef2DupTxid, beef3MissingDep,
  beef4OutOfRangeVout, beef5BumpMissingTxid, beef6RootMismatch, beef7KnownTx,
]
const expBeef8 = 'ok:' + [
  'OK:Verified:1:1:0',
  'OK:Verified:2:1:0',
  'E:DuplicateTxid',
  'E:MissingDependency',
  'E:OutOfRangeVout',
  'E:BumpMissingTxid',
  'E:Spv(RootMismatch)',
  'OK:Known:2:0:1',
].join(',')

function beefBatchArgs(mode, minChunk, strict, hasAnchor, baseLo, anchorHex, hdrsHex, knownBufs, beefBufs) {
  return [
    u32Hex(mode), u32Hex(minChunk), u32Hex(strict), u32Hex(hasAnchor), u32Hex(baseLo),
    anchorHex, u32Hex(hdrsHex.length), ...hdrsHex, u32Hex(knownBufs.length), ...knownBufs.map(hex),
    ...beefBufs.map(hex),
  ]
}

for (const [m, name] of [[0, 'par'], [1, 'seq'], [2, 'naive']]) {
  addFix(`beefs-mixed-n8-${name}`, 'beefs_batch',
    beefBatchArgs(m, 2, 1, 1, BASE, anchorIdHex, headersHex, [knownTxid], beefBatch8),
    expBeef8)
}

// ---- 7. Shared-ancestor BEEF child batch (4-tx anchored ancestor chain + 16 child components) ----
// Shared chain: anchored root0 (block 0) -> mid1 -> mid2 -> hub3 (with 16 outputs for 16 children!)
const hubOutputs = Array.from({ length: 16 }, (_, k) => ({ satoshis: 100 + k, scriptPubKey: dummyScript }))
const mid1 = makeRawTx([{ prevTxid: txA0.txid, vout: 0 }], [{ satoshis: 950, scriptPubKey: dummyScript }])
const mid2 = makeRawTx([{ prevTxid: mid1.txid, vout: 0 }], [{ satoshis: 940, scriptPubKey: dummyScript }])
const hub3 = makeRawTx([{ prevTxid: mid2.txid, vout: 0 }], hubOutputs)

const sharedAncestorBeef = makeBeefV2([blocks[0].bump0.bytes], [
  { kind: 'raw_bump', bumpIndex: 0, rawBytes: txA0.bytes },
  { kind: 'raw', rawBytes: mid1.bytes },
  { kind: 'raw', rawBytes: mid2.bytes },
  { kind: 'raw', rawBytes: hub3.bytes },
])

const sharedChildren = []
const expSharedItems = []
for (let k = 0; k < 16; k++) {
  if (k === 3) {
    // OutOfRangeVout (hub3 has 16 outputs: 0..15)
    const bad = makeRawTx([{ prevTxid: hub3.txid, vout: 20 }], [{ satoshis: 50, scriptPubKey: dummyScript }])
    sharedChildren.push(makeBeefV2([], [{ kind: 'raw', rawBytes: bad.bytes }]))
    expSharedItems.push('E:OutOfRangeVout')
  } else if (k === 7) {
    // MissingDependency
    sharedChildren.push(makeBeefV2([], [{ kind: 'raw', rawBytes: orphanChild.bytes }]))
    expSharedItems.push('E:MissingDependency')
  } else if (k === 11) {
    // DuplicateTxid against shared ancestor mid2
    sharedChildren.push(makeBeefV2([], [{ kind: 'raw', rawBytes: mid2.bytes }]))
    expSharedItems.push('E:DuplicateTxid')
  } else {
    const child = makeRawTx([{ prevTxid: hub3.txid, vout: k }], [{ satoshis: 90 + k, scriptPubKey: dummyScript }], k + 1)
    sharedChildren.push(makeBeefV2([], [{ kind: 'raw', rawBytes: child.bytes }]))
    expSharedItems.push('OK:Verified:5:1:0')
  }
}
const expShared16 = 'ok:' + expSharedItems.join(',')

for (const [m, name] of [[0, 'par'], [1, 'seq']]) {
  addFix(`shared-ancestors-n16-${name}`, 'shared_batch', [
    u32Hex(m), u32Hex(4), u32Hex(1), u32Hex(1), u32Hex(BASE), anchorIdHex,
    u32Hex(headersHex.length), ...headersHex, u32Hex(0),
    hex(sharedAncestorBeef), ...sharedChildren.map(hex),
  ], expShared16)
}

const outPath = join(__dirname, 'fixtures.jsonl')
writeFileSync(outPath, fixtures.map(f => JSON.stringify(f)).join('\n') + '\n', 'utf8')
console.log(`Generated ${fixtures.length} fixtures to ${outPath}`)
