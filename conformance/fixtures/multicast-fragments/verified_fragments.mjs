import { createHash } from 'node:crypto'

const MAGIC = Buffer.from([0xe3, 0xe1, 0xf3, 0xe8])
const PROTO = Buffer.from([0x02, 0xbf])
const sha256 = b => createHash('sha256').update(b).digest()
const sha256d = b => sha256(sha256(b))

function u64be(n) {
  const b = Buffer.alloc(8)
  b.writeBigUInt64BE(BigInt(n), 0)
  return b
}

function merkleRoot(leaves) {
  let lvl = leaves.slice()
  while (lvl.length > 1) {
    const next = []
    for (let i = 0; i < lvl.length; i += 2) {
      const a = lvl[i]
      const b = (i + 1 < lvl.length) ? lvl[i + 1] : lvl[i]
      next.push(sha256d(Buffer.concat([a, b])))
    }
    lvl = next
  }
  return lvl[0]
}

function buildFrag(cid, origVer, msgType, origLen, idx, total, chunk) {
  const h = Buffer.alloc(104, 0)
  MAGIC.copy(h, 0)
  PROTO.copy(h, 4)
  h[6] = 0x03 // FrameVer 0x03
  h[7] = msgType
  cid.copy(h, 8)
  // HashKey(40..47), SeqNum(48..55), SubtreeID(56..87)
  h.writeUInt32BE(chunk.length, 88)
  h.writeUInt32BE(origLen, 92)
  h.writeUInt16BE(idx, 96)
  h.writeUInt16BE(total, 98)
  h[100] = origVer
  return Buffer.concat([h, chunk])
}

function buildCoinbaseTx() {
  const b = Buffer.alloc(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 4, 0)
  let o = 0
  b.writeUInt32LE(1, o); o += 4
  b[o++] = 1
  // coinbase prev hash = 32 zeros, vout = 0xffffffff
  o += 32
  b.writeUInt32LE(0xffffffff, o); o += 4
  b[o++] = 0
  b.writeUInt32LE(0xffffffff, o); o += 4
  b[o++] = 1
  b.writeBigUInt64LE(5000000000n, o); o += 8
  b[o++] = 0
  b.writeUInt32LE(0, o); o += 4
  return b
}

function buildBumpForTwoLeafBlock(blockHeight, cbTxid, siblingHash) {
  // CompactSize blockHeight (< 0xfd), treeHeight = 1, level 0: 2 leaves (offset 0 flags=2 cbTxid, offset 1 flags=0 siblingHash)
  return Buffer.concat([
    Buffer.from([blockHeight, 1, 2, 0, 2]),
    cbTxid,
    Buffer.from([1, 0]),
    siblingHash,
  ])
}

function buildFrame92(ver, msgType, a32, payload) {
  const h = Buffer.alloc(92, 0)
  MAGIC.copy(h, 0)
  PROTO.copy(h, 4)
  h[6] = ver
  h[7] = msgType
  a32.copy(h, 8)
  h.writeUInt32BE(payload.length, 88)
  return Buffer.concat([h, payload])
}

export function multicastFragmentsCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  // BRC-130 reassembly cases
  const origPayload = Buffer.from('hello-brc130-reassembly-test-payload-0123456789', 'utf8')
  const origCid = sha256d(origPayload)
  const c0 = origPayload.subarray(0, 15)
  const c1 = origPayload.subarray(15, 31)
  const c2 = origPayload.subarray(31)
  const f0 = buildFrag(origCid, 0x02, 0x00, origPayload.length, 0, 3, c0)
  const f1 = buildFrag(origCid, 0x02, 0x00, origPayload.length, 1, 3, c1)
  const f2 = buildFrag(origCid, 0x02, 0x00, origPayload.length, 2, 3, c2)
  const f0BadCid = buildFrag(Buffer.alloc(32, 0x77), 0x02, 0x00, origPayload.length, 0, 1, origPayload)
  const f1BadLen = buildFrag(origCid, 0x02, 0x00, origPayload.length + 1, 1, 3, c1)
  const f0Subtree = buildFrag(Buffer.alloc(32, 0x55), 0x05, 0x01, origPayload.length, 0, 1, origPayload)

  // BRC-131 block announce + coinbase BUMP verification
  const cbTx = buildCoinbaseTx()
  const cbTxid = sha256d(cbTx)
  const sib = sha256d(Buffer.from('sibling-tx-1'))
  const mroot = merkleRoot([cbTxid, sib])
  const hdr80 = Buffer.alloc(80, 0)
  hdr80.writeUInt32LE(1, 0)
  mroot.copy(hdr80, 36)
  hdr80.writeUInt32LE(1700000000, 68)
  hdr80.writeUInt32LE(0x1d00ffff, 72)
  const blockHash = sha256d(hdr80)
  const blockHeight = 42
  const bumpOk = buildBumpForTwoLeafBlock(blockHeight, cbTxid, sib)
  const bumpWrongSib = buildBumpForTwoLeafBlock(blockHeight, cbTxid, sha256d(Buffer.from('wrong-sib')))

  const announcePayloadOk = Buffer.concat([hdr80, u64be(2), u64be(200), u64be(0), cbTx, u64be(blockHeight), u64be(bumpOk.length), bumpOk])
  const announcePayloadBadBump = Buffer.concat([hdr80, u64be(2), u64be(200), u64be(0), cbTx, u64be(blockHeight), u64be(bumpWrongSib.length), bumpWrongSib])

  const f131Valid = buildFrame92(0x04, 0x01, blockHash, announcePayloadOk)
  const f131BadBump = buildFrame92(0x04, 0x01, blockHash, announcePayloadBadBump)
  const f131BadHash = buildFrame92(0x04, 0x01, Buffer.alloc(32, 0x44), announcePayloadOk)

  // BRC-132 subtree Merkle root + FullNodes totals verification
  const l0 = sha256d(Buffer.from('leaf-0'))
  const l1 = sha256d(Buffer.from('leaf-1'))
  const l2 = sha256d(Buffer.from('leaf-2'))
  const root3 = merkleRoot([l0, l1, l2]) // exercises odd-tail duplication!
  const root2 = merkleRoot([l0, l1])

  const payload132Hashes = Buffer.concat([u64be(0), u64be(0), u64be(3), l0, l1, l2, u64be(0)])
  const f132HashesValid = buildFrame92(0x05, 0x01, root3, payload132Hashes)
  const f132HashesBadRoot = buildFrame92(0x05, 0x01, Buffer.alloc(32, 0x11), payload132Hashes)

  const payload132FullOk = Buffer.concat([
    u64be(350), u64be(420), u64be(2),
    l0, u64be(100), u64be(200),
    l1, u64be(250), u64be(220),
    u64be(0),
  ])
  const payload132FullBadTotals = Buffer.concat([
    u64be(999), u64be(420), u64be(2),
    l0, u64be(100), u64be(200),
    l1, u64be(250), u64be(220),
    u64be(0),
  ])
  const f132FullValid = buildFrame92(0x05, 0x02, root2, payload132FullOk)
  const f132FullBadTotals = buildFrame92(0x05, 0x02, root2, payload132FullBadTotals)

  return [
    ['mc-frag-130-reassemble-out-of-order', unwrap(bend.reassemble_mc130_fragments(list([list(f2), list(f0), list(f1)])), xs => Buffer.from(items(xs)).toString('utf8')), origPayload.toString('utf8')],
    ['mc-frag-130-hash-mismatch', unwrap(bend.reassemble_mc130_fragments(list([list(f0BadCid)])), () => 'ok'), 'HashMismatch'],
    ['mc-frag-130-missing-index', unwrap(bend.reassemble_mc130_fragments(list([list(f0), list(f2)])), () => 'ok'), 'IncompleteFragments'],
    ['mc-frag-130-duplicate-index', unwrap(bend.reassemble_mc130_fragments(list([list(f0), list(f0), list(f2)])), () => 'ok'), 'DuplicateFragment'],
    ['mc-frag-130-inconsistent-meta', unwrap(bend.reassemble_mc130_fragments(list([list(f0), list(f1BadLen), list(f2)])), () => 'ok'), 'InconsistentFragment'],
    ['mc-frag-130-orig-0x05-skips-sha256d', unwrap(bend.reassemble_mc130_fragments(list([list(f0Subtree)])), xs => Buffer.from(items(xs)).toString('utf8')), origPayload.toString('utf8')],
    ['mc-frag-131-block-bump-valid', unwrap(bend.verify_mc131_block_announce(list(f131Valid), false), xs => Buffer.from(items(xs)).toString('hex')), blockHash.toString('hex')],
    ['mc-frag-131-bump-merkle-mismatch', unwrap(bend.verify_mc131_block_announce(list(f131BadBump), false), () => 'ok'), 'MerkleMismatch'],
    ['mc-frag-131-header-hash-mismatch', unwrap(bend.verify_mc131_block_announce(list(f131BadHash), false), () => 'ok'), 'HashMismatch'],
    ['mc-frag-131-direct-parse-nonbyte', unwrap(bend.parse_block_announce(list([256, ...announcePayloadOk.subarray(1)])), () => 'ok'), 'InvalidByteDomain'],
    ['mc-frag-132-hashes-3-odd-merkle-valid', unwrap(bend.verify_mc132_subtree_frame(list(f132HashesValid)), xs => Buffer.from(items(xs)).toString('hex')), root3.toString('hex')],
    ['mc-frag-132-hashes-merkle-mismatch', unwrap(bend.verify_mc132_subtree_frame(list(f132HashesBadRoot)), () => 'ok'), 'MerkleMismatch'],
    ['mc-frag-132-fullnodes-valid', unwrap(bend.verify_mc132_subtree_frame(list(f132FullValid)), xs => Buffer.from(items(xs)).toString('hex')), root2.toString('hex')],
    ['mc-frag-132-fullnodes-totals-mismatch', unwrap(bend.verify_mc132_subtree_frame(list(f132FullBadTotals)), () => 'ok'), 'TotalsMismatch'],
    ['mc-frag-132-direct-parse-nonbyte', unwrap(bend.parse_subtree_payload(list([256, ...payload132Hashes.subarray(1)]), 32), () => 'ok'), 'InvalidByteDomain'],
  ]
}
