import { createHash } from 'node:crypto'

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

function buildCoinbaseTx() {
  const b = Buffer.alloc(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 4, 0)
  let o = 0
  b.writeUInt32LE(1, o); o += 4
  b[o++] = 1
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

function buildBump2(height, cbTxid, sibling) {
  return Buffer.concat([Buffer.from([height, 1, 2, 0, 2]), cbTxid, Buffer.from([1, 0]), sibling])
}

const GENESIS_HDR = Buffer.from(
  '01000000' +
  '0000000000000000000000000000000000000000000000000000000000000000' +
  '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a' +
  '29ab5f49' +
  'ffff001d' +
  '1dac2b7c',
  'hex',
)
const GENESIS_HASH = sha256d(GENESIS_HDR)

export function blockFramesCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  // BRC-143 subtree push frames
  const cbPh = Buffer.alloc(32, 0xff)
  const tx1 = sha256d(Buffer.from('brc143-tx-1'))
  const tx2 = sha256d(Buffer.from('brc143-tx-2'))
  const root3 = merkleRoot([cbPh, tx1, tx2])
  const root2 = merkleRoot([tx1, tx2])
  const sub3Valid = Buffer.concat([root3, u64be(3), cbPh, tx1, tx2])
  const sub2Valid = Buffer.concat([root2, u64be(2), tx1, tx2])
  const sub3BadRoot = Buffer.concat([Buffer.alloc(32, 0xaa), u64be(3), cbPh, tx1, tx2])
  const sub3Trailing = Buffer.concat([sub3Valid, Buffer.from([0x00])])

  // BRC-144 block push frames
  const cbTx = buildCoinbaseTx()
  const cbTxid = sha256d(cbTx)
  const sib = sha256d(Buffer.from('brc144-sib-1'))
  const mroot = merkleRoot([cbTxid, sib])
  const hdr80 = Buffer.alloc(80, 0)
  hdr80.writeUInt32LE(1, 0)
  mroot.copy(hdr80, 36)
  hdr80.writeUInt32LE(1700000000, 68)
  hdr80.writeUInt32LE(0x1d00ffff, 72)
  const blkHash = sha256d(hdr80)
  const height = 77
  const bumpOk = buildBump2(height, cbTxid, sib)
  const bumpBad = buildBump2(height, cbTxid, sha256d(Buffer.from('wrong-sib')))

  const blkValid = Buffer.concat([hdr80, u64be(2), u64be(250), u64be(0), cbTx, u64be(height), u64be(bumpOk.length), bumpOk])
  const blkBadBump = Buffer.concat([hdr80, u64be(2), u64be(250), u64be(0), cbTx, u64be(height), u64be(bumpBad.length), bumpBad])

  const genesisBlk = Buffer.concat([GENESIS_HDR, u64be(1), u64be(285), u64be(0), cbTx, u64be(0), u64be(0)])
  const badPowHdr = Buffer.from(GENESIS_HDR)
  badPowHdr[76] ^= 0x01
  const badPowBlk = Buffer.concat([badPowHdr, u64be(1), u64be(285), u64be(0), cbTx, u64be(0), u64be(0)])

  return [
    ['bf-143-subtree-3-placeholder-valid', unwrap(bend.verify_brc143_subtree_frame(list(sub3Valid)), xs => Buffer.from(items(xs)).toString('hex')), root3.toString('hex')],
    ['bf-143-has-coinbase-placeholder-true', unwrap(bend.brc143_has_coinbase_placeholder(list(sub3Valid)), b => b), true],
    ['bf-143-has-coinbase-placeholder-false', unwrap(bend.brc143_has_coinbase_placeholder(list(sub2Valid)), b => b), false],
    ['bf-143-merkle-mismatch', unwrap(bend.verify_brc143_subtree_frame(list(sub3BadRoot)), () => 'ok'), 'MerkleMismatch'],
    ['bf-143-trailing-rejected', unwrap(bend.verify_brc143_subtree_frame(list(sub3Trailing)), () => 'ok'), 'TrailingBytes'],
    ['bf-143-nonbyte-rejected', unwrap(bend.verify_brc143_subtree_frame(list([256, ...sub3Valid.subarray(1)])), () => 'ok'), 'InvalidByteDomain'],
    ['bf-144-block-bump-valid', unwrap(bend.verify_brc144_block_frame(list(blkValid), false), xs => Buffer.from(items(xs)).toString('hex')), blkHash.toString('hex')],
    ['bf-144-bump-merkle-mismatch', unwrap(bend.verify_brc144_block_frame(list(blkBadBump), false), () => 'ok'), 'MerkleMismatch'],
    ['bf-144-genesis-pow-valid', unwrap(bend.verify_brc144_block_frame(list(genesisBlk), true), xs => Buffer.from(items(xs)).toString('hex')), GENESIS_HASH.toString('hex')],
    ['bf-144-bad-pow-rejected', unwrap(bend.verify_brc144_block_frame(list(badPowBlk), true), () => 'ok'), 'InsufficientWork'],
    ['bf-144-parse-nonbyte-rejected', bend.bc144_block_decision(list([256, ...blkValid.subarray(1)])), 'rejected:byte-domain'],
    ['bf-148-domains-nonbyte-rejected', bend.bc148_domains_decision(list([256, 0])), 'rejected:byte-domain'],
  ]
}
