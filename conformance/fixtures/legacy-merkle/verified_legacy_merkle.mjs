import { createHash } from 'node:crypto'

const sha256 = b => createHash('sha256').update(b).digest()
const sha256d = b => sha256(sha256(b))

function hashPair(a, b) {
  return sha256d(Buffer.concat([a, b]))
}

function buildHeaderWithRoot(mroot) {
  const h = Buffer.alloc(80, 0)
  h.writeUInt32LE(1, 0)
  mroot.copy(h, 36)
  h.writeUInt32LE(1700000000, 68)
  h.writeUInt32LE(0x1d00ffff, 72)
  return h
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
const GENESIS_TXID = GENESIS_HDR.subarray(36, 68)

export function legacyMerkleCases(bend, { list, items, u64 }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    const tags = []
    for (let e = r.error; e; e = e.error) tags.push(e.$)
    return tags.join('/')
  }

  // 4-leaf Merkle tree: t0, t1, t2, t3
  const t0 = sha256d(Buffer.from('lm-tx-0'))
  const t1 = sha256d(Buffer.from('lm-tx-1'))
  const t2 = sha256d(Buffer.from('lm-tx-2'))
  const t3 = sha256d(Buffer.from('lm-tx-3'))
  const h01 = hashPair(t0, t1)
  const h23 = hashPair(t2, t3)
  const root4 = hashPair(h01, h23)
  const hdr4 = buildHeaderWithRoot(root4)
  const blk4Hash = sha256d(hdr4)

  // 3-leaf Merkle tree (odd-tail duplicate '*' at level 0 for t2):
  const h22 = hashPair(t2, t2)
  const root3 = hashPair(h01, h22)
  const hdr3 = buildHeaderWithRoot(root3)
  const blk3Hash = sha256d(hdr3)

  // BRC-58 LegacyPath objects
  const p58Idx2 = { $: 'LegacyPath', index: u64(2), path: list([list(t3), list(h01)]) }
  const p58Dup = { $: 'LegacyPath', index: u64(2), path: list([list([]), list(h01)]) } // '*' duplicate marker
  const p58Genesis = { $: 'LegacyPath', index: u64(0), path: list([]) }

  // BRC-71 Binary MPB: VarInt(index=2) | VarInt(nLeaves=2) | t3(32) | h01(32)
  const mpbOk = Buffer.concat([Buffer.from([2, 2]), t3, h01])
  const mpbBad = Buffer.concat([Buffer.from([2, 2]), t0, h01])

  // BRC-61 Binary CMP (max_height=1, level 1 first then level 0):
  //   height=1
  //   level 1: nLeaves=1 | offset=1, hash=h23
  //   level 0: nLeaves=2 | offset=0, hash=t0 | offset=1, hash=t1
  // For txid=t1 at index=1: sibling at h=0 is offset 0 (t0), sibling at h=1 is offset 1 (h23) -> root4!
  const cmpOk = Buffer.concat([
    Buffer.from([1]),
    Buffer.from([1, 1]), h23,
    Buffer.from([2, 0]), t0, Buffer.from([1]), t1,
  ])
  const cmpBadRoot = Buffer.concat([
    Buffer.from([1]),
    Buffer.from([1, 1]), Buffer.alloc(32, 0xaa),
    Buffer.from([2, 0]), t0, Buffer.from([1]), t1,
  ])

  return [
    ['lm-58-root-4leaf-idx2', unwrap(bend.compute_legacy_merkle_root(u64(2), list(t2), list([list(t3), list(h01)])), xs => Buffer.from(items(xs)).toString('hex')), root4.toString('hex')],
    ['lm-58-root-3leaf-dup-star', unwrap(bend.compute_legacy_merkle_root(u64(2), list(t2), list([list([]), list(h01)])), xs => Buffer.from(items(xs)).toString('hex')), root3.toString('hex')],
    ['lm-58-nonbyte-txid-rejected', unwrap(bend.compute_legacy_merkle_root(u64(2), list([256, ...t2.subarray(1)]), list([list(t3), list(h01)])), () => 'ok'), 'BadHash'],
    ['lm-58-nonbyte-sib-rejected', unwrap(bend.compute_legacy_merkle_root(u64(2), list(t2), list([list([256, ...t3.subarray(1)]), list(h01)])), () => 'ok'), 'BadHash'],
    ['lm-58-verify-hdr4-valid', unwrap(bend.verify_brc58_path_against_header(p58Idx2, list(t2), list(hdr4), false), xs => Buffer.from(items(xs)).toString('hex')), blk4Hash.toString('hex')],
    ['lm-58-verify-dup-hdr3-valid', unwrap(bend.verify_brc58_path_against_header(p58Dup, list(t2), list(hdr3), false), xs => Buffer.from(items(xs)).toString('hex')), blk3Hash.toString('hex')],
    ['lm-58-verify-genesis-pow-valid', unwrap(bend.verify_brc58_path_against_header(p58Genesis, list(GENESIS_TXID), list(GENESIS_HDR), true), xs => Buffer.from(items(xs)).toString('hex')), GENESIS_HASH.toString('hex')],
    ['lm-58-verify-wrong-header-root', unwrap(bend.verify_brc58_path_against_header(p58Idx2, list(t2), list(hdr3), false), () => 'ok'), 'RootMismatch'],
    ['lm-71-verify-mpb-valid', unwrap(bend.verify_brc71_binary_against_header(list(mpbOk), list(t2), list(hdr4), false), xs => Buffer.from(items(xs)).toString('hex')), blk4Hash.toString('hex')],
    ['lm-71-verify-mpb-bad-sib', unwrap(bend.verify_brc71_binary_against_header(list(mpbBad), list(t2), list(hdr4), false), () => 'ok'), 'RootMismatch'],
    ['lm-61-verify-cmp-valid', unwrap(bend.verify_brc61_compound_against_header(list(cmpOk), u64(1), list(t1), list(hdr4), false), xs => Buffer.from(items(xs)).toString('hex')), blk4Hash.toString('hex')],
    ['lm-61-verify-cmp-txid-mismatch', unwrap(bend.verify_brc61_compound_against_header(list(cmpOk), u64(1), list(t0), list(hdr4), false), () => 'ok'), 'PathError/TxidMismatch'],
    ['lm-61-verify-cmp-root-mismatch', unwrap(bend.verify_brc61_compound_against_header(list(cmpBadRoot), u64(1), list(t1), list(hdr4), false), () => 'ok'), 'RootMismatch'],
  ]
}
