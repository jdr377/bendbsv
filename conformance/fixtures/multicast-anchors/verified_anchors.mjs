import { createHash } from 'node:crypto'

const MAGIC = Buffer.from([0xe3, 0xe1, 0xf3, 0xe8])
const PROTO = Buffer.from([0x02, 0xbf])
const sha256d = b => createHash('sha256').update(createHash('sha256').update(b).digest()).digest()

function buildMinimalTx(locktime = 0) {
  const b = Buffer.alloc(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 4, 0)
  let o = 0
  b.writeUInt32LE(1, o); o += 4 // version
  b[o++] = 1 // 1 input
  b.fill(0x22, o, o + 32); o += 32 // prev txid
  b.writeUInt32LE(0, o); o += 4 // vout
  b[o++] = 0 // scriptSig len
  b.writeUInt32LE(0xffffffff, o); o += 4 // sequence
  b[o++] = 1 // 1 output
  b.writeBigUInt64LE(1000n, o); o += 8 // satoshis
  b[o++] = 0 // scriptPubKey len
  b.writeUInt32LE(locktime, o); o += 4
  return b
}

function buildFrame92(frameVer, b7, a32, payload) {
  const hdr = Buffer.alloc(92, 0)
  MAGIC.copy(hdr, 0)
  PROTO.copy(hdr, 4)
  hdr[6] = frameVer
  hdr[7] = b7
  a32.copy(hdr, 8)
  hdr.writeUInt32BE(payload.length, 88)
  return Buffer.concat([hdr, payload])
}

// Real Bitcoin mainnet genesis block header (80 bytes, PoW verified against 0x1d00ffff)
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

function buildChildHeader(prevHash, nonce = 7) {
  const h = Buffer.alloc(80, 0)
  h.writeUInt32LE(1, 0)
  prevHash.copy(h, 4)
  sha256d(Buffer.from('child-merkle-' + nonce)).copy(h, 36)
  h.writeUInt32LE(1700000000, 68)
  h.writeUInt32LE(0x1d00ffff, 72)
  h.writeUInt32LE(nonce, 76)
  return h
}

export function multicastAnchorsCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const anchorTx = buildMinimalTx(1)
  const anchorTxid = sha256d(anchorTx)
  const anchorValid = buildFrame92(0x06, 0x00, anchorTxid, anchorTx)
  const anchorBadHash = buildFrame92(0x06, 0x00, Buffer.alloc(32, 0xaa), anchorTx)
  const anchorBadTx = buildFrame92(0x06, 0x00, sha256d(Buffer.from([1, 2, 3])), Buffer.from([1, 2, 3]))
  const anchorNonByte = [256, ...anchorValid.subarray(1)]

  const cbTx = buildMinimalTx(2)
  const cbTxid = sha256d(cbTx)
  const cbValid = buildFrame92(0x04, 0x02, cbTxid, cbTx)
  const cbBadHash = buildFrame92(0x04, 0x02, Buffer.alloc(32, 0xbb), cbTx)

  const bhGenesis = buildFrame92(0x07, 0x00, GENESIS_HASH, GENESIS_HDR)
  const badPowHdr = Buffer.from(GENESIS_HDR)
  badPowHdr[76] ^= 0x01
  const bhBadPow = buildFrame92(0x07, 0x00, sha256d(badPowHdr), badPowHdr)
  const bhBadHash = buildFrame92(0x07, 0x00, Buffer.alloc(32, 0xcc), GENESIS_HDR)

  const hdr2 = buildChildHeader(GENESIS_HASH, 42)
  const hdr2Hash = sha256d(hdr2)
  const hdr2Broken = buildChildHeader(Buffer.alloc(32, 0xee), 42)
  const stream2Ok = Buffer.concat([GENESIS_HDR, hdr2])
  const stream2Broken = Buffer.concat([GENESIS_HDR, hdr2Broken])
  const streamNonByte = [256, ...GENESIS_HDR.subarray(1)]

  const None = { $: 'None' }
  const Some = value => ({ $: 'Some', value })

  return [
    ['mc-anch-134-valid', unwrap(bend.verify_anchor_frame(list(anchorValid)), v => Buffer.from(items(v.a32)).toString('hex')), anchorTxid.toString('hex')],
    ['mc-anch-134-hash-mismatch', unwrap(bend.verify_anchor_frame(list(anchorBadHash)), () => 'ok'), 'HashMismatch'],
    ['mc-anch-134-bad-tx', unwrap(bend.verify_anchor_frame(list(anchorBadTx)), () => 'ok'), 'BadTransaction'],
    ['mc-anch-134-nonbyte', unwrap(bend.verify_anchor_frame(list(anchorNonByte)), () => 'ok'), 'InvalidByteDomain'],
    ['mc-anch-133-valid', unwrap(bend.verify_coinbase_frame(list(cbValid)), v => Buffer.from(items(v.a32)).toString('hex')), cbTxid.toString('hex')],
    ['mc-anch-133-hash-mismatch', unwrap(bend.verify_coinbase_frame(list(cbBadHash)), () => 'ok'), 'HashMismatch'],
    ['mc-anch-135-genesis-pow-valid', unwrap(bend.verify_block_header_frame(list(bhGenesis), true), h => h.nonce), 0x7c2bac1d],
    ['mc-anch-135-bad-pow-rejected', unwrap(bend.verify_block_header_frame(list(bhBadPow), true), () => 'ok'), 'InsufficientWork'],
    ['mc-anch-135-nopow-hash-valid', unwrap(bend.verify_block_header_frame(list(bhBadPow), false), h => h.version), 1],
    ['mc-anch-135-hash-mismatch', unwrap(bend.verify_block_header_frame(list(bhBadHash), false), () => 'ok'), 'HashMismatch'],
    ['mc-anch-135-stream-chain-2-ok', unwrap(bend.verify_header_stream_chain(list(stream2Ok), Some(list(Buffer.alloc(32, 0))), false), xs => Buffer.from(items(xs)).toString('hex')), hdr2Hash.toString('hex')],
    ['mc-anch-135-stream-chain-broken', unwrap(bend.verify_header_stream_chain(list(stream2Broken), None, false), () => 'ok'), 'BrokenChainLink'],
    ['mc-anch-135-stream-pow-genesis', unwrap(bend.verify_header_stream_chain(list(GENESIS_HDR), None, true), xs => Buffer.from(items(xs)).toString('hex')), GENESIS_HASH.toString('hex')],
    ['mc-anch-135-stream-decision-nonbyte', bend.mc135_stream_header_decision(list(streamNonByte)), 'rejected:byte-domain'],
  ]
}
