import { createHash } from 'node:crypto'

const sha256 = b => createHash('sha256').update(b).digest()
const sha256d = b => sha256(sha256(b))

function buildTx(prevTxid, vout, satoshis, locktime = 0) {
  const b = Buffer.alloc(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 4, 0)
  let o = 0
  b.writeUInt32LE(1, o); o += 4
  b[o++] = 1
  prevTxid.copy(b, o); o += 32
  b.writeUInt32LE(vout, o); o += 4
  b[o++] = 0
  b.writeUInt32LE(0xffffffff, o); o += 4
  b[o++] = 1
  b.writeBigUInt64LE(BigInt(satoshis), o); o += 8
  b[o++] = 0
  b.writeUInt32LE(locktime, o); o += 4
  return b
}

function buildHeaderWithRoot(mroot, nonce = 0) {
  const h = Buffer.alloc(80, 0)
  h.writeUInt32LE(1, 0)
  mroot.copy(h, 36)
  h.writeUInt32LE(1700000000, 68)
  h.writeUInt32LE(0x1d00ffff, 72)
  h.writeUInt32LE(nonce, 76)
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
const GENESIS_MROOT = GENESIS_HDR.subarray(36, 68)

export function txEnvelopesCases(bend, { list, items, u64 }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    const tags = []
    for (let e = r.error; e; e = e.error) tags.push(e.$)
    return tags.join('/')
  }
  const None = { $: 'None' }
  const Some = value => ({ $: 'Some', value })

  const parentTx = buildTx(Buffer.alloc(32, 0x11), 0, 5000, 1)
  const parentTxid = sha256d(parentTx)
  const childTx = buildTx(parentTxid, 0, 4500, 2)
  const childTxid = sha256d(childTx)
  const unrelatedTx = buildTx(Buffer.alloc(32, 0x99), 0, 1000, 3)

  const sib = sha256d(Buffer.from('brc8-sibling'))
  const parentRoot = sha256d(Buffer.concat([parentTxid, sib]))
  const parentHdr = buildHeaderWithRoot(parentRoot)

  const proofParent = { $: 'SpvProofAttachment', root: list(parentRoot), txid: list(parentTxid), height: u64(100) }
  const proofWrongTxid = { $: 'SpvProofAttachment', root: list(parentRoot), txid: list(Buffer.alloc(32, 0x77)), height: u64(100) }
  const proofUnmatchedRoot = { $: 'SpvProofAttachment', root: list(Buffer.alloc(32, 0x88)), txid: list(parentTxid), height: u64(100) }
  const mapiOk = { $: 'MapiResponseAttachment', txid: list(childTxid), payload: list([1, 2, 3]) }
  const mapiBad = { $: 'MapiResponseAttachment', txid: list(parentTxid), payload: list([1, 2, 3]) }

  // Root with SPV proof matching supplied header
  const envProofHdr = {
    $: 'EverettEnvelope',
    rawTx: list(parentTx),
    proof: Some(proofParent),
    mapi: list([]),
    inputs: list([]),
    headers: list([list(parentHdr)]),
    pruned: false,
  }

  // Root with SPV proof verified via supplied BUMP (no headers!)
  const bumpParent = {
    $: 'Bump',
    block_height: u64(100),
    tree_height: 1,
    levels: list([list([
      { $: 'Leaf', offset: u64(0), flags: 2, hash: list(parentTxid) },
      { $: 'Leaf', offset: u64(1), flags: 0, hash: list(sib) },
    ])]),
  }
  const envProofBumpOnly = { ...envProofHdr, headers: list([]) }

  // Genesis PoW check
  const envGenesis = {
    $: 'EverettEnvelope',
    rawTx: list(parentTx),
    proof: Some({ $: 'SpvProofAttachment', root: list(GENESIS_MROOT), txid: list(parentTxid), height: u64(0) }),
    mapi: list([]),
    inputs: list([]),
    headers: list([list(GENESIS_HDR)]),
    pruned: false,
  }
  const badPowHdr = Buffer.from(GENESIS_HDR)
  badPowHdr[76] ^= 1
  const envBadPow = { ...envGenesis, headers: list([list(badPowHdr)]) }

  // 2-level nested Everett envelope: child spends parent, parent has proof
  const parentInput = { $: 'EverettInput', rawTx: list(parentTx), proof: Some(proofParent), mapi: list([]), inputs: list([]) }
  const unrelatedInput = { $: 'EverettInput', rawTx: list(unrelatedTx), proof: Some({ $: 'SpvProofAttachment', root: list(parentRoot), txid: list(sha256d(unrelatedTx)), height: u64(100) }), mapi: list([]), inputs: list([]) }
  const envNestedOk = {
    $: 'EverettEnvelope',
    rawTx: list(childTx),
    proof: None,
    mapi: list([mapiOk]),
    inputs: list([parentInput]),
    headers: list([list(parentHdr)]),
    pruned: false,
  }
  const envNestedMissingParent = { ...envNestedOk, inputs: list([unrelatedInput]) }
  const envNestedBadMapi = { ...envNestedOk, mapi: list([mapiBad]) }
  const envBadProofTxid = { ...envProofHdr, proof: Some(proofWrongTxid) }
  const envUnmatchedRoot = { ...envProofHdr, proof: Some(proofUnmatchedRoot) }
  const envNonByteHdr = { ...envProofHdr, headers: list([list([256, ...parentHdr.subarray(1)])]) }

  // BRC-13 TXO verification cases
  const makeTxo = ({ h = childTxid, inHash = parentTxid, inVout = 0, outVal = 4500 } = {}) => ({
    $: 'Txo',
    tx: { $: 'TxoTx', h: list(h), r: list(childTx) },
    blk: None,
    coinbase: list([]),
    inputs: list([{
      $: 'TxoIn',
      i: 0,
      pushes: list([]),
      s: None,
      str: None,
      op: None,
      e: { $: 'TxoEdgeIn', h: list(inHash), i: inVout, a: None },
    }]),
    outputs: list([{
      $: 'TxoOut',
      i: 0,
      pushes: list([]),
      s: None,
      str: None,
      op: None,
      e: { $: 'TxoEdgeOut', v: u64(outVal), i: 0, a: None },
    }]),
  })

  return [
    ['txe-brc8-proof-header-valid', unwrap(bend.verify_everett_envelope(envProofHdr, list([]), false), xs => Buffer.from(items(xs)).toString('hex')), parentTxid.toString('hex')],
    ['txe-brc8-proof-bump-valid', unwrap(bend.verify_everett_envelope(envProofBumpOnly, list([bumpParent]), false), xs => Buffer.from(items(xs)).toString('hex')), parentTxid.toString('hex')],
    ['txe-brc8-genesis-pow-valid', unwrap(bend.verify_everett_envelope(envGenesis, list([]), true), xs => Buffer.from(items(xs)).toString('hex')), parentTxid.toString('hex')],
    ['txe-brc8-bad-pow-rejected', unwrap(bend.verify_everett_envelope(envBadPow, list([]), true), () => 'ok'), 'InsufficientWork'],
    ['txe-brc8-nested-ancestry-valid', unwrap(bend.verify_everett_envelope(envNestedOk, list([]), false), xs => Buffer.from(items(xs)).toString('hex')), childTxid.toString('hex')],
    ['txe-brc8-missing-parent-rejected', unwrap(bend.verify_everett_envelope(envNestedMissingParent, list([]), false), () => 'ok'), 'MissingParentTx'],
    ['txe-brc8-mapi-txid-mismatch', unwrap(bend.verify_everett_envelope(envNestedBadMapi, list([]), false), () => 'ok'), 'MapiTxidMismatch'],
    ['txe-brc8-proof-txid-mismatch', unwrap(bend.verify_everett_envelope(envBadProofTxid, list([]), false), () => 'ok'), 'ProofTxidMismatch'],
    ['txe-brc8-proof-root-unmatched', unwrap(bend.verify_everett_envelope(envUnmatchedRoot, list([]), false), () => 'ok'), 'ProofRootUnmatched'],
    ['txe-brc8-nonbyte-header-rejected', unwrap(bend.verify_everett_envelope(envNonByteHdr, list([]), false), () => 'ok'), 'Structural/BadHeaderLength'],
    ['txe-brc13-txo-valid', unwrap(bend.verify_txo(makeTxo()), xs => Buffer.from(items(xs)).toString('hex')), childTxid.toString('hex')],
    ['txe-brc13-txo-txid-mismatch', unwrap(bend.verify_txo(makeTxo({ h: Buffer.alloc(32, 0xaa) })), () => 'ok'), 'TxidMismatch'],
    ['txe-brc13-txo-input-mismatch', unwrap(bend.verify_txo(makeTxo({ inHash: Buffer.alloc(32, 0xbb) })), () => 'ok'), 'InputMismatch'],
    ['txe-brc13-txo-output-mismatch', unwrap(bend.verify_txo(makeTxo({ outVal: 9999 })), () => 'ok'), 'OutputMismatch'],
    ['txe-brc13-txo-nonbyte-hash', unwrap(bend.verify_txo(makeTxo({ h: [256, ...childTxid.subarray(1)] })), () => 'ok'), 'TxoStructural/TxHashLength'],
  ]
}
