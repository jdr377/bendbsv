#!/usr/bin/env node
/**
 * Independent Node 22 oracle generating real-curve, real-BIP-143 FORKID,
 * real-Script, real-BRC-30 EF, real-BRC-42, and real-BRC-251/252/253/255
 * conformance fixtures for pkgs/protocols/native_assets_validate.bend.
 */
import crypto from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))

// ---- secp256k1 BigInt arithmetic ----
const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n
const HALF_N = N >> 1n
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n

const mod = (a, m) => ((a % m) + m) % m
function modPow(b, e, m) {
  let r = 1n
  b = mod(b, m)
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m
    b = (b * b) % m
    e >>= 1n
  }
  return r
}
const modInv = (a, m) => modPow(a, m - 2n, m)

function ptAdd(A, B) {
  if (!A) return B
  if (!B) return A
  const [x1, y1] = A, [x2, y2] = B
  if (x1 === x2) {
    if (mod(y1 + y2, P) === 0n) return null
    const l = mod(3n * x1 * x1 * modInv(2n * y1, P), P)
    const x3 = mod(l * l - 2n * x1, P)
    return [x3, mod(l * (x1 - x3) - y1, P)]
  }
  const l = mod((y2 - y1) * modInv(x2 - x1, P), P)
  const x3 = mod(l * l - x1 - x2, P)
  return [x3, mod(l * (x1 - x3) - y1, P)]
}

function ptMul(k, pt = [GX, GY]) {
  let res = null, add = pt
  let s = mod(k, N)
  while (s > 0n) {
    if (s & 1n) res = ptAdd(res, add)
    add = ptAdd(add, add)
    s >>= 1n
  }
  return res
}

function bigToBuf32(x) {
  return Buffer.from(x.toString(16).padStart(64, '0'), 'hex')
}
function bufToBig(b) {
  return BigInt('0x' + b.toString('hex'))
}
function compressPoint([x, y]) {
  return Buffer.concat([Buffer.from([y & 1n ? 0x03 : 0x02]), bigToBuf32(x)])
}
const pubFromPriv = (priv) => compressPoint(ptMul(priv))

// ---- Hashing ----
const sha256 = (b) => crypto.createHash('sha256').update(b).digest()
const sha256d = (b) => sha256(sha256(b))
const hash160 = (b) => crypto.createHash('ripemd160').update(sha256(b)).digest()
const hmacSha256 = (key, msg) => crypto.createHmac('sha256', key).update(msg).digest()

// ---- RFC 6979 deterministic low-S DER ECDSA ----
function rfc6979Nonce(privBig, msgHash32) {
  const x = bigToBuf32(privBig)
  let h1 = bufToBig(msgHash32) % N
  const h1Buf = bigToBuf32(h1)
  let V = Buffer.alloc(32, 0x01)
  let K = Buffer.alloc(32, 0x00)
  K = hmacSha256(K, Buffer.concat([V, Buffer.from([0x00]), x, h1Buf]))
  V = hmacSha256(K, V)
  K = hmacSha256(K, Buffer.concat([V, Buffer.from([0x01]), x, h1Buf]))
  V = hmacSha256(K, V)
  for (let i = 0; i < 64; i++) {
    V = hmacSha256(K, V)
    const k = bufToBig(V)
    if (k >= 1n && k < N) return k
    K = hmacSha256(K, Buffer.concat([V, Buffer.from([0x00])]))
    V = hmacSha256(K, V)
  }
  throw new Error('RFC6979 failed')
}

function encodeDerInt(v) {
  let hex = v.toString(16)
  if (hex.length % 2) hex = '0' + hex
  let buf = Buffer.from(hex, 'hex')
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf])
  return Buffer.concat([Buffer.from([0x02, buf.length]), buf])
}

function ecdsaSignLowSDer(privBig, digest32) {
  const z = bufToBig(digest32) % N
  const k = rfc6979Nonce(privBig, digest32)
  const [rx] = ptMul(k)
  const r = rx % N
  let s = mod(modInv(k, N) * (z + r * privBig), N)
  if (s > HALF_N) s = N - s
  const rDer = encodeDerInt(r)
  const sDer = encodeDerInt(s)
  const body = Buffer.concat([rDer, sDer])
  return Buffer.concat([Buffer.from([0x30, body.length]), body])
}

// ---- BRC-42 anyone key derivation ----
function deriveBrc42Anyone(issuerPriv, invoiceStr) {
  const sharedSec = pubFromPriv(issuerPriv) // priv_issuer * G (since anyone pub == G, priv == 1)
  const offsetBuf = hmacSha256(sharedSec, Buffer.from(invoiceStr, 'utf8'))
  const offset = bufToBig(offsetBuf) % N
  const childPriv = mod(issuerPriv + offset, N)
  return { priv: childPriv, pub: pubFromPriv(childPriv), offsetBuf }
}

// ---- Script & wire helpers ----
function u16le(n) { const b = Buffer.alloc(2); b.writeUInt16LE(n, 0); return b }
function u32le(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b }
function u64le(n) { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n), 0); return b }

function varint(n) {
  if (n < 0xfd) return Buffer.from([n])
  if (n <= 0xffff) return Buffer.concat([Buffer.from([0xfd]), u16le(n)])
  return Buffer.concat([Buffer.from([0xfe]), u32le(n)])
}

function pushData(buf) {
  const len = buf.length
  if (len === 0) return Buffer.from([0x00])
  if (len === 1 && buf[0] >= 1 && buf[0] <= 16) return Buffer.from([0x50 + buf[0]])
  if (len <= 75) return Buffer.concat([Buffer.from([len]), buf])
  if (len <= 0xff) return Buffer.concat([Buffer.from([0x4c, len]), buf])
  return Buffer.concat([Buffer.from([0x4d]), u16le(len), buf])
}

function scriptNumBytes(v) {
  let n = BigInt(v)
  if (n === 0n) return Buffer.alloc(0)
  const bytes = []
  while (n > 0n) {
    bytes.push(Number(n & 0xffn))
    n >>= 8n
  }
  if (bytes[bytes.length - 1] & 0x80) bytes.push(0x00)
  return Buffer.from(bytes)
}

function pushNum(v) {
  const n = BigInt(v)
  if (n === 0n) return Buffer.from([0x00])
  if (n >= 1n && n <= 16n) return Buffer.from([0x50 + Number(n)])
  return pushData(scriptNumBytes(n))
}

// BRC-255 / BRC-253 script builders
const bntClause = (holderPub) => Buffer.concat([pushData(holderPub), Buffer.from([0xac])])
const iptClause = (holderPub, issuerKeyPub, releaseHash20) => Buffer.concat([
  pushData(holderPub), Buffer.from([0xad, 0x63]),
  pushData(issuerKeyPub), Buffer.from([0xac, 0x67, 0xa9]),
  pushData(releaseHash20), Buffer.from([0x87, 0x68]),
])

const deployScript = (markerStr, supply, payloadBuf, clause) => Buffer.concat([
  pushData(Buffer.from(markerStr, 'ascii')),
  pushNum(supply),
  pushData(payloadBuf),
  Buffer.from([0x6d, 0x75]),
  clause,
])

const heldScript = (markerStr, assetId20, amount, clause) => Buffer.concat([
  pushData(Buffer.concat([Buffer.from(markerStr, 'ascii'), assetId20])),
  pushNum(amount),
  Buffer.from([0x6d]),
  clause,
])

const cappedAuthScript = (markerStr, assetId20, unitsIssued, membersIssued, clause) => Buffer.concat([
  pushData(Buffer.concat([Buffer.from(markerStr, 'ascii'), assetId20])),
  Buffer.from([0x00]),
  pushNum(unitsIssued),
  pushNum(membersIssued),
  Buffer.from([0x6d, 0x6d]),
  clause,
])

// ---- Transaction & BIP-143 FORKID Sighash + BRC-30 EF ----
function serializeRawTx(tx) {
  const parts = [u32le(tx.version), varint(tx.inputs.length)]
  for (const inp of tx.inputs) {
    parts.push(inp.prevTxid, u32le(inp.vout), varint(inp.scriptSig.length), inp.scriptSig, u32le(inp.sequence))
  }
  parts.push(varint(tx.outputs.length))
  for (const out of tx.outputs) {
    parts.push(u64le(out.satoshis), varint(out.scriptPubKey.length), out.scriptPubKey)
  }
  parts.push(u32le(tx.locktime))
  return Buffer.concat(parts)
}

function serializeEfTx(tx) {
  const parts = [u32le(tx.version), Buffer.from([0, 0, 0, 0, 0, 0xef]), varint(tx.inputs.length)]
  for (const inp of tx.inputs) {
    parts.push(
      inp.prevTxid, u32le(inp.vout),
      varint(inp.scriptSig.length), inp.scriptSig,
      u32le(inp.sequence),
      u64le(inp.prevSatoshis),
      varint(inp.prevScriptPubKey.length), inp.prevScriptPubKey
    )
  }
  parts.push(varint(tx.outputs.length))
  for (const out of tx.outputs) {
    parts.push(u64le(out.satoshis), varint(out.scriptPubKey.length), out.scriptPubKey)
  }
  parts.push(u32le(tx.locktime))
  return Buffer.concat(parts)
}

const txidInternal = (tx) => sha256d(serializeRawTx(tx))

function bip143Sighash(tx, inputIndex, sighashType) {
  const inp = tx.inputs[inputIndex]
  const anyoneCanPay = (sighashType & 0x80) !== 0
  const base = sighashType & 0x1f
  const hashPrevouts = anyoneCanPay
    ? Buffer.alloc(32)
    : sha256d(Buffer.concat(tx.inputs.map(i => Buffer.concat([i.prevTxid, u32le(i.vout)]))))
  const hashSequence = (anyoneCanPay || base === 2 || base === 3)
    ? Buffer.alloc(32)
    : sha256d(Buffer.concat(tx.inputs.map(i => u32le(i.sequence))))
  let hashOutputs
  if (base === 2) {
    hashOutputs = Buffer.alloc(32)
  } else if (base === 3) {
    if (inputIndex < tx.outputs.length) {
      const o = tx.outputs[inputIndex]
      hashOutputs = sha256d(Buffer.concat([u64le(o.satoshis), varint(o.scriptPubKey.length), o.scriptPubKey]))
    } else {
      hashOutputs = Buffer.alloc(32)
    }
  } else {
    hashOutputs = sha256d(Buffer.concat(tx.outputs.map(o =>
      Buffer.concat([u64le(o.satoshis), varint(o.scriptPubKey.length), o.scriptPubKey])
    )))
  }
  const preimage = Buffer.concat([
    u32le(tx.version),
    hashPrevouts,
    hashSequence,
    inp.prevTxid, u32le(inp.vout),
    varint(inp.prevScriptPubKey.length), inp.prevScriptPubKey,
    u64le(inp.prevSatoshis),
    u32le(inp.sequence),
    hashOutputs,
    u32le(tx.locktime),
    u32le(sighashType),
  ])
  return sha256d(preimage)
}

function signInputP2pk(tx, inputIndex, privBig, sighashType = 0x41) {
  const digest = bip143Sighash(tx, inputIndex, sighashType)
  const sig = Buffer.concat([ecdsaSignLowSDer(privBig, digest), Buffer.from([sighashType])])
  return pushData(sig)
}

function signInputIptIssuerBranch(tx, inputIndex, issuerPriv, holderPriv, holderSighash = 0xc1) {
  const issDigest = bip143Sighash(tx, inputIndex, 0x41)
  const issSig = Buffer.concat([ecdsaSignLowSDer(issuerPriv, issDigest), Buffer.from([0x41])])
  const hDigest = bip143Sighash(tx, inputIndex, holderSighash)
  const hSig = Buffer.concat([ecdsaSignLowSDer(holderPriv, hDigest), Buffer.from([holderSighash])])
  return Buffer.concat([pushData(issSig), Buffer.from([0x51]), pushData(hSig)])
}

function flipLastSigByte(scriptSig) {
  const b = Buffer.from(scriptSig)
  // Flip one bit inside the DER signature bytes (before the trailing sighash byte)
  if (b.length >= 4) b[b.length - 3] ^= 0x01
  return b
}

// ---- Deterministic key material ----
const issuerIdPriv = 0x11223344556677889900aabbccddeeff11223344556677889900aabbccddee01n
const issuerIdPub = pubFromPriv(issuerIdPriv)
const otherIssuerIdPriv = 0x223344556677889900aabbccddeeff11223344556677889900aabbccddeeff02n
const otherIssuerIdPub = pubFromPriv(otherIssuerIdPriv)

const bntIssuerKey = deriveBrc42Anyone(issuerIdPriv, '2-bnt issuer-1')
const iptIssuerKey = deriveBrc42Anyone(issuerIdPriv, '2-ipt issuer-1')
const iptDecisionKey = deriveBrc42Anyone(issuerIdPriv, '2-ipt decision-1')
const otherIptDecisionKey = deriveBrc42Anyone(otherIssuerIdPriv, '2-ipt decision-1')

const alicePriv = 0x3344556677889900aabbccddeeff11223344556677889900aabbccddeeff0003n
const alicePub = pubFromPriv(alicePriv)
const bobPriv = 0x44556677889900aabbccddeeff11223344556677889900aabbccddeeff000004n
const bobPub = pubFromPriv(bobPriv)
const carolPriv = 0x556677889900aabbccddeeff11223344556677889900aabbccddeeff00000005n
const carolPub = pubFromPriv(carolPriv)
const authPriv = 0x6677889900aabbccddeeff11223344556677889900aabbccddeeff0000000006n
const authPub = pubFromPriv(authPriv)

const dummyFundTxid = Buffer.from('aa'.repeat(32), 'hex')
const deployPayload = Buffer.from('a1646d6f6465646f70656e', 'hex') // tiny valid CBOR-like payload bytes
const releasePreimage = Buffer.from('ipt-release-secret-preimage-v1', 'utf8')
const releaseHash = hash160(releasePreimage)
const altReleaseHash = hash160(Buffer.from('different-release-secret', 'utf8'))

const fixtures = []
const hex = (b) => b.toString('hex')
const utf8Hex = (s) => Buffer.from(s, 'utf8').toString('hex')
const u32Hex = (n) => hex(u32le(n))
const u64Hex = (n) => BigInt(n).toString(16).padStart(16, '0')
const addFix = (id, capability, args, value) => fixtures.push({ id, capability, args, expected: { kind: 'value', value } })

// ============================================================================
// 1. Capabilities inventory
// ============================================================================
addFix(
  'capabilities-v1',
  'capabilities',
  [],
  `v=00000001|classes=bnt,ipt|modes=bnt-walk-v1,ipt-accepted-v1,bnt-step-1-commitment-only|stmt=${utf8Hex('ipt\nv1')}|skip=false`
)

// ============================================================================
// 2. BNT full lineage walk (2-hop fixed supply + capped mint + negatives)
// ============================================================================
function buildBntDeploy(supply, holderPub, issuerPrivToSign, issuerKeyPubInLock) {
  const tx = {
    version: 1,
    inputs: [{
      prevTxid: dummyFundTxid,
      vout: 0,
      scriptSig: Buffer.alloc(0),
      sequence: 0xffffffff,
      prevSatoshis: 1000n,
      prevScriptPubKey: bntClause(issuerKeyPubInLock),
    }],
    outputs: [{
      satoshis: 1n,
      scriptPubKey: deployScript('bnt', supply, deployPayload, bntClause(holderPub)),
    }],
    locktime: 0,
  }
  tx.inputs[0].scriptSig = signInputP2pk(tx, 0, issuerPrivToSign, 0x41)
  return tx
}

const bntDeployTx = buildBntDeploy(1000, alicePub, bntIssuerKey.priv, bntIssuerKey.pub)
const bntDeployEf = serializeEfTx(bntDeployTx)
const bntDeployTxid = txidInternal(bntDeployTx)
const bntAssetId = hash160(Buffer.concat([bntDeployTxid, Buffer.from([0])]))

// Hop 1: Alice splits 1000 -> Bob 600 + Carol 400
const bntHop1 = {
  version: 1,
  inputs: [{
    prevTxid: bntDeployTxid,
    vout: 0,
    scriptSig: Buffer.alloc(0),
    sequence: 0xffffffff,
    prevSatoshis: 1n,
    prevScriptPubKey: bntDeployTx.outputs[0].scriptPubKey,
  }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('bnt', bntAssetId, 600, bntClause(bobPub)) },
    { satoshis: 1n, scriptPubKey: heldScript('bnt', bntAssetId, 400, bntClause(carolPub)) },
  ],
  locktime: 0,
}
bntHop1.inputs[0].scriptSig = signInputP2pk(bntHop1, 0, alicePriv, 0x41)
const bntHop1Ef = serializeEfTx(bntHop1)
const bntHop1Txid = txidInternal(bntHop1)

// Hop 2: Bob transfers 600 -> Carol 250 + Alice 350
const bntHop2 = {
  version: 1,
  inputs: [{
    prevTxid: bntHop1Txid,
    vout: 0,
    scriptSig: Buffer.alloc(0),
    sequence: 0xffffffff,
    prevSatoshis: 1n,
    prevScriptPubKey: bntHop1.outputs[0].scriptPubKey,
  }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('bnt', bntAssetId, 250, bntClause(carolPub)) },
    { satoshis: 1n, scriptPubKey: heldScript('bnt', bntAssetId, 350, bntClause(alicePub)) },
  ],
  locktime: 0,
}
bntHop2.inputs[0].scriptSig = signInputP2pk(bntHop2, 0, bobPriv, 0x41)
const bntHop2Ef = serializeEfTx(bntHop2)
const bntHop2Txid = txidInternal(bntHop2)

const bntArgs = (depEf, pkgEfs, opts = {}) => [
  hex(depEf),
  u32Hex(opts.vout ?? 0),
  u32Hex(opts.ver ?? 1),
  u32Hex(opts.cls ?? 0),
  hex(opts.issId ?? issuerIdPub),
  u32Hex(opts.isItem ?? 0),
  u32Hex(opts.hasAuth ?? 0),
  u32Hex(opts.hasMax ?? 0),
  u32Hex(opts.maxLo ?? 0),
  u32Hex(opts.maxHi ?? 0),
  u32Hex(opts.maxHops ?? 8),
  ...pkgEfs.map(hex),
]

addFix(
  'bnt-walk-valid-2hop',
  'bnt_walk',
  bntArgs(bntDeployEf, [bntHop2Ef, bntHop1Ef]),
  `ok:bnt:${hex(bntAssetId)}:${hex(bntHop2Txid)}:2:${u64Hex(600)}:bnt-walk-v1`
)

// Item NFT (supply = 1 via OP_1, held transfer amount = 1 via OP_1) — regression for bsv-8619
const itemDeployTx = buildBntDeploy(1, alicePub, bntIssuerKey.priv, bntIssuerKey.pub)
const itemDeployEf = serializeEfTx(itemDeployTx)
const itemDeployTxid = txidInternal(itemDeployTx)
const itemAssetId = hash160(Buffer.concat([itemDeployTxid, Buffer.from([0])]))
const itemTransferTx = {
  version: 1,
  inputs: [{
    prevTxid: itemDeployTxid,
    vout: 0,
    scriptSig: Buffer.alloc(0),
    sequence: 0xffffffff,
    prevSatoshis: 1n,
    prevScriptPubKey: itemDeployTx.outputs[0].scriptPubKey,
  }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('bnt', itemAssetId, 1, bntClause(bobPub)) },
  ],
  locktime: 0,
}
itemTransferTx.inputs[0].scriptSig = signInputP2pk(itemTransferTx, 0, alicePriv, 0x41)
const itemTransferEf = serializeEfTx(itemTransferTx)
const itemTransferTxid = txidInternal(itemTransferTx)

addFix(
  'bnt-walk-valid-item-nft-op1',
  'bnt_walk',
  bntArgs(itemDeployEf, [itemTransferEf], { isItem: 1 }),
  `ok:bnt:${hex(itemAssetId)}:${hex(itemTransferTxid)}:1:${u64Hex(1)}:bnt-walk-v1`
)

// Capped authority deploy (initial 100, max 500) + mint +150 -> total units 250
const capDeployTx = buildBntDeploy(100, authPub, bntIssuerKey.priv, bntIssuerKey.pub)
const capDeployEf = serializeEfTx(capDeployTx)
const capDeployTxid = txidInternal(capDeployTx)
const capAssetId = hash160(Buffer.concat([capDeployTxid, Buffer.from([0])]))

const capMintTx = {
  version: 1,
  inputs: [{
    prevTxid: capDeployTxid,
    vout: 0,
    scriptSig: Buffer.alloc(0),
    sequence: 0xffffffff,
    prevSatoshis: 1n,
    prevScriptPubKey: capDeployTx.outputs[0].scriptPubKey,
  }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('bnt', capAssetId, 250, bntClause(bobPub)) },
    { satoshis: 1n, scriptPubKey: cappedAuthScript('bnt', capAssetId, 250, 0, bntClause(authPub)) },
  ],
  locktime: 0,
}
capMintTx.inputs[0].scriptSig = signInputP2pk(capMintTx, 0, authPriv, 0x41)
const capMintEf = serializeEfTx(capMintTx)
const capMintTxid = txidInternal(capMintTx)

addFix(
  'bnt-walk-valid-capped-mint',
  'bnt_walk',
  bntArgs(capDeployEf, [capMintEf], { hasAuth: 1, hasMax: 1, maxLo: 500 }),
  `ok:bnt:${hex(capAssetId)}:${hex(capMintTxid)}:1:${u64Hex(250)}:bnt-walk-v1`
)

// Cap exceeded: minting +401 (total 501 > max 500)
const capOverTx = {
  version: 1,
  inputs: [{
    prevTxid: capDeployTxid,
    vout: 0,
    scriptSig: Buffer.alloc(0),
    sequence: 0xffffffff,
    prevSatoshis: 1n,
    prevScriptPubKey: capDeployTx.outputs[0].scriptPubKey,
  }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('bnt', capAssetId, 501, bntClause(bobPub)) },
    { satoshis: 1n, scriptPubKey: cappedAuthScript('bnt', capAssetId, 501, 0, bntClause(authPub)) },
  ],
  locktime: 0,
}
capOverTx.inputs[0].scriptSig = signInputP2pk(capOverTx, 0, authPriv, 0x41)
addFix(
  'bnt-walk-reject-cap-exceeded',
  'bnt_walk',
  bntArgs(capDeployEf, [serializeEfTx(capOverTx)], { hasAuth: 1, hasMax: 1, maxLo: 500 }),
  'err:CapExceeded'
)

// Bad deploy issuer sig
const badSigDeployTx = structuredClone(bntDeployTx)
badSigDeployTx.inputs[0].prevTxid = bntDeployTx.inputs[0].prevTxid
badSigDeployTx.inputs[0].prevScriptPubKey = bntDeployTx.inputs[0].prevScriptPubKey
badSigDeployTx.outputs[0].scriptPubKey = bntDeployTx.outputs[0].scriptPubKey
badSigDeployTx.inputs[0].scriptSig = flipLastSigByte(bntDeployTx.inputs[0].scriptSig)
addFix(
  'bnt-walk-reject-deploy-bad-issuer-sig',
  'bnt_walk',
  bntArgs(serializeEfTx(badSigDeployTx), [bntHop1Ef]),
  'err:DeployIssuerSigFailed'
)

// Wrong issuer identity
addFix(
  'bnt-walk-reject-deploy-wrong-issuer-key',
  'bnt_walk',
  bntArgs(bntDeployEf, [bntHop1Ef], { issId: otherIssuerIdPub }),
  'err:DeployIssuerSigFailed'
)

// Bad holder sig on hop2
const badHolderHop2 = {
  ...bntHop2,
  inputs: [{ ...bntHop2.inputs[0], scriptSig: flipLastSigByte(bntHop2.inputs[0].scriptSig) }],
}
addFix(
  'bnt-walk-reject-holder-bad-sig',
  'bnt_walk',
  bntArgs(bntDeployEf, [serializeEfTx(badHolderHop2), bntHop1Ef]),
  'err:ScriptVerificationFailed'
)

// Conservation violation (outputs 601 > inputs 600)
const badConsHop2 = {
  version: 1,
  inputs: [{
    prevTxid: bntHop1Txid, vout: 0, scriptSig: Buffer.alloc(0), sequence: 0xffffffff,
    prevSatoshis: 1n, prevScriptPubKey: bntHop1.outputs[0].scriptPubKey,
  }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('bnt', bntAssetId, 251, bntClause(carolPub)) },
    { satoshis: 1n, scriptPubKey: heldScript('bnt', bntAssetId, 350, bntClause(alicePub)) },
  ],
  locktime: 0,
}
badConsHop2.inputs[0].scriptSig = signInputP2pk(badConsHop2, 0, bobPriv, 0x41)
addFix(
  'bnt-walk-reject-conservation-violation',
  'bnt_walk',
  bntArgs(bntDeployEf, [serializeEfTx(badConsHop2), bntHop1Ef]),
  'err:ConservationViolation'
)

// Missing ancestor (hop2 without hop1)
addFix(
  'bnt-walk-reject-missing-ancestor',
  'bnt_walk',
  bntArgs(bntDeployEf, [bntHop2Ef]),
  'err:MissingDependencyTx'
)

// Fabricated EF claimed prevout (prevSatoshis=2 instead of 1)
const badClaimHop2 = {
  version: 1,
  inputs: [{
    prevTxid: bntHop1Txid, vout: 0, scriptSig: Buffer.alloc(0), sequence: 0xffffffff,
    prevSatoshis: 2n, prevScriptPubKey: bntHop1.outputs[0].scriptPubKey,
  }],
  outputs: bntHop2.outputs,
  locktime: 0,
}
badClaimHop2.inputs[0].scriptSig = signInputP2pk(badClaimHop2, 0, bobPriv, 0x41)
addFix(
  'bnt-walk-reject-claimed-prevout-mismatch',
  'bnt_walk',
  bntArgs(bntDeployEf, [serializeEfTx(badClaimHop2), bntHop1Ef]),
  'err:ClaimedPrevoutMismatch'
)

// Deploy submitted as subject
addFix(
  'bnt-walk-reject-deploy-as-subject',
  'bnt_walk',
  bntArgs(bntDeployEf, [bntDeployEf]),
  'err:DeployNotTransfer'
)

// Walk limit exceeded (maxHops = 1 on 2-hop chain)
addFix(
  'bnt-walk-reject-walk-limit',
  'bnt_walk',
  bntArgs(bntDeployEf, [bntHop2Ef, bntHop1Ef], { maxHops: 1 }),
  'err:WalkLimitExceeded'
)

// Unsupported version (ver = 2)
addFix(
  'bnt-walk-reject-unsupported-version',
  'bnt_walk',
  bntArgs(bntDeployEf, [bntHop1Ef], { ver: 2 }),
  'err:UnsupportedAssetVersion'
)

// Class mismatch (Ipt policy passed to BNT walk)
addFix(
  'bnt-walk-reject-class-mismatch',
  'bnt_walk',
  bntArgs(bntDeployEf, [bntHop1Ef], { cls: 1 }),
  'err:ClassMismatch'
)

// Duplicate input
const dupInpTx = {
  version: 1,
  inputs: [bntHop1.inputs[0], bntHop1.inputs[0]],
  outputs: bntHop1.outputs,
  locktime: 0,
}
addFix(
  'bnt-walk-reject-duplicate-input',
  'bnt_walk',
  bntArgs(bntDeployEf, [serializeEfTx(dupInpTx)]),
  'err:DuplicateInput'
)

// ============================================================================
// 3. IPT live countersigned transfer (BRC-253 §§2, 3, 11)
// ============================================================================
const iptDeployTx = {
  version: 1,
  inputs: [{
    prevTxid: dummyFundTxid,
    vout: 1,
    scriptSig: Buffer.alloc(0),
    sequence: 0xffffffff,
    prevSatoshis: 1000n,
    prevScriptPubKey: bntClause(iptIssuerKey.pub),
  }],
  outputs: [{
    satoshis: 1n,
    scriptPubKey: deployScript('ipt', 1000, deployPayload, iptClause(alicePub, iptIssuerKey.pub, releaseHash)),
  }],
  locktime: 0,
}
iptDeployTx.inputs[0].scriptSig = signInputP2pk(iptDeployTx, 0, iptIssuerKey.priv, 0x41)
const iptDeployEf = serializeEfTx(iptDeployTx)
const iptDeployTxid = txidInternal(iptDeployTx)
const iptAssetId = hash160(Buffer.concat([iptDeployTxid, Buffer.from([0])]))

const iptTransferTx = {
  version: 1,
  inputs: [{
    prevTxid: iptDeployTxid,
    vout: 0,
    scriptSig: Buffer.alloc(0),
    sequence: 0xffffffff,
    prevSatoshis: 1n,
    prevScriptPubKey: iptDeployTx.outputs[0].scriptPubKey,
  }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('ipt', iptAssetId, 700, iptClause(bobPub, iptIssuerKey.pub, releaseHash)) },
    { satoshis: 1n, scriptPubKey: heldScript('ipt', iptAssetId, 300, iptClause(alicePub, iptIssuerKey.pub, releaseHash)) },
  ],
  locktime: 0,
}
iptTransferTx.inputs[0].scriptSig = signInputIptIssuerBranch(iptTransferTx, 0, iptIssuerKey.priv, alicePriv, 0xc1)
const iptTransferEf = serializeEfTx(iptTransferTx)
const iptTransferTxid = txidInternal(iptTransferTx)

const iptArgs = (depEf, txEf, opts = {}) => [
  hex(depEf),
  u32Hex(opts.vout ?? 0),
  u32Hex(opts.ver ?? 1),
  u32Hex(opts.cls ?? 1),
  hex(opts.issId ?? issuerIdPub),
  u32Hex(opts.isItem ?? 0),
  u32Hex(opts.hasAuth ?? 0),
  u32Hex(opts.hasMax ?? 0),
  u32Hex(opts.maxLo ?? 0),
  u32Hex(opts.maxHi ?? 0),
  hex(txEf),
]

addFix(
  'ipt-live-valid-countersigned',
  'ipt_transfer',
  iptArgs(iptDeployEf, iptTransferEf),
  `ok:ipt:${hex(iptAssetId)}:${hex(iptTransferTxid)}:1:${u64Hex(1000)}:ipt-accepted-v1`
)

// Tampered issuer countersig
const iptBadIssTx = {
  ...iptTransferTx,
  inputs: [{
    ...iptTransferTx.inputs[0],
    scriptSig: (() => {
      const b = Buffer.from(iptTransferTx.inputs[0].scriptSig)
      b[10] ^= 0x01 // corrupt first push (issuer_sig)
      return b
    })(),
  }],
}
addFix(
  'ipt-live-reject-bad-issuer-countersig',
  'ipt_transfer',
  iptArgs(iptDeployEf, serializeEfTx(iptBadIssTx)),
  'err:ScriptVerificationFailed'
)

// Tampered holder sig
const iptBadHolderTx = {
  ...iptTransferTx,
  inputs: [{ ...iptTransferTx.inputs[0], scriptSig: flipLastSigByte(iptTransferTx.inputs[0].scriptSig) }],
}
addFix(
  'ipt-live-reject-bad-holder-sig',
  'ipt_transfer',
  iptArgs(iptDeployEf, serializeEfTx(iptBadHolderTx)),
  'err:ScriptVerificationFailed'
)

// Wrong holder sighash (0x41 instead of 0xC1/0xC3)
const iptWrongSighashTx = {
  ...iptTransferTx,
  inputs: [{
    ...iptTransferTx.inputs[0],
    scriptSig: signInputIptIssuerBranch(iptTransferTx, 0, iptIssuerKey.priv, alicePriv, 0x41),
  }],
}
addFix(
  'ipt-live-reject-wrong-holder-sighash',
  'ipt_transfer',
  iptArgs(iptDeployEf, serializeEfTx(iptWrongSighashTx)),
  'err:BadUnlockBranch'
)

// Release branch (OP_0) submitted to live IPT validator
const iptRelTx = {
  ...iptTransferTx,
  inputs: [{
    ...iptTransferTx.inputs[0],
    scriptSig: (() => {
      const hDigest = bip143Sighash(iptTransferTx, 0, 0xc1)
      const hSig = Buffer.concat([ecdsaSignLowSDer(alicePriv, hDigest), Buffer.from([0xc1])])
      return Buffer.concat([pushData(releasePreimage), Buffer.from([0x00]), pushData(hSig)])
    })(),
  }],
}
addFix(
  'ipt-live-reject-release-branch-needs-walk',
  'ipt_transfer',
  iptArgs(iptDeployEf, serializeEfTx(iptRelTx)),
  'err:ReleaseBranchRequiresWalk'
)

// Clause closure violation on output (different release hash)
const iptBadClosureTx = {
  version: 1,
  inputs: [{ ...iptTransferTx.inputs[0], scriptSig: Buffer.alloc(0) }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('ipt', iptAssetId, 700, iptClause(bobPub, iptIssuerKey.pub, altReleaseHash)) },
    { satoshis: 1n, scriptPubKey: heldScript('ipt', iptAssetId, 300, iptClause(alicePub, iptIssuerKey.pub, releaseHash)) },
  ],
  locktime: 0,
}
iptBadClosureTx.inputs[0].scriptSig = signInputIptIssuerBranch(iptBadClosureTx, 0, iptIssuerKey.priv, alicePriv, 0xc1)
addFix(
  'ipt-live-reject-clause-closure-mismatch',
  'ipt_transfer',
  iptArgs(iptDeployEf, serializeEfTx(iptBadClosureTx)),
  'err:ClauseMismatch'
)

// Conservation violation on IPT
const iptBadConsTx = {
  version: 1,
  inputs: [{ ...iptTransferTx.inputs[0], scriptSig: Buffer.alloc(0) }],
  outputs: [
    { satoshis: 1n, scriptPubKey: heldScript('ipt', iptAssetId, 701, iptClause(bobPub, iptIssuerKey.pub, releaseHash)) },
    { satoshis: 1n, scriptPubKey: heldScript('ipt', iptAssetId, 300, iptClause(alicePub, iptIssuerKey.pub, releaseHash)) },
  ],
  locktime: 0,
}
iptBadConsTx.inputs[0].scriptSig = signInputIptIssuerBranch(iptBadConsTx, 0, iptIssuerKey.priv, alicePriv, 0xc1)
addFix(
  'ipt-live-reject-conservation-violation',
  'ipt_transfer',
  iptArgs(iptDeployEf, serializeEfTx(iptBadConsTx)),
  'err:ConservationViolation'
)

// Class mismatch (Bnt policy passed to IPT validator)
addFix(
  'ipt-live-reject-class-mismatch',
  'ipt_transfer',
  iptArgs(iptDeployEf, iptTransferEf, { cls: 0 }),
  'err:ClassMismatch'
)

// ============================================================================
// 4. IPT Signed Decisions, Fee Terms & Recipient Linkage (BRC-253 §§5, 7, 8)
// ============================================================================
const iptAssetHex = hex(iptAssetId)
const reqHex = '0123456789abcdef'.repeat(4)

function signIptDecision(priv, kind, assetHex, requestHex, reason) {
  const pre = Buffer.from(`ipt\nv1\n${kind}\n${assetHex}\n${requestHex}\n${reason}`, 'utf8')
  return ecdsaSignLowSDer(priv, sha256(pre))
}

const sigRefused = signIptDecision(iptDecisionKey.priv, 'refused', iptAssetHex, reqHex, 'frozen')
addFix(
  'ipt-decision-valid-refused',
  'ipt_decision',
  [u32Hex(1), hex(issuerIdPub), hex(issuerIdPub), utf8Hex('refused'), utf8Hex(iptAssetHex), utf8Hex(reqHex), utf8Hex('frozen'), hex(sigRefused)],
  `ok:refused:${iptAssetHex}:${reqHex}:frozen:${hex(iptDecisionKey.pub)}`
)

const sigCancelled = signIptDecision(iptDecisionKey.priv, 'cancelled', iptAssetHex, reqHex, '')
addFix(
  'ipt-decision-valid-cancelled',
  'ipt_decision',
  [u32Hex(1), hex(issuerIdPub), hex(issuerIdPub), utf8Hex('cancelled'), utf8Hex(iptAssetHex), utf8Hex(reqHex), utf8Hex(''), hex(sigCancelled)],
  `ok:cancelled:${iptAssetHex}:${reqHex}::${hex(iptDecisionKey.pub)}`
)

const sigUntrusted = signIptDecision(otherIptDecisionKey.priv, 'refused', iptAssetHex, reqHex, 'frozen')
addFix(
  'ipt-decision-reject-untrusted-issuer',
  'ipt_decision',
  [u32Hex(1), hex(issuerIdPub), hex(otherIssuerIdPub), utf8Hex('refused'), utf8Hex(iptAssetHex), utf8Hex(reqHex), utf8Hex('frozen'), hex(sigUntrusted)],
  'err:UntrustedIssuer'
)

addFix(
  'ipt-decision-reject-tampered-reason',
  'ipt_decision',
  [u32Hex(1), hex(issuerIdPub), hex(issuerIdPub), utf8Hex('refused'), utf8Hex(iptAssetHex), utf8Hex(reqHex), utf8Hex('policy'), hex(sigRefused)],
  'err:BadDecisionSignature'
)

addFix(
  'ipt-decision-reject-invalid-reason',
  'ipt_decision',
  [u32Hex(1), hex(issuerIdPub), hex(issuerIdPub), utf8Hex('refused'), utf8Hex(iptAssetHex), utf8Hex(reqHex), utf8Hex('not_a_code'), hex(sigRefused)],
  'err:BadStatementFormat'
)

// IPT Fee Terms (fee=25 canonical 1-byte push + fee=5 OP_5 small-int regression for bsv-8619)
const feeScript = heldScript('ipt', iptAssetId, 25, iptClause(carolPub, iptIssuerKey.pub, releaseHash))
const feeScriptHex = hex(feeScript)
const termsPre = Buffer.from(`ipt\nv1\nterms\n${iptAssetHex}\n25\n${feeScriptHex}\n1735689600`, 'utf8')
const sigTerms = ecdsaSignLowSDer(iptDecisionKey.priv, sha256(termsPre))

addFix(
  'ipt-terms-valid',
  'ipt_terms',
  [u32Hex(1), hex(issuerIdPub), hex(issuerIdPub), utf8Hex(iptAssetHex), utf8Hex('25'), hex(feeScript), utf8Hex('1735689600'), hex(sigTerms)],
  `ok:${iptAssetHex}:25:1735689600:${hex(iptDecisionKey.pub)}`
)

const feeScriptSmall = heldScript('ipt', iptAssetId, 5, iptClause(carolPub, iptIssuerKey.pub, releaseHash))
const feeScriptSmallHex = hex(feeScriptSmall)
const termsSmallPre = Buffer.from(`ipt\nv1\nterms\n${iptAssetHex}\n5\n${feeScriptSmallHex}\n1735689600`, 'utf8')
const sigTermsSmall = ecdsaSignLowSDer(iptDecisionKey.priv, sha256(termsSmallPre))

addFix(
  'ipt-terms-valid-small-fee-op5',
  'ipt_terms',
  [u32Hex(1), hex(issuerIdPub), hex(issuerIdPub), utf8Hex(iptAssetHex), utf8Hex('5'), hex(feeScriptSmall), utf8Hex('1735689600'), hex(sigTermsSmall)],
  `ok:${iptAssetHex}:5:1735689600:${hex(iptDecisionKey.pub)}`
)

addFix(
  'ipt-terms-reject-tampered-fee',
  'ipt_terms',
  [u32Hex(1), hex(issuerIdPub), hex(issuerIdPub), utf8Hex(iptAssetHex), utf8Hex('26'), hex(feeScript), utf8Hex('1735689600'), hex(sigTerms)],
  'err:BadDecisionSignature'
)

// IPT Recipient Linkage (BRC-253 §5): identity + offset*G == holder
const linkOffset = bigToBuf32(0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0n)
const derivedHolder = compressPoint(ptAdd(ptMul(bobPriv), ptMul(bufToBig(linkOffset))))
addFix(
  'ipt-linkage-valid',
  'ipt_linkage',
  [hex(bobPub), hex(linkOffset), hex(derivedHolder)],
  'ok'
)

const badLinkOffset = Buffer.from(linkOffset)
badLinkOffset[31] ^= 0x01
addFix(
  'ipt-linkage-reject-wrong-offset',
  'ipt_linkage',
  [hex(bobPub), hex(badLinkOffset), hex(derivedHolder)],
  'err:BadRecipientLinkage'
)

// ============================================================================
// 5. BRC-252 §4 Short-Proof Commitments (bnt-step-1, fail-closed on walk-skip)
// ============================================================================
const pinnedVk = sha256(Buffer.from('bnt-step-1-pinned-vk-test-fixture', 'utf8'))
const otherVk = sha256(Buffer.from('different-vk-digest', 'utf8'))
const zeroVk = Buffer.alloc(32, 0)
const aidLow = Buffer.from('01'.repeat(20), 'hex')
const aidHigh = Buffer.from('fe'.repeat(20), 'hex')
const aidMissing = Buffer.from('77'.repeat(20), 'hex')

function makeStepEnvelope(vk, txid, assetEntries, proofBytes = Buffer.from('deadbeef', 'hex')) {
  const claim = Buffer.concat([
    txid,
    u16le(assetEntries.length),
    ...assetEntries.map(({ id, flags }) => Buffer.concat([id, Buffer.from([flags])])),
  ])
  const pv = Buffer.concat([vk, claim])
  return Buffer.concat([u16le(pv.length), pv, proofBytes])
}

const validStepEnv = makeStepEnvelope(pinnedVk, bntHop2Txid, [
  { id: aidLow, flags: 0 },
  { id: aidHigh, flags: 2 },
])

addFix(
  'step-commitment-valid-no-skip',
  'step_commitment',
  [utf8Hex('bnt-step-1'), hex(validStepEnv), hex(pinnedVk), hex(bntHop2Txid), hex(aidHigh)],
  `ok:bnt-step-1:${hex(bntHop2Txid)}:${hex(aidHigh)}:skip=false`
)

addFix(
  'step-walk-skip-fails-closed',
  'step_walk_skip',
  [utf8Hex('bnt-step-1'), hex(validStepEnv), hex(pinnedVk), hex(bntHop2Txid), hex(aidHigh)],
  'err:StepProofVerifierUnavailable'
)

addFix(
  'step-commitment-reject-unsupported-type',
  'step_commitment',
  [utf8Hex('bnt-step-2'), hex(validStepEnv), hex(pinnedVk), hex(bntHop2Txid), hex(aidHigh)],
  'err:UnsupportedProofType'
)

addFix(
  'step-commitment-reject-zero-vk',
  'step_commitment',
  [utf8Hex('bnt-step-1'), hex(validStepEnv), hex(zeroVk), hex(bntHop2Txid), hex(aidHigh)],
  'err:MissingVerifyingKey'
)

addFix(
  'step-commitment-reject-vk-mismatch',
  'step_commitment',
  [utf8Hex('bnt-step-1'), hex(validStepEnv), hex(otherVk), hex(bntHop2Txid), hex(aidHigh)],
  'err:StepVkDigestMismatch'
)

addFix(
  'step-commitment-reject-txid-mismatch',
  'step_commitment',
  [utf8Hex('bnt-step-1'), hex(validStepEnv), hex(pinnedVk), hex(bntHop1Txid), hex(aidHigh)],
  'err:StepTxidMismatch'
)

addFix(
  'step-commitment-reject-asset-missing',
  'step_commitment',
  [utf8Hex('bnt-step-1'), hex(validStepEnv), hex(pinnedVk), hex(bntHop2Txid), hex(aidMissing)],
  'err:StepAssetMissing'
)

const unsortedStepEnv = makeStepEnvelope(pinnedVk, bntHop2Txid, [
  { id: aidHigh, flags: 0 },
  { id: aidLow, flags: 0 },
])
addFix(
  'step-commitment-reject-unsorted-assets',
  'step_commitment',
  [utf8Hex('bnt-step-1'), hex(unsortedStepEnv), hex(pinnedVk), hex(bntHop2Txid), hex(aidHigh)],
  'err:BadFormat'
)

const outPath = join(__dirname, 'fixtures.jsonl')
writeFileSync(outPath, fixtures.map(f => JSON.stringify(f)).join('\n') + '\n', 'utf8')
console.log(`Generated ${fixtures.length} fixtures to ${outPath}`)
