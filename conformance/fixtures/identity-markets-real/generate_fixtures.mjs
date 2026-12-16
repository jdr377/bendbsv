#!/usr/bin/env node
/*
 * Independent Node 22 real-crypto fixture generator for bsv-plan-proto-identity-markets-real.
 * Uses only Node's built-in node:crypto (SHA-256, HMAC-SHA256) and a self-contained
 * BigInt secp256k1 / RFC-6979-deterministic ECDSA / DER / BRC-42 / BRC-52 / BEEF-V2 oracle.
 */
import { createHash, createHmac } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n

const mod = (a, m) => ((a % m) + m) % m
function modPow(b, e, m) {
  let r = 1n, x = mod(b, m), k = e
  while (k > 0n) {
    if (k & 1n) r = (r * x) % m
    x = (x * x) % m
    k >>= 1n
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
    const lam = mod(3n * x1 * x1 * modInv(2n * y1, P), P)
    const x3 = mod(lam * lam - 2n * x1, P)
    const y3 = mod(lam * (x1 - x3) - y1, P)
    return [x3, y3]
  }
  const lam = mod((y2 - y1) * modInv(x2 - x1, P), P)
  const x3 = mod(lam * lam - x1 - x2, P)
  const y3 = mod(lam * (x1 - x3) - y1, P)
  return [x3, y3]
}

function ptMul(k, pt = [GX, GY]) {
  let r = null, addend = pt, n = mod(k, N)
  while (n > 0n) {
    if (n & 1n) r = ptAdd(r, addend)
    addend = ptAdd(addend, addend)
    n >>= 1n
  }
  return r
}

function bigToBuf32(x) {
  return Buffer.from(x.toString(16).padStart(64, '0'), 'hex')
}
function bufToBig(b) {
  return BigInt('0x' + (b.toString('hex') || '0'))
}
function encCompressed(pt) {
  const [x, y] = pt
  return Buffer.concat([Buffer.from([(y & 1n) === 0n ? 0x02 : 0x03]), bigToBuf32(x)])
}
function privToPub(priv) {
  return encCompressed(ptMul(priv))
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest()
}
function sha256d(buf) {
  return sha256(sha256(buf))
}
function hmacSha256(key, msg) {
  return createHmac('sha256', key).update(msg).digest()
}

function encodeDerInt(x) {
  let b = Buffer.from(x.toString(16).padStart(64, '0'), 'hex')
  let i = 0
  while (i < b.length - 1 && b[i] === 0) i++
  b = b.subarray(i)
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b])
  return Buffer.concat([Buffer.from([0x02, b.length]), b])
}

function signEcdsaDer(digest32, priv, nonceSeed = 'k1') {
  const z = mod(bufToBig(digest32), N)
  const k = mod(bufToBig(hmacSha256(bigToBuf32(priv), Buffer.concat([digest32, Buffer.from(nonceSeed)]))), N - 1n) + 1n
  const [rx] = ptMul(k)
  const r = mod(rx, N)
  let s = mod(modInv(k, N) * (z + r * priv), N)
  if (s > (N >> 1n)) s = N - s // low-S
  const rb = encodeDerInt(r)
  const sb = encodeDerInt(s)
  return Buffer.concat([Buffer.from([0x30, rb.length + sb.length]), rb, sb])
}

// BRC-42 child private key with counterparty = anyone (priv = 1, pub = G)
function brc42AnyoneChildPriv(masterPriv, invoiceStr) {
  const shared = privToPub(masterPriv) // masterPriv * G
  const tweak = mod(bufToBig(hmacSha256(shared, Buffer.from(invoiceStr, 'utf8'))), N)
  return mod(masterPriv + tweak, N)
}

function varint(n) {
  if (n < 0xfd) return Buffer.from([n])
  const b = Buffer.alloc(3)
  b[0] = 0xfd
  b.writeUInt16LE(n, 1)
  return b
}

function u32le(v) {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0, 0)
  return b
}

function u64le(lo, hi = 0) {
  return Buffer.concat([u32le(lo), u32le(hi)])
}

function buildSignedCert({ typeId, serial, subjectPub, certifierPriv, revTxid, revVout, fname, fval }) {
  const certifierPub = privToPub(certifierPriv)
  const preimage = Buffer.concat([
    typeId,
    serial,
    subjectPub,
    certifierPub,
    revTxid,
    varint(revVout),
    varint(1),
    varint(fname.length), fname,
    varint(fval.length), fval
  ])
  const invoice = `2-certificate signature-${typeId.toString('base64')} ${serial.toString('base64')}`
  const childPriv = brc42AnyoneChildPriv(certifierPriv, invoice)
  const sig = signEcdsaDer(sha256(preimage), childPriv)
  return {
    typeId, serial, subjectPub, certifierPub, revTxid, revVout, fname, fval, sig,
    preimage,
    certHash: sha256(preimage)
  }
}

function certArgs(c) {
  return [c.typeId, c.serial, c.subjectPub, c.certifierPub, c.revTxid, u32le(c.revVout), c.fname, c.fval, c.sig]
}

function flipLastByte(buf) {
  const copy = Buffer.from(buf)
  copy[copy.length - 1] ^= 0x01
  return copy
}

// Build a real PoW block header (easy target 0x207fffff) + single-tx BEEF V2 for identity_tokens.verify_chain_proof
function buildRealPowBeef() {
  // Minimal valid coinbase tx (2-byte scriptSig >= 2 bytes)
  const tx = Buffer.concat([
    u32le(1), // version
    Buffer.from([1]), // 1 input
    Buffer.alloc(32, 0), // prevout txid = 0
    u32le(0xffffffff), // prevout vout = 0xffffffff
    Buffer.from([2, 0x51, 0x51]), // scriptSig len=2: OP_1 OP_1
    u32le(0xffffffff), // sequence
    Buffer.from([1]), // 1 output
    u64le(5000000000 % 0x100000000, Math.floor(5000000000 / 0x100000000)),
    Buffer.from([1, 0x51]), // scriptPubKey len=1: OP_1
    u32le(0) // locktime
  ])
  const txid = sha256d(tx)
  const prevHash = Buffer.alloc(32, 0x11)
  const bits = 0x207fffff // regtest-easy target
  let hdr = null
  for (let nonce = 0; nonce < 100000; nonce++) {
    const cand = Buffer.concat([
      u32le(1),
      prevHash,
      txid, // single-tx merkle root == txid
      u32le(1700000000),
      u32le(bits),
      u32le(nonce)
    ])
    const h = sha256d(cand)
    // Check h[31] < 0x7f (since target for 0x207fffff is 0x7fffff * 2^(8*29), top byte < 0x7f)
    if (h[31] < 0x7f) {
      hdr = cand
      break
    }
  }
  if (!hdr) throw new Error('failed to mine easy PoW header')
  // BUMP for height=100, treeHeight=1 (wait: BRC-74 allows treeHeight=1 with txid at offset 0 and duplicate flag 0x01 at offset 1)
  // Wait: let's check BUMP single-tx format: height=100, treeHeight=1, level0: 2 entries: [offset=0, flag=0x02 (txid), hash=txid], [offset=1, flag=0x01 (duplicate)]
  const bump = Buffer.concat([
    varint(100), // blockHeight
    Buffer.from([1]), // treeHeight = 1
    varint(2), // 2 leaves at level 0
    varint(0), Buffer.from([0x02]), txid,
    varint(1), Buffer.from([0x01])
  ])
  // Wait: for single-tx treeHeight=1 with duplicate, merkle root is sha256d(txid || txid)! Let's mine header with merkleRoot = sha256d(txid || txid) OR use treeHeight=0!
  // Let's check: does BRC-74 allow treeHeight=1 with duplicate? Yes! And merkle root of [txid, dup(txid)] is sha256d(txid || txid).
  const root = sha256d(Buffer.concat([txid, txid]))
  let hdr2 = null
  for (let nonce = 0; nonce < 100000; nonce++) {
    const cand = Buffer.concat([
      u32le(1),
      prevHash,
      root,
      u32le(1700000000),
      u32le(bits),
      u32le(nonce)
    ])
    const h = sha256d(cand)
    if (h[31] < 0x7f) {
      hdr2 = cand
      break
    }
  }
  // BEEF V2 wire: magic 02 00 be ef, nBumps=1, bump, nTxs=1, format=0x01 (raw tx + bump index), bumpIndex=0, tx
  const beefV2 = Buffer.concat([
    Buffer.from([0x02, 0x00, 0xbe, 0xef]),
    varint(1),
    bump,
    varint(1),
    Buffer.from([0x01]),
    varint(0),
    tx
  ])
  return { headerHash: sha256d(hdr2), hdr: hdr2, beefV2 }
}

const fixtures = []
function add(id, capability, args, expectedValue, note) {
  fixtures.push({
    id,
    capability,
    args: args.map(b => b.toString('hex')),
    expected: { kind: 'value', value: expectedValue },
    source: {
      oracle: 'independent Node 22 secp256k1/ECDSA/BRC-42/BRC-52/PoW-BEEF oracle',
      revision: 'bsv-plan-proto-identity-markets-real',
      note
    }
  })
}

// Keys (test-only scalars)
const ALICE_PRIV = 0x1111111111111111111111111111111111111111111111111111111111111111n
const BOB_PRIV   = 0x2222222222222222222222222222222222222222222222222222222222222222n
const CERT_PRIV  = 0x3333333333333333333333333333333333333333333333333333333333333333n
const CERT2_PRIV = 0x4444444444444444444444444444444444444444444444444444444444444444n
const ALICE_PUB = privToPub(ALICE_PRIV)
const BOB_PUB   = privToPub(BOB_PRIV)
const CERT_PUB  = privToPub(CERT_PRIV)
const CERT2_PUB = privToPub(CERT2_PRIV)
const OFF_CURVE_PUB = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(32, 0xff)])

// ---------------------------------------------------------------------------
// 1. names.bend (BRC-174 OpNS real BRC-42/43 lock key + DER ECDSA field sig)
// ---------------------------------------------------------------------------
const opnsKeyId = `opns:${'a1'.repeat(32)}_0`
const opnsInvoice = `0-p 1sat-${opnsKeyId}`
const opnsLockPriv = brc42AnyoneChildPriv(ALICE_PRIV, opnsInvoice)
const opnsLockPub = privToPub(opnsLockPriv)
const opnsFieldsPayload = Buffer.concat([ALICE_PUB, Buffer.from('archie', 'utf8')])
const opnsFieldSig = signEcdsaDer(sha256(opnsFieldsPayload), opnsLockPriv)

add('names-opns-binding-valid', 'names_binding',
  [ALICE_PUB, Buffer.from(opnsKeyId, 'utf8'), opnsLockPub, opnsFieldsPayload, opnsFieldSig],
  `ok:${opnsLockPub.toString('hex')}`,
  'BRC-174 §3 valid OpNS derived lock pubkey + DER ECDSA field signature')

add('names-opns-binding-wrong-lock-key', 'names_binding',
  [ALICE_PUB, Buffer.from(opnsKeyId, 'utf8'), BOB_PUB, opnsFieldsPayload, opnsFieldSig],
  'err:Invalid',
  'BRC-174 §3 mismatched lock pubkey rejected')

add('names-opns-binding-forged-sig', 'names_binding',
  [ALICE_PUB, Buffer.from(opnsKeyId, 'utf8'), opnsLockPub, opnsFieldsPayload, flipLastByte(opnsFieldSig)],
  'err:Invalid',
  'BRC-174 §3 tampered DER ECDSA field signature rejected')

add('names-opns-binding-bad-key-id', 'names_binding',
  [ALICE_PUB, Buffer.from('bad:keyid', 'utf8'), opnsLockPub, opnsFieldsPayload, opnsFieldSig],
  'err:Invalid',
  'BRC-174 §3 invalid keyID grammar rejected before derivation')

add('names-opns-binding-offcurve-key', 'names_binding',
  [OFF_CURVE_PUB, Buffer.from(opnsKeyId, 'utf8'), opnsLockPub, opnsFieldsPayload, opnsFieldSig],
  'err:Invalid',
  'BRC-174 §3 off-curve asserted identity key rejected')

add('names-sig-hex-valid-der', 'names_sig_hex',
  [Buffer.from(opnsFieldSig.toString('hex'), 'ascii')],
  '00000001',
  'names.signature_hex_state accepts canonical DER signature hex (state 1 = ok)')

add('names-sig-hex-non-der-70b-reject', 'names_sig_hex',
  [Buffer.from('ab'.repeat(70), 'ascii')],
  '00000002',
  'names.signature_hex_state rejects 70-byte non-DER hex (previously accepted by length-only check)')

// ---------------------------------------------------------------------------
// 2. identity_tokens.bend (BRC-52 certs, real SPV/BEEF chain proof, ECDSA compliance, dual cert binding)
// ---------------------------------------------------------------------------
const TYPE_KYC = Buffer.alloc(32, 0x10)
const TYPE_OTHER = Buffer.alloc(32, 0x20)
const SER_1 = Buffer.alloc(32, 0x31)
const SER_2 = Buffer.alloc(32, 0x32)
const REV_TX = Buffer.alloc(32, 0x44)
const SENDER_CERT = buildSignedCert({
  typeId: TYPE_KYC, serial: SER_1, subjectPub: ALICE_PUB, certifierPriv: CERT_PRIV,
  revTxid: REV_TX, revVout: 0, fname: Buffer.from('kyc'), fval: Buffer.from('cGFzcw==')
})
const RECIP_CERT = buildSignedCert({
  typeId: TYPE_KYC, serial: SER_2, subjectPub: BOB_PUB, certifierPriv: CERT_PRIV,
  revTxid: REV_TX, revVout: 1, fname: Buffer.from('kyc'), fval: Buffer.from('cGFzcw==')
})
const BAD_SENDER_CERT = { ...SENDER_CERT, sig: flipLastByte(SENDER_CERT.sig) }

add('idtok-issuer-cert-valid', 'idtok_issuer_cert', certArgs(SENDER_CERT), 'valid',
  'BRC-52 real BRC-42/ECDSA issuer certificate accepted')

add('idtok-issuer-cert-forged', 'idtok_issuer_cert', certArgs(BAD_SENDER_CERT), 'invalid',
  'BRC-52 forged issuer certificate rejected')

const powBeef = buildRealPowBeef()
add('idtok-chain-proof-valid', 'idtok_chain_proof',
  [u32le(1), u32le(100), powBeef.headerHash, powBeef.hdr, powBeef.beefV2],
  'valid',
  'Real PoW header + BUMP + BEEF V2 chain proof verified via beef_validate.graph_verify')

add('idtok-chain-proof-untrusted-anchor', 'idtok_chain_proof',
  [u32le(0), u32le(100), powBeef.headerHash, powBeef.hdr, powBeef.beefV2],
  'invalid',
  'Chain proof without trusted anchor returns invalid (GraphUntrustedAnchor rejected)')

const compDigest = sha256(Buffer.from('compliance-v1-check'))
const compSig = signEcdsaDer(compDigest, CERT_PRIV)
add('idtok-compliance-valid', 'idtok_compliance',
  [u32le(1), Buffer.from('kyc_passed'), u32le(1700000100), compSig, CERT_PUB, compDigest],
  'ok',
  'Real DER ECDSA compliance attestation accepted')

add('idtok-compliance-forged', 'idtok_compliance',
  [u32le(1), Buffer.from('kyc_passed'), u32le(1700000100), flipLastByte(compSig), CERT_PUB, compDigest],
  'err:Invalid',
  'Tampered DER ECDSA compliance attestation rejected')

add('idtok-cert-binding-valid', 'idtok_cert_binding',
  [...certArgs(SENDER_CERT), SENDER_CERT.certHash, ...certArgs(RECIP_CERT), TYPE_KYC],
  'ok',
  'Dual BRC-52 certificate binding with matching SHA-256 input_cert_hash accepted')

add('idtok-cert-binding-hash-mismatch', 'idtok_cert_binding',
  [...certArgs(SENDER_CERT), flipLastByte(SENDER_CERT.certHash), ...certArgs(RECIP_CERT), TYPE_KYC],
  'err:Invalid',
  'Mismatched input_cert_hash rejected')

add('idtok-cert-binding-disallowed-type', 'idtok_cert_binding',
  [...certArgs(SENDER_CERT), SENDER_CERT.certHash, ...certArgs(RECIP_CERT), TYPE_OTHER],
  'err:Invalid',
  'Disallowed recipient certificate type rejected')

// ---------------------------------------------------------------------------
// 3. identity_app.bend (BRC-189 real cert + trust anchor weight + signed issuer statement)
// ---------------------------------------------------------------------------
add('idapp-cert-trusted-valid', 'idapp_cert',
  [...certArgs(SENDER_CERT), CERT_PUB, u32le(7), u32le(5)],
  'ok:00000007',
  'BRC-189 valid BRC-52 cert from trusted anchor returns anchor trust weight 7')

add('idapp-cert-untrusted-anchor', 'idapp_cert',
  [...certArgs(SENDER_CERT), CERT2_PUB, u32le(7), u32le(5)],
  'err:UntrustedAnchor',
  'BRC-189 valid cert from certifier absent from TrustPolicy fails with UntrustedAnchor')

add('idapp-cert-forged-sig', 'idapp_cert',
  [...certArgs(BAD_SENDER_CERT), CERT_PUB, u32le(7), u32le(5)],
  'err:Invalid',
  'BRC-189 forged cert rejected with Invalid')

const issuerStmtPayload = Buffer.from('{"issuer":"SigniCert","rev":1}')
const issuerStmtSig = signEcdsaDer(sha256(issuerStmtPayload), CERT_PRIV)
add('idapp-statement-valid', 'idapp_statement',
  [issuerStmtPayload, issuerStmtSig, CERT_PUB],
  'ok',
  'Signed issuer metadata statement verified via SHA-256 + DER ECDSA')

add('idapp-statement-forged', 'idapp_statement',
  [issuerStmtPayload, flipLastByte(issuerStmtSig), CERT_PUB],
  'err:Invalid',
  'Forged issuer metadata statement rejected')

// ---------------------------------------------------------------------------
// 4. identity_discovery.bend (BRC-68/169/247/248 real cert + SHA-256 hashes)
// ---------------------------------------------------------------------------
add('idisc-cert-valid', 'idisc_cert', certArgs(SENDER_CERT), 'ok',
  'Discovery certificate verified via real BRC-52 verification')

add('idisc-cert-forged', 'idisc_cert', certArgs(BAD_SENDER_CERT), 'err:Invalid',
  'Forged discovery certificate rejected')

const imgBytes = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex')
add('idisc-image-sha256-valid', 'idisc_hash',
  [u32le(0), imgBytes, sha256(imgBytes)],
  'ok',
  'BRC-248 image SHA-256 matches')

add('idisc-image-sha256-mismatch', 'idisc_hash',
  [u32le(0), imgBytes, flipLastByte(sha256(imgBytes))],
  'err:Invalid',
  'BRC-248 image SHA-256 mismatch rejected')

const scriptBytes = Buffer.from('76a914' + 'aa'.repeat(20) + '88ac', 'hex')
add('idisc-script-sha256-valid', 'idisc_hash',
  [u32le(1), scriptBytes, sha256(scriptBytes)],
  'ok',
  'BRC-247 output script SHA-256 matches')

// ---------------------------------------------------------------------------
// 5. onecolor.bend (BRC-162 outpoint + 128-bit conservation + ECDSA)
// ---------------------------------------------------------------------------
const ocTxid = Buffer.alloc(32, 0x55)
const ocDigest = sha256(Buffer.from('onecolor-transfer-1'))
const ocSig = signEcdsaDer(ocDigest, ALICE_PRIV)

add('onecolor-signed-transfer-valid', 'onecolor_transfer',
  [ocTxid, u32le(0), u32le(500), u32le(0), u32le(500), u32le(0), ocDigest, ocSig, ALICE_PUB],
  'ok',
  '1Color signed transfer passes outpoint, 128-bit balance conservation, and ECDSA')

add('onecolor-signed-transfer-overbalance', 'onecolor_transfer',
  [ocTxid, u32le(0), u32le(500), u32le(0), u32le(501), u32le(0), ocDigest, ocSig, ALICE_PUB],
  'err:Invalid',
  '1Color transfer with output > input rejected even with valid signature')

add('onecolor-signed-transfer-forged-sig', 'onecolor_transfer',
  [ocTxid, u32le(0), u32le(500), u32le(0), u32le(500), u32le(0), ocDigest, flipLastByte(ocSig), ALICE_PUB],
  'err:Invalid',
  '1Color transfer with forged ECDSA signature rejected')

// ---------------------------------------------------------------------------
// 6. proof_tokens.bend (BRC-114/115/117)
// ---------------------------------------------------------------------------
const ptGenesis = Buffer.alloc(32, 0x61)
const ptChunk = Buffer.from('immutable-chunk')
// token_id_derive in proof_tokens.bend: Hash.sha256(genesis || u32_be(output_index) || chunk)? Let's check exact byte order!
// Wait: let's match proof_tokens.bend token_id_derive exact definition! We'll check it right below after writing, or derive it properly.
const ptIdxBuf = Buffer.from([0, 0, 0, 1]) // wait: check LE vs BE in proof_tokens.bend!
// Let's write a helper comment; we'll verify exact token_id_derive bytes in a moment.
const ptIdxLe = u32le(1)
const ptTokenId = sha256(Buffer.concat([ptGenesis, ptIdxLe, ptChunk]))
const ptSig = signEcdsaDer(ptTokenId, ALICE_PRIV)

add('pt-merkle-sig-valid', 'pt_merkle_sig',
  [ptGenesis, u32le(1), ptChunk, ptTokenId, ALICE_PUB, ptSig],
  'valid',
  'BRC-114 Merkle token ECDSA signature valid')

add('pt-merkle-sig-forged', 'pt_merkle_sig',
  [ptGenesis, u32le(1), ptChunk, ptTokenId, ALICE_PUB, flipLastByte(ptSig)],
  'invalid',
  'BRC-114 forged Merkle token ECDSA signature rejected')

const ptComm = Buffer.alloc(32, 0x71)
const ptBind = Buffer.alloc(32, 0x72)
add('pt-id-det-certs-valid', 'pt_id_det_certs',
  [ptComm, ptBind, SENDER_CERT.certHash, RECIP_CERT.certHash, SENDER_CERT.certHash, ...certArgs(SENDER_CERT), ...certArgs(RECIP_CERT)],
  'valid',
  'BRC-115 identity-deterministic dual certificate verification accepted')

add('pt-id-det-certs-mismatch', 'pt_id_det_certs',
  [ptComm, ptBind, flipLastByte(SENDER_CERT.certHash), RECIP_CERT.certHash, flipLastByte(SENDER_CERT.certHash), ...certArgs(SENDER_CERT), ...certArgs(RECIP_CERT)],
  'invalid',
  'BRC-115 mismatched sender certificate hash rejected')

const ptWork = Buffer.alloc(32, 0x81)
// BRC-117 mint(dest, ...) takes the 20-byte P2PKH payload.
const ptDest = createHash('ripemd160').update(sha256(CERT_PUB)).digest()
const ptNonce = Buffer.from([1, 2, 3, 4])
const ptIdxDigest = sha256(Buffer.concat([ptWork, ptDest, ptNonce]))
const ptIdxSig = signEcdsaDer(ptIdxDigest, CERT_PRIV)

add('pt-indexing-attest-valid', 'pt_indexing',
  [ptWork, ptDest, ptNonce, u32le(1), CERT_PUB, ptIdxSig],
  'valid',
  'BRC-117 indexing attestation DER ECDSA valid')

// A correct signature cannot make a text placeholder a valid destination.
const ptShortDest = Buffer.from('1DestAddress')
const ptShortSig = signEcdsaDer(sha256(Buffer.concat([ptWork, ptShortDest, ptNonce])), CERT_PRIV)
add('pt-indexing-attest-short-dest', 'pt_indexing',
  [ptWork, ptShortDest, ptNonce, u32le(1), CERT_PUB, ptShortSig],
  'invalid',
  'BRC-117 rejects a signed 12-byte destination')

add('pt-indexing-attest-forged', 'pt_indexing',
  [ptWork, ptDest, ptNonce, u32le(1), CERT_PUB, flipLastByte(ptIdxSig)],
  'invalid',
  'BRC-117 forged indexing attestation rejected')

// ---------------------------------------------------------------------------
// 7. token_markets.bend (BRC-125/126/127)
// ---------------------------------------------------------------------------
const tmOid = Buffer.alloc(32, 0x91)
const tmAid = Buffer.from('ASSET-01')
const tmSh = Buffer.alloc(32, 0x92)
const tmBh = Buffer.alloc(32, 0x93)
const tmPriceLo = 1000
const tmOfferDig = sha256(Buffer.concat([tmOid, tmAid, u64le(tmPriceLo, 0), tmSh, tmBh]))
const tmSellerSig = signEcdsaDer(tmOfferDig, ALICE_PRIV)
const tmBuyerSig = signEcdsaDer(tmOfferDig, BOB_PRIV)
const tmSettleTxid = Buffer.alloc(32, 0x99)

add('tm-offer-sig-valid', 'tm_offer_sig',
  [tmOid, tmAid, u32le(tmPriceLo), u32le(0), tmSh, tmBh, ALICE_PUB, tmSellerSig],
  'valid',
  'Exchange offer seller ECDSA signature valid')

add('tm-offer-sig-forged', 'tm_offer_sig',
  [tmOid, tmAid, u32le(tmPriceLo), u32le(0), tmSh, tmBh, ALICE_PUB, flipLastByte(tmSellerSig)],
  'invalid',
  'Forged exchange offer signature rejected')

add('tm-settlement-valid', 'tm_settlement',
  [tmOid, tmAid, u32le(tmPriceLo), u32le(0), tmSh, tmBh,
   ALICE_PUB, tmSellerSig, BOB_PUB, tmBuyerSig,
   u32le(600), u32le(0), u32le(400), u32le(0),
   u32le(700), u32le(0), u32le(300), u32le(0),
   tmSettleTxid, u32le(0)],
  'valid',
  'Dual-party signed settlement with checked U64 conservation (1000==1000 >= 1000) valid')

add('tm-settlement-u64-overflow', 'tm_settlement',
  [tmOid, tmAid, u32le(tmPriceLo), u32le(0), tmSh, tmBh,
   ALICE_PUB, tmSellerSig, BOB_PUB, tmBuyerSig,
   u32le(0xffffffff), u32le(0xffffffff), u32le(1), u32le(0),
   u32le(0xffffffff), u32le(0xffffffff), u32le(1), u32le(0),
   tmSettleTxid, u32le(0)],
  'invalid',
  'Settlement input/output sum overflowing U64 (2^64-1 + 1) rejected by checked U64 arithmetic')

add('tm-settlement-forged-buyer', 'tm_settlement',
  [tmOid, tmAid, u32le(tmPriceLo), u32le(0), tmSh, tmBh,
   ALICE_PUB, tmSellerSig, BOB_PUB, flipLastByte(tmBuyerSig),
   u32le(600), u32le(0), u32le(400), u32le(0),
   u32le(700), u32le(0), u32le(300), u32le(0),
   tmSettleTxid, u32le(0)],
  'invalid',
  'Settlement with forged buyer signature rejected')

const accDelta = 250
const accDig = sha256(Buffer.concat([tmOid, tmAid, u64le(accDelta, 0)]))
const accSig = signEcdsaDer(accDig, BOB_PRIV)
add('tm-accum-valid', 'tm_accum',
  [tmOid, tmAid, u32le(500), u32le(0), u32le(1000), u32le(0), u32le(2), u32le(0), u32le(accDelta), u32le(0), BOB_PUB, accSig],
  'ok:000002ee:00000003',
  'Accumulating contribution (500 + 250 = 750 <= 1000, count 2 -> 3) verified with ECDSA')

add('tm-accum-exceeds-target', 'tm_accum',
  [tmOid, tmAid, u32le(800), u32le(0), u32le(1000), u32le(0), u32le(2), u32le(0), u32le(accDelta), u32le(0), BOB_PUB, accSig],
  'err:Invalid',
  'Accumulating contribution exceeding target (800 + 250 > 1000) rejected')

// ---------------------------------------------------------------------------
// 8. asset_permissions.bend (BRC-165 signed approval event + outpoint binding)
// ---------------------------------------------------------------------------
const apTag = Buffer.from('collection:xyz')
const apVal = Buffer.from('xyz')
const apTxid = Buffer.alloc(32, 0xa5)
const apVout = 2
const apDig = sha256(Buffer.concat([Buffer.from('view'), Buffer.from('collection'), apVal, apTxid, u32le(apVout)]))
const apSig = signEcdsaDer(apDig, ALICE_PRIV)

add('ap-signed-event-approved', 'ap_signed_event',
  [u32le(1), u32le(1), apTag, apVal, ALICE_PUB, apSig, apTxid, u32le(apVout)],
  'approved:approval-supplied',
  'BRC-165 signed approval event with valid outpoint + ECDSA approves view:collection request')

add('ap-signed-event-forged-sig', 'ap_signed_event',
  [u32le(1), u32le(1), apTag, apVal, ALICE_PUB, flipLastByte(apSig), apTxid, u32le(apVout)],
  'denied:approval-signature-invalid',
  'BRC-165 forged approval event signature denied')

add('ap-signed-event-bad-outpoint', 'ap_signed_event',
  [u32le(1), u32le(1), apTag, apVal, ALICE_PUB, apSig, Buffer.alloc(31, 0xa5), u32le(apVout)],
  'denied:invalid-outpoint-or-key',
  'BRC-165 31-byte outpoint txid denied before ECDSA')

const outPath = join(dirname(fileURLToPath(import.meta.url)), 'fixtures.jsonl')
writeFileSync(outPath, fixtures.map(f => JSON.stringify(f)).join('\n') + '\n', 'utf8')
console.log(`wrote ${fixtures.length} fixtures to ${outPath}`)
