#!/usr/bin/env node
/*
 * Independent Node 22 real-crypto fixture generator for bsv-plan-proto-payments-swaps-real.
 * Uses only Node's built-in node:crypto (SHA-256, RIPEMD-160, HMAC-SHA256) and a
 * self-contained BigInt secp256k1 / ECDSA / DER / BRC-29 / BRC-42 / BRC-52 / AtomicBEEF / CRC-32 oracle.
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
  while (k > 0n) { if (k & 1n) r = (r * x) % m; x = (x * x) % m; k >>= 1n }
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
  while (n > 0n) { if (n & 1n) r = ptAdd(r, addend); addend = ptAdd(addend, addend); n >>= 1n }
  return r
}
function bigToBuf32(x) { return Buffer.from(x.toString(16).padStart(64, '0'), 'hex') }
function bufToBig(b) { return BigInt('0x' + (b.toString('hex') || '0')) }
function encCompressed(pt) {
  const [x, y] = pt
  return Buffer.concat([Buffer.from([(y & 1n) === 0n ? 0x02 : 0x03]), bigToBuf32(x)])
}
function privToPub(priv) { return encCompressed(ptMul(priv)) }
function sha256(buf) { return createHash('sha256').update(buf).digest() }
function sha256d(buf) { return sha256(sha256(buf)) }
function hash160(buf) { return createHash('ripemd160').update(sha256(buf)).digest() }
function hmacSha256(key, msg) { return createHmac('sha256', key).update(msg).digest() }

function crc32(buf) {
  let c = 0xffffffff
  for (const b of buf) {
    c ^= b
    for (let i = 0; i < 8; i++) c = (c & 1) ? ((c >>> 1) ^ 0xedb88320) : (c >>> 1)
  }
  return (c ^ 0xffffffff) >>> 0
}

function encodeDerInt(x) {
  let b = Buffer.from(x.toString(16).padStart(64, '0'), 'hex')
  let i = 0
  while (i < b.length - 1 && b[i] === 0) i++
  b = b.subarray(i)
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b])
  return Buffer.concat([Buffer.from([0x02, b.length]), b])
}
function signEcdsaDer(digest32, priv, nonceSeed = 'p1') {
  const z = mod(bufToBig(digest32), N)
  const k = mod(bufToBig(hmacSha256(bigToBuf32(priv), Buffer.concat([digest32, Buffer.from(nonceSeed)]))), N - 1n) + 1n
  const [rx] = ptMul(k)
  const r = mod(rx, N)
  let s = mod(modInv(k, N) * (z + r * priv), N)
  if (s > (N >> 1n)) s = N - s
  const rb = encodeDerInt(r), sb = encodeDerInt(s)
  return Buffer.concat([Buffer.from([0x30, rb.length + sb.length]), rb, sb])
}
function brc42Shared(priv, peerPt) { return encCompressed(ptMul(priv, peerPt)) }
// BRC-29 payment pubkey derived by sender (senderPriv, recipientPub) OR recipient for_self (recipPriv, senderPub)
function deriveBrc29Pub(senderPriv, recipPriv, prefix, suffix) {
  const shared = brc42Shared(senderPriv, ptMul(recipPriv))
  const invoice = `2-3241645161d8-${prefix} ${suffix}`
  const tweak = mod(bufToBig(hmacSha256(shared, Buffer.from(invoice, 'utf8'))), N)
  return encCompressed(ptAdd(ptMul(recipPriv), ptMul(tweak)))
}
function brc29P2pkh(pub) {
  return Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), hash160(pub), Buffer.from([0x88, 0xac])])
}
function varint(n) {
  if (n < 0xfd) return Buffer.from([n])
  const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b
}
function u32le(v) { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b }
function u64le(lo, hi = 0) { return Buffer.concat([u32le(lo), u32le(hi)]) }
function flipLast(buf) { const c = Buffer.from(buf); c[c.length - 1] ^= 0x01; return c }

function buildSignedCert({ typeId, serial, subjectPub, certifierPriv, revTxid, revVout, fname, fval }) {
  const certifierPub = privToPub(certifierPriv)
  const preimage = Buffer.concat([
    typeId, serial, subjectPub, certifierPub, revTxid, varint(revVout), varint(1),
    varint(fname.length), fname, varint(fval.length), fval
  ])
  const invoice = `2-certificate signature-${typeId.toString('base64')} ${serial.toString('base64')}`
  const shared = privToPub(certifierPriv)
  const tweak = mod(bufToBig(hmacSha256(shared, Buffer.from(invoice, 'utf8'))), N)
  const childPriv = mod(certifierPriv + tweak, N)
  const sig = signEcdsaDer(sha256(preimage), childPriv)
  return { typeId, serial, subjectPub, certifierPub, revTxid, revVout, fname, fval, sig }
}
function certArgs(c) {
  return [c.typeId, c.serial, c.subjectPub, c.certifierPub, c.revTxid, u32le(c.revVout), c.fname, c.fval, c.sig]
}

// Build a real PoW-anchored 2-tx BEEF V2 & Atomic BEEF:
// parentTx (mined at height 100, output 0 = 5000 sats locked by OP_1)
// childTx  (unmined, spends parentTx:0 with OP_1, pays `paySats` to `payScript`, fee = 5000 - paySats >= 1)
function buildPaymentPackage(payScript, paySats) {
  const parentTx = Buffer.concat([
    u32le(1), Buffer.from([1]),
    Buffer.alloc(32, 0), u32le(0xffffffff), Buffer.from([2, 0x51, 0x51]), u32le(0xffffffff),
    Buffer.from([1]), u64le(5000, 0), Buffer.from([1, 0x51]),
    u32le(0)
  ])
  const parentTxid = sha256d(parentTx)
  const childTx = Buffer.concat([
    u32le(1), Buffer.from([1]),
    parentTxid, u32le(0), Buffer.from([1, 0x51]), u32le(0xffffffff),
    Buffer.from([1]), u64le(paySats, 0), varint(payScript.length), payScript,
    u32le(0)
  ])
  const childTxid = sha256d(childTx)

  const bump = Buffer.concat([
    varint(100), Buffer.from([1]),
    varint(2),
    varint(0), Buffer.from([0x02]), parentTxid,
    varint(1), Buffer.from([0x01])
  ])
  const root = sha256d(Buffer.concat([parentTxid, parentTxid]))
  const prevHash = Buffer.alloc(32, 0x22)
  const bits = 0x207fffff
  let hdr = null
  for (let nonce = 0; nonce < 100000; nonce++) {
    const cand = Buffer.concat([u32le(1), prevHash, root, u32le(1700000000), u32le(bits), u32le(nonce)])
    if (sha256d(cand)[31] < 0x7f) { hdr = cand; break }
  }
  const headerHash = sha256d(hdr)
  // BEEF V2: 02 00 be ef | nBumps=1 | bump | nTxs=2 | [0x01, bumpIdx=0, parentTx] | [0x00, childTx]
  const beefV2 = Buffer.concat([
    Buffer.from([0x02, 0x00, 0xbe, 0xef]),
    varint(1), bump,
    varint(2),
    Buffer.from([0x01]), varint(0), parentTx,
    Buffer.from([0x00]), childTx
  ])
  // Atomic BEEF: 01 01 01 01 | subject_txid(32) | beefV2
  const atomicBeef = Buffer.concat([Buffer.from([0x01, 0x01, 0x01, 0x01]), childTxid, beefV2])
  return { hdr, headerHash, beefV2, atomicBeef, childTx, childTxid }
}

const fixtures = []
function add(id, capability, args, expectedValue, note) {
  fixtures.push({
    id, capability,
    args: args.map(b => b.toString('hex')),
    expected: { kind: 'value', value: expectedValue },
    source: {
      oracle: 'independent Node 22 secp256k1/ECDSA/BRC-29/BRC-42/BRC-52/AtomicBEEF/CRC-32 oracle',
      revision: 'bsv-plan-proto-payments-swaps-real',
      note
    }
  })
}

const SENDER_PRIV = 0x1111111111111111111111111111111111111111111111111111111111111111n
const RECIP_PRIV  = 0x2222222222222222222222222222222222222222222222222222222222222222n
const LT_PRIV     = 0x3333333333333333333333333333333333333333333333333333333333333333n
const SENDER_PUB  = privToPub(SENDER_PRIV)
const RECIP_PUB   = privToPub(RECIP_PRIV)
const LT_PUB      = privToPub(LT_PRIV)

// 1. private_remittance (BRC-29 & BRC-228)
const remitPref = 'pref01', remitSuf = 'suf01'
const remitPub = deriveBrc29Pub(SENDER_PRIV, RECIP_PRIV, remitPref, remitSuf)
const remitPkg = buildPaymentPackage(brc29P2pkh(remitPub), 1500)

add('remit-brc29-valid', 'remit_brc29',
  [u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, LT_PUB, Buffer.from(remitPref), Buffer.from(remitSuf),
   u32le(0), u32le(1000), remitPkg.atomicBeef],
  'ok:000005dc',
  'BRC-29 derived P2PKH (1500 sats >= 1000) + BRC-228 signer separation + PoW Atomic BEEF SPV')

add('remit-brc29-wrong-prefix', 'remit_brc29',
  [u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, LT_PUB, Buffer.from('wrongpref'), Buffer.from(remitSuf),
   u32le(0), u32le(1000), remitPkg.atomicBeef],
  'err:Invalid',
  'Wrong derivationPrefix produces mismatched BRC-29 P2PKH script')

add('remit-brc29-longterm-key-collision', 'remit_brc29',
  [u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, SENDER_PUB, Buffer.from(remitPref), Buffer.from(remitSuf),
   u32le(0), u32le(1000), remitPkg.atomicBeef],
  'err:Invalid',
  'BRC-228 ephemeral key colliding with long-term identity key rejected')

add('remit-brc29-untrusted-spv', 'remit_brc29',
  [u32le(0), u32le(100), remitPkg.headerHash, remitPkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, LT_PUB, Buffer.from(remitPref), Buffer.from(remitSuf),
   u32le(0), u32le(1000), remitPkg.atomicBeef],
  'err:Invalid',
  'Untrusted chain view (NoAnchor) fails Atomic BEEF SPV')

// 2. http_payments (BRC-105)
const hpB64 = Buffer.from(remitPkg.atomicBeef.toString('base64'), 'ascii')
add('http-pay-brc105-valid', 'http_pay_brc105',
  [u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, Buffer.from('1000'), Buffer.from(remitPref), Buffer.from(RECIP_PUB.toString('hex')),
   Buffer.from(remitSuf), hpB64, u32le(0)],
  'ok:000005dc',
  'BRC-105 payment verified via real BRC-29 key derivation + base64 Atomic BEEF SPV')

add('http-pay-brc105-underpaid', 'http_pay_brc105',
  [u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, Buffer.from('2000'), Buffer.from(remitPref), Buffer.from(RECIP_PUB.toString('hex')),
   Buffer.from(remitSuf), hpB64, u32le(0)],
  'err:Invalid',
  'BRC-105 payment below satoshisRequired (1500 < 2000) rejected')

const hpPayload = Buffer.from('brc105-payment-header')
const hpSig = signEcdsaDer(sha256(hpPayload), SENDER_PRIV)
add('http-pay-brc105-sig-valid', 'http_pay_sig', [hpPayload, hpSig, SENDER_PUB], 'ok', 'BRC-105 ECDSA signature valid')
add('http-pay-brc105-sig-forged', 'http_pay_sig', [hpPayload, flipLast(hpSig), SENDER_PUB], 'err:Invalid', 'BRC-105 forged ECDSA rejected')

// 3. http402 (BRC-121 / BRC-166)
// BRC-121 §3/§5: derivation suffix is base64(ascii time), not raw time.
const s402Nonce = 'nonce402', s402Time = '1700000000'
const s402Suffix = Buffer.from(s402Time, 'ascii').toString('base64')
const s402Pub = deriveBrc29Pub(SENDER_PRIV, RECIP_PRIV, s402Nonce, s402Suffix)
const s402Pkg = buildPaymentPackage(brc29P2pkh(s402Pub), 1200)
const s402B64 = Buffer.from(s402Pkg.atomicBeef.toString('base64'), 'ascii')

add('http402-simple-valid', 'http402_simple',
  [u32le(1), u32le(100), s402Pkg.headerHash, s402Pkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, Buffer.from('1200'), Buffer.from(RECIP_PUB.toString('hex')),
   s402B64, Buffer.from(SENDER_PUB.toString('hex')), Buffer.from(s402Nonce), Buffer.from(s402Time), Buffer.from('0')],
  'ok:000004b0',
  'BRC-121 simple402 verified via BRC-29 P2PKH (suffix base64(time)) + Atomic BEEF SPV')

add('http402-simple-wrong-vout', 'http402_simple',
  [u32le(1), u32le(100), s402Pkg.headerHash, s402Pkg.hdr,
   bigToBuf32(RECIP_PRIV), SENDER_PUB, Buffer.from('1200'), Buffer.from(RECIP_PUB.toString('hex')),
   s402B64, Buffer.from(SENDER_PUB.toString('hex')), Buffer.from(s402Nonce), Buffer.from(s402Time), Buffer.from('1')],
  'err:Invalid',
  'BRC-121 out-of-range vout rejected')

const p2pkhScr = brc29P2pkh(RECIP_PUB)
const p2pkhRaw = buildPaymentPackage(p2pkhScr, 2500).childTx
const p2pkhSig = signEcdsaDer(sha256d(p2pkhRaw), SENDER_PRIV)
add('http402-p2pkh-valid', 'http402_p2pkh',
  [Buffer.from('2000'), Buffer.from(p2pkhScr.toString('hex')), p2pkhRaw, SENDER_PUB, p2pkhSig],
  'ok:000009c4',
  'BRC-166 OPTIONAL local signed profile (not base): output sum (2500 >= 2000) + DER ECDSA over sha256d(rawtx) valid')

add('http402-p2pkh-forged-sig', 'http402_p2pkh',
  [Buffer.from('2000'), Buffer.from(p2pkhScr.toString('hex')), p2pkhRaw, SENDER_PUB, flipLast(p2pkhSig)],
  'err:Invalid',
  'BRC-166 optional signed profile: forged signature rejected')

// 4. pcw (Peer Cash Channels)
const pcwExp = Buffer.from('2026-12-31')
const pcwPolDig = sha256(Buffer.concat([SENDER_PUB, u64le(10, 0), u64le(1000, 0), u64le(1, 0), pcwExp]))
const pcwPolSig = signEcdsaDer(pcwPolDig, SENDER_PRIV)
add('pcw-policy-sig-valid', 'pcw_policy', [SENDER_PUB, u32le(10), u32le(1000), u32le(1), pcwExp, pcwPolSig], 'dispatch:policy', 'PCW signed policy verified')
add('pcw-policy-sig-forged', 'pcw_policy', [SENDER_PUB, u32le(10), u32le(1000), u32le(1), pcwExp, flipLast(pcwPolSig)], 'malformed:ecdsa-signature-invalid', 'PCW forged policy rejected')

const pcwNum = Buffer.from('INV-01'), pcwTerms = Buffer.from('net0'), pcwUnit = Buffer.from('sat'), pcwPh = Buffer.alloc(32, 0x33)
const pcwInvDig = sha256(Buffer.concat([pcwNum, pcwTerms, pcwUnit, u64le(500, 0), pcwPh]))
const pcwInvSig = signEcdsaDer(pcwInvDig, SENDER_PRIV)
add('pcw-invoice-sig-valid', 'pcw_invoice', [pcwNum, pcwTerms, pcwUnit, u32le(500), pcwPh, pcwInvSig, SENDER_PUB], 'dispatch:invoice', 'PCW signed invoice verified')

const htlcPre = Buffer.from('secret-preimage-32-bytes-0000001')
const htlcSha = sha256(htlcPre)
const htlcH160 = hash160(htlcPre)
const chDig = sha256(Buffer.concat([u32le(2), u32le(500), u64le(600, 0), u64le(400, 0), htlcSha]))
const chSigA = signEcdsaDer(chDig, SENDER_PRIV)
const chSigB = signEcdsaDer(chDig, RECIP_PRIV)

add('pcw-channel-state-valid', 'pcw_channel',
  [u32le(1), u32le(2), u32le(500), u32le(500), u32le(600), u32le(0), u32le(400), u32le(0), u32le(1000), u32le(0),
   htlcSha, htlcPre, SENDER_PUB, chSigA, RECIP_PUB, chSigB],
  'ok',
  'PCW channel update: seq 1->2, locktime 500, U64 600+400==1000, SHA-256 HTLC preimage, dual ECDSA')

add('pcw-channel-state-wrong-preimage', 'pcw_channel',
  [u32le(1), u32le(2), u32le(500), u32le(500), u32le(600), u32le(0), u32le(400), u32le(0), u32le(1000), u32le(0),
   htlcSha, flipLast(htlcPre), SENDER_PUB, chSigA, RECIP_PUB, chSigB],
  'err:Invalid',
  'PCW channel update with wrong HTLC preimage rejected')

add('pcw-channel-state-seq-regression', 'pcw_channel',
  [u32le(2), u32le(2), u32le(500), u32le(500), u32le(600), u32le(0), u32le(400), u32le(0), u32le(1000), u32le(0),
   htlcSha, htlcPre, SENDER_PUB, chSigA, RECIP_PUB, chSigB],
  'err:Invalid',
  'PCW channel update violating strict sequence monotonicity rejected')

add('pcw-channel-state-u64-overflow', 'pcw_channel',
  [u32le(1), u32le(2), u32le(500), u32le(500), u32le(0xffffffff), u32le(0xffffffff), u32le(1), u32le(0), u32le(0), u32le(0),
   htlcSha, htlcPre, SENDER_PUB, chSigA, RECIP_PUB, chSigB],
  'err:Invalid',
  'PCW channel balance U64 overflow (2^64-1 + 1) rejected')

add('pcw-channel-state-forged-b-sig', 'pcw_channel',
  [u32le(1), u32le(2), u32le(500), u32le(500), u32le(600), u32le(0), u32le(400), u32le(0), u32le(1000), u32le(0),
   htlcSha, htlcPre, SENDER_PUB, chSigA, RECIP_PUB, flipLast(chSigB)],
  'err:Invalid',
  'PCW channel forged counterparty B signature rejected')

// 5. offline_swaps (BRC-175 & BRC-256)
const swTopic = `tm_color_${'a1'.repeat(32)}_0`
const swTxid = 'b2'.repeat(32)
const swOuts = '0,2'
const swAttMsg = `1color-admit:v1:${swTopic}:${swTxid}:${swOuts}`
const swAttSig = signEcdsaDer(sha256(Buffer.from(swAttMsg, 'utf8')), SENDER_PRIV)
add('swaps-brc175-attest-valid', 'swaps_attest',
  [Buffer.from(swTopic), Buffer.from(swTxid), Buffer.from(swOuts), swAttSig, SENDER_PUB],
  'ok', 'BRC-175 admission attestation DER ECDSA valid')
add('swaps-brc175-attest-forged', 'swaps_attest',
  [Buffer.from(swTopic), Buffer.from(swTxid), Buffer.from(swOuts), flipLast(swAttSig), SENDER_PUB],
  'err:Invalid', 'BRC-175 forged attestation rejected')

add('swaps-brc175-beef-valid', 'swaps_beef',
  [u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr, remitPkg.beefV2],
  'ok', 'BRC-175 bundle BEEF verified via SpvPackage.verify_beef_spv')

add('swaps-brc256-htlc-valid', 'swaps_htlc', [htlcPre, htlcSha, htlcH160], 'ok', 'BRC-256 HTLC SHA-256 + HASH160 match')
add('swaps-brc256-htlc-wrong-preimage', 'swaps_htlc', [flipLast(htlcPre), htlcSha, htlcH160], 'err:Invalid', 'BRC-256 HTLC wrong preimage rejected')

const swCancelMsg = `brc256:cancel:${'c3'.repeat(32)}`
const swCancelSig = signEcdsaDer(sha256(Buffer.from(swCancelMsg, 'utf8')), SENDER_PRIV)
add('swaps-brc256-cancel-sig-valid', 'swaps_msg_sig', [Buffer.from(swCancelMsg), swCancelSig, SENDER_PUB], 'ok', 'BRC-256 cancel ECDSA valid')

add('swaps-brc256-timelock-valid', 'swaps_timelock',
  [u32le(1700200000), u32le(1700100000), u32le(950), u32le(0), u32le(50), u32le(0), u32le(1000), u32le(0)],
  'ok', 'BRC-256 timelock 500000000 <= t2 < t1 and pay+fee == total_locked')
add('swaps-brc256-timelock-u64-overflow', 'swaps_timelock',
  [u32le(1700200000), u32le(1700100000), u32le(0xffffffff), u32le(0xffffffff), u32le(1), u32le(0), u32le(0), u32le(0)],
  'err:Invalid', 'BRC-256 pay+fee U64 overflow rejected')

// 6. dpp (BRC-27/28/70)
const dppSender = 'alice@example.com', dppRef = 'ref-1234', dppPay = Buffer.from('dpp-payment-body')
const dppSig = signEcdsaDer(sha256(Buffer.concat([Buffer.from(`${dppSender}|${dppRef}`), dppPay])), SENDER_PRIV)
add('dpp-remit-sig-valid', 'dpp_sig', [Buffer.from(dppSender), Buffer.from(dppRef), dppPay, dppSig, SENDER_PUB], 'ok', 'DPP remittance ECDSA valid')
add('dpp-remit-sig-forged', 'dpp_sig', [Buffer.from(dppSender), Buffer.from(dppRef), dppPay, flipLast(dppSig), SENDER_PUB], 'err:Invalid', 'DPP forged remittance rejected')
add('dpp-beef-spv-valid', 'dpp_beef', [u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr, remitPkg.beefV2], 'ok', 'DPP BRC-70 BEEF SPV valid')

// 7. pay_identifiers (BRC-125 / BRC-235)
const pidType = Buffer.alloc(32, 0x12), pidSer = Buffer.alloc(32, 0x34), pidRev = Buffer.alloc(32, 0x00)
const pidCertSelf = buildSignedCert({
  typeId: pidType, serial: pidSer, subjectPub: SENDER_PUB, certifierPriv: SENDER_PRIV,
  revTxid: pidRev, revVout: 0, fname: Buffer.from('paymail'), fval: Buffer.from('YWxpY2VAZXhhbXBsZS5jb20=')
})
const pidCertMismatch = buildSignedCert({
  typeId: pidType, serial: pidSer, subjectPub: RECIP_PUB, certifierPriv: SENDER_PRIV,
  revTxid: pidRev, revVout: 0, fname: Buffer.from('paymail'), fval: Buffer.from('YWxpY2VAZXhhbXBsZS5jb20=')
})
add('payid-profile-cert-valid', 'payid_cert', certArgs(pidCertSelf), 'ok', 'BRC-235 self-signed BRC-52 profile certificate valid')
add('payid-profile-cert-subject-mismatch', 'payid_cert', certArgs(pidCertMismatch), 'err:Invalid', 'BRC-235 non-self-signed certificate (subject != certifier) rejected')

const pidUri = Buffer.from(`peerpay:${SENDER_PUB.toString('hex')}?sats=1000`)
const pidUriSig = signEcdsaDer(sha256(pidUri), SENDER_PRIV)
add('payid-req-sig-valid', 'payid_req_sig', [pidUri, pidUriSig, SENDER_PUB], 'ok', 'BRC-125 signed payment request valid')
add('payid-req-sig-forged', 'payid_req_sig', [pidUri, flipLast(pidUriSig), SENDER_PUB], 'err:Invalid', 'BRC-125 forged payment request rejected')

// 8. airgap (BRC-141 / BRC-225)
const agPayload = Buffer.from('airgap-authenticated-payload-v1')
const agCrc = crc32(agPayload)
const agSig = signEcdsaDer(sha256(agPayload), SENDER_PRIV)
add('airgap-signed-payload-valid', 'airgap_signed', [agPayload, u32le(agCrc), agSig, SENDER_PUB], 'ok', 'AirGap payload byte-domain + IEEE CRC-32 + ECDSA valid')
add('airgap-signed-payload-bad-crc', 'airgap_signed', [agPayload, u32le((agCrc ^ 1) >>> 0), agSig, SENDER_PUB], 'err:Invalid', 'AirGap CRC-32 mismatch rejected')
add('airgap-signed-payload-forged-sig', 'airgap_signed', [agPayload, u32le(agCrc), flipLast(agSig), SENDER_PUB], 'err:Invalid', 'AirGap forged ECDSA signature rejected')
add('airgap-beef-spv-valid', 'airgap_beef', [u32le(0), u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr, remitPkg.beefV2], 'ok', 'AirGap BEEF SPV payload verified')
add('airgap-atomic-spv-valid', 'airgap_beef', [u32le(1), u32le(1), u32le(100), remitPkg.headerHash, remitPkg.hdr, remitPkg.atomicBeef], 'ok', 'AirGap Atomic BEEF SPV payload verified')

const outPath = join(dirname(fileURLToPath(import.meta.url)), 'fixtures.jsonl')
writeFileSync(outPath, fixtures.map(f => JSON.stringify(f)).join('\n') + '\n', 'utf8')
console.log(`wrote ${fixtures.length} fixtures to ${outPath}`)
