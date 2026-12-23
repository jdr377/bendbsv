import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc2/consumer.mjs <pkg-index.mjs> <vectors.json>')
  process.exit(2)
}

const pkg = await import(pathToFileURL(pkgIndex).href)
const core = { ...pkg.consumer, ...pkg.wallet }
const v = JSON.parse(readFileSync(vectorsPath, 'utf8'))

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'))
const eqBytes = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i])

function req(cond, msg) {
  if (!cond) {
    console.error('FAIL', msg)
    process.exit(1)
  }
}

let count = 0
function pass(id) {
  console.log('PASS', id)
  count++
}

const officialPriv = hex(v.official_priv_hex)
const officialPeerPub = hex(v.official_peer_pub_hex)
const officialCt = hex(v.official_ct_hex)
const officialPt = hex(v.official_pt_hex)
const officialHmacMsg = hex(v.official_hmac_msg_hex)
const officialHmac = hex(v.official_hmac_hex)
const anyonePriv = hex(v.anyone_priv_hex)
const alicePriv = hex(v.alice_priv_hex)
const alicePub = hex(v.alice_pub_hex)
const bobPriv = hex(v.bob_priv_hex)
const bobPub = hex(v.bob_pub_hex)
const malloryPriv = hex(v.mallory_priv_hex)
const iv1 = hex(v.iv1_hex)
const iv2 = hex(v.iv2_hex)
const bilateralPt = hex(v.bilateral_pt_hex)
const expectedBilateralCt = hex(v.expected_bilateral_ct_hex)
const expectedEmptyCt = hex(v.expected_empty_ct_hex)
const expectedBilateralHmac = hex(v.expected_bilateral_hmac_hex)
const selfPt = hex(v.self_pt_hex)
const expectedSelfCt = hex(v.expected_self_ct_hex)
const anyonePt = hex(v.anyone_pt_hex)
const expectedAnyoneCt = hex(v.expected_anyone_ct_hex)
const offCurvePub = hex(v.off_curve_pub_hex)
const legacyHashedXyCt = hex(v.legacy_hashed_xy_ct_hex)

// 1. brc2-official-decrypt-vector-ok (R011)
const r1 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'BRC2 Test', keyId: '42',
  counterparty: officialPeerPub, ciphertext: officialCt, privateKey: officialPriv,
})
req(r1.status === 'ok' && eqBytes(r1.plaintext, officialPt), `brc2-official-decrypt-vector-ok got ${r1.status}`)
pass('brc2-official-decrypt-vector-ok')

// 2. brc2-official-hmac-vector-ok (R011)
const r2c = core.brc2CreateHmac({
  securityLevel: 2, protocolName: 'BRC2 Test', keyId: '42',
  counterparty: officialPeerPub, data: officialHmacMsg, privateKey: officialPriv,
})
req(r2c.status === 'ok' && eqBytes(r2c.hmac, officialHmac), `brc2-official-hmac-create got ${r2c.status}`)
const r2v = core.brc2VerifyHmac({
  securityLevel: 2, protocolName: 'BRC2 Test', keyId: '42',
  counterparty: officialPeerPub, data: officialHmacMsg, hmac: officialHmac, privateKey: officialPriv,
})
req(r2v.status === 'ok' && r2v.valid === true, `brc2-official-hmac-verify got ${r2v.status}`)
pass('brc2-official-hmac-vector-ok')

// 3. brc2-official-hmac-tampered-rejected (R011)
const badMac = Uint8Array.from(officialHmac)
badMac[0] ^= 0x01
const r3 = core.brc2VerifyHmac({
  securityLevel: 2, protocolName: 'BRC2 Test', keyId: '42',
  counterparty: officialPeerPub, data: officialHmacMsg, hmac: badMac, privateKey: officialPriv,
})
req(r3.status === 'auth-failed', `brc2-official-hmac-tampered-rejected got ${r3.status}`)
pass('brc2-official-hmac-tampered-rejected')

// 4. brc2-bilateral-encrypt-decrypt-ok (R002/R003/R004)
const e4 = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, iv: iv1, plaintext: bilateralPt, privateKey: alicePriv,
})
req(e4.status === 'ok' && eqBytes(e4.ciphertext, expectedBilateralCt), `brc2-bilateral-encrypt got ${e4.status}`)
const d4 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: e4.ciphertext, privateKey: bobPriv,
})
req(d4.status === 'ok' && eqBytes(d4.plaintext, bilateralPt), `brc2-bilateral-decrypt got ${d4.status}`)
pass('brc2-bilateral-encrypt-decrypt-ok')

// 5. brc2-bilateral-empty-plaintext-48b-ok (R003/R004)
const e5 = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, iv: iv1, plaintext: new Uint8Array(0), privateKey: alicePriv,
})
req(e5.status === 'ok' && e5.ciphertext.length === 48 && eqBytes(e5.ciphertext, expectedEmptyCt), `brc2-empty-enc got ${e5.status}`)
const d5 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: e5.ciphertext, privateKey: bobPriv,
})
req(d5.status === 'ok' && d5.plaintext.length === 0, `brc2-empty-dec got ${d5.status}`)
pass('brc2-bilateral-empty-plaintext-48b-ok')

// 6. brc2-decrypt-tampered-tag-rejected (R005)
const tamTag = Uint8Array.from(e4.ciphertext)
tamTag[tamTag.length - 1] ^= 0x80
const r6 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: tamTag, privateKey: bobPriv,
})
req(r6.status === 'auth-failed' && r6.plaintext === undefined, `brc2-decrypt-tampered-tag-rejected got ${r6.status}`)
pass('brc2-decrypt-tampered-tag-rejected')

// 7. brc2-decrypt-tampered-iv-rejected (R005)
const tamIv = Uint8Array.from(e4.ciphertext)
tamIv[0] ^= 0x01
const r7 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: tamIv, privateKey: bobPriv,
})
req(r7.status === 'auth-failed' && r7.plaintext === undefined, `brc2-decrypt-tampered-iv-rejected got ${r7.status}`)
pass('brc2-decrypt-tampered-iv-rejected')

// 8. brc2-decrypt-tampered-ct-rejected (R005)
const tamCt = Uint8Array.from(e4.ciphertext)
tamCt[32] ^= 0x04
const r8 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: tamCt, privateKey: bobPriv,
})
req(r8.status === 'auth-failed' && r8.plaintext === undefined, `brc2-decrypt-tampered-ct-rejected got ${r8.status}`)
pass('brc2-decrypt-tampered-ct-rejected')

// 9. brc2-decrypt-wrong-party-rejected
const r9 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: e4.ciphertext, privateKey: malloryPriv,
})
req(r9.status === 'auth-failed', `brc2-decrypt-wrong-party-rejected got ${r9.status}`)
pass('brc2-decrypt-wrong-party-rejected')

// 10. brc2-decrypt-wrong-keyid-rejected
const r10 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-2',
  counterparty: alicePub, ciphertext: e4.ciphertext, privateKey: bobPriv,
})
req(r10.status === 'auth-failed', `brc2-decrypt-wrong-keyid-rejected got ${r10.status}`)
pass('brc2-decrypt-wrong-keyid-rejected')

// 11. brc2-decrypt-short-47b-rejected (R004)
const r11 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: e5.ciphertext.subarray(0, 47), privateKey: bobPriv,
})
req(r11.status === 'invalid-format', `brc2-decrypt-short-47b-rejected got ${r11.status}`)
pass('brc2-decrypt-short-47b-rejected')

// 12. brc2-encrypt-bad-iv-len-rejected (R003)
const r12a = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, iv: iv1.subarray(0, 12), plaintext: bilateralPt, privateKey: alicePriv,
})
const r12b = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, iv: iv1.subarray(0, 31), plaintext: bilateralPt, privateKey: alicePriv,
})
req(r12a.status === 'invalid-format' && r12b.status === 'invalid-format', `brc2-encrypt-bad-iv-len-rejected got ${r12a.status}/${r12b.status}`)
pass('brc2-encrypt-bad-iv-len-rejected')

// 13. brc2-self-encrypt-decrypt-ok (R008/R009)
const e13 = core.brc2Encrypt({
  securityLevel: 1, protocolName: 'self vault', keyId: 'note-1',
  counterparty: 'self', iv: iv2, plaintext: selfPt, privateKey: alicePriv,
})
req(e13.status === 'ok' && eqBytes(e13.ciphertext, expectedSelfCt), `brc2-self-enc got ${e13.status}`)
const d13 = core.brc2Decrypt({
  securityLevel: 1, protocolName: 'self vault', keyId: 'note-1',
  counterparty: 'self', ciphertext: e13.ciphertext, privateKey: alicePriv,
})
const d13b = core.brc2Decrypt({
  securityLevel: 1, protocolName: 'self vault', keyId: 'note-1',
  counterparty: 'self', ciphertext: e13.ciphertext, privateKey: bobPriv,
})
req(d13.status === 'ok' && eqBytes(d13.plaintext, selfPt) && d13b.status === 'auth-failed', `brc2-self-dec got ${d13.status}/${d13b.status}`)
pass('brc2-self-encrypt-decrypt-ok')

// 14. brc2-anyone-public-decryptable-ok (R007)
const e14 = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'public blob', keyId: 'p-1',
  counterparty: 'anyone', iv: iv1, plaintext: anyonePt, privateKey: alicePriv,
})
req(e14.status === 'ok' && eqBytes(e14.ciphertext, expectedAnyoneCt), `brc2-anyone-enc got ${e14.status}`)
const d14 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'public blob', keyId: 'p-1',
  counterparty: alicePub, ciphertext: e14.ciphertext, privateKey: anyonePriv,
})
req(d14.status === 'ok' && eqBytes(d14.plaintext, anyonePt), `brc2-anyone-dec got ${d14.status}`)
pass('brc2-anyone-public-decryptable-ok')

// 15. brc2-hmac-bilateral-roundtrip-ok
const h15 = core.brc2CreateHmac({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, data: bilateralPt, privateKey: alicePriv,
})
req(h15.status === 'ok' && eqBytes(h15.hmac, expectedBilateralHmac), `brc2-hmac-create got ${h15.status}`)
const v15a = core.brc2VerifyHmac({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, data: bilateralPt, hmac: h15.hmac, privateKey: bobPriv,
})
const v15b = core.brc2VerifyHmac({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, data: bilateralPt, hmac: h15.hmac, privateKey: malloryPriv,
})
req(v15a.status === 'ok' && v15a.valid === true && v15b.status === 'auth-failed', `brc2-hmac-verify got ${v15a.status}/${v15b.status}`)
pass('brc2-hmac-bilateral-roundtrip-ok')

// 16. brc2-hmac-wrong-len-rejected
const r16a = core.brc2VerifyHmac({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, data: bilateralPt, hmac: h15.hmac.subarray(0, 31), privateKey: bobPriv,
})
const r16b = core.brc2VerifyHmac({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, data: bilateralPt, hmac: new Uint8Array(33), privateKey: bobPriv,
})
req(r16a.status === 'invalid-format' && r16b.status === 'invalid-format', `brc2-hmac-wrong-len got ${r16a.status}/${r16b.status}`)
pass('brc2-hmac-wrong-len-rejected')

// 17. brc2-brc44-payment-encrypt-denied
const r17 = core.brc2Encrypt({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pay-1 out-0',
  counterparty: bobPub, iv: iv1, plaintext: bilateralPt, privateKey: alicePriv,
})
req(r17.status === 'permission-denied', `brc2-brc44-payment-encrypt-denied got ${r17.status}`)
pass('brc2-brc44-payment-encrypt-denied')

// 18. brc2-brc44-payment-decrypt-denied
const r18 = core.brc2Decrypt({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pay-1 out-0',
  counterparty: alicePub, ciphertext: e4.ciphertext, privateKey: bobPriv,
})
req(r18.status === 'permission-denied', `brc2-brc44-payment-decrypt-denied got ${r18.status}`)
pass('brc2-brc44-payment-decrypt-denied')

// 19. brc2-brc44-payment-hmac-denied
const r19a = core.brc2CreateHmac({
  securityLevel: 2, protocolName: '3241645161D8', keyId: 'pay-1 out-0',
  counterparty: bobPub, data: bilateralPt, privateKey: alicePriv,
})
const r19b = core.brc2VerifyHmac({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pay-1 out-0',
  counterparty: alicePub, data: bilateralPt, hmac: expectedBilateralHmac, privateKey: bobPriv,
})
req(r19a.status === 'permission-denied' && r19b.status === 'permission-denied', `brc2-brc44-payment-hmac-denied got ${r19a.status}/${r19b.status}`)
pass('brc2-brc44-payment-hmac-denied')

// 20. brc2-brc44-admin-encrypt-denied
const r20 = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'admin secret', keyId: 'k1',
  counterparty: bobPub, iv: iv1, plaintext: bilateralPt, privateKey: alicePriv,
})
req(r20.status === 'invalid-format', `brc2-brc44-admin-encrypt-denied got ${r20.status}`)
pass('brc2-brc44-admin-encrypt-denied')

// 21. brc2-protocol-normalization-ok
const e21 = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'BRC2 Test', keyId: '42',
  counterparty: bobPub, iv: iv1, plaintext: bilateralPt, privateKey: alicePriv,
})
const d21 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'brc2 test', keyId: '42',
  counterparty: alicePub, ciphertext: e21.ciphertext, privateKey: bobPriv,
})
req(e21.status === 'ok' && d21.status === 'ok' && eqBytes(d21.plaintext, bilateralPt), `brc2-protocol-normalization-ok got ${e21.status}/${d21.status}`)
pass('brc2-protocol-normalization-ok')

// 22. brc2-two-distinct-ivs-same-key-ok (R003)
const e22 = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, iv: iv2, plaintext: bilateralPt, privateKey: alicePriv,
})
req(e22.status === 'ok' && !eqBytes(e22.ciphertext, e4.ciphertext), `brc2-distinct-iv-enc got ${e22.status}`)
const d22 = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: e22.ciphertext, privateKey: bobPriv,
})
req(d22.status === 'ok' && eqBytes(d22.plaintext, bilateralPt), `brc2-distinct-iv-dec got ${d22.status}`)
pass('brc2-two-distinct-ivs-same-key-ok')

// --- JS-only boundary cases ---

// JS-1. Default counterparty is 'self' across all 4 BRC-2 operations
const defE = core.brc2Encrypt({
  securityLevel: 1, protocolName: 'self vault', keyId: 'note-1',
  iv: iv2, plaintext: selfPt, privateKey: alicePriv,
})
req(defE.status === 'ok' && eqBytes(defE.ciphertext, expectedSelfCt), `js-default-enc got ${defE.status}`)
const defD = core.brc2Decrypt({
  securityLevel: 1, protocolName: 'self vault', keyId: 'note-1',
  ciphertext: defE.ciphertext, privateKey: alicePriv,
})
const defH = core.brc2CreateHmac({
  securityLevel: 1, protocolName: 'self vault', keyId: 'note-1',
  data: selfPt, privateKey: alicePriv,
})
const defV = core.brc2VerifyHmac({
  securityLevel: 1, protocolName: 'self vault', keyId: 'note-1',
  data: selfPt, hmac: defH.hmac, privateKey: alicePriv,
})
req(defD.status === 'ok' && eqBytes(defD.plaintext, selfPt) && defH.status === 'ok' && defV.status === 'ok', 'js-defaults-self-counterparty-ok')
pass('js-defaults-self-counterparty-ok')

// JS-2. Missing IV rejected
const noIv = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, plaintext: bilateralPt, privateKey: alicePriv,
})
req(noIv.status === 'bad-argument', `js-missing-iv-rejected got ${noIv.status}`)
pass('js-missing-iv-rejected')

// JS-3. Invalid protocol / securityLevel rejected
const badProto = core.brc2Encrypt({
  securityLevel: 2, protocolName: '', keyId: 'session-1',
  counterparty: bobPub, iv: iv1, plaintext: bilateralPt, privateKey: alicePriv,
})
const badLvl = core.brc2Encrypt({
  securityLevel: 3, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobPub, iv: iv1, plaintext: bilateralPt, privateKey: alicePriv,
})
req(badProto.status === 'invalid-format' && badLvl.status === 'bad-argument', `js-invalid-protocol-and-level-rejected got ${badProto.status}/${badLvl.status}`)
pass('js-invalid-protocol-and-level-rejected')

// JS-4. Off-curve explicit counterparty pubkey rejected
const offE = core.brc2Encrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: offCurvePub, iv: iv1, plaintext: bilateralPt, privateKey: alicePriv,
})
const offH = core.brc2CreateHmac({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: offCurvePub, data: bilateralPt, privateKey: alicePriv,
})
req(offE.status !== 'ok' && offH.status !== 'ok', `js-off-curve-counterparty-rejected got ${offE.status}/${offH.status}`)
pass('js-off-curve-counterparty-rejected')

// JS-5. Legacy hashed SHA256(X||Y) ciphertext fails authentication (R004 Compatibility Clarification)
const leg = core.brc2Decrypt({
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: alicePub, ciphertext: legacyHashedXyCt, privateKey: bobPriv,
})
req(leg.status === 'auth-failed' && leg.plaintext === undefined, `js-legacy-hashed-xy-key-rejected got ${leg.status}`)
pass('js-legacy-hashed-xy-key-rejected')

console.log(`JS_BRC2_OK count=${count}`)
