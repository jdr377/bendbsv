import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc3/consumer.mjs <pkg-index.mjs> <vectors.json>')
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

const anyonePriv = hex(v.anyone_priv_hex)
const alicePriv = hex(v.alice_priv_hex)
const alicePub = hex(v.alice_pub_hex)
const bobPriv = hex(v.bob_priv_hex)
const bobPub = hex(v.bob_pub_hex)
const malloryPriv = hex(v.mallory_priv_hex)
const officialSignerPub = hex(v.official_signer_pub_hex)
const officialMsg = hex(v.official_msg_hex)
const officialMsgTampered = hex(v.official_msg_tampered_hex)
const officialSig = hex(v.official_sig_hex)
const bilateralMsg = hex(v.bilateral_msg_hex)
const bilateralMsgSha256 = hex(v.bilateral_msg_sha256_hex)
const expectedBilateralSig = hex(v.expected_bilateral_sig_hex)
const bilateralHighSSig = hex(v.bilateral_high_s_sig_hex)
const selfMsg = hex(v.self_msg_hex)
const expectedSelfSig = hex(v.expected_self_sig_hex)
const anyoneMsg = hex(v.anyone_msg_hex)
const expectedAnyoneSig = hex(v.expected_anyone_sig_hex)
const badDerTrailing = hex(v.bad_der_trailing_hex)
const badDerNoncanonical = hex(v.bad_der_noncanonical_hex)
const brc29PaymentSig = hex(v.brc29_payment_sig_hex)
const offCurvePub = hex(v.off_curve_pub_hex)

// 1. brc3-official-vector-ok (R010)
const r1 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'BRC3 Test', keyId: '42',
  counterparty: officialSignerPub, forSelf: false,
  data: officialMsg, signature: officialSig, privateKey: anyonePriv,
})
req(r1.status === 'ok' && r1.valid === true, `brc3-official-vector-ok got ${r1.status}`)
pass('brc3-official-vector-ok')

// 2. brc3-official-vector-tampered-msg-rejected (R008/R010)
const r2 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'BRC3 Test', keyId: '42',
  counterparty: officialSignerPub, forSelf: false,
  data: officialMsgTampered, signature: officialSig, privateKey: anyonePriv,
})
req(r2.status === 'auth-failed', `brc3-official-vector-tampered-msg-rejected got ${r2.status}`)
pass('brc3-official-vector-tampered-msg-rejected')

// 3. brc3-bilateral-sign-verify-ok (R001/R003/R004/R006)
const s3 = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: bobPub, data: bilateralMsg, privateKey: alicePriv,
})
req(s3.status === 'ok' && eqBytes(s3.signature, expectedBilateralSig), `brc3-bilateral-sign got ${s3.status}`)
const v3 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, forSelf: false, data: bilateralMsg, signature: s3.signature, privateKey: bobPriv,
})
req(v3.status === 'ok' && v3.valid === true, `brc3-bilateral-verify got ${v3.status}`)
pass('brc3-bilateral-sign-verify-ok')

// 4. brc3-bilateral-third-party-rejected (R001)
const r4 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, forSelf: false, data: bilateralMsg, signature: s3.signature, privateKey: malloryPriv,
})
req(r4.status === 'auth-failed', `brc3-bilateral-third-party-rejected got ${r4.status}`)
pass('brc3-bilateral-third-party-rejected')

// 5. brc3-bilateral-forself-inverted-rejected (R004)
const r5 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, forSelf: true, data: bilateralMsg, signature: s3.signature, privateKey: bobPriv,
})
req(r5.status === 'auth-failed', `brc3-bilateral-forself-inverted-rejected got ${r5.status}`)
pass('brc3-bilateral-forself-inverted-rejected')

// 6. brc3-bilateral-signer-forself-true-ok (R004)
const r6 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: bobPub, forSelf: true, data: bilateralMsg, signature: s3.signature, privateKey: alicePriv,
})
req(r6.status === 'ok' && r6.valid === true, `brc3-bilateral-signer-forself-true-ok got ${r6.status}`)
pass('brc3-bilateral-signer-forself-true-ok')

// 7. brc3-self-sign-verify-ok
const s7 = core.brc3CreateSignature({
  securityLevel: 1, protocolName: 'self notes', keyId: 'note-1',
  counterparty: 'self', data: selfMsg, privateKey: alicePriv,
})
req(s7.status === 'ok' && eqBytes(s7.signature, expectedSelfSig), `brc3-self-sign got ${s7.status}`)
const v7 = core.brc3VerifySignature({
  securityLevel: 1, protocolName: 'self notes', keyId: 'note-1',
  counterparty: 'self', data: selfMsg, signature: s7.signature, privateKey: alicePriv,
})
req(v7.status === 'ok' && v7.valid === true, `brc3-self-verify got ${v7.status}`)
pass('brc3-self-sign-verify-ok')

// 8. brc3-self-other-party-rejected
const r8a = core.brc3VerifySignature({
  securityLevel: 1, protocolName: 'self notes', keyId: 'note-1',
  counterparty: 'self', data: selfMsg, signature: s7.signature, privateKey: bobPriv,
})
const r8b = core.brc3VerifySignature({
  securityLevel: 1, protocolName: 'self notes', keyId: 'note-1',
  counterparty: alicePub, data: selfMsg, signature: s7.signature, privateKey: bobPriv,
})
req(r8a.status === 'auth-failed' && r8b.status === 'auth-failed', `brc3-self-other-party-rejected got ${r8a.status}/${r8b.status}`)
pass('brc3-self-other-party-rejected')

// 9. brc3-anyone-sign-verify-ok
const s9 = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'public attest', keyId: 'pub-1',
  counterparty: 'anyone', data: anyoneMsg, privateKey: alicePriv,
})
req(s9.status === 'ok' && eqBytes(s9.signature, expectedAnyoneSig), `brc3-anyone-sign got ${s9.status}`)
const v9 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'public attest', keyId: 'pub-1',
  counterparty: alicePub, forSelf: false, data: anyoneMsg, signature: s9.signature, privateKey: anyonePriv,
})
req(v9.status === 'ok' && v9.valid === true, `brc3-anyone-verify got ${v9.status}`)
pass('brc3-anyone-sign-verify-ok')

// 10. brc3-direct-hash-sign-verify-ok
const s10 = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: bobPub, hashToDirectlySign: bilateralMsgSha256, privateKey: alicePriv,
})
req(s10.status === 'ok' && eqBytes(s10.signature, s3.signature), `brc3-direct-hash-sign got ${s10.status}`)
const v10a = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, data: bilateralMsg, signature: s10.signature, privateKey: bobPriv,
})
const v10b = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, hashToDirectlyVerify: bilateralMsgSha256, signature: s10.signature, privateKey: bobPriv,
})
req(v10a.status === 'ok' && v10b.status === 'ok', `brc3-direct-hash-verify got ${v10a.status}/${v10b.status}`)
pass('brc3-direct-hash-sign-verify-ok')

// 11. brc3-direct-hash-wrong-len-rejected
const r11a = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: bobPub, hashToDirectlySign: new Uint8Array(31), privateKey: alicePriv,
})
const r11b = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, hashToDirectlyVerify: new Uint8Array(33), signature: s3.signature, privateKey: bobPriv,
})
req(r11a.status === 'invalid-format' && r11b.status === 'invalid-format', `brc3-direct-hash-wrong-len-rejected got ${r11a.status}/${r11b.status}`)
pass('brc3-direct-hash-wrong-len-rejected')

// 12. brc3-high-s-verify-accepted
const r12 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, data: bilateralMsg, signature: bilateralHighSSig, privateKey: bobPriv,
})
req(r12.status === 'ok' && r12.valid === true, `brc3-high-s-verify-accepted got ${r12.status}`)
pass('brc3-high-s-verify-accepted')

// 13. brc3-bad-der-trailing-byte-rejected
const r13 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'BRC3 Test', keyId: '42',
  counterparty: officialSignerPub, data: officialMsg, signature: badDerTrailing, privateKey: anyonePriv,
})
req(r13.status === 'invalid-format', `brc3-bad-der-trailing-byte-rejected got ${r13.status}`)
pass('brc3-bad-der-trailing-byte-rejected')

// 14. brc3-bad-der-truncated-rejected
const r14 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'BRC3 Test', keyId: '42',
  counterparty: officialSignerPub, data: officialMsg, signature: officialSig.subarray(0, officialSig.length - 1), privateKey: anyonePriv,
})
req(r14.status === 'invalid-format', `brc3-bad-der-truncated-rejected got ${r14.status}`)
pass('brc3-bad-der-truncated-rejected')

// 15. brc3-bad-der-noncanonical-rejected
const r15 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'BRC3 Test', keyId: '42',
  counterparty: officialSignerPub, data: officialMsg, signature: badDerNoncanonical, privateKey: anyonePriv,
})
req(r15.status === 'invalid-format', `brc3-bad-der-noncanonical-rejected got ${r15.status}`)
pass('brc3-bad-der-noncanonical-rejected')

// 16. brc3-brc44-payment-sign-denied
const r16 = core.brc3CreateSignature({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pay-1 out-0',
  counterparty: bobPub, data: bilateralMsg, privateKey: alicePriv,
})
req(r16.status === 'permission-denied', `brc3-brc44-payment-sign-denied got ${r16.status}`)
pass('brc3-brc44-payment-sign-denied')

// 17. brc3-brc44-payment-alias-sign-denied
const r17 = core.brc3CreateSignature({
  securityLevel: 2, protocolName: '3241645161D8', keyId: 'pay-1 out-0',
  counterparty: bobPub, data: bilateralMsg, privateKey: alicePriv,
})
req(r17.status === 'permission-denied', `brc3-brc44-payment-alias-sign-denied got ${r17.status}`)
pass('brc3-brc44-payment-alias-sign-denied')

// 18. brc3-brc44-admin-sign-denied (BRC-43/44 admin prefix rejected at protocol validation)
const r18 = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'admin secret', keyId: 'k1',
  counterparty: bobPub, data: bilateralMsg, privateKey: alicePriv,
})
req(r18.status === 'invalid-format', `brc3-brc44-admin-sign-denied got ${r18.status}`)
pass('brc3-brc44-admin-sign-denied')

// 19. brc3-brc44-payment-verify-allowed
const r19 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pay-1 out-0',
  counterparty: alicePub, forSelf: false, data: bilateralMsg, signature: brc29PaymentSig, privateKey: bobPriv,
})
req(r19.status === 'ok' && r19.valid === true, `brc3-brc44-payment-verify-allowed got ${r19.status}`)
pass('brc3-brc44-payment-verify-allowed')

// 20. brc3-protocol-normalization-ok
const s20 = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'BRC3 Test', keyId: '42',
  counterparty: bobPub, data: bilateralMsg, privateKey: alicePriv,
})
req(s20.status === 'ok', `brc3-protocol-norm-sign got ${s20.status}`)
const v20 = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'brc3 test', keyId: '42',
  counterparty: alicePub, forSelf: false, data: bilateralMsg, signature: s20.signature, privateKey: bobPriv,
})
req(v20.status === 'ok' && v20.valid === true, `brc3-protocol-normalization-ok got ${v20.status}`)
pass('brc3-protocol-normalization-ok')

// --- JS-only boundary cases ---

// JS-1. Default counterparties: omitted create -> 'anyone', omitted verify -> 'self'
const dCreate = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'public attest', keyId: 'pub-1',
  data: anyoneMsg, privateKey: alicePriv,
})
req(dCreate.status === 'ok' && eqBytes(dCreate.signature, expectedAnyoneSig), `js-default-create got ${dCreate.status}`)
const dVerify = core.brc3VerifySignature({
  securityLevel: 1, protocolName: 'self notes', keyId: 'note-1',
  data: selfMsg, signature: expectedSelfSig, privateKey: alicePriv,
})
req(dVerify.status === 'ok' && dVerify.valid === true, `js-default-verify got ${dVerify.status}`)
pass('js-defaults-anyone-create-self-verify')

// JS-2. Both data and direct hash rejected
const bothC = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: bobPub, data: bilateralMsg, hashToDirectlySign: bilateralMsgSha256, privateKey: alicePriv,
})
const bothV = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, data: bilateralMsg, hashToDirectlyVerify: bilateralMsgSha256, signature: s3.signature, privateKey: bobPriv,
})
req(bothC.status === 'bad-argument' && bothV.status === 'bad-argument', `js-both-data-and-hash got ${bothC.status}/${bothV.status}`)
pass('js-both-data-and-hash-rejected')

// JS-3. Neither data nor direct hash rejected
const neitherC = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: bobPub, privateKey: alicePriv,
})
const neitherV = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: alicePub, signature: s3.signature, privateKey: bobPriv,
})
req(neitherC.status === 'bad-argument' && neitherV.status === 'bad-argument', `js-neither-data-nor-hash got ${neitherC.status}/${neitherV.status}`)
pass('js-neither-data-nor-hash-rejected')

// JS-4. Invalid protocol / securityLevel rejected
const badProto = core.brc3CreateSignature({
  securityLevel: 2, protocolName: '', keyId: 'doc-7',
  counterparty: bobPub, data: bilateralMsg, privateKey: alicePriv,
})
const badLvl = core.brc3CreateSignature({
  securityLevel: 3, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: bobPub, data: bilateralMsg, privateKey: alicePriv,
})
req(badProto.status === 'invalid-format' && badLvl.status === 'bad-argument', `js-invalid-protocol got ${badProto.status}/${badLvl.status}`)
pass('js-invalid-protocol-rejected')

// JS-5. Off-curve explicit counterparty pubkey rejected
const offC = core.brc3CreateSignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: offCurvePub, data: bilateralMsg, privateKey: alicePriv,
})
const offV = core.brc3VerifySignature({
  securityLevel: 2, protocolName: 'document signing', keyId: 'doc-7',
  counterparty: offCurvePub, data: bilateralMsg, signature: s3.signature, privateKey: bobPriv,
})
req(offC.status !== 'ok' && offV.status !== 'ok', `js-off-curve-counterparty got ${offC.status}/${offV.status}`)
pass('js-off-curve-counterparty-rejected')

console.log(`JS_BRC3_OK count=${count}`)
