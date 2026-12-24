import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc77/consumer.mjs <pkg-index.mjs> <vectors.json>')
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

const alicePriv = hex(v.alice_priv_hex)
const alicePub = hex(v.alice_pub_hex)
const bobPriv = hex(v.bob_priv_hex)
const bobPub = hex(v.bob_pub_hex)
const carolPriv = hex(v.carol_priv_hex)
const kid1 = hex(v.kid1_hex)
const kid2 = hex(v.kid2_hex)
const msgStd = hex(v.msg_std_hex)
const msgTampered = hex(v.msg_tampered_hex)
const expectedDesigEnv = hex(v.expected_desig_env_hex)
const expectedAnyoneEnv = hex(v.expected_anyone_env_hex)
const expectedEmptyDesigEnv = hex(v.expected_empty_desig_env_hex)
const highSDesigEnv = hex(v.high_s_desig_env_hex)
const sdkMsg = hex(v.sdk_msg_hex)
const sdkRPriv = hex(v.sdk_r_priv_hex)
const sdkSPub = hex(v.sdk_s_pub_hex)
const sdkDesigEnv = hex(v.sdk_desig_env_hex)
const sdkAnyoneEnv = hex(v.sdk_anyone_env_hex)
const offCurvePub = hex(v.off_curve_pub_hex)
const publishedDesig = hex(v.published_desig_hex)
const publishedAnyone = hex(v.published_anyone_hex)

// 1. brc77-designated-sign-verify-ok
const s1 = core.brc77Sign({ signerPriv: alicePriv, verifierPub: bobPub, keyId: kid1, message: msgStd })
req(s1.status === 'ok' && eqBytes(s1.envelope, expectedDesigEnv), `brc77-desig-sign got ${s1.status}`)
const v1 = core.brc77Verify(s1.envelope, msgStd, bobPriv)
req(v1.status === 'ok' && eqBytes(v1.signerPub, alicePub), `brc77-desig-verify got ${v1.status}`)
pass('brc77-designated-sign-verify-ok')

// 2. brc77-designated-wrong-recipient-rejected
const r2 = core.brc77Verify(s1.envelope, msgStd, carolPriv)
req(r2.status === 'wrong-recipient', `brc77-designated-wrong-recipient-rejected got ${r2.status}`)
pass('brc77-designated-wrong-recipient-rejected')

// 3. brc77-designated-missing-recipient-rejected
const r3 = core.brc77Verify(s1.envelope, msgStd, null)
req(r3.status === 'wrong-recipient', `brc77-designated-missing-recipient-rejected got ${r3.status}`)
pass('brc77-designated-missing-recipient-rejected')

// 4. brc77-designated-wrong-message-rejected
const r4 = core.brc77Verify(s1.envelope, msgTampered, bobPriv)
req(r4.status === 'crypto-invalid', `brc77-designated-wrong-message-rejected got ${r4.status}`)
pass('brc77-designated-wrong-message-rejected')

// 5. brc77-designated-tampered-sig-rejected
const tamSig = Uint8Array.from(s1.envelope)
tamSig[tamSig.length - 1] ^= 0x01
const r5 = core.brc77Verify(tamSig, msgStd, bobPriv)
req(r5.status === 'crypto-invalid', `brc77-designated-tampered-sig-rejected got ${r5.status}`)
pass('brc77-designated-tampered-sig-rejected')

// 6. brc77-designated-tampered-keyid-rejected
const tamKid = Uint8Array.from(s1.envelope)
tamKid[70] ^= 0x80
const r6 = core.brc77Verify(tamKid, msgStd, bobPriv)
req(r6.status === 'crypto-invalid', `brc77-designated-tampered-keyid-rejected got ${r6.status}`)
pass('brc77-designated-tampered-keyid-rejected')

// 7. brc77-designated-tampered-signer-parity-rejected
const tamPar = Uint8Array.from(s1.envelope)
tamPar[4] = tamPar[4] === 2 ? 3 : 2
const r7 = core.brc77Verify(tamPar, msgStd, bobPriv)
req(r7.status === 'crypto-invalid', `brc77-designated-tampered-signer-parity-rejected got ${r7.status}`)
pass('brc77-designated-tampered-signer-parity-rejected')

// 8. brc77-anyone-sign-verify-no-priv-ok
const s8 = core.brc77Sign({ signerPriv: alicePriv, keyId: kid2, message: msgStd })
req(s8.status === 'ok' && eqBytes(s8.envelope, expectedAnyoneEnv), `brc77-anyone-sign got ${s8.status}`)
const v8 = core.brc77Verify(s8.envelope, msgStd)
req(v8.status === 'ok' && eqBytes(v8.signerPub, alicePub), `brc77-anyone-verify got ${v8.status}`)
pass('brc77-anyone-sign-verify-no-priv-ok')

// 9. brc77-anyone-verify-with-arbitrary-priv-ok
const v9 = core.brc77Verify(s8.envelope, msgStd, bobPriv)
req(v9.status === 'ok' && eqBytes(v9.signerPub, alicePub), `brc77-anyone-verify-priv got ${v9.status}`)
pass('brc77-anyone-verify-with-arbitrary-priv-ok')

// 10. brc77-anyone-wrong-message-rejected
const r10 = core.brc77Verify(s8.envelope, msgTampered)
req(r10.status === 'crypto-invalid', `brc77-anyone-wrong-message-rejected got ${r10.status}`)
pass('brc77-anyone-wrong-message-rejected')

// 11. brc77-empty-message-roundtrip-ok
const s11 = core.brc77Sign({ signerPriv: alicePriv, verifierPub: bobPub, keyId: kid1, message: new Uint8Array(0) })
req(s11.status === 'ok' && eqBytes(s11.envelope, expectedEmptyDesigEnv), `brc77-empty-sign got ${s11.status}`)
const v11 = core.brc77Verify(s11.envelope, new Uint8Array(0), bobPriv)
req(v11.status === 'ok' && eqBytes(v11.signerPub, alicePub), `brc77-empty-verify got ${v11.status}`)
pass('brc77-empty-message-roundtrip-ok')

// 12. brc77-high-s-verify-accepted
const r12 = core.brc77Verify(highSDesigEnv, msgStd, bobPriv)
req(r12.status === 'ok' && eqBytes(r12.signerPub, alicePub), `brc77-high-s-verify-accepted got ${r12.status}`)
pass('brc77-high-s-verify-accepted')

// 13. brc77-sdk-designated-vector-ok
const r13 = core.brc77Verify(sdkDesigEnv, sdkMsg, sdkRPriv)
req(r13.status === 'ok' && eqBytes(r13.signerPub, sdkSPub), `brc77-sdk-designated-vector-ok got ${r13.status}`)
pass('brc77-sdk-designated-vector-ok')

// 14. brc77-sdk-anyone-vector-ok
const r14 = core.brc77Verify(sdkAnyoneEnv, sdkMsg)
req(r14.status === 'ok' && eqBytes(r14.signerPub, sdkSPub), `brc77-sdk-anyone-vector-ok got ${r14.status}`)
pass('brc77-sdk-anyone-vector-ok')

// 15. brc77-bad-version-rejected
const badVer = Uint8Array.from(s1.envelope)
badVer[0] = 0x01
const r15 = core.brc77Verify(badVer, msgStd, bobPriv)
req(r15.status === 'invalid-format', `brc77-bad-version-rejected got ${r15.status}`)
pass('brc77-bad-version-rejected')

// 16. brc77-trailing-byte-rejected
const trail = new Uint8Array(s1.envelope.length + 1)
trail.set(s1.envelope)
const r16 = core.brc77Verify(trail, msgStd, bobPriv)
req(r16.status === 'crypto-invalid', `brc77-trailing-byte-rejected got ${r16.status}`)
pass('brc77-trailing-byte-rejected')

// 17. brc77-truncated-envelope-rejected
const r17a = core.brc77Verify(s1.envelope.subarray(0, 40), msgStd, bobPriv)
const r17b = core.brc77Verify(s1.envelope.subarray(0, s1.envelope.length - 1), msgStd, bobPriv)
req(r17a.status === 'invalid-format' && r17b.status === 'invalid-format', `brc77-truncated-envelope-rejected got ${r17a.status}/${r17b.status}`)
pass('brc77-truncated-envelope-rejected')

// 18. brc77-off-curve-verifier-sign-rejected
const r18 = core.brc77Sign({ signerPriv: alicePriv, verifierPub: offCurvePub, keyId: kid1, message: msgStd })
req(r18.status === 'crypto-invalid', `brc77-off-curve-verifier-sign-rejected got ${r18.status}`)
pass('brc77-off-curve-verifier-sign-rejected')

// 19. brc77-off-curve-keys-verify-rejected
const badSgn = Uint8Array.from(s1.envelope); badSgn.set(offCurvePub, 4)
const badVrf = Uint8Array.from(s1.envelope); badVrf.set(offCurvePub, 37)
const r19a = core.brc77Verify(badSgn, msgStd, bobPriv)
const r19b = core.brc77Verify(badVrf, msgStd, bobPriv)
req(r19a.status === 'crypto-invalid' && r19b.status === 'crypto-invalid', `brc77-off-curve-keys-verify-rejected got ${r19a.status}/${r19b.status}`)
pass('brc77-off-curve-keys-verify-rejected')

// --- JS-only boundary cases ---

// JS-1. 65-byte uncompressed verifier rejected
const uncomp = new Uint8Array(65); uncomp[0] = 0x04
const j1 = core.brc77Sign({ signerPriv: alicePriv, verifierPub: uncomp, keyId: kid1, message: msgStd })
req(j1.status === 'bad-argument', `js-uncompressed-65b-verifier-rejected got ${j1.status}`)
pass('js-uncompressed-65b-verifier-rejected')

// JS-2. Wrong keyId length rejected
const j2a = core.brc77Sign({ signerPriv: alicePriv, keyId: new Uint8Array(31), message: msgStd })
const j2b = core.brc77Sign({ signerPriv: alicePriv, keyId: new Uint8Array(33), message: msgStd })
req(j2a.status === 'bad-argument' && j2b.status === 'bad-argument', `js-wrong-keyid-len-rejected got ${j2a.status}/${j2b.status}`)
pass('js-wrong-keyid-len-rejected')

// JS-3. Wrong private key length rejected
const j3a = core.brc77Sign({ signerPriv: new Uint8Array(31), keyId: kid1, message: msgStd })
const j3b = core.brc77Verify(s1.envelope, msgStd, new Uint8Array(31))
req(j3a.status === 'bad-argument' && j3b.status === 'bad-argument', `js-wrong-priv-len-rejected got ${j3a.status}/${j3b.status}`)
pass('js-wrong-priv-len-rejected')

// JS-4. Published 0077.md examples fail crypto check on empty msg (not falsely accepted)
const j4a = core.brc77Verify(publishedDesig, new Uint8Array(0), bobPriv)
const j4b = core.brc77Verify(publishedAnyone, new Uint8Array(0))
req(j4a.status === 'wrong-recipient' && j4b.status === 'crypto-invalid', `js-published-examples-layout-checked got ${j4a.status}/${j4b.status}`)
pass('js-published-examples-layout-checked')

console.log(`JS_BRC77_OK count=${count}`)
