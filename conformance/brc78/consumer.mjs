import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc78/consumer.mjs <pkg-index.mjs> <vectors.json>')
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
const anyonePriv = hex(v.anyone_priv_hex)
const anyonePub = hex(v.anyone_pub_hex)
const offCurvePub = hex(v.off_curve_pub_hex)
const kid1 = hex(v.kid1_hex)
const iv1 = hex(v.iv1_hex)
const iv2 = hex(v.iv2_hex)
const ptStd = hex(v.pt_std_hex)
const expectedBilateralEnv = hex(v.expected_bilateral_env_hex)
const expectedBrcWordEnv = hex(v.expected_brc_word_env_hex)
const expectedEmptyEnv = hex(v.expected_empty_env_hex)
const expectedSelfEnv = hex(v.expected_self_env_hex)
const expectedIv2Env = hex(v.expected_iv2_env_hex)
const sdkEncEnv = hex(v.sdk_enc_env_hex)
const sdkRPriv = hex(v.sdk_r_priv_hex)
const sdkSPub = hex(v.sdk_s_pub_hex)
const sdkPt = hex(v.sdk_pt_hex)
const published0078 = hex(v.published_0078_hex)

// 1. brc78-bilateral-encrypt-decrypt-ok
const e1 = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: kid1, iv: iv1, plaintext: ptStd })
req(e1.status === 'ok' && eqBytes(e1.envelope, expectedBilateralEnv), `brc78-bilateral-enc got ${e1.status}`)
const d1 = core.brc78Decrypt(e1.envelope, bobPriv)
req(d1.status === 'ok' && eqBytes(d1.senderPub, alicePub) && eqBytes(d1.plaintext, ptStd), `brc78-bilateral-dec got ${d1.status}`)
pass('brc78-bilateral-encrypt-decrypt-ok')

// 2. brc78-brc-example-word-10334242-decrypt-ok
const d2 = core.brc78Decrypt(expectedBrcWordEnv, bobPriv)
req(d2.status === 'ok' && eqBytes(d2.senderPub, alicePub) && eqBytes(d2.plaintext, ptStd), `brc78-brc-word got ${d2.status}`)
pass('brc78-brc-example-word-10334242-decrypt-ok')

// 3. brc78-sdk-vector-decrypt-ok
const d3 = core.brc78Decrypt(sdkEncEnv, sdkRPriv)
req(d3.status === 'ok' && eqBytes(d3.senderPub, sdkSPub) && eqBytes(d3.plaintext, sdkPt), `brc78-sdk-vector got ${d3.status}`)
pass('brc78-sdk-vector-decrypt-ok')

// 4. brc78-empty-plaintext-150b-ok
const e4 = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: kid1, iv: iv1, plaintext: new Uint8Array(0) })
req(e4.status === 'ok' && e4.envelope.length === 150 && eqBytes(e4.envelope, expectedEmptyEnv), `brc78-empty-enc got ${e4.status}`)
const d4 = core.brc78Decrypt(e4.envelope, bobPriv)
req(d4.status === 'ok' && eqBytes(d4.senderPub, alicePub) && d4.plaintext.length === 0, `brc78-empty-dec got ${d4.status}`)
pass('brc78-empty-plaintext-150b-ok')

// 5. brc78-self-encrypt-decrypt-ok
const e5 = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: alicePub, keyId: kid1, iv: iv1, plaintext: ptStd })
req(e5.status === 'ok' && eqBytes(e5.envelope, expectedSelfEnv), `brc78-self-enc got ${e5.status}`)
const d5 = core.brc78Decrypt(e5.envelope, alicePriv)
req(d5.status === 'ok' && eqBytes(d5.senderPub, alicePub) && eqBytes(d5.plaintext, ptStd), `brc78-self-dec got ${d5.status}`)
const d5b = core.brc78Decrypt(e5.envelope, bobPriv)
req(d5b.status === 'wrong-recipient', `brc78-self-bob got ${d5b.status}`)
pass('brc78-self-encrypt-decrypt-ok')

// 6. brc78-distinct-ivs-same-keyid-ok
const e6 = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: kid1, iv: iv2, plaintext: ptStd })
req(e6.status === 'ok' && eqBytes(e6.envelope, expectedIv2Env) && !eqBytes(e6.envelope, e1.envelope), `brc78-iv2-enc got ${e6.status}`)
const d6 = core.brc78Decrypt(e6.envelope, bobPriv)
req(d6.status === 'ok' && eqBytes(d6.plaintext, ptStd), `brc78-iv2-dec got ${d6.status}`)
pass('brc78-distinct-ivs-same-keyid-ok')

// 7. brc78-wrong-recipient-rejected
const r7 = core.brc78Decrypt(e1.envelope, carolPriv)
req(r7.status === 'wrong-recipient', `brc78-wrong-recipient-rejected got ${r7.status}`)
pass('brc78-wrong-recipient-rejected')

// 8. brc78-tampered-iv-rejected
const tamIv = Uint8Array.from(e1.envelope); tamIv[102] ^= 0x01
const r8 = core.brc78Decrypt(tamIv, bobPriv)
req(r8.status === 'auth-failed', `brc78-tampered-iv-rejected got ${r8.status}`)
pass('brc78-tampered-iv-rejected')

// 9. brc78-tampered-ciphertext-rejected
const tamCt = Uint8Array.from(e1.envelope); tamCt[134] ^= 0x01
const r9 = core.brc78Decrypt(tamCt, bobPriv)
req(r9.status === 'auth-failed', `brc78-tampered-ciphertext-rejected got ${r9.status}`)
pass('brc78-tampered-ciphertext-rejected')

// 10. brc78-tampered-tag-rejected
const tamTag = Uint8Array.from(e1.envelope); tamTag[tamTag.length - 1] ^= 0x01
const r10 = core.brc78Decrypt(tamTag, bobPriv)
req(r10.status === 'auth-failed', `brc78-tampered-tag-rejected got ${r10.status}`)
pass('brc78-tampered-tag-rejected')

// 11. brc78-tampered-keyid-rejected
const tamKid = Uint8Array.from(e1.envelope); tamKid[70] ^= 0x80
const r11 = core.brc78Decrypt(tamKid, bobPriv)
req(r11.status === 'auth-failed', `brc78-tampered-keyid-rejected got ${r11.status}`)
pass('brc78-tampered-keyid-rejected')

// 12. brc78-tampered-sender-parity-rejected
const tamPar = Uint8Array.from(e1.envelope); tamPar[4] = tamPar[4] === 2 ? 3 : 2
const r12 = core.brc78Decrypt(tamPar, bobPriv)
req(r12.status === 'auth-failed', `brc78-tampered-sender-parity-rejected got ${r12.status}`)
pass('brc78-tampered-sender-parity-rejected')

// 13. brc78-bad-version-33104242-rejected
const badVer = Uint8Array.from(e1.envelope)
badVer[0] = 0x33; badVer[1] = 0x10; badVer[2] = 0x42; badVer[3] = 0x42
const r13 = core.brc78Decrypt(badVer, bobPriv)
req(r13.status === 'invalid-format', `brc78-bad-version-33104242-rejected got ${r13.status}`)
pass('brc78-bad-version-33104242-rejected')

// 14. brc78-truncated-149b-rejected
const r14 = core.brc78Decrypt(e1.envelope.subarray(0, 149), bobPriv)
req(r14.status === 'auth-failed', `brc78-truncated-149b-rejected got ${r14.status}`)
pass('brc78-truncated-149b-rejected')

// 15. brc78-truncated-header-rejected
const r15 = core.brc78Decrypt(e1.envelope.subarray(0, 90), bobPriv)
req(r15.status === 'invalid-format', `brc78-truncated-header-rejected got ${r15.status}`)
pass('brc78-truncated-header-rejected')

// 16. brc78-anyone-sender-priv-encrypt-rejected
const r16 = core.brc78Encrypt({ senderPriv: anyonePriv, recipientPub: bobPub, keyId: kid1, iv: iv1, plaintext: ptStd })
req(r16.status === 'crypto-invalid', `brc78-anyone-sender-priv-encrypt-rejected got ${r16.status}`)
pass('brc78-anyone-sender-priv-encrypt-rejected')

// 17. brc78-anyone-recipient-pub-encrypt-rejected
const r17 = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: anyonePub, keyId: kid1, iv: iv1, plaintext: ptStd })
req(r17.status === 'crypto-invalid', `brc78-anyone-recipient-pub-encrypt-rejected got ${r17.status}`)
pass('brc78-anyone-recipient-pub-encrypt-rejected')

// 18. brc78-anyone-decryptor-priv-rejected
const r18 = core.brc78Decrypt(e1.envelope, anyonePriv)
req(r18.status === 'crypto-invalid', `brc78-anyone-decryptor-priv-rejected got ${r18.status}`)
pass('brc78-anyone-decryptor-priv-rejected')

// 19. brc78-off-curve-recipient-encrypt-rejected
const r19 = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: offCurvePub, keyId: kid1, iv: iv1, plaintext: ptStd })
req(r19.status === 'crypto-invalid', `brc78-off-curve-recipient-encrypt-rejected got ${r19.status}`)
pass('brc78-off-curve-recipient-encrypt-rejected')

// --- JS-only boundary cases ---

// JS-1. Wrong IV length rejected
const j1a = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: kid1, iv: new Uint8Array(12), plaintext: ptStd })
const j1b = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: kid1, iv: new Uint8Array(31), plaintext: ptStd })
req(j1a.status === 'bad-argument' && j1b.status === 'bad-argument', `js-wrong-iv-len-rejected got ${j1a.status}/${j1b.status}`)
pass('js-wrong-iv-len-rejected')

// JS-2. Wrong keyId length rejected
const j2a = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: new Uint8Array(31), iv: iv1, plaintext: ptStd })
const j2b = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: new Uint8Array(33), iv: iv1, plaintext: ptStd })
req(j2a.status === 'bad-argument' && j2b.status === 'bad-argument', `js-wrong-keyid-len-rejected got ${j2a.status}/${j2b.status}`)
pass('js-wrong-keyid-len-rejected')

// JS-3. Uncompressed 65-byte recipient rejected
const uncomp = new Uint8Array(65); uncomp[0] = 0x04
const j3 = core.brc78Encrypt({ senderPriv: alicePriv, recipientPub: uncomp, keyId: kid1, iv: iv1, plaintext: ptStd })
req(j3.status === 'bad-argument', `js-uncompressed-65b-recipient-rejected got ${j3.status}`)
pass('js-uncompressed-65b-recipient-rejected')

// JS-4. Published 0078.md 10334242 358-byte example parses and fails wrong-recipient (not invalid-format)
const j4 = core.brc78Decrypt(published0078, bobPriv)
req(j4.status === 'wrong-recipient', `js-published-example-layout-checked got ${j4.status}`)
pass('js-published-example-layout-checked')

console.log(`JS_BRC78_OK count=${count}`)
