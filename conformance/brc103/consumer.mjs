import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc103/consumer.mjs <pkg-index.mjs> <vectors.json>')
  process.exit(2)
}

const pkg = await import(pathToFileURL(pkgIndex).href)
const { brc103 } = pkg.wallet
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
const carolPub = hex(v.carol_pub_hex)
const certifierPub = hex(v.certifier_pub_hex)
const certTypeId = hex(v.cert_type_hex)
const revTxid = hex(v.rev_txid_hex)
const revVout = v.rev_vout
const verifiableCertEnv = hex(v.verifiable_cert_env_hex)
const expectedInitRespSig = hex(v.expected_init_resp_sig_hex)

const nA = hex(v.nonce_a_hex)
const nB = hex(v.nonce_b_hex)
const nM1 = hex(v.nonce_m1_hex)
const nM2 = hex(v.nonce_m2_hex)
const nA2 = hex(v.nonce_a2_hex)
const nB2 = hex(v.nonce_b2_hex)
const nC1 = hex(v.nonce_c1_hex)
const nC2 = hex(v.nonce_c2_hex)
const nC3 = hex(v.nonce_c3_hex)
const nC4 = hex(v.nonce_c4_hex)

const t0 = { now: 1000n, sessionTtl: 600n, maxClockSkew: 30n }
const tExpired = { now: 2000n, sessionTtl: 600n, maxClockSkew: 30n }
const tSkew = { now: 900n, sessionTtl: 600n, maxClockSkew: 30n }

// 1. brc103-handshake-init-and-resp-ok (R004/R006/R007/R009)
const initA = brc103.initiateHandshake({ time: t0, localPriv: alicePriv, sessionNonce: nA, expectedPeer: bobPub })
req(initA.status === 'ok' && initA.message.version === '0.1' && eqBytes(initA.message.identityKey, alicePub), `initA got ${initA.status}`)
const recvReqB = brc103.receiveInitialRequest({ time: t0, localPriv: bobPriv, serverNonce: nB, request: initA.message })
req(recvReqB.status === 'ok' && eqBytes(recvReqB.message.identityKey, bobPub)
    && eqBytes(recvReqB.message.yourNonce, nA)
    && eqBytes(recvReqB.message.signature, expectedInitRespSig), `recvReqB sig mismatch / status ${recvReqB.status}`)
const recvRespA = brc103.receiveInitialResponse({ state: initA.nextState, time: t0, localPriv: alicePriv, response: recvReqB.message })
req(recvRespA.status === 'ok' && eqBytes(recvRespA.peerIdentityKey, bobPub) && recvRespA.verifiedCertificates.length === 0, `recvRespA got ${recvRespA.status}`)
pass('brc103-handshake-init-and-resp-ok')

// 2. brc103-general-roundtrip-a-to-b-and-b-to-a-ok (R009/R011)
const payload1 = Buffer.from('hello bob over brc103', 'utf8')
const sendG1 = brc103.sendGeneral({ state: recvRespA.nextState, time: t0, localPriv: alicePriv, sessionNonce: nA, messageNonce: nM1, payload: payload1 })
req(sendG1.status === 'ok', `sendG1 got ${sendG1.status}`)
const recvG1 = brc103.receiveGeneral({ state: recvReqB.nextState, time: t0, localPriv: bobPriv, message: sendG1.message })
req(recvG1.status === 'ok' && eqBytes(recvG1.peerIdentityKey, alicePub) && eqBytes(recvG1.payload, payload1), `recvG1 got ${recvG1.status}`)
const payload2 = Buffer.from('hello alice verified reply', 'utf8')
const sendG2 = brc103.sendGeneral({ state: recvG1.nextState, time: t0, localPriv: bobPriv, sessionNonce: nB, messageNonce: nM2, payload: payload2 })
req(sendG2.status === 'ok', `sendG2 got ${sendG2.status}`)
const recvG2 = brc103.receiveGeneral({ state: sendG1.nextState, time: t0, localPriv: alicePriv, message: sendG2.message })
req(recvG2.status === 'ok' && eqBytes(recvG2.peerIdentityKey, bobPub) && eqBytes(recvG2.payload, payload2), `recvG2 got ${recvG2.status}`)
pass('brc103-general-roundtrip-a-to-b-and-b-to-a-ok')

// 3. brc103-general-replay-rejected (R012)
const r3 = brc103.receiveGeneral({ state: recvG1.nextState, time: t0, localPriv: bobPriv, message: sendG1.message })
req(r3.status === 'invalid-transition', `brc103-general-replay-rejected got ${r3.status}`)
pass('brc103-general-replay-rejected')

// 4. brc103-general-tampered-payload-rejected (R013)
const badPl = Uint8Array.from(payload1); badPl[0] ^= 0x01
const r4 = brc103.receiveGeneral({ state: recvReqB.nextState, time: t0, localPriv: bobPriv, message: { ...sendG1.message, payload: badPl } })
req(r4.status === 'auth-failed', `brc103-general-tampered-payload-rejected got ${r4.status}`)
pass('brc103-general-tampered-payload-rejected')

// 5. brc103-general-wrong-identity-rejected (R013)
const r5 = brc103.receiveGeneral({ state: recvReqB.nextState, time: t0, localPriv: bobPriv, message: { ...sendG1.message, identityKey: carolPub } })
req(r5.status === 'auth-failed', `brc103-general-wrong-identity-rejected got ${r5.status}`)
pass('brc103-general-wrong-identity-rejected')

// 6. brc103-initial-request-replay-rejected (R012)
const r6 = brc103.receiveInitialRequest({ state: recvReqB.nextState, time: t0, localPriv: bobPriv, serverNonce: nB2, request: initA.message })
req(r6.status === 'invalid-transition', `brc103-initial-request-replay-rejected got ${r6.status}`)
pass('brc103-initial-request-replay-rejected')

// 7. brc103-initial-response-reuse-rejected (R012)
const r7 = brc103.receiveInitialResponse({ state: recvRespA.nextState, time: t0, localPriv: alicePriv, response: recvReqB.message })
req(r7.status === 'invalid-transition', `brc103-initial-response-reuse-rejected got ${r7.status}`)
pass('brc103-initial-response-reuse-rejected')

// 8. brc103-initial-response-wrong-pin-rejected (R013)
const carolResp = brc103.receiveInitialRequest({ time: t0, localPriv: carolPriv, serverNonce: nB2, request: initA.message })
req(carolResp.status === 'ok', 'carolResp')
const r8 = brc103.receiveInitialResponse({ state: initA.nextState, time: t0, localPriv: alicePriv, response: carolResp.message })
req(r8.status === 'auth-failed', `brc103-initial-response-wrong-pin-rejected got ${r8.status}`)
pass('brc103-initial-response-wrong-pin-rejected')

// 9. brc103-expired-session-rejected (R006)
const r9 = brc103.receiveGeneral({ state: recvReqB.nextState, time: tExpired, localPriv: bobPriv, message: sendG1.message })
req(r9.status === 'invalid-transition', `brc103-expired-session-rejected got ${r9.status}`)
pass('brc103-expired-session-rejected')

// 10. brc103-clock-skew-rejected (R006)
const r10 = brc103.receiveGeneral({ state: recvReqB.nextState, time: tSkew, localPriv: bobPriv, message: sendG1.message })
req(r10.status === 'invalid-transition', `brc103-clock-skew-rejected got ${r10.status}`)
pass('brc103-clock-skew-rejected')

// 11. brc103-cert-required-blocks-general (R010/R016)
const certPolUnspent = {
  certifiers: [certifierPub],
  types: [{ typeId: certTypeId, fields: [v.revealed_field_name] }],
  revocation: { observations: [{ txid: revTxid, vout: revVout, status: 'unspent' }], allowDisabledTypes: [] },
}
const initCertA = brc103.initiateHandshake({ time: t0, localPriv: alicePriv, sessionNonce: nA2, expectedPeer: bobPub, certPolicy: certPolUnspent })
req(initCertA.status === 'ok', `initCertA got ${initCertA.status}`)
const recvReqCertB = brc103.receiveInitialRequest({ time: t0, localPriv: bobPriv, serverNonce: nB2, request: initCertA.message })
req(recvReqCertB.status === 'ok', `recvReqCertB got ${recvReqCertB.status}`)
const recvRespNoCertA = brc103.receiveInitialResponse({ state: initCertA.nextState, time: t0, localPriv: alicePriv, response: recvReqCertB.message })
req(recvRespNoCertA.status === 'ok', `recvRespNoCertA got ${recvRespNoCertA.status}`)
const r11 = brc103.sendGeneral({ state: recvRespNoCertA.nextState, time: t0, localPriv: alicePriv, sessionNonce: nA2, messageNonce: nC1, payload: 'blocked' })
req(r11.status === 'permission-denied', `brc103-cert-required-blocks-general got ${r11.status}`)
pass('brc103-cert-required-blocks-general')

// 12. brc103-cert-req-and-resp-selective-disclosure-ok (R001/R003/R010/R015)
const sendCReqA = brc103.sendCertificateRequest({ state: recvRespNoCertA.nextState, time: t0, localPriv: alicePriv, sessionNonce: nA2, messageNonce: nC1, certPolicy: certPolUnspent })
req(sendCReqA.status === 'ok', `sendCReqA got ${sendCReqA.status}`)
const recvCReqB = brc103.receiveCertificateRequest({ state: recvReqCertB.nextState, time: t0, localPriv: bobPriv, message: sendCReqA.message })
req(recvCReqB.status === 'ok' && eqBytes(recvCReqB.peerIdentityKey, alicePub), `recvCReqB got ${recvCReqB.status}`)
const sendCRespB = brc103.sendCertificateResponse({ state: recvCReqB.nextState, time: t0, localPriv: bobPriv, sessionNonce: nB2, messageNonce: nC2, certificates: [verifiableCertEnv] })
req(sendCRespB.status === 'ok', `sendCRespB got ${sendCRespB.status}`)
const recvCRespA = brc103.receiveCertificateResponse({ state: sendCReqA.nextState, time: t0, localPriv: alicePriv, message: sendCRespB.message })
req(recvCRespA.status === 'ok' && recvCRespA.verifiedCertificates.length === 1, `recvCRespA got ${recvCRespA.status}`)
const revealed = recvCRespA.verifiedCertificates[0].revealedFields
req(Object.keys(revealed).length === 1 && revealed[v.revealed_field_name] === v.revealed_field_value, `revealed mismatch ${JSON.stringify(revealed)}`)
// Now general messaging is unblocked!
const unblockedG = brc103.sendGeneral({ state: recvCRespA.nextState, time: t0, localPriv: alicePriv, sessionNonce: nA2, messageNonce: nC3, payload: 'post-cert ok' })
req(unblockedG.status === 'ok', `unblockedG got ${unblockedG.status}`)
pass('brc103-cert-req-and-resp-selective-disclosure-ok')

// 13. brc103-cert-spent-revocation-rejected (R014)
const revSpent = brc103.setRevocationView({
  state: recvCRespA.nextState,
  sessionNonce: nA2,
  revocation: { observations: [{ txid: revTxid, vout: revVout, status: 'spent' }], allowDisabledTypes: [] },
})
req(revSpent.status === 'ok', `revSpent got ${revSpent.status}`)
// View refresh clears prior cert approval -> general messaging blocked again
const blockedAfterRefresh = brc103.sendGeneral({ state: revSpent.nextState, time: t0, localPriv: alicePriv, sessionNonce: nA2, messageNonce: nC4, payload: 'must block' })
req(blockedAfterRefresh.status === 'permission-denied', `blockedAfterRefresh got ${blockedAfterRefresh.status}`)
// Fresh cert response against spent view fails with auth-failed (RevokedCertificate)
const sendCRespB2 = brc103.sendCertificateResponse({ state: sendCRespB.nextState, time: t0, localPriv: bobPriv, sessionNonce: nB2, messageNonce: nC4, certificates: [verifiableCertEnv] })
req(sendCRespB2.status === 'ok', `sendCRespB2 got ${sendCRespB2.status}`)
const r13 = brc103.receiveCertificateResponse({ state: revSpent.nextState, time: t0, localPriv: alicePriv, message: sendCRespB2.message })
req(r13.status === 'auth-failed', `brc103-cert-spent-revocation-rejected got ${r13.status}`)
pass('brc103-cert-spent-revocation-rejected')

// 14. brc103-cert-unknown-and-untrusted-rejected (R003/R014)
const revUnknown = brc103.setRevocationView({
  state: sendCReqA.nextState,
  sessionNonce: nA2,
  revocation: { observations: [], allowDisabledTypes: [] },
})
req(revUnknown.status === 'ok', 'revUnknown')
const r14a = brc103.receiveCertificateResponse({ state: revUnknown.nextState, time: t0, localPriv: alicePriv, message: sendCRespB.message })
req(r14a.status === 'missing-dependency', `r14a unknown rev got ${r14a.status}`)

const untrustedPol = {
  certifiers: [carolPub],
  types: [{ typeId: certTypeId, fields: [v.revealed_field_name] }],
  revocation: { observations: [{ txid: revTxid, vout: revVout, status: 'unspent' }], allowDisabledTypes: [] },
}
const initUntrusted = brc103.initiateHandshake({ time: t0, localPriv: alicePriv, sessionNonce: nA2, expectedPeer: bobPub, certPolicy: untrustedPol })
req(initUntrusted.status === 'ok', 'initUntrusted')
const respWithCert = brc103.receiveInitialRequest({ time: t0, localPriv: bobPriv, serverNonce: nB2, request: initUntrusted.message, certsToSend: [verifiableCertEnv] })
req(respWithCert.status === 'ok', 'respWithCert')
const r14b = brc103.receiveInitialResponse({ state: initUntrusted.nextState, time: t0, localPriv: alicePriv, response: respWithCert.message })
req(r14b.status === 'untrusted-anchor', `r14b untrusted cert got ${r14b.status}`)
pass('brc103-cert-unknown-and-untrusted-rejected')

console.log(`JS_BRC103_OK count=${count}`)
