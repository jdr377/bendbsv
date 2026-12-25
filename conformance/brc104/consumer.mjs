import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc104/consumer.mjs <pkg-index.mjs> <vectors.json>')
  process.exit(2)
}

const pkg = await import(pathToFileURL(pkgIndex).href)
const { brc103, brc104 } = pkg.wallet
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
const nA = hex(v.nonce_a_hex)
const nB = hex(v.nonce_b_hex)
const nM1 = hex(v.nonce_m1_hex)
const nM2 = hex(v.nonce_m2_hex)
const nM3 = hex(v.nonce_m3_hex)
const nM4 = hex(v.nonce_m4_hex)
const nM5 = hex(v.nonce_m5_hex)
const reqId1 = hex(v.req_id_1_hex)
const reqId2 = hex(v.req_id_2_hex)
const t0 = { now: 1000n, sessionTtl: 600n, maxClockSkew: 30n }

// Establish BRC-103 session
const initA = brc103.initiateHandshake({ time: t0, localPriv: alicePriv, sessionNonce: nA, expectedPeer: bobPub })
req(initA.status === 'ok', 'initA')
const recvReqB = brc103.receiveInitialRequest({ time: t0, localPriv: bobPriv, serverNonce: nB, request: initA.message })
req(recvReqB.status === 'ok', 'recvReqB')
const recvRespA = brc103.receiveInitialResponse({ state: initA.nextState, time: t0, localPriv: alicePriv, response: recvReqB.message })
req(recvRespA.status === 'ok', 'recvRespA')

const stA2 = recvRespA.nextState
const stB1 = recvReqB.nextState

const hdrs1 = [
  ['X-BSV-Payment', 'pay-1'],
  ['Authorization', 'Bearer tok'],
  ['Cookie', 'sid=1'],
  ['Accept', '*/*'],
  ['X-BSV-Auth-Fake', 'bad'],
]
const hdrs1Expected = [['authorization', 'Bearer tok'], ['x-bsv-payment', 'pay-1']]

// 1. brc104-get-empty-path-default-slash-ok
const sReq1 = brc104.signHttpRequest({
  state: stA2, time: t0, localPriv: alicePriv, sessionNonce: nA, messageNonce: nM1, requestId: reqId1,
  method: 'GET', path: '', query: null, headers: hdrs1, body: null,
})
req(sReq1.status === 'ok', `sReq1 got ${sReq1.status}`)
req(eqBytes(sReq1.preimage, hex(v.expected_req1_preimage_hex)), 'req1 preimage oracle')
req(JSON.stringify(sReq1.signedHeaders) === JSON.stringify(hdrs1Expected), `req1 signedHeaders ${JSON.stringify(sReq1.signedHeaders)}`)

const vReq1 = brc104.verifyHttpRequest({
  state: stB1, time: t0, localPriv: bobPriv, auth: sReq1.auth, requestId: reqId1,
  method: 'GET', path: '', query: null, headers: hdrs1, body: null,
})
req(vReq1.status === 'ok' && eqBytes(vReq1.peerIdentityKey, alicePub) && vReq1.signedPath === '/', `vReq1 got ${vReq1.status}`)
req(JSON.stringify(vReq1.signedHeaders) === JSON.stringify(hdrs1Expected), 'vReq1 signedHeaders')
pass('brc104-get-empty-path-default-slash-ok')

// 2. brc104-post-query-json-body-and-resp-ok
const hdrs2 = [
  ['X-BSV-Payment', 'sat-9'],
  ['Content-Type', 'application/json'],
  ['User-Agent', 'test'],
]
const bodyReq2 = Buffer.from('{"a":1}', 'utf8')
const sReq2 = brc104.signHttpRequest({
  state: sReq1.nextState, time: t0, localPriv: alicePriv, sessionNonce: nA, messageNonce: nM2, requestId: reqId2,
  method: 'POST', path: '/api/items', query: '?limit=5', headers: hdrs2, body: bodyReq2,
})
req(sReq2.status === 'ok' && eqBytes(sReq2.preimage, hex(v.expected_req2_preimage_hex)), 'sReq2 oracle')

const vReq2 = brc104.verifyHttpRequest({
  state: vReq1.nextState, time: t0, localPriv: bobPriv, auth: sReq2.auth, requestId: reqId2,
  method: 'POST', path: '/api/items', query: '?limit=5', headers: hdrs2, body: bodyReq2,
})
req(vReq2.status === 'ok', 'vReq2')

const resp2Hdrs = [
  ['Content-Type', 'application/json'],
  ['X-BSV-Receipt', 'ok-1'],
  ['X-BSV-Auth-Fake', 'drop'],
]
const resp2Body = Buffer.from('{"ok":true}', 'utf8')
const sResp2 = brc104.signHttpResponse({
  state: vReq2.nextState, time: t0, localPriv: bobPriv, sessionNonce: nB, messageNonce: nM3, requestId: reqId2,
  statusCode: 200, headers: resp2Hdrs, body: resp2Body,
})
req(sResp2.status === 'ok' && eqBytes(sResp2.preimage, hex(v.expected_resp2_preimage_hex)), 'sResp2 oracle')

const resp2HdrsMutCt = [
  ['Content-Type', 'application/json; charset=utf-8'],
  ['X-BSV-Receipt', 'ok-1'],
]
const vResp2 = brc104.verifyHttpResponse({
  state: sReq2.nextState, time: t0, localPriv: alicePriv, auth: sResp2.auth,
  expectedRequestId: reqId2, requestId: reqId2,
  statusCode: 200, headers: resp2HdrsMutCt, body: resp2Body,
})
req(vResp2.status === 'ok' && vResp2.statusCode === 200
    && JSON.stringify(vResp2.signedHeaders) === JSON.stringify([['x-bsv-receipt', 'ok-1']]), 'vResp2 mutated ct')
pass('brc104-post-query-json-body-and-resp-ok')

// 3. brc104-402-payment-required-response-ok
const resp402Hdrs = [['X-BSV-Payment-Satoshis-Required', '500'], ['Content-Type', 'application/json']]
const resp402Body = Buffer.from('{"error":"payment required"}', 'utf8')
const sResp402 = brc104.signHttpResponse({
  state: sResp2.nextState, time: t0, localPriv: bobPriv, sessionNonce: nB, messageNonce: nM4, requestId: reqId1,
  statusCode: 402, headers: resp402Hdrs, body: resp402Body,
})
req(sResp402.status === 'ok' && eqBytes(sResp402.preimage, hex(v.expected_resp402_preimage_hex)), 'sResp402 oracle')
const vResp402 = brc104.verifyHttpResponse({
  state: sReq2.nextState, time: t0, localPriv: alicePriv, auth: sResp402.auth,
  expectedRequestId: reqId1, requestId: reqId1,
  statusCode: 402, headers: resp402Hdrs, body: resp402Body,
})
req(vResp402.status === 'ok' && vResp402.statusCode === 402, 'vResp402')
pass('brc104-402-payment-required-response-ok')

// 4. brc104-unsigned-header-mutation-ignored-and-excluded
const hdrs1MutUnsigned = [
  ['X-BSV-Payment', 'pay-1'],
  ['Authorization', 'Bearer tok'],
  ['Cookie', 'sid=hijacked'],
  ['User-Agent', 'evil'],
]
const vReq1Mut = brc104.verifyHttpRequest({
  state: stB1, time: t0, localPriv: bobPriv, auth: sReq1.auth, requestId: reqId1,
  method: 'GET', path: '/', query: null, headers: hdrs1MutUnsigned, body: null,
})
req(vReq1Mut.status === 'ok' && JSON.stringify(vReq1Mut.signedHeaders) === JSON.stringify(hdrs1Expected), 'unsigned excluded')
pass('brc104-unsigned-header-mutation-ignored-and-excluded')

// 5. brc104-altered-method-rejected
const r5 = brc104.verifyHttpRequest({
  state: stB1, time: t0, localPriv: bobPriv, auth: sReq1.auth, requestId: reqId1,
  method: 'POST', path: '', query: null, headers: hdrs1, body: null,
})
req(r5.status === 'auth-failed', `r5 got ${r5.status}`)
pass('brc104-altered-method-rejected')

// 6. brc104-altered-path-rejected
const r6 = brc104.verifyHttpRequest({
  state: stB1, time: t0, localPriv: bobPriv, auth: sReq1.auth, requestId: reqId1,
  method: 'GET', path: '/admin', query: null, headers: hdrs1, body: null,
})
req(r6.status === 'auth-failed', `r6 got ${r6.status}`)
pass('brc104-altered-path-rejected')

// 7. brc104-altered-query-rejected
const r7 = brc104.verifyHttpRequest({
  state: vReq1.nextState, time: t0, localPriv: bobPriv, auth: sReq2.auth, requestId: reqId2,
  method: 'POST', path: '/api/items', query: '?limit=9', headers: hdrs2, body: bodyReq2,
})
req(r7.status === 'auth-failed', `r7 got ${r7.status}`)
pass('brc104-altered-query-rejected')

// 8. brc104-altered-signed-header-rejected
const hdrs1BadSigned = [['X-BSV-Payment', 'pay-9'], ['Authorization', 'Bearer tok']]
const r8 = brc104.verifyHttpRequest({
  state: stB1, time: t0, localPriv: bobPriv, auth: sReq1.auth, requestId: reqId1,
  method: 'GET', path: '', query: null, headers: hdrs1BadSigned, body: null,
})
req(r8.status === 'auth-failed', `r8 got ${r8.status}`)
pass('brc104-altered-signed-header-rejected')

// 9. brc104-altered-body-rejected
const r9 = brc104.verifyHttpRequest({
  state: vReq1.nextState, time: t0, localPriv: bobPriv, auth: sReq2.auth, requestId: reqId2,
  method: 'POST', path: '/api/items', query: '?limit=5', headers: hdrs2, body: Buffer.from('{"a":2}', 'utf8'),
})
req(r9.status === 'auth-failed', `r9 got ${r9.status}`)
pass('brc104-altered-body-rejected')

// 10. brc104-altered-response-status-rejected
const r10 = brc104.verifyHttpResponse({
  state: sReq2.nextState, time: t0, localPriv: alicePriv, auth: sResp2.auth,
  expectedRequestId: reqId2, requestId: reqId2,
  statusCode: 201, headers: resp2Hdrs, body: resp2Body,
})
req(r10.status === 'auth-failed', `r10 got ${r10.status}`)
pass('brc104-altered-response-status-rejected')

// 11. brc104-mismatched-response-reqid-rejected
const r11 = brc104.verifyHttpResponse({
  state: sReq2.nextState, time: t0, localPriv: alicePriv, auth: sResp2.auth,
  expectedRequestId: reqId1, requestId: reqId2,
  statusCode: 200, headers: resp2Hdrs, body: resp2Body,
})
req(r11.status === 'invalid-format', `r11 got ${r11.status}`)
pass('brc104-mismatched-response-reqid-rejected')

// 12. brc104-replayed-http-request-rejected
const r12 = brc104.verifyHttpRequest({
  state: vReq1.nextState, time: t0, localPriv: bobPriv, auth: sReq1.auth, requestId: reqId1,
  method: 'GET', path: '', query: null, headers: hdrs1, body: null,
})
req(r12.status === 'invalid-transition', `r12 got ${r12.status}`)
pass('brc104-replayed-http-request-rejected')

// 13. brc104-js-duplicate-auth-header-rejected (before folding)
const dupRaw = brc104.parseRawHttpHeaders(['x-bsv-auth-signature', 'aa', 'X-BSV-Auth-Signature', 'bb'])
req(dupRaw.status === 'invalid-format', `dupRaw got ${dupRaw.status}`)
const dupVerify = brc104.verifyHttpRequest({
  state: stB1, time: t0, localPriv: bobPriv, auth: sReq1.auth, requestId: reqId1,
  method: 'GET', path: '/', query: null,
  headers: [...hdrs1, ['x-bsv-auth-signature', 'aa'], ['X-BSV-Auth-Signature', 'bb']],
  body: null,
})
req(dupVerify.status === 'invalid-format', `dupVerify got ${dupVerify.status}`)
pass('brc104-js-duplicate-auth-header-rejected')

// 14. brc104-js-empty-json-body-braces-framed (BRC-104 §6.7.3)
const sEmptyJson = brc104.signHttpRequest({
  state: sReq2.nextState, time: t0, localPriv: alicePriv, sessionNonce: nA, messageNonce: nM5, requestId: reqId1,
  method: 'POST', path: '/empty', query: null,
  headers: [['Content-Type', 'application/json']],
  body: Buffer.from('{}', 'utf8'),
})
req(sEmptyJson.status === 'ok' && eqBytes(sEmptyJson.preimage, hex(v.expected_empty_json_preimage_hex)), 'empty json {} oracle')
const vEmptyJson = brc104.verifyHttpRequest({
  state: vReq2.nextState, time: t0, localPriv: bobPriv, auth: sEmptyJson.auth, requestId: reqId1,
  method: 'POST', path: '/empty', query: null,
  headers: [['Content-Type', 'application/json']],
  body: Buffer.from('{}', 'utf8'),
})
req(vEmptyJson.status === 'ok', 'vEmptyJson')
pass('brc104-js-empty-json-body-braces-framed')

console.log(`JS_BRC104_OK count=${count}`)
