import http from 'node:http'
import net from 'node:net'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc104/loopback_http.mjs <pkg-index.mjs> <vectors.json>')
  process.exit(2)
}

const pkg = await import(pathToFileURL(pkgIndex).href)
const { brc103, brc104 } = pkg.wallet
const v = JSON.parse(readFileSync(vectorsPath, 'utf8'))

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'))
const toHex = (b) => Buffer.from(b).toString('hex')
const toB64 = (b) => Buffer.from(b).toString('base64')
const fromB64 = (s) => Uint8Array.from(Buffer.from(s, 'base64'))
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
const t0 = { now: 1000n, sessionTtl: 600n, maxClockSkew: 30n }

function readBody(stream) {
  return new Promise((resolve, reject) => {
    const chunks = []
    stream.on('data', (c) => chunks.push(c))
    stream.on('end', () => resolve(Buffer.concat(chunks)))
    stream.on('error', reject)
  })
}

function extractAuthHeaders(pairs) {
  const map = new Map()
  for (const [k, val] of pairs) {
    const lower = k.toLowerCase()
    if (lower.startsWith('x-bsv-auth-')) map.set(lower, val)
  }
  const required = [
    'x-bsv-auth-version',
    'x-bsv-auth-identity-key',
    'x-bsv-auth-nonce',
    'x-bsv-auth-your-nonce',
    'x-bsv-auth-request-id',
    'x-bsv-auth-signature',
  ]
  for (const key of required) {
    if (!map.has(key)) return null
  }
  return {
    auth: {
      version: map.get('x-bsv-auth-version'),
      identityKey: hex(map.get('x-bsv-auth-identity-key')),
      nonce: fromB64(map.get('x-bsv-auth-nonce')),
      yourNonce: fromB64(map.get('x-bsv-auth-your-nonce')),
      signature: hex(map.get('x-bsv-auth-signature')),
    },
    requestId: fromB64(map.get('x-bsv-auth-request-id')),
  }
}

// --- Offline BRC-104 HTTP server using ONLY @bendbsv/core public APIs ---
let serverState = new Uint8Array(0)
let serverMsgCounter = 0x50
let handlerDispatches = 0
let lastHandlerSignedHeaders = null

const nextServerNonce = () => new Uint8Array(32).fill(serverMsgCounter++)

const server = http.createServer(async (inReq, outRes) => {
  try {
    const bodyBuf = await readBody(inReq)
    const parsedRaw = brc104.parseRawHttpHeaders(inReq.rawHeaders)
    if (parsedRaw.status !== 'ok') {
      outRes.writeHead(400, { 'content-type': 'application/json' })
      outRes.end(JSON.stringify({ status: 'error', code: 'duplicate-auth-header' }))
      return
    }

    const urlObj = new URL(inReq.url, 'http://127.0.0.1')
    // Non-general BRC-103 JSON endpoint: POST /.well-known/auth
    if (inReq.method === 'POST' && urlObj.pathname === '/.well-known/auth') {
      const msg = JSON.parse(bodyBuf.toString('utf8'))
      if (msg.messageType !== 'initialRequest') {
        outRes.writeHead(400, { 'content-type': 'application/json' })
        outRes.end(JSON.stringify({ status: 'error', code: 'unsupported-message-type' }))
        return
      }
      const res = brc103.receiveInitialRequest({
        state: serverState,
        time: t0,
        localPriv: bobPriv,
        serverNonce: nB,
        request: {
          version: msg.version,
          identityKey: hex(msg.identityKey),
          initialNonce: fromB64(msg.initialNonce),
        },
      })
      if (res.status !== 'ok') {
        outRes.writeHead(401, { 'content-type': 'application/json' })
        outRes.end(JSON.stringify({ status: 'error', code: res.status }))
        return
      }
      serverState = res.nextState
      outRes.writeHead(200, { 'content-type': 'application/json' })
      outRes.end(JSON.stringify({
        version: res.message.version,
        messageType: 'initialResponse',
        identityKey: toHex(res.message.identityKey),
        initialNonce: toB64(res.message.initialNonce),
        yourNonce: toB64(res.message.yourNonce),
        signature: toHex(res.message.signature),
      }))
      return
    }

    // General authenticated HTTP route
    const extracted = extractAuthHeaders(parsedRaw.headers)
    if (!extracted) {
      outRes.writeHead(401, { 'content-type': 'application/json' })
      outRes.end(JSON.stringify({ status: 'error', code: 'missing-auth-headers' }))
      return
    }

    const verified = brc104.verifyHttpRequest({
      state: serverState,
      time: t0,
      localPriv: bobPriv,
      auth: extracted.auth,
      requestId: extracted.requestId,
      method: inReq.method,
      path: urlObj.pathname,
      query: urlObj.search ? urlObj.search : null,
      headers: parsedRaw.headers,
      body: bodyBuf.length > 0 ? Uint8Array.from(bodyBuf) : null,
    })
    if (verified.status !== 'ok') {
      outRes.writeHead(401, { 'content-type': 'application/json' })
      outRes.end(JSON.stringify({ status: 'error', code: verified.status }))
      return
    }

    // Commit consumed-nonce state BEFORE dispatching to application handler
    serverState = verified.nextState
    handlerDispatches++
    lastHandlerSignedHeaders = verified.signedHeaders

    // Application handler logic (uses ONLY Bend's verified signedHeaders)
    let statusCode = 200
    let appHeaders = [['content-type', 'application/json'], ['x-bsv-receipt', 'loopback-ok']]
    let respBody = Buffer.from(JSON.stringify({ peer: toHex(verified.peerIdentityKey), path: verified.signedPath }), 'utf8')
    if (urlObj.pathname === '/api/orders') {
      statusCode = 402
      appHeaders = [['content-type', 'application/json'], ['x-bsv-payment-satoshis-required', '500']]
      respBody = Buffer.from('{"error":"payment required"}', 'utf8')
    }

    const signedResp = brc104.signHttpResponse({
      state: serverState,
      time: t0,
      localPriv: bobPriv,
      sessionNonce: nB,
      messageNonce: nextServerNonce(),
      requestId: extracted.requestId,
      statusCode,
      headers: appHeaders,
      body: Uint8Array.from(respBody),
    })
    req(signedResp.status === 'ok', `server signHttpResponse ${signedResp.status}`)
    serverState = signedResp.nextState

    // Simulate HTTP middleware appending "; charset=utf-8" to Content-Type on the wire
    const wireHeaders = {
      'content-type': 'application/json; charset=utf-8',
      'x-bsv-auth-version': signedResp.auth.version,
      'x-bsv-auth-identity-key': toHex(signedResp.auth.identityKey),
      'x-bsv-auth-nonce': toB64(signedResp.auth.nonce),
      'x-bsv-auth-your-nonce': toB64(signedResp.auth.yourNonce),
      'x-bsv-auth-request-id': toB64(signedResp.auth.requestId),
      'x-bsv-auth-signature': toHex(signedResp.auth.signature),
    }
    for (const [k, val] of appHeaders) {
      if (k !== 'content-type') wireHeaders[k] = val
    }
    outRes.writeHead(statusCode, wireHeaders)
    outRes.end(respBody)
  } catch (err) {
    outRes.writeHead(500, { 'content-type': 'application/json' })
    outRes.end(JSON.stringify({ status: 'error', message: String(err) }))
  }
})

function httpRequest(port, { method, path, headers, body }) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path, headers }, async (res) => {
      const buf = await readBody(res)
      resolve({ statusCode: res.statusCode, rawHeaders: res.rawHeaders, body: buf })
    })
    r.on('error', reject)
    if (body) r.write(body)
    r.end()
  })
}

function rawTcpHttp(port, rawReqText) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => sock.write(rawReqText))
    const chunks = []
    sock.on('data', (c) => chunks.push(c))
    sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    sock.on('error', reject)
  })
}

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
const { port } = server.address()

try {
  // 1. loopback-well-known-auth-handshake-ok
  const initA = brc103.initiateHandshake({ time: t0, localPriv: alicePriv, sessionNonce: nA, expectedPeer: bobPub })
  req(initA.status === 'ok', 'client initA')
  let clientState = initA.nextState
  const hsRes = await httpRequest(port, {
    method: 'POST',
    path: '/.well-known/auth',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      version: initA.message.version,
      messageType: 'initialRequest',
      identityKey: toHex(initA.message.identityKey),
      initialNonce: toB64(initA.message.initialNonce),
    }),
  })
  req(hsRes.statusCode === 200, `handshake status ${hsRes.statusCode}`)
  const hsJson = JSON.parse(hsRes.body.toString('utf8'))
  const recvRespA = brc103.receiveInitialResponse({
    state: clientState,
    time: t0,
    localPriv: alicePriv,
    response: {
      version: hsJson.version,
      identityKey: hex(hsJson.identityKey),
      initialNonce: fromB64(hsJson.initialNonce),
      yourNonce: fromB64(hsJson.yourNonce),
      signature: hex(hsJson.signature),
    },
  })
  req(recvRespA.status === 'ok' && eqBytes(recvRespA.peerIdentityKey, bobPub), `client recvRespA ${recvRespA.status}`)
  clientState = recvRespA.nextState
  pass('loopback-well-known-auth-handshake-ok')

  // 2. loopback-get-root-200-middleware-ct-ok
  const rid1 = hex(v.req_id_1_hex)
  const nM1 = hex(v.nonce_m1_hex)
  const req1Hdrs = [['authorization', 'Bearer tok'], ['x-bsv-payment', 'pay-1'], ['cookie', 'unsigned=1']]
  const s1 = brc104.signHttpRequest({
    state: clientState, time: t0, localPriv: alicePriv, sessionNonce: nA, messageNonce: nM1, requestId: rid1,
    method: 'GET', path: '/', query: null, headers: req1Hdrs, body: null,
  })
  req(s1.status === 'ok', 'client s1')
  clientState = s1.nextState
  const wireReq1Headers = {
    authorization: 'Bearer tok',
    'x-bsv-payment': 'pay-1',
    cookie: 'unsigned=mutated-in-transit',
    'x-bsv-auth-version': s1.auth.version,
    'x-bsv-auth-identity-key': toHex(s1.auth.identityKey),
    'x-bsv-auth-nonce': toB64(s1.auth.nonce),
    'x-bsv-auth-your-nonce': toB64(s1.auth.yourNonce),
    'x-bsv-auth-request-id': toB64(s1.auth.requestId),
    'x-bsv-auth-signature': toHex(s1.auth.signature),
  }
  const r1 = await httpRequest(port, { method: 'GET', path: '/', headers: wireReq1Headers })
  req(r1.statusCode === 200 && handlerDispatches === 1, `r1 status ${r1.statusCode} disp=${handlerDispatches}`)
  req(JSON.stringify(lastHandlerSignedHeaders) === JSON.stringify([['authorization', 'Bearer tok'], ['x-bsv-payment', 'pay-1']]), 'handler saw only signedHeaders')
  const r1Parsed = brc104.parseRawHttpHeaders(r1.rawHeaders)
  req(r1Parsed.status === 'ok', 'r1 raw headers')
  const r1Ext = extractAuthHeaders(r1Parsed.headers)
  const v1 = brc104.verifyHttpResponse({
    state: clientState, time: t0, localPriv: alicePriv, auth: r1Ext.auth,
    expectedRequestId: rid1, requestId: r1Ext.requestId,
    statusCode: r1.statusCode, headers: r1Parsed.headers, body: Uint8Array.from(r1.body),
  })
  req(v1.status === 'ok' && v1.statusCode === 200, `client v1 ${v1.status}`)
  clientState = v1.nextState
  pass('loopback-get-root-200-middleware-ct-ok')

  // 3. loopback-post-402-payment-required-ok
  const rid2 = hex(v.req_id_2_hex)
  const nM2 = hex(v.nonce_m2_hex)
  const orderBody = Buffer.from('{"item":"widget"}', 'utf8')
  const s2 = brc104.signHttpRequest({
    state: clientState, time: t0, localPriv: alicePriv, sessionNonce: nA, messageNonce: nM2, requestId: rid2,
    method: 'POST', path: '/api/orders', query: '?limit=5',
    headers: [['content-type', 'application/json']],
    body: Uint8Array.from(orderBody),
  })
  req(s2.status === 'ok', 'client s2')
  clientState = s2.nextState
  const r2 = await httpRequest(port, {
    method: 'POST',
    path: '/api/orders?limit=5',
    headers: {
      'content-type': 'application/json',
      'x-bsv-auth-version': s2.auth.version,
      'x-bsv-auth-identity-key': toHex(s2.auth.identityKey),
      'x-bsv-auth-nonce': toB64(s2.auth.nonce),
      'x-bsv-auth-your-nonce': toB64(s2.auth.yourNonce),
      'x-bsv-auth-request-id': toB64(s2.auth.requestId),
      'x-bsv-auth-signature': toHex(s2.auth.signature),
    },
    body: orderBody,
  })
  req(r2.statusCode === 402 && handlerDispatches === 2, `r2 status ${r2.statusCode}`)
  const r2Parsed = brc104.parseRawHttpHeaders(r2.rawHeaders)
  const r2Ext = extractAuthHeaders(r2Parsed.headers)
  const v2 = brc104.verifyHttpResponse({
    state: clientState, time: t0, localPriv: alicePriv, auth: r2Ext.auth,
    expectedRequestId: rid2, requestId: r2Ext.requestId,
    statusCode: r2.statusCode, headers: r2Parsed.headers, body: Uint8Array.from(r2.body),
  })
  req(v2.status === 'ok' && v2.statusCode === 402
      && JSON.stringify(v2.signedHeaders) === JSON.stringify([['x-bsv-payment-satoshis-required', '500']]), `v2 ${v2.status}`)
  clientState = v2.nextState
  pass('loopback-post-402-payment-required-ok')

  // 4. loopback-tampered-body-401-and-no-dispatch
  const nM3 = hex(v.nonce_m3_hex)
  const s3 = brc104.signHttpRequest({
    state: clientState, time: t0, localPriv: alicePriv, sessionNonce: nA, messageNonce: nM3, requestId: rid2,
    method: 'POST', path: '/api/orders', query: '?limit=5',
    headers: [['content-type', 'application/json']],
    body: Uint8Array.from(orderBody),
  })
  req(s3.status === 'ok', 'client s3')
  const dispBeforeTamper = handlerDispatches
  const r3 = await httpRequest(port, {
    method: 'POST',
    path: '/api/orders?limit=5',
    headers: {
      'content-type': 'application/json',
      'x-bsv-auth-version': s3.auth.version,
      'x-bsv-auth-identity-key': toHex(s3.auth.identityKey),
      'x-bsv-auth-nonce': toB64(s3.auth.nonce),
      'x-bsv-auth-your-nonce': toB64(s3.auth.yourNonce),
      'x-bsv-auth-request-id': toB64(s3.auth.requestId),
      'x-bsv-auth-signature': toHex(s3.auth.signature),
    },
    body: Buffer.from('{"item":"TAMPER"}', 'utf8'),
  })
  req(r3.statusCode === 401 && handlerDispatches === dispBeforeTamper, `tamper status=${r3.statusCode} disp=${handlerDispatches}`)
  pass('loopback-tampered-body-401-and-no-dispatch')

  // 5. loopback-duplicate-auth-header-400 (raw HTTP/1.1 with duplicate x-bsv-auth-signature)
  const rawDup = [
    'GET / HTTP/1.1',
    `Host: 127.0.0.1:${port}`,
    'Connection: close',
    `x-bsv-auth-version: ${s1.auth.version}`,
    `x-bsv-auth-identity-key: ${toHex(s1.auth.identityKey)}`,
    `x-bsv-auth-nonce: ${toB64(s1.auth.nonce)}`,
    `x-bsv-auth-your-nonce: ${toB64(s1.auth.yourNonce)}`,
    `x-bsv-auth-request-id: ${toB64(s1.auth.requestId)}`,
    `x-bsv-auth-signature: ${toHex(s1.auth.signature)}`,
    `X-BSV-Auth-Signature: ${toHex(s1.auth.signature)}`,
    '',
    '',
  ].join('\r\n')
  const rawDupRes = await rawTcpHttp(port, rawDup)
  req(rawDupRes.startsWith('HTTP/1.1 400 ') && handlerDispatches === dispBeforeTamper, `dup header response: ${rawDupRes.slice(0, 80)}`)
  pass('loopback-duplicate-auth-header-400')

  // 6. loopback-replayed-request-401
  const rReplay = await httpRequest(port, { method: 'GET', path: '/', headers: wireReq1Headers })
  req(rReplay.statusCode === 401 && handlerDispatches === dispBeforeTamper, `replay status=${rReplay.statusCode} disp=${handlerDispatches}`)
  pass('loopback-replayed-request-401')

  console.log(`LOOPBACK_BRC104_OK count=${count}`)
} finally {
  server.close()
}
