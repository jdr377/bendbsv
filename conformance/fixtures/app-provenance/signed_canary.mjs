import { createHash, createPrivateKey, sign } from 'node:crypto'

// BRC-145 TV7. Rebuild the exact record and Script from pinned inputs.
const record = {
  block_hash: '00ff'.repeat(16), block_height: 870000, date: '2026-06-30T00:00:00Z',
  domain: 'acme', seq: 7, statement: 'No warrant, gag, key compromise or coercion.', v: 1,
}
const digest = '7b0991a1ab13b4b17384e1c6acd0017edb77bd563cdea59cdc776993d8c99362'
const publicKey = '031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f'
const signature = '3045022100d336085483c2dea86794ef3404d7dc7beef56368fd380000e4d0d8f3ac3fe50c' +
  '02200a4fff49ba1173d1b66f8d4a335cb587c221db79280df23fc2b495b081c65e11'
const high = '3046022100d336085483c2dea86794ef3404d7dc7beef56368fd380000e4d0d8f3ac3fe50c' +
  '022100f5b000b645ee8c2e499072b5cca34a76f88d016d873aadfbfd1dc8dc4e6fe330'
const order = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141')
const key = createPrivateKey({
  key: Buffer.from('302e0201010420' + '01'.repeat(32) + 'a00706052b8104000a', 'hex'),
  format: 'der', type: 'sec1',
})
const hex = s => Buffer.from(s, 'hex')
const timestamp = text => Date.parse(text) / 1000 + 62135596800

function canonical(body) {
  return Buffer.from(JSON.stringify(Object.fromEntries(Object.keys(body).sort().map(k => [k, body[k]]))))
}

function derInteger(value) {
  let text = value.toString(16)
  if (text.length % 2) text = '0' + text
  const raw = hex(text)
  const signed = (raw[0] & 128) ? Buffer.concat([Buffer.of(0), raw]) : raw
  return Buffer.concat([Buffer.of(2, signed.length), signed])
}

function lowSignature(bytes) {
  const raw = sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }).toString('hex')
  const r = BigInt('0x' + raw.slice(0, 64))
  const s = BigInt('0x' + raw.slice(64))
  const pair = Buffer.concat([derInteger(r), derInteger(s > order / 2n ? order - s : s)])
  return Buffer.concat([Buffer.of(48, pair.length), pair])
}

function push(bytes) {
  if (bytes.length < 76) return Buffer.concat([Buffer.of(bytes.length), bytes])
  if (bytes.length <= 255) return Buffer.concat([Buffer.of(76, bytes.length), bytes])
  return Buffer.concat([Buffer.of(77, bytes.length & 255, bytes.length >> 8), bytes])
}

export function appProvenanceCases(bend, { list, u64 }) {
  const date = timestamp(record.date)
  const body = canonical(record)
  const sig = hex(signature)
  const pub = hex(publicKey)
  const script = Buffer.concat([Buffer.of(106), ...[Buffer.from('INKANC1'), body, sig, pub].map(push)])
  if (body.length !== 222 || script.length !== 339 || createHash('sha256').update(body).digest('hex') !== digest) {
    throw Error('BRC-145 TV7 transcript does not match the pinned vector')
  }

  function clock(now = date, days = 35) {
    return { $: 'CanaryClock', utc_seconds_since_year_one: u64(now), max_age_days: days }
  }
  function verdict(result) {
    return result.$ === 'Done' ? result.value.$ : result.error.$
  }
  function check({ bytes = body, signing = sig, signer = pub, now = date, days = 35 } = {}) {
    return verdict(bend.verify_signed_record({ $: 'SignedEnvelope', record: list(bytes),
      signature: list(signing), public_key: list(signer) }, clock(now, days)))
  }
  function textCheck(sigText = signature, keyText = publicKey) {
    return verdict(bend.verify_signed_record_hex(list(body), sigText, keyText, clock()))
  }
  function signedBody(obj, now = date, days = 35) {
    const bytes = Buffer.isBuffer(obj) ? obj : canonical(obj)
    return check({ bytes, signing: lowSignature(bytes), now, days })
  }
  const M = 'CanaryMalformed', I = 'CanaryInvalid', S = 'CanaryStale', O = 'CanaryOk'
  const noStatement = { ...record }; delete noStatement.statement
  const unicode = { ...record, domain: 'Cafe\u0301/日本', statement: '🔑\x01\u007f\u2028\u2029\b\t\n\f\r\\"' }
  const duplicate = Buffer.from(body.toString().replace('"seq":7', '"seq":7,"seq":7'))
  const badUTF = Buffer.concat([body.subarray(0, body.indexOf('acme')), Buffer.of(0xc0, 0x80), body.subarray(body.indexOf('acme') + 4)])
  function signedInteger(field, literal) {
    const encoded = body.toString().replace(new RegExp('"' + field + '":' + record[field]), '"' + field + '":' + literal)
    if (encoded === body.toString()) throw Error('missing integer field ' + field)
    return signedBody(Buffer.from(encoded))
  }
  const shell = bytes => verdict(bend.verify_signed_output(list(bytes), clock()))
  return [
    ['canary-tv7-record', check(), O],
    ['canary-tv7-script', shell(script), O],
    ['canary-tv7-high-s', check({ signing: hex(high) }), I],
    ['canary-changed-statement', check({ bytes: canonical({ ...record, statement: 'Changed' }) }), I],
    ['canary-invalid-before-stale', check({ signing: hex(high), now: date + 35 * 86400 + 1 }), I],
    ['canary-truncated-script', shell(script.subarray(0, -1)), M],
    ['canary-trailing-opcode', shell(Buffer.concat([script, Buffer.of(0x51)])), M],
    ['canary-nonminimal-marker-push', shell(Buffer.concat([Buffer.of(106, 76), script.subarray(1)])), M],
    ['canary-bad-sec-point', check({ signer: Buffer.concat([Buffer.of(2), Buffer.alloc(32, 255)]) }), M],
    ['canary-short-sec', check({ signer: pub.subarray(1) }), M],
    ['canary-trailing-der-byte', check({ signing: Buffer.concat([sig, Buffer.of(0)]) }), M],
    ['canary-trusted-time-expiry-inclusive', check({ now: date + 35 * 86400 }), O],
    ['canary-trusted-time-expired', check({ now: date + 35 * 86400 + 1 }), S],
    ['canary-trusted-time-future-inclusive', check({ now: date - 86400 }), O],
    ['canary-trusted-time-too-far-ahead', check({ now: date - 86401 }), S],
    ['canary-large-age-window', check({ now: date + 0x100000000, days: 0xffffffff }), O],
    ['canary-earliest-date', signedBody({ ...record, date: '0001-01-01T00:00:00Z' }, 0), O],
    ['canary-last-year', signedBody({ ...record, date: '9999-12-31T23:59:59Z' }, timestamp('9999-12-31T23:59:59Z')), O],
    ['canary-leap-day-2000', signedBody({ ...record, date: '2000-02-29T23:59:59Z' }, timestamp('2000-03-01T00:00:00Z')), O],
    ['canary-nonleap-1900', signedBody({ ...record, date: '1900-02-29T00:00:00Z' }), M],
    ['canary-nonleap-2026', signedBody({ ...record, date: '2026-02-29T00:00:00Z' }), M],
    ['canary-invalid-feb-day', signedBody({ ...record, date: '2024-02-30T00:00:00Z' }), M],
    ['canary-invalid-second', signedBody({ ...record, date: '2026-06-30T23:59:60Z' }), M],
    ['canary-invalid-year-zero', signedBody({ ...record, date: '0000-01-01T00:00:00Z' }), M],
    ['canary-unsupported-version', signedBody({ ...record, v: 2 }), 'CanaryUnsupported'],
    ['canary-unsupported-version-with-malformed-der', check({ bytes: canonical({ ...record, v: 2 }), signing: Buffer.of(48) }), M],
    ['canary-version-first-wide-integer', signedInteger('v', '9007199254740992'), 'CanaryUnsupported'],
    ['canary-version-beyond-u64', signedInteger('v', '9'.repeat(65)), 'CanaryUnsupported'],
    ['canary-version-wide-negative', signedInteger('v', '-' + '9'.repeat(65)), 'CanaryUnsupported'],
    ['canary-version-wide-leading-zero', signedInteger('v', '0' + '9'.repeat(65)), M],
    ['canary-version-wide-fraction', signedInteger('v', '9'.repeat(65) + '.1'), M],
    ['canary-wide-block-height', signedInteger('block_height', '9'.repeat(65)), M],
    ['canary-wide-sequence', signedInteger('seq', '9'.repeat(65)), M],
    ['canary-unknown-field', signedBody({ ...record, note: '' }), M],
    ['canary-missing-field', signedBody(noStatement), M],
    ['canary-duplicate-field', signedBody(duplicate), M],
    ['canary-wrong-number-type', signedBody({ ...record, seq: '7' }), M],
    ['canary-negative-block-height', signedBody({ ...record, block_height: -2 }), M],
    ['canary-max-safe-integer', signedBody({ ...record, seq: Number.MAX_SAFE_INTEGER }), O],
    ['canary-unsafe-integer', signedBody({ ...record, seq: Number.MAX_SAFE_INTEGER + 1 }), M],
    ['canary-unicode-exact', signedBody(unicode), O],
    ['canary-escaped-printable', signedBody(Buffer.from(body.toString().replace('acme', '\\u0061cme'))), M],
    ['canary-noncanonical-whitespace', signedBody(Buffer.from(body.toString().replace('"seq":7', '"seq": 7'))), M],
    ['canary-invalid-utf8', check({ bytes: badUTF }), M],
    ['canary-unpaired-surrogate', signedBody({ ...record, statement: '\ud800' }), M],
    ['canary-hex-boundary-whitespace', textCheck('\u2003' + signature.toUpperCase() + '\u3000', '\r' + publicKey.toUpperCase() + '\u00a0'), O],
    ['canary-hex-prefix', textCheck(signature, '0x' + publicKey), M],
    ['canary-hex-internal-whitespace', textCheck(signature.replace(/(..)/g, '$1 ')), M],
    ['canary-hex-overlong-signature', textCheck('ff'.repeat(16000)), M],
    ['canary-hex-bom', textCheck('\ufeff' + signature, publicKey), M],
  ]
}
