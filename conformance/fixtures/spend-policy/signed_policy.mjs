import { createHash, createPrivateKey, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'

const vectors = JSON.parse(readFileSync(new URL('./envelope_vectors.json', import.meta.url), 'utf8'))
const a = JSON.parse(vectors.a.canonical)
const b = JSON.parse(vectors.b.canonical)
const fixtureKey = createPrivateKey({
  key: Buffer.from('302e0201010420' + (424242).toString(16).padStart(64, '0') + 'a00706052b8104000a', 'hex'),
  format: 'der', type: 'sec1',
})
const algorithm = 'ECDSA-SHA256-secp256k1'
const sha256 = text => createHash('sha256').update(text, 'ascii').digest('hex')

// BRC-181 strings preserve code points, using lower-hex UTF-16 escapes for
// non-ASCII. JSON.stringify supplies the ordinary JSON control escapes.
function canonical(payload) {
  const fields = { ...payload, dest_allowlist: [...new Set(payload.dest_allowlist)].sort(),
    dest_caps: [...payload.dest_caps].sort(([x], [y]) => x < y ? -1 : x > y ? 1 : 0) }
  return JSON.stringify(Object.fromEntries(Object.keys(fields).sort().map(key => [key, fields[key]])))
    .replace(/[\u007f-\uffff]/g, unit => '\\u' + unit.charCodeAt(0).toString(16).padStart(4, '0'))
}

export function signedPolicyCases(bend, { list, items, u64 }) {
  function envelope(payload, signature, original) {
    return { payload, sig: { alg: algorithm, issuer: payload.issuer, signature }, ...(original === undefined ? {} : { canonical: original }) }
  }
  function verify(doc, { pin = a.issuer, account = 7, origin = a.origin_token, maxDepth = 8 } = {}) {
    const wire = typeof doc === 'string' ? doc : JSON.stringify(doc)
    const result = bend.verify_policy_envelope(list(Buffer.from(wire)), {
      $: 'PolicyTrust', issuer: list(Buffer.from(pin, 'hex')), account: u64(account), origin, maximum_depth: u64(maxDepth),
    })
    if (result.$ === 'Fail') return result.error.$
    return [Buffer.from(items(result.value.digest)).toString('hex'), Buffer.from(items(result.value.canonical)).toString('ascii')]
  }
  const replayA = envelope(a, vectors.a.signature, vectors.a.canonical)
  const replayB = envelope(b, vectors.b.signature)
  const expectA = [vectors.a.digest, vectors.a.canonical]
  const expectB = [vectors.b.digest, vectors.b.canonical]
  const derived = { ...b, purpose: 'a/b café e\u0301 🔑\x00\x7f\n\\"', origin_token: '東京/𐀀',
    dest_allowlist: ['script:' + 'c'.repeat(64), a.dest_allowlist[0], a.dest_allowlist[0]],
    dest_caps: [['script:' + 'e'.repeat(64), 22], ...b.dest_caps], issued_at: Number.MAX_SAFE_INTEGER }
  const derivedCanonical = canonical(derived)
  const derivedSignature = sign('sha256', Buffer.from(derivedCanonical, 'ascii'), fixtureKey).toString('hex')
  const derivedWire = envelope(derived, derivedSignature, derivedCanonical)
  const differentNonce = { ...a, nonce: 'a1b2c3d4e5f60719' }
  const missing = { ...a }; delete missing.period_cap
  const duplicateCap = { ...b, dest_caps: [...b.dest_caps, ...b.dest_caps] }
  const capAtLimit = { ...a, dest_allowlist: Array(1024).fill(a.dest_allowlist[0]) }
  const wrongPin = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
  return [
    ['envelope-published-a', verify(replayA), expectA],
    ['envelope-published-b', verify(replayB), expectB],
    ['envelope-reordered-without-canonical', verify({ sig: replayA.sig, payload: Object.fromEntries(Object.entries(a).reverse()) }), expectA],
    ['envelope-unicode-and-dest-normalization', verify(derivedWire, { origin: derived.origin_token }), [sha256(derivedCanonical), derivedCanonical]],
    ['envelope-tampered-nonce', verify(envelope(differentNonce, vectors.a.signature)), 'PolicyEnvelopeInvalidSignature'],
    ['envelope-explicit-canonical-mismatch', verify({ ...replayA, canonical: vectors.a.canonical + ' ' }), 'PolicyEnvelopeCanonicalMismatch'],
    ['envelope-wrong-pin', verify(replayA, { pin: wrongPin }), 'PolicyEnvelopeUntrustedIssuer'],
    ['envelope-wrong-account', verify(replayA, { account: 8 }), 'PolicyEnvelopeWrongBinding'],
    ['envelope-wrong-origin', verify(replayA, { origin: 'different-agent' }), 'PolicyEnvelopeWrongBinding'],
    ['envelope-sig-issuer-substituted', verify({ ...replayA, sig: { ...replayA.sig, issuer: wrongPin } }), 'PolicyEnvelopeUntrustedIssuer'],
    ['envelope-wrong-algorithm', verify({ ...replayA, sig: { ...replayA.sig, alg: 'ECDSA' } }), 'PolicyEnvelopeMalformed'],
    ['envelope-der-trailing-byte', verify(envelope(a, vectors.a.signature + '00')), 'PolicyEnvelopeInvalidSignature'],
    ['envelope-wrong-type', verify(envelope({ ...a, type: 'brc-181/1' }, vectors.a.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-missing-field', verify(envelope(missing, vectors.a.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-unknown-field', verify(envelope({ ...a, fee: 0 }, vectors.a.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-duplicate-field', verify(JSON.stringify(replayA).replace('"account_id":7', '"account_id":7,"account_id":7')), 'PolicyEnvelopeMalformed'],
    ['envelope-number-unsafe', verify(envelope({ ...a, issued_at: Number.MAX_SAFE_INTEGER + 1 }, vectors.a.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-zero-window', verify(envelope({ ...a, rate_window_s: 0 }, vectors.a.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-noninteger', verify(envelope({ ...a, per_tx_cap: 1.5 }, vectors.a.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-duplicate-cap', verify(envelope(duplicateCap, vectors.b.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-delegation-ceiling-without-authority', verify(envelope({ ...a, child_budget_ceiling: 1 }, vectors.a.signature)), 'PolicyEnvelopeMalformed'],
    ['envelope-delegation-depth', verify(replayB, { maxDepth: 1 }), 'PolicyEnvelopeMalformed'],
    ['envelope-allowed-dest-bound', verify(envelope(capAtLimit, vectors.a.signature)), expectA],
    ['envelope-exceeded-dest-bound', verify(envelope({ ...capAtLimit, dest_allowlist: [...capAtLimit.dest_allowlist, a.dest_allowlist[0]] }, vectors.a.signature)), 'PolicyEnvelopeLimit'],
    ['envelope-exceeded-canonical-bound', verify(envelope({ ...a, purpose: 'x'.repeat(262145) }, vectors.a.signature)), 'PolicyEnvelopeLimit'],
  ]
}
