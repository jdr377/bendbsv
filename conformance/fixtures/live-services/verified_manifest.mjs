import { readFileSync } from 'node:fs'

const { A, B, C, D, E, F, extended, extendedDigest } = JSON.parse(
  readFileSync(new URL('./brc211_vectors.json', import.meta.url), 'utf8'))
const issuer = '034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa'
const other = '02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27'
const digestA = 'a43f614861d62aa7eacf3e2bf199297c9ee215c6f826e17f763088890497791d'
const split = token => token.split('.')
const wire = token => Buffer.from(split(token)[0], 'base64url').toString('utf8')
const encode = (token, payload) => Buffer.from(payload).toString('base64url') + '.' + split(token)[1]

export function manifestCases(bend, { list, items, u64 }) {
  const maybe = value => value == null ? { $: 'None' } : { $: 'Some', value }
  const priority = value => ({ $: 'Priority', magnitude: u64(Math.abs(value)), negative: value < 0 })
  const pinned = (key = issuer, stored = '') => bend.resolve_issuer_key(key, stored, false)
  const numeric = value => value.lo + value.hi * 2 ** 32
  const number = value => (value.negative ? -1 : 1) * numeric(value.magnitude)
  const endpoints = m => items(m.endpoints).map(e => [e.kind, e.url, number(e.priority)])
  const stamp = m => [numeric(m.version), m.service, number(m.seq), endpoints(m).length]
  const summary = r => r.$ === 'Done' ? stamp(r.value) : r.error.$
  const check = (token, { key = pinned(), service = 'messaging', floor = null } = {}) =>
    bend.verify_manifest(token, key, maybe(service), maybe(floor == null ? null : priority(floor)))
  const pick = (tokens, floor = null) => {
    const result = bend.select_current_manifest(list(tokens), pinned(), 'messaging', maybe(floor == null ? null : priority(floor)))
    return result.$ === 'None' ? null : number(result.value.seq)
  }
  const verified = check(A)
  const extension = check(extended)
  const display = r => r.$ === 'Done' ? Buffer.from(items(r.value.digest)).toString('hex') : r.error.$
  const ordered = verified.$ === 'Done'
    ? endpoints({ endpoints: bend.endpoints_ordered(verified.value.endpoints) }).map(e => e[0]) : verified.error.$
  const own = JSON.parse(wire(A))
  const differentLayout = { endpoints: own.endpoints.map(({ url, ...r }) => ({ url, ...r })), seq: own.seq,
    service: own.service, updated_at: own.updated_at, v: own.v }
  const respelled = JSON.stringify(differentLayout, null, 2).replace('messaging', '\\u006dessaging')
  const structured = JSON.parse(wire(extended))
  const unicodeEscaped = JSON.stringify(structured).replace('🌐', '\\uD83C\\uDF10').replace('é', '\\u00e9')
  const bytesInvalid = Buffer.concat([Buffer.of(0xc0, 0xaf), Buffer.from(wire(A))])

  return [
    ['manifest-vector-a', summary(verified), [1, 'messaging', 5, 4]],
    ['manifest-vector-a-digest', display(verified), digestA],
    ['manifest-vector-a-order', ordered, ['bsv', 'onion', 'https', 'https']],
    ['manifest-vector-a-floor-equality', summary(check(A, { floor: 5 })), [1, 'messaging', 5, 4]],
    ['manifest-vector-a-rollback', summary(check(A, { floor: 6 })), 'ManifestRollback'],
    ['manifest-vector-a-other-service', summary(check(A, { service: 'marketplace' })), 'ManifestServiceMismatch'],
    ['manifest-vector-a-other-key', summary(check(A, { key: pinned(other) })), 'ManifestSignatureInvalid'],
    ['manifest-vector-a-invalid-point', summary(check(A, { key: pinned('02' + '11'.repeat(32)) })), 'ManifestSignatureInvalid'],
    ['manifest-vector-a-conflicting-pin', summary(check(A, { key: pinned(issuer, other) })), 'ManifestIssuerUntrusted'],
    ['manifest-vector-a-production-no-pin', summary(check(A, { key: pinned('', issuer) })), 'ManifestIssuerUntrusted'],
    ['manifest-vector-tampered-sequence', summary(check(encode(A, wire(A).replace('"seq":5', '"seq":9')))), 'ManifestSignatureInvalid'],
    ['manifest-vector-tampered-der', summary(check(A.slice(0, -2) + 'ba')), 'ManifestSignatureInvalid'],
    ['manifest-vector-b', summary(check(B)), [1, 'messaging', 7, 3]],
    ['manifest-vector-c-wrong-issuer', summary(check(C)), 'ManifestSignatureInvalid'],
    ['manifest-vector-c-own-issuer', summary(check(C, { key: pinned(other) })), [1, 'messaging', 9, 1]],
    ['manifest-vector-select-latest-authentic', pick([A, B, C]), 7],
    ['manifest-vector-select-no-valid-floor', pick([A, B, C], 8), null],
    ['manifest-vector-d-additive', summary(check(D)), [2, 'messaging', 6, 1]],
    ['manifest-vector-d-signed-extension', summary(check(encode(D, wire(D).replace('ignored', 'altered')))), 'ManifestSignatureInvalid'],
    ['manifest-vector-e-needs-newer-reader', summary(check(E)), 'ManifestRequiresNewerReader'],
    ['manifest-vector-f-invalid-version', summary(check(F)), 'UnsupportedManifestVersion'],
    ['manifest-respelled-wire', display(check(encode(A, respelled))), digestA],
    ['manifest-nested-extension-digest', display(extension), extendedDigest],
    ['manifest-nested-extension-respelled-unicode', display(check(encode(extended, unicodeEscaped))), extendedDigest],
    ['manifest-nested-extension-default-priority', extension.$ === 'Done' ? endpoints(extension.value) : extension.error.$,
      [['future kind', 'é🌐', 100]]],
    ['manifest-nested-extension-negative-sequence', summary(extension), [2, 'messaging', -7, 1]],
    ['manifest-nested-extension-floor', summary(check(extended, { floor: -6 })), 'ManifestRollback'],
    ['manifest-reject-lone-surrogate', summary(check(encode(extended, unicodeEscaped.replace('\\uDF10', '')))), 'MalformedManifest'],
    ['manifest-reject-invalid-utf8', summary(check(encode(A, bytesInvalid))), 'MalformedManifest'],
    ['manifest-reject-decoded-duplicate', summary(check(encode(A, wire(A).replace('"seq":5', '"seq":5,"s\\u0065q":5')))), 'MalformedManifest'],
    ['manifest-reject-out-of-range-unknown-integer', summary(check(encode(D, wire(D).replace('["ignored"]', '[9007199254740992]')))), 'MalformedManifest'],
    ['manifest-reject-exponent-spelling', summary(check(encode(A, wire(A).replace('"seq":5', '"seq":5e0')))), 'MalformedManifest'],
    ['manifest-reject-fractional-number', summary(check(encode(A, wire(A).replace('"seq":5', '"seq":5.1')))), 'MalformedManifest'],
    ['manifest-reject-trailing-json', summary(check(encode(A, wire(A) + '[]'))), 'MalformedManifest'],
    ['manifest-reject-invalid-base64url', summary(check('a.b')), 'MalformedManifest'],
    ['manifest-reject-no-token', summary(check('no-dot')), 'NoManifest'],
    ['manifest-large-respelled-wire', display(check(encode(A, wire(A).padEnd(5900)))), digestA],
    ['manifest-large-unauthenticated-string', summary(check(encode(A, wire(A).replace('messaging', 'x'.repeat(5500))))), 'ManifestSignatureInvalid'],
    ['manifest-reject-too-long', summary(check('x'.repeat(8193))), 'ManifestResourceLimit'],
    ['manifest-reject-depth', summary(check(encode(A, '{"extra":' + '['.repeat(40) + '0' + ']'.repeat(40) + '}'))), 'ManifestResourceLimit'],
  ]
}
