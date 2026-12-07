import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { signFixturePacket } from '../live-services/authenticated_eviction_request.mjs'

const { packet, now } = JSON.parse(readFileSync(new URL('./brc194_capability_vector.json', import.meta.url), 'utf8'))
const sha = bytes => createHash('sha256').update(bytes).digest('hex')

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']'
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}'
  }
  return JSON.stringify(value)
}

const preimage = body => Buffer.from('BRC-OUTPUT/1/capabilities\0' + canonical(body))
const signed = (body, key = 41n, verifier = 1n) => ({ body, signature: signFixturePacket(preimage(body), key, verifier).toString('base64') })
const changed = modify => {
  const copy = structuredClone(packet.body)
  modify(copy)
  return copy
}

export function capabilityDiscoveryCases(bend, { list, items, u64 }) {
  const { body } = packet
  const service = body.services[0]
  const profile = service.profiles[0]
  const digest = sha(preimage(body))
  const hex = input => list(Buffer.from(input, 'hex'))
  const maybe = value => value == null ? { $: 'None' } : { $: 'Some', value }
  const bytes = value => Buffer.from(items(value))
  const expect = ({ pin = body.identity, peer = null, base = body.baseURL, chain = body.chain, time = now,
    local = false, maxAge = 60, future = 5 } = {}) => ({
    $: 'CapabilityExpectation', identity: hex(pin), base_url: base,
    chain: { $: 'Chain', network: chain.network, genesis_hash: hex(chain.genesisHash) }, peer: maybe(peer == null ? null : hex(peer)),
    local_http: local, now: u64(Number(time)), max_age: u64(maxAge), future_allowance: u64(future),
  })
  function run(candidate, context) {
    const wire = typeof candidate === 'string' || Buffer.isBuffer(candidate) ? candidate : JSON.stringify(candidate)
    return bend.verify_capabilities(list(Buffer.from(wire)), expect(context))
  }
  const error = r => {
    const tags = []
    for (let e = r.error; e; e = e.error) tags.push(e.$)
    return tags.join('/')
  }
  const summary = r => r.$ === 'Done' ? bytes(r.value.digest).toString('hex') : error(r)
  const authentic = run(packet)
  function select(r, { name = service.name, kind = 'KindLookup', id = profile.id, rules = service.rulesDigest, at = now } = {}) {
    if (r.$ !== 'Done') return error(r)
    const s = bend.select_capability(r.value, { $: 'CapabilitySelector', service: name, kind: { $: kind }, profile: id,
      installed_rules_digest: hex(rules) }, u64(Number(at)))
    if (s.$ !== 'Done') return error(s)
    const { binding } = s.value
    return [s.value.service, binding.profile, bytes(binding.peer).toString('hex'), bytes(binding.capability_digest).toString('hex'),
      binding.max_request_bytes, binding.max_response_bytes]
  }
  const unicode = signed(changed(x => { x.extensions['urn:fixture:unicode'] = { '\ue000': 'escaped', '\u{10000}': [true, false, null] } }))
  const local = signed(changed(x => { x.baseURL = 'http://localhost/api' }))
  const localVerified = run(local, { base: local.body.baseURL, local: true })
  const raw = JSON.stringify(packet)
  const wireVersion = spelling => raw.replace('"version":1', '"version":' + spelling)
  const exactMaximum = signed(changed(x => { x.extensions['urn:fixture:number'] = [0, 9007199254740991, -9007199254740991] }))
  const maxWire = JSON.stringify(exactMaximum)
  const maxDigest = sha(preimage(exactMaximum.body))
  const ipv6Base = 'https://[2001:db8::1]:8443/api'
  const ipv6 = signed(changed(x => { x.baseURL = ipv6Base }))
  const uppercase = signed(changed(x => { x.baseURL = 'https://[2001:DB8::1]:8443/api' }))
  const uriCases = [
    ['all-zero', 'https://[::]', false, 'Done'],
    ['loopback', 'https://[::1]', false, 'Done'],
    ['trailing-compressed', 'https://[2001:db8::]', false, 'Done'],
    ['longest-compressed', 'https://[2001:0:0:1::1]', false, 'Done'],
    ['first-tied-run', 'https://[2001:db8::1:0:0:1]', false, 'Done'],
    ['uncompressed-single-zero', 'https://[2001:db8:0:1:2:3:4:5]', false, 'Done'],
    ['mapped-ipv4', 'https://[::ffff:192.0.2.1]', false, 'Done'],
    ['translated-ipv4', 'https://[::ffff:0:192.0.2.1]', false, 'Done'],
    ['local-http-nondefault', 'http://[::1]:8080/api', true, 'Done'],
    ['uncompressed-zero-run', 'https://[2001:db8:0:0:0:0:0:1]', false, 'BadIPv6'],
    ['second-tied-run', 'https://[2001:db8:0:0:1::1]', false, 'BadIPv6'],
    ['single-zero-compressed', 'https://[2001:db8::1:2:3:4:5]', false, 'BadIPv6'],
    ['abbreviated-too-little', 'https://[2001:db8::0:1]', false, 'BadIPv6'],
    ['second-compression', 'https://[2001::db8::1]', false, 'BadIPv6'],
    ['empty-adjacent-word', 'https://[2001:db8:::1]', false, 'BadIPv6'],
    ['leading-zero-word', 'https://[2001:0db8::1]', false, 'BadIPv6'],
    ['bad-hex', 'https://[2001:db8::g]', false, 'BadIPv6'],
    ['zone', 'https://[fe80::1%25eth0]', false, 'BadIPv6'],
    ['missing-bracket', 'https://[2001:db8::1', false, 'BadIPv6'],
    ['bad-suffix', 'https://[::1]extra/api', false, 'BadIPv6'],
    ['mapped-leading-zero', 'https://[::ffff:192.00.2.1]', false, 'BadIPv6'],
    ['mapped-octet-overflow', 'https://[::ffff:192.256.2.1]', false, 'BadIPv6'],
    ['mapped-all-hex', 'https://[::ffff:c000:201]', false, 'BadIPv6'],
    ['dotted-arbitrary-prefix', 'https://[2001:db8::192.0.2.1]', false, 'BadIPv6'],
    ['default-port', 'https://[::1]:443/api', false, 'BadPort'],
    ['port-leading-zero', 'https://[::1]:08443/api', false, 'BadPort'],
    ['port-overflow', 'https://[::1]:65536/api', false, 'BadPort'],
    ['root-slash', 'https://[::1]/', false, 'BadPathEscape'],
    ['dns-root-slash', 'https://example.test/', false, 'BadPathEscape'],
  ].map(([id, url, http, expected]) => {
    const result = bend.canonical_base_ok(url, http)
    return ['capability-ipv6-' + id, result.$ === 'Done' ? result.$ : result.error.$, expected]
  })
  return [
    ['capability-ipv6-published-base', summary(run(ipv6, { base: ipv6Base })), sha(preimage(ipv6.body))],
    ['capability-ipv6-approved-endpoint-required', summary(run(ipv6)), 'CapabilityEndpointMismatch'],
    ['capability-ipv6-uppercase-signed-base', summary(run(uppercase, { base: uppercase.body.baseURL })), 'CapabilityShapeInvalid/BadIPv6'],
    ...uriCases,
    ['capability-pinned-signature', summary(authentic), digest],
    ['capability-canonical-body', authentic.$ === 'Done' ? bytes(authentic.value.canonical_body).toString('utf8') : error(authentic), canonical(body)],
    ['capability-select-binding', select(authentic), [service.name, profile.id, body.identity, digest, profile.maxRequestBytes, profile.maxResponseBytes]],
    ['capability-select-wrong-kind', select(authentic, { kind: 'KindTopic' }), 'CapabilityProfileMissing'],
    ['capability-select-wrong-profile', select(authentic, { id: body.services[1].profiles[0].id }), 'CapabilityProfileMissing'],
    ['capability-select-expired-snapshot', select(authentic, { at: body.expiresAt }), 'CapabilityClockRejected'],
    ['capability-select-uninstalled-rules', select(authentic, { rules: '31'.repeat(32) }), 'CapabilityRulesNotInstalled'],
    ['capability-signed-peer', summary(run(packet, { peer: body.identity })), digest],
    ['capability-wrong-expected-peer', summary(run(packet, { peer: '02' + '11'.repeat(32) })), 'CapabilityEndpointMismatch'],
    ['capability-wrong-pinned-identity', summary(run(packet, { pin: '02' + '11'.repeat(32) })), 'CapabilityEndpointMismatch'],
    ['capability-wrong-endpoint', summary(run(packet, { base: 'https://seller.example/other' })), 'CapabilityEndpointMismatch'],
    ['capability-other-chain', summary(run(packet, { chain: { ...body.chain, genesisHash: '00'.repeat(32) } })), 'CapabilityChainMismatch'],
    ['capability-expiry-exclusive', summary(run(packet, { time: body.expiresAt })), 'CapabilityClockRejected'],
    ['capability-issued-too-old', summary(run(packet, { time: now + 60 })), 'CapabilityClockRejected'],
    ['capability-issued-in-future', summary(run(packet, { time: now - 7 })), 'CapabilityClockRejected'],
    ['capability-mismatched-signer', summary(run(signed(body, 44n))), 'CapabilitySignerMismatch'],
    ['capability-designated-verifier', summary(run(signed(body, 41n, 44n))), 'CapabilityVerifierNotAnyone'],
    ['capability-mutated-extension', summary(run({ ...unicode, body: { ...unicode.body, extensions: {} } })), 'CapabilitySignatureFailed/BadSignature'],
    ['capability-extension-utf16-key-order', summary(run(unicode)), sha(preimage(unicode.body))],
    ['capability-critical-extension', summary(run(signed(changed(x => { x.critical = Object.keys(x.extensions) })))), 'CapabilityUnsupportedExtension'],
    ['capability-critical-without-extension', summary(run(signed(changed(x => { x.critical = ['urn:missing'] })))), 'CapabilityJsonInvalid'],
    ['capability-duplicate-decoded-key', summary(run(raw.replace('\"version\":1', '\"version\":1,\"v\\u0065rsion\":1'))), 'CapabilityJsonInvalid'],
    ['capability-noncanonical-wire-order', summary(run(JSON.stringify({ signature: packet.signature, body: JSON.parse(canonical(body)) }, null, 2))), digest],
    ['capability-number-decimal-spelling', summary(run(wireVersion('1.0'))), digest],
    ['capability-number-positive-exponent', summary(run(wireVersion('0.01E+02'))), digest],
    ['capability-number-negative-exponent', summary(run(wireVersion('100.0e-2'))), digest],
    ['capability-number-positive-scale', summary(run(raw.replace('"maxRequestBytes":1048576', '"maxRequestBytes":104857.6e1'))), digest],
    ['capability-number-negative-zero', summary(run(maxWire.replace('[0,9007199254740991', '[-0.000e-999999,9007199254740991'))), maxDigest],
    ['capability-number-safe-max-scaled', summary(run(maxWire.replace(',9007199254740991,', ',90071992547409910e-1,'))), maxDigest],
    ['capability-number-safe-min-scaled', summary(run(maxWire.replace(',-9007199254740991]', ',-9.007199254740991e15]'))), maxDigest],
    ['capability-number-zero-huge-exponent', summary(run(maxWire.replace('[0,9007199254740991', '[0e999999,9007199254740991'))), maxDigest],
    ['capability-number-unsafe-by-one', summary(run(maxWire.replace(',9007199254740991,', ',9.007199254740992e15,'))), 'CapabilityJsonInvalid'],
    ['capability-number-exact-fraction', summary(run(wireVersion('1.0000000000000000000001'))), 'CapabilityJsonInvalid'],
    ['capability-number-tiny-nonzero-fraction', summary(run(wireVersion('1e-999999'))), 'CapabilityJsonInvalid'],
    ['capability-number-exponent-overflow', summary(run(wireVersion('1e999999'))), 'CapabilityJsonInvalid'],
    ['capability-number-exponent-missing', summary(run(wireVersion('1e+'))), 'CapabilityJsonInvalid'],
    ['capability-number-decimal-missing', summary(run(wireVersion('1.'))), 'CapabilityJsonInvalid'],
    ['capability-number-leading-zero', summary(run(wireVersion('01.00'))), 'CapabilityJsonInvalid'],
    ['capability-number-u64-string-unchanged', summary(run(signed(changed(x => { x.issuedAt += 'e0' })))), 'CapabilityJsonInvalid'],
    ['capability-incorrect-rules-digest', summary(run(signed(changed(x => { x.services[0].rules.parameters.extra = 'change' })))), 'CapabilityRulesDigestMismatch'],
    ['capability-unknown-profile-parameter', summary(run(signed(changed(x => { x.services[0].profiles[0].parameters.extra = 1 })))), 'CapabilityParametersInvalid'],
    ['capability-zero-positive-bound', summary(run(signed(changed(x => { x.services[0].profiles[0].parameters.maxObservations = 0 })))), 'CapabilityParametersInvalid'],
    ['capability-recovery-too-short', summary(run(signed(changed(x => { x.services[0].profiles[1].parameters.recoverySeconds = '86399' })))), 'CapabilityParametersInvalid'],
    ['capability-duplicate-profile', summary(run(signed(changed(x => { x.services[0].profiles.push(x.services[0].profiles[0]) })))), 'CapabilityShapeInvalid/BadDuplicateProfile'],
    ['capability-duplicate-service', summary(run(signed(changed(x => { x.services.push(x.services[0]) })))), 'CapabilityShapeInvalid/BadDuplicateService'],
    ['capability-unknown-nested-field', summary(run(signed(changed(x => { x.services[0].unknown = 1 })))), 'CapabilityJsonInvalid'],
    ['capability-local-http-lookup', summary(localVerified), sha(preimage(local.body))],
    ['capability-local-http-private-profile', select(localVerified, { id: service.profiles[1].id }), 'CapabilityProfileRequiresHttps'],
    ['capability-http-needs-local-policy', summary(run(local, { base: local.body.baseURL })), 'CapabilityShapeInvalid/BadScheme'],
  ]
}
