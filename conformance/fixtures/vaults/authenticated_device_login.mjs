import { createHash, createPrivateKey, sign } from 'node:crypto'

const key = createPrivateKey({
  key: Buffer.from('302e0201010420' + '01'.padStart(64, '0') + 'a00706052b8104000a', 'hex'),
  format: 'der', type: 'sec1',
})
const signer = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const other = '03e9a2463c5ecaaaac49dc3ac382cae02cec513d342ee9a6c18e842c344f7b2bfb'
const compact = text => sign('sha256', Buffer.from(text), { key, dsaEncoding: 'ieee-p1363' }).toString('hex')

export function deviceLoginCases(bend, { u64 }) {
  const account = '11'.repeat(32)
  const commitment = '22'.repeat(32)
  const refusal = '33'.repeat(32)
  const nonce = '44'.repeat(16)
  const context = 'Desktop · 東京'
  const login = { $: 'LoginForDevice' }
  const enroll = { $: 'LoginForEnrollment' }
  const issued = 1700000000
  const expires = issued + 900
  const exact = ['brc250-identifier', 'v1', 'login', account, other, commitment, context, refusal, issued, expires, nonce].join('\n')
  const binding = createHash('sha256').update(exact).digest('base64url')
  const id = { $: 'LoginIdentifier', version: u64(1), purpose: login, account, login_key: other,
    commitment, context, refusal, nonce, issued: u64(issued), expires: u64(expires), signature: compact(exact) }
  const trust = { $: 'LoginIdentifierTrust', attester: signer, purpose: login, account,
    login_key: other, commitment, now: u64(issued) }
  function identifier(record = id, expectation = trust) {
    const result = bend.verify_login_identifier(record, expectation)
    return result.$ === 'Done' ? result.value : result.error.$
  }
  function command(record, signature, { authority = signer, expected = binding, now = issued } = {}) {
    const result = bend.verify_device_login_statement(record, authority, expected, u64(now), signature)
    return result.$ === 'Done' ? 'verified' : result.error.$
  }
  const timed = [
    ['pending', 'LoginPending', issued],
    ['restore', 'LoginRestore', issued],
    ['presence', 'LoginPresence', issued],
  ].map(([name, tag, at]) => {
    const value = tag === 'LoginPresence' ? { $: tag, device: '0102', label: 'Desktop · 東京', state: { $: 'DeviceActive' }, at: u64(at) } : { $: tag, at: u64(at) }
    const fields = tag === 'LoginPresence' ? ['0102', value.label, 'active', at] : [at]
    return ['device-login-' + name, command(value, compact(['brc250-' + name, ...fields].join('\n'))), 'verified']
  })
  const bound = [
    ['refuse', 'LoginRefusal'], ['sent', 'LoginSent'], ['reenroll', 'LoginReenrollment'], ['restored', 'LoginRestored'],
  ].map(([name, tag]) => ['device-login-' + name, command({ $: tag, binding }, compact('brc250-' + name + '\n' + binding)), 'verified'])
  const pending = { $: 'LoginPending', at: u64(issued) }
  const pendingSig = compact('brc250-pending\n' + issued)
  return [
    ['device-login-identifier', identifier(), binding],
    ['device-login-wrong-attester', identifier(id, { ...trust, attester: other }), 'DeviceLoginSignatureRejected'],
    ['device-login-wrong-key', identifier(id, { ...trust, login_key: signer }), 'DeviceLoginBindingRejected'],
    ['device-login-wrong-purpose', identifier(id, { ...trust, purpose: enroll }), 'DeviceLoginBindingRejected'],
    ['device-login-wrong-commitment', identifier(id, { ...trust, commitment: 'aa'.repeat(32) }), 'DeviceLoginBindingRejected'],
    ['device-login-expiry', identifier(id, { ...trust, now: u64(expires) }), 'DeviceLoginTimeRejected'],
    ['device-login-long-lifetime', identifier({ ...id, expires: u64(expires + 1) }), 'DeviceLoginTimeRejected'],
    ['device-login-context-byte-bound', identifier({ ...id, context: 'é'.repeat(101) }), 'DeviceLoginMalformed'],
    ['device-login-context-newline', identifier({ ...id, context: 'Desktop\n東京' }), 'DeviceLoginMalformed'],
    ['device-login-context-tampered', identifier({ ...id, context: context + '!' }), 'DeviceLoginSignatureRejected'],
    ...timed, ...bound,
    ['device-login-clock-exact-limit', command(pending, pendingSig, { now: issued + 300 }), 'verified'],
    ['device-login-stale', command(pending, pendingSig, { now: issued + 301 }), 'DeviceLoginTimeRejected'],
    ['device-login-wrong-authority', command(pending, pendingSig, { authority: other }), 'DeviceLoginSignatureRejected'],
    ['device-login-cross-operation', command({ $: 'LoginRestore', at: u64(issued) }, pendingSig), 'DeviceLoginSignatureRejected'],
    ['device-login-cross-binding', command({ $: 'LoginRefusal', binding }, compact('brc250-refuse\n' + binding), { expected: binding + 'a' }), 'DeviceLoginBindingRejected'],
  ]
}
