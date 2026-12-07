import { createCipheriv } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'

const vectors = JSON.parse(readFileSync(new URL('./kv_vectors.json', import.meta.url), 'utf8'))
const bytes = text => Buffer.from(text, 'hex')
const utf8 = text => Buffer.from(text, 'utf8')
const stringHex = text => utf8(text).toString('hex')

function push(field) {
  if (field.length === 0) return Buffer.of(0)
  if (field.length === 1 && field[0] >= 1 && field[0] <= 16) return Buffer.of(0x50 + field[0])
  if (field.length === 1 && field[0] === 0x81) return Buffer.of(0x4f)
  if (field.length <= 75) return Buffer.concat([Buffer.of(field.length), field])
  if (field.length <= 255) return Buffer.concat([Buffer.of(0x4c, field.length), field])
  throw Error('KV fixture field is too large')
}

function script(lock, fields, keyFirst = true) {
  const p2pk = Buffer.concat([push(lock), Buffer.of(0xac)])
  const data = fields.map(push)
  const drops = Buffer.alloc(Math.floor(fields.length / 2), 109)
  const odd = fields.length % 2 ? Buffer.of(117) : Buffer.alloc(0)
  return keyFirst
    ? Buffer.concat([p2pk, ...data, drops, odd])
    : Buffer.concat([...data, odd, drops, p2pk])
}

const change = (row, index, field) => ({
  ...row, fields: row.fields.map((value, i) => i === index ? field : value),
})

export function keyValueCases(bend, { list, items, u64 }) {
  const hex = value => Buffer.from(items(value)).toString('hex')
  const output = (scriptBytes, satoshis = [1, 0, 0, 0, 0, 0, 0, 0]) =>
    ({ $: 'TxOutBytes', satoshis: list(satoshis), script_pubkey: list(scriptBytes) })
  function global(row, scriptBytes = script(bytes(row.lock), row.fields.map(bytes)), sats) {
    const result = bend.verify_global_kv_output(output(scriptBytes, sats))
    if (result.$ === 'Fail') return result.error.$
    const { token, locking_key } = result.value
    return [hex(token.protocol_id), hex(token.key), hex(token.value), hex(token.controller),
      token.tags.$ === 'Some' ? hex(token.tags.value) : null, hex(locking_key)]
  }
  const globalExpected = row => [...row.fields.slice(0, 4), row.fields.length === 6 ? row.fields[4] : null, row.lock]

  const { globalTagged, globalLegacy, globalAlternateJson, globalEmpty, globalBadValue, globalBadTags, local } = vectors
  const changedSignature = bytes(globalTagged.fields.at(-1))
  changedSignature[changedSignature.length - 1] ^= 1
  const nonminimal = script(bytes(globalTagged.lock), globalTagged.fields.map(bytes))
  const nonminimalKeyPush = Buffer.concat([Buffer.of(0x4c), nonminimal])
  const badToken = script(bytes(globalTagged.lock),
    change(globalTagged, 5, changedSignature.toString('hex')).fields.map(bytes))
  function txOutput(scriptBytes) {
    const sats = Buffer.alloc(8)
    sats.writeBigUInt64LE(1n)
    if (scriptBytes.length >= 253) throw Error('fixture script exceeds single-byte CompactSize')
    return Buffer.concat([sats, Buffer.of(scriptBytes.length), scriptBytes])
  }
  const payment = paymentFixture([txOutput(badToken), txOutput(nonminimal)])
  const query = {
    $: 'KvReadScope', protocol_id: list(utf8('[1,"kvstore"]')), key: list(utf8('café')),
    controller: list(bytes(globalTagged.fields[3])),
  }
  function lookup({ scope = query, index = 1, anchor = payment.anchor, indices = [index], compact = false,
    bundle = payment.v2 } = {}) {
    const context = { $: 'None' }
    const answer = compact
      ? { $: 'LookupCompact', count: indices.length, shared_beef: list(bundle), outputs: list(indices.map(output_index => ({
        $: 'LookupCompactEntry', txid: list(Buffer.from(payment.id).reverse()), output_index, context,
      }))) }
      : { $: 'LookupOutputList', outputs: list(indices.map(output_index => ({
        $: 'LookupOutput', beef: list(bundle), output_index, context,
      }))) }
    const result = bend.verify_global_kv_lookup(scope, answer, chainView(payment.header, anchor, 100, { list, u64 }), packagePolicy(u64))
    if (result.$ === 'Fail') {
      const errors = []
      for (let error = result.error; error; error = error.error) errors.push(error.$)
      return errors.join('/')
    }
    return items(result.value).map(({ txid, output_index, verified }) => [hex(txid), output_index, hex(verified.token.value)])
  }
  const lookupExpected = [[payment.id.toString('hex'), 1, globalTagged.fields[2]]]

  const context = local.context
  const key = local.key
  const secret = bytes(local.private)
  const lock = bytes(local.lock)
  const iv = Buffer.alloc(32, 7)
  const plain = utf8(local.value)
  const cipher = createCipheriv('aes-256-gcm', bytes(local.symmetric_key), iv)
  const ciphertext = Buffer.concat([iv, cipher.update(plain), cipher.final(), cipher.getAuthTag()])
  const corrupted = Buffer.from(ciphertext)
  corrupted[corrupted.length - 1] ^= 1
  function localRead(fields, { storage = 'LocalKvEncrypted', scope = context, keyID = key, priv = secret, lockingKey = lock } = {}) {
    const result = bend.read_local_kv_output(scope, keyID, list(priv), { $: storage }, output(script(lockingKey, fields)))
    return result.$ === 'Done' ? hex(result.value) : result.error.$
  }
  function localEncrypt(value = plain, nonce = iv) {
    const result = bend.encrypt_local_kv_value(context, key, list(secret), list(nonce), list(value))
    return result.$ === 'Done' ? hex(result.value) : result.error.$
  }
  return [
    ['kv-lookup-exact-anchored-tuple', lookup(), lookupExpected],
    ['kv-lookup-compact-anchored-tuple', lookup({ compact: true }), lookupExpected],
    ['kv-lookup-equivalent-protocol-json', lookup({ scope: { ...query, protocol_id: list(utf8(' [1 , "k\\u0076store" ] ')) } }), lookupExpected],
    ['kv-lookup-wrong-key', lookup({ scope: { ...query, key: list(utf8('other')) } }), []],
    ['kv-lookup-wrong-controller', lookup({ scope: { ...query, controller: list(bytes(globalTagged.lock)) } }), []],
    ['kv-lookup-wrong-security-level', lookup({ scope: { ...query, protocol_id: list(utf8('[2,"kvstore"]')) } }), []],
    ['kv-lookup-wrong-protocol-name', lookup({ scope: { ...query, protocol_id: list(utf8('[1,"other"]')) } }), []],
    ['kv-lookup-ignores-forged-signed-output', lookup({ index: 0 }), []],
    ['kv-lookup-retains-valid-sibling', lookup({ indices: [0, 1], compact: true }), lookupExpected],
    ['kv-lookup-wrong-output-index', lookup({ index: 2 }), 'KvLookupInvalidEvidence/MissingLookupOutput'],
    ['kv-lookup-untrusted-anchor', lookup({ anchor: null }), 'KvLookupInvalidEvidence/LookupPackageFailed/UntrustedAnchor'],
    ['kv-lookup-malformed-controller', lookup({ scope: { ...query, controller: list([2]) } }),
      'KvLookupInvalidScope/InvalidKvController'],
    ['kv-global-signed-tagged', global(globalTagged), globalExpected(globalTagged)],
    ['kv-global-signed-legacy', global(globalLegacy), globalExpected(globalLegacy)],
    ['kv-global-alternate-legal-json', global(globalAlternateJson), globalExpected(globalAlternateJson)],
    ['kv-global-empty-value', global(globalEmpty), globalExpected(globalEmpty)],
    ['kv-global-invalid-value-utf8', global(globalBadValue), 'InvalidKvValueEncoding'],
    ['kv-global-invalid-tags', global(globalBadTags), 'InvalidKvTags'],
    ['kv-global-mutated-signature', global(change(globalTagged, 5, changedSignature.toString('hex'))), 'InvalidKvSignature'],
    ['kv-global-mutated-value', global(change(globalTagged, 2, stringHex('changed'))), 'InvalidKvSignature'],
    ['kv-global-mutated-tags', global(change(globalTagged, 4, stringHex('["changed"]'))), 'InvalidKvSignature'],
    ['kv-global-moved-protocol-scope', global(change(globalTagged, 0, stringHex('[2,"kvstore"]'))), 'KvLockMismatch'],
    ['kv-global-moved-key', global(change(globalTagged, 1, stringHex('x'))), 'KvLockMismatch'],
    ['kv-global-invalid-protocol-tuple', global(change(globalTagged, 0, stringHex('[1,"kvstore",1]'))), 'InvalidKvProtocol'],
    ['kv-global-invalid-key', global(change(globalTagged, 1, 'ff')), 'InvalidKvKey'],
    ['kv-global-key-last', global(globalTagged, script(bytes(globalTagged.lock), globalTagged.fields.map(bytes), false)), 'InvalidKvScript'],
    ['kv-global-nonminimal-lock', global(globalTagged, nonminimalKeyPush), 'InvalidKvScript'],
    ['kv-global-zero-output', global(globalTagged, undefined, Buffer.alloc(8)), 'InvalidKvValue'],
    ['kv-global-nonbyte-script', global(globalTagged, [256, ...nonminimal.subarray(1)]), 'InvalidKvScript'],
    ['kv-local-encrypt-oracle', localEncrypt(), ciphertext.toString('hex')],
    ['kv-local-decrypt-one-field', localRead([ciphertext]), plain.toString('hex')],
    ['kv-local-decrypt-ignores-second-field', localRead([ciphertext, Buffer.of(8)]), plain.toString('hex')],
    ['kv-local-plaintext-explicit', localRead([plain], { storage: 'LocalKvPlaintext' }), plain.toString('hex')],
    ['kv-local-plaintext-empty', localRead([Buffer.alloc(0)], { storage: 'LocalKvPlaintext' }), ''],
    ['kv-local-tampered-tag', localRead([corrupted]), 'InvalidKvCiphertext'],
    ['kv-local-no-plaintext-fallback', localRead([plain]), 'InvalidKvCiphertext'],
    ['kv-local-wrong-key', localRead([ciphertext], { keyID: 'other' }), 'KvLockMismatch'],
    ['kv-local-wrong-wallet', localRead([ciphertext], { priv: Buffer.concat([Buffer.alloc(31), Buffer.of(9)]) }), 'KvLockMismatch'],
    ['kv-local-extra-field', localRead([plain, Buffer.of(1), Buffer.of(2)], { storage: 'LocalKvPlaintext' }), 'InvalidKvScript'],
    ['kv-local-invalid-utf8', localRead([Buffer.of(255)], { storage: 'LocalKvPlaintext' }), 'InvalidKvValueEncoding'],
    ['kv-local-invalid-iv', localEncrypt(plain, Buffer.alloc(31)), 'InvalidKvCiphertext'],
  ]
}
