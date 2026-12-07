import { createHash, createPrivateKey, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'

const vector = JSON.parse(readFileSync(new URL('./descriptor_vectors.json', import.meta.url), 'utf8'))
const bytes = hex => Buffer.from(hex, 'hex')
const key = createPrivateKey({
  key: bytes('302e0201010420d782d5d8f28e4c0a81e5199d2d3c1e3295804dbabb1e457d34d0f39510cf73fda00706052b8104000a'),
  format: 'der', type: 'sec1',
})

function signed(fields) {
  return frame([...fields, sign('sha256', Buffer.concat(fields), key)])
}

function push(data) {
  if (!data.length) return Buffer.of(0)
  if (data.length === 1 && data[0] > 0 && data[0] <= 16) return Buffer.of(0x50 + data[0])
  if (data.length <= 75) return Buffer.concat([Buffer.of(data.length), data])
  if (data.length <= 255) return Buffer.concat([Buffer.of(0x4c, data.length), data])
  return Buffer.concat([Buffer.of(0x4d, data.length & 255, data.length >> 8), data])
}

// Independent Script construction. Each published script size and SHA-256
// must match the BRC before the descriptor is tested in Bend.
function frame(fields, { key = bytes(vector.lockingKey), oddFirst = false, prefix = push } = {}) {
  const paired = Buffer.alloc(Math.floor(fields.length / 2), 0x6d)
  const drops = fields.length % 2 ? Buffer.of(0x75) : Buffer.alloc(0)
  return Buffer.concat([push(key), Buffer.of(0xac), ...fields.map(prefix), ...(oddFirst ? [drops, paired] : [paired, drops])])
}

export function descriptorCases(bend, { list, items }) {
  const core = vector.core.map(bytes)
  const v3Core = core.map((field, i) => i in vector.v3Replacements ? bytes(vector.v3Replacements[i]) : field)
  const profile = bytes(vector.profiles)
  const extension = [Buffer.of(3), Buffer.from('argon2id'), Buffer.from(vector.params)]
  const layouts = [
    ['legacy', 'LegacyBare', core],
    ['legacyProfiles', 'LegacyProfiles', [...core, profile]],
    ['v3', 'V3Bare', [...v3Core, ...extension]],
    ['v3Profiles', 'V3Profiles', [...v3Core, profile, ...extension]],
  ]
  function verify(script) {
    const result = bend.verify_account_descriptor(list(script))
    if (result.$ === 'Fail') return result.error.$
    return [result.value.layout.$, Buffer.from(items(result.value.locking_key)).toString('hex'),
      items(result.value.fields).map(field => Buffer.from(items(field)).toString('hex'))]
  }
  const complete = layouts.map(([name, layout, data]) => {
    const expected = vector.vectors[name]
    const script = frame([...data, bytes(expected.signature)])
    if (script.length !== expected.lockingScriptBytes ||
        createHash('sha256').update(script).digest('hex') !== expected.lockingScriptSHA256) {
      throw Error('published descriptor mismatch for ' + name)
    }
    return ['descriptor-published-' + name, verify(script), [layout, vector.lockingKey, data.map(b => b.toString('hex'))]]
  })
  const sig = bytes(vector.vectors.legacy.signature)
  const changedSalt = Buffer.from(core[0])
  changedSalt[0] ^= 1
  const wrongKey = bytes('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
  const legacy = frame([...core, sig])
  return [...complete,
    ['descriptor-mutated-field', verify(frame([changedSalt, ...core.slice(1), sig])), 'DescriptorInvalidSignature'],
    ['descriptor-wrong-token-key', verify(frame([...core, sig], { key: wrongKey })), 'DescriptorInvalidSignature'],
    ['descriptor-no-sighash-byte', verify(frame([...core, Buffer.concat([sig, Buffer.of(65)])])), 'DescriptorInvalidSignature'],
    ['descriptor-minimal-push', verify(frame([...core, sig], { prefix: (b, i) => i === 0 ? Buffer.concat([Buffer.of(0x4c, b.length), b]) : push(b) })), 'DescriptorMalformed'],
    ['descriptor-odd-drop-order', verify(frame([...core, profile, bytes(vector.vectors.legacyProfiles.signature)], { oddFirst: true })), 'DescriptorMalformed'],
    ['descriptor-trailing-opcode', verify(Buffer.concat([legacy, Buffer.of(0x51)])), 'DescriptorMalformed'],
    ['descriptor-nonbyte', verify([256, ...legacy.subarray(1)]), 'DescriptorMalformed'],
    ['descriptor-short-core', verify(frame([core[0].subarray(1), ...core.slice(1), sig])), 'DescriptorMalformed'],
    ['descriptor-empty-profile', verify(signed([...core, Buffer.alloc(0)])), 'DescriptorUnsupported'],
    ['descriptor-unknown-kdf', verify(signed([...v3Core, Buffer.of(3), Buffer.from('unknown'), extension[2]])), 'DescriptorUnsupported'],
    ['descriptor-bad-kdf-numbers', verify(signed([...v3Core, ...extension.slice(0, 2), Buffer.from('{"iterations":7,"memoryKiB":1,"parallelism":16,"hashLength":32}')])), 'DescriptorUnsupported'],
    ['descriptor-kdf-size', verify(signed([...v3Core, ...extension.slice(0, 2), Buffer.alloc(1025, 32)])), 'DescriptorResourceLimit'],
  ]
}
