import { createCipheriv, createDecipheriv, createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

const [vector1, toolboxVector, tamperedTag] = readFileSync(new URL('./brc39_vectors.jsonl', import.meta.url), 'utf8')
  .trim().split(/\r?\n/).map(JSON.parse)
const hex = text => Buffer.from(text, 'hex')
const digest = bytes => createHash('sha256').update(bytes).digest('hex')

function encrypt(key, nonce, plaintext, aad) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  if (aad) cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return Buffer.concat([ciphertext, cipher.getAuthTag()])
}

function edit(bytes, offset, value = bytes[offset] ^ 1) {
  const changed = Buffer.from(bytes)
  changed[offset] = value
  return changed
}

export function brc39Cases(bend, { list, items }) {
  const v = vector1
  const plain = Buffer.from(v.plaintext)
  const key = hex(v.derivedKey)
  const header = hex(v.header)
  const salt = hex(v.salt)
  const nonce = hex(v.nonce)
  const payload = encrypt(key, nonce, plain)
  const file = Buffer.concat([header, salt, nonce, payload])
  if (file.length !== 987 || digest(file) !== v.fileSha256 ||
      !payload.subarray(0, 16).equals(hex(v.ciphertextPrefix)) || !payload.subarray(-16).equals(hex(v.tag))) {
    throw Error('BRC-39 Vector 1 differs from the published file')
  }

  const toolbox = hex(toolboxVector.file)
  const toolboxKey = hex(toolboxVector.derivedKey)
  const decipher = createDecipheriv('aes-256-gcm', toolboxKey, toolbox.subarray(65, 97))
  decipher.setAuthTag(toolbox.subarray(-16))
  if (digest(toolbox) !== toolboxVector.fileSha256 ||
      !Buffer.concat([decipher.update(toolbox.subarray(97, -16)), decipher.final()]).equals(plain)) {
    throw Error('BRC-39 Toolbox file or independent key mismatch')
  }

  const alternateHeader = edit(edit(header, 9, 8), 10, 12)
  const alternateNonce = nonce.subarray(0, 12)
  const alternatePrefix = Buffer.concat([alternateHeader, salt.subarray(0, 8), alternateNonce])
  const alternate = Buffer.concat([alternatePrefix, encrypt(key, alternateNonce, plain)])
  const wrongAad = Buffer.concat([header, salt, nonce, encrypt(key, nonce, plain, header)])
  const empty = Buffer.concat([alternatePrefix, encrypt(key, alternateNonce, Buffer.alloc(0))])
  const editBytes = (bytes, offset, patch) => {
    const changed = Buffer.from(bytes)
    Buffer.from(patch).copy(changed, offset)
    return changed
  }
  const digestAndLength = bytes => [bytes.length, digest(bytes)]
  function open(bytes = file, supplied = key) {
    const result = bend.open_envelope(list(bytes), list(supplied))
    if (result.$ === 'Fail') return result.error.$ + '/' + result.error.error.$
    return digestAndLength(Buffer.from(items(result.value)))
  }
  const plaintext = digestAndLength(plain)
  return [
    ['brc39-gcm-available', bend.aes_gcm_port_availability().$, 'Available'],
    ['brc39-argon2-external', bend.argon2id_port_availability().$, 'Unavailable'],
    [v.id, open(), v.expected],
    [toolboxVector.id, open(toolbox, toolboxKey), toolboxVector.expected],
    ['brc39-alternate-widths', open(alternate), plaintext],
    ['brc39-authenticated-empty-bytes', open(empty), digestAndLength(Buffer.alloc(0))],
    ['brc39-header-before-decrypt', open(edit(file, 14, 15), []), 'InvalidEnvelope/Argon2ParamsOutOfBounds'],
    ['brc39-iterations-u32max', open(editBytes(file, 11, [0xff, 0xff, 0xff, 0xff]), []), 'InvalidEnvelope/Argon2ParamsOutOfBounds'],
    ['brc39-memory-u32max', open(editBytes(file, 15, [0xff, 0xff, 0xff, 0xff]), []), 'InvalidEnvelope/Argon2ParamsOutOfBounds'],
    ['brc39-memory-below-8x-par', open(editBytes(file, 15, [0, 0, 0, 0x1f, 0x04]), []), 'InvalidEnvelope/BadArgon2Params'],
    ['brc39-salt-len-7', open(edit(file, 9, 7), []), 'InvalidEnvelope/BadSaltLength'],
    ['brc39-iterations-8-auth-fail', open(edit(file, 14, 8), toolboxKey), 'EnvelopeCryptoFailure/AuthenticationFailed'],
    ['brc39-invalid-reserved-header', open(edit(file, 21)), 'InvalidEnvelope/ReservedBytesNonZero'],
    ['brc39-short-tag', open(file.subarray(0, 112)), 'InvalidEnvelope/TruncatedEnvelope'],
    ['brc39-nonbyte-at-end', open([...file.subarray(0, -1), 256]), 'InvalidEnvelope/BadEnvelopeByte'],
    [tamperedTag.id, open(edit(file, file.length - 1)), tamperedTag.expected],
    ['brc39-ciphertext-tampered', open(edit(file, 97)), 'EnvelopeCryptoFailure/AuthenticationFailed'],
    ['brc39-nonce-tampered', open(edit(file, 65)), 'EnvelopeCryptoFailure/AuthenticationFailed'],
    ['brc39-wrong-key', open(file, toolboxKey), 'EnvelopeCryptoFailure/AuthenticationFailed'],
    ['brc39-reject-aes128-key', open(file, key.subarray(0, 16)), 'EnvelopeCryptoFailure/BadKeyLength'],
    ['brc39-reject-aes192-key', open(file, key.subarray(0, 24)), 'EnvelopeCryptoFailure/BadKeyLength'],
    ['brc39-short-key', open(file, key.subarray(0, 31)), 'EnvelopeCryptoFailure/BadKeyLength'],
    ['brc39-nonbyte-key', open(file, [256, ...key.subarray(1)]), 'EnvelopeCryptoFailure/BadByte'],
    ['brc39-header-is-not-aad', open(wrongAad), 'EnvelopeCryptoFailure/AuthenticationFailed'],
  ]
}
