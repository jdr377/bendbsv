import { createCipheriv, createHash } from 'node:crypto'

// BRC-216 sections 3.3, 4.1 and 10. Node/OpenSSL supplies SHA-256 and GCM.
// The fixed nonce belongs to this offline vector. The framing is supplied to Bend.
export function openingCases(bend, { list }) {
  const hash = (...parts) => parts.reduce((h, p) => h.update(p), createHash('sha256')).digest()
  const root = Buffer.from('4cd0102926c4d162e63336d1633967d99227ac4967f22e77b9b8ba302a32c0f9', 'hex')
  const dataKey = hash('dead-man timed reveal test vector: data key')
  const pointerKey = hash('TKDM2/pointer', dataKey)
  const nonce = Buffer.from('000102030405060708090a0b', 'hex')
  const pub = Buffer.from('0263ec1bce2a536b062f970f9824888e0fa5b32d186e85943dfc9e1cfc8dbccd67', 'hex')
  const doc = hash('pointer fixture document'), fuse = hash('pointer fixture fuse')
  const token = Buffer.from([0, 253, 255])
  const plain = Buffer.alloc(512)
  plain[0] = 2
  doc.copy(plain, 1)
  plain[33] = 2
  plain.writeUInt16LE(3, 34)
  plain.writeUInt16LE(258, 36)
  plain.writeUInt32LE(120001, 38)
  fuse.copy(plain, 42)
  plain.writeUInt32LE(7, 74)
  pub.copy(plain, 78)
  plain.writeUInt16LE(3, 111)
  plain.writeUInt32LE(800000, 113)
  plain.writeUInt32LE(144, 117)
  plain.writeUInt16LE(token.length, 121)
  token.copy(plain, 123)

  function seal(bytes, key = pointerKey, aad = 'TKDM2/pointer-ad') {
    const cipher = createCipheriv('aes-256-gcm', key, nonce)
    cipher.setAAD(Buffer.from(aad))
    return Buffer.concat([nonce, cipher.update(bytes), cipher.final(), cipher.getAuthTag()])
  }
  const sealed = seal(plain)
  const commit = bytes => hash('TKDM2/key', root, dataKey, hash(bytes))
  const expected = { $: 'PointerRecord', version: 2, doc_txid: list(doc), doc_vouts: list([3, 258]),
    doc_length: 120001, f_txid: list(fuse), f_vout: 7, p: list(pub), k: 3,
    first_cutoff: 800000, interval: 144, token: list(token) }
  function open({ bytes = sealed, key = dataKey, commitment = commit(sealed), headerRoot = root,
    framing = 'NonceCiphertextTag' } = {}) {
    const record = { $: 'SealedRecord', root: list(headerRoot), key_commitment: list(commitment), sealed_pointer: list(bytes) }
    const result = bend.open_sealed_pointer({ $: framing }, record, list(key))
    if (result.$ === 'Done') return result.value
    const { $, why } = result.error
    let reason = ''
    for (let s = why; s.$ === 'SCon'; s = s.tail) reason += String.fromCodePoint(s.head.code ?? s.head)
    return $ + '/' + (typeof why === 'string' ? why : reason)
  }
  const flip = (buf, i) => { const b = Buffer.from(buf); b[i] ^= 1; return b }
  const recommit = bytes => open({ bytes, commitment: commit(bytes) })
  return [
    ['open-sealed-pointer', open(), expected],
    ['opening-changed-key', open({ key: flip(dataKey, 0) }), 'Invalid/pointer-key-commitment'],
    ['opening-changed-root', open({ headerRoot: flip(root, 0) }), 'Invalid/pointer-key-commitment'],
    ['opening-changed-commitment', open({ commitment: flip(commit(sealed), 0) }), 'Invalid/pointer-key-commitment'],
    ['opening-changed-wire', open({ bytes: flip(sealed, 22) }), 'Invalid/pointer-key-commitment'],
    ['opening-recommitted-nonce', recommit(flip(sealed, 0)), 'Invalid/pointer-authentication'],
    ['opening-recommitted-body', recommit(flip(sealed, 12)), 'Invalid/pointer-authentication'],
    ['opening-recommitted-tag', recommit(flip(sealed, 539)), 'Invalid/pointer-authentication'],
    ['opening-document-aad', recommit(seal(plain, pointerKey, 'TKDM2/document-ad')), 'Invalid/pointer-authentication'],
    ['opening-under-data-key', recommit(seal(plain, dataKey)), 'Invalid/pointer-authentication'],
    ['opening-authenticated-bad-padding', recommit(seal(flip(plain, 511))), 'Invalid/pointer-padding'],
    ['opening-authenticated-bad-version', recommit(seal(flip(plain, 0))), 'Invalid/pointer-version'],
    ['opening-short-key', open({ key: dataKey.subarray(1) }), 'Invalid/pointer-data-key'],
    ['opening-nonbyte-key', open({ key: [256, ...dataKey.subarray(1)] }), 'Invalid/pointer-data-key'],
    ['opening-short-wire', open({ bytes: sealed.subarray(1) }), 'Invalid/sealed-pointer-len'],
    ['opening-nonbyte-wire', open({ bytes: [256, ...sealed.subarray(1)] }), 'Invalid/sealed-pointer-len'],
    ['opening-short-root', open({ headerRoot: root.subarray(1) }), 'Invalid/sealed-root-len'],
    ['opening-short-commitment', open({ commitment: root.subarray(1) }), 'Invalid/sealed-commitment-len'],
    ['opening-unknown-framing', open({ framing: 'UnknownPointerFraming' }), 'Unsupported/sealed-pointer-framing'],
  ]
}
