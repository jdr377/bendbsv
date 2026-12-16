import { createCipheriv, createECDH, createHash, createHmac, createPrivateKey, createSign } from 'node:crypto'

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const sha256 = bytes => createHash('sha256').update(bytes).digest()
const hmac256 = (key, data) => createHmac('sha256', key).update(data).digest()
const toHex = bytes => Buffer.from(bytes).toString('hex')
const modN = x => ((x % N) + N) % N
const bigTo32 = x => Buffer.from(x.toString(16).padStart(64, '0'), 'hex')

function pubCompressed(priv) {
  const e = createECDH('secp256k1')
  e.setPrivateKey(priv)
  return e.getPublicKey(null, 'compressed')
}

function ecdhSharedPointCompressed(privA, privB) {
  const prod = modN(BigInt('0x' + privA.toString('hex')) * BigInt('0x' + privB.toString('hex')))
  return pubCompressed(bigTo32(prod))
}

function brc42ChildPriv(privA, privB, invoiceStr) {
  const shared = ecdhSharedPointCompressed(privA, privB)
  const tweak = hmac256(shared, Buffer.from(invoiceStr, 'utf8'))
  return bigTo32(modN(BigInt('0x' + privA.toString('hex')) + BigInt('0x' + tweak.toString('hex'))))
}

function brc2SymKey(privA, privB, invoiceStr) {
  const childA = brc42ChildPriv(privA, privB, invoiceStr)
  const childB = brc42ChildPriv(privB, privA, invoiceStr)
  return ecdhSharedPointCompressed(childA, childB).subarray(1)
}

function signDerSecp256k1(priv32, msg) {
  const sec1 = Buffer.concat([
    Buffer.from('302e0201010420', 'hex'),
    priv32,
    Buffer.from('a00706052b8104000a', 'hex'),
  ])
  const keyObj = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' })
  return createSign('sha256').update(msg).sign(keyObj)
}

function brc2EncryptB64Bytes(symKey32, iv32, plaintext) {
  const c = createCipheriv('aes-256-gcm', symKey32, iv32)
  const ct = Buffer.concat([c.update(plaintext), c.final()])
  const wire = Buffer.concat([iv32, ct, c.getAuthTag()])
  return Buffer.from(wire.toString('base64'), 'utf8')
}

function varint(n) {
  if (n < 0xfd) return Buffer.of(n)
  const b = Buffer.alloc(3)
  b[0] = 0xfd
  b.writeUInt16LE(n, 1)
  return b
}

function signBrc52Cert(certifierPriv, subjectPub, typeId, serial, revTxid, revVout, fields) {
  const certifierPub = pubCompressed(certifierPriv)
  const anyonePriv = Buffer.alloc(32); anyonePriv[31] = 1
  const parts = [typeId, serial, subjectPub, certifierPub, revTxid, varint(revVout), varint(fields.length)]
  for (const [name, valueBytes] of fields) {
    const nb = Buffer.from(name, 'utf8')
    parts.push(varint(nb.length), nb, varint(valueBytes.length), valueBytes)
  }
  const preimage = Buffer.concat(parts)
  const invoice = `2-certificate signature-${typeId.toString('base64')} ${serial.toString('base64')}`
  const childPriv = brc42ChildPriv(certifierPriv, anyonePriv, invoice)
  return signDerSecp256k1(childPriv, preimage)
}

export function certificatesCases(bend, { list, items }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))

  const certifierPriv = sha256(Buffer.from('certs-certifier-key-v1'))
  const subjectPriv = sha256(Buffer.from('certs-subject-key-v1'))
  const verifierPriv = sha256(Buffer.from('certs-verifier-key-v1'))
  const otherPriv = sha256(Buffer.from('certs-other-key-v1'))

  const certifierPub = pubCompressed(certifierPriv)
  const subjectPub = pubCompressed(subjectPriv)
  const verifierPub = pubCompressed(verifierPriv)
  const otherPub = pubCompressed(otherPriv)
  const offCurvePub = Buffer.from('02' + '00'.repeat(31) + '05', 'hex')

  const typeId = sha256(Buffer.from('certs-type-kyc-v1'))
  const serial = sha256(Buffer.from('certs-serial-001'))
  const revTxid = sha256(Buffer.from('brc52-revocation-outpoint'))

  // Real BRC-52/53 field encryption with revelation key K_f
  const kfBeta = sha256(Buffer.from('certs-kf-beta'))
  const kfAlpha = sha256(Buffer.from('certs-kf-alpha'))
  const betaPlain = Buffer.from('Alice Example', 'utf8')
  const alphaPlain = Buffer.from('AU-NSW', 'utf8')

  const betaEncB64 = brc2EncryptB64Bytes(kfBeta, sha256(Buffer.from('iv-beta')), betaPlain)
  const alphaEncB64 = brc2EncryptB64Bytes(kfAlpha, sha256(Buffer.from('iv-alpha')), alphaPlain)

  // Master keyring entry for "beta" (certifier <-> subject, invoice "2-certificate field encryption-beta")
  const masterSymBeta = brc2SymKey(certifierPriv, subjectPriv, '2-certificate field encryption-beta')
  const masterKeyringBeta = brc2EncryptB64Bytes(masterSymBeta, sha256(Buffer.from('iv-kr-master-beta')), kfBeta)

  // Verifier keyring entry for "beta" (subject <-> verifier, invoice "2-certificate field encryption-<b64(serial)> beta")
  const verifierSymBeta = brc2SymKey(subjectPriv, verifierPriv, `2-certificate field encryption-${serial.toString('base64')} beta`)
  const verifierKeyringBeta = brc2EncryptB64Bytes(verifierSymBeta, sha256(Buffer.from('iv-kr-verifier-beta')), kfBeta)

  // Non-alphabetical signed order ["beta", "alpha"]
  const signedFields = [['beta', betaEncB64], ['alpha', alphaEncB64]]
  const sig = signBrc52Cert(certifierPriv, subjectPub, typeId, serial, revTxid, 0, signedFields)
  const badSig = Buffer.from(sig); badSig[badSig.length - 1] ^= 0x01

  const mkCert = (fields, signature) => ({
    $: 'Certificate',
    type_id: list(typeId),
    serial: list(serial),
    subject: list(subjectPub),
    certifier: list(certifierPub),
    revocation_txid: list(revTxid),
    revocation_vout: 0,
    fields: list(fields.map(([name, val]) => ({
      $: 'CertField',
      name: list(Buffer.from(name, 'utf8')),
      encrypted_value: list(val),
    }))),
    signature: list(signature),
  })

  const validCert = mkCert(signedFields, sig)
  const reorderedCert = mkCert([['alpha', alphaEncB64], ['beta', betaEncB64]], sig)
  const tamperedCert = mkCert(signedFields, badSig)

  const policy = (issuer, state, vout = 0) => ({
    $: 'OutpointTrustPolicy', trusted_certifiers: list([list(issuer)]),
    revocation: {
      $: 'RevocationView', allow_disabled_types: list([]),
      observations: list([{ $: 'RevocationObservation', txid: list(revTxid), vout, state: { $: state } }]),
    },
  })
  const trustedPolicy = policy(certifierPub, 'OutpointUnspent')
  const untrustedPolicy = policy(otherPub, 'OutpointUnspent')
  const revokedPolicy = policy(certifierPub, 'OutpointSpent')
  const wrongVoutPolicy = policy(certifierPub, 'OutpointUnspent', 1)
  const serialOnlyPolicy = { $: 'TrustPolicy', trusted_certifiers: list([list(certifierPub)]), revoked_serials: list([]) }

  const validProofReq = { $: 'ProofRequest', fields_to_reveal: list([list(Buffer.from('beta', 'utf8'))]), verifier: list(verifierPub) }
  const offCurveProofReq = { $: 'ProofRequest', fields_to_reveal: list([list(Buffer.from('beta', 'utf8'))]), verifier: list(offCurvePub) }

  // Binary roundtrip test
  const encWire = bend.encode_certificate_binary(validCert)
  const roundtripRes = encWire.$ === 'Done' ? bend.decode_certificate_binary(encWire.value) : encWire

  return [
    // 1. On-curve identity key checks (2 cases)
    ['cert-identity-on-curve-valid', unwrap(bend.verify_identity_key_on_curve(list(subjectPub)), bytesHex), toHex(subjectPub)],
    ['cert-identity-off-curve-rejected', unwrap(bend.verify_identity_key_on_curve(list(offCurvePub)), bytesHex), 'BadIdentityKey'],

    // 2. Real BRC-52 signature & field-order verification (3 cases)
    ['cert-signature-node-signed-valid', unwrap(bend.verify_certificate_signature(validCert), () => 'ok'), 'ok'],
    ['cert-signature-reordered-fields-rejected', unwrap(bend.verify_certificate_signature(reorderedCert), () => 'ok'), 'BadSignature'],
    ['cert-signature-tampered-rejected', unwrap(bend.verify_certificate_signature(tamperedCert), () => 'ok'), 'BadSignature'],

    // 3. Signature + supplied trust/revocation policy (6 cases)
    ['cert-policy-trusted-valid', unwrap(bend.verify_certificate_trusted(validCert)(trustedPolicy), () => 'ok'), 'ok'],
    ['cert-policy-untrusted-rejected', unwrap(bend.verify_certificate_trusted(validCert)(untrustedPolicy), () => 'ok'), 'BadIdentityKey'],
    ['cert-policy-revoked-rejected', unwrap(bend.verify_certificate_trusted(validCert)(revokedPolicy), () => 'ok'), 'BadRevocation'],
    ['cert-policy-wrong-vout', unwrap(bend.verify_certificate_trusted(validCert)(wrongVoutPolicy), () => 'ok'), 'MissingDependency'],
    ['cert-policy-serial-only', unwrap(bend.verify_certificate_trusted(validCert)(serialOnlyPolicy), () => 'ok'), 'MissingDependency'],
    ['cert-policy-bad-sig-precedes-trust', unwrap(bend.verify_certificate_trusted(tamperedCert)(trustedPolicy), () => 'ok'), 'BadSignature'],

    // 4. Real BRC-52/53 keyring & field decryption (5 cases)
    [
      'cert-reveal-master-decrypt-valid',
      unwrap(
        bend.reveal_certificate_field(validCert)(list(Buffer.from('beta', 'utf8')))(true)(list(masterKeyringBeta))(list(certifierPub))(list(subjectPriv))(false),
        bytesHex,
      ),
      toHex(betaPlain),
    ],
    [
      'cert-reveal-verifier-decrypt-valid',
      unwrap(
        bend.reveal_certificate_field(validCert)(list(Buffer.from('beta', 'utf8')))(true)(list(verifierKeyringBeta))(list(subjectPub))(list(verifierPriv))(true),
        bytesHex,
      ),
      toHex(betaPlain),
    ],
    [
      'cert-reveal-unauthorized-rejected',
      unwrap(
        bend.reveal_certificate_field(validCert)(list(Buffer.from('beta', 'utf8')))(false)(list(verifierKeyringBeta))(list(subjectPub))(list(verifierPriv))(true),
        bytesHex,
      ),
      'BadKeyring',
    ],
    [
      'cert-reveal-wrong-counterparty-rejected',
      unwrap(
        bend.reveal_certificate_field(validCert)(list(Buffer.from('beta', 'utf8')))(true)(list(verifierKeyringBeta))(list(certifierPub))(list(verifierPriv))(true),
        bytesHex,
      ),
      'BadSignature',
    ],
    [
      'cert-reveal-tampered-sig-refuses-decrypt',
      unwrap(
        bend.reveal_certificate_field(tamperedCert)(list(Buffer.from('beta', 'utf8')))(true)(list(verifierKeyringBeta))(list(subjectPub))(list(verifierPriv))(true),
        bytesHex,
      ),
      'BadSignature',
    ],

    // 5. Proof request verification, binary codec roundtrip & ports (4 cases)
    [
      'cert-proof-request-valid',
      unwrap(bend.verify_proof_request(validCert)(validProofReq), fs => items(fs).map(f => Buffer.from(items(f)).toString('utf8'))),
      ['beta'],
    ],
    [
      'cert-proof-request-off-curve-verifier-rejected',
      unwrap(bend.verify_proof_request(validCert)(offCurveProofReq), fs => items(fs).length),
      'BadIdentityKey',
    ],
    [
      'cert-binary-roundtrip-valid',
      unwrap(roundtripRes, c => [
        bytesHex(c.subject),
        items(c.fields).map(f => Buffer.from(items(f.name)).toString('utf8')),
        bytesHex(c.signature),
      ]),
      [toHex(subjectPub), ['beta', 'alpha'], toHex(sig)],
    ],
    [
      'cert-ports-availability',
      [
        bend.signature_verification_availability().$,
        bend.field_decryption_availability().$,
        bend.revocation_chain_source_availability().$,
        bend.network_availability().$,
      ],
      ['Available', 'Available', 'Unavailable', 'Unavailable'],
    ],
  ]
}
