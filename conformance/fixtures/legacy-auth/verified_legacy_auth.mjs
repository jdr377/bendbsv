import { createECDH, createHash, createHmac, createPrivateKey, createSign, createVerify } from 'node:crypto'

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

function brc42ChildPriv(signerPriv, counterpartyPriv, invoiceStr) {
  const shared = ecdhSharedPointCompressed(signerPriv, counterpartyPriv)
  const tweak = hmac256(shared, Buffer.from(invoiceStr, 'utf8'))
  return bigTo32(modN(BigInt('0x' + signerPriv.toString('hex')) + BigInt('0x' + tweak.toString('hex'))))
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

function verifyDerSecp256k1(priv32ForPub, msg, derSig) {
  const sec1 = Buffer.concat([
    Buffer.from('302e0201010420', 'hex'),
    priv32ForPub,
    Buffer.from('a00706052b8104000a', 'hex'),
  ])
  const keyObj = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' })
  return createVerify('sha256').update(msg).verify(keyObj, derSig)
}

function authriteSign(signerPriv, counterpartyPriv, protocolName, nonceA, nonceB, data) {
  const invoice = `2-${protocolName}-${nonceA} ${nonceB}`
  const childPriv = brc42ChildPriv(signerPriv, counterpartyPriv, invoice)
  return signDerSecp256k1(childPriv, data)
}

function varint(n) {
  if (n < 0xfd) return Buffer.of(n)
  const b = Buffer.alloc(3)
  b[0] = 0xfd
  b.writeUInt16LE(n, 1)
  return b
}

function buildBrc52Cert(certifierPriv, subjectPub, typeId, serial, revTxid, revVout, fields, { list }) {
  const certifierPub = pubCompressed(certifierPriv)
  const anyonePriv = Buffer.alloc(32); anyonePriv[31] = 1
  const parts = [typeId, serial, subjectPub, certifierPub, revTxid, varint(revVout), varint(fields.length)]
  for (const [name, value] of fields) {
    const nb = Buffer.from(name, 'utf8')
    const vb = Buffer.from(value, 'utf8')
    parts.push(varint(nb.length), nb, varint(vb.length), vb)
  }
  const preimage = Buffer.concat(parts)
  const invoice = `2-certificate signature-${typeId.toString('base64')} ${serial.toString('base64')}`
  const childPriv = brc42ChildPriv(certifierPriv, anyonePriv, invoice)
  const sig = signDerSecp256k1(childPriv, preimage)
  return {
    cert: {
      $: 'Certificate',
      type_id: list(typeId),
      serial: list(serial),
      subject: list(subjectPub),
      certifier: list(certifierPub),
      revocation_txid: list(revTxid),
      revocation_vout: revVout,
      fields: list(fields.map(([name, value]) => ({
        $: 'CertField',
        name: list(Buffer.from(name, 'utf8')),
        encrypted_value: list(Buffer.from(value, 'utf8')),
      }))),
      signature: list(sig),
    },
    certifierPub,
    sig,
  }
}

export function legacyAuthCases(bend, { list, items }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })

  // Deterministic secp256k1 identities for independent Node signing & Bend verification
  const alicePriv = sha256(Buffer.from('brc31-authrite-alice-key-v1'))
  const bobPriv = sha256(Buffer.from('brc31-authrite-bob-key-v1'))
  const carolPriv = sha256(Buffer.from('brc31-authrite-carol-key-v1'))
  const certifierPriv = sha256(Buffer.from('brc31-authrite-certifier-key-v1'))
  const untrustedCertPriv = sha256(Buffer.from('brc31-authrite-untrusted-certifier-v1'))

  const alicePub = pubCompressed(alicePriv)
  const bobPub = pubCompressed(bobPriv)
  const carolPub = pubCompressed(carolPriv)
  const certifierPub = pubCompressed(certifierPriv)
  const untrustedCertPub = pubCompressed(untrustedCertPriv)

  const alicePubHex = toHex(alicePub)
  const bobPubHex = toHex(bobPub)
  const certifierPubHex = toHex(certifierPub)

  // Shape-valid 66-hex compressed keys that are NOT valid secp256k1 curve points:
  // x = 5: 5^3 + 7 = 132 is a quadratic non-residue mod p; x = 2^256 - 1 >= p.
  const offCurveHex = '02' + '00'.repeat(31) + '05'
  const xGePHex = '02' + 'ff'.repeat(32)

  // Nonces from BRC-31 spec examples (canonical 32-byte base64)
  const aliceNonce = '0LzpPd0hSjqzVWeW6yOwrms/GD/obTz7Skc/mMxsgg8='
  const bobNonce = 'Ej0uwfGivItPlY0TWbm554qLIidwmliSRe6xPXK0FH0='
  const generalNonce = 'L9t1aQLkWkmMw1Poi1ofIjHV6GO+BNN63v8Na8/gW4Y='
  const aliceNonceBytes = Buffer.from(aliceNonce, 'base64')
  const bobNonceBytes = Buffer.from(bobNonce, 'base64')
  const generalNonceBytes = Buffer.from(generalNonce, 'base64')

  // Independent Node signatures for initialResponse
  const initTranscript = Buffer.concat([aliceNonceBytes, bobNonceBytes])
  const nodeInitSig = authriteSign(bobPriv, alicePriv, 'authrite message signature', aliceNonce, bobNonce, initTranscript)
  const nodeInitSigHex = toHex(nodeInitSig)

  // BRC-103 protocol ("auth message signature") must NOT pass BRC-31 verification
  const brc103InitSigHex = toHex(authriteSign(bobPriv, alicePriv, 'auth message signature', aliceNonce, bobNonce, initTranscript))

  // Swapped nonce order signature
  const swappedInitSigHex = toHex(authriteSign(bobPriv, alicePriv, 'authrite message signature', bobNonce, aliceNonce, Buffer.concat([bobNonceBytes, aliceNonceBytes])))

  // Tampered signature (flip last byte)
  const tamperedInitSig = Buffer.from(nodeInitSig)
  tamperedInitSig[tamperedInitSig.length - 1] ^= 0x01
  const tamperedInitSigHex = toHex(tamperedInitSig)

  // Bend-signed initialResponse roundtrip + independent Node verification
  const bendInitSigRes = bend.sign_initial_response(list(bobPriv))(alicePubHex)(aliceNonce)(bobNonce)
  const bendInitSigBuf = bendInitSigRes.$ === 'Done' ? Buffer.from(items(bendInitSigRes.value)) : Buffer.alloc(0)
  const bendInitSigHex = toHex(bendInitSigBuf)
  const initInvoice = `2-authrite message signature-${aliceNonce} ${bobNonce}`
  const bendInitNodeOk = bendInitSigBuf.length > 0 && verifyDerSecp256k1(brc42ChildPriv(bobPriv, alicePriv, initInvoice), initTranscript, bendInitSigBuf)

  // Independent Node signatures for general message
  const payloadBuf = Buffer.from('{"hello":"Authrite!"}', 'utf8')
  const payloadHex = toHex(payloadBuf)
  const nodeGeneralSig = authriteSign(alicePriv, bobPriv, 'authrite message signature', bobNonce, generalNonce, payloadBuf)
  const nodeGeneralSigHex = toHex(nodeGeneralSig)
  const brc103GeneralSigHex = toHex(authriteSign(alicePriv, bobPriv, 'auth message signature', bobNonce, generalNonce, payloadBuf))

  const tamperedPayloadBuf = Buffer.from(payloadBuf)
  tamperedPayloadBuf[2] ^= 0x01
  const tamperedPayloadHex = toHex(tamperedPayloadBuf)

  const bendGeneralSigRes = bend.sign_general_message(list(alicePriv))(bobPubHex)(bobNonce)(generalNonce)(payloadHex)
  const bendGeneralSigHex = bendGeneralSigRes.$ === 'Done' ? bytesHex(bendGeneralSigRes.value) : ''

  const bendEmptySigRes = bend.sign_general_message(list(alicePriv))(bobPubHex)(bobNonce)(generalNonce)('')
  const bendEmptySigHex = bendEmptySigRes.$ === 'Done' ? bytesHex(bendEmptySigRes.value) : ''

  // BRC-52 certificates signed independently in Node
  const certType = Buffer.from('8l5phhdm2Hi80s6QqFOLS0NwUzDzJhlUTWv2BezmstE=', 'base64')
  const serialBob = sha256(Buffer.from('brc31-cert-serial-bob'))
  const serialAlice = sha256(Buffer.from('brc31-cert-serial-alice'))
  const serialRevoked = sha256(Buffer.from('brc31-cert-serial-revoked'))
  const revTxid = sha256(Buffer.from('brc31-revocation-outpoints'))
  const encField = Buffer.from('authrite-enc-value-1', 'utf8').toString('base64')

  const bobCert = buildBrc52Cert(certifierPriv, bobPub, certType, serialBob, revTxid, 0, [['first_name', encField]], { list })
  const aliceCert = buildBrc52Cert(certifierPriv, alicePub, certType, serialAlice, revTxid, 0, [['first_name', encField]], { list })
  const carolCert = buildBrc52Cert(certifierPriv, carolPub, certType, serialAlice, revTxid, 0, [['first_name', encField]], { list })
  const untrustedCert = buildBrc52Cert(untrustedCertPriv, bobPub, certType, serialBob, revTxid, 0, [['first_name', encField]], { list })
  const revokedCert = buildBrc52Cert(certifierPriv, bobPub, certType, serialRevoked, revTxid, 1, [['first_name', encField]], { list })

  const badSigCert = {
    ...bobCert.cert,
    signature: list(Buffer.concat([bobCert.sig.subarray(0, bobCert.sig.length - 1), Buffer.of(bobCert.sig[bobCert.sig.length - 1] ^ 0x01)])),
  }

  // Synthetic chain view for the two signed outpoints. Serial numbers are not revocation evidence.
  const observation = (vout, state) => ({
    $: 'RevocationObservation', txid: list(revTxid), vout, state: { $: state },
  })
  const trustPolicy = {
    $: 'OutpointTrustPolicy',
    trusted_certifiers: list([list(certifierPub)]),
    revocation: {
      $: 'RevocationView', allow_disabled_types: list([]),
      observations: list([observation(0, 'OutpointUnspent'), observation(1, 'OutpointSpent')]),
    },
  }

  const nonBytePriv = [256, ...alicePriv.subarray(1)]
  const validTypeIdB64 = certType.toString('base64')

  return [
    // 1. Identity key & certifier on-curve secp256k1 validation (5 cases)
    [
      'brc31-identity-on-curve-valid',
      unwrap(bend.decode_verified_identity_key(alicePubHex), bytesHex),
      alicePubHex,
    ],
    [
      'brc31-identity-off-curve-rejected',
      unwrap(bend.decode_verified_identity_key(offCurveHex), bytesHex),
      'BadIdentityKey',
    ],
    [
      'brc31-identity-x-ge-p-rejected',
      unwrap(bend.decode_verified_identity_key(xGePHex), bytesHex),
      'BadIdentityKey',
    ],
    [
      'brc31-certifiers-on-curve-valid',
      unwrap(bend.verify_requested_certifiers(list([alicePubHex, certifierPubHex]))(list([validTypeIdB64])), ks => items(ks).map(bytesHex)),
      [alicePubHex, certifierPubHex],
    ],
    [
      'brc31-certifiers-off-curve-rejected',
      unwrap(bend.verify_requested_certifiers(list([alicePubHex, offCurveHex]))(list([validTypeIdB64])), ks => items(ks).length),
      'BadIdentityKey',
    ],

    // 2. BRC-31 initialResponse real BRC-43/BRC-3 verification (9 cases)
    [
      'brc31-initresp-node-signed-valid',
      unwrap(
        bend.verify_initial_response('0.1')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce),
        r => [bytesHex(r.sender_identity_key), bytesHex(r.alice_nonce), bytesHex(r.bob_nonce)],
      ),
      [bobPubHex, toHex(aliceNonceBytes), toHex(bobNonceBytes)],
    ],
    [
      'brc31-initresp-bend-signed-valid',
      [
        bendInitNodeOk,
        unwrap(
          bend.verify_initial_response('0.1')('initialResponse')(bobPubHex)(bobNonce)(bendInitSigHex)(list(alicePriv))(aliceNonce),
          r => bytesHex(r.sender_identity_key),
        ),
      ],
      [true, bobPubHex],
    ],
    [
      'brc31-initresp-brc103-protocol-rejected',
      unwrap(
        bend.verify_initial_response('0.1')('initialResponse')(bobPubHex)(bobNonce)(brc103InitSigHex)(list(alicePriv))(aliceNonce),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc31-initresp-swapped-nonces-rejected',
      unwrap(
        bend.verify_initial_response('0.1')('initialResponse')(bobPubHex)(bobNonce)(swappedInitSigHex)(list(alicePriv))(aliceNonce),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc31-initresp-tampered-sig-rejected',
      unwrap(
        bend.verify_initial_response('0.1')('initialResponse')(bobPubHex)(bobNonce)(tamperedInitSigHex)(list(alicePriv))(aliceNonce),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc31-initresp-wrong-alice-priv-rejected',
      unwrap(
        bend.verify_initial_response('0.1')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(carolPriv))(aliceNonce),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc31-initresp-wrong-version-rejected',
      unwrap(
        bend.verify_initial_response('0.2')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce),
        r => bytesHex(r.sender_identity_key),
      ),
      'UnsupportedVersion',
    ],
    [
      'brc31-initresp-wrong-mt-rejected',
      unwrap(
        bend.verify_initial_response('0.1')('certificateResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce),
        r => bytesHex(r.sender_identity_key),
      ),
      'UnknownMessageType',
    ],
    [
      'brc31-initresp-bad-bob-nonce-rejected',
      unwrap(
        bend.verify_initial_response('0.1')('initialResponse')(bobPubHex)('AAAA')(nodeInitSigHex)(list(alicePriv))(aliceNonce),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadNonce',
    ],

    // 3. BRC-31 general message real BRC-43/BRC-3 verification (8 cases)
    [
      'brc31-general-node-signed-valid',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(bobNonce))(payloadHex)(nodeGeneralSigHex)(list(bobPriv)),
        r => [bytesHex(r.sender_identity_key), bytesHex(r.nonce), bytesHex(r.your_nonce), bytesHex(r.payload)],
      ),
      [alicePubHex, toHex(generalNonceBytes), toHex(bobNonceBytes), payloadHex],
    ],
    [
      'brc31-general-bend-signed-valid',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(none)(payloadHex)(bendGeneralSigHex)(list(bobPriv)),
        r => bytesHex(r.payload),
      ),
      payloadHex,
    ],
    [
      'brc31-general-empty-payload-valid',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(bobNonce))('')(bendEmptySigHex)(list(bobPriv)),
        r => bytesHex(r.payload),
      ),
      '',
    ],
    [
      'brc31-general-tampered-payload-rejected',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(bobNonce))(tamperedPayloadHex)(nodeGeneralSigHex)(list(bobPriv)),
        r => bytesHex(r.payload),
      ),
      'BadSignature',
    ],
    [
      'brc31-general-wrong-expected-yournonce-rejected',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(aliceNonce))(payloadHex)(nodeGeneralSigHex)(list(bobPriv)),
        r => bytesHex(r.payload),
      ),
      'BadYourNonce',
    ],
    [
      'brc31-general-brc103-protocol-rejected',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(bobNonce))(payloadHex)(brc103GeneralSigHex)(list(bobPriv)),
        r => bytesHex(r.payload),
      ),
      'BadSignature',
    ],
    [
      'brc31-general-uppercase-sig-rejected',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(bobNonce))(payloadHex)(nodeGeneralSigHex.toUpperCase())(list(bobPriv)),
        r => bytesHex(r.payload),
      ),
      'BadSignature',
    ],
    [
      'brc31-general-nonbyte-priv-rejected',
      unwrap(
        bend.verify_general_message('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(bobNonce))(payloadHex)(nodeGeneralSigHex)(list(nonBytePriv)),
        r => bytesHex(r.payload),
      ),
      'BadIdentityKey',
    ],

    // 4. BRC-31 BRC-52 certificate subject binding, signature & trust (6 cases)
    [
      'brc31-initresp-with-valid-cert',
      unwrap(
        bend.verify_initial_response_with_certificates('0.1')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce)(list([bobCert.cert]))(trustPolicy),
        r => bytesHex(r.sender_identity_key),
      ),
      bobPubHex,
    ],
    [
      'brc31-general-with-valid-cert',
      unwrap(
        bend.verify_general_with_certificates('0.1')(alicePubHex)(generalNonce)(bobNonce)(some(bobNonce))(payloadHex)(nodeGeneralSigHex)(list(bobPriv))(list([aliceCert.cert]))(trustPolicy),
        r => bytesHex(r.sender_identity_key),
      ),
      alicePubHex,
    ],
    [
      'brc31-cert-wrong-subject-rejected',
      unwrap(
        bend.verify_initial_response_with_certificates('0.1')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce)(list([carolCert.cert]))(trustPolicy),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadCertificateList',
    ],
    [
      'brc31-cert-bad-signature-rejected',
      unwrap(
        bend.verify_initial_response_with_certificates('0.1')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce)(list([badSigCert]))(trustPolicy),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc31-cert-untrusted-certifier-rejected',
      unwrap(
        bend.verify_initial_response_with_certificates('0.1')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce)(list([untrustedCert.cert]))(trustPolicy),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadCertificateList',
    ],
    [
      'brc31-cert-spent-outpoint-rejected',
      unwrap(
        bend.verify_initial_response_with_certificates('0.1')('initialResponse')(bobPubHex)(bobNonce)(nodeInitSigHex)(list(alicePriv))(aliceNonce)(list([revokedCert.cert]))(trustPolicy),
        r => bytesHex(r.sender_identity_key),
      ),
      'BadCertificateList',
    ],

    // 5. Byte guards & port availability (4 cases)
    [
      'brc31-sig-present-rejects-nonbyte',
      bend.signature_present_ok(list([256, 1])),
      false,
    ],
    [
      'brc31-sig-port-available',
      bend.signature_verification_availability().$,
      'LegacyAuthAvailable',
    ],
    [
      'brc31-cert-port-available',
      bend.certificate_validation_availability().$,
      'LegacyAuthAvailable',
    ],
    [
      'brc31-session-port-unavailable',
      bend.session_state_availability().$,
      'LegacyAuthUnavailable',
    ],
  ]
}
