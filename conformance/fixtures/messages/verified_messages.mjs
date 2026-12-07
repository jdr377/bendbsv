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

function signDerSecp256k1(priv32, msg) {
  const sec1 = Buffer.concat([
    Buffer.from('302e0201010420', 'hex'),
    priv32,
    Buffer.from('a00706052b8104000a', 'hex'),
  ])
  const keyObj = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' })
  return createSign('sha256').update(msg).sign(keyObj)
}

function aesGcmEncrypt(key32, iv, plaintext) {
  const c = createCipheriv('aes-256-gcm', key32, iv)
  const ct = Buffer.concat([c.update(plaintext), c.final()])
  return { ct, tag: c.getAuthTag() }
}

function buildBrc77Anyone(signerPriv, keyId32, msg) {
  const anyonePriv = Buffer.alloc(32); anyonePriv[31] = 1
  const signerPub = pubCompressed(signerPriv)
  const invoice = `2-message signing-${keyId32.toString('base64')}`
  const childPriv = brc42ChildPriv(signerPriv, anyonePriv, invoice)
  const der = signDerSecp256k1(childPriv, msg)
  return Buffer.concat([Buffer.of(0x42, 0x42, 0x33, 0x01), signerPub, Buffer.of(0x00), keyId32, der])
}

function buildBrc78Envelope(versionWord, protocolName, senderPriv, recipientPriv, keyId32, iv32, plaintext) {
  const senderPub = pubCompressed(senderPriv)
  const recipientPub = pubCompressed(recipientPriv)
  const invoice = `2-${protocolName}-${keyId32.toString('base64')}`
  const childSender = brc42ChildPriv(senderPriv, recipientPriv, invoice)
  const childRecip = brc42ChildPriv(recipientPriv, senderPriv, invoice)
  const sharedX = ecdhSharedPointCompressed(childSender, childRecip).subarray(1)
  const { ct, tag } = aesGcmEncrypt(sharedX, iv32, plaintext)
  return Buffer.concat([versionWord, senderPub, recipientPub, keyId32, iv32, ct, tag])
}

export function messagesCases(bend, { list, items, u64 }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))
  const u64Big = x => (BigInt(x.hi) << 32n) | BigInt(x.lo)

  const alicePriv = sha256(Buffer.from('messages-alice-key-v1'))
  const bobPriv = sha256(Buffer.from('messages-bob-key-v1'))
  const carolPriv = sha256(Buffer.from('messages-carol-key-v1'))
  const alicePub = pubCompressed(alicePriv)
  const bobPub = pubCompressed(bobPriv)
  const anyonePriv = Buffer.alloc(32); anyonePriv[31] = 1
  const offCurvePub = Buffer.from('02' + '00'.repeat(31) + '05', 'hex')

  // 1. BRC-77 & BRC-78 envelopes
  const kid77 = sha256(Buffer.from('messages-brc77-kid'))
  const msg77 = Buffer.from('BRC-77 message payload', 'utf8')
  const env77 = buildBrc77Anyone(alicePriv, kid77, msg77)

  const kid78 = sha256(Buffer.from('messages-brc78-kid'))
  const iv78 = sha256(Buffer.from('messages-brc78-iv32'))
  const pt78 = Buffer.from('BRC-78 encrypted secret', 'utf8')
  const env78 = buildBrc78Envelope(Buffer.of(0x42, 0x42, 0x10, 0x33), 'message encryption', alicePriv, bobPriv, kid78, iv78, pt78)

  // 2. BRC-369 content key, commitments, split shares, segment encryption, descriptor & release
  const k1 = sha256(Buffer.from('brc369-share-1'))
  const k2 = sha256(Buffer.from('brc369-share-2'))
  const k = bigTo32(modN(BigInt('0x' + k1.toString('hex')) + BigInt('0x' + k2.toString('hex'))))
  const K1 = pubCompressed(k1)
  const K2 = pubCompressed(k2)
  const K = pubCompressed(k)
  const digestCommit = sha256(Buffer.concat([Buffer.from('metanet keyed content commitment v1', 'utf8'), k]))
  const symKey = sha256(Buffer.concat([Buffer.from('metanet keyed content symmetric v1', 'utf8'), k]))

  const salt = Buffer.from('4168fb26', 'hex')
  const segIndex = 7n
  const iv12 = Buffer.alloc(12)
  salt.copy(iv12, 0)
  iv12.writeBigUInt64BE(segIndex, 4)
  const segPt = Buffer.from('Keyed content segment #7 plaintext', 'utf8')
  const { ct: segCt, tag: segTag } = aesGcmEncrypt(symKey, iv12, segPt)
  const fullCt = Buffer.concat([segCt, segTag])
  const fullCtHash = sha256(fullCt)
  const badHash = Buffer.from(fullCtHash); badHash[0] ^= 0xff
  const badDigest = Buffer.from(digestCommit); badDigest[0] ^= 0xff
  const badTag = Buffer.from(segTag); badTag[0] ^= 0xff

  const digestCommitment = { $: 'DigestCommitment', digest: list(digestCommit) }
  const badDigestCommitment = { $: 'DigestCommitment', digest: list(badDigest) }
  const pointCommitment = { $: 'PointCommitment', sec: list(K) }

  // Descriptor canonical bytes & author ECDSA signature
  const canonicalDesc = Buffer.from('{"author":"@crumbs@nexus.app","epoch":0,"metanetKeyedContent":"1.0"}', 'utf8')
  const contentId = sha256(canonicalDesc)
  const descSig = signDerSecp256k1(alicePriv, canonicalDesc)
  const tamperedDesc = Buffer.from(canonicalDesc); tamperedDesc[2] ^= 0x01

  // BRC-369 §5.2 release envelopes
  const epoch = 3
  const epochBe = Buffer.alloc(4); epochBe.writeUInt32BE(epoch, 0)
  const releaseKid = sha256(Buffer.concat([contentId, epochBe]))
  const relIv32 = sha256(Buffer.from('brc369-release-iv32'))
  const relEnvSdk = buildBrc78Envelope(Buffer.of(0x42, 0x42, 0x10, 0x33), 'keyed content release', alicePriv, bobPriv, releaseKid, relIv32, k)
  const relEnv369 = buildBrc78Envelope(Buffer.of(0x33, 0x10, 0x42, 0x42), 'keyed content release', alicePriv, bobPriv, releaseKid, relIv32, k)
  const relEnvWrongProto = buildBrc78Envelope(Buffer.of(0x42, 0x42, 0x10, 0x33), 'message encryption', alicePriv, bobPriv, releaseKid, relIv32, k)

  // Payee division records
  const payee = (handle, share_bps) => ({ $: 'KeyedPayee', handle, share_bps })
  const threePayees = list([payee('@a@x', 3333), payee('@b@x', 3333), payee('@c@x', 3334)])
  const twoPayees = list([payee('@crumbs@nexus.app', 9300), payee('@fees@nexus.app', 700)])

  // BRC-85 PIKE ECDH shared secret
  const expectedPikeX = ecdhSharedPointCompressed(alicePriv, bobPriv).subarray(1)
  const pikeHash = sha256(Buffer.from('pike-contact-hash'))
  const k2Tampered = Buffer.from(k2); k2Tampered[31] ^= 0x01

  return [
    // 1. BRC-77 & BRC-78 delegation (4 cases)
    [
      'msg-brc77-anyone-valid',
      unwrap(bend.verify_brc77_envelope(list(msg77))(list(env77))(list(anyonePriv)), a => bytesHex(a.message)),
      toHex(msg77),
    ],
    [
      'msg-brc77-tampered-rejected',
      unwrap(bend.verify_brc77_envelope(list(Buffer.from('tampered')))(list(env77))(list(anyonePriv)), a => bytesHex(a.message)),
      'BadSignature',
    ],
    [
      'msg-brc78-sdk-decrypt-valid',
      unwrap(bend.decrypt_brc78_envelope(list(env78))(list(bobPriv)), d => bytesHex(d.plaintext)),
      toHex(pt78),
    ],
    [
      'msg-brc78-wrong-recipient-rejected',
      unwrap(bend.decrypt_brc78_envelope(list(env78))(list(carolPriv)), d => bytesHex(d.plaintext)),
      'WrongRecipient',
    ],

    // 2. BRC-369 commitments & split shares (7 cases)
    [
      'brc369-digest-commitment-valid',
      unwrap(bend.verify_keyed_commitment(list(k))(digestCommitment), () => 'ok'),
      'ok',
    ],
    [
      'brc369-digest-commitment-mismatch',
      unwrap(bend.verify_keyed_commitment(list(k))(badDigestCommitment), () => 'ok'),
      'CommitmentMismatch',
    ],
    [
      'brc369-point-commitment-valid',
      unwrap(bend.verify_keyed_commitment(list(k))(pointCommitment), () => 'ok'),
      'ok',
    ],
    [
      'brc369-point-commitment-mismatch',
      unwrap(bend.verify_keyed_commitment(list(k))({ $: 'PointCommitment', sec: list(alicePub) }), () => 'ok'),
      'CommitmentMismatch',
    ],
    [
      'brc369-zero-scalar-rejected',
      unwrap(bend.verify_keyed_commitment(list(Buffer.alloc(32)))(digestCommitment), () => 'ok'),
      'InvalidKey',
    ],
    [
      'brc369-split-shares-2of2-valid',
      unwrap(bend.verify_split_key_shares(list([list(k1), list(k2)]))(list([list(K1), list(K2)]))(list(K)), bytesHex),
      toHex(k),
    ],
    [
      'brc369-split-shares-bad-share-rejected',
      unwrap(bend.verify_split_key_shares(list([list(k1), list(k2Tampered)]))(list([list(K1), list(K2)]))(list(K)), bytesHex),
      'CommitmentMismatch',
    ],

    // 3. BRC-369 §5.3 ordered verification & AES-256-GCM decryption (4 cases)
    [
      'brc369-ordered-decrypt-valid',
      unwrap(
        bend.verify_and_decrypt_keyed_segment(list(k))(digestCommitment)(list(fullCtHash))(list(fullCt))(list(salt))(u64(Number(segIndex)))(list(segCt))(list(segTag)),
        bytesHex,
      ),
      toHex(segPt),
    ],
    [
      'brc369-ordered-step1-ct-hash-before-commit',
      unwrap(
        bend.verify_and_decrypt_keyed_segment(list(k))(badDigestCommitment)(list(badHash))(list(fullCt))(list(salt))(u64(Number(segIndex)))(list(segCt))(list(badTag)),
        bytesHex,
      ),
      'CiphertextHashMismatch',
    ],
    [
      'brc369-ordered-step2-commit-before-tag',
      unwrap(
        bend.verify_and_decrypt_keyed_segment(list(k))(badDigestCommitment)(list(fullCtHash))(list(fullCt))(list(salt))(u64(Number(segIndex)))(list(segCt))(list(badTag)),
        bytesHex,
      ),
      'CommitmentMismatch',
    ],
    [
      'brc369-ordered-step3-tag-failure-fraud',
      unwrap(
        bend.verify_and_decrypt_keyed_segment(list(k))(digestCommitment)(list(fullCtHash))(list(fullCt))(list(salt))(u64(Number(segIndex)))(list(segCt))(list(badTag)),
        bytesHex,
      ),
      'DecryptionTagFailed',
    ],

    // 4. BRC-369 §4.2 descriptor signature (3 cases)
    [
      'brc369-descriptor-sig-valid',
      unwrap(bend.verify_keyed_descriptor_signature(list(canonicalDesc))(list(alicePub))(list(descSig)), bytesHex),
      toHex(contentId),
    ],
    [
      'brc369-descriptor-sig-tampered',
      unwrap(bend.verify_keyed_descriptor_signature(list(tamperedDesc))(list(alicePub))(list(descSig)), bytesHex),
      'InvalidSignature',
    ],
    [
      'brc369-descriptor-off-curve-author',
      unwrap(bend.verify_keyed_descriptor_signature(list(canonicalDesc))(list(offCurvePub))(list(descSig)), bytesHex),
      'InvalidSignature',
    ],

    // 5. BRC-369 §5.2 key release envelope decryption (4 cases)
    [
      'brc369-release-open-sdk-word-valid',
      unwrap(bend.open_keyed_release_envelope(list(bobPriv))(list(alicePub))(list(contentId))(epoch)(list(relEnvSdk))(digestCommitment), bytesHex),
      toHex(k),
    ],
    [
      'brc369-release-open-369-word-valid',
      unwrap(bend.open_keyed_release_envelope(list(bobPriv))(list(alicePub))(list(contentId))(epoch)(list(relEnv369))(pointCommitment), bytesHex),
      toHex(k),
    ],
    [
      'brc369-release-wrong-epoch-rejected',
      unwrap(bend.open_keyed_release_envelope(list(bobPriv))(list(alicePub))(list(contentId))(epoch + 1)(list(relEnvSdk))(digestCommitment), bytesHex),
      'InvalidEnvelope',
    ],
    [
      'brc369-release-wrong-protocol-rejected',
      unwrap(bend.open_keyed_release_envelope(list(bobPriv))(list(alicePub))(list(contentId))(epoch)(list(relEnvWrongProto))(digestCommitment), bytesHex),
      'DecryptionTagFailed',
    ],

    // 6. BRC-369 §7.2.3 exact overflow-free payee satoshi division (3 cases)
    [
      'brc369-payee-divide-remainder-order',
      unwrap(bend.divide_payee_satoshis(u64(100))(threePayees), xs => items(xs).map(x => u64Big(x).toString())),
      ['34', '33', '33'],
    ],
    [
      'brc369-payee-divide-21m-bsv-no-overflow',
      unwrap(bend.divide_payee_satoshis({ $: 'U64', lo: 1510424576, hi: 488944 })(twoPayees), xs => items(xs).map(x => u64Big(x).toString())),
      ['1953000000000000', '147000000000000'],
    ],
    [
      'brc369-payee-divide-over-21m-rejected',
      unwrap(bend.divide_payee_satoshis({ $: 'U64', lo: 1510424577, hi: 488944 })(twoPayees), xs => items(xs).length),
      'InvalidAmount',
    ],

    // 7. BRC-85 PIKE, byte guard & ports (5 cases)
    [
      'pike-contact-on-curve-valid',
      unwrap(bend.verify_pike_contact('alice@example.com')(list(pikeHash))(list(alicePub)), c => c.paymail),
      'alice@example.com',
    ],
    [
      'pike-contact-off-curve-rejected',
      unwrap(bend.verify_pike_contact('alice@example.com')(list(pikeHash))(list(offCurvePub)), c => c.paymail),
      'BadIdentityKey',
    ],
    [
      'pike-ecdh-symmetric',
      [
        unwrap(bend.pike_shared_secret(list(alicePriv))(list(bobPub)), bytesHex),
        unwrap(bend.pike_shared_secret(list(bobPriv))(list(alicePub)), bytesHex),
      ],
      [toHex(expectedPikeX), toHex(expectedPikeX)],
    ],
    [
      'msg-content-id-nonbyte-rejected',
      unwrap(bend.keyed_content_id_checked(list([256, 1])), bytesHex),
      'BadEncoding',
    ],
    [
      'msg-ports-availability',
      [
        bend.signature_verification_availability().$,
        bend.encryption_availability().$,
        bend.ecdh_availability().$,
        bend.totp_availability().$,
        bend.network_availability().$,
      ],
      ['Available', 'Available', 'Available', 'Unavailable', 'Unavailable'],
    ],
  ]
}
