import { createECDH, createHash, createHmac, createPrivateKey, createSign } from 'node:crypto'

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

function varint(n) {
  if (n < 0xfd) return Buffer.of(n)
  const b = Buffer.alloc(3)
  b[0] = 0xfd
  b.writeUInt16LE(n, 1)
  return b
}

export function authCases(bend, { list, items, u64 }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))
  const utf8 = s => list(Buffer.from(s, 'utf8'))

  // 1. BRC-182 §10 Published Test Vectors (ReferenceRepos/BRCs/peer-to-peer/0182.md)
  const userMasterPriv = Buffer.from('0000000000000000000000000000000000000000000000000000000000000011', 'hex')
  const sitePriv = Buffer.from('0000000000000000000000000000000000000000000000000000000000000022', 'hex')
  const recvMasterPriv = Buffer.from('0000000000000000000000000000000000000000000000000000000000000033', 'hex')
  const siteKey = Buffer.from('031be68a5a028f2601d0e80d468c344ba331d611b96c358b6032e8b4da0547fc11', 'hex')
  const siteKey2 = Buffer.from('0270e6b44a2ac6083ab673bacb5cb7ca554b795b416e702c1c980bb7b87c78b8e9', 'hex')
  const expPairwisePriv = '12edeafb17aab433a6e958c014ba08974eb9ddba0540b9f8c8d44cb36888efff'
  const expPairwisePub = '037be3648196bec37bb1eaf3af0d8b654d418f0230e6012ca25a315787afc33d46'
  const expPairwisePub2 = '037bd821cb8312292ecfa1bc08670d4202f1893dd69465146e6e50d54dbd232358'
  const expRecvPairwisePub = '033f4d8d7ad66fc08440309a720aee9bd17b6709faeac3dfe033d1d077e3087053'
  const expUserPaysSiteOut = '036a823a3bdd9d9ef02bdbcd3becdec4862f58d3caded84171105a7043d451cdab'
  const expSitePaysUserOut = '02b03eb26a51d47abdbf683ec7678b64b9c47fb4de554255d20ea4df992488f7db'
  const expSitePaysUserPriv = 'c1198013b3d38739d26908f2fe2a3805a371cd658c5ef82724fa9573af8ff2b5'
  const expUserToUserOut = '032c0befee26bf0b89610cd212d818f601688755b5f6ed7b1d439f7d133117b793'
  const expUserToUserPriv = '6b6b85a998c2a0df423acdbb4d27479e88c10daf375008964f613dbf7fc8fee1'

  const userPairwisePrivBuf = Buffer.from(expPairwisePriv, 'hex')
  const userPairwisePubBuf = Buffer.from(expPairwisePub, 'hex')
  const recvPairwisePubBuf = Buffer.from(expRecvPairwisePub, 'hex')
  const offCurvePub = Buffer.from('02' + '00'.repeat(31) + '05', 'hex')

  // 2. BRC-138 Single-Use Signed Proofs (independently signed in Node + Bend roundtrip)
  const clientPriv = sha256(Buffer.from('brc138-client-key-v1'))
  const verifierPriv = sha256(Buffer.from('brc138-verifier-key-v1'))
  const wrongVerifierPriv = sha256(Buffer.from('brc138-wrong-verifier-v1'))
  const clientPub = pubCompressed(clientPriv)
  const verifierPub = pubCompressed(verifierPriv)
  const clientPubHex = toHex(clientPub)

  const proto = 'app login'
  const actionStr = 'login'
  const expiresStr = '1700000120000'
  const nowU64 = u64(1700000000000)
  const windowU64 = u64(120000)
  const skewU64 = u64(30000)
  const nonceBytes = sha256(Buffer.from('brc138-nonce-001'))
  const nonceB64 = nonceBytes.toString('base64')
  const proofData = {
    $: 'ProofData',
    action: utf8(actionStr),
    identity_key: utf8(clientPubHex),
    expires_at: utf8(expiresStr),
    nonce: utf8(nonceB64),
  }

  const canonicalHead = Buffer.from(`${actionStr}\n${clientPubHex}\n${expiresStr}\n${nonceB64}`, 'utf8')
  const brc138Invoice = `2-${proto}-${nonceB64}`
  const brc138ChildPriv = brc42ChildPriv(clientPriv, verifierPriv, brc138Invoice)
  const nodeBodylessSig = signDerSecp256k1(brc138ChildPriv, canonicalHead)
  const badBodylessSig = Buffer.from(nodeBodylessSig); badBodylessSig[badBodylessSig.length - 1] ^= 0x01

  const reqPayload = Buffer.from('{"username":"alice"}', 'utf8')
  const canonicalWithPayload = Buffer.concat([canonicalHead, varint(reqPayload.length), reqPayload])
  const nodePayloadSig = signDerSecp256k1(brc138ChildPriv, canonicalWithPayload)
  const tamperedPayload = Buffer.from('{"username":"bob"}', 'utf8')

  const bendSignedRes = bend.sign_brc138_proof(list(clientPriv))(list(verifierPub))(proto)(proofData)(false)(list([]))
  const bendSignedSig = bendSignedRes.$ === 'Done' ? bendSignedRes.value : list([])

  // 3. BRC-103 initialResponse signature verification
  const localNonce = sha256(Buffer.from('brc103-local-nonce'))
  const peerNonce = sha256(Buffer.from('brc103-peer-nonce'))
  const brc103Invoice = `2-auth message signature-${localNonce.toString('base64')} ${peerNonce.toString('base64')}`
  const brc103ChildPriv = brc42ChildPriv(verifierPriv, clientPriv, brc103Invoice)
  const brc103Sig = signDerSecp256k1(brc103ChildPriv, Buffer.concat([localNonce, peerNonce]))
  const badBrc103Sig = Buffer.from(brc103Sig); badBrc103Sig[badBrc103Sig.length - 1] ^= 0x01

  return [
    // 1. BRC-182 §10 Published Test Vectors (8 cases)
    [
      'brc182-v10-pairwise-site1',
      unwrap(bend.derive_pairwise_key(list(userMasterPriv))(list(siteKey))(utf8('1')), pk => [bytesHex(pk.private_key), bytesHex(pk.public_key)]),
      [expPairwisePriv, expPairwisePub],
    ],
    [
      'brc182-v10-pairwise-site2',
      unwrap(bend.derive_pairwise_key(list(userMasterPriv))(list(siteKey2))(utf8('1')), pk => bytesHex(pk.public_key)),
      expPairwisePub2,
    ],
    [
      'brc182-v10-receiver-pairwise',
      unwrap(bend.derive_pairwise_key(list(recvMasterPriv))(list(siteKey))(utf8('1')), pk => bytesHex(pk.public_key)),
      expRecvPairwisePub,
    ],
    [
      'brc182-v10-user-pays-site',
      unwrap(bend.derive_pairwise_payment_public_key(list(userPairwisePrivBuf))(list(siteKey))('cHJlZml4')('c3VmZml4'), bytesHex),
      expUserPaysSiteOut,
    ],
    [
      'brc182-v10-site-pays-user-pub',
      unwrap(bend.derive_pairwise_payment_public_key(list(sitePriv))(list(userPairwisePubBuf))('cHJlZml4')('c3VmZml4'), bytesHex),
      expSitePaysUserOut,
    ],
    [
      'brc182-v10-site-pays-user-twostep-priv',
      unwrap(bend.derive_pairwise_payment_private_key(list(userMasterPriv))(list(siteKey))(utf8('1'))(list(siteKey))('cHJlZml4')('c3VmZml4'), bytesHex),
      expSitePaysUserPriv,
    ],
    [
      'brc182-v10-user-to-user-pub',
      unwrap(bend.derive_pairwise_payment_public_key(list(userPairwisePrivBuf))(list(recvPairwisePubBuf))('cHJlZml4')('c3VmZml4'), bytesHex),
      expUserToUserOut,
    ],
    [
      'brc182-v10-user-to-user-twostep-priv',
      unwrap(bend.derive_pairwise_payment_private_key(list(recvMasterPriv))(list(siteKey))(utf8('1'))(list(userPairwisePubBuf))('cHJlZml4')('c3VmZml4'), bytesHex),
      expUserToUserPriv,
    ],
    [
      'brc182-off-curve-site-rejected',
      unwrap(bend.derive_pairwise_key(list(userMasterPriv))(list(offCurvePub))(utf8('1')), pk => bytesHex(pk.public_key)),
      'BadIdentityKey',
    ],

    // 2. BRC-138 Single-Use Signed Proofs (10 cases)
    [
      'brc138-node-bodyless-valid',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([]))(proofData)(false)(list([]))(list(nodeBodylessSig)),
        vp => [bytesHex(vp.authenticated_identity_key), items(vp.next_seen_nonces).length],
      ),
      [clientPubHex, 1],
    ],
    [
      'brc138-bend-signed-valid',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([]))(proofData)(false)(list([]))(bendSignedSig),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      clientPubHex,
    ],
    [
      'brc138-payload-bound-valid',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([]))(proofData)(true)(list(reqPayload))(list(nodePayloadSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      clientPubHex,
    ],
    [
      'brc138-payload-tampered-rejected',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([]))(proofData)(true)(list(tamperedPayload))(list(nodePayloadSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc138-payload-presence-mismatch-rejected',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([]))(proofData)(false)(list([]))(list(nodePayloadSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc138-wrong-action-rejected',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8('delete account'))(nowU64)(windowU64)(skewU64)(list([]))(proofData)(false)(list([]))(list(nodeBodylessSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      'BadAction',
    ],
    [
      'brc138-expired-rejected',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(u64(1700000120000))(windowU64)(skewU64)(list([]))(proofData)(false)(list([]))(list(nodeBodylessSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      'NotFresh',
    ],
    [
      'brc138-wrong-verifier-rejected',
      unwrap(
        bend.verify_brc138_proof(list(wrongVerifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([]))(proofData)(false)(list([]))(list(nodeBodylessSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc138-bad-sig-before-replay',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([list(nonceBytes)]))(proofData)(false)(list([]))(list(badBodylessSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      'BadSignature',
    ],
    [
      'brc138-valid-sig-replayed-rejected',
      unwrap(
        bend.verify_brc138_proof(list(verifierPriv))(proto)(utf8(actionStr))(nowU64)(windowU64)(skewU64)(list([list(nonceBytes)]))(proofData)(false)(list([]))(list(nodeBodylessSig)),
        vp => bytesHex(vp.authenticated_identity_key),
      ),
      'Replay',
    ],

    // 3. BRC-103 initialResponse signature, on-curve & ports (5 cases)
    [
      'brc103-initresp-sig-valid',
      unwrap(bend.verify_initial_response_signature(list(clientPriv))(list(verifierPub))(list(localNonce))(list(peerNonce))(list(brc103Sig)), () => 'ok'),
      'ok',
    ],
    [
      'brc103-initresp-sig-tampered-rejected',
      unwrap(bend.verify_initial_response_signature(list(clientPriv))(list(verifierPub))(list(localNonce))(list(peerNonce))(list(badBrc103Sig)), () => 'ok'),
      'BadSignature',
    ],
    [
      'brc103-initresp-off-curve-rejected',
      unwrap(bend.verify_initial_response_signature(list(clientPriv))(list(offCurvePub))(list(localNonce))(list(peerNonce))(list(brc103Sig)), () => 'ok'),
      'BadIdentityKey',
    ],
    [
      'auth-identity-off-curve-rejected',
      unwrap(bend.verify_identity_key_on_curve(list(offCurvePub)), bytesHex),
      'BadIdentityKey',
    ],
    [
      'auth-ports-availability',
      [
        bend.proof_signing_availability().$,
        bend.proof_signature_verification_availability().$,
        bend.pairwise_derivation_availability().$,
        bend.single_use_store_availability().$,
      ],
      ['Unavailable', 'Available', 'Available', 'Unavailable'],
    ],
  ]
}
