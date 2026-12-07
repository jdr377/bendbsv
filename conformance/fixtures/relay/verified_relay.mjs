import { createECDH, createHash, createHmac, createPrivateKey, createSign } from 'node:crypto'

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const sha256 = b => createHash('sha256').update(b).digest()
const sha256d = b => sha256(sha256(b))
const hmac256 = (k, d) => createHmac('sha256', k).update(d).digest()
const modN = x => ((x % N) + N) % N
const bigTo32 = x => Buffer.from(x.toString(16).padStart(64, '0'), 'hex')

function pubCompressed(priv) {
  const e = createECDH('secp256k1')
  e.setPrivateKey(priv)
  return e.getPublicKey(null, 'compressed')
}

function ecdhSharedCompressed(privA, privB) {
  const prod = modN(BigInt('0x' + privA.toString('hex')) * BigInt('0x' + privB.toString('hex')))
  return pubCompressed(bigTo32(prod))
}

function brc42ChildPriv(privA, privB, invoiceStr) {
  const shared = ecdhSharedCompressed(privA, privB)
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

function buildRawTx(locktime = 9) {
  const b = Buffer.alloc(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 4, 0)
  let o = 0
  b.writeUInt32LE(1, o); o += 4
  b[o++] = 1
  b.fill(0x44, o, o + 32); o += 32
  b.writeUInt32LE(0, o); o += 4
  b[o++] = 0
  b.writeUInt32LE(0xffffffff, o); o += 4
  b[o++] = 1
  b.writeBigUInt64LE(2500n, o); o += 8
  b[o++] = 0
  b.writeUInt32LE(locktime, o); o += 4
  return b
}

function buildBeefV2(rawTx) {
  return Buffer.concat([Buffer.from([0x02, 0x00, 0xbe, 0xef, 0x00, 0x01, 0x00]), rawTx])
}

export function relayCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const anyonePriv = Buffer.from('0000000000000000000000000000000000000000000000000000000000000001', 'hex')
  const opPriv = sha256(Buffer.from('brc34-operator-key-v1'))
  const recPriv = sha256(Buffer.from('brc34-recipient-key-v1'))
  const otherPriv = sha256(Buffer.from('brc34-other-key-v1'))
  const opPub = pubCompressed(opPriv)
  const recPub = pubCompressed(recPriv)
  const otherPub = pubCompressed(otherPriv)
  const opHex = opPub.toString('hex')
  const recHex = recPub.toString('hex')
  const otherHex = otherPub.toString('hex')
  const offCurvePub = Buffer.from('02' + '00'.repeat(31) + '05', 'hex')

  // BRC-34 Recipient signature: BRC-43 invoice "1-PHIP authorization-1" (level 1, protocol "PHIP authorization", keyID "1", counterparty anyone)
  const domain = 'peerserv.example.com'
  const msgAll = Buffer.from(`${opHex} ${domain} ALL`, 'utf8')
  const msgRegex = Buffer.from(`${opHex} ${domain} ^payments/.*$`, 'utf8')
  const recChildPriv = brc42ChildPriv(recPriv, anyonePriv, '1-phip authorization-1')
  const sigAll = signDerSecp256k1(recChildPriv, msgAll)
  const sigRegex = signDerSecp256k1(recChildPriv, msgRegex)

  // BRC-34 Token operator BRC-48 locking key: BRC-43 invoice "2-PHIP-1", counterparty anyone
  const opLockPriv = brc42ChildPriv(opPriv, anyonePriv, '2-phip-1')
  const opLockPub = pubCompressed(opLockPriv)
  const tokenFields = Buffer.from(`PHIP|${opHex}|${domain}|${recHex}|ALL`, 'utf8')
  const opTokenSig = signDerSecp256k1(opLockPriv, tokenFields)

  // BRC-34 /propagateMessage BRC-69 Method-2 point addition: child = originalSender + keyLinkage
  const senderPriv = sha256(Buffer.from('brc34-sender-v1'))
  const linkageScalar = sha256(Buffer.from('brc69-linkage-scalar-v1'))
  const senderPub = pubCompressed(senderPriv)
  const linkagePoint = pubCompressed(linkageScalar)
  const childPriv = bigTo32(modN(BigInt('0x' + senderPriv.toString('hex')) + BigInt('0x' + linkageScalar.toString('hex'))))
  const expectedChildPub = pubCompressed(childPriv)
  const signedPropagatedMsg = Buffer.from('{"recipient":"abc","messageBox":"inbox","body":"hi"}', 'utf8')
  const propSig = signDerSecp256k1(childPriv, signedPropagatedMsg)
  const badPropSig = signDerSecp256k1(otherPriv, signedPropagatedMsg)

  // BRC-232 MIME + contentHash + BEEF V2 subject txid (display order)
  const mimeBytes = Buffer.from(
    'Content-Type: application/vnd.metanet.transaction+cbor\r\n' +
    'Content-Transfer-Encoding: binary\r\n\r\n' +
    '\xa1\x67version\x01',
    'latin1',
  )
  const contentHash = sha256(mimeBytes)
  const rawTx = buildRawTx(33)
  const wireTxid = sha256d(rawTx)
  const displayTxid = Buffer.from(wireTxid).reverse()
  const beefV2 = buildBeefV2(rawTx)

  return [
    ['relay-idkey-bytes-valid', unwrap(bend.verify_identity_key_bytes(list(opPub)), xs => Buffer.from(items(xs)).toString('hex')), opHex],
    ['relay-idkey-offcurve-rejected', unwrap(bend.verify_identity_key_bytes(list(offCurvePub)), () => 'ok'), 'Invalid'],
    ['relay-idkey-nonbyte-rejected', unwrap(bend.verify_identity_key_bytes(list([256, ...opPub.subarray(1)])), () => 'ok'), 'Invalid'],
    ['relay-phip-rec-sig-all-valid', unwrap(bend.verify_phip_recipient_signature(opHex, domain, '', recHex, list(sigAll)), () => 'ok'), 'ok'],
    ['relay-phip-rec-sig-regex-valid', unwrap(bend.verify_phip_recipient_signature(opHex, domain, '^payments/.*$', recHex, list(sigRegex)), () => 'ok'), 'ok'],
    ['relay-phip-rec-sig-wrong-domain', unwrap(bend.verify_phip_recipient_signature(opHex, 'evil.example.com', '', recHex, list(sigAll)), () => 'ok'), 'Invalid'],
    ['relay-phip-rec-sig-wrong-recipient', unwrap(bend.verify_phip_recipient_signature(opHex, domain, '', otherHex, list(sigAll)), () => 'ok'), 'Invalid'],
    ['relay-phip-rec-sig-nonbyte', unwrap(bend.verify_phip_recipient_signature(opHex, domain, '', recHex, list([256, ...sigAll.subarray(1)])), () => 'ok'), 'Invalid'],
    ['relay-phip-token-full-valid', unwrap(bend.verify_phip_token_signatures(opHex, domain, '', recHex, list(sigAll), list(opLockPub), list(tokenFields), list(opTokenSig)), () => 'ok'), 'ok'],
    ['relay-phip-token-wrong-lockkey', unwrap(bend.verify_phip_token_signatures(opHex, domain, '', recHex, list(sigAll), list(otherPub), list(tokenFields), list(opTokenSig)), () => 'ok'), 'Invalid'],
    ['relay-phip-propagate-brc69-valid', unwrap(bend.verify_phip_propagated_message(list(senderPub), list(linkagePoint), list(signedPropagatedMsg), list(propSig)), xs => Buffer.from(items(xs)).toString('hex')), expectedChildPub.toString('hex')],
    ['relay-phip-propagate-bad-sig', unwrap(bend.verify_phip_propagated_message(list(senderPub), list(linkagePoint), list(signedPropagatedMsg), list(badPropSig)), () => 'ok'), 'Invalid'],
    ['relay-brc232-delivery-valid', unwrap(bend.verify_brc232_delivery_evidence(list(mimeBytes), list(contentHash), list(displayTxid), list(beefV2)), xs => Buffer.from(items(xs)).toString('hex')), wireTxid.toString('hex')],
    ['relay-brc232-bad-content-hash', unwrap(bend.verify_brc232_delivery_evidence(list(mimeBytes), list(Buffer.alloc(32, 0x11)), list(displayTxid), list(beefV2)), () => 'ok'), 'Invalid'],
    ['relay-brc232-wrong-txid', unwrap(bend.verify_brc232_delivery_evidence(list(mimeBytes), list(contentHash), list(Buffer.alloc(32, 0x22)), list(beefV2)), () => 'ok'), 'Invalid'],
  ]
}
