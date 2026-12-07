import { createECDH, createHmac } from 'node:crypto'

export function badPrivacyCases(bend, { list, items }) {
  // Pinned BRC-86 text and the independent Python RFC6979 fixture oracle.
  const sender = '025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc'
  const nonce = '5a71c0de'
  const keyId = 'deck café 1'
  const sig = '30440220145b3071699fdc83c4079ccacd8055fd8a91be4c6c5a9435192be6bddd39917802200b4c14c3edb8ee9a0cb8600652f07ddb294e79ccf7292c2dec0a9734e428ba4d'
  const rootSig = '3044022007037ec64855958a148a138a10184198bceef9e6f5f287ee6752d0162b2e01b8022044e1f3348521cd48845b8fc40f046ba6fbcc739b3619c4e8a91bc961c561dc59'
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
  const key = hex => list(Buffer.from(hex, 'hex'))
  const root = key(sender)
  const wire = (a = sender, b = nonce, c = sig, d = keyId) => `2-BAD Privacy-${a} ${b} ${c} ${d}`
  function derive(invoice) {
    const tweak = createHmac('sha256', Buffer.from(sender, 'hex')).update(invoice, 'utf8').digest('hex')
    const secret = (7n + BigInt('0x' + tweak)) % n
    const ecdh = createECDH('secp256k1')
    ecdh.setPrivateKey(Buffer.from(secret.toString(16).padStart(64, '0'), 'hex'))
    return ecdh.getPublicKey('hex', 'compressed')
  }
  function run(invoice = wire(), challenge = nonce, expectedChild = key(derive(invoice)), expectedSender = root) {
    const result = bend.verify_bad_privacy(invoice, expectedSender, challenge, expectedChild)
    if (result.$ === 'Fail') return result.error.$
    const payload = result.value
    return [payload.$, Buffer.from(items(payload.sender)).toString('hex'),
      Buffer.from(items(payload.child)).toString('hex'), payload.nonce, payload.key_id]
  }
  const alteredSig = sig.slice(0, -2) + (Number.parseInt(sig.slice(-2), 16) ^ 1).toString(16).padStart(2, '0')
  return [
    ['brc86-valid', run(), ['VerifiedBadPrivacy', sender, derive(wire()), nonce, keyId]],
    ['brc86-no-matching-challenge', run(wire(), '0000'), 'UnexpectedPrivacyNonce'],
    ['brc86-changed-nonce-and-challenge', run(wire(sender, 'abcd'), 'abcd'), 'InvalidPrivacySignature'],
    ['brc86-changed-key-id', run(wire(sender, nonce, sig, 'deck café 2')), 'InvalidPrivacySignature'],
    ['brc86-changed-signature', run(wire(sender, nonce, alteredSig)), 'InvalidPrivacySignature'],
    ['brc86-root-signature', run(wire(sender, nonce, rootSig)), 'InvalidPrivacySignature'],
    ['brc86-malformed-signature', run(wire(sender, nonce, '3001')), 'InvalidPrivacySignature'],
    ['brc86-wrong-sender', run(wire(), nonce, key(derive(wire())), key(derive(wire()))), 'UnexpectedPrivacySender'],
    ['brc86-wrong-child', run(wire(), nonce, root), 'UnexpectedPrivacyChild'],
    ['brc86-lowercased-child-invoice', run(wire(), nonce, key(derive(wire().replace('BAD Privacy', 'bad privacy')))), 'UnexpectedPrivacyChild'],
    ['brc86-bad-prefix', run(wire().replace('2-BAD', '1-BAD')), 'InvalidPrivacyInvoice'],
    ['brc86-nonbyte-child', run(wire(), nonce, list([256, ...Buffer.from(derive(wire()), 'hex').subarray(1)])), 'UnexpectedPrivacyChild'],
  ]
}
