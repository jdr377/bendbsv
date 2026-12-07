import { createECDH, createHmac } from 'node:crypto'

// BRC-84 Key Derivation Process. BigInt and OpenSSL form the independent oracle.
export function linkedDerivationCases(bend, { list, items }) {
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
  const be = v => Buffer.from(v.toString(16).padStart(64, '0'), 'hex')
  const sec = k => {
    const ecdh = createECDH('secp256k1')
    ecdh.setPrivateKey(be(k))
    return ecdh.getPublicKey(null, 'compressed')
  }
  const master = 7n, masterPub = sec(master), cp = sec(13n)
  const invoice = '2-example-café-42'
  const offset = createHmac('sha256', cp).update(invoice).digest('hex')
  const derived = (master + BigInt('0x' + offset)) % n
  const pub = { $: 'LinkedPub', master_pub: list(masterPub), counterparty: list(cp), invoice }
  const priv = { ...pub, $: 'LinkedPriv', master_priv: list(be(master)) }
  const asHex = result => result.$ === 'Done' ? Buffer.from(items(result.value)).toString('hex') : result.error.$
  const badPoint = Buffer.alloc(33, 255)
  badPoint[0] = 2
  return [
    ['brc84-linked-public', asHex(bend.derive_linked_public_key(pub)), sec(derived).toString('hex')],
    ['brc84-linked-private', asHex(bend.derive_linked_private_key(priv)), be(derived).toString('hex')],
    ['brc84-wrong-master', asHex(bend.derive_linked_private_key({ ...priv, master_pub: list(sec(8n)) })), 'WrongMasterKey'],
    ['brc84-counterparty-point', asHex(bend.derive_linked_public_key({ ...pub, counterparty: list(badPoint) })), 'BadLinkedRequest'],
    ['brc84-empty-invoice', asHex(bend.derive_linked_public_key({ ...pub, invoice: '' })), 'BadLinkedRequest'],
    ['brc84-nonbyte-master', asHex(bend.derive_linked_private_key({ ...priv, master_priv: list([...be(master).subarray(0, 31), 256]) })), 'BadLinkedRequest'],
  ]
}
