import { createECDH, createHash } from 'node:crypto'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

const hash = (name, bytes) => createHash(name).update(bytes).digest()
const hex = bytes => Buffer.from(bytes).toString('hex')

function p2pkh(publicKey) {
  return Buffer.concat([Buffer.of(118, 169, 20), hash('ripemd160', hash('sha256', publicKey)), Buffer.of(136, 172)])
}

function output(satoshis, lockingScript) {
  const amount = Buffer.alloc(8)
  amount.writeBigUInt64LE(BigInt(satoshis))
  return Buffer.concat([amount, Buffer.of(lockingScript.length), lockingScript])
}

export function voucherCases(bend, { list, items, u64 }) {
  // Pinned BRC-227 §2 framing plus an independent Node/OpenSSL oracle.
  const publisher = Buffer.alloc(32); publisher[31] = 13
  const collection = Buffer.from(Array.from({ length: 32 }, (_, i) => 0x80 + i))
  const order = Buffer.from('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141', 'hex')
  const scalar = (base, ref, index) => {
    const suffix = Buffer.alloc(4)
    suffix.writeUInt32LE(index)
    return hash('sha256', Buffer.concat([base, ref, suffix]))
  }
  const publicKey = secret => {
    const ecdh = createECDH('secp256k1')
    ecdh.setPrivateKey(secret)
    return ecdh.getPublicKey(null, 'compressed')
  }
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const toHex = bytes => hex(items(bytes))
  function derive(index = 0, base = publisher, ref = collection) {
    return unwrap(bend.derive_voucher_key(list(base), list(ref), index), toHex)
  }
  const independent = scalar(publisher, collection, 0)
  const pub = publicKey(independent)
  const script = p2pkh(pub)
  const other = publicKey(scalar(publisher, collection, 1))
  const lock = key => unwrap(bend.voucher_lock(list(key)), toHex)
  const bendKey = secret => unwrap(bend.voucher_public_key(list(secret)), toHex)
  const total = 1500
  const change = output(600, Buffer.of(81))
  const tx = paymentFixture([change, output(total, script)])
  function fund({ vector = tx, wire = vector.v2, point = vector.id, vout = 1, satoshis = total, key = pub,
    fee = u64(400), bond = u64(1000), royalties = u64(100), anchor = vector.anchor } = {}) {
    const claim = { $: 'Outpoint', txid: list(point), vout }
    const costs = { $: 'VoucherClaimCosts', network_fee: fee, bond, covenant_fees: royalties }
    return unwrap(bend.verify_voucher_funding(claim, u64(satoshis), list(key), costs,
      list(wire), chainView(vector.header, anchor, 100, { list, u64 }), packagePolicy(u64)),
    out => [toHex(out.outpoint.txid), out.outpoint.vout, out.satoshis.lo, out.satoshis.hi, toHex(out.locking_script)])
  }
  const max = { $: 'U64', lo: 0xffffffff, hi: 0xffffffff }
  const expected = [hex(tx.id), 1, total, 0, hex(script)]
  return [
    ['voucher-derive-zero', derive(), hex(independent)],
    ['voucher-derive-endian-index', derive(0x01020304), hex(scalar(publisher, collection, 0x01020304))],
    ['voucher-derive-max-index', derive(0xffffffff), hex(scalar(publisher, collection, 0xffffffff))],
    ['voucher-derive-next', derive(1), hex(scalar(publisher, collection, 1))],
    ['voucher-derive-different-collection', derive(0, publisher, Buffer.alloc(32, 1)), hex(scalar(publisher, Buffer.alloc(32, 1), 0))],
    ['voucher-short-key', derive(0, publisher.subarray(1)), 'InvalidVoucherPublisherScalar'],
    ['voucher-zero-key', derive(0, Buffer.alloc(32)), 'InvalidVoucherPublisherScalar'],
    ['voucher-order-key', derive(0, order), 'InvalidVoucherPublisherScalar'],
    ['voucher-nonbyte-publisher', derive(0, [256, ...publisher.subarray(1)]), 'InvalidVoucherPublisherScalar'],
    ['voucher-short-collection', derive(0, publisher, collection.subarray(1)), 'InvalidVoucherCollection'],
    ['voucher-nonbyte-collection', derive(0, publisher, [...collection.subarray(0, -1), 256]), 'InvalidVoucherCollection'],
    ['voucher-public-child', bendKey(independent), hex(pub)],
    ['voucher-public-rejects-zero', bendKey(Buffer.alloc(32)), 'InvalidVoucherDerivedScalar'],
    ['voucher-p2pkh', lock(pub), hex(script)],
    ['voucher-p2pkh-invalid-point', lock(Buffer.concat([Buffer.of(2), Buffer.alloc(32, 255)])), 'InvalidVoucherPublicKey'],
    ['voucher-funding-exact-cost', fund(), expected],
    ['voucher-funding-atomic-v1', fund({ wire: tx.v1 }), expected],
    ['voucher-funding-over-cost', fund({ fee: u64(399) }), expected],
    ['voucher-funding-under-cost', fund({ fee: u64(401) }), 'VoucherUnderfunded'],
    ['voucher-cost-overflow-first', fund({ fee: max, bond: u64(1) }), 'VoucherCostOverflow'],
    ['voucher-cost-overflow-second', fund({ fee: max, bond: u64(0), royalties: u64(1) }), 'VoucherCostOverflow'],
    ['voucher-funding-wrong-script', fund({ key: other }), 'VoucherEvidenceFailed/OutpointEvidenceWrongScript'],
    ['voucher-funding-wrong-amount', fund({ satoshis: 1501 }), 'VoucherEvidenceFailed/OutpointEvidenceWrongSatoshis'],
    ['voucher-funding-wrong-subject', fund({ point: tx.parent }), 'VoucherEvidenceFailed/OutpointEvidenceWrongSubject'],
    ['voucher-funding-missing-index', fund({ vout: 2 }), 'VoucherEvidenceFailed/OutpointEvidenceMissingOutput'],
    ['voucher-funding-untrusted-anchor', fund({ anchor: null }), 'VoucherEvidenceFailed/OutpointEvidencePackage/UntrustedAnchor'],
    ['voucher-funding-nonbytes', fund({ wire: [256, ...tx.v2.subarray(1)] }), 'VoucherEvidenceFailed/OutpointEvidenceBadBytes'],
    ['voucher-index-record-zero', bend.voucher_index_ok(u64(0)), true],
    ['voucher-index-record-max', bend.voucher_index_ok(u64(0xffffffff)), true],
    ['voucher-index-record-overflow', bend.voucher_index_ok(u64(0x100000000)), false],
  ]
}
