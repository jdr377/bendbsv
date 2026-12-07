import { createECDH, createHash, createHmac, createPrivateKey, createSign } from 'node:crypto'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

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

function signDerSecp256k1(priv32, msg) {
  const sec1 = Buffer.concat([
    Buffer.from('302e0201010420', 'hex'),
    priv32,
    Buffer.from('a00706052b8104000a', 'hex'),
  ])
  const keyObj = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' })
  return createSign('sha256').update(msg).sign(keyObj)
}

function brc77Sign(signerPriv, verifierPrivOrNull, keyId32, message) {
  const anyonePriv = Buffer.alloc(32); anyonePriv[31] = 1
  const vPriv = verifierPrivOrNull ?? anyonePriv
  const signerPub = pubCompressed(signerPriv)
  const verifierField = verifierPrivOrNull ? pubCompressed(verifierPrivOrNull) : Buffer.of(0)
  const shared = ecdhSharedPointCompressed(signerPriv, vPriv)
  const invoice = Buffer.from('2-message signing-' + keyId32.toString('base64'), 'utf8')
  const tweak = hmac256(shared, invoice)
  const childPriv = bigTo32(modN(BigInt('0x' + signerPriv.toString('hex')) + BigInt('0x' + tweak.toString('hex'))))
  const der = signDerSecp256k1(childPriv, message)
  return Buffer.concat([Buffer.of(0x42, 0x42, 0x33, 0x01), signerPub, verifierField, keyId32, der])
}

function output(satoshis, lockingScript) {
  const amount = Buffer.alloc(8)
  amount.writeBigUInt64LE(BigInt(satoshis))
  return Buffer.concat([amount, Buffer.of(lockingScript.length), lockingScript])
}

export function outputKnowledgeCases(bend, { list, items, u64 }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })

  // 1. BRC-192 §1 & §9 signed packets
  const signerPriv = Buffer.alloc(32, 0x27)
  const signerPub = pubCompressed(signerPriv)
  const otherPriv = Buffer.alloc(32, 0x28)
  const otherPub = pubCompressed(otherPriv)
  const keyId32 = Buffer.alloc(32, 0x91)
  const jcsBody = Buffer.from('{"kind":"receive","seq":1}', 'utf8')
  const preimage = Buffer.concat([Buffer.from('BRC-OUTPUT/1/knowledge-mutation', 'utf8'), Buffer.of(0), jcsBody])
  const pktDigest = sha256(preimage)
  const sigAnyone = brc77Sign(signerPriv, null, keyId32, preimage)
  const sigDesignated = brc77Sign(signerPriv, otherPriv, keyId32, preimage)
  const jcsTampered = Buffer.from('{"kind":"receive","seq":2}', 'utf8')

  // 2. BRC-192 §§2, 8, 10.1 Atomic BEEF output & spend evidence
  const targetScript = Buffer.concat([Buffer.of(0x76, 0xa9, 0x14), Buffer.alloc(20, 0x5c), Buffer.of(0x88, 0xac)])
  const wrongScript = Buffer.concat([Buffer.of(0x76, 0xa9, 0x14), Buffer.alloc(20, 0x5d), Buffer.of(0x88, 0xac)])
  const change = output(500, Buffer.of(0x51))
  const targetSats = 1200
  const tx = paymentFixture([change, output(targetSats, targetScript)])
  const variantV2 = sha256(tx.v2)
  const variantV1 = sha256(tx.v1)
  const genesisHash = Buffer.alloc(32, 0x11)
  const chain = { $: 'Chain', network: 'bsv', genesisHash: list(genesisHash) }

  function checkOutput({ txid = tx.id, vout = 1, beef = tx.v2, sats = targetSats, script = some(list(targetScript)), anchor = tx.anchor } = {}) {
    const ev = { $: 'Evidence', txid: list(txid), outputIndex: vout, beef: list(beef) }
    return unwrap(
      bend.verify_output_evidence(ev, u64(sats), script, chainView(tx.header, anchor, 100, { list, u64 }), packagePolicy(u64)),
      res => [bytesHex(res.variant_id), bytesHex(res.verified.outpoint.txid), res.verified.outpoint.vout, res.verified.satoshis.lo, bytesHex(res.verified.locking_script)]
    )
  }

  function checkSpend({ prevTxid = tx.parent, prevVout = 0, spendingTxid = tx.id, beef = tx.v2, anchor = tx.anchor } = {}) {
    const prev = { $: 'Outpoint', chain, txid: list(prevTxid), outputIndex: prevVout }
    return unwrap(
      bend.verify_spend_evidence(prev, list(spendingTxid), list(beef), chainView(tx.header, anchor, 100, { list, u64 }), packagePolicy(u64)),
      res => [bytesHex(res.variant_id), bytesHex(res.spending_txid), bytesHex(res.consumed_txid), res.consumed_vout]
    )
  }

  return [
    // Signed packets
    ['brc192-packet-digest', unwrap(bend.packet_digest('knowledge-mutation', list(jcsBody)), bytesHex), toHex(pktDigest)],
    ['brc192-packet-anyone-valid', unwrap(bend.verify_signed_packet('knowledge-mutation', list(jcsBody), list(sigAnyone), list(signerPub)), v => [bytesHex(v.digest), bytesHex(v.signer)]), [toHex(pktDigest), toHex(signerPub)]],
    ['brc192-packet-rejects-designated', unwrap(bend.verify_signed_packet('knowledge-mutation', list(jcsBody), list(sigDesignated), list(signerPub)), () => 'ok'), 'KvRequiresAnyoneVerifier'],
    ['brc192-packet-wrong-signer', unwrap(bend.verify_signed_packet('knowledge-mutation', list(jcsBody), list(sigAnyone), list(otherPub)), () => 'ok'), 'KvSignerRoleMismatch'],
    ['brc192-packet-offcurve-signer', unwrap(bend.verify_signed_packet('knowledge-mutation', list(jcsBody), list(sigAnyone), list(Buffer.concat([Buffer.of(2), Buffer.alloc(32, 255)]))), () => 'ok'), 'KvBadSignerKey'],
    ['brc192-packet-tampered-body', unwrap(bend.verify_signed_packet('knowledge-mutation', list(jcsTampered), list(sigAnyone), list(signerPub)), () => 'ok'), 'KvSignatureFailed/BadSignature'],
    ['brc192-packet-cross-type-domain', unwrap(bend.verify_signed_packet('assessment', list(jcsBody), list(sigAnyone), list(signerPub)), () => 'ok'), 'KvSignatureFailed/BadSignature'],
    ['brc192-packet-empty-type', unwrap(bend.verify_signed_packet('', list(jcsBody), list(sigAnyone), list(signerPub)), () => 'ok'), 'KvBadPacketType'],
    ['brc192-packet-nonbyte-body', unwrap(bend.verify_signed_packet('knowledge-mutation', list([256, ...jcsBody.subarray(1)]), list(sigAnyone), list(signerPub)), () => 'ok'), 'KvBadBytes'],

    // Variant IDs & txid-only unresolved
    ['brc192-variant-id-v2', unwrap(bend.evidence_variant_id(list(tx.v2)), bytesHex), toHex(variantV2)],
    ['brc192-variant-id-distinct-bytes', unwrap(bend.evidence_variant_id(list(tx.v1)), bytesHex), toHex(variantV1)],
    ['brc192-variant-id-empty-unresolved', unwrap(bend.evidence_variant_id(list([])), bytesHex), 'KvUnresolvedTxidOnly'],
    ['brc192-variant-id-nonbyte', unwrap(bend.evidence_variant_id(list([256])), bytesHex), 'KvBadBytes'],

    // Target-specific Atomic BEEF output evidence
    ['brc192-output-evidence-v2-valid', checkOutput(), [toHex(variantV2), toHex(tx.id), 1, targetSats, toHex(targetScript)]],
    ['brc192-output-evidence-v1-valid', checkOutput({ beef: tx.v1, script: none }), [toHex(variantV1), toHex(tx.id), 1, targetSats, toHex(targetScript)]],
    ['brc192-output-evidence-wrong-subject', checkOutput({ txid: tx.parent }), 'KvEvidenceFailed/OutpointEvidenceWrongSubject'],
    ['brc192-output-evidence-missing-vout', checkOutput({ vout: 2 }), 'KvEvidenceFailed/OutpointEvidenceMissingOutput'],
    ['brc192-output-evidence-wrong-sats', checkOutput({ sats: targetSats + 1 }), 'KvEvidenceFailed/OutpointEvidenceWrongSatoshis'],
    ['brc192-output-evidence-wrong-script', checkOutput({ script: some(list(wrongScript)) }), 'KvEvidenceFailed/OutpointEvidenceWrongScript'],
    ['brc192-output-evidence-txid-only-unresolved', checkOutput({ beef: [] }), 'KvUnresolvedTxidOnly'],
    ['brc192-output-evidence-untrusted-anchor', checkOutput({ anchor: null }), 'KvEvidenceFailed/OutpointEvidencePackage/UntrustedAnchor'],
    ['brc192-output-evidence-nonbyte-beef', checkOutput({ beef: [256, ...tx.v2.subarray(1)] }), 'KvBadBytes'],

    // Target-specific spend evidence (verifying actual transaction input consumption)
    ['brc192-spend-evidence-valid', checkSpend(), [toHex(variantV2), toHex(tx.id), toHex(tx.parent), 0]],
    ['brc192-spend-evidence-wrong-prev-vout', checkSpend({ prevVout: 1 }), 'KvSpendDoesNotConsumeOutpoint'],
    ['brc192-spend-evidence-wrong-prev-txid', checkSpend({ prevTxid: Buffer.alloc(32, 0x99) }), 'KvSpendDoesNotConsumeOutpoint'],
    ['brc192-spend-evidence-wrong-spending-txid', checkSpend({ spendingTxid: tx.parent }), 'KvSpendTxidMismatch'],
    ['brc192-spend-evidence-txid-only-unresolved', checkSpend({ beef: [] }), 'KvUnresolvedTxidOnly'],
    ['brc192-spend-evidence-untrusted-anchor', checkSpend({ anchor: null }), 'KvPackageFailed/UntrustedAnchor'],

    // Untrusted byte-domain guards & port status
    ['brc192-is32-valid', bend.is_32(list(Buffer.alloc(32, 0x11))), true],
    ['brc192-is32-rejects-nonbyte', bend.is_32(list([256, ...Buffer.alloc(31, 0x11)])), false],
    ['brc192-evidence32-rejects-nonbyte-beef', bend.evidence_32({ $: 'Evidence', txid: list(Buffer.alloc(32, 0x11)), outputIndex: 0, beef: list([256]) }), false],
    ['brc192-commit-bytes-rejects-nonbyte-body', bend.commit_record_bytes_ok(list(Buffer.alloc(32, 0x11)), list([1, 256])), false],
    ['brc192-verification-port-available', bend.verification_port_availability().$, 'Available'],
  ]
}
