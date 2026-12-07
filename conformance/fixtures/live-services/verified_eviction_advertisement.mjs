import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'
import { script, vectors } from '../overlay-adverts/verified_discovery.mjs'

const sha = bytes => createHash('sha256').update(bytes).digest()
const hash256 = bytes => sha(sha(bytes))

// Synthetic mined coinbase containing the independently signed PushDrop
// vectors. Encode BRC-74 and BEEF independently from Bend, and mine the
// header to the same easy target used by the SPV package oracle.
function fixture(outputs) {
  const raw = Buffer.concat([
    Buffer.from('0100000001', 'hex'), Buffer.alloc(32), Buffer.from('ffffffff020101ffffffff', 'hex'),
    Buffer.of(outputs.length), ...outputs.flatMap(lock => {
      if (lock.length >= 253) throw Error('fixture script needs extended CompactSize')
      return [Buffer.from('0100000000000000', 'hex'), Buffer.of(lock.length), lock]
    }), Buffer.alloc(4),
  ])
  const id = hash256(raw)
  const header = Buffer.alloc(80)
  header.writeUInt32LE(1, 0)
  id.copy(header, 36)
  header.writeUInt32LE(1700000000, 68)
  header.writeUInt32LE(0x207fffff, 72)
  const target = 0x7fffffn << 232n
  while (BigInt('0x' + hash256(header).reverse().toString('hex')) > target) {
    header.writeUInt32LE(header.readUInt32LE(76) + 1, 76)
  }
  const proof = Buffer.concat([Buffer.from('fde80301010002', 'hex'), id])
  const wrap = (version, body) => Buffer.concat([Buffer.of(version, 0, 190, 239, 1), proof, Buffer.of(1), body])
  const v1 = wrap(1, Buffer.concat([raw, Buffer.of(1, 0)]))
  const v2 = wrap(2, Buffer.concat([Buffer.of(1, 0), raw]))
  const atomic = bytes => Buffer.concat([Buffer.of(1, 1, 1, 1), id, bytes])
  return { txid: Buffer.from(id).reverse(), header, v1, v2, atomicV1: atomic(v1), atomicV2: atomic(v2) }
}

function advertisementDigest(service, chain, txid, index, lock) {
  // These closed objects are inserted in RFC 8785 key order. Node supplies
  // ECMAScript string/number encoding and the independent SHA-256 oracle.
  const canonical = JSON.stringify({
    lockingScript: lock.toString('base64'),
    outpoint: { chain, outputIndex: index, txid: txid.toString('hex') }, service,
  })
  return sha(Buffer.from('BRC-OUTPUT/1/root-advertisement\0' + canonical))
}

export function evictionAdvertisementCases(bend, { list, items, u64 }) {
  const { shipAnyone, slapAnyone, shipSelf } = vectors
  const ship = script(shipAnyone, 'sdk')
  const slap = script(slapAnyone, 'sdk')
  const self = script(shipSelf, 'brc48')
  const invalidSignature = script({ ...shipAnyone, signature: shipAnyone.signature.slice(0, -2) + '00' }, 'sdk')
  const proof = fixture([ship, slap, self, invalidSignature])
  const unknown = Buffer.alloc(32, 7)
  const genesis = Buffer.alloc(32, 3)
  const identity = Buffer.from(shipAnyone.identity, 'hex')
  const sdk = { $: 'SdkAnyone' }
  const owned = { $: 'Brc88OwnedSelf', identity_private: list(Buffer.from(vectors.secret, 'hex')) }
  const alternateRow = readFileSync(new URL('../spv-package/fixtures.jsonl', import.meta.url), 'utf8')
    .trim().split(/\r?\n/).map(line => JSON.parse(line)).find(row => row.id === 'spv-multi-hop-atomic-v2')
  const alternate = Buffer.from(alternateRow.bytes, 'hex')
  const previous = Buffer.from(alternate.subarray(-243, -211)).reverse()
  const observed = (row, lock) => [row.identity, row.url, row.name, lock.toString('hex')]
  const evidence = (txid, index, beef) => ({ $: 'AdvertisementEvidence', txid: list(txid), output_index: index, beef: list(beef) })

  function run({
    service = 'ls_ship', network = 'fixture-net', configured = network, targetGenesis = genesis,
    txid = proof.txid, index = 0, lock = ship, beef = proof.v2, advert = evidence(txid, index, beef),
    digest = advertisementDigest(service, { genesisHash: targetGenesis.toString('hex'), network }, txid, index, lock),
    requester = identity, withdrawal = null, mode = sdk, header = proof.header, anchor = hash256(header),
  } = {}) {
    const target = {
      $: 'EvictionTarget', service, advertisement: advert, advertisement_digest: list(digest),
      outpoint: { $: 'Outpoint', network, genesis_hash: list(targetGenesis), txid: list(txid), output_index: index },
      evidence: withdrawal ? { $: 'EvidenceOwnerWithdrawal', advertisement: withdrawal }
        : { $: 'EvidenceOperatorPolicy', policy: 'local', detail_digest: list(unknown) },
      restores: { $: 'None' },
    }
    const chain = { $: 'Chain', network: configured, genesis_hash: list(genesis) }
    const r = bend.verify_eviction_advertisement(chain, list(requester), target,
      chainView(header, anchor, 1000, { list, u64 }), packagePolicy(u64), mode, false)
    if (r.$ === 'Fail') {
      const names = []
      for (let e = r.error; e; e = e.error) names.push(e.$)
      return names.join('/')
    }
    const { token } = r.value.announcement
    return [Buffer.from(items(token.identity_key)).toString('hex'), token.host_base_url, token.topic ?? token.service,
      Buffer.from(items(r.value.output.script_pubkey)).toString('hex')]
  }

  return [
    ['eviction-advertisement-ship-v2', run(), observed(shipAnyone, ship)],
    ['eviction-advertisement-ship-v1', run({ beef: proof.v1 }), observed(shipAnyone, ship)],
    ['eviction-advertisement-ship-atomic-v1', run({ beef: proof.atomicV1 }), observed(shipAnyone, ship)],
    ['eviction-advertisement-ship-atomic-v2', run({ beef: proof.atomicV2 }), observed(shipAnyone, ship)],
    ['eviction-advertisement-slap', run({ service: 'ls_slap', index: 1, lock: slap }), observed(slapAnyone, slap)],
    ['eviction-advertisement-owned-self', run({ mode: owned, index: 2, lock: self }), observed(shipSelf, self)],
    ['eviction-advertisement-public-self', run({ mode: { $: 'Brc88Public' }, index: 2, lock: self }), 'EvictionAdvertisementInvalidScript/UnsupportedPublicSelfLink'],
    ['eviction-advertisement-string-escaping', run({ network: 'test-"-\\-\x00-\n-\t-\x1f-é-😀' }), observed(shipAnyone, ship)],
    ['eviction-advertisement-chain-max-bytes', run({ network: 'é'.repeat(512) }), observed(shipAnyone, ship)],
    ['eviction-advertisement-chain-oversize', run({ network: 'é'.repeat(513) }), 'InvalidEvictionAdvertisementTarget'],
    ['eviction-advertisement-bad-digest', run({ digest: unknown }), 'EvictionAdvertisementDigestMismatch'],
    ['eviction-advertisement-digest-other-output', run({ lock: slap }), 'EvictionAdvertisementDigestMismatch'],
    ['eviction-advertisement-digest-right-bytes-wrong-service', run({ service: 'ls_slap' }), 'EvictionAdvertisementInvalidScript/InvalidDiscoveryFields'],
    ['eviction-advertisement-forged-field-signature', run({ index: 3, lock: invalidSignature }), 'EvictionAdvertisementInvalidScript/DiscoverySignatureInvalid'],
    ['eviction-advertisement-wrong-network', run({ configured: 'other-chain' }), 'EvictionAdvertisementChainMismatch'],
    ['eviction-advertisement-wrong-genesis', run({ targetGenesis: unknown }), 'EvictionAdvertisementChainMismatch'],
    ['eviction-advertisement-wrong-evidence-txid', run({ advert: evidence(unknown, 0, proof.v2) }), 'EvictionAdvertisementSelectionMismatch'],
    ['eviction-advertisement-wrong-evidence-index', run({ advert: evidence(proof.txid, 1, proof.v2) }), 'EvictionAdvertisementSelectionMismatch'],
    ['eviction-advertisement-empty-proof', run({ beef: [] }), 'EvictionAdvertisementSelectionMismatch'],
    ['eviction-advertisement-nonbyte-proof', run({ beef: [256, ...proof.v2] }), 'EvictionAdvertisementSelectionMismatch'],
    ['eviction-advertisement-missing-output', run({ index: 4294967295 }), 'EvictionAdvertisementOutputMissing'],
    ['eviction-advertisement-missing-tx', run({ txid: unknown }), 'EvictionAdvertisementTransactionMissing'],
    ['eviction-advertisement-missing-anchor', run({ anchor: null }), 'EvictionAdvertisementPackageFailed/LookupPackageFailed/UntrustedAnchor'],
    ['eviction-advertisement-atomic-wrong-subject', run({ beef: alternate, txid: previous, header: Buffer.from(alternateRow.view.headers_hex[0], 'hex') }), 'EvictionAdvertisementAtomicSubjectMismatch'],
    ['eviction-advertisement-owner-alternate-proof', run({ withdrawal: evidence(proof.txid, 0, proof.atomicV1) }), observed(shipAnyone, ship)],
    ['eviction-advertisement-owner-wrong-requester', run({ withdrawal: evidence(proof.txid, 0, proof.v1), requester: Buffer.from(slapAnyone.child, 'hex') }), 'EvictionAdvertisementOwnerMismatch'],
    ['eviction-advertisement-owner-different-output', run({ withdrawal: evidence(proof.txid, 1, proof.v2) }), 'EvictionAdvertisementSelectionMismatch'],
    ['eviction-advertisement-owner-malformed-proof', run({ withdrawal: evidence(proof.txid, 0, [...proof.v2, 0]) }), 'EvictionAdvertisementPackageFailed/LookupPackageFailed/WireFailure/Trailing'],
  ]
}
