import { createECDH, createHash, createHmac } from 'node:crypto'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'
import { signFixturePacket } from '../live-services/authenticated_eviction_request.mjs'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'

const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const hash = bytes => createHash('sha256').update(bytes).digest()
const hex = bytes => bytes.toString('hex')
const key = scalar => Buffer.from(scalar.toString(16).padStart(64, '0'), 'hex')

function point(scalar) {
  const ecdh = createECDH('secp256k1')
  ecdh.setPrivateKey(key(scalar))
  return ecdh.getPublicKey(null, 'compressed')
}

function payoutScript(host, payer, prefix, suffix) {
  const shared = point(host * payer % order)
  const hmac = createHmac('sha256', shared).update('2-3241645161d8-' + prefix + ' ' + suffix).digest()
  const child = point((host + BigInt('0x' + hex(hmac))) % order)
  const pkh = createHash('ripemd160').update(hash(child)).digest()
  return Buffer.concat([Buffer.of(0x76, 0xa9, 20), pkh, Buffer.of(0x88, 0xac)])
}

function txOutput(amount, script) {
  const sats = Buffer.alloc(8)
  sats.writeBigUInt64LE(BigInt(amount))
  return Buffer.concat([sats, Buffer.of(script.length), script])
}

export function collectionCases(bend, api) {
  const { list, items, u64 } = api
  const host = point(13n)
  const payer = point(7n)
  const other = point(23n)
  const qid = hash(Buffer.from('synthetic BRC-178 query'))
  const prefix = qid.toString('base64')
  const suffix = Buffer.of(0, 2).toString('base64')
  const script = payoutScript(13n, 7n, prefix, suffix)
  const change = txOutput(500, Buffer.of(0x51))
  const receives = sats => txOutput(sats, script)
  const payment = paymentFixture([change, receives(300)])
  const duplicate = paymentFixture([receives(300), receives(301)])
  const otherRank = paymentFixture([txOutput(300, payoutScript(13n, 7n, prefix, 'AAE='))])
  const underpaid = paymentFixture([receives(298)])
  const winning = hash(Buffer.from('synthetic winning payload'))
  const beam = (tx, anchor = tx.anchor) => chainView(tx.header, anchor, 100, api)
  const fxhex = value => hex(Buffer.from(items(value)))
  const errorPath = result => {
    const errors = []
    for (let error = result.error; error; error = error.error) errors.push(error.$)
    return errors.join('/')
  }
  function collect({ candidate = payment, bundle = candidate.v2, now = 101, caller = payer, expectedHost = host,
    sentQuery = qid, sentHash = winning, rankList = [other, host], pre = prefix, suf = suffix,
    floor = 300, anchor = candidate.anchor, scalar = 13n } = {}) {
    const context = { $: 'MarketCollectContext', query_id: list(qid), content_hash: list(winning),
      payer: list(caller), host: list(expectedHost), expires_at: u64(130), minimum_satoshis: u64(floor) }
    const request = { $: 'CollectRequest', packet_type: 'collect', query_id: list(sentQuery),
      content_hash: list(sentHash), ranking: list(rankList.map(list)), grant: { $: 'None' },
      payment: { $: 'PaymentObject', derivation_prefix: pre, derivation_suffix: suf, transaction: list(bundle) } }
    const result = bend.verify_market_collect(context, u64(now), request, list(key(scalar)), beam(candidate, anchor), packagePolicy(u64))
    if (result.$ === 'Fail') return errorPath(result)
    const row = result.value
    return [fxhex(row.txid), row.output_index, row.rank, row.satoshis.lo]
  }

  const wireId = Buffer.from(payment.id).reverse()
  const entry = (index, context = Buffer.alloc(0), id = wireId) => Buffer.concat([id, Buffer.of(index, context.length), context])
  const encoded = entries => Buffer.concat([Buffer.of(entries.length), ...entries])
  const payload = encoded([entry(0), entry(1, Buffer.of(3))])
  function lookup({ body = payload, supplement = payment.v2, anchor = payment.anchor,
    replaceAfterSigning, max_outputs = 8, max_context_bytes = 8 } = {}) {
    const commitment = hash(body)
    const signed = Buffer.from(['BRC-178 payload', hex(qid), hex(host), hex(commitment), String(body.length)].join('\n'))
    const signature = signFixturePacket(signed, 13n)
    const claim = { $: 'MarketSessionClaim', query_id: list(qid), peer: list(host), expires_at: u64(130) }
    const delivered = { $: 'Delivery', packet_type: 'payload', query_id: list(qid), host: list(host),
      content_hash: list(commitment), payload_size: u64(body.length), payload: list(replaceAfterSigning ?? body), signature: list(signature) }
    const result = bend.verify_market_lookup_delivery(claim, u64(101), list(commitment), u64(body.length),
      delivered, list([]), list(supplement), { $: 'CompactLookupLimits', max_outputs, max_context_bytes },
      beam(payment, anchor), packagePolicy(u64))
    if (result.$ === 'Fail') return errorPath(result)
    return items(result.value).map(row => [fxhex(row.txid), row.output_index, row.context.$ === 'None' ? null : fxhex(row.context.value)])
  }
  const paid = [hex(payment.id), 1, 2, 300]
  const resolved = [[hex(payment.id), 0, null], [hex(payment.id), 1, '03']]
  return [
    ['collect-ranked-output', collect(), paid],
    ['collect-alternate-atomic-proof', collect({ bundle: payment.v1 }), paid],
    ['collect-above-frozen-minimum', collect({ floor: 299 }), paid],
    ['collect-nonbyte-payment', collect({ bundle: [256, ...payment.v2.subarray(1)] }), 'MarketCollectShape/BadRequestBytes'],
    ['collect-expired', collect({ now: 130 }), 'MarketCollectExpired'],
    ['collect-different-query', collect({ sentQuery: Buffer.alloc(32) }), 'MarketCollectCommitment'],
    ['collect-different-winning-hash', collect({ sentHash: Buffer.alloc(32) }), 'MarketCollectCommitment'],
    ['collect-wrong-authenticated-payer', collect({ caller: other }), 'MarketCollectMissingOutput'],
    ['collect-wrong-host-key', collect({ scalar: 23n }), 'MarketCollectHostKey'],
    ['collect-noncanonical-prefix', collect({ pre: prefix.replace(/=+$/, '') }), 'MarketCollectDerivation'],
    ['collect-incorrect-rank-suffix', collect({ suf: 'AAE=' }), 'MarketCollectDerivation'],
    ['collect-host-not-ranked', collect({ rankList: [other] }), 'MarketCollectRanking'],
    ['collect-duplicate-host-ranking', collect({ rankList: [host, host] }), 'MarketCollectRanking'],
    ['collect-paid-another-rank', collect({ candidate: otherRank }), 'MarketCollectMissingOutput'],
    ['collect-duplicate-mixed-output-values', collect({ candidate: duplicate }), 'MarketCollectDuplicateOutput'],
    ['collect-below-frozen-minimum', collect({ candidate: underpaid }), 'MarketCollectInsufficient'],
    ['collect-unanchored', collect({ anchor: null }), 'MarketCollectProof/UntrustedAnchor'],
    ['market-lookup-signed-and-spv-verified', lookup(), resolved],
    ['market-lookup-alternate-supplement', lookup({ supplement: payment.v1 }), resolved],
    ['market-lookup-unanchored', lookup({ anchor: null }), 'MarketLookupEvidence/LookupPackageFailed/UntrustedAnchor'],
    ['market-lookup-unresolved-outpoint', lookup({ body: encoded([entry(0, Buffer.alloc(0), Buffer.alloc(32, 255))]) }), 'MarketLookupEvidence/MissingLookupTransaction'],
    ['market-lookup-output-index', lookup({ body: encoded([entry(2)]) }), 'MarketLookupEvidence/MissingLookupOutput'],
    ['market-lookup-unsorted', lookup({ body: encoded([entry(1), entry(0)]) }), 'MarketLookupNoncanonical'],
    ['market-lookup-distinct-contexts', lookup({ body: encoded([entry(0, Buffer.of(1)), entry(0, Buffer.of(2))]) }),
      [[hex(payment.id), 0, '01'], [hex(payment.id), 0, '02']]],
    ['market-lookup-unsorted-contexts', lookup({ body: encoded([entry(0, Buffer.of(2)), entry(0, Buffer.of(1))]) }), 'MarketLookupNoncanonical'],
    ['market-lookup-duplicate', lookup({ body: encoded([entry(0), entry(0)]) }), 'MarketLookupNoncanonical'],
    ['market-lookup-payload-changed', lookup({ replaceAfterSigning: Buffer.alloc(payload.length) }), 'MarketLookupSignature/InvalidMarketPayload'],
    ['market-lookup-payload-crosses-supplement', lookup({ body: payload.subarray(0, -1) }), 'MarketLookupSupplementMismatch'],
    ['market-lookup-truncated-supplement', lookup({ supplement: payment.v2.subarray(0, -1) }), 'MarketLookupEvidence/LookupPackageFailed/AtomicFailure/Inner/Truncated'],
    ['market-lookup-output-limit', lookup({ max_outputs: 1 }), 'MarketLookupEvidence/LookupCompactLimit'],
  ]
}
