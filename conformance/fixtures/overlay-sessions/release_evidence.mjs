import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { signFixturePacket } from '../live-services/authenticated_eviction_request.mjs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

const sha = bytes => createHash('sha256').update(bytes).digest()
const hash256 = bytes => sha(sha(bytes))
const policyName = 'https://bsv.brc.dev/overlays/0196#processor-attestation-v1'
const fromHex = value => Buffer.from(value, 'hex')

function jcs(value) {
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + jcs(value[key])).join(',') + '}'
  }
  return JSON.stringify(value)
}

function signedAcceptance(body, { signer = 71n, verifier = 1n, domain = 'processor-acceptance' } = {}) {
  const preimage = Buffer.from('BRC-OUTPUT/1/' + domain + '\0' + jcs(body))
  const envelope = signFixturePacket(preimage, signer, verifier)
  return {
    identity: envelope.subarray(4, 37),
    wire: Buffer.from(jcs({ body, signature: envelope.toString('base64') })),
  }
}

function processorCases(bend, { list, items, u64 }) {
  const chain = { network: 'processor-fixture', genesisHash: '82'.repeat(32) }
  const body = { version: 1, chain, txid: '81'.repeat(32), policy: policyName, acceptedAt: '4567' }
  const signed = signedAcceptance(body)
  const wrongSigner = signedAcceptance(body, { signer: 79n })
  const otherChain = { ...chain, genesisHash: '84'.repeat(32) }
  const bendChain = c => ({ $: 'Chain', network: c.network, genesis_hash: list(fromHex(c.genesisHash)) })
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })
  const processor = (identity = signed.identity, name = policyName) => ({ $: 'PolicyProcessorAccepted', identity: list(identity), policy: name })
  function verify({ wire = signed.wire, identity = signed.identity, trusted = signed.identity, name = policyName,
    assertedChain = chain, expectedChain = chain, assertedTxid = fromHex(body.txid), time = 4567,
    selectedPolicy = processor(identity, name), block = none } = {}) {
    const trust = trusted === null ? none : some({ $: 'TrustedReleaseProcessor', identity: list(trusted), chain: bendChain(expectedChain) })
    return bend.verify_processor_release({ $: 'ReleaseEvidence', chain: bendChain(assertedChain), txid: list(assertedTxid),
      policy: selectedPolicy, accepted_at: u64(time), processor_evidence: wire === null ? none : some(list(wire)),
      block_evidence: block }, trust)
  }
  function tags(result) {
    const names = []
    for (let error = result.error; error; error = error.error) names.push(error.$)
    return names.length ? names.join('/') : result.value.$
  }
  const result = verify()
  const exact = result.$ === 'Done' ? [Buffer.from(items(result.value.identity)).toString('hex'),
    Buffer.from(items(result.value.txid)).toString('hex'), result.value.accepted_at.lo] : tags(result)
  const packet = JSON.parse(signed.wire.toString())
  const sig = Buffer.from(packet.signature, 'base64')
  sig[sig.length - 1] ^= 1
  return [
    ['processor-acceptance-exact', exact, [signed.identity.toString('hex'), body.txid, 4567]],
    ['processor-acceptance-untrusted', tags(verify({ trusted: null })), 'ProcessorAcceptanceUntrusted'],
    ['processor-acceptance-untrusted-pin', tags(verify({ trusted: wrongSigner.identity })), 'ProcessorAcceptanceUntrusted'],
    ['processor-acceptance-wrong-signer', tags(verify({ wire: wrongSigner.wire })), 'ProcessorAcceptanceSignature/CapabilitySignerMismatch'],
    ['processor-acceptance-designated-signer', tags(verify({ wire: signedAcceptance(body, { verifier: 73n }).wire })), 'ProcessorAcceptanceSignature/CapabilityVerifierNotAnyone'],
    ['processor-acceptance-wrong-domain', tags(verify({ wire: signedAcceptance(body, { domain: 'potatoes' }).wire })), 'ProcessorAcceptanceSignature/CapabilitySignatureFailed/BadSignature'],
    ['processor-acceptance-tampered-signature', tags(verify({ wire: Buffer.from(jcs({ ...packet, signature: sig.toString('base64') })) })), 'ProcessorAcceptanceSignature/CapabilitySignatureFailed/BadSignature'],
    ['processor-acceptance-wrong-policy', tags(verify({ name: policyName + '-future' })), 'ProcessorAcceptanceUnsupportedPolicy'],
    ['processor-acceptance-wrong-signed-policy', tags(verify({ wire: signedAcceptance({ ...body, policy: policyName + '-future' }).wire })), 'ProcessorAcceptanceMalformed'],
    ['processor-acceptance-wrong-wire-version', tags(verify({ wire: signedAcceptance({ ...body, version: 2 }).wire })), 'ProcessorAcceptanceMalformed'],
    ['processor-acceptance-wrong-mode', tags(verify({ selectedPolicy: { $: 'PolicyLocalAdmission' } })), 'ProcessorAcceptanceWrongMode'],
    ['processor-acceptance-no-packet', tags(verify({ wire: null })), 'ProcessorAcceptanceBadEvidence'],
    ['processor-acceptance-noncanonical-envelope', tags(verify({ wire: Buffer.concat([signed.wire, Buffer.of(10)]) })), 'ProcessorAcceptanceNoncanonical'],
    ['processor-acceptance-invalid-padding', tags(verify({ wire: Buffer.from(jcs({ ...packet, signature: packet.signature + '=' })) })), 'ProcessorAcceptanceMalformed'],
    ['processor-acceptance-signed-extra-member', tags(verify({ wire: signedAcceptance({ ...body, additional: 'signed' }).wire })), 'ProcessorAcceptanceMalformed'],
    ['processor-acceptance-other-selected-chain', tags(verify({ expectedChain: otherChain })), 'ProcessorAcceptanceBadEvidence'],
    ['processor-acceptance-other-signed-chain', tags(verify({ wire: signedAcceptance({ ...body, chain: otherChain }).wire })), 'ProcessorAcceptanceBindingMismatch'],
    ['processor-acceptance-other-signed-txid', tags(verify({ wire: signedAcceptance({ ...body, txid: '83'.repeat(32) }).wire })), 'ProcessorAcceptanceBindingMismatch'],
    ['processor-acceptance-other-evidence-time', tags(verify({ time: 4568 })), 'ProcessorAcceptanceBindingMismatch'],
    ['processor-acceptance-byte-budget', tags(verify({ wire: Buffer.alloc(8193, 32) })), 'ProcessorAcceptanceLimit'],
    ['processor-acceptance-nonbyte-txid', tags(verify({ assertedTxid: [256, ...fromHex(body.txid).subarray(1)] })), 'ProcessorAcceptanceBadEvidence'],
  ]
}

export function mineHeader(previous, root, timestamp) {
  const header = Buffer.alloc(80)
  header.writeUInt32LE(1, 0)
  previous.copy(header, 4)
  root.copy(header, 36)
  header.writeUInt32LE(timestamp, 68)
  header.writeUInt32LE(0x207fffff, 72)
  const target = 0x7fffffn << 232n
  for (let nonce = 0; nonce < 10000; nonce++) {
    header.writeUInt32LE(nonce, 76)
    const hash = hash256(header)
    if (BigInt('0x' + Buffer.from(hash).reverse().toString('hex')) <= target) return header
  }
  throw Error('unable to mine the bounded test header')
}

function minedCases(bend, { list, items, u64 }) {
  const source = readFileSync(new URL('../wire/fixtures.jsonl', import.meta.url), 'utf8')
  const genesis = source.trim().split(/\r?\n/).map(row => JSON.parse(row)).find(row => row.id === 'tsc-root-genesis-full-tx-singleton')
  const tsc = fromHex(genesis.args[0])
  const genesisTx = tsc.subarray(3, 3 + tsc[2])
  const genesisHeader = tsc.subarray(3 + genesisTx.length, -1)
  const genesisHash = hash256(genesisHeader)
  const genesisId = hash256(genesisTx)
  if (!genesisId.equals(fromHex(genesis.expected.value)) || !genesisHeader.subarray(36, 68).equals(genesisId)) {
    throw Error('published Bitcoin genesis fixture did not match its txid')
  }
  // The two branches share an actual anchored header. The children use a
  // low-work test target and independently encoded BRC-74 Merkle proofs.
  const heightOneTx = Buffer.from(genesisTx)
  heightOneTx.writeUInt32LE(1, heightOneTx.length - 4)
  const txid = hash256(heightOneTx)
  const startTime = genesisHeader.readUInt32LE(68)
  const block = mineHeader(genesisHash, txid, startTime + 1)
  const blockHash = hash256(block)
  const tip = mineHeader(blockHash, Buffer.alloc(32, 7), startTime + 2)
  const tipHash = hash256(tip)
  const competingBlock = mineHeader(genesisHash, Buffer.alloc(32, 8), startTime + 3)
  const competingTip = mineHeader(hash256(competingBlock), Buffer.alloc(32, 9), startTime + 4)
  const longerTip = mineHeader(hash256(competingTip), Buffer.alloc(32, 10), startTime + 5)
  const originalBranch = [genesisHeader, block, tip]
  const winningFork = [genesisHeader, competingBlock, competingTip, longerTip]
  const forkTipHash = hash256(longerTip)
  const brokenView = [genesisHeader, block, competingTip]

  function beefV2(tx, height) {
    return Buffer.concat([Buffer.of(2, 0, 190, 239, 1, height, 1, 1, 0, 2), hash256(tx),
      Buffer.of(1, 1, 0), tx])
  }
  // V1 puts the BUMP flag/index after the raw transaction.
  const v1 = Buffer.concat([Buffer.of(1, 0, 190, 239, 1, 1, 1, 1, 0, 2), txid,
    Buffer.of(1), heightOneTx, Buffer.of(1, 0)])
  const v2 = beefV2(heightOneTx, 1)
  const atomic = (id, bytes) => Buffer.concat([Buffer.of(1, 1, 1, 1), id, bytes])
  const chain = { $: 'Chain', network: 'mined-release-fixture', genesis_hash: list(genesisHash) }
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })
  const digest = Buffer.alloc(32, 5)

  function check({ bytes = v2, target = txid, includedHash = blockHash, height = 1, statedTipHash = tipHash, tipHeight = 2,
    confirmations = 2, headers = originalBranch, anchor = genesisHash, contextChain = chain,
    contextName = 'selected-a', contextDigest = digest, maxBytes = 4000, maxHeaders = 5, proc = none } = {}) {
    const view = chainView(headers[0], anchor, 0, { list, u64 })
    view.headers = list(headers.map(header => items(chainView(header, null, 0, { list, u64 }).headers)[0]))
    const context = { $: 'MinedReleaseContext', chain: contextChain, context_id: contextName,
      chain_policy_digest: list(contextDigest), view }
    const evidence = { $: 'ReleaseEvidence', chain, txid: list(target), policy: { $: 'PolicyMined', confirmations },
      accepted_at: u64(4567), processor_evidence: proc, block_evidence: some({ $: 'BlockEvidence',
        block_hash: list(includedHash), height: u64(height), tip_hash: list(statedTipHash), tip_height: u64(tipHeight),
        beef: list(bytes), context_id: 'selected-a', chain_policy_digest: list(digest) }) }
    return bend.verify_mined_release(evidence, context, { $: 'MinedReleaseLimits', max_beef_bytes: maxBytes, max_headers: maxHeaders }, packagePolicy(u64))
  }
  const good = check()
  const exact = good.$ === 'Done' ? [Buffer.from(items(good.value.txid)).toString('hex'),
    Buffer.from(items(good.value.block_hash)).toString('hex'), good.value.tip_height.lo, good.value.context_id] : good.error.$
  const result = r => r.$ === 'Done' ? r.value.$ : r.error.$
  return [
    ['mined-release-exact', exact, [txid.toString('hex'), blockHash.toString('hex'), 2, 'selected-a']],
    ['mined-release-v1', result(check({ bytes: v1 })), 'VerifiedMinedRelease'],
    ['mined-release-atomic-v2', result(check({ bytes: atomic(txid, v2) })), 'VerifiedMinedRelease'],
    ['mined-release-atomic-v1', result(check({ bytes: atomic(txid, v1) })), 'VerifiedMinedRelease'],
    ['mined-release-exact-byte-and-header-bounds', result(check({ maxBytes: v2.length, maxHeaders: 3 })), 'VerifiedMinedRelease'],
    ['mined-release-wrong-target', result(check({ target: genesisId })), 'MinedReleaseTargetNotProven'],
    ['mined-release-proof-at-other-height', result(check({ target: genesisId, bytes: beefV2(genesisTx, 0) })), 'MinedReleaseTargetNotProven'],
    ['mined-release-atomic-wrong-subject', result(check({ bytes: atomic(genesisId, v2) })), 'MinedReleaseTargetNotProven'],
    ['mined-release-corrupt-beef', result(check({ bytes: v2.subarray(0, -1) })), 'MinedReleasePackageFailed'],
    ['mined-release-no-anchor', result(check({ anchor: null })), 'MinedReleaseUntrustedAnchor'],
    ['mined-release-false-anchor', result(check({ anchor: blockHash })), 'MinedReleasePackageFailed'],
    ['mined-release-unlinked-tip', result(check({ headers: brokenView, statedTipHash: hash256(competingTip) })), 'MinedReleasePackageFailed'],
    ['mined-release-wrong-tip-height', result(check({ tipHeight: 3 })), 'MinedReleaseWrongTip'],
    ['mined-release-insufficient-depth', result(check({ confirmations: 3 })), 'MinedReleaseBadEvidence'],
    ['mined-release-conflicting-processor-evidence', result(check({ proc: some(list([1])) })), 'MinedReleaseBadEvidence'],
    ['mined-release-reorg-changed-context', result(check({ headers: winningFork, contextName: 'selected-b' })), 'MinedReleaseChangedContext'],
    ['mined-release-reorg-obsolete-tip', result(check({ headers: winningFork })), 'MinedReleaseWrongTip'],
    ['mined-release-reorg-old-block-at-new-tip', result(check({ headers: winningFork, statedTipHash: forkTipHash, tipHeight: 3 })), 'MinedReleaseWrongBlock'],
    ['mined-release-changed-policy-digest', result(check({ contextDigest: Buffer.alloc(32, 6) })), 'MinedReleaseChangedContext'],
    ['mined-release-changed-chain', result(check({ contextChain: { ...chain, network: 'other' } })), 'MinedReleaseChangedContext'],
    ['mined-release-byte-bound', result(check({ maxBytes: v2.length - 1 })), 'MinedReleaseLimit'],
    ['mined-release-header-bound', result(check({ maxHeaders: 2 })), 'MinedReleaseLimit'],
  ]
}

export function releaseEvidenceCases(bend, api) {
  return [...processorCases(bend, api), ...minedCases(bend, api)]
}

export function purchaseDeliveryCases(bend, api) {
  const { list, items, u64 } = api
  const repeated = byte => byte.repeat(32)
  const schema = 'https://example.test/fixtures/content-license-v1'
  const profile = 'https://bsv.brc.dev/tokens/0197#listing-purchase-v1'
  const contextId = 'historic-view-a'
  const chainPolicy = repeated('29')
  const seller = signFixturePacket(Buffer.from('fixture seller'), 61n).subarray(4, 37).toString('hex')
  const recipient = signFixturePacket(Buffer.from('fixture recipient'), 67n).subarray(4, 37).toString('hex')
  const chain = { network: 'purchase-fixture', genesisHash: repeated('aa') }
  const local = { kind: 'local-admission' }
  const base = { version: 1, acquisitionId: repeated('11'), requestDigest: repeated('22'), seller, recipient,
    topic: 'tm_purchase', txid: repeated('33'), purchaseCommitment: repeated('44'), assetId: repeated('55'),
    termsDigest: repeated('66'), releasePolicy: local, schema, secret: 'AQID', issuedAt: '1050', recoveryUntil: '87400' }
  const localEvidence = { chain, txid: base.txid, policy: local, acceptedAt: '1040' }
  const digest = (label, payload) => sha(Buffer.from('BRC-OUTPUT/1/' + label + '\0' + jcs(payload))).toString('hex')
  const target = (hash, key) => list(Buffer.from(hash, key || 'hex'))
  const bendPolicy = p => {
    switch (p.kind) {
      case 'local-admission': return { $: 'PolicyLocalAdmission' }
      case 'processor-accepted': return { $: 'PolicyProcessorAccepted', identity: target(p.identity), policy: p.policy }
      case 'mined': return { $: 'PolicyMined', confirmations: p.confirmations }
      default: throw Error('unknown fixture release policy')
    }
  }
  const typedChain = c => ({ $: 'Chain', network: c.network, genesis_hash: target(c.genesisHash) })
  function retained({ policy = local, expectedChain = chain, domain = profile, expectedSecret = schema, account = recipient,
    expectedTxid = base.txid, commitment = base.purchaseCommitment, max = 8192 } = {}) {
    return { $: 'PurchaseDeliveryContext', recipient: target(account), historical_txid: target(expectedTxid),
      candidate_commitment: target(commitment), secret_schema: expectedSecret, max_wire_bytes: max,
      terms: { $: 'PurchaseTerms', version: 1, acquisition_id: target(base.acquisitionId), request_digest: target(base.requestDigest),
        seller: target(seller), recipient: target(recipient), topic: base.topic, asset_id: target(base.assetId),
        listing: { $: 'Outpoint', network: expectedChain.network, genesis_hash: target(expectedChain.genesisHash),
          txid: target(repeated('77')), output_index: 0 },
        terms_digest: target(base.termsDigest), domain_profile: domain,
        domain_evidence: { $: 'DomainEvidence', schema: 'https://bsv.brc.dev/tokens/0197#lineage-package-v1', bytes: list([1]) },
        release_policy: bendPolicy(policy), purchase_until: u64(1000), recovery_until: u64(87400) },
    }
  }
  const localTrust = { $: 'PurchaseLocalRelease' }
  function message({ evidence = localEvidence, fields = {}, signer = 61n, verifier = 1n, domain = 'potatoes',
    result = {}, alias } = {}) {
    const body = { ...base, txid: evidence.txid, releasePolicy: evidence.policy, evidenceDigest: digest('release-evidence', evidence), ...fields }
    const preimage = Buffer.from('BRC-OUTPUT/1/' + domain + '\0' + jcs(body))
    const signature = signFixturePacket(preimage, signer, verifier).toString('base64')
    return { result: { version: 1, acquisitionId: base.acquisitionId, txid: body.txid, purchaseCommitment: base.purchaseCommitment,
      status: 'delivered', steak: { [base.topic]: { outputsToAdmit: [0, 10], coinsToRetain: [] } },
      potatoes: { body, signature }, recoveryUntil: base.recoveryUntil, ...result }, releaseEvidence: evidence,
      ...(alias === undefined ? {} : { currentAlias: alias }) }
  }
  function run({ packet = message(), wire = JSON.stringify(packet), saved = retained(), mode = localTrust } = {}) {
    return bend.authenticate_purchase_delivery(list(Buffer.from(wire)), saved, mode)
  }
  const localPacket = message()
  const expected = digest('potatoes', localPacket.result.potatoes.body)
  const initial = run({ packet: localPacket })
  function outcome(result) {
    if (result.$ === 'Done') return Buffer.from(items(result.value.packet_digest)).toString('hex')
    const names = []
    for (let e = result.error; e; e = e.error) names.push(e.$)
    return names.join('/')
  }

  const processor = signFixturePacket(Buffer.from('fixture processor'), 71n).subarray(4, 37).toString('hex')
  const processorPolicy = { kind: 'processor-accepted', identity: processor, policy: policyName }
  const attestation = signedAcceptance({ version: 1, chain, txid: base.txid, policy: policyName, acceptedAt: localEvidence.acceptedAt })
  const processorPacket = message({ evidence: { ...localEvidence, policy: processorPolicy, processorEvidence: attestation.wire.toString('base64') } })
  const processorSaved = retained({ policy: processorPolicy })
  const processorTrust = { $: 'PurchaseProcessorRelease', trusted: {
    $: 'TrustedReleaseProcessor', chain: typedChain(chain), identity: target(processor),
  } }
  const untrusted = { ...processorTrust, trusted: { ...processorTrust.trusted, identity: target(seller) } }

  const rows = readFileSync(new URL('../wire/fixtures.jsonl', import.meta.url), 'utf8')
  const published = rows.trim().split(/\r?\n/).map(line => JSON.parse(line)).find(row => row.id === 'tsc-root-genesis-full-tx-singleton')
  const tsc = fromHex(published.args[0])
  const raw = tsc.subarray(3, 3 + tsc[2])
  const header = tsc.subarray(3 + raw.length, -1)
  const block = hash256(header)
  const rawTxid = hash256(raw)
  const displayed = bytes => Buffer.from(bytes).reverse().toString('hex')
  if (header.length !== 80 || !rawTxid.equals(fromHex(published.expected.value))) throw Error('wrong mined purchase fixture')
  const minedChain = { ...chain, genesisHash: displayed(block) }
  const minedPolicy = { kind: 'mined', confirmations: 1 }
  const minedBeef = Buffer.concat([Buffer.of(2, 0, 190, 239, 1, 0, 1, 1, 0, 2), rawTxid, Buffer.of(1, 1, 0), raw])
  const minedPacket = message({ evidence: { chain: minedChain, txid: displayed(rawTxid), policy: minedPolicy, acceptedAt: localEvidence.acceptedAt,
    blockEvidence: { blockHash: displayed(block), height: '0', tipHash: displayed(block), tipHeight: '0',
      beef: minedBeef.toString('base64'), contextId, chainPolicyDigest: chainPolicy } } })
  const minedSaved = retained({ policy: minedPolicy, expectedChain: minedChain, expectedTxid: displayed(rawTxid) })
  const minedTrust = { $: 'PurchaseMinedRelease',
    context: { $: 'MinedReleaseContext', chain: typedChain(minedChain), context_id: contextId,
      chain_policy_digest: target(chainPolicy), view: chainView(header, block, 0, api) },
    limits: { $: 'MinedReleaseLimits', max_beef_bytes: 4000, max_headers: 2 }, policy: packagePolicy(u64) }

  const alias = { txid: repeated('bb'), beef: 'AQI=' }
  const aliasReply = run({ packet: message({ alias }) })
  const otherEvidence = { ...localEvidence, chain: { ...chain, genesisHash: repeated('cc') } }
  const corruptEvidence = { ...localPacket, releaseEvidence: { ...localEvidence, acceptedAt: '1041' } }
  const aliasSubstitution = { ...localPacket, result: { ...localPacket.result, txid: alias.txid }, currentAlias: alias }
  const afterExpiry = message({ fields: { issuedAt: '87500' } })
  const localWire = JSON.stringify(localPacket)
  const invalidRecipient = '02' + 'ff'.repeat(32)
  return [
    ['purchase-delivery-local-signed', outcome(initial), expected],
    ['purchase-delivery-local-plaintext-bytes', initial.$ === 'Done' && Buffer.from(items(initial.value.potatoes.secret)).toString('base64'), base.secret],
    ['purchase-delivery-historical-reissue', outcome(run({ packet: afterExpiry })), digest('potatoes', afterExpiry.result.potatoes.body)],
    ['purchase-delivery-processor-signed', outcome(run({ packet: processorPacket, saved: processorSaved, mode: processorTrust })), digest('potatoes', processorPacket.result.potatoes.body)],
    ['purchase-delivery-processor-untrusted', outcome(run({ packet: processorPacket, saved: processorSaved, mode: untrusted })), 'PurchaseDeliveryProcessor/ProcessorAcceptanceUntrusted'],
    ['purchase-delivery-processor-wrong-mode', outcome(run({ packet: processorPacket, saved: processorSaved })), 'PurchaseDeliveryWrongReleaseMode'],
    ['purchase-delivery-mined-display-ids', outcome(run({ packet: minedPacket, saved: minedSaved, mode: minedTrust })), digest('potatoes', minedPacket.result.potatoes.body)],
    ['purchase-delivery-mined-wrong-view', outcome(run({ packet: minedPacket, saved: minedSaved, mode: { ...minedTrust,
      context: { ...minedTrust.context, context_id: 'different-context' } } })), 'PurchaseDeliveryMined/MinedReleaseChangedContext'],
    ['purchase-delivery-alias-separate', outcome(aliasReply), expected],
    ['purchase-delivery-alias-retained', aliasReply.$ === 'Done' && Buffer.from(items(aliasReply.value.envelope.current_alias.value.txid)).toString('hex'), alias.txid],
    ['purchase-delivery-alias-cannot-replace-release', outcome(run({ packet: aliasSubstitution })), 'PurchaseDeliveryWrongBinding'],
    ['purchase-delivery-other-signer', outcome(run({ packet: message({ signer: 67n }) })), 'PurchaseDeliverySignature/CapabilitySignerMismatch'],
    ['purchase-delivery-designated-signer', outcome(run({ packet: message({ verifier: 67n }) })), 'PurchaseDeliverySignature/CapabilityVerifierNotAnyone'],
    ['purchase-delivery-other-domain', outcome(run({ packet: message({ domain: 'purchase-terms' }) })), 'PurchaseDeliverySignature/CapabilitySignatureFailed/BadSignature'],
    ['purchase-delivery-wrong-recipient', outcome(run({ saved: retained({ account: seller }) })), 'PurchaseDeliveryWrongBinding'],
    ['purchase-delivery-invalid-curve-recipient', outcome(run({ packet: message({ fields: { recipient: invalidRecipient } }) })), 'PurchaseDeliveryMalformed'],
    ['purchase-delivery-other-commitment', outcome(run({ saved: retained({ commitment: repeated('ee') }) })), 'PurchaseDeliveryWrongBinding'],
    ['purchase-delivery-other-request', outcome(run({ packet: message({ fields: { requestDigest: repeated('ee') } }) })), 'PurchaseDeliveryWrongBinding'],
    ['purchase-delivery-other-schema', outcome(run({ saved: retained({ expectedSecret: 'https://example.test/other' }) })), 'PurchaseDeliveryWrongBinding'],
    ['purchase-delivery-changed-recovery', outcome(run({ packet: message({ result: { recoveryUntil: '87401' } }) })), 'PurchaseDeliveryWrongBinding'],
    ['purchase-delivery-unsupported-domain', outcome(run({ saved: retained({ domain: 'https://example.test/other' }) })), 'PurchaseDeliveryUnsupportedDomain'],
    ['purchase-delivery-transplanted-evidence', outcome(run({ packet: corruptEvidence })), 'PurchaseDeliveryWrongEvidence'],
    ['purchase-delivery-other-chain-evidence', outcome(run({ packet: message({ evidence: otherEvidence }) })), 'PurchaseDeliveryWrongEvidence'],
    ['purchase-delivery-unknown-evidence-key', outcome(run({ packet: message({ evidence: { ...localEvidence, extra: 'ignored' } }) })), 'PurchaseDeliveryMalformed'],
    ['purchase-delivery-no-bound-steak', outcome(run({ packet: message({ result: { steak: { tm_other: { outputsToAdmit: [], coinsToRetain: [] } } } }) })), 'PurchaseDeliveryMalformed'],
    ['purchase-delivery-duplicate-signed-member', outcome(run({ wire: localWire.replace('"evidenceDigest"', '"version":1,"evidenceDigest"') })), 'PurchaseDeliveryMalformed'],
    ['purchase-delivery-wire-limit', outcome(run({ saved: retained({ max: Buffer.byteLength(localWire) - 1 }) })), 'PurchaseDeliveryLimit'],
  ]
}
