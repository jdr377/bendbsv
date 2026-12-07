import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { signFixturePacket } from '../live-services/authenticated_eviction_request.mjs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

const vectors = JSON.parse(readFileSync(new URL('./brc194_document_vectors.json', import.meta.url), 'utf8'))
const { proposal, finalization, raw, headers, heads, policyMaximum } = vectors
const sha = bytes => createHash('sha256').update(bytes).digest()

function sortedJson(value) {
  if (Array.isArray(value)) return '[' + value.map(sortedJson).join(',') + ']'
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + sortedJson(value[key])).join(',') + '}'
  }
  return JSON.stringify(value)
}

const preimage = body => Buffer.from('BRC-OUTPUT/1/proposal\0' + sortedJson(body))
// The published author-document fixture uses test scalar 44.
const signProposal = body => ({ body, signature: signFixturePacket(preimage(body), 44n).toString('base64') })

export function authorDocumentCases(bend, { list, items, u64 }) {
  const author = proposal.body.author
  const recipient = proposal.body.recipients[1]
  const wrong = '12'.repeat(32)
  const key = value => list(Buffer.from(value, 'hex'))
  const data = value => list(Buffer.from(value, 'base64'))
  const opt = value => value == null ? { $: 'None' } : { $: 'Some', value }
  const type = name => ({ $: name })
  const time = value => {
    const n = BigInt(value)
    return { $: 'U64', lo: Number(n & 0xffffffffn), hi: Number(n >> 32n) }
  }
  const bytes = value => Buffer.from(items(value)).toString('hex')
  const chain = value => ({ $: 'Chain', network: value.network, genesis_hash: key(value.genesisHash) })
  const outpoint = a => ({ $: 'Outpoint', network: a.chain.network, genesis_hash: key(a.chain.genesisHash),
    txid: key(a.txid), output_index: a.outputIndex })
  const text = pkt => JSON.parse(Buffer.from(pkt.body.payload, 'base64').toString('utf8')).text
  const config = (body = proposal.body, fields = {}) => ({ $: 'AuthorDocumentPolicy', chain: chain(body.chain),
    service: body.service, max_text_bytes: policyMaximum, max_lifetime: u64(60), future_allowance: u64(1), authors: list([key(author)]), ...fields })

  const changed = (pkt, properties) => ({ ...pkt, body: { ...pkt.body, ...properties } })
  const error = r => {
    const tags = []
    for (let e = r.error; e; e = e.error) tags.push(e.$)
    return tags.join('/')
  }
  const outcome = r => r.$ === 'Done' ? r.value.$ : error(r)
  const approvedId = r => r.$ === 'Done' ? bytes(r.value.proposal_id) : error(r)
  const authenticate = (pkt, { caller = author, installed = config(pkt.body), rawWire = JSON.stringify(pkt), cap = 65536 } = {}) =>
    bend.authenticate_document_proposal(installed, key(caller), list(Buffer.from(rawWire)), cap)

  const narrow = config(proposal.body, { max_text_bytes: 2 })
  const narrowBody = { ...proposal.body, policy: { ...proposal.body.policy, digest: bytes(bend.author_document_policy_digest(2)) } }
  const utf8 = value => signProposal({ ...narrowBody, payload: Buffer.from(JSON.stringify({ text: value })).toString('base64') })
  const late = signProposal({ ...proposal.body, issuedAt: '18446744073709551614', expiresAt: '18446744073709551615' })
  const approved = authenticate(proposal)
  const extension = 'https://example.test/proposals/future-metadata'
  const extended = signProposal({ ...proposal.body, extensions: {
    [extension]: { '\u{10001}': 1, '\uE000': [null, true, 'text'] },
  } })
  const extendedWire = JSON.stringify(extended, null, 2).replace('"version": 1', '"version": 10e-1')
  const verifiedExtended = authenticate(extended, { rawWire: extendedWire })
  const retainedWire = verifiedExtended.$ === 'Done' && Buffer.from(items(verifiedExtended.value.signed_wire)).toString() === extendedWire
  const critical = signProposal({ ...extended.body, critical: [extension] })
  const wire = JSON.stringify(proposal)
  const a0 = authenticate(heads.a0)
  const a1 = authenticate(heads.a1)
  const b0 = authenticate(heads.b0)
  const withdraw = authenticate(signProposal({ ...heads.a1.body, revision: '2',
    previous: sha(preimage(heads.a1.body)).toString('hex'), operation: 'withdraw',
    payload: Buffer.from(JSON.stringify({ text: '' })).toString('base64') }))
  const changedRoster = authenticate(signProposal({ ...heads.a1.body, recipients: [author] }))
  const head = (verified, status) => ({ $: 'DocumentProposalHead', proposal: verified, status: type(status) })
  function put(old, next, { now = heads.a1.body.issuedAt, status = 'ProposalActive', future = 1, caller = author } = {}) {
    if (old && old.$ === 'Fail') return error(old)
    if (next.$ === 'Fail') return error(next)
    const result = bend.prepare_document_put(config(heads.a0.body, { future_allowance: u64(future) }), key(caller), opt(old ? head(old.value, status) : null), next.value, time(now))
    return result.$ === 'Done' ? [result.value.$, result.value.head.status.$] : error(result)
  }

  const rootHeader = Buffer.from(headers[0].raw, 'hex')
  const rootId = sha(sha(rootHeader))
  const finalizeRequest = (changes = {}) => {
    const f = { ...finalization, ...changes }
    return { $: 'DocumentFinalizeRequest', version: f.version, operation_id: f.operationId, service: f.service,
      proposal_id: key(f.proposalId), beef: data(f.beef), txid: key(f.txid) }
  }
  function finalize({ caller = author, now = proposal.body.issuedAt, status = 'ProposalActive', request = {}, anchor = rootId, installed = config() } = {}) {
    if (approved.$ === 'Fail') return error(approved)
    const verified = bend.prepare_document_finalization(installed, key(caller), head(approved.value, status), finalizeRequest(request), time(now),
      chainView(rootHeader, anchor, 0, { list, u64 }), packagePolicy(u64))
    return verified.$ === 'Fail' ? error(verified) : [verified.value.operation_id, bytes(verified.value.proposal_id), bytes(verified.value.txid), bytes(verified.value.raw_transaction)]
  }

  const anchors = [{ chain: proposal.body.chain, txid: '23'.repeat(32), outputIndex: 1 }]
  const input = (vout = 1, id = anchors[0].txid) => ({ $: 'TxInBytes', prevout: { $: 'Outpoint', txid: key(id), vout }, script_sig: list([]), sequence: 0xffffffff })
  const commitment = [0, 106, 36, 80, 82, 80, 49, ...Buffer.from(finalization.proposalId, 'hex')]
  const output = (sats, script) => ({ $: 'TxOutBytes', satoshis: list([sats, 0, 0, 0, 0, 0, 0, 0]), script_pubkey: list(script) })
  const damagedBeef = Buffer.concat([Buffer.from(finalization.beef, 'base64'), Buffer.of(0)]).toString('base64')
  const recipientAuth = approved.$ === 'Done' && bend.document_read_allowed(approved.value, key(recipient), list([key(recipient)]))

  return [
    ['document-proposal-policy-digest', bytes(bend.author_document_policy_digest(policyMaximum)), proposal.body.policy.digest],
    ['document-proposal-published-signature', approvedId(approved), finalization.proposalId],
    ['document-proposal-text-utf8-exact-cap', outcome(authenticate(utf8('é'), { installed: narrow })), 'VerifiedDocumentProposal'],
    ['document-proposal-text-utf8-over-cap', outcome(authenticate(utf8('éa'), { installed: narrow })), 'DocumentTextInvalid'],
    ['document-proposal-checked-lifetime-at-u64-limit', outcome(authenticate(late)), 'VerifiedDocumentProposal'],
    ['document-proposal-published-predecessor', approvedId(a0), heads.a1.body.previous],
    ['document-proposal-unauthorized-relay', outcome(authenticate(proposal, { caller: recipient })), 'DocumentAuthorUnauthorized'],
    ['document-proposal-revoked-author', outcome(authenticate(proposal, { installed: config(proposal.body, { authors: list([]) }) })), 'DocumentAuthorUnauthorized'],
    ['document-proposal-other-policy', outcome(authenticate(changed(proposal, { policy: { ...proposal.body.policy, digest: wrong } }))), 'DocumentPolicyUnsupported'],
    ['document-proposal-local-policy-parameters', outcome(authenticate(proposal, { installed: config(proposal.body, { max_text_bytes: 4095 }) })), 'DocumentPolicyUnsupported'],
    ['document-proposal-other-chain', outcome(authenticate(proposal, { installed: config(proposal.body, { chain: chain({ ...proposal.body.chain, genesisHash: wrong }) }) })), 'DocumentProposalSelectionMismatch'],
    ['document-proposal-missing-author-recipient', outcome(authenticate(changed(proposal, { recipients: [recipient] }))), 'DocumentRecipientsInvalid'],
    ['document-proposal-cross-chain-anchor', outcome(authenticate(changed(proposal, { anchors: [{ ...anchors[0], chain: { ...proposal.body.chain, genesisHash: wrong } }] }))), 'DocumentAnchorsInvalid'],
    ['document-proposal-transaction-forbidden', outcome(authenticate(changed(proposal, { transaction: 'AQ==' }))), 'DocumentTransactionForbidden'],
    ['document-proposal-payload-unknown-member', outcome(authenticate(changed(proposal, { payload: Buffer.from('{"text":"valid","other":true}').toString('base64') }))), 'DocumentTextInvalid'],
    ['document-proposal-noncanonical-document', outcome(authenticate(changed(proposal, { payload: Buffer.from(JSON.stringify({ text: text(proposal) }, null, 2)).toString('base64') }))), 'DocumentTextInvalid'],
    ['document-proposal-mutated-signed-bytes', outcome(authenticate(changed(proposal, { expiresAt: String(Number(proposal.body.expiresAt) - 1) }))), 'DocumentProposalSignatureFailed/BadSignature'],
    ['document-proposal-signed-extension', approvedId(verifiedExtended), sha(preimage(extended.body)).toString('hex')],
    ['document-proposal-retained-extension-wire', retainedWire, true],
    ['document-proposal-tampered-extension', outcome(authenticate(changed(extended, { extensions: { [extension]: 'other' } }))), 'DocumentProposalSignatureFailed/BadSignature'],
    ['document-proposal-stripped-extension', outcome(authenticate({ body: proposal.body, signature: extended.signature })), 'DocumentProposalSignatureFailed/BadSignature'],
    ['document-proposal-critical-unsupported', outcome(authenticate(critical)), 'DocumentProposalUnsupportedExtension'],
    ['document-proposal-critical-not-present', outcome(authenticate(changed(critical, { critical: ['https://example.test/other'] }))), 'DocumentProposalWireInvalid'],
    ['document-proposal-critical-duplicate', outcome(authenticate(changed(critical, { critical: [extension, extension] }))), 'DocumentProposalWireInvalid'],
    ['document-proposal-extension-relative-key', outcome(authenticate(changed(extended, { extensions: { relative: true } }))), 'DocumentProposalWireInvalid'],
    ['document-proposal-extension-null-map', outcome(authenticate(changed(proposal, { extensions: null }))), 'DocumentProposalWireInvalid'],
    ['document-proposal-duplicate-decoded-key', outcome(authenticate(proposal, { rawWire: wire.replace('"version":1', '"version":1,"versi\\u006fn":1') })), 'DocumentProposalWireInvalid'],
    ['document-proposal-unknown-policy-member', outcome(authenticate(changed(proposal, { policy: { ...proposal.body.policy, additional: null } }))), 'DocumentProposalWireInvalid'],
    ['document-proposal-required-null-previous', outcome(authenticate(proposal, { rawWire: wire.replace('"previous":null,', '') })), 'DocumentProposalWireInvalid'],
    ['document-proposal-optional-transaction-null', outcome(authenticate(changed(proposal, { transaction: null }))), 'DocumentProposalWireInvalid'],
    ['document-proposal-noncanonical-payload-base64', outcome(authenticate(changed(proposal, { payload: proposal.body.payload + '=' }))), 'DocumentProposalWireInvalid'],
    ['document-proposal-malformed-utf8', outcome(authenticate(proposal, { rawWire: Buffer.concat([Buffer.of(0xff), Buffer.from(wire)]) })), 'DocumentProposalWireInvalid'],
    ['document-proposal-wire-exact-cap', approvedId(authenticate(proposal, { cap: Buffer.byteLength(wire) })), finalization.proposalId],
    ['document-proposal-wire-over-cap', outcome(authenticate(proposal, { cap: Buffer.byteLength(wire) - 1 })), 'DocumentProposalWireLimit'],
    ['document-proposal-wire-zero-cap', outcome(authenticate(proposal, { cap: 0 })), 'DocumentProposalWireLimit'],
    ['document-proposal-authorized-recipient-read', recipientAuth, true],
    ['document-proposal-revoked-recipient-read', approved.$ === 'Done' && bend.document_read_allowed(approved.value, key(recipient), list([])), false],
    ['document-put-initial', put(null, a0), ['RecordDocumentProposal', 'ProposalActive']],
    ['document-put-sequential-revision', put(a0, a1), ['RecordDocumentProposal', 'ProposalActive']],
    ['document-put-other-channel-conflict', put(b0, a1), 'DocumentProposalRevisionConflict'],
    ['document-put-withdrawal', put(a1, withdraw), ['RecordDocumentProposal', 'ProposalWithdrawn']],
    ['document-put-current-author-required', put(a0, a1, { caller: recipient }), 'DocumentAuthorUnauthorized'],
    ['document-put-changed-roster', put(a0, changedRoster), 'DocumentProposalRevisionConflict'],
    ['document-put-terminal-head', put(a0, a1, { status: 'ProposalWithdrawn' }), 'DocumentProposalTerminal'],
    ['document-put-old-head-expired', put(a0, a1, { now: heads.a0.body.expiresAt }), 'DocumentProposalExpired'],
    ['document-put-future-issued', put(null, a0, { now: Number(heads.a0.body.issuedAt) - 2 }), 'DocumentProposalFutureIssued'],
    ['document-put-same-head-retry-after-expiry', put(a0, a0, { now: heads.a0.body.expiresAt, status: 'ProposalExpired' }), ['ReplayDocumentProposal', 'ProposalExpired']],
    ['document-finalization-published-spv', finalize(), [finalization.operationId, finalization.proposalId, finalization.txid, raw]],
    ['document-finalization-author-required', finalize({ caller: recipient }), 'DocumentFinalizePolicyError/DocumentAuthorUnauthorized'],
    ['document-finalization-inactive-head', finalize({ status: 'ProposalWithdrawn' }), 'DocumentFinalizeInactive'],
    ['document-finalization-expired-head', finalize({ now: proposal.body.expiresAt }), 'DocumentFinalizeExpired'],
    ['document-finalization-wrong-proposal', finalize({ request: { proposalId: wrong } }), 'DocumentFinalizeWrongHead'],
    ['document-finalization-operation-id', finalize({ request: { operationId: 'short' } }), 'InvalidDocumentFinalizeRequest'],
    ['document-finalization-wrong-txid', finalize({ request: { txid: wrong } }), 'DocumentFinalizeSubjectMismatch'],
    ['document-finalization-missing-anchor', finalize({ anchor: null }), 'DocumentFinalizePackageFailed/LookupPackageFailed/UntrustedAnchor'],
    ['document-finalization-trailing-beef', finalize({ request: { beef: damagedBeef } }), 'DocumentFinalizePackageFailed/LookupPackageFailed/AtomicFailure/Inner/Trailing'],
    ['document-finalization-exact-commitment', bend.document_commitment_matches(list([output(1, commitment)]), key(finalization.proposalId)), true],
    ['document-finalization-commitment-value', bend.document_commitment_matches(list([output(2, commitment)]), key(finalization.proposalId)), false],
    ['document-finalization-nonminimal-push', bend.document_commitment_matches(list([output(1, [0, 106, 0x4c, ...commitment.slice(2)])]), key(finalization.proposalId)), false],
    ['document-finalization-commitment-output-zero', bend.document_commitment_matches(list([output(1, [0x51]), output(1, commitment)]), key(finalization.proposalId)), false],
    ['document-finalization-anchor-consumed', bend.document_anchor_consumed(list(anchors.map(outpoint)), list([input()])), true],
    ['document-finalization-anchor-only-second-input', bend.document_anchor_consumed(list(anchors.map(outpoint)), list([input(0), input()])), false],
  ]
}
