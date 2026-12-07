import { readFileSync } from 'node:fs'

const { http, market } = JSON.parse(readFileSync(new URL('./authenticated_vectors.json', import.meta.url), 'utf8'))

export function authenticatedSessionCases(bend, { list, items, u64 }) {
  const bytes = value => list(Buffer.from(value, 'hex'))
  const text = value => list(Buffer.from(value, 'utf8'))
  const hex = value => Buffer.from(items(value)).toString('hex')
  const some = value => ({ $: 'Some', value })
  const none = { $: 'None' }
  const nil = list([])
  const headers = entries => list(entries.map(([name, value]) => ({ $: 'AuthHeader', name: text(name), value: text(value) })))
  function sessionState(localNonce, peerNonce, peer, authenticated) {
    const session = {
      $: 'AuthSession', session_nonce: bytes(localNonce), peer_nonce: some(bytes(peerNonce)),
      peer_identity_key: some(bytes(peer)), is_authenticated: { $: authenticated ? 'True' : 'False' },
      certificates_required: { $: 'False' }, certificates_validated: { $: 'True' },
      certificate_policy: { $: 'CertificatePolicy', certifiers: nil, types: nil, revoked_serials: nil },
      last_update: u64(100), used_message_nonces: nil,
    }
    return { $: 'AuthState', sessions: list([session]), used_initial_nonces: nil }
  }
  const time = now => ({ $: 'TimePolicy', now: u64(now), session_ttl: u64(1000), max_clock_skew: u64(0) })
  const proof = (peer, nonce, session, signature) => ({
    $: 'OverlayHttpProof', version: text('0.1'), peer: bytes(peer), message_nonce: bytes(nonce),
    session_nonce: bytes(session), signature: bytes(signature),
  })
  const binding = peer => ({
    $: 'OverlaySessionBinding', capability_digest: bytes(http.capability), profile: http.profile, peer: bytes(peer),
    expires_at: u64(130), max_request_bytes: Buffer.from(http.request_body, 'hex').length,
    max_response_bytes: Buffer.from(http.response_body, 'hex').length,
  })
  const route = { $: 'OverlayRequestTarget', method: text(http.method), path: text(http.path), query: none }
  const request = {
    $: 'HttpRequestAuth', request_id: bytes(http.request_id), method: route.method, path: route.path,
    query: route.query, headers: headers(http.headers), body: some(bytes(http.request_body)),
  }
  const response = {
    $: 'HttpResponseAuth', request_id: bytes(http.request_id), status: 200,
    headers: headers(http.headers), body: some(bytes(http.response_body)),
  }
  const serverState = sessionState(http.server_nonce, http.client_nonce, http.client_peer, false)
  const clientState = sessionState(http.client_nonce, http.server_nonce, http.server_peer, true)
  const requestProof = proof(http.client_peer, http.request_nonce, http.server_nonce, http.request_signature)
  const responseProof = proof(http.server_peer, http.response_nonce, http.client_nonce, http.response_signature)
  const serverBinding = binding(http.client_peer)
  const clientBinding = binding(http.server_peer)
  const checkRequest = ({ state = serverState, now = 101, frame = request, selected = serverBinding, target = route, auth = requestProof } = {}) =>
    bend.verify_overlay_request(state, time(now), bytes(http.server_key), auth, frame, selected, target)
  const checkResponse = ({ now = 101, frame = response, selected = clientBinding, id = bytes(http.request_id) } = {}) =>
    bend.verify_overlay_response(clientState, time(now), bytes(http.client_key), responseProof, frame, selected, id)
  const tamperedHeader = headers(http.headers.map(([name, value]) =>
    [name, name.toLowerCase() === 'x-bsv-overlay-profile' ? value + '-changed' : value]))
  const missingProfile = headers(http.headers.filter(([name]) => name.toLowerCase() === 'x-bsv-overlay-capability'))
  const missingProfileProof = { ...requestProof, signature: bytes(http.missing_profile_signature) }
  const duplicateHeader = headers([...http.headers, ['x-bsv-overlay-profile', http.profile]])
  const resultTags = ({ $, error, value }) => $ === 'Fail'
    ? (error.error ? [error.$, error.error.$] : error.$)
    : value.$
  const transcript = (result, kind) => result.$ === 'Done'
    ? [result.value.$, hex(result.value.peer_identity_key), hex(result.value[kind].body.value),
        items(result.value.state.sessions)[0].is_authenticated]
    : resultTags(result)
  const authenticatedRequest = checkRequest()
  const authenticatedResponse = checkResponse()

  const { queryId, host, contentHash, payloadSize } = market.fields
  const claim = { $: 'MarketSessionClaim', query_id: bytes(queryId), peer: bytes(host), expires_at: u64(130) }
  const attestation = {
    $: 'Attestation', packet_type: 'attest', query_id: claim.query_id, host: claim.peer, content_hash: bytes(contentHash),
    payload_size: u64(payloadSize), quoted_fee_sats: u64(1000), attested_at: '2026-09-18T18:59:01.233Z',
    signature: bytes(market.attestation),
  }
  const delivery = {
    $: 'Delivery', packet_type: 'payload', query_id: claim.query_id, host: claim.peer, content_hash: bytes(contentHash),
    payload_size: u64(payloadSize), payload: bytes(market.payload), signature: bytes(market.delivery),
  }
  const checkAttestation = ({ session = claim, now = 101, packet = attestation } = {}) =>
    bend.verify_market_attestation(session, u64(now), packet, nil)
  const checkDelivery = ({ session = claim, now = 101, hash = bytes(contentHash), size = u64(payloadSize), packet = delivery } = {}) =>
    bend.verify_market_delivery(session, u64(now), hash, size, packet, nil)
  const signed = checkAttestation()
  const delivered = checkDelivery()

  return [
    ['authenticated-overlay-request', transcript(authenticatedRequest, 'request'), ['AuthenticatedHttpRequest', http.client_peer, http.request_body, true]],
    ['authenticated-overlay-response', transcript(authenticatedResponse, 'response'), ['AuthenticatedHttpResponse', http.server_peer, http.response_body, true]],
    ['authenticated-overlay-replay', authenticatedRequest.$ === 'Done' && resultTags(checkRequest({ state: authenticatedRequest.value.state })), ['TransportAuthenticationFailed', 'ReplayedNonce']],
    ['authenticated-overlay-request-header-tamper', resultTags(checkRequest({ frame: { ...request, headers: tamperedHeader } })), ['TransportAuthenticationFailed', 'InvalidSignature']],
    ['authenticated-overlay-response-header-tamper', resultTags(checkResponse({ frame: { ...response, headers: tamperedHeader } })), ['TransportAuthenticationFailed', 'InvalidSignature']],
    ['authenticated-overlay-request-body-tamper', resultTags(checkRequest({ frame: { ...request, body: some(text('{"version":2}')) } })), ['TransportAuthenticationFailed', 'InvalidSignature']],
    ['authenticated-overlay-duplicate-header', resultTags(checkRequest({ frame: { ...request, headers: duplicateHeader } })), ['TransportAuthenticationFailed', 'InvalidHttpFrame']],
    ['authenticated-overlay-missing-profile', resultTags(checkRequest({ frame: { ...request, headers: missingProfile }, auth: missingProfileProof })), 'OverlaySelectionMismatch'],
    ['authenticated-overlay-wrong-digest', resultTags(checkRequest({ selected: { ...serverBinding, capability_digest: bytes('ac'.repeat(32)) } })), 'OverlaySelectionMismatch'],
    ['authenticated-overlay-wrong-profile', resultTags(checkResponse({ selected: { ...clientBinding, profile: http.profile + '-changed' } })), 'OverlaySelectionMismatch'],
    ['authenticated-overlay-wrong-peer', resultTags(checkRequest({ selected: { ...serverBinding, peer: bytes(http.server_peer) } })), 'OverlayPeerMismatch'],
    ['authenticated-overlay-wrong-route', resultTags(checkRequest({ target: { ...route, path: text('/overlay/v1/proposals/get') } })), 'OverlayTargetMismatch'],
    ['authenticated-overlay-wrong-query', resultTags(checkRequest({ target: { ...route, query: some(text('a=1')) } })), 'OverlayTargetMismatch'],
    ['authenticated-overlay-expiry-boundary', resultTags(checkRequest({ now: 130 })), 'OverlaySessionExpired'],
    ['authenticated-overlay-request-limit', resultTags(checkRequest({ selected: { ...serverBinding, max_request_bytes: 1 } })), 'OverlayBodyTooLarge'],
    ['authenticated-overlay-response-limit', resultTags(checkResponse({ selected: { ...clientBinding, max_response_bytes: 1 } })), 'OverlayBodyTooLarge'],
    ['authenticated-overlay-response-request-id', resultTags(checkResponse({ id: bytes('ff'.repeat(32)) })), ['TransportAuthenticationFailed', 'InvalidTranscript']],
    ['market-attestation-published', signed.$ === 'Done' ? [hex(signed.value.envelope.signer), hex(signed.value.message)] : resultTags(signed), [host, Buffer.from(market.preimage).toString('hex')]],
    ['market-delivery-published', delivered.$ === 'Done' ? hex(delivered.value) : resultTags(delivered), market.payload],
    ['market-attestation-stale-query', resultTags(checkAttestation({ session: { ...claim, query_id: bytes('ff'.repeat(32)) } })), 'MarketQueryMismatch'],
    ['market-attestation-expired', resultTags(checkAttestation({ now: 130 })), 'ExpiredMarketQuery'],
    ['market-attestation-wrong-peer', resultTags(checkAttestation({ session: { ...claim, peer: bytes(http.server_peer) } })), 'MarketHostMismatch'],
    ['market-attestation-wrong-signer', resultTags(checkAttestation({ session: { ...claim, peer: bytes(http.server_peer) }, packet: { ...attestation, host: bytes(http.server_peer) } })), 'MarketHostMismatch'],
    ['market-delivery-wrong-hash', resultTags(checkDelivery({ hash: bytes('ff'.repeat(32)) })), 'MarketCommitmentMismatch'],
    ['market-delivery-wrong-size', resultTags(checkDelivery({ size: u64(payloadSize + 1) })), 'MarketCommitmentMismatch'],
    ['market-delivery-payload-tamper', resultTags(checkDelivery({ packet: { ...delivery, payload: bytes('00' + market.payload.slice(2)) } })), 'InvalidMarketPayload'],
    ['market-delivery-truncated', resultTags(checkDelivery({ packet: { ...delivery, payload: bytes(market.payload.slice(0, -2)) } })), ['InvalidMarketRecord', 'BadPayloadSize']],
    ['market-delivery-attestation-replay', resultTags(checkDelivery({ packet: { ...delivery, signature: attestation.signature } })), ['MarketSignatureFailed', 'BadSignature']],
  ]
}
