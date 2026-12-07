import vectors from './holding_vectors.json' with { type: 'json' }

// Fixed Node/OpenSSL P1363 signatures over the exact pinned BRC-249 preimages.
// The public fixture account uses test scalar 1 and the wrong signer uses 2.
export function vaultHoldingCases(bend, { u64 }) {
  const { identity, other, nonce } = vectors
  const v = u64(1)
  const holder = { $: 'HolderRecord', v, identity_key: identity, device_id: 'device-1',
    state: { $: 'HolderHeld' }, seq: u64(7), at: u64(1730000000), signature: vectors.holder.signature }
  const request = { $: 'ReleaseRequest', v, identity_key: identity, device_id: 'device-1',
    seq: u64(3), nonce_hex: nonce, at: u64(1730000000), signature: vectors.request.signature }
  const accept = { $: 'ReleaseAccept', v, identity_key: identity, device_id: 'device-1',
    nonce_hex: nonce, at: u64(1730000001), signature: vectors.accept.signature }

  const checkHolder = (patch = {}, account = identity) =>
    bend.holder_decision_str(bend.holder_record_check({ ...holder, ...patch }, account))
  const checkRequest = (patch = {}, heldSeq = 3, now = 1730000000, account = identity) =>
    bend.release_decision_str(bend.release_request_check({ ...request, ...patch }, account, u64(heldSeq), u64(now)))
  const checkAccept = (patch = {}, expectedNonce = nonce, account = identity) =>
    bend.release_decision_str(bend.release_accept_check({ ...accept, ...patch }, account, expectedNonce))
  const nonce2 = 'b'.repeat(32)

  return [
    ['holder-signed-record', checkHolder(), 'valid'],
    ['holder-wide-utf8-released', checkHolder({ device_id: 'pocillo 🧭', state: { $: 'HolderReleased' },
      seq: u64(9007199254740991), at: u64(1764900000123), signature: vectors.holderWide.signature }), 'valid'],
    ['holder-signed-unsafe-seq', checkHolder({ seq: u64(9007199254740992), signature: vectors.holderOverflow.signature }), 'invalid:seq'],
    ['holder-reject-wrong-signer', checkHolder({ signature: vectors.holderWrongSigner.signature }), 'invalid:signature'],
    ['holder-reject-wrong-account', checkHolder({}, other), 'invalid:identity-key'],
    ['holder-reject-uppercase-key', checkHolder({ identity_key: identity.toUpperCase() }, identity.toUpperCase()), 'invalid:identity-key'],
    ['holder-reject-altered-state', checkHolder({ state: { $: 'HolderReleased' } }), 'invalid:signature'],
    ['holder-reject-altered-time', checkHolder({ at: u64(1730000001) }), 'invalid:signature'],
    ['holder-reject-malformed-compact', checkHolder({ signature: '0'.repeat(128) }), 'invalid:signature'],
    ['holder-reject-nonhex-compact', checkHolder({ signature: 'zz' + holder.signature.slice(2) }), 'invalid:signature'],
    ['release-signed-request', checkRequest(), 'valid'],
    ['release-request-age-limit', checkRequest({}, 3, 1730600000), 'valid'],
    ['release-request-too-old', checkRequest({}, 3, 1730600001), 'invalid:at'],
    ['release-request-too-far-ahead', checkRequest({}, 3, 1729399999), 'invalid:at'],
    ['release-request-overtaken-seq', checkRequest({}, 4), 'invalid:seq'],
    ['release-request-wrong-account', checkRequest({}, 3, 1730000000, other), 'invalid:identity-key'],
    ['release-request-tampered-nonce', checkRequest({ nonce_hex: nonce2 }), 'invalid:signature'],
    ['release-request-tampered-device', checkRequest({ device_id: 'device-2' }), 'invalid:signature'],
    ['release-signed-accept', checkAccept(), 'valid'],
    ['release-accept-wrong-nonce', checkAccept({}, nonce2), 'invalid:nonce'],
    ['release-accept-tampered-bound-nonce', checkAccept({ nonce_hex: nonce2 }, nonce2), 'invalid:signature'],
    ['release-accept-reject-request-signature', checkAccept({ signature: request.signature }), 'invalid:signature'],
    ['release-accept-reject-version', checkAccept({ v: u64(2) }), 'invalid:v'],
  ]
}
