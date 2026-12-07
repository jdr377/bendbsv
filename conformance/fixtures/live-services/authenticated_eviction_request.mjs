import { createECDH, createHash, createHmac, createPublicKey, verify } from 'node:crypto'

const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const sha = bytes => createHash('sha256').update(bytes).digest()
const be32 = n => Buffer.from(n.toString(16).padStart(64, '0'), 'hex')
const integer = bytes => BigInt('0x' + bytes.toString('hex'))
const hex = bytes => bytes.toString('hex')

function point(priv, format = 'compressed') {
  const key = createECDH('secp256k1')
  key.setPrivateKey(be32(priv))
  return key.getPublicKey(undefined, format)
}

function inverse(n) {
  let result = 1n
  for (let exponent = order - 2n; exponent; exponent >>= 1n) {
    if (exponent & 1n) result = result * n % order
    n = n * n % order
  }
  return result
}

function derInteger(n) {
  const all = be32(n)
  const minimal = all.subarray(all.findIndex(byte => byte !== 0))
  const padded = minimal[0] > 0x7f ? Buffer.concat([Buffer.of(0), minimal]) : minimal
  return Buffer.concat([Buffer.of(2, padded.length), padded])
}

function jcs(value) {
  if (Array.isArray(value)) return '[' + value.map(jcs).join(',') + ']'
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + jcs(value[key])).join(',') + '}'
  }
  return JSON.stringify(value)
}

const preimage = body => Buffer.from('BRC-OUTPUT/1/root-eviction-request\0' + jcs(body))

// Independent Node/OpenSSL points, HMAC and SHA, with deterministic scalar
// arithmetic for fixture reproducibility. Verify each DER signature with
// OpenSSL as a cross-check. The key ID and all signing keys are fixture-only.
export function signFixturePacket(message, priv, verifier = 1n) {
  const id = Buffer.from(Array.from({ length: 32 }, (_, i) => i))
  const shared = point(priv * verifier % order)
  const invoice = '2-message signing-' + id.toString('base64')
  const tweak = integer(createHmac('sha256', shared).update(invoice).digest())
  const child = (priv + tweak) % order
  const h = sha(message)
  const nonce = integer(createHmac('sha256', be32(child)).update('BRC-199 fixture nonce\0').update(h).digest()) % (order - 1n) + 1n
  const r = integer(point(nonce).subarray(1)) % order
  const s = inverse(nonce) * (integer(h) + child * r) % order
  const rs = Buffer.concat([derInteger(r), derInteger(s > order / 2n ? order - s : s)])
  const signature = Buffer.concat([Buffer.of(0x30, rs.length), rs])
  const publicPoint = point(child, 'uncompressed')
  const publicKey = createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'secp256k1',
    x: publicPoint.subarray(1, 33).toString('base64url'), y: publicPoint.subarray(33).toString('base64url') } })
  if (!verify('sha256', message, publicKey, signature)) throw Error('independent BRC-77 fixture failed')
  return Buffer.concat([Buffer.of(0x42, 0x42, 0x33, 0x01), point(priv), verifier === 1n ? Buffer.of(0) : point(verifier), id, signature])
}

const signed = (body, priv, verifier) => signFixturePacket(preimage(body), priv, verifier)

function requestPacket(body, signature) {
  return JSON.stringify({ signature: signature.toString('base64'), body })
}

export function authenticatedEvictionCases(bend, { list, items, proofSize = 16384 }) {
  const requester = hex(point(11n))
  const recipient = hex(point(17n))
  const relay = hex(point(23n))
  const differentRequester = hex(point(29n))
  const chain = { network: 'fixture-"-\\-é-😀', genesisHash: 'ab'.repeat(32) }
  const txid = 'ac'.repeat(32)
  const target = {
    service: 'ls_ship', outpoint: { chain, txid, outputIndex: 4294967295 },
    evidence: { kind: 'spent', txid: 'bd'.repeat(32), beef: 'AQI=' },
    advertisement: { txid, outputIndex: 4294967295, beef: 'AwQF' }, advertisementDigest: '0c'.repeat(32),
  }
  const body = { version: 1, requestId: 'eviction-request-01', requester, recipient, chain,
    issuedAt: '18446744073709551500', expiresAt: '18446744073709551615', action: 'suppress',
    targets: [target], reason: 'first line\nsecond \u0000 " 🚦' }
  const ownerTarget = { ...target, evidence: { kind: 'owner-withdrawal', advertisement: { ...target.advertisement, beef: 'Ag==' } } }
  const operatorTarget = { ...target, service: 'ls_slap', evidence: { kind: 'operator-policy', policy: 'locál', detailDigest: 'ab'.repeat(32) } }
  const restore = { ...body, action: 'restore', targets: [ownerTarget, operatorTarget].map(t => ({ ...t, restores: 'cd'.repeat(32) })) }
  const good = signed(body, 11n)
  const restoreSignature = signed(restore, 11n)
  const designated = signed(body, 11n, 17n)
  const signedByOther = signed(body, 29n)
  const hashBytes = value => list(Buffer.from(value, 'hex'))
  const time = string => {
    const n = BigInt(string)
    return { $: 'U64', lo: Number(n & 0xffffffffn), hi: Number(n >> 32n) }
  }
  const chainArg = c => ({ $: 'Chain', network: c.network, genesis_hash: hashBytes(c.genesisHash) })
  function run({ message = body, signature = good, wire = requestPacket(message, signature),
    root = recipient, caller = requester, selected = chain, relays = [] } = {}) {
    const context = { $: 'EvictionRequestContext', chain: chainArg(selected), root: hashBytes(root), caller: hashBytes(caller),
      relays: list(relays.map(([p, r]) => ({ $: 'EvictionRelayGrant', relay: hashBytes(p), requester: hashBytes(r) }))) }
    return bend.authenticate_eviction_request(context, list(Buffer.from(wire)))
  }

  function outcome(result) {
    if (result.$ === 'Done') return hex(Buffer.from(items(result.value.digest)))
    const names = []
    for (let e = result.error; e; e = e.error) names.push(e.$)
    return names.join('/')
  }

  const wire = ' \n' + requestPacket(body, good).replace('"version":1', '"version":1e0')
    .replace('"outputIndex":4294967295', '"outputIndex":42949672950e-1') + '\r\n'
  const cached = run({ wire })
  const digest = hex(sha(preimage(body)))
  function largeProofBody(bytes) {
    return { ...body, targets: [{ ...target,
      advertisement: { ...target.advertisement, beef: bytes.toString('base64') },
    }] }
  }
  const proof = Buffer.alloc(proofSize, 1)
  const withLargerProof = largeProofBody(proof)
  const largeSignature = signed(withLargerProof, 11n)
  proof[proof.length - 1] ^= 1
  const withMutatedProof = largeProofBody(proof)
  const changed = (update) => ({ ...body, targets: [{ ...target, ...update }] })
  const bad = 'EvictionPacketMalformed'
  const wireWith = (update) => requestPacket({ ...body, ...update }, good)
  const window = (now, allowance, maximum) => {
    if (cached.$ !== 'Done') return outcome(cached)
    const result = bend.check_eviction_request_window(cached.value, { $: 'EvictionRequestWindow', now: time(now),
      future_allowance: time(allowance), maximum_lifetime: time(maximum) })
    return result.$ === 'Fail' ? result.error.$ : result.$
  }

  return [
    ['eviction-request-signed', outcome(cached), digest],
    ['eviction-request-retains-wire', cached.$ === 'Done' && Buffer.from(items(cached.value.signed_wire)).toString() === wire, true],
    ['eviction-request-larger-proof',
      outcome(run({ message: withLargerProof, signature: largeSignature })), hex(sha(preimage(withLargerProof)))],
    ['eviction-request-large-proof-final-byte-changed',
      outcome(run({ message: withMutatedProof, signature: largeSignature })), 'EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-request-signed-restore', outcome(run({ message: restore, signature: restoreSignature })), hex(sha(preimage(restore)))],
    ['eviction-request-signed-relay', outcome(run({ caller: relay, relays: [[relay, requester]] })), digest],
    ['eviction-request-unauthorized-forward', outcome(run({ caller: relay })), 'EvictionPacketCallerMismatch'],
    ['eviction-request-relay-other-author', outcome(run({ caller: relay, relays: [[relay, differentRequester]] })), 'EvictionPacketCallerMismatch'],
    ['eviction-request-over-received-cap', outcome(run({ wire: Buffer.alloc(1048577, 32) })), 'EvictionPacketResourceLimit'],
    ['eviction-request-duplicate-key', outcome(run({ wire: wire.replace('"reason":', '"reas\\u006fn":"shadow","reason":') })), bad],
    ['eviction-request-nested-duplicate-key', outcome(run({ wire: wire.replace('"kind":"spent"', '"kind":"spent","kind":"spent"') })), bad],
    ['eviction-request-unknown-field', outcome(run({ wire: wireWith({ extra: 1 }) })), bad],
    ['eviction-request-unknown-envelope-field', outcome(run({ wire: wire.replace('"signature":', '"extra":1,"signature":') })), bad],
    ['eviction-request-unknown-target-field', outcome(run({ message: changed({ extra: 1 }) })), bad],
    ['eviction-request-unknown-evidence-field', outcome(run({ message: changed({ evidence: { ...target.evidence, detailDigest: '11'.repeat(32) } }) })), bad],
    ['eviction-request-unknown-advertisement-field', outcome(run({ message: changed({ advertisement: { ...target.advertisement, extra: 1 } }) })), bad],
    ['eviction-request-null-restores', outcome(run({ message: changed({ restores: null }) })), bad],
    ['eviction-request-missing-advertisement', outcome(run({ message: changed({ advertisement: undefined }) })), bad],
    ['eviction-request-noncanonical-proof-base64', outcome(run({ wire: wire.replace('AQI=', 'AQJ=') })), bad],
    ['eviction-request-noncanonical-signature-base64', outcome(run({ wire: wire.replace(good.toString('base64'), good.toString('base64').replace(/=+$/, '') + ' ') })), bad],
    ['eviction-request-uppercase-hex', outcome(run({ message: changed({ advertisementDigest: target.advertisementDigest.toUpperCase() }) })), bad],
    ['eviction-request-u64-json-number', outcome(run({ wire: wireWith({ issuedAt: 100 }) })), bad],
    ['eviction-request-u64-leading-zero', outcome(run({ wire: wireWith({ issuedAt: '0' + body.issuedAt }) })), bad],
    ['eviction-request-output-index-overflow', outcome(run({ message: changed({ outpoint: { ...target.outpoint, outputIndex: 4294967296 } }) })), bad],
    ['eviction-request-invalid-utf8', outcome(run({ wire: Buffer.concat([Buffer.of(255), Buffer.from(wire)]) })), bad],
    ['eviction-request-unpaired-surrogate', outcome(run({ wire: wireWith({ reason: '\ud800' }) })), bad],
    ['eviction-request-trailing-json', outcome(run({ wire: wire + '{}' })), bad],
    ['eviction-request-empty-targets', outcome(run({ wire: wireWith({ targets: [] }) })), 'InvalidEvictionRequest/BadTargets'],
    ['eviction-request-too-many-targets', outcome(run({ wire: wireWith({ targets: Array(65).fill(null) }) })), 'EvictionPacketResourceLimit'],
    ['eviction-request-wrong-root', outcome(run({ root: relay })), 'EvictionPacketRecipientMismatch'],
    ['eviction-request-wrong-chain', outcome(run({ selected: { ...chain, genesisHash: '11'.repeat(32) } })), 'EvictionPacketChainMismatch'],
    ['eviction-request-target-chain', outcome(run({ message: changed({ outpoint: { ...target.outpoint, chain: { ...chain, network: 'other' } } }) })), 'InvalidEvictionRequest/BadTargets'],
    ['eviction-request-wrong-signer', outcome(run({ signature: signedByOther })), 'EvictionPacketSignerMismatch'],
    ['eviction-request-designated-verifier', outcome(run({ signature: designated })), 'EvictionPacketVerifierNotAnyone'],
    ['eviction-request-mutable-reason', outcome(run({ message: { ...body, reason: 'changed' } })), 'EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-request-mutable-selector', outcome(run({ message: changed({ advertisementDigest: '77'.repeat(32) }) })), 'EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-request-mutable-advertisement-proof', outcome(run({ message: changed({ advertisement: { ...target.advertisement, beef: 'Ag==' } }) })), 'EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-request-mutable-spend-proof', outcome(run({ message: changed({ evidence: { ...target.evidence, beef: 'Ag==' } }) })), 'EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-request-mutable-restore', outcome(run({ message: { ...restore, targets: [{ ...restore.targets[0], restores: 'ee'.repeat(32) }, restore.targets[1]] }, signature: restoreSignature })), 'EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-request-trailing-signature-data', outcome(run({ signature: Buffer.concat([good, Buffer.of(0)]) })), 'EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-request-window-exact-cap', window('18446744073709551500', 0, 115), 'Done'],
    ['eviction-request-window-future-boundary', window('18446744073709551499', 1, 115), 'Done'],
    ['eviction-request-window-future-rejected', window('18446744073709551499', 0, 115), 'EvictionRequestIssuedInFuture'],
    ['eviction-request-window-local-cap', window('18446744073709551500', 0, 114), 'EvictionRequestLifetimeExceeded'],
    ['eviction-request-window-expiry-exclusive', window(body.expiresAt, 0, 115), 'EvictionRequestExpired'],
  ]
}

export function evictionResultCases(bend, { list, items }) {
  const requester = hex(point(31n))
  const root = hex(point(37n))
  const secondRoot = hex(point(41n))
  const policy = 'ba'.repeat(32)
  const oldBasis = 'dc'.repeat(32)
  const chain = { network: 'eviction-é-🚦', genesisHash: 'cd'.repeat(32) }
  const makeTarget = (service, byte, outputIndex) => ({
    service, outpoint: { chain, txid: byte.repeat(32), outputIndex }, advertisementDigest: 'fe'.repeat(32),
    advertisement: { txid: byte.repeat(32), outputIndex, beef: 'AQI=' },
    evidence: { kind: 'operator-policy', policy: 'fixture', detailDigest: 'ab'.repeat(32) },
  })
  const targets = [makeTarget('ls_ship', 'a1', 0xffffffff), makeTarget('ls_slap', 'b2', 2)]
  const bytes = value => list(Buffer.from(value, 'hex'))
  const bodyChain = { $: 'Chain', network: chain.network, genesis_hash: bytes(chain.genesisHash) }
  const digest = (domain, body) => hex(sha(Buffer.from('BRC-OUTPUT/1/' + domain + '\0' + jcs(body))))

  function retainedRequest(recipient, action) {
    const selected = action === 'restore' ? targets.map(t => ({ ...t, restores: oldBasis })) : targets
    const request = { version: 1, requestId: 'result-fixture-01', requester, recipient, chain,
      issuedAt: '1000', expiresAt: '1005', action, targets: selected, reason: 'operator-fixture' }
    const signature = signed(request, 31n)
    const context = { $: 'EvictionRequestContext', chain: bodyChain, root: bytes(recipient), caller: bytes(requester), relays: list([]) }
    const authenticated = bend.authenticate_eviction_request(context, list(Buffer.from(requestPacket(request, signature))))
    const expected = digest('root-eviction-request', request)
    if (authenticated.$ !== 'Done' || hex(Buffer.from(items(authenticated.value.digest))) !== expected) {
      throw Error('independent eviction result request failed to authenticate')
    }
    return { context: authenticated.value, requestDigest: expected, root: recipient, action }
  }
  const suppress = retainedRequest(root, 'suppress')
  const restore = retainedRequest(root, 'restore')
  const other = retainedRequest(secondRoot, 'suppress')

  function resultBody(saved, firstStatus = 'applied') {
    const { root: signer, requestDigest } = saved
    const outcomes = targets.map(({ service, outpoint }, index) => {
      const revision = String(71 + index)
      const base = { service, outpoint, actionStatus: index ? 'pending' : firstStatus,
        reasonCode: 'local-policy', revision, affectedDecisionIds: [],
        serving: { state: 'unresolved', revision, blockers: [] } }
      if (index || base.actionStatus === 'rejected') return base
      const decisionId = digest('root-eviction-decision', { root: signer, requestDigest, service, outpoint, revision })
      if (firstStatus === 'no-op') return { ...base, affectedDecisionIds: [oldBasis] }
      const displaced = saved.action === 'restore'
      const blocker = displaced ? 'fd'.repeat(32) : decisionId
      return { ...base, decisionId, affectedDecisionIds: [displaced ? oldBasis : decisionId],
        serving: { state: 'suppressed', revision, blockers: [{ decisionId: blocker, policyDigest: policy }] } }
    })
    return { version: 1, root: signer, requestDigest, policyDigest: policy, issuedAt: '1003', outcomes }
  }
  const result = resultBody(suppress)
  const expected = digest('root-eviction-result', result)
  const restoreResult = resultBody(restore)
  const modify = (updated, original = result) => ({ ...original, outcomes: [{ ...original.outcomes[0], ...updated }, original.outcomes[1]] })
  function packet(body, privateKey = 37n, verifier = 1n, domain = 'root-eviction-result') {
    const sig = signFixturePacket(Buffer.from('BRC-OUTPUT/1/' + domain + '\0' + jcs(body)), privateKey, verifier)
    return { body, signature: sig.toString('base64') }
  }
  function verify({ body = result, saved = suppress, signedBy = 37n, verifier = 1n, domain = 'root-eviction-result',
    wire = JSON.stringify(packet(body, signedBy, verifier, domain)), frozen = policy, maxWire = 4096, maxBlockers = 4 } = {}) {
    return bend.authenticate_eviction_result(list(Buffer.from(wire)), saved.context, bytes(frozen),
      { $: 'EvictionResultLimits', max_wire_bytes: maxWire, max_blockers: maxBlockers })
  }
  function outcome(r) {
    if (r.$ === 'Done') return hex(Buffer.from(items(r.value.digest)))
    const errors = []
    for (let e = r.error; e; e = e.error) errors.push(e.$)
    return errors.join('/')
  }
  const wire = JSON.stringify(packet(result)).replace('"version":1', '"version":1e0')
  const verified = verify({ wire })
  const invalidOrder = { ...result, outcomes: [...result.outcomes].reverse() }
  const serving = result.outcomes[0].serving
  const otherResult = resultBody(other, 'rejected')
  const noOp = resultBody(restore, 'no-op')
  const replay = { ...result, issuedAt: '1006', outcomes: [result.outcomes[0], { ...result.outcomes[1], actionStatus: 'rejected', reasonCode: 'request-expired' }] }
  return [
    ['eviction-result-signed', outcome(verified), expected],
    ['eviction-result-retains-wire', verified.$ === 'Done' && Buffer.from(items(verified.value.signed_wire)).toString() === wire, true],
    ['eviction-result-other-root-valid-policy', outcome(verify({ body: otherResult, saved: other, signedBy: 41n })), digest('root-eviction-result', otherResult)],
    ['eviction-result-applied-restore-still-suppressed', outcome(verify({ body: restoreResult, saved: restore })), digest('root-eviction-result', restoreResult)],
    ['eviction-result-restore-no-op', outcome(verify({ body: noOp, saved: restore })), digest('root-eviction-result', noOp)],
    ['eviction-result-wrong-signer', outcome(verify({ signedBy: 41n })), 'EvictionResultSignature/EvictionPacketSignerMismatch'],
    ['eviction-result-designated', outcome(verify({ verifier: 31n })), 'EvictionResultSignature/EvictionPacketVerifierNotAnyone'],
    ['eviction-result-wrong-domain', outcome(verify({ domain: 'root-eviction-request' })), 'EvictionResultSignature/EvictionPacketSignatureFailed/BadSignature'],
    ['eviction-result-wrong-declared-root', outcome(verify({ body: { ...result, root: secondRoot }, signedBy: 41n })), 'EvictionResultBindingMismatch'],
    ['eviction-result-wrong-frozen-policy', outcome(verify({ frozen: 'dd'.repeat(32) })), 'EvictionResultBindingMismatch'],
    ['eviction-result-wrong-request', outcome(verify({ saved: restore })), 'EvictionResultBindingMismatch'],
    ['eviction-result-order', outcome(verify({ body: invalidOrder })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-missing-target', outcome(verify({ body: { ...result, outcomes: result.outcomes.slice(0, 1) } })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-duplicate-target', outcome(verify({ body: { ...result, outcomes: [result.outcomes[0], result.outcomes[0]] } })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-decision-revision', outcome(verify({ body: modify({ revision: '72' }) })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-wrong-affected-decision', outcome(verify({ body: modify({ affectedDecisionIds: [oldBasis] }) })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-restore-other-basis', outcome(verify({ body: modify({ affectedDecisionIds: ['fa'.repeat(32)] }, restoreResult), saved: restore })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-expired-pending', outcome(verify({ body: { ...result, issuedAt: '1005' } })), 'EvictionResultExpiredPending'],
    ['eviction-result-completed-replay', outcome(verify({ body: replay })), digest('root-eviction-result', replay)],
    ['eviction-result-eligible-under-blocker', outcome(verify({ body: modify({ serving: { ...serving, state: 'eligible' } }) })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-suppressed-without-blocker', outcome(verify({ body: modify({ serving: { ...serving, blockers: [] } }) })), 'EvictionResultOutcomesMismatch'],
    ['eviction-result-null-optional-decision', outcome(verify({ body: modify({ decisionId: null }) })), 'EvictionResultMalformed'],
    ['eviction-result-unknown-nested-member', outcome(verify({ body: modify({ serving: { ...serving, other: true } }) })), 'EvictionResultMalformed'],
    ['eviction-result-duplicate-decoded-member', outcome(verify({ wire: wire.replace('"version":1e0', '"version":1e0,"versi\u006fn":1') })), 'EvictionResultMalformed'],
    ['eviction-result-blocker-bound', outcome(verify({ maxBlockers: 0 })), 'EvictionResultLimit'],
    ['eviction-result-wire-bound', outcome(verify({ wire, maxWire: Buffer.byteLength(wire) - 1 })), 'EvictionResultLimit'],
    ['eviction-result-wire-exact-bound', outcome(verify({ wire, maxWire: Buffer.byteLength(wire) })), expected],
  ]
}
