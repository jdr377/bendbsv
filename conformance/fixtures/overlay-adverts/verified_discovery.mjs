import { readFileSync } from 'node:fs'

export const vectors = JSON.parse(readFileSync(new URL('./discovery_vectors.json', import.meta.url), 'utf8'))

function push(bytes) {
  if (bytes.length <= 75) return Buffer.concat([Buffer.of(bytes.length), bytes])
  return Buffer.concat([Buffer.of(0x4c, bytes.length), bytes])
}

export function script(row, layout, lock = row.child, nonminimal = false) {
  const key = Buffer.from(lock, 'hex')
  const keyPush = nonminimal ? Buffer.concat([Buffer.of(0x4c, key.length), key]) : push(key)
  const p2pk = Buffer.concat([keyPush, Buffer.of(0xac)])
  const fields = [
    Buffer.from(row.tag), Buffer.from(row.identity, 'hex'), Buffer.from(row.url),
    Buffer.from(row.name), Buffer.from(row.signature, 'hex'),
  ].map(push)
  return layout === 'sdk'
    ? Buffer.concat([p2pk, ...fields, Buffer.of(109, 109, 117)])
    : Buffer.concat([...fields, Buffer.of(117, 109, 109), p2pk])
}

export function discoveryCases(bend, { list, items }) {
  const { shipSelf, slapSelf, shipAnyone, slapAnyone, wrongKeyId, localHttp, ambiguous } = vectors
  const sdk = { $: 'SdkAnyone' }
  const publicSelf = { $: 'Brc88Public' }
  const owner = { $: 'Brc88OwnedSelf', identity_private: list(Buffer.from(vectors.secret, 'hex')) }
  const nonOwner = { ...owner, identity_private: list(Buffer.concat([Buffer.alloc(31), Buffer.of(13)])) }
  const ship = { $: 'Ship' }
  const slap = { $: 'Slap' }
  const sat = [1, 0, 0, 0, 0, 0, 0, 0]
  const expected = row => [row.tag === 'SHIP' ? 'AuthenticatedShip' : 'AuthenticatedSlap', row.identity, row.url, row.name]
  function check(row, { mode = sdk, kind = ship, http = false, layout = 'sdk', scriptBytes = script(row, layout), sats = sat } = {}) {
    const result = bend.admit_discovery_output(kind, mode, http, {
      $: 'TxOutBytes', satoshis: list(sats), script_pubkey: list(scriptBytes),
    })
    if (result.$ === 'Fail') return result.error.$
    const { token } = result.value
    return [result.value.$, Buffer.from(items(token.identity_key)).toString('hex'), token.host_base_url, token.topic ?? token.service]
  }
  const owned = { mode: owner, layout: 'brc48' }
  const changedSig = Buffer.from(shipAnyone.signature, 'hex')
  changedSig[changedSig.length - 1] ^= 1
  const resplit = { ...ambiguous, url: ambiguous.url + 'tm_a', name: 'tm_b' }
  return [
    ['ship-sdk-signed', check(shipAnyone), expected(shipAnyone)],
    ['slap-sdk-signed', check(slapAnyone, { kind: slap }), expected(slapAnyone)],
    ['ship-brc88-owner-signed', check(shipSelf, owned), expected(shipSelf)],
    ['slap-brc88-owner-signed', check(slapSelf, { ...owned, kind: slap }), expected(slapSelf)],
    ['ship-brc88-public-self-unavailable', check(shipSelf, { ...owned, mode: publicSelf }), 'UnsupportedPublicSelfLink'],
    ['slap-brc88-public-self-unavailable', check(slapSelf, { ...owned, mode: publicSelf, kind: slap }), 'UnsupportedPublicSelfLink'],
    ['ship-brc88-does-not-use-anyone', check(shipAnyone, owned), 'DiscoveryLockMismatch'],
    ['ship-sdk-does-not-use-self', check(shipSelf), 'DiscoveryLockMismatch'],
    ['ship-wrong-owner', check(shipSelf, { ...owned, mode: nonOwner }), 'WrongOwnedIdentity'],
    ['ship-tag-mismatch', check(shipAnyone, { kind: slap }), 'InvalidDiscoveryFields'],
    ['ship-invalid-network-name', check({ ...shipAnyone, name: 'ls_coins' }), 'InvalidDiscoveryName'],
    ['slap-invalid-network-name', check({ ...slapAnyone, name: 'ls__coins' }, { kind: slap }), 'InvalidDiscoveryName'],
    ['ship-wrong-key-id', check(wrongKeyId), 'DiscoveryLockMismatch'],
    ['ship-rebound-to-root-lock', check(shipAnyone, { scriptBytes: script(shipAnyone, 'sdk', shipAnyone.identity) }), 'DiscoveryLockMismatch'],
    ['ship-changed-signature', check({ ...shipAnyone, signature: changedSig.toString('hex') }), 'DiscoverySignatureInvalid'],
    ['ship-changed-host', check({ ...shipAnyone, url: 'https://example.com/host' }), 'DiscoverySignatureInvalid'],
    ['ship-changed-service', check({ ...shipAnyone, name: 'tm_other' }), 'DiscoverySignatureInvalid'],
    ['ship-local-http-explicit', check(localHttp, { http: true }), expected(localHttp)],
    ['ship-local-http-production', check(localHttp), 'InvalidDiscoveryUrl'],
    ['ship-ambiguous-original-partition', check(ambiguous), 'AmbiguousDiscoveryFields'],
    ['ship-ambiguous-resplit-partition', check(resplit), 'AmbiguousDiscoveryFields'],
    ['ship-zero-satoshis', check(shipAnyone, { sats: Array(8).fill(0) }), 'InvalidDiscoveryValue'],
    ['ship-malformed-satoshis', check(shipAnyone, { sats: [1] }), 'InvalidDiscoveryValue'],
    ['ship-nonminimal-lock-push', check(shipAnyone, { scriptBytes: script(shipAnyone, 'sdk', shipAnyone.child, true) }), 'InvalidDiscoveryScript'],
    ['ship-trailing-opcode', check(shipAnyone, { scriptBytes: Buffer.concat([script(shipAnyone, 'sdk'), Buffer.of(0x51)]) }), 'InvalidDiscoveryScript'],
    ['ship-composite-scheme', check({ ...shipAnyone, url: 'https+bsvauth://overlay.example' }), 'InvalidDiscoveryUrl'],
    ['ship-missing-signature', check({ ...shipAnyone, signature: '' }), 'DiscoverySignatureInvalid'],
  ]
}
