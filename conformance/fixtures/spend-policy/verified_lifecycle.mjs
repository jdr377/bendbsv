import vectors from './lifecycle_vectors.json' with { type: 'json' }

// Fixed OpenSSL signatures from public test scalars. Independent Node crypto
// wrote the canonical JSON, derived the BRC-42 child and hashed the raw root.
export function lifecycleCases(bend, { list, u64 }) {
  const octets = hex => Buffer.from(hex, 'hex')
  const mainnet = { $: 'LifecycleMainnet' }
  const testnet = { $: 'LifecycleTestnet' }
  const never = { $: 'LifecycleNever' }
  const root = octets(vectors.rawRoot)
  const signer = octets(vectors.signer)
  const anchor = { $: 'Outpoint', txid: list(octets(vectors.anchor)), vout: 3 }
  const statement = { $: 'LifecycleStatement', network: mainnet, root_txid: list(octets(vectors.rootID)), anchor, mode: never }
  const check = ({ vector = vectors.never, fields = {}, raw = root, identity = signer,
    trusted = signer, net = mainnet, wire = Buffer.from(vector.statement), der = octets(vector.low) } = {}) => {
    const result = bend.verify_lifecycle_statement({ ...statement, ...fields }, list(wire), list(raw),
      list(identity), list(der), net, list(trusted))
    return result.$ === 'Done' ? result.value.mode.$ : result.error.$
  }
  return [
    ['lifecycle-published-framing-never', check(), 'LifecycleNever'],
    ['lifecycle-high-s', check({ der: octets(vectors.never.high) }), 'LifecycleNever'],
    ['lifecycle-safe-integer-timestamp', check({ vector: vectors.finite, net: testnet,
      fields: { network: testnet, mode: { $: 'LifecycleTimestamp', at: u64(Number.MAX_SAFE_INTEGER) } } }), 'LifecycleTimestamp'],
    ['lifecycle-blockheight', check({ vector: vectors.height,
      fields: { mode: { $: 'LifecycleBlockheight', height: u64(888888) } } }), 'LifecycleBlockheight'],
    ['lifecycle-unsafe-integer', check({ fields: { mode: { $: 'LifecycleTimestamp', at: u64(Number.MAX_SAFE_INTEGER + 1) } } }), 'LifecycleInvalidStatement'],
    ['lifecycle-wrong-network', check({ net: testnet }), 'LifecycleWrongNetwork'],
    ['lifecycle-noncanonical-even-signed', check({ vector: vectors.noncanonical }), 'LifecycleNoncanonical'],
    ['lifecycle-duplicate-even-signed', check({ vector: vectors.duplicate }), 'LifecycleNoncanonical'],
    ['lifecycle-unknown-field', check({ wire: Buffer.from(vectors.never.statement.replace('}', ',"other":false}')) }), 'LifecycleNoncanonical'],
    ['lifecycle-untrusted-signer', check({ trusted: octets(vectors.other) }), 'LifecycleWrongSigner'],
    ['lifecycle-invalid-sec', check({ identity: [2], trusted: [2] }), 'LifecycleWrongSigner'],
    ['lifecycle-identity-key-is-not-child', check({ der: octets(vectors.identitySignature) }), 'LifecycleBadSignature'],
    ['lifecycle-der-trailing-data', check({ der: [...octets(vectors.never.low), 0] }), 'LifecycleBadSignature'],
    ['lifecycle-der-nonbyte', check({ der: [256, ...octets(vectors.never.low).subarray(1)] }), 'LifecycleBadSignature'],
    ['lifecycle-tampered-signature', check({ der: octets(vectors.never.low.replace(/..$/, x => x === '00' ? '01' : '00')) }), 'LifecycleBadSignature'],
    ['lifecycle-root-transaction-nonbyte', check({ raw: [256, ...root.subarray(1)] }), 'LifecycleInvalidRoot'],
    ['lifecycle-root-transaction-trailing', check({ raw: [...root, 0] }), 'LifecycleInvalidRoot'],
    ['lifecycle-signed-wrong-root', check({ vector: vectors.otherRoot, fields: { root_txid: list(Buffer.alloc(32, 9)) } }), 'LifecycleWrongRoot'],
    ['lifecycle-signed-wrong-anchor-index', check({ vector: vectors.wrongIndex, fields: { anchor: { ...anchor, vout: 4 } } }), 'LifecycleMissingAnchor'],
    ['lifecycle-statement-nonbyte', check({ wire: [256, ...Buffer.from(vectors.never.statement).subarray(1)] }), 'LifecycleNoncanonical'],
  ]
}
