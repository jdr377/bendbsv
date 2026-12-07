import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

// Reuse the repository's Bitcoin genesis vector. Its TSC envelope contains
// the full coinbase and 80-byte header. Independently encode a BRC-74 BUMP.
export function packagePolicy(u64, budget = 200) {
  return {
    $: 'PackagePolicy', script: { $: 'Policy', chronicle_enabled: false, nullfail: false, require_low_s: true, null_dummy: true },
    budget_per_script: budget, finality: { $: 'UnspecifiedFinality' }, minimum_tx_fee: u64(1),
    fork_id_enabled: true, ignore_chronicle: false,
  }
}

export function chainView(bytes, anchor, height, { list, u64 }) {
  const block = {
    $: 'BlockHeader', version: bytes.readUInt32LE(0), prev_block: list(bytes.subarray(4, 36)),
    merkle_root: list(bytes.subarray(36, 68)), timestamp: bytes.readUInt32LE(68),
    bits: bytes.readUInt32LE(72), nonce: bytes.readUInt32LE(76),
  }
  const trust = anchor ? { $: 'Anchor', anchor: { $: 'TrustedAnchor', height: u64(height), header_id: list(anchor) } } : { $: 'NoAnchor' }
  return { $: 'ChainView', base_height: u64(height), headers: list([block]), anchor: trust }
}

export function cases(bend, { list, u64 }) {
  const rows = readFileSync(new URL('../wire/fixtures.jsonl', import.meta.url), 'utf8')
  const genesis = rows.trim().split(/\r?\n/).map(line => JSON.parse(line))
    .find(row => row.id === 'tsc-root-genesis-full-tx-singleton')
  const tsc = Buffer.from(genesis.args[0], 'hex')
  const raw = tsc.subarray(3, 3 + tsc[2])
  const header = tsc.subarray(3 + raw.length, -1)
  const sha = bytes => createHash('sha256').update(bytes).digest()
  const digest = bytes => sha(sha(bytes))
  const id = Buffer.from(genesis.expected.value, 'hex')
  if (header.length !== 80 || !digest(raw).equals(id) || !header.subarray(36, 68).equals(id)) {
    throw Error('unexpected genesis wire vector')
  }
  const proof = Buffer.concat([Buffer.from([0, 1, 1, 0, 2]), id])
  const maybe = bytes => bytes == null ? { $: 'None' } : { $: 'Some', value: list(bytes) }
  const view = (bytes = header, anchor = digest(bytes)) => chainView(bytes, anchor, 0, { list, u64 })
  const outpoint = (txid, vout) => ({ $: 'InvOutpoint', txid: list(txid), vout })
  function scan({ tx = raw, path = proof, txid = id, vout = 0, chain = view() } = {}) {
    const attachment = path == null ? { $: 'None' } : { $: 'Some', value: { $: 'MinedBump', bytes: list(path) } }
    return bend.scan_inv(outpoint(txid, vout), maybe(tx), attachment, chain, packagePolicy(u64)).$
  }
  const altered = Buffer.from(raw)
  altered.writeUInt32LE(1, raw.length - 4)
  const badNonce = Buffer.from(header)
  badNonce.writeUInt32LE(0, 76)
  const badHash = [256, ...id.subarray(1)]
  function shape(point, metadata, spent, tx = null, path = null, kind = 'MinedBump') {
    const attachment = path == null ? { $: 'None' } : { $: 'Some', value: { $: kind, bytes: list(path) } }
    const result = bend.inv_ok({ $: 'InvRecord', outpoint: point, raw_tx: maybe(tx), proof: attachment,
      metadata: maybe(metadata), spent: list(spent) })
    return result.$ === 'Done' ? result.value.$ : result.error.$
  }
  const point = outpoint(id, 0)
  const spent = (prev, hash) => ({ $: 'InvSpentInput', prev, metadata_hash: list(hash) })
  return [
    ['inv-scan-accepted', scan(), 'Accepted'],
    ['inv-scan-rejected-unanchored', scan({ chain: view(header, null) }), 'Rejected'],
    ['inv-scan-rejected-invalid-proof', scan({ path: proof.subarray(0, -1) }), 'Rejected'],
    ['inv-scan-rejected-unavailable', scan({ path: null }), 'Rejected'],
    ['missing-transaction', scan({ tx: null }), 'Rejected'],
    ['advertised-txid-mismatch', scan({ txid: digest(altered) }), 'Rejected'],
    ['proof-for-another-transaction', scan({ tx: altered, txid: digest(altered) }), 'Rejected'],
    ['output-index-past-end', scan({ vout: 1 }), 'Rejected'],
    ['raw-trailing-byte', scan({ tx: [...raw, 0] }), 'Rejected'],
    ['nonbyte-raw', scan({ tx: [257, ...raw.subarray(1)] }), 'Rejected'],
    ['nonbyte-path', scan({ path: [256, ...proof.subarray(1)] }), 'Rejected'],
    ['nonbyte-txid', scan({ txid: badHash }), 'Rejected'],
    ['wrong-anchor', scan({ chain: view(header, id) }), 'Rejected'],
    ['insufficient-header-work', scan({ chain: view(badNonce) }), 'Rejected'],
    ['shape-outpoint-domain', shape(outpoint(badHash, 0), null, []), 'OutpointTxid'],
    ['shape-metadata-domain', shape(point, badHash, []), 'MetadataHash'],
    ['shape-spent-id-domain', shape(point, null, [spent(outpoint(badHash, 0), id)]), 'SpentTxid'],
    ['shape-spent-hash-domain', shape(point, null, [spent(point, badHash)]), 'SpentMetadataHash'],
    ['shape-attachments-valid-octets', shape(point, null, [], raw, proof), 'InvOk'],
    ['shape-nonbyte-raw-attachment', shape(point, null, [], [256], proof), 'RawTransactionBytes'],
    ['shape-nonbyte-mined-attachment', shape(point, null, [], raw, [256]), 'ProofBytes'],
    ['shape-nonbyte-atomic-attachment', shape(point, null, [], raw, [256], 'AtomicAncestry'), 'ProofBytes'],
  ]
}
