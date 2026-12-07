import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from './mined_output.mjs'

// Exact three-transaction vectors from spv-package/generate_fixtures.py.
// Its independent Python oracle signs both inputs of each unmined transaction.
export function ancestryCases(bend, { list, u64 }) {
  const rows = readFileSync(new URL('../spv-package/fixtures.jsonl', import.meta.url), 'utf8')
  const fixtures = new Map(rows.trim().split(/\r?\n/).map(line => {
    const row = JSON.parse(line)
    return [row.id, row]
  }))
  const row = fixtures.get('spv-multi-hop-atomic-v2')
  const bytes = name => Buffer.from(fixtures.get(name).bytes, 'hex')
  const sha = b => createHash('sha256').update(b).digest()
  const id = b => sha(sha(b))
  const good = Buffer.from(row.bytes, 'hex')
  // The V2 fixture has a 78-byte BEEF header/BUMP prefix, a one-byte
  // record count, and raw transactions of 121, 432 and 248 bytes.
  const prefix = good.subarray(0, 36 + 78)
  const rootStart = prefix.length + 1
  const midStart = rootStart + 2 + 121
  const leafStart = midStart + 1 + 432
  const root = good.subarray(rootStart, midStart)
  const middle = good.subarray(midStart, leafStart)
  const last = good.subarray(leafStart)
  const raw = last.subarray(1)
  if (raw.length !== 248 || id(raw).toString('hex') !== row.expected.txid ||
      !id(root.subarray(2)).equals(middle.subarray(6, 38)) ||
      !id(middle.subarray(1)).equals(raw.subarray(5, 37))) throw Error('unexpected GASP ancestry fixture layout')
  const records = (...parts) => Buffer.concat([prefix, Buffer.from([parts.length]), ...parts])
  const header = Buffer.from(row.view.headers_hex[0], 'hex')
  const anchor = Buffer.from(row.view.anchor.id, 'hex')
  function scan({ bundle = good, tx = raw, advertised = id(tx), index = 0, trust = anchor, budget = 200 } = {}) {
    return bend.scan_inv({ $: 'InvOutpoint', txid: list(advertised), vout: index },
      { $: 'Some', value: list(tx) }, { $: 'Some', value: { $: 'AtomicAncestry', bytes: list(bundle) } },
      chainView(header, trust, Number(row.view.base_height), { list, u64 }), packagePolicy(u64, budget)).$
  }
  const damaged = bytes('spv-script-first-input-invalid')
  if (!id(damaged.subarray(-raw.length)).equals(damaged.subarray(4, 36))) throw Error('forged spend vector has wrong subject')
  function changedInput(index) {
    const tx = Buffer.from(raw)
    tx.writeUInt32LE(index, 5 + 32) // first input's vout; second input spends vout 1
    const bundle = records(root, middle, Buffer.concat([Buffer.from([0]), tx]))
    id(tx).copy(bundle, 4)
    return { tx, bundle }
  }
  const reversed = records(root, last, middle)
  const agreement = Buffer.concat([Buffer.from([2]), id(middle.subarray(1))])
  return [
    ['ancestry-two-hops', scan(), 'Accepted'],
    ['ancestry-v1', scan({ bundle: bytes('spv-multi-hop-atomic-v1') }), 'Accepted'],
    ['ancestry-missing-parent', scan({ bundle: records(root, last) }), 'Rejected'],
    ['ancestry-parent-after-child', scan({ bundle: reversed }), 'Rejected'],
    ['ancestry-duplicate-parent', scan({ bundle: records(root, middle, middle, last) }), 'Rejected'],
    ['ancestry-missing-parent-output', scan(changedInput(2)), 'Rejected'],
    ['ancestry-repeat-spent-output', scan(changedInput(1)), 'Rejected'],
    ['ancestry-txid-only-parent', scan({ bundle: records(root, agreement, last) }), 'Rejected'],
    ['ancestry-subject-substitution', scan({ tx: middle.subarray(1) }), 'Rejected'],
    ['ancestry-unknown-output', scan({ index: 1 }), 'Rejected'],
    ['ancestry-forged-spend', scan({ bundle: damaged, tx: damaged.subarray(-raw.length) }), 'Rejected'],
    ['ancestry-zero-script-budget', scan({ budget: 0 }), 'Rejected'],
    ['ancestry-untrusted-root', scan({ trust: null }), 'Rejected'],
    ['ancestry-other-anchor', scan({ trust: Buffer.alloc(32, 17) }), 'Rejected'],
    ['ancestry-trailing-data', scan({ bundle: [...good, 0] }), 'Rejected'],
    ['ancestry-nonbyte', scan({ bundle: [257, ...good.subarray(1)] }), 'Rejected'],
  ]
}
