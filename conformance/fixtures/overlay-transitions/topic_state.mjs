import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

// The SPV corpus's Python oracle constructs and signs two unmined hops.
// Both inputs of the final 248-byte transaction spend the intermediate tx.
export function topicStateCases(bend, { list, u64 }) {
  const rows = readFileSync(new URL('../spv-package/fixtures.jsonl', import.meta.url), 'utf8')
    .trim().split(/\r?\n/).map(line => JSON.parse(line))
  const get = name => rows.find(r => r.id === name)
  const row = get('spv-multi-hop-atomic-v2')
  const packageBytes = Buffer.from(row.bytes, 'hex')
  const raw = packageBytes.subarray(-248)
  const sha = b => createHash('sha256').update(b).digest()
  const id = sha(sha(raw))
  if (id.toString('hex') !== row.expected.txid) throw Error('unexpected overlay fixture subject')
  const parent = raw.subarray(5, 37)
  const alien = Buffer.alloc(32, 17)
  const topic = 'tm_example'
  const point = (txid, vout) => ({ $: 'Outpoint', txid: list(txid), vout })
  const a = point(parent, 0), b = point(parent, 1), other = point(alien, 2), child = point(id, 0)
  const cursor = seq => ({ $: 'SourcePosition', source: list([7]), generation: u64(1), sequence: u64(seq) })
  const coins = (live, retained = [], spent = []) => ({ $: 'TopicCoins', live: list(live), retained: list(retained), spent: list(spent) })
  const initial = coins([a, b, other])
  const snapshot = { $: 'TopicState', topic, coins: initial, positions: list([cursor(3)]) }
  const header = Buffer.from(row.view.headers_hex[0], 'hex')
  const anchor = Buffer.from(row.view.anchor.id, 'hex')
  function run({ state = snapshot, bundle = packageBytes, bytes = raw, event = id, subject = id,
    name = topic, seq = 4, admit = [0], retain = [0], remove = [0, 1], trust = anchor } = {}) {
    const submission = { $: 'Submission', raw_tx: list(bytes), beef: list(bundle),
      event: { ...cursor(seq), $: 'OverlayEvent', txid: list(event) } }
    const decision = { $: 'TopicDecision', subject: list(subject), instructions: {
      $: 'TopicAdmittance', topic: name, outputs_admit: list(admit), coins_retain: list(retain), coins_removed: list(remove),
    } }
    const r = bend.apply_live_transition(state, submission, decision, chainView(header, trust, 1000, { list, u64 }), packagePolicy(u64))
    return r.$ === 'Done' ? r.value : r.error.$
  }
  const expected = book => ({ ...snapshot, coins: book, positions: list([cursor(4)]) })
  const accepted = expected(coins([child, other], [a], [b, a]))
  const bare = Buffer.from(get('spv-multi-hop-beef-v2').bytes, 'hex')
  const v1 = Buffer.from(get('spv-multi-hop-beef-v1').bytes, 'hex')
  return [
    ['admit-evict-retain', run(), accepted],
    ['plain-beef-submission', run({ bundle: bare }), accepted],
    ['v1-beef-submission', run({ bundle: v1 }), accepted],
    ['decline-all-outputs', run({ admit: [] }), expected(coins([other], [a], [b, a]))],
    ['optional-removed-list', run({ retain: [], remove: [] }), expected(coins([child, other], [], [b, a]))],
    ['late-invalid-input', run({ state: { ...snapshot, coins: coins([a, other]) } }), 'InvalidState'],
    ['conflicting-spend', run({ state: accepted, seq: 5 }), 'InvalidState'],
    ['spent-output-readmission', run({ state: { ...snapshot, coins: coins([a, b], [], [child]) } }), 'InvalidState'],
    ['duplicate-admission', run({ admit: [0, 0] }), 'PositionFailure'],
    ['invalid-output-index', run({ admit: [1] }), 'InvalidState'],
    ['invalid-retention-index', run({ retain: [2] }), 'InvalidState'],
    ['invalid-removal-index', run({ remove: [2] }), 'InvalidState'],
    ['wrong-decision-subject', run({ subject: parent }), 'InvalidState'],
    ['wrong-event-subject', run({ event: parent }), 'InvalidState'],
    ['changed-raw-subject', run({ bytes: Buffer.concat([raw.subarray(0, -1), Buffer.from([1])]) }), 'InvalidState'],
    ['unhosted-topic', run({ name: 'tm_other' }), 'InvalidState'],
    ['untrusted-package', run({ trust: null }), 'EvidenceFailure'],
    ['stale-event', run({ seq: 3 }), 'PositionFailure'],
    ['duplicate-live-snapshot', run({ state: { ...snapshot, coins: coins([a, a]) } }), 'InvalidState'],
    ['unspent-history-snapshot', run({ state: { ...snapshot, coins: coins([a, b], [other], []) } }), 'InvalidState'],
  ]
}
