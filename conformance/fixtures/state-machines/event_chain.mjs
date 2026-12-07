import { createHash } from 'node:crypto'

// Local event encoding under BRC-60's hash-chain discussion. Node supplies
// both SHA-256 rounds and writes the 64-bit sequence independently of Bend.
export function cases(bend, { list, u64 }) {
  const seed = Buffer.alloc(32, 1)
  const payload = Buffer.alloc(32, 2)
  const first = { id: [0, 253], previous: seed, payload, seq: 1 }
  function digest({ id, previous, payload, seq }) {
    const sequence = Buffer.alloc(8)
    sequence.writeBigUInt64LE(BigInt(seq))
    const sha = bytes => createHash('sha256').update(bytes).digest()
    return sha(sha(Buffer.concat([Buffer.from(id), sequence, previous, payload])))
  }
  const mid = digest(first)
  const second = { id: [128], previous: mid, payload, seq: 4294967297 }
  const head = digest(second)
  function run(events, head, predecessor = seed) {
    const entries = events.map(e => ({
      $: 'StateEvent', event_id: list(e.id), prev_hash: list(e.previous),
      payload_hash: list(e.payload), sequence: u64(e.seq),
    }))
    return bend.event_chain_valid({ $: 'StateEventChain', events: list(entries), head_hash: list(head) }, list(predecessor))
  }
  const original = { id: seed, previous: seed, payload: seed, seq: 1 }
  return [
    ['single-event', run([original], digest(original)), true],
    ['two-events', run([first, second], head), true],
    ['empty-at-seed', run([], seed), true],
    ['empty-bad-head', run([], payload), false],
    ['empty-malformed', run([], [], []), false],
    ['payload-as-head', run([original], seed), false],
    ['id-changed', run([{ ...first, id: [253, 0] }, second], head), false],
    ['sequence-changed', run([first, { ...second, seq: 4294967298 }], head), false],
    ['payload-changed', run([first, { ...second, payload: seed }], head), false],
    ['wrong-input-anchor', run([first], mid, payload), false],
    ['payload-as-previous', run([first, { ...second, previous: payload }], head), false],
    ['equal-sequence', run([first, { ...second, seq: 1 }], digest({ ...second, seq: 1 })), false],
    ['zero-sequence', run([{ ...first, seq: 0 }], digest({ ...first, seq: 0 })), false],
    ['nonbyte-id', run([{ ...first, id: [256, 253] }], mid), false],
    ['nonbyte-head', run([], Array(32).fill(256), Array(32).fill(256)), false],
  ]
}
