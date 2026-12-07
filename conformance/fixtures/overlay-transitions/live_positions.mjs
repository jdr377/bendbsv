// BRC-193 sections 3 and 9. Byte-valued source IDs stand for distinct trusted
// adapter scopes. The fixed transaction ID is independent of the log position.
export function cases(bend, { list, items, u64 }) {
  const txid = list(Buffer.alloc(32, 4))
  const cursor = (source, generation, sequence) => ({ $: 'SourcePosition', source: list([source]), generation: u64(generation), sequence: u64(sequence) })
  const event = (source, generation, sequence) => ({ ...cursor(source, generation, sequence), $: 'OverlayEvent', txid })
  const a = cursor(1, 2, 10), b = cursor(2, 1, 90)
  function run(events, positions = [a, b], topic = 'tm_example') {
    const admission = { $: 'TopicAdmittance', topic, outputs_admit: list([0]), coins_retain: list([]), coins_removed: list([]) }
    const result = bend.advance_live_positions({ $: 'PositionBatch', admissions: list([admission]), events: list(events), positions: list(positions) })
    if (result.$ === 'Fail') return result.error.$
    return items(result.value).map(p => [items(p.source), p.generation, p.sequence])
  }
  const want = positions => positions.map(p => [items(p.source), p.generation, p.sequence])
  return [
    ['interleaved-gaps', run([event(1,2,12),event(2,1,91),event(1,2,15)]), want([cursor(1,2,15),cursor(2,1,91)])],
    ['new-source', run([event(3,0,0)]), want([a,b,cursor(3,0,0)])],
    ['reset', run([event(1,3,0)]), want([cursor(1,3,0),b])],
    ['high-word', run([event(1,2,4294967296)], [cursor(1,2,4294967295)]), want([cursor(1,2,4294967296)])],
    ['sequence-replay', run([event(1,2,10)]), 'Invalid'],
    ['retrograde-after-other-source', run([event(1,2,12),event(2,1,91),event(1,2,11)]), 'Invalid'],
    ['retired-generation', run([event(1,3,0),event(1,2,100)]), 'Invalid'],
    ['duplicate-checkpoint', run([event(1,2,12)],[a,a]), 'Invalid'],
    ['empty-batch', run([]), 'Invalid'],
    ['nonbyte-source', run([event(256,2,12)]), 'Invalid'],
    ['bad-txid', run([{...event(1,2,12), txid: list(Array(32).fill(256))}]), 'Invalid'],
    ['lookup-name-as-topic', run([event(1,2,12)], [a], 'ls_example'), 'Invalid'],
    ['double-underscore', run([event(1,2,12)], [a], 'tm__example'), 'Invalid'],
  ]
}
