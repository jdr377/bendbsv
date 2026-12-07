export function receiveDiscoveryBoundaryCases(bend, { list, u64 }) {
  const source_id = list([255])
  const state = { $: 'DiscoverySourceState', source_id, generation: u64(1), next_cursor: u64(1), seen_outpoints: list([]) }
  const event = { $: 'DeliveredEvent', source_id, generation: u64(1), cursor: u64(1), outpoint: list([1]), satoshis: u64(1) }
  const decide = (patch, statePatch) => bend.decide_delivery_str(bend.decide_delivery({ ...event, ...patch }, { ...state, ...statePatch }))
  return [
    ['receive-discovery-valid-event', decide({}), 'accept'],
    ['receive-discovery-matching-nonbyte-source', decide({ source_id: list([256]) }, { source_id: list([256]) }), 'reject:malformed-event'],
    ['receive-discovery-nonbyte-outpoint', decide({ outpoint: list([256]) }), 'reject:malformed-event'],
  ]
}
