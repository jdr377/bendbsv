export function receiveDiscoveryBoundaryCases(bend, { list, u64 }) {
  const source_id = list([255])
  const state = { $: 'DiscoverySourceState', source_id, generation: u64(1), next_cursor: u64(1), seen_outpoints: list([]) }
  const event = { $: 'DeliveredEvent', source_id, generation: u64(1), cursor: u64(1), outpoint: list([1]), satoshis: u64(1) }
  const decide = (patch, statePatch) => bend.decide_delivery_str(bend.decide_delivery({ ...event, ...patch }, { ...state, ...statePatch }))
  // BRC-155 discover, unsee and local cursor policy. The adapter reports
  // the result only after verified internalization and durable storage.
  const verified = { $: 'InternalizedDurably' }
  const failed = { $: 'VerificationFailed' }
  const lost = { $: 'PersistenceFailed' }
  const pending = bend.decide_delivery(event, state)
  const finish = (s, result) => bend.finish_delivery(event, s, result)
  const afterFailure = finish(finish(state, failed), lost)
  const ack = finish(afterFailure, verified)
  const committed = { ...state, next_cursor: u64(2), seen_outpoints: list([event.outpoint]) }
  const op = list(Buffer.from('ab'.repeat(32) + '.7'))
  const entry = (index, active, seen = []) => ({ $: 'ReceiptEntry', index: u64(index), active, seen: list(seen) })
  const snapshot = (seen = []) => ({ $: 'ReceiptState', next_index: u64(3),
    entries: list([entry(0, true), entry(1, true, seen), entry(2, false)]) })
  const original = snapshot()
  const ingest = (s, r, index = 1) => bend.discover(s, u64(index), op, r)
  const retry = ingest(ingest(original, failed), lost)
  const credited = ingest(retry, verified)
  const detached = bend.unsee(credited, u64(1), op)
  const prunedWithSeen = { $: 'ReceiptState', next_index: u64(3),
    entries: list([entry(0, true), entry(1, true), entry(2, false, [op])]) }
  const resurrected = bend.unsee(prunedWithSeen, u64(2), op)
  const expectedResurrected = { $: 'ReceiptState', next_index: u64(3),
    entries: list([entry(0, true), entry(1, true), entry(2, true, [])]) }
  return [
    ['delivery-pending-only', pending, { $: 'Accept', pending: event }],
    ['delivery-verification-failure', finish(state, failed), state],
    ['delivery-storage-failure', afterFailure, state],
    ['delivery-retry', ack, committed],
    ['delivery-repeat-completion', finish(ack, verified), committed],
    ['delivery-stale-completion', finish({ ...state, generation: u64(2) }, verified), { ...state, generation: u64(2) }],
    ['discovery-failed-verification', ingest(original, failed), original],
    ['discovery-failed-persistence', retry, original],
    ['discovery-retry-credit-once', credited, snapshot([op])],
    ['discovery-duplicate-ineligible', bend.can_discover(credited, u64(1), op), false],
    ['discovery-replay', ingest(credited, verified), snapshot([op])],
    ['discovery-other-address', bend.can_discover(credited, u64(0), op), true],
    ['discovery-pruned', ingest(original, verified, 2), original],
    ['discovery-unknown', ingest(original, verified, 3), original],
    ['discovery-unsee-other', bend.unsee(credited, u64(0), op), snapshot([op])],
    ['discovery-detach', detached, original],
    ['discovery-rediscover', ingest(detached, verified), snapshot([op])],
    ['discovery-unsee-pruned-resurrects', resurrected, expectedResurrected],
    ['discovery-unsee-pruned-rediscover', bend.can_discover(resurrected, u64(2), op), true],
    ['discovery-unsee-pruned-absent-stays-pruned', bend.unsee(original, u64(2), op), original],
    ['receive-discovery-valid-event', decide({}), 'accept'],
    ['receive-discovery-matching-nonbyte-source', decide({ source_id: list([256]) }, { source_id: list([256]) }), 'reject:malformed-event'],
    ['receive-discovery-nonbyte-outpoint', decide({ outpoint: list([256]) }), 'reject:malformed-event'],
  ]
}
