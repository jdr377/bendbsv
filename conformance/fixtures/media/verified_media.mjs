export function mediaCases(bend, { list, items, u64 }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const None = { $: 'None' }
  const Some = value => ({ $: 'Some', value })

  const localRef = { $: 'Reference', tx: None, name: Some('clip.mp4') }
  const comp = { $: 'Component', reference: localRef, codec: { $: 'MP3' }, length: u64(16) }
  const reqOk = { $: 'MediaRange', reference: localRef, offset: u64(4), length: u64(6) }
  const reqOob = { $: 'MediaRange', reference: localRef, offset: u64(12), length: u64(6) }
  const chunk6 = [10, 20, 30, 40, 50, 60]
  const chunkBadByte = [256, 20, 30, 40, 50, 60]
  const chunkShort = [10, 20, 30, 40, 50]

  const txidHex = 'aa'.repeat(32)
  const chainRef = { $: 'Reference', tx: Some({ $: 'ChainReference', txid: txidHex, vout: Some(0) }), name: None }
  const chainSource = { $: 'Chain', tx: { $: 'ChainReference', txid: txidHex, vout: Some(0) }, name: None }
  const localSource = { $: 'Local', name: 'clip.mp4' }

  return [
    ['media-range-bytes-valid', unwrap(bend.verify_component_bytes_range(reqOk, comp, list(chunk6)), xs => items(xs)), chunk6],
    ['media-range-nonbyte-rejected', unwrap(bend.verify_component_bytes_range(reqOk, comp, list(chunkBadByte)), () => 'ok'), 'Invalid'],
    ['media-range-length-mismatch', unwrap(bend.verify_component_bytes_range(reqOk, comp, list(chunkShort)), () => 'ok'), 'Invalid'],
    ['media-range-oob-rejected', unwrap(bend.verify_component_bytes_range(reqOob, comp, list(chunk6)), () => 'ok'), 'Invalid'],
    ['media-checked-chain-nonbyte-rejected', unwrap(bend.checked_chain({ $: 'Done', value: list([256, ...Array(31).fill(0)]) }, None, None), () => 'ok'), 'Invalid'],
    ['media-resolve-chain-ref-valid', unwrap(bend.resolve_reference(chainRef), s => s.$), 'Chain'],
    ['media-chain-port-missing-dep', unwrap(bend.component_unavailable(chainSource), () => 'ok'), 'MissingDependency'],
    ['media-local-port-missing-dep', unwrap(bend.component_unavailable(localSource), () => 'ok'), 'MissingDependency'],
  ]
}
