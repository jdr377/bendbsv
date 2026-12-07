// BRC-171 section 10 prints these raw locking-script segments. Its fd0003
// prefix belongs to the full 768-byte scriptCode field, outside the raw script.
export function layoutCases(bend, { list, items }) {
  const prefix = [1, 80, 1, 1, 1, 6]
  const suffix = [81, 82, 147, 135]
  const field = (name, width, value, kind = 'NumericField') => ({
    $: 'StateField', name: list([name]), width, kind: { $: kind }, value: list(value),
  })
  const fields = [field(1, 1, [2]), field(2, 4, [41, 0, 0, 0])]
  const body = [1, 2, 4, 41, 0, 0, 0]
  const state = (script, fs = fields, header = prefix) => ({
    $: 'CovenantState', fields: list(fs), version: 1, prefix: list(header), locking_script: list(script),
  })
  const check = (bytes, fs, header) => bend.covenant_state_valid(state(bytes, fs, header))
  const rebuild = (s, values) => {
    const r = bend.rebuild_covenant_state(s, list(values.map(list)))
    return r.$ === 'Done' ? items(r.value) : r.error.$
  }
  const source = [...prefix, ...body, ...suffix], counter = state(source)
  const opaque = [field(3, 2, [0, 128], 'OpaqueField')]
  const wide = Array(75).fill(255)
  return [
    ['read-counter', check(source), true],
    ['rewrite-counter', rebuild(counter, [[2], [42, 0, 0, 0]]), [...prefix, 1, 2, 4, 42, 0, 0, 0, ...suffix]],
    ['layout-roundtrip', rebuild(counter, [[2], [41, 0, 0, 0]]), source],
    ['opaque-high-bit', rebuild(state([2, 0, 128, 81], opaque, []), [[128, 0]]), [2, 128, 0, 81]],
    ['direct-75', check([75, ...wide], [field(4, 75, wide)], []), true],
    ['wrong-push-at-offset', check([...prefix, 1, 2, 3, 41, 0, 0, 0, ...suffix]), false],
    ['skip-counterfeit-prefix', check([0, ...source]), false],
    ['reject-pushdata1', check([...prefix, 76, 1, 2, ...body.slice(2)]), false],
    ['truncated-last-field', check([...prefix, ...body.slice(0, -1)]), false],
    ['wrong-old-value', rebuild(state([...prefix, 1, 3, ...body.slice(2)]), [[2], [42, 0, 0, 0]]), 'Invalid'],
    ['nonbyte-suffix', check([...source, 256]), false],
    ['oversized-replacement', rebuild(counter, [[2], [42, 0, 0, 0, 0]]), 'Invalid'],
    ['missing-replacement', rebuild(counter, [[2]]), 'Invalid'],
    ['empty-schema', check(source, []), false],
  ]
}
