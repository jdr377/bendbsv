export function basicCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const stack = list(['a', 'b', 'c', 'd'])
  const compiled = bend.compile_source({ $: 'Standalone' }, stack, '10 d = a + b / c')
  const scriptBytes = items(compiled.value.script)
  const Some = value => ({ $: 'Some', value })

  return [
    ['basic-compile-sec6-valid', compiled.$, 'Done'],
    ['basic-decompile-sec6-roundtrip', unwrap(bend.decompile(list(scriptBytes), Some(stack)), v => v.listing), '10 d = a + b / c'],
    ['basic-decompile-nonbyte-rejected', unwrap(bend.decompile(list([256, ...scriptBytes.slice(1)]), Some(stack)), () => 'ok'), 'Invalid'],
    ['basic-decompile-truncated-rejected', unwrap(bend.decompile(list([0x04, 0x01]), Some(stack)), () => 'ok'), 'Invalid'],
    ['basic-compile-dim-standalone-rejected', unwrap(bend.compile_source({ $: 'Standalone' }, stack, '10 DIM X(4)'), () => 'ok'), 'Invalid'],
    ['basic-publish-port-missing-dep', bend.publish_port().$, 'MissingDependency'],
  ]
}
