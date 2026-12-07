export function commandsCases(bend, { list }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const None = { $: 'None' }
  const Local = { $: 'LocalComposer' }
  const Literal = { $: 'LiteralInput' }
  const utf8 = s => list(Buffer.from(s, 'utf8'))

  const parsedReceipt = bend.parse_utf8(Local, utf8('/receipt'), None, list([]))
  const dispatchOutcome = bend.unavailable_dispatch(parsedReceipt.value)

  return [
    ['cmd-utf8-receipt-valid', unwrap(parsedReceipt, v => v.$), 'Request'],
    ['cmd-utf8-escaped-slash-chat', unwrap(bend.parse_utf8(Local, utf8('//receipt'), None, list([])), v => `${v.$}:${v.text}`), 'Chat:/receipt'],
    ['cmd-utf8-literal-never-executes', unwrap(bend.parse_utf8(Literal, utf8('/receipt'), None, list([])), v => `${v.$}:${v.text}`), 'Chat:/receipt'],
    ['cmd-utf8-nonbyte-rejected', unwrap(bend.parse_utf8(Local, list([256, 47, 104]), None, list([])), () => 'ok'), 'Invalid'],
    ['cmd-utf8-invalid-utf8-rejected', unwrap(bend.parse_utf8(Local, list([0xff, 0xfe]), None, list([])), () => 'ok'), 'Invalid'],
    ['cmd-utf8-multiline-rejected', unwrap(bend.parse_utf8(Local, utf8('/help\nextra'), None, list([])), () => 'ok'), 'Invalid'],
    ['cmd-utf8-unknown-verb-unsupported', unwrap(bend.parse_utf8(Local, utf8('/nosuchverb'), None, list([])), () => 'ok'), 'Unsupported'],
    ['cmd-dispatch-port-missing-dep', `${dispatchOutcome.$}/${dispatchOutcome.reason.$}`, 'DispatchError/MissingDependency'],
  ]
}
