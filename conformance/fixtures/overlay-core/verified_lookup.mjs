import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

export function lookupCases(bend, { list, items, u64 }) {
  const rows = readFileSync(new URL('../spv-package/fixtures.jsonl', import.meta.url), 'utf8').trim().split(/\r?\n/).map(JSON.parse)
  const fixtures = new Map(rows.map(row => [row.id, row]))
  const selected = fixtures.get('spv-multi-hop-beef-v2')
  const vector = id => Buffer.from(fixtures.get(id).bytes, 'hex')
  const ordinary = vector('spv-multi-hop-beef-v2')
  const ordinaryV1 = vector('spv-multi-hop-beef-v1')
  const atomic = vector('spv-multi-hop-atomic-v2')
  const atomicV1 = vector('spv-multi-hop-atomic-v1')
  const forged = vector('spv-script-first-input-invalid')
  // The independently serialized BUMP carries the mined funding txid at offset 12.
  const funding = ordinary.subarray(12, 44)
  const subject = Buffer.from(selected.expected.txid, 'hex')
  const wireId = id => Buffer.from(id).reverse()
  const header = Buffer.from(selected.view.headers_hex[0], 'hex')
  const anchor = Buffer.from(selected.view.anchor.id, 'hex')
  const trust = key => chainView(header, key, Number(selected.view.base_height), { list, u64 })
  const policy = packagePolicy(u64)
  const some = value => ({ $: 'Some', value: list(value) })
  const none = { $: 'None' }
  const regular = (bytes = ordinary, index = 0, context = none) => ({
    $: 'LookupOutput', beef: list(bytes), output_index: index, context,
  })
  const entry = (id = wireId(subject), index = 0, context = none) => ({
    $: 'LookupCompactEntry', txid: list(id), output_index: index, context,
  })
  const hex = value => Buffer.from(items(value)).toString('hex')
  function outcome(result) {
    if (result.$ === 'Fail') {
      const kinds = []
      for (let error = result.error; error; error = error.error) kinds.push(error.$)
      return kinds.join('/')
    }
    return items(result.value).map(value => [
      hex(value.txid), value.output_index, hex(value.output.satoshis),
      hex(value.output.script_pubkey), value.context.$ === 'None' ? null : hex(value.context.value),
    ])
  }
  const outputList = (outputs, chain = trust(anchor)) =>
    outcome(bend.verify_lookup_answer({ $: 'LookupOutputList', outputs: list(outputs) }, chain, policy))
  const compact = (outputs, bytes = ordinary, count = outputs.length) =>
    outcome(bend.verify_lookup_answer({ $: 'LookupCompact', count, outputs: list(outputs), shared_beef: list(bytes) }, trust(anchor), policy))
  const fromWire = (bytes, max_outputs = 16, max_context_bytes = 16) => outcome(bend.verify_compact_lookup_answer(
    list(bytes), { $: 'CompactLookupLimits', max_outputs, max_context_bytes }, trust(anchor), policy))
  const compactWire = Buffer.concat([Buffer.from([2]), wireId(funding), Buffer.from([0, 0]),
    wireId(subject), Buffer.from([0, 3, 0, 128, 255]), ordinary])
  const fundingOutput = [funding.toString('hex'), 0, '8813000000000000', '76a914751e76e8199196d454941c45d1b3a323f1433bd688ac', null]
  const subjectOutput = [subject.toString('hex'), 0, 'ec2c000000000000', '51', null]
  const withContext = [...subjectOutput.slice(0, -1), '0080ff']
  const emptyBeef = Buffer.from([2, 0, 190, 239, 0, 0])
  function submit(bytes, includesOffchain = false) {
    const parsed = bend.submit_body(list(bytes), includesOffchain)
    if (parsed.$ === 'Fail') return parsed.error.$
    const { beef, off_chain } = parsed.value
    return [hex(beef), off_chain ? hex(off_chain) : null]
  }
  // The synthetic two-hop BEEF fixture fits CompactSize's uint16 form.
  const length = Buffer.of(253, ordinaryV1.length & 255, ordinaryV1.length >>> 8)
  const framed = Buffer.concat([length, ordinaryV1, Buffer.of(0, 255)])
  return [
    ['submit-beef-v1', submit(ordinaryV1), [ordinaryV1.toString('hex'), null]],
    ['submit-atomic-v2', submit(atomic), [atomic.toString('hex'), null]],
    ['submit-length-prefixed-v1', submit(framed, true), [ordinaryV1.toString('hex'), '00ff']],
    ['submit-nonbyte-beef', submit([...ordinary.subarray(0, 4), 256, ...ordinary.subarray(5)]), 'BadBeef'],
    ['submit-malformed-topic', bend.topics_ok(list(['tm_bad__name'])), false],
    ['lookup-malformed-service', bend.lookup_request_ok('ls_').error.$, 'BadLookupPrefix'],
    ['lookup-output-beef-v2', outputList([regular()]), [subjectOutput]],
    ['lookup-output-beef-v1', outputList([regular(ordinaryV1)]), [subjectOutput]],
    ['lookup-output-atomic-v2', outputList([regular(atomic)]), [subjectOutput]],
    ['lookup-output-atomic-v1-context', outputList([regular(atomicV1, 0, some([0, 128, 255]))]), [withContext]],
    ['lookup-output-empty', outputList([]), []],
    ['lookup-output-invalid-second-entry', outputList([regular(), regular(ordinary, 1)]), 'MissingLookupOutput'],
    ['lookup-output-untrusted-anchor', outputList([regular()], trust(null)), 'LookupPackageFailed/UntrustedAnchor'],
    ['lookup-output-forged-spend', outputList([regular(forged)]), 'LookupPackageFailed/ScriptInvalid'],
    ['lookup-output-trailing-package', outputList([regular([...ordinary, 0])]), 'LookupPackageFailed/WireFailure/Trailing'],
    ['lookup-output-fake-package-prefix', outputList([regular(ordinary.subarray(0, 4))]), 'LookupPackageFailed/WireFailure/Truncated'],
    ['lookup-output-nonbyte-context', outputList([regular(ordinary, 0, some([256]))]), 'InvalidLookupContext'],
    ['lookup-compact-resolves-both-transactions', compact([entry(wireId(funding)), entry(wireId(subject), 0, some([0, 128, 255]))]), [fundingOutput, withContext]],
    ['lookup-compact-missing-transaction', compact([entry(Buffer.alloc(32, 255))]), 'MissingLookupTransaction'],
    ['lookup-compact-reversed-transaction-id', compact([entry(subject)]), 'MissingLookupTransaction'],
    ['lookup-compact-invalid-id-byte', compact([entry([256, ...subject.subarray(1)])]), 'InvalidLookupAnswer/CompactTxid'],
    ['lookup-compact-missing-output', compact([entry(wireId(subject), 1)]), 'MissingLookupOutput'],
    ['lookup-compact-count-mismatch', compact([entry()], ordinary, 2), 'InvalidLookupAnswer/CompactCount'],
    ['lookup-compact-bad-beef-prefix', compact([entry()], [0]), 'InvalidLookupAnswer/BadBeef'],
    ['lookup-compact-empty', fromWire([0, ...emptyBeef]), []],
    ['lookup-compact-wire', fromWire(compactWire), [fundingOutput, withContext]],
    ['lookup-compact-count-limit', fromWire(compactWire, 1), 'LookupCompactLimit'],
    ['lookup-compact-context-limit', fromWire(compactWire, 16, 2), 'LookupCompactLimit'],
    ['lookup-compact-truncated-txid', fromWire([1, 2, 0]), 'LookupCompactRead/UnexpectedEof'],
    ['lookup-compact-nonminimal-count', fromWire([253, 1, 0, ...compactWire.subarray(1)]), 'LookupCompactNumber/NonMinimal'],
    ['lookup-compact-index-overflow', fromWire([1, ...wireId(subject), 255, 0, 0, 0, 0, 1, 0, 0, 0]), 'LookupCompactOverflow'],
    ['lookup-compact-nonbyte-wire', fromWire([256, ...compactWire.subarray(1)]), 'LookupCompactRead/BadByte'],
  ]
}
