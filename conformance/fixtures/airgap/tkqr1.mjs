import { createHash } from 'node:crypto'

// BRC-225 sections 2-7. The pin publishes full frames for A-C only.
export function tkqrCases(b, { list, items }) {
  const a = 'TKQR1|e3b0c44298fc1c14|0|1|'
  const x = 'TKQR1|46d95be0f89a7ce9|0|2|SGVsbG8sIGE='
  const y = 'TKQR1|46d95be0f89a7ce9|1|2|aXItZ2FwIQ=='
  const c = 'TKQR1|4062edaf750fb807|0|1|eyJvayI6dHJ1ZX0='
  const parse = s => b.parse_frame(s)
  const error = r => r.error?.$ ?? r.$
  const collect = frames => {
    let state = b.collector_new()
    for (const s of frames) {
      const frame = parse(s)
      if (frame.$ !== 'Done') return error(frame)
      const next = b.collect_add(state, frame.value)
      if (next.$ !== 'Done') return error(next)
      state = next.value
    }
    const result = b.collect_finalize(state)
    if (result.$ === 'Done') return Buffer.from(items(result.value)).toString('hex')
    return result.error.indices ? items(result.error.indices) : error(result)
  }
  const vectors = [
    ['A', Buffer.alloc(0), 800, [a]],
    ['B', Buffer.from('Hello, air-gap!'), 8, [x, y]],
    ['C', Buffer.from('{"ok":true}'), 800, [c]],
  ]
  // Same dimensions as D, independent raw bytes and SHA-256 oracle.
  for (const [n, m] of [[1000, 200], [100, 1], [102, 1]]) {
    const data = Buffer.from(Array.from({ length: n }, (_, i) => 255 - i % 256))
    const tag = createHash('sha256').update(data).digest('hex').slice(0, 16)
    const frames = Array.from({ length: n / m }, (_, i) =>
      ['TKQR1', tag, i, n / m, data.subarray(i * m, i * m + m).toString('base64url') + (m % 3 === 2 ? '=' : '==')].join('|'))
    vectors.push([String(n), data, m, frames])
  }
  const rows = vectors.flatMap(([id, data, m, expected]) => {
    const result = b.encode_frames(list(data), m)
    const frames = result.$ === 'Done' ? items(result.value) : []
    return [['tkqr-encode-' + id, frames, expected], ['tkqr-collect-' + id, collect([...frames].reverse()), data.toString('hex')]]
  })
  const corrupt = x.replace('SGVs', 'SGVt')
  const d = parse('TKQR1|608823f264b82113|0|5|eyJ2IjoxLCJ0eXBlIjoidGFrYXJhLWNvc2lnbi1yZXF1ZXN0')
  return [...rows,
    ['tkqr-D-published-prefix', d.value && [items(d.value.tag), d.value.seq, d.value.total], [[96,136,35,242,100,184,33,19],0,5]],
    ['tkqr-replace', collect([corrupt, y, x, y]), '48656c6c6f2c206169722d67617021'],
    ['tkqr-integrity', collect([x,y,corrupt]), 'PayloadHashMismatch'],
    ['tkqr-mixed', collect([x, c]), 'TagMismatch'],
    ['tkqr-inconsistent', collect([x,y.replace('|2|','|3|')]), 'TotalMismatch'],
    ['tkqr-missing', collect([y.replace('|2|','|4|')]), [0,2,3]],
    ['tkqr-unpadded', collect(['  '+x.slice(0,-1),y.slice(0,-2)+'\r\n']), '48656c6c6f2c206169722d67617021'],
    ['tkqr-partial-pad', error(parse(y.slice(0,-1))), 'BadChunkChar'],
    ['tkqr-nonbyte', error(b.encode_frames(list([256]), 8)), 'InvalidPayloadByte'],
    ['tkqr-typed-limit', error(b.collect_add(b.collector_new(), { ...parse(x).value, total: 4294967295 })), 'BadTotal'],
    ['tkqr-invalid', [x.replace('46d','46D'), x.replace('e9|','eZ|'), x.replace('|0|','||'),
      x.replace('|0|','|01|'), x.replace('|2|','|02|'), x.replace('|0|','|4294967296|'),
      x.replace('|2|','|4294967298|'), x.replace('|2|','|4097|'), x.replace('SGV','+GV'),
      x.split('SGV')[0],x+'|'].map(s => parse(s).$), Array(11).fill('Fail')],
  ]
}
