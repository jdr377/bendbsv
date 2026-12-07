export function labelBoundaryCases(bend, { list, items }) {
  // The published BRC-114 request supplies the decimal endpoints verbatim.
  const bytes = text => list(Buffer.from(text))
  const build = labels => bend.build_filter(list(labels))
  const time = (from, to) => build([bytes('action time from ' + from), bytes('action time to ' + to)])
  const verdict = (from, to) => bend.filter_result_str(time(from, to))
  const exact = time('1738368000000', '1740787200000').filter
  return [
    ['labels-brc114-exact-endpoints',
      [Buffer.from(items(exact.from_ms.value.bytes)).toString(), Buffer.from(items(exact.to_ms.value.bytes)).toString()],
      ['1738368000000', '1740787200000']],
    ['labels-brc114-nine-ten', verdict('9', '10'), 'ok'],
    ['labels-brc114-ten-nine', verdict('10', '9'), 'FromGeqTo'],
    ['labels-brc114-equal-padded', verdict('01', '1'), 'FromGeqTo'],
    ['labels-brc114-twenty-digits', verdict('99999999999999999998', '99999999999999999999'), 'ok'],
    ['labels-brc114-over-width', verdict('100000000000000000000', '1'), 'TimestampTooLarge'],
    ['labels-ordinary-octet', bend.filter_result_str(build([list([255])])), 'ok'],
    ['labels-ordinary-nonbyte', bend.filter_result_str(build([list([256])])), 'NonByteLabel'],
    ['labels-id-nonbyte', bend.classify_label(list([...Buffer.from('id:'), 256])).error?.$, 'NonByteLabel'],
  ]
}
