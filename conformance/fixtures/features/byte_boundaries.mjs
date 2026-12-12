export function featureBoundaryCases(bend, { list }) {
  const record = { $: 'RegistryRecord', kind: { $: 'ProtoMap' }, identity: list([255]), publisher: list([65]) }
  const decide = patch => bend.registry_decision_str(bend.decide_registry({ ...record, ...patch }))
  const version = tail => bend.has_attribute(list(Buffer.from('example-1.2.3; ' + tail)), list(Buffer.from('brc207-color=4')))
  const color = 'brc207-color=4'
  const many = count => Array.from({ length: count }, (_, i) => 'a' + i + '=x; ').join('') + color
  return [
    ['features-full-version', version('account-label=Caf%C3%A9; ' + color + '; other=x'), true],
    ['features-version-duplicate', version(color + '; another=ok; another=ok'), false],
    ['features-version-encoding', ['%34', '%ff', '%C0%80', '%', 'a b', '+', ''].map(s => version(color + '; other=' + s)), Array(7).fill(false)],
    ['features-version-count', [version(many(23)), version(many(24))], [true, false]],
    ['features-version-length', [256,257].map(n => version(color + '; other=' + 'a'.repeat(n))), [true, false]],
    ['features-version-key', ['a1-b', '1a', 'A', '-a', 'a'.repeat(65)].map(k => version(color + '; ' + k + '=v')), [true, false, false, false, false]],
    ['features-registry-octet', decide({}), 'registry-ok'],
    ['features-registry-identity-nonbyte', decide({ identity: list([256]) }), 'registry-malformed:invalid bytes'],
    ['features-registry-publisher-nonbyte', decide({ publisher: list([256]) }), 'registry-malformed:invalid bytes'],
  ]
}
