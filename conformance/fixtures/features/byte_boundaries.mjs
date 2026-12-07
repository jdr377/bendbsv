export function featureBoundaryCases(bend, { list }) {
  const record = { $: 'RegistryRecord', kind: { $: 'ProtoMap' }, identity: list([255]), publisher: list([65]) }
  const decide = patch => bend.registry_decision_str(bend.decide_registry({ ...record, ...patch }))
  return [
    ['features-registry-octet', decide({}), 'registry-ok'],
    ['features-registry-identity-nonbyte', decide({ identity: list([256]) }), 'registry-malformed:invalid bytes'],
    ['features-registry-publisher-nonbyte', decide({ publisher: list([256]) }), 'registry-malformed:invalid bytes'],
  ]
}
