export function permissionBoundaryCases(bend, { list }) {
  const originator = list(Buffer.from('wallet.example'))
  const bad = list([256])
  const ask = { $: 'AskInput', originator, kind: { $: 'BasketRequest', basket: list([255]) },
    counterparty_policy: { $: 'AllowAny' }, is_admin: true, seeking_disabled: false,
    tokens: list([]), now: 0, whitelist: list([]), pact_set: list([]) }
  const decide = patch => bend.decision_str(bend.decide({ ...ask, ...patch }))
  return [
    ['permissions-admin-byte-request', decide({}), 'granted:admin_originator'],
    ['permissions-admin-originator-nonbyte', decide({ originator: bad }), 'denied:invalid_bytes'],
    ['permissions-admin-basket-nonbyte', decide({ kind: { $: 'BasketRequest', basket: bad } }), 'denied:invalid_bytes'],
    ['permissions-admin-counterparty-nonbyte', decide({ kind: { $: 'ProtocolRequest',
      protocol_id: { $: 'ProtocolId', level: 1, name: list([65]) },
      counterparty: { $: 'CpKey', key: bad } } }), 'denied:invalid_bytes'],
    ['permissions-admin-field-nonbyte', decide({ kind: { $: 'CertificateRequest', cert_type: list([65]),
      verifier: list([65]), fields: list([bad]) } }), 'denied:invalid_bytes'],
  ]
}
