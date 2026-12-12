export function permissionBoundaryCases(bend, { list, u64 }) {
  const originator = list(Buffer.from('wallet.example'))
  const bad = list([256])
  const ask = { $: 'AskInput', originator, kind: { $: 'BasketRequest', basket: list([255]) },
    counterparty_policy: { $: 'AllowAny' }, is_admin: true, seeking_disabled: false,
    tokens: list([]), now: 0, whitelist: list([]), pact_set: list([]) }
  const decide = patch => bend.decision_str(bend.decide({ ...ask, ...patch }))
  const peer = { $: 'CpKey', key: list([2, ...Array(32).fill(33)]) }
  const self = { $: 'CpSelf' }
  const protocol = (level, name) => ({ $: 'ProtocolId', level, name: list(Buffer.from(name)) })
  const grant = scope => ({ $: 'Token', originator, expiry: 0, scope })
  const token = (level, cp) => grant({ $: 'ProtocolToken', level, name: list(Buffer.from('chat')), counterparty: cp })
  const check = (level, cp, tokens, policy = 'RequirePact') => decide({
    is_admin: false, counterparty_policy: { $: policy },
    kind: { $: 'ProtocolRequest', protocol_id: protocol(level, 'chat'), counterparty: cp },
    tokens: list(tokens), pact_set: list([protocol(2, 'chat'), protocol(2, 'escrow')]),
  })
  const spend = (total, expiry) => decide({
    is_admin: false, kind: { $: 'SpendingRequest', satoshis: u64(total) },
    tokens: list([{ ...grant({ $: 'SpendingToken', authorized_satoshis: u64(100) }), expiry }]),
  })
  return [
    ['permissions-level-zero', check(0, peer, [], 'PactDeny'), 'granted:security_level_0'],
    ['permissions-denied-peer-level-one', check(1, peer, [token(1, self)], 'PactDeny'), 'granted:token_matched'],
    ['permissions-level-one-app-wide', check(1, peer, [token(1, self)]), 'granted:token_matched'],
    ['permissions-incomplete-pact', check(2, peer, [token(2, peer)]), 'prompt-needed:pact_needed'],
    ['permissions-self-no-pact', check(2, self, []), 'prompt-needed:individual'],
    ['permissions-monthly-below', spend(99, 0), 'granted:token_matched'],
    ['permissions-monthly-exact', spend(100, 0), 'granted:token_matched'],
    ['permissions-monthly-over', spend(101, 0), 'prompt-needed:grouped'],
    ['permissions-expiring-allowance', spend(100, 1), 'prompt-needed:grouped'],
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
