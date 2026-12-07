export function walletDiscoveryBoundaryCases(bend, { list }) {
  const bytes = text => list(Buffer.from(text))
  const uuid = new Array(16).fill(0)
  uuid[6] = 64
  uuid[8] = 128
  const endpoint = { $: 'Endpoint', id: bytes('http'), t: { $: 'EpHttpJson' }, address: bytes('http://localhost:3321') }
  const descriptor = { $: 'HandshakeDescriptor', version: 1, instance_id: list(uuid), continuity_key: list(Array(32).fill(1)),
    origin: bytes('https://example.com'), challenge: list(Array(32).fill(2)), name: bytes('Wallet'),
    instance_label: bytes('Default'), vendor: bytes('wallet.example'), endpoints: list([endpoint]), epoch: list(uuid) }
  const decide = patch => bend.handshake_decision_str(bend.decide_handshake({ ...descriptor, ...patch }))
  const bad = list([256])
  return [
    ['wallet-discovery-descriptor', decide({}), 'handshake-matched'],
    ['wallet-discovery-uuid-nonbyte', decide({ instance_id: list([256, ...uuid.slice(1)]) }), 'handshake-malformed:instance id not v4'],
    ['wallet-discovery-challenge-nonbyte', decide({ challenge: list([256, ...Array(31).fill(2)]) }), 'handshake-malformed:challenge length'],
    ['wallet-discovery-address-nonbyte', decide({ endpoints: list([{ ...endpoint, address: bad }]) }), 'handshake-malformed:endpoint address length'],
    ['wallet-discovery-provider-nonbyte', bend.selection_decision_str(bend.decide_selection({
      $: 'ConnReq', application_context: bytes('App'), originator: bytes('example.com'), mode: { $: 'ModeAutomatic' },
      explicit_provider: { $: 'Some', value: bad },
    })), 'selection-malformed:invalid provider bytes'],
    ['wallet-discovery-browser-origin-nonbyte', bend.browser_permission_decision_str(bend.decide_browser_permission({
      $: 'BrowserPerm', origin: bad, state: { $: 'PermissionGranted' },
    })), 'unsupported-permission:invalid origin bytes'],
  ]
}
