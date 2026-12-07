export function walletAssetBoundaryCases(bend, { list }) {
  const record = { $: 'ResourceDeclaration', profile_url: list(Buffer.from('https://brc.dev/209')),
    asset_id: list([255]), declaration_tx: list([0]), params_version: 1, instruction_bytes: 20 }
  const decide = patch => bend.resource_verdict_str(bend.decide_resource({ ...record, ...patch }))
  return [
    ['wallet-assets-declaration-octets', bend.decide_resource(record).$, 'ResourceOk'],
    ['wallet-assets-url-nonbyte', decide({ profile_url: list([256]) }), 'resource-malformed:invalid bytes'],
    ['wallet-assets-id-nonbyte', decide({ asset_id: list([256]) }), 'resource-malformed:invalid bytes'],
    ['wallet-assets-tx-nonbyte', decide({ declaration_tx: list([256]) }), 'resource-malformed:invalid bytes'],
    ['wallet-assets-profile-nonbyte', bend.asset_check_str(bend.decide_asset({
      $: 'ProfileInput', profile_id_bytes: list([256]), scope: { $: 'ScopePayment' }, bnt: false,
    })), 'asset-malformed:invalid bytes'],
  ]
}
