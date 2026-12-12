import { createHash } from 'node:crypto'
import example from './appendix-a.json' with { type: 'json' }

// BRC-209 Appendix A.3. Rehash mutations to isolate DAG-CBOR and tx parsing
// failures from an unrelated txid mismatch.
export function walletAssetBoundaryCases(b, { list }) {
  const url = 'https://brc.dev/209'
  const { assetId, profileData } = JSON.parse(example.instructions)
  const { declarationTx } = profileData[url][assetId]
  const sha = x => createHash('sha256').update(x).digest()
  const id = hex => sha(sha(Buffer.from(hex,'hex'))).reverse().toString('hex') + '_0'
  const record = { $: 'ResourceDeclaration', profile_url: list(Buffer.from(url)),
    asset_id: assetId, declaration_tx: declarationTx }
  const minimal = (instructions, declaration = record) => ({ $: 'MinimalResource', instructions, declaration })
  const validate = (...rows) => b.validate_receipt_evidence(list(rows)).$
  const decide = patch => b.decide_resource({ ...record, ...patch }).$
  const mutate = hex => decide({ asset_id: id(hex), declaration_tx: hex })
  const max = 16777216
  const full = 'a'.repeat(max - 4) + '💳'
  return [
    ['wallet-assets-appendix-a3', [Buffer.byteLength(example.instructions),validate(minimal(example.instructions))], [1665,'ResourceOk']],
    ['wallet-assets-declaration-octets', decide({}), 'ResourceOk'],
    ['wallet-assets-url-nonbyte', decide({ profile_url: list([256]) }), 'ResourceMalformed'],
    ['wallet-assets-id-mismatch', decide({ asset_id: assetId.replace('_0','_1') }), 'ResourceMalformed'],
    ['wallet-assets-hex', [declarationTx.toUpperCase(),declarationTx.slice(1),'', 'zz'].map(declaration_tx => decide({declaration_tx})),Array(4).fill('ResourceMalformed')],
    ['wallet-assets-descriptor', [declarationTx.replace('6d73f6','6d73f5'),declarationTx.replace('696f6e01','696f6e02'),declarationTx+'00',declarationTx.replace('00516d','51516d')].map(mutate),
      ['ResourceUnsupported','ResourceUnsupported','ResourceMalformed','ResourceMalformed']],
    ['wallet-assets-hash', decide({declaration_tx: declarationTx.replace('787878','787879')}), 'ResourceMalformed'],
    ['wallet-assets-ceiling', validate(minimal(full)), 'ResourceOk'],
    ['wallet-assets-over', validate(minimal(full+'a')), 'ResourceLimit'],
    ['wallet-assets-aggregate', validate(minimal(full),minimal('x')), 'ResourceLimit'],
    ['wallet-assets-before-decode', validate(minimal('x',{ ...record, declaration_tx: 'zz' }),minimal(full)), 'ResourceLimit'],
    ['wallet-assets-ordinary', validate({ $:'Ordinary',instructions:'é'.repeat(501) }), 'ResourceLimit'],
    ['wallet-assets-other-color', validate(minimal(full),{ $:'OtherColor',instructions:'x' }), 'ResourceLimit'],
    ['wallet-assets-profile-nonbyte', b.asset_check_str(b.decide_asset({
      $: 'ProfileInput', profile_id_bytes: list([256]), scope: { $: 'ScopePayment' }, bnt: false,
    })), 'asset-malformed:invalid bytes'],
  ]
}
