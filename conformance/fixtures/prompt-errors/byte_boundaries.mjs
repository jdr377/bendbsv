export function promptBoundaryCases(bend, { list }) {
  const bytes = text => list(Buffer.from(text))
  const failure = { $: 'WalletFailure', status: bytes('error'), code: bytes('io-error'),
    description: { $: 'Some', value: bytes('network unavailable') },
    class: { $: 'Unavailable' }, fault: { $: 'Wallet' }, retry: { $: 'CheckFirst' } }
  const result = patch => { const r = bend.failure_ok({ ...failure, ...patch }); return r.error?.$ ?? r.$ }
  return [
    ['prompt-errors-description-text', result({}), 'Done'],
    ['prompt-errors-description-nonbyte', result({ description: { $: 'Some', value: list([256]) } }), 'BadDescription'],
    ['prompt-errors-extension-nonbyte', result({ class: { $: 'Extension', raw: list([...Buffer.from('p custom '), 256]) } }), 'ExtensionBad'],
  ]
}
