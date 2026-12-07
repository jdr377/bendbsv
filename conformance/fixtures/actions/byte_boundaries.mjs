export function actionBoundaryCases(bend, { list, u64 }) {
  const description = list([65])
  const script = list([255])
  const bad = list([256])
  const txid = list(Array(32).fill(0xaa))
  const create = (locking_script, desc = description) => bend.create_verdict_str(bend.decide_create({
    $: 'CreateRequest', description: desc, outputs: list([{ $: 'CreateOutput', locking_script, satoshis: u64(1) }]),
  }))
  const binding = { $: 'RedeemBinding', txid, out_index: 0, unlocking_script: script, spending_description: description }
  const redeem = (patch, subject = txid) => bend.redeem_verdict_str(bend.decide_redeem({
    $: 'RedeemRequest', subject: { $: 'RedeemSubject', outpoint_txid: subject, outputs_count: 1 },
    description, bindings: list([{ ...binding, ...patch }]),
  }))
  const envelope = { $: 'EverettEnvelope', rawTx: list([]), proof: { $: 'None' },
    mapi: list([]), inputs: list([]), headers: list([]), pruned: false }
  const incoming = { $: 'InternalizeRequest', protocol: list([80, 80]), envelope,
    sender_identity_key: list([2, ...Array(32).fill(1)]), derivation_prefix: description, note: description, amount: { $: 'None' } }
  const internalize = patch => bend.internalize_verdict_str(bend.decide_internalize({ ...incoming, ...patch }))
  return [
    ['actions-script-octet', create(script), 'create-ok'],
    ['actions-script-nonbyte', create(bad), 'create-error:invalid-bytes'],
    ['actions-description-nonbyte', create(script, bad), 'create-error:invalid-bytes'],
    ['actions-redeem-first-index', redeem({}), 'redeem-ok'],
    ['actions-redeem-max-index', redeem({ out_index: 0xffffffff }), 'redeem-error:binding-index-out-of-range'],
    ['actions-redeem-script-nonbyte', redeem({ unlocking_script: bad }), 'redeem-error:invalid-bytes'],
    ['actions-redeem-outpoint-nonbyte', redeem({ txid: list([256, ...Array(31).fill(0xaa)]) }), 'redeem-error:invalid-bytes'],
    ['actions-redeem-subject-nonbyte', redeem({}, bad), 'redeem-error:invalid-bytes'],
    ['actions-redeem-description-nonbyte', redeem({ spending_description: bad }), 'redeem-error:invalid-bytes'],
    ['actions-internalize-envelope-metadata', internalize({}), 'internalize-ok'],
    ['actions-internalize-key-nonbyte', internalize({ sender_identity_key: list([2, 256, ...Array(31).fill(1)]) }), 'internalize-error:invalid-bytes'],
    ['actions-internalize-prefix-nonbyte', internalize({ derivation_prefix: bad }), 'internalize-error:invalid-bytes'],
    ['actions-internalize-note-nonbyte', internalize({ note: bad }), 'internalize-error:invalid-bytes'],
  ]
}
