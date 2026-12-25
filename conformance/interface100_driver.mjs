#!/usr/bin/env node
/*
 * Interface100 fixture driver for the BRC-100 wallet interface contract and
 * pure wallet engine routing (bsv-plan-wallet-methods, bsv-plan-wallet-brc100-engine).
 *
 * Usage: node conformance/interface100_driver.mjs <artifact.mjs> <fixtures.jsonl>
 *
 * Host adapter: JSON-to-Bend constructor conversion and result comparison
 * only. No wallet logic lives here. Validators and engine routing run inside
 * the freshly compiled artifact (--prepare-artifact from pkgs/wallet/interface100.bend).
 *
 * Capabilities:
 *   validate_request / validate_response -> ok | fail:Invalid | fail:Unsupported
 *   host_call                            -> unsupported
 *   capability_state                     -> validation-ready
 *   method_count                         -> 28
 *   call_code                            -> <number>
 *   engine_call                          -> execute_engine(ctx, req) single call
 *   engine_brc2_roundtrip                -> encrypt (party A) -> decrypt (party B) [+ tamper control]
 *   engine_brc3_roundtrip                -> createSignature (party A) -> verifySignature (party B + forSelf controls)
 *   engine_action_lifecycle              -> createAction -> conflict -> abortAction -> re-create -> signAction
 *
 * Exit code: 0 iff every fixture id is reported exactly once as PASS,
 *            1 on any mismatch, 2 on harness failure.
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node interface100_driver.mjs <artifact.mjs> <fixtures.jsonl>')
  process.exit(2)
}

const cons = (xs) => {
  let l = { $: 'Nil' }
  for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }
  return l
}

const uncons = (l) => {
  const out = []
  while (l && l.$ === 'Con') {
    out.push(l.head)
    l = l.tail
  }
  return out
}

const hexToCons = (hex) => cons(Array.from(Buffer.from(hex, 'hex')))
const utf8ToCons = (s) => cons(Array.from(Buffer.from(s, 'utf8')))
const bytesToUtf8 = (l) => Buffer.from(uncons(l)).toString('utf8')
const bytesToHex = (l) => Buffer.from(uncons(l)).toString('hex')
const u64 = (n) => {
  const v = BigInt(n)
  return { $: 'U64', lo: Number(v & 0xffffffffn), hi: Number(v >> 32n) }
}
const u64ToBigInt = (u) => (BigInt(u.hi >>> 0) << 32n) | BigInt(u.lo >>> 0)

// JSON -> Bend value. Arrays become Con lists; $-tagged objects recurse.
const convert = (v) => {
  if (v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) {
    return cons(v.map(convert))
  }
  const out = {}
  for (const k of Object.keys(v)) {
    if (k === '$') { out.$ = v.$; continue }
    const x = v[k]
    if (x === null || typeof x !== 'object') { out[k] = x; continue }
    if (Array.isArray(x)) { out[k] = cons(x.map(convert)); continue }
    out[k] = convert(x)
  }
  return out
}

const lib = (await import(pathToFileURL(resolve(artifact)))).default

const render = (res) => {
  if (!res || typeof res !== 'object') return 'Threw'
  if (res.$ === 'Done') return 'ok'
  if (res.$ === 'Fail') {
    const e = res.error
    return `fail:${(e && e.$) || '?'}`
  }
  return 'unexpected'
}

const emptyWalletState = () => ({
  $: 'WalletState',
  drafts: { $: 'Nil' },
  released: { $: 'Nil' },
  outputs: { $: 'Nil' },
  no_send_txids: { $: 'Nil' },
})

const defaultPolicy = () => ({
  $: 'PackagePolicy',
  script: {
    $: 'Policy',
    chronicle_enabled: false,
    nullfail: false,
    require_low_s: true,
    null_dummy: true,
  },
  budget_per_script: 200,
  finality: { $: 'UnspecifiedFinality' },
  minimum_tx_fee: u64(1),
  fork_id_enabled: true,
  ignore_chronicle: false,
})

const buildChainView = (spec) => {
  if (!spec) {
    return { $: 'ChainView', anchor: { $: 'NoAnchor' }, base_height: u64(1000), headers: { $: 'Nil' } }
  }
  const anchor = spec.anchor_hex
    ? { $: 'Anchor', anchor: { $: 'TrustedAnchor', height: u64(spec.height ?? 1000), header_id: hexToCons(spec.anchor_hex) } }
    : { $: 'NoAnchor' }
  const headers = (spec.headers_hex || []).map((h) => {
    const r = lib['parse_header_bytes'](hexToCons(h))
    if (r.$ !== 'Done') throw new Error('bad fixture header')
    return r.value
  })
  return { $: 'ChainView', anchor, base_height: u64(spec.height ?? 1000), headers: cons(headers) }
}

const parseTx = (hex) => {
  const r = lib['parse_tx_bytes'](hexToCons(hex))
  if (r.$ !== 'Done') throw new Error('bad fixture tx')
  return r.value
}

const buildDraftCtx = (d) => {
  if (!d) return { $: 'None' }
  const draftTx = parseTx(d.draft_tx_hex)
  const sources = (d.source_txs_hex || []).map((s) => {
    const ptx = parseTx(s.tx_hex)
    return { $: 'SourceOutput', txid: hexToCons(s.txid_hex), outputs: ptx.outputs }
  })
  const reserved = (d.reserved || []).map((op) => ({
    $: 'Outpoint',
    txid: hexToCons(op.txid_hex),
    vout: op.vout,
  }))
  const newOutputs = (d.new_outputs || []).map((no) => ({
    $: 'DraftOutputSpec',
    output_index: no.index,
    basket: no.basket ? { $: 'Some', value: utf8ToCons(no.basket) } : { $: 'None' },
    tags: cons((no.tags || []).map(utf8ToCons)),
    custom_instructions: no.custom_instructions != null ? { $: 'Some', value: utf8ToCons(no.custom_instructions) } : { $: 'None' },
  }))
  return {
    $: 'Some',
    value: {
      $: 'ActionDraftContext',
      reference: hexToCons(d.reference_hex),
      draft_tx: draftTx,
      sources: cons(sources),
      reserved: cons(reserved),
      new_outputs: cons(newOutputs),
    },
  }
}

const buildOutputRows = (rows) => cons((rows || []).map((r) => ({
  $: 'OutputRow',
  outpoint_txid: hexToCons(r.txid_hex),
  out_index: r.vout,
  basket: utf8ToCons(r.basket),
  tags: cons((r.tags || []).map(utf8ToCons)),
  satoshis: u64(r.satoshis),
  spendable: Boolean(r.spendable),
  created_at_s: u64(r.created_at_s ?? 1000),
})))

const buildTrackedOutputs = (rows) => cons((rows || []).map((r) => ({
  $: 'TrackedOutput',
  outpoint: { $: 'Outpoint', txid: hexToCons(r.txid_hex), vout: r.vout },
  satoshis: u64(r.satoshis),
  locking_script: hexToCons(r.locking_script_hex || '51'),
  basket: r.basket != null ? { $: 'Some', value: utf8ToCons(r.basket) } : { $: 'None' },
  tags: cons((r.tags || []).map(utf8ToCons)),
  custom_instructions: r.custom_instructions != null ? { $: 'Some', value: utf8ToCons(r.custom_instructions) } : { $: 'None' },
  status: { $: r.status || 'Unspent' },
})))

const buildActionRows = (rows) => cons((rows || []).map((r) => ({
  $: 'ActionRow',
  id: hexToCons(r.txid_hex),
  labels: cons((r.labels || []).map(utf8ToCons)),
  satoshis: u64(r.satoshis),
  created_at_s: u64(r.created_at_s ?? 1000),
  status: { $: r.status || 'ActionCompleted' },
  history: (r.created_at_ms !== undefined || r.reference_hex !== undefined)
    ? {
        $: 'ActionHistoryMeta', outgoing: r.outgoing, description: r.description,
        version: r.version, lock_time: r.lock_time,
        inputs: cons(r.inputs || []), outputs: cons(r.outputs || []),
        created_at_ms: r.created_at_ms != null ? { $: 'Some', value: u64(r.created_at_ms) } : { $: 'None' },
        reference_bytes: r.reference_hex != null ? { $: 'Some', value: hexToCons(r.reference_hex) } : { $: 'None' },
      }
    : {
        $: 'ActionHistory', outgoing: r.outgoing, description: r.description,
        version: r.version, lock_time: r.lock_time,
        inputs: cons(r.inputs || []), outputs: cons(r.outputs || []),
      },
})))

const buildPerm = (p) => {
  if (!p || p === 'authorized') return { $: 'PermitAuthorized', reason: 'authorized' }
  if (p === 'denied') return { $: 'PermitDenied', reason: 'denied by policy' }
  return { $: 'PermitPromptRequired', reason: 'prompt required' }
}

const buildEngineCtx = (spec, stateOverride = null) => {
  const action_state = stateOverride || emptyWalletState()
  if (!stateOverride && spec.tracked_outputs) {
    action_state.outputs = buildTrackedOutputs(spec.tracked_outputs)
  }
  return {
    $: 'WalletEngineContext',
    identity_priv: spec.identity_priv_hex ? hexToCons(spec.identity_priv_hex) : { $: 'Nil' },
    encrypt_iv: spec.encrypt_iv_hex ? hexToCons(spec.encrypt_iv_hex) : { $: 'Nil' },
    action_state,
    chain_view: buildChainView(spec.chain_view),
    spv_policy: defaultPolicy(),
    pending_draft: spec.funding ? { $: 'Some', value: { $: 'SigningEvidence', input_beef: cons(spec.funding) } }
      : buildDraftCtx(spec.pending_draft),
    output_rows: buildOutputRows(spec.output_rows),
    action_rows: buildActionRows(spec.action_rows),
    perm_decision: buildPerm(spec.perm),
  }
}

const formatEngineResp = (resp) => {
  if (!resp || typeof resp !== 'object') return 'invalid-resp'
  switch (resp.$) {
    case 'RespError': {
      const checked = lib.validate_response(resp)
      if (checked.$ !== 'Done' || checked.value !== true) {
        throw Error(`emitted RespError failed wallet_error_ok: code=${resp.error?.code} desc=${resp.error?.description}`)
      }
      return `error:${resp.error.code}`
    }
    case 'RespUnsupported':
      return 'unsupported'
    case 'RespGetPublicKey':
      return `pubkey:${resp.result.publicKey}`
    case 'RespDecrypt':
      return `plaintext:${bytesToUtf8(resp.result.plaintext)}`
    case 'RespEncrypt':
      return `ciphertext:${bytesToHex(resp.result.ciphertext)}`
    case 'RespCreateHmac':
      return `hmac:${bytesToHex(resp.result.hmac)}`
    case 'RespVerifyHmac':
      return `valid:${resp.result.valid}`
    case 'RespCreateSignature':
      return `sig:${bytesToHex(resp.result.signature)}`
    case 'RespVerifySignature':
      return `valid:${resp.result.valid}`
    case 'RespCreateAction':
      return 'create-ok'
    case 'RespSignAction':
      return `signed:${resp.result.txid.$ === 'Some' ? resp.result.txid.value : 'none'}`
    case 'RespAbortAction':
      return `aborted:${resp.result.aborted}`
    case 'RespInternalizeAction':
      return `accepted:${resp.result.accepted}`
    case 'RespListOutputs': {
      const outs = uncons(resp.result.outputs).map((o) => `${o.outpoint}:${u64ToBigInt(o.satoshis)}:${o.spendable}`)
      return `outputs:${u64ToBigInt(resp.result.totalOutputs)}:[${outs.join(',')}]`
    }
    case 'RespListActions': {
      const acts = uncons(resp.result.actions).map((a) => `${a.txid}:${u64ToBigInt(a.satoshis)}`)
      return `actions:${resp.result.totalActions}:[${acts.join(',')}]`
    }
    case 'RespRelinquishOutput':
      return `relinquished:${resp.result.relinquished}`
    case 'RespDiscoverByIdentityKey':
    case 'RespDiscoverByAttributes':
      return `discover:${resp.result.totalCertificates}`
    default:
      return `resp:${resp.$}`
  }
}

const handleEngineCall = (fx) => {
  const ctx = buildEngineCtx(fx.ctx || {})
  const req = convert(fx.input)
  const some = value => ({ $: 'Some', value })
  const yes = some(true)
  const run = (context, args) => lib.execute_engine(buildEngineCtx(context), { ...req, args }).response
  if (fx.id === 'engine-queries-list-outputs-spendable-only') {
    const output_rows = Array.from({ length: 11 }, (_, vout) => ({ ...fx.ctx.output_rows[0], vout }))
    const page = run({ output_rows }, req.args).result
    if (u64ToBigInt(page.totalOutputs) !== 11n || uncons(page.outputs).length !== 10)
      throw Error('output limit or total')
    const offset = n => some({ $: 'OffsetFromNewest', n })
    const slice = n => uncons(run({ output_rows }, { ...req.args, limit: some(2), offset: offset(n) }).result.outputs)
    if (!slice(0)[0].outpoint.endsWith('.10') || !slice(1)[0].outpoint.endsWith('.9') || slice(11).length)
      throw Error('negative offset must skip from newest')
    const id = '01' + '02'.repeat(31)
    const row = { ...output_rows[0], txid_hex: id }
    const action = { ...row, labels: ['shop'], outgoing: false, description: 'received', version: 2, lock_time: 0 }
    const detail = buildEngineCtx({ output_rows: [row], action_rows: [action] })
    detail.action_state.outputs = cons([{
      $: 'TrackedOutput', outpoint: { $: 'Outpoint', txid: hexToCons(id), vout: 0 },
      satoshis: u64(1200), locking_script: cons([81]), basket: some(utf8ToCons('savings')),
      tags: cons([utf8ToCons('t1')]), custom_instructions: some(utf8ToCons('café')), status: { $: 'Unspent' },
    }])
    const extras = { ...req.args, include: some({ $: 'LockingScripts' }),
      includeCustomInstructions: yes, includeLabels: yes, includeTags: yes }
    const full = lib.execute_engine(detail, { ...req, args: extras }).response
    if (lib.validate_response(full).$ !== 'Done' || full.$ !== 'RespListOutputs') throw Error('missing output details')
    const [shown] = uncons(full.result.outputs)
    if (shown.lockingScript.value !== '51' || shown.customInstructions.value !== 'café' ||
        uncons(shown.tags.value)[0] !== 't1' || uncons(shown.labels.value)[0] !== 'shop' ||
        shown.outpoint !== '02'.repeat(31) + '01.0') throw Error('incorrect output details')
    const [hidden] = uncons(lib.execute_engine(detail, req).response.result.outputs)
    if (['lockingScript', 'customInstructions', 'tags', 'labels'].some(k => hidden[k].$ !== 'None'))
      throw Error('unrequested output details')
    if (run({ output_rows: [row] }, extras).$ !== 'RespError') throw Error('missing script accepted')
  }
  if (fx.id === 'engine-queries-list-actions-filtered') {
    const first = fx.ctx.action_rows[0]
    const rows = Array.from({ length: 11 }, (_, i) => ({
      ...first, reference_hex: 'aa01', txid_hex: (i + 1).toString(16).padStart(64, '0'),
      inputs: [{ $: 'HistoryInput', sourceOutpoint: first.txid_hex + '.0', sourceSatoshis: u64(5000),
        sourceLockingScript: some('51'), unlockingScript: some('00'), inputDescription: 'input source', sequenceNumber: 42 }],
      outputs: [{ $: 'HistoryOutput', satoshis: u64(4500), lockingScript: some('52'), spendable: true,
        customInstructions: { $: 'None' }, tags: cons(['tag']), outputIndex: 0, outputDescription: 'payment output', basket: 'savings' }],
    }))
    const select = opts => run({ action_rows: rows }, { ...req.args, ...opts })
    const page = select({}).result
    const acts = uncons(page.actions)
    if (page.totalActions !== 11 || acts.length !== 10 || acts.some(a =>
      !a.isOutgoing || a.description !== 'Payment to merchant' || a.version !== 2 || a.lockTime !== 37 ||
      a.labels.$ !== 'None' || a.inputs.$ !== 'None' || a.outputs.$ !== 'None')) throw Error('history projection')
    const details = { offset: some(10), includeInputs: yes, includeOutputs: yes, includeLabels: yes }
    const second = select(details).result
    const [last] = uncons(second.actions)
    if (second.totalActions !== 11 || uncons(second.actions).length !== 1 || acts.some(a => a.txid === last.txid) ||
        uncons(last.labels.value)[0] !== 'pay' || uncons(last.inputs.value)[0].sourceLockingScript.$ !== 'None' ||
        uncons(last.inputs.value)[0].unlockingScript.$ !== 'None' || uncons(last.outputs.value)[0].lockingScript.$ !== 'None')
      throw Error('history offset or detail visibility')
    const [full] = uncons(select({ ...details, includeInputSourceLockingScripts: yes,
      includeInputUnlockingScripts: yes, includeOutputLockingScripts: yes }).result.actions)
    if (uncons(full.inputs.value)[0].sourceLockingScript.value !== '51' ||
        uncons(full.inputs.value)[0].unlockingScript.value !== '00' ||
        uncons(full.outputs.value)[0].lockingScript.value !== '52') throw Error('requested history scripts')
    rows[0].description = 'é'.repeat(4)
    if (select({}).$ !== 'RespError') throw Error('short history description accepted')
    for (const n of [4, 5, 2000, 2001]) {
      if (lib.action_description_ok('é'.repeat(n)) !== (n === 5 || n === 2000)) throw Error('description bound ' + n)
    }
  }
  const outcome = lib['execute_engine'](ctx, req)
  if (fx.check_response_valid) {
    const vr = lib['validate_response'](outcome.response)
    if (vr.$ !== 'Done') return `invalid-response:${formatEngineResp(outcome.response)}`
  }
  if (fx.include_labels_in_output && outcome.response.$ === 'RespListActions') {
    const acts = uncons(outcome.response.result.actions).map((a) => {
      const ls = a.labels.$ === 'Some' ? uncons(a.labels.value).join('|') : 'none'
      return `${a.txid}:${ls}`
    })
    return `actions:${outcome.response.result.totalActions}:[${acts.join(',')}]`
  }
  if (fx.check_relinquish_cleared && outcome.response.$ === 'RespRelinquishOutput') {
    const outs = uncons(outcome.action_state.outputs)
    if (outs.length !== 1 || outs[0].basket.$ !== 'None' || outs[0].status.$ !== 'Unspent') {
      return 'relinquish-state-mismatch'
    }
  }
  return formatEngineResp(outcome.response)
}

const handleBrc2Roundtrip = (fx) => {
  const { alice_priv_hex, bob_priv_hex, alice_pub_hex, bob_pub_hex, iv_hex, protocolID, keyID, plaintext, tamper } = fx.input
  const ctxAlice = buildEngineCtx({ identity_priv_hex: alice_priv_hex, encrypt_iv_hex: iv_hex })
  const ctxBob = buildEngineCtx({ identity_priv_hex: bob_priv_hex })
  const encReq = convert({
    $: 'ReqEncrypt',
    args: {
      $: 'WalletEncryptArgs',
      protocolID,
      keyID,
      counterparty: { $: 'Some', value: { $: 'Explicit', sec: Array.from(Buffer.from(bob_pub_hex, 'hex')) } },
      privileged: { $: 'None' },
      privilegedReason: { $: 'None' },
      seekPermission: { $: 'None' },
      plaintext: Array.from(Buffer.from(plaintext, 'utf8')),
    },
  })
  const encOut = lib['execute_engine'](ctxAlice, encReq)
  if (encOut.response.$ !== 'RespEncrypt') return `enc-${formatEngineResp(encOut.response)}`
  if (lib['validate_response'](encOut.response).$ !== 'Done') return 'enc-resp-invalid'
  const ctBytes = uncons(encOut.response.result.ciphertext)
  if (tamper) ctBytes[ctBytes.length - 1] ^= 1
  const decReq = convert({
    $: 'ReqDecrypt',
    args: {
      $: 'WalletDecryptArgs',
      protocolID,
      keyID,
      counterparty: { $: 'Some', value: { $: 'Explicit', sec: Array.from(Buffer.from(alice_pub_hex, 'hex')) } },
      privileged: { $: 'None' },
      privilegedReason: { $: 'None' },
      seekPermission: { $: 'None' },
      ciphertext: ctBytes,
    },
  })
  const decOut = lib['execute_engine'](ctxBob, decReq)
  return formatEngineResp(decOut.response)
}

const handleBrc3Roundtrip = (fx) => {
  const { alice_priv_hex, bob_priv_hex, alice_pub_hex, bob_pub_hex, protocolID, keyID, data_utf8, direct_hash_hex, mode } = fx.input
  const ctxAlice = buildEngineCtx({ identity_priv_hex: alice_priv_hex })
  const ctxBob = buildEngineCtx({ identity_priv_hex: bob_priv_hex })
  const signReq = convert({
    $: 'ReqCreateSignature',
    args: {
      $: 'CreateSignatureArgs',
      protocolID,
      keyID,
      counterparty: { $: 'Some', value: { $: 'Explicit', sec: Array.from(Buffer.from(bob_pub_hex, 'hex')) } },
      privileged: { $: 'None' },
      privilegedReason: { $: 'None' },
      seekPermission: { $: 'None' },
      data: data_utf8 != null ? { $: 'Some', value: Array.from(Buffer.from(data_utf8, 'utf8')) } : { $: 'None' },
      hashToDirectlySign: direct_hash_hex != null ? { $: 'Some', value: Array.from(Buffer.from(direct_hash_hex, 'hex')) } : { $: 'None' },
    },
  })
  const signOut = lib['execute_engine'](ctxAlice, signReq)
  if (signOut.response.$ !== 'RespCreateSignature') return `sign-${formatEngineResp(signOut.response)}`
  if (lib['validate_response'](signOut.response).$ !== 'Done') return 'sign-resp-invalid'
  const sigBytes = uncons(signOut.response.result.signature)
  if (Object.keys(signOut.response.result).sort().join(',') !== '$,signature')
    throw Error('unexpected signer response fields')
  const identity = hexToCons(alice_priv_hex)
  const blocked = lib['exec_create_sig.key'](identity,
    { $: 'Done', value: { $: 'ChildPrivate', scalar_bytes: identity } }, hexToCons('00'.repeat(32)), ctxAlice.action_state)
  if (blocked.response.$ !== 'RespError' || formatEngineResp(blocked.response) !== 'error:ERR_IDENTITY_SIGNING' ||
      uncons(blocked.events).length || JSON.stringify(blocked.action_state) !== JSON.stringify(ctxAlice.action_state))
    throw Error('direct identity signing guard')

  const verifierCtx = mode === 'bob' || mode === 'bob-tamper' ? ctxBob : ctxAlice
  const cpPubHex = mode === 'bob' || mode === 'bob-tamper' ? alice_pub_hex : bob_pub_hex
  const forSelf = mode === 'alice-forself-true'
  const verifyData = mode === 'bob-tamper' && data_utf8 != null ? `${data_utf8}!` : data_utf8

  const verifyReq = convert({
    $: 'ReqVerifySignature',
    args: {
      $: 'VerifySignatureArgs',
      protocolID,
      keyID,
      counterparty: { $: 'Some', value: { $: 'Explicit', sec: Array.from(Buffer.from(cpPubHex, 'hex')) } },
      privileged: { $: 'None' },
      privilegedReason: { $: 'None' },
      seekPermission: { $: 'None' },
      data: verifyData != null ? { $: 'Some', value: Array.from(Buffer.from(verifyData, 'utf8')) } : { $: 'None' },
      hashToDirectlyVerify: direct_hash_hex != null ? { $: 'Some', value: Array.from(Buffer.from(direct_hash_hex, 'hex')) } : { $: 'None' },
      signature: sigBytes,
      forSelf: { $: 'Some', value: forSelf },
    },
  })
  const verifyOut = lib['execute_engine'](verifierCtx, verifyReq)
  return formatEngineResp(verifyOut.response)
}

const signableReference = response => {
  if (response.$ !== 'RespCreateAction' || lib.validate_response(response).$ !== 'Done' ||
      response.result.signableTransaction.$ !== 'Some' || response.result.txid.$ !== 'None' ||
      response.result.tx.$ !== 'None') throw Error('expected a signable result, got ' + formatEngineResp(response))
  return response.result.signableTransaction.value.reference
}

const handleActionLifecycle = (fx) => {
  const { chain_view, draft1, draft2, input_beef_bytes, unlock_hex, mode } = fx.input
  const mkCreateReq = () => convert({
    $: 'ReqCreateAction',
    args: {
      $: 'CreateActionArgs',
      description: 'interface100 engine lifecycle action',
      inputBEEF: input_beef_bytes ? { $: 'Some', value: input_beef_bytes } : { $: 'None' },
      inputs: { $: 'None' },
      outputs: { $: 'None' },
      lockTime: { $: 'None' },
      version: { $: 'Some', value: 2 },
      labels: { $: 'None' },
      options: { $: 'None' },
    },
  })

  // Explicit request binding against the fixed 4500-satoshi fixture.
  // Keep expected destinations independent of the transaction under test.
  if (mode !== 'conflict') {
    const expected = {
      $: 'CreateActionOutput', satoshis: u64(4500),
      lockingScript: '76a914d7fd5d1ba18e281d71b4ff69ffa065b75d8c548b88ac',
      outputDescription: 'recipient', basket: { $: 'None' },
      customInstructions: { $: 'None' }, tags: { $: 'None' },
    }
    const some = value => ({ $: 'Some', value })
    const check = (outputs, version, lockTime, shouldMatch, configure = () => {}) => {
      const req = mkCreateReq()
      req.args.outputs = some(cons(outputs))
      req.args.version = some(version)
      req.args.lockTime = some(lockTime)
      const ctx = buildEngineCtx({ chain_view, pending_draft: draft2 })
      configure(req, ctx)
      const out = lib.execute_engine(ctx, req)
      if (shouldMatch) {
        if (out.response.$ !== 'RespCreateAction') throw Error('matching draft refused')
      } else if (out.response.error?.code !== 'ERR_DRAFT_MISMATCH' ||
          uncons(out.events).length || JSON.stringify(out.action_state) !== JSON.stringify(ctx.action_state)) {
        throw Error('request mismatch was not rejected atomically')
      }
    }
    check([expected], 2, 0, true)
    check([{ ...expected, lockingScript: '51' }], 2, 0, false)
    check([{ ...expected, satoshis: u64(4501) }], 2, 0, false)
    check([expected, expected], 2, 0, false)
    check([expected], 1, 0, false)
    check([expected], 2, 1, false)
    const op = Buffer.from(draft2.draft_tx_hex, 'hex').subarray(5, 37).reverse().toString('hex')
    for (const [outpoint, sequence, valid] of [
      [op + '.0', 4294967295, true], [op + '.1', 4294967295, false], [op + '.0', 1, false],
    ]) {
      check([expected], 2, 0, valid, req => {
        req.args.inputs = some(cons([{ $: 'CreateActionInput', outpoint,
          inputDescription: 'fixture source', unlockingScript: { $: 'None' },
          unlockingScriptLength: some(106), sequenceNumber: some(sequence) }]))
      })
    }
    const other = { ...expected, satoshis: u64(1), lockingScript: '51' }
    for (const ordered of [false, true]) {
      check([other, expected], 2, 0, !ordered, (req, ctx) => {
        const draft = ctx.pending_draft.value.draft_tx
        draft.outputs = cons([...uncons(draft.outputs),
          { $: 'TxOutBytes', satoshis: hexToCons('0100000000000000'), script_pubkey: cons([81]) }])
        req.args.options = some({ $: 'CreateActionOptions', signAndProcess: some(false),
          randomizeOutputs: some(!ordered), ...Object.fromEntries(['acceptDelayedBroadcast',
            'trustSelf', 'knownTxids', 'returnTXIDOnly', 'noSend', 'noSendChange', 'sendWith']
            .map(k => [k, { $: 'None' }])) })
      })
    }
  }

  if (fx.id === 'engine-actions-abort-resign-verified') {
    // A mined parent appears on this page. The unmined transaction
    // packed beside it belongs to another page and must not be returned.
    const some = value => ({ $: 'Some', value })
    const absent = { $: 'None' }
    const args = { $: 'ListOutputsArgs', basket: 'funding', tags: absent, tagQueryMode: absent,
      include: some({ $: 'EntireTransactions' }), includeEntireTransactions: absent, includeCustomInstructions: absent,
      includeTags: absent, includeLabels: absent, limit: some(1), offset: absent, seekPermission: absent }
    const source = draft1.source_txs_hex[0]
    const row = { txid_hex: source.txid_hex, satoshis: 5000, vout: 0, basket: 'funding', spendable: true }
    const lookup = (change, bytes) => {
      const context = buildEngineCtx({ chain_view, output_rows: [{ ...row, ...change }, { ...row, txid_hex: 'ab'.repeat(32) }] })
      if (bytes) context.pending_draft = some({ $: 'ListingEvidence', transactions: cons(bytes) })
      return lib.execute_engine(context, { $: 'ReqListOutputs', args }).response
    }
    const listed = lookup({}, fx.input.listing_beef)
    if (listed.$ !== 'RespListOutputs' || lib.validate_response(listed).$ !== 'Done' ||
        JSON.stringify(uncons(listed.result.beef.value)) !== JSON.stringify(input_beef_bytes))
      throw Error('wrong page BEEF ' + formatEngineResp(listed))
    for (const item of [lookup({}, null), lookup({ satoshis: 4999 }, input_beef_bytes),
      lookup({ vout: 1 }, input_beef_bytes), lookup({ txid_hex: '12'.repeat(32) }, input_beef_bytes)])
      if (item.$ !== 'RespError') throw Error('inconsistent output BEEF accepted')

    // Replace the empty script in this one-input vector with its valid unlock.
    const raw = draft2.draft_tx_hex
    const size = unlock_hex.length / 2
    if (raw.slice(82, 84) !== '00' || size >= 253) throw Error('unexpected vector')
    const signed = { ...draft2, draft_tx_hex: raw.slice(0, 82) +
      size.toString(16).padStart(2, '0') + unlock_hex + raw.slice(84) }
    const ctx = () => buildEngineCtx({ chain_view, pending_draft: signed })
    const ready = lib.execute_engine(ctx(), mkCreateReq()).response
    if (ready.result?.txid.$ !== 'Some' || ready.result.tx.$ !== 'Some' ||
        ready.result.signableTransaction.$ !== 'None' || lib.validate_response(ready).$ !== 'Done')
      throw Error('fully signed create failed: ' + formatEngineResp(ready))
    const deferred = mkCreateReq()
    const none = { $: 'None' }
    deferred.args.options = { $: 'Some', value: { $: 'CreateActionOptions',
      signAndProcess: { $: 'Some', value: false }, acceptDelayedBroadcast: none,
      trustSelf: none, knownTxids: none, returnTXIDOnly: none, noSend: none,
      noSendChange: none, sendWith: none, randomizeOutputs: none } }
    signableReference(lib.execute_engine(ctx(), deferred).response)
    // An explicit request for only the completed TXID cannot replace the
    // reference needed to finish a deferred transaction (line 681).
    deferred.args.options.value.returnTXIDOnly = { $: 'Some', value: true }
    signableReference(lib.execute_engine(ctx(), deferred).response)
    deferred.args.options.value.signAndProcess = { $: 'Some', value: true }
    const short = lib.execute_engine(ctx(), deferred).response
    if (short.result?.txid.value !== ready.result.txid.value || short.result.tx.$ !== 'None' ||
        short.result.signableTransaction.$ !== 'None' || lib.validate_response(short).$ !== 'Done')
      throw Error('immediate TXID-only response mismatch')
  }

  // Step 1: createAction for draft1
  const out1 = lib['execute_engine'](buildEngineCtx({ chain_view, pending_draft: draft1 }), mkCreateReq())
  if (out1.response.$ !== 'RespCreateAction') return `step1-${formatEngineResp(out1.response)}`

  if (mode === 'conflict') {
    // Step 2a: attempt second pending draft reserving the SAME outpoint
    const out2 = lib['execute_engine'](buildEngineCtx({ chain_view, pending_draft: draft2 }, out1.action_state), mkCreateReq())
    return formatEngineResp(out2.response)
  }

  // Step 2b: abort draft1 -> must succeed with aborted=true and release reservation
  const abortReq = convert({ $: 'ReqAbortAction', args: { $: 'AbortActionArgs', reference: signableReference(out1.response) } })
  const outAbort = lib['execute_engine'](buildEngineCtx({ chain_view }, out1.action_state), abortReq)
  if (outAbort.response.$ !== 'RespAbortAction' || lib['validate_response'](outAbort.response).$ !== 'Done') {
    return `abort-${formatEngineResp(outAbort.response)}`
  }

  // Step 3: create draft2 over released outpoint -> must succeed
  const outCreate2 = lib['execute_engine'](buildEngineCtx({ chain_view, pending_draft: draft2 }, outAbort.action_state), mkCreateReq())
  if (outCreate2.response.$ !== 'RespCreateAction') return `create2-${formatEngineResp(outCreate2.response)}`

  // A conflicting request fails before effects and cannot consume the reference.
  const rejected = (context, request) => {
    const out = lib.execute_engine(context, request)
    if (out.response.$ !== 'RespError' || uncons(out.events).length ||
        JSON.stringify(out.action_state) !== JSON.stringify(context.action_state))
      throw Error('invalid publication options changed wallet state')
  }
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })
  const conflictOptions = { noSend: some(true), sendWith: some(cons(['ab'.repeat(32)])),
    acceptDelayedBroadcast: none, returnTXIDOnly: none }
  const invalid = mkCreateReq()
  invalid.args.options = some({ $: 'CreateActionOptions', ...conflictOptions,
    signAndProcess: none, knownTxids: none, trustSelf: none, noSendChange: none, randomizeOutputs: none })
  rejected(buildEngineCtx({ chain_view, pending_draft: draft2 }, outAbort.action_state), invalid)
  invalid.args.options.value = { ...invalid.args.options.value, noSend: none, sendWith: none, noSendChange: some(cons([])) }
  rejected(buildEngineCtx({ chain_view, pending_draft: draft2 }, outAbort.action_state), invalid)

  // Step 4: sign draft2 with unlocking script (valid or tampered)
  const signReq = convert({
    $: 'ReqSignAction',
    args: {
      $: 'SignActionArgs',
      spends: [{ $: 'SpendsEntry', index: 0, spend: { $: 'SignActionSpend', unlockingScript: unlock_hex, sequenceNumber: { $: 'None' } } }],
      reference: signableReference(outCreate2.response),
      options: { $: 'None' },
    },
  })
  rejected(buildEngineCtx({ chain_view, funding: input_beef_bytes }, outCreate2.action_state), {
    ...signReq, args: { ...signReq.args, options: some({ $: 'SignActionOptions', ...conflictOptions }) },
  })
  const outSign = lib['execute_engine'](buildEngineCtx({ chain_view, funding: input_beef_bytes }, outCreate2.action_state), signReq)
  if (outSign.response.$ === 'RespSignAction') {
    const { txid, tx } = outSign.response.result
    if (lib.validate_response(outSign.response).$ !== 'Done' || tx.$ !== 'Some' ||
        Buffer.from(uncons(tx.value)).subarray(4, 36).reverse().toString('hex') !== txid.value)
      throw Error('signed Atomic BEEF does not match TXID')
    const missing = lib.execute_engine(buildEngineCtx({ chain_view }, outCreate2.action_state), signReq)
    if (missing.response.$ !== 'RespError' || uncons(missing.events).length ||
        JSON.stringify(missing.action_state) !== JSON.stringify(outCreate2.action_state))
      throw Error('missing parent evidence changed wallet state')
    const only = structuredClone(signReq)
    only.args.options = { $: 'Some', value: { $: 'SignActionOptions',
      acceptDelayedBroadcast: { $: 'None' }, noSend: { $: 'None' }, sendWith: { $: 'None' },
      returnTXIDOnly: { $: 'Some', value: true } } }
    const short = lib.execute_engine(buildEngineCtx({ chain_view }, outCreate2.action_state), only)
    if (short.response.result?.txid.value !== txid.value || short.response.result.tx.$ !== 'None')
      throw Error('returnTXIDOnly mismatch')
  }
  return formatEngineResp(outSign.response)
}

// The fixture supplies policy inputs, never an expected decision to Bend.
const hostCall = (ctx, request, policy, hostSpec) => {
  const host = {
    $: 'HostAdapter',
    privileged_priv: hostSpec?.privileged_priv_hex
      ? { $: 'Some', value: hexToCons(hostSpec.privileged_priv_hex) }
      : { $: 'None' },
    host_reply: hostSpec?.host_reply
      ? { $: 'Some', value: convert(hostSpec.host_reply) }
      : { $: 'None' },
  }
  const result = lib.execute_with_host(ctx, request, policy, host)
  const unchanged = (a, b) => JSON.stringify(a) === JSON.stringify(b)
  if (!unchanged(result.outcome.action_state, ctx.action_state) ||
      !unchanged(result.spent_ledger, policy.spent_ledger) ||
      uncons(result.outcome.events).length) {
    throw Error('host-dispatched or refused operation mutated wallet state or emitted effects')
  }
  return result
}

const policyCall = (ctx, request, policy) => {
  const result = lib.execute_with_policy(ctx, request, policy)
  if (result.outcome.response.$ === 'RespError') {
    const unchanged = (a, b) => JSON.stringify(a) === JSON.stringify(b)
    if (!unchanged(result.outcome.action_state, ctx.action_state) ||
        !unchanged(result.spent_ledger, policy.spent_ledger) ||
        uncons(result.outcome.events).length) throw Error('failed operation changed wallet state')
  }
  return result
}

const allowance = (fx) => {
  let state = emptyWalletState()
  const auth = convert(fx.policy)
  const statuses = []
  for (const payment of fx.input) {
    const { chain_view, draft, beef, unlock } = payment
    const create = convert({ $: 'ReqCreateAction', args: {
      $: 'CreateActionArgs', description: 'calendar month spending test', inputBEEF: { $: 'Some', value: beef },
      inputs: { $: 'None' }, outputs: { $: 'None' }, lockTime: { $: 'None' }, version: { $: 'None' },
      labels: { $: 'None' }, options: { $: 'None' },
    } })
    const made = policyCall(buildEngineCtx({ chain_view, pending_draft: draft }, state), create, auth)
    if (made.outcome.response.$ === 'RespError') {
      statuses.push(made.outcome.response.error.code)
      continue
    }
    if (made.outcome.response.$ !== 'RespCreateAction') throw Error('draft missing')
    auth.spent_ledger = made.spent_ledger
    const sign = convert({ $: 'ReqSignAction', args: {
      $: 'SignActionArgs', reference: signableReference(made.outcome.response),
      spends: [{ $: 'SpendsEntry', index: 0, spend: { $: 'SignActionSpend', unlockingScript: unlock, sequenceNumber: { $: 'None' } } }],
      options: { $: 'None' },
    } })
    const signed = policyCall(buildEngineCtx({ chain_view, funding: beef }, made.outcome.action_state), sign, auth)
    auth.spent_ledger = signed.spent_ledger
    state = signed.outcome.action_state
    statuses.push(signed.outcome.response.$ === 'RespSignAction' ? 'signed' : signed.outcome.response.error.code)
  }
  return statuses.join(',') + '/' + uncons(auth.spent_ledger).map(e => u64ToBigInt(e.satoshis)).join(',')
}

const handleLane = (fx) => {
  switch (fx.capability) {
    case 'validate_request':
      return render(lib['validate_request'](convert(fx.input)))
    case 'validate_response':
      return render(lib['validate_response'](convert(fx.input)))
    case 'host_call':
      return lib['host_call'](convert(fx.input)).$ === 'RespUnsupported' ? 'unsupported' : 'unexpected'
    case 'capability_state': {
      const libState = lib['capability_state']
      const libTag = lib['capability_tag']
      const methods = [
        'CreateAction', 'SignAction', 'AbortAction', 'ListActions', 'InternalizeAction',
        'ListOutputs', 'RelinquishOutput',
        'GetPublicKey', 'RevealCounterpartyKeyLinkage', 'RevealSpecificKeyLinkage',
        'Encrypt', 'Decrypt', 'CreateHmac', 'VerifyHmac', 'CreateSignature', 'VerifySignature',
        'AcquireCertificate', 'ListCertificates', 'ProveCertificate', 'RelinquishCertificate',
        'DiscoverByIdentityKey', 'DiscoverByAttributes',
        'IsAuthenticated', 'WaitForAuthentication', 'GetHeight', 'GetHeaderForHeight',
        'GetNetwork', 'GetVersion',
      ]
      for (const m of methods) {
        const tag = Number(libTag(libState({ $: m })))
        if (tag !== 1) return 'mixed'
      }
      return 'validation-ready'
    }
    case 'method_count':
      return String(Number(lib['method_count']()))
    case 'call_code':
      return String(Number(lib['call_code'](convert(fx.input))))
    case 'engine_policy': {
      const result = policyCall(buildEngineCtx(fx.ctx), convert(fx.input), convert(fx.policy))
      return result.decision.$ + '/' + formatEngineResp(result.outcome.response)
    }
    case 'engine_host': {
      const result = hostCall(buildEngineCtx(fx.ctx), convert(fx.input), convert(fx.policy), fx.host || {})
      return result.decision.$ + '/' + formatEngineResp(result.outcome.response)
    }
    case 'engine_allowance':
      return allowance(fx)
    case 'engine_call':
      return handleEngineCall(fx)
    case 'engine_brc2_roundtrip':
      return handleBrc2Roundtrip(fx)
    case 'engine_brc3_roundtrip':
      return handleBrc3Roundtrip(fx)
    case 'engine_action_lifecycle':
      return handleActionLifecycle(fx)
    case 'basket_scope':
      return lib[fx.input.fn](fx.input.basket) === true ? 'true' : 'false'
    case 'satoshi_scope':
      return lib[fx.input.fn](convert(fx.input.value)) === true ? 'true' : 'false'
    default:
      return 'unknown-capability'
  }
}

const lanes = readFileSync(fixturesPath, 'utf8').split('\n').filter((l) => l.trim().length > 0).map((l) => JSON.parse(l))
let failures = 0
const seen = new Set()
for (const fx of lanes) {
  const id = fx.id
  let got = 'Threw'
  try {
    got = handleLane(fx)
  } catch (e) {
    got = `threw:${String((e && e.message) || e).slice(0, 200)}`
  }
  const want = fx.expected.value
  if (seen.has(id)) { console.log(`FAIL ${id} duplicate-fixture-id`); failures += 1; continue }
  seen.add(id)
  if (got === want) console.log(`PASS ${id}`)
  else { console.log(`FAIL ${id} want=${want} got=${got}`); failures += 1 }
}
for (const fx of lanes) {
  if (!seen.has(fx.id)) { console.log(`FAIL ${fx.id} no-verdict-reported`); failures += 1 }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
