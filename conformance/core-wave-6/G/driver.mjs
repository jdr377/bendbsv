#!/usr/bin/env node
/*
 * Wave-6 Track G adapter (extended from the Wave-3 Track H driver, same
 * conversions). The rcv lane additionally supports the pure BRC-155
 * transitions counter|allocate|prune|deep_scan|deep_range|recover|adopt|
 * adopt_delivery. Missing exports fail the affected rows (got=missing-
 * export) instead of aborting the lane, so a RED run names each gap.
 * Two artifact modes, selected by the exports
 * of the single artifact argument (no case-ID dispatch, no policy here):
 *
 *   iface mode (pkgs/wallet/interface100.bend artifact; exports
 *   execute_engine): rows use the shared interface100_driver engine_call
 *   format (capability "engine_call", ctx + input). Conversions replicate
 *   that driver's JSON-to-Bend conversion and response serialization, and
 *   additionally serialize the post-state tracked outputs
 *   ("<txid-bytes-hex>.<vout>:<satoshis>;...") from
 *   outcome.action_state.outputs. Expected fields compared (only those
 *   present): value, post_outputs. These iface rows therefore also run
 *   unchanged under conformance/interface100_driver.mjs (value only).
 *
 *   rcv mode (pkgs/protocols/receive_discovery.bend artifact; exports
 *   finish_delivery etc.): rows carry capability one of
 *   decide|finish|discover|unsee|commit|can_discover|port with explicit
 *   JSON inputs (event/state/receipt_state/index/outpoint/ingestion/
 *   decision/port). The adapter only converts JSON to the Bend types,
 *   calls the real pure symbol, and serializes the returned state to a
 *   canonical string. Expected field compared: value.
 *     DiscoverySourceState -> src=<hex>;gen=<n>;cursor=<n>;seen=<hex|hex>
 *     ReceiptState         -> next=<n>;entries=<idx>:<1|0>:<hex|hex>;...
 *     decide               -> decide_delivery_str result
 *     can_discover         -> "true"|"false"
 *     port                 -> receive_discovery_port_str result
 *
 * Usage: node conformance/core-wave-6/G/driver.mjs <artifact.mjs> <fixture.jsonl>
 * Prints one PASS/FAIL line per row (FAIL names the mismatched field),
 * then RESULT ok|fail. Exit 0 iff all rows pass, 1 on mismatch, 2 on
 * harness failure (usage / missing artifact export / malformed row).
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node conformance/core-sweep-3/H/driver.mjs <artifact.mjs> <fixture.jsonl>')
  console.log('RESULT fail')
  process.exit(2)
}

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const uncons = (l) => { const out = []; while (l && l.$ === 'Con') { out.push(l.head); l = l.tail } return out }
const bytesHex = (l) => Buffer.from(uncons(l)).toString('hex')
const hexToCons = (h) => cons(Array.from(Buffer.from(h, 'hex')))
const utf8ToCons = (s) => cons(Array.from(Buffer.from(s, 'utf8')))
const u64 = (n) => { const v = BigInt(n); return { $: 'U64', lo: Number(v & 0xffffffffn), hi: Number(v >> 32n) } }
const u64ToBigInt = (u) => (BigInt(u.hi >>> 0) << 32n) | BigInt(u.lo >>> 0)
const u64dec = (u) => u64ToBigInt(u).toString()

let lib
try {
  lib = (await import(pathToFileURL(resolve(artifact)))).default
} catch (e) {
  console.error(`harness: cannot import artifact: ${String((e && e.message) || e)}`)
  console.log('RESULT fail')
  process.exit(2)
}

const IFACE = typeof lib['execute_engine'] === 'function'
const RCV = !IFACE && typeof lib['finish_delivery'] === 'function'
if (!IFACE && !RCV) {
  console.error('harness: artifact exports neither execute_engine nor finish_delivery')
  console.log('RESULT fail')
  process.exit(2)
}

// ---------------------------------------------------------------- iface lane
// JSON -> Bend value, as in conformance/interface100_driver.mjs.
const convert = (v) => {
  if (v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) return cons(v.map(convert))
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

const buildChainView = (spec) => {
  if (!spec) return { $: 'ChainView', anchor: { $: 'NoAnchor' }, base_height: u64(1000), headers: { $: 'Nil' } }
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

// Supplied SPV policy input, identical to the shared driver's default spec.
const defaultPolicy = () => ({
  $: 'PackagePolicy',
  script: { $: 'Policy', chronicle_enabled: false, nullfail: false, require_low_s: true, null_dummy: true },
  budget_per_script: 200,
  finality: { $: 'UnspecifiedFinality' },
  minimum_tx_fee: u64(1),
  fork_id_enabled: true,
  ignore_chronicle: false,
})

const buildEngineCtx = (spec) => {
  const action_state = {
    $: 'WalletState', drafts: { $: 'Nil' }, released: { $: 'Nil' },
    outputs: buildTrackedOutputs(spec.tracked_outputs), no_send_txids: { $: 'Nil' },
  }
  return {
    $: 'WalletEngineContext',
    identity_priv: spec.identity_priv_hex ? hexToCons(spec.identity_priv_hex) : { $: 'Nil' },
    encrypt_iv: { $: 'Nil' },
    action_state,
    chain_view: buildChainView(spec.chain_view),
    spv_policy: defaultPolicy(),
    pending_draft: { $: 'None' },
    output_rows: { $: 'Nil' },
    action_rows: { $: 'Nil' },
    perm_decision: { $: 'PermitAuthorized', reason: 'authorized' },
  }
}

const formatResp = (resp) => {
  if (!resp || typeof resp !== 'object') return 'invalid-resp'
  if (resp.$ === 'RespInternalizeAction') return `accepted:${resp.result.accepted}`
  if (resp.$ === 'RespError') {
    const checked = lib.validate_response(resp)
    if (checked.$ !== 'Done' || checked.value !== true) {
      throw Error(`emitted RespError failed wallet_error_ok: code=${resp.error?.code}`)
    }
    return `error:${resp.error.code}`
  }
  return `resp:${resp.$}`
}

const postOutputs = (outcome) =>
  uncons(outcome.action_state.outputs)
    .map((o) => `${bytesHex(o.outpoint.txid)}.${o.outpoint.vout}:${u64dec(o.satoshis)}`)
    .join(';')

const runIfaceRow = (fx) => {
  if (fx.capability !== 'engine_call') throw new Error(`iface artifact: unknown capability ${fx.capability}`)
  const outcome = lib['execute_engine'](buildEngineCtx(fx.ctx || {}), convert(fx.input))
  return { value: formatResp(outcome.response), post_outputs: postOutputs(outcome) }
}

// ----------------------------------------------------------------- rcv lane
const buildEvent = (e) => ({
  $: 'DeliveredEvent',
  source_id: cons(e.source_id), generation: u64(e.generation), cursor: u64(e.cursor),
  outpoint: cons(e.outpoint), satoshis: u64(e.satoshis),
})
const buildState = (s) => ({
  $: 'DiscoverySourceState',
  source_id: cons(s.source_id), generation: u64(s.generation),
  next_cursor: u64(s.next_cursor), seen_outpoints: cons(s.seen_outpoints.map((op) => cons(op))),
})
const buildReceiptState = (s) => ({
  $: 'ReceiptState', next_index: u64(s.next_index),
  entries: cons(s.entries.map((en) => ({
    $: 'ReceiptEntry', index: u64(en.index), active: Boolean(en.active),
    seen: cons(en.seen.map((op) => cons(op))),
  }))),
})
const buildIngestion = (name) => {
  if (!['InternalizedDurably', 'VerificationFailed', 'PersistenceFailed'].includes(name)) {
    throw new Error(`unknown ingestion ${name}`)
  }
  return { $: name }
}
const buildDecision = (d) => {
  if (d.kind === 'accept') return { $: 'Accept', pending: buildEvent(d.event) }
  if (d.kind === 'skip-duplicate') return { $: 'SkipDuplicate' }
  if (d.kind === 'reject') return { $: 'RejectEvent', reason: { $: d.reason } }
  throw new Error(`unknown decision kind ${d.kind}`)
}

const serBytes = (l) => bytesHex(l)
const serState = (s) =>
  `src=${serBytes(s.source_id)};gen=${u64dec(s.generation)};cursor=${u64dec(s.next_cursor)};` +
  `seen=${uncons(s.seen_outpoints).map(serBytes).join('|')}`
const serReceipt = (s) =>
  `next=${u64dec(s.next_index)};entries=` +
  uncons(s.entries).map((en) =>
    `${u64dec(en.index)}:${en.active ? 1 : 0}:${uncons(en.seen).map(serBytes).join('|')}`).join(';')

const runRcvRow = (fx) => {
  const inp = fx.input || {}
  const NEED = { counter: 'counter', allocate: 'allocate_next', prune: 'prune_state', deep_scan: 'deep_resurrect', deep_range: 'deep_scan_range', recover: 'recover_full', adopt: 'adopt_receipt', adopt_delivery: 'adopt_delivery' }
  const need = NEED[fx.capability]
  if (need && typeof lib[need] !== 'function') throw new Error(`missing-export:${need}`)
  switch (fx.capability) {
    case 'decide':
      return { value: lib['decide_delivery_str'](lib['decide_delivery'](buildEvent(inp.event), buildState(inp.state))) }
    case 'finish':
      return { value: serState(lib['finish_delivery'](buildEvent(inp.event), buildState(inp.state), buildIngestion(inp.ingestion))) }
    case 'commit':
      return { value: serState(lib['commit_delivery'](buildDecision(inp.decision), buildState(inp.state))) }
    case 'discover':
      return { value: serReceipt(lib['discover'](buildReceiptState(inp.state), u64(inp.index), cons(inp.outpoint), buildIngestion(inp.ingestion))) }
    case 'unsee':
      return { value: serReceipt(lib['unsee'](buildReceiptState(inp.state), u64(inp.index), cons(inp.outpoint))) }
    case 'can_discover':
      return { value: String(lib['can_discover'](buildReceiptState(inp.state), u64(inp.index), cons(inp.outpoint))) }
    case 'port': {
      const fn = { scan: 'scan_availability', internalize: 'internalize_availability', persistence: 'persistence_availability', clock: 'clock_availability' }[inp.port]
      if (!fn) throw new Error(`unknown port ${inp.port}`)
      return { value: lib['receive_discovery_port_str'](lib[fn]()) }
    }
    case 'counter':
      return { value: u64dec(lib['counter'](buildReceiptState(inp.state))) }
    case 'allocate': {
      const r = lib['allocate_next'](buildReceiptState(inp.state))
      if (r.$ === 'IndexExhausted') return { value: 'exhausted' }
      if (r.$ !== 'Allocated') throw new Error(`allocate_next: unknown result ${r.$}`)
      return { value: `allocated:${u64dec(r.index)}:${serReceipt(r.state)}` }
    }
    case 'prune':
      return { value: serReceipt(lib['prune_state'](buildReceiptState(inp.state), cons(inp.stale), cons(inp.funded), buildIngestion(inp.ingestion))) }
    case 'deep_scan':
      return { value: serReceipt(lib['deep_resurrect'](buildReceiptState(inp.state), u64(inp.index), Boolean(inp.funded), buildIngestion(inp.ingestion))) }
    case 'deep_range':
      return { value: uncons(lib['deep_scan_range'](buildReceiptState(inp.state))).map((en) => u64dec(en.index)).join(',') }
    case 'recover': {
      const st = buildReceiptState(inp.state)
      const r = lib['recover_full'](st, Boolean(inp.force), u64(inp.counter), inp.count)
      if (r.$ === 'None') return { value: `refused:${serReceipt(st)}` }
      if (r.$ !== 'Some') throw new Error(`recover_full: unknown result ${r.$}`)
      return { value: `ok:${serReceipt(r.value)}` }
    }
    case 'adopt':
      return { value: serReceipt(lib['adopt_receipt'](Boolean(inp.saved), buildReceiptState(inp.candidate), buildReceiptState(inp.live))) }
    case 'adopt_delivery':
      return { value: serState(lib['adopt_delivery'](Boolean(inp.saved), buildState(inp.candidate), buildState(inp.live))) }
    default:
      throw new Error(`rcv artifact: unknown capability ${fx.capability}`)
  }
}

// --------------------------------------------------------------------- main
let lanes
try {
  lanes = readFileSync(fixturesPath, 'utf8').split('\n').filter((l) => l.trim().length > 0).map((l) => JSON.parse(l))
} catch (e) {
  console.error(`harness: cannot read fixtures: ${String((e && e.message) || e)}`)
  console.log('RESULT fail')
  process.exit(2)
}

let failures = 0
const seen = new Set()
for (const fx of lanes) {
  const id = fx.id
  let got
  try {
    got = IFACE ? runIfaceRow(fx) : runRcvRow(fx)
  } catch (e) {
    console.log(`FAIL ${id} field=harness got=${String((e && e.message) || e).slice(0, 200)}`)
    failures += 1
    continue
  }
  if (seen.has(id)) { console.log(`FAIL ${id} field=id got=duplicate`); failures += 1; continue }
  seen.add(id)
  const exp = fx.expected || {}
  const fields = IFACE ? ['value', 'post_outputs'] : ['value']
  let bad = null
  for (const f of fields) {
    if (exp[f] !== undefined && exp[f] !== got[f]) { bad = f; break }
  }
  if (bad) {
    console.log(`FAIL ${id} field=${bad} want=${exp[bad]} got=${got[bad]}`)
    failures += 1
  } else {
    console.log(`PASS ${id}`)
  }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
