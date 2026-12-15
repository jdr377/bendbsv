#!/usr/bin/env node
/*
 * Wave-3 Track E thin adapter for pkgs/wallet/interface100.bend
 * (createAction / signAction / abortAction engine lifecycle).
 *
 * Usage: node conformance/core-sweep-3/E/driver.mjs <artifact.mjs> <fixture.jsonl>
 *   (artifact = --prepare-artifact of pkgs/wallet/interface100.bend)
 *
 * Conversions and serialization only, modelled on
 * conformance/interface100_driver.mjs: JSON rows are converted to Bend
 * values, execute_engine / validate_request run inside the compiled
 * artifact, and the outcome (response fields, Atomic BEEF bytes, events,
 * post-state summary) is serialized for comparison against the frozen
 * expected fields in the row. No wallet policy, draft matching, or
 * expected-value computation lives here. The only threading is mechanical:
 * the action_state returned by step N becomes the ctx state of step N+1,
 * and a {"$refFrom": "<step>"} placeholder in a request is replaced by the
 * reference string actually returned by that earlier step.
 *
 * Lanes:
 *   validate_request : input = request JSON; expected.value compared.
 *   trace            : steps[] of {name, ctx, request, expect}; ctx may carry
 *                      chain_view / pending_draft / funding_beef_hex /
 *                      tracked_outputs (initial step only). Per-step expect
 *                      may carry response {kind,error_code,txid,tx_present,
 *                      signable_present,reference,aborted}, tx_hex (exact
 *                      Atomic BEEF), tx_contains (substrings of the Atomic
 *                      BEEF hex), events[], post (state summary).
 *
 * Prints one PASS/FAIL line per row (FAIL names step and field), then
 * RESULT ok|fail. Exit 0 iff all rows pass, 1 on mismatch, 2 on harness
 * failure (usage / missing artifact export / malformed row).
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node conformance/core-sweep-3/E/driver.mjs <artifact.mjs> <fixture.jsonl>')
  console.log('RESULT fail')
  process.exit(2)
}

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const uncons = (l) => { const out = []; while (l && l.$ === 'Con') { out.push(l.head); l = l.tail } return out }
const hexToCons = (hex) => cons(Array.from(Buffer.from(hex, 'hex')))
const utf8ToCons = (s) => cons(Array.from(Buffer.from(s, 'utf8')))
const bytesToHex = (l) => Buffer.from(uncons(l)).toString('hex')
const bytesToUtf8 = (l) => Buffer.from(uncons(l)).toString('utf8')
const u64 = (n) => { const v = BigInt(n); return { $: 'U64', lo: Number(v & 0xffffffffn), hi: Number(v >> 32n) } }
const u64ToBigInt = (u) => (BigInt(u.hi >>> 0) << 32n) | BigInt(u.lo >>> 0)
const some = (value) => ({ $: 'Some', value })
const none = { $: 'None' }

// JSON -> Bend value (same conversion as interface100_driver.mjs).
const convert = (v) => {
  if (v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) return cons(v.map(convert))
  const out = {}
  for (const k of Object.keys(v)) {
    if (k === '$') { out.$ = v[k]; continue }
    const x = v[k]
    if (x === null || typeof x !== 'object') { out[k] = x; continue }
    if (Array.isArray(x)) { out[k] = cons(x.map(convert)); continue }
    out[k] = convert(x)
  }
  return out
}

let lib
try {
  lib = (await import(pathToFileURL(resolve(artifact)))).default
} catch (e) {
  console.error(`harness: cannot import artifact: ${String((e && e.message) || e)}`)
  console.log('RESULT fail')
  process.exit(2)
}
for (const fn of ['execute_engine', 'validate_request', 'parse_tx_bytes']) {
  if (typeof lib[fn] !== 'function') {
    console.error(`harness: artifact missing export ${fn}`)
    console.log('RESULT fail')
    process.exit(2)
  }
}

const parseTx = (hex) => {
  const r = lib['parse_tx_bytes'](hexToCons(hex))
  if (r.$ !== 'Done') throw new Error('bad fixture tx')
  return r.value
}

const buildChainView = (spec) => {
  if (!spec) return { $: 'ChainView', anchor: { $: 'NoAnchor' }, base_height: u64(1000), headers: { $: 'Nil' } }
  const anchor = spec.anchor_hex
    ? { $: 'Anchor', anchor: { $: 'TrustedAnchor', height: u64(spec.height ?? 1000), header_id: hexToCons(spec.anchor_hex) } }
    : { $: 'NoAnchor' }
  const headers = (spec.headers_hex || []).map((h) => {
    const r = lib['parse_header_bytes'] ? lib['parse_header_bytes'](hexToCons(h)) : null
    if (!r || r.$ !== 'Done') throw new Error('bad fixture header')
    return r.value
  })
  return { $: 'ChainView', anchor, base_height: u64(spec.height ?? 1000), headers: cons(headers) }
}

const defaultPolicy = () => ({
  $: 'PackagePolicy',
  script: { $: 'Policy', chronicle_enabled: false, nullfail: false, require_low_s: true, null_dummy: true },
  budget_per_script: 200,
  finality: { $: 'UnspecifiedFinality' },
  minimum_tx_fee: u64(1),
  fork_id_enabled: true,
  ignore_chronicle: false,
})

const buildDraftCtx = (d) => {
  if (!d) return none
  const draftTx = parseTx(d.draft_tx_hex)
  const sources = (d.source_txs_hex || []).map((s) => {
    const ptx = parseTx(s.tx_hex)
    return { $: 'SourceOutput', txid: hexToCons(s.txid_hex), outputs: ptx.outputs }
  })
  const reserved = (d.reserved || []).map((op) => ({ $: 'Outpoint', txid: hexToCons(op.txid_hex), vout: op.vout }))
  const newOutputs = (d.new_outputs || []).map((no) => ({
    $: 'DraftOutputSpec',
    output_index: no.index,
    basket: no.basket != null ? some(utf8ToCons(no.basket)) : none,
    tags: cons((no.tags || []).map(utf8ToCons)),
    custom_instructions: none,
  }))
  return some({
    $: 'ActionDraftContext',
    reference: hexToCons(d.reference_hex),
    draft_tx: draftTx,
    sources: cons(sources),
    reserved: cons(reserved),
    new_outputs: cons(newOutputs),
  })
}

const buildTrackedOutputs = (rows) => cons((rows || []).map((r) => ({
  $: 'TrackedOutput',
  outpoint: { $: 'Outpoint', txid: hexToCons(r.txid_hex), vout: r.vout },
  satoshis: u64(r.satoshis),
  locking_script: hexToCons(r.locking_script_hex),
  basket: r.basket != null ? some(utf8ToCons(r.basket)) : none,
  tags: cons((r.tags || []).map(utf8ToCons)),
  custom_instructions: none,
  status: { $: r.status || 'Unspent' },
})))

const emptyWalletState = () => ({ $: 'WalletState', drafts: none0(), released: none0(), outputs: none0(), no_send_txids: none0() })
const none0 = () => ({ $: 'Nil' })

const buildCtx = (spec, actionState) => ({
  $: 'WalletEngineContext',
  identity_priv: { $: 'Nil' },
  encrypt_iv: { $: 'Nil' },
  action_state: actionState,
  chain_view: buildChainView(spec.chain_view),
  spv_policy: defaultPolicy(),
  pending_draft: spec.funding_beef_hex
    ? some({ $: 'SigningEvidence', input_beef: cons(Array.from(Buffer.from(spec.funding_beef_hex, 'hex'))) })
    : buildDraftCtx(spec.pending_draft),
  output_rows: none0(),
  action_rows: none0(),
  perm_decision: { $: 'PermitAuthorized', reason: 'authorized' },
})

// ---- outcome serialization (no decisions) ----

const maybeStr = (m) => (m && m.$ === 'Some' ? m.value : null)

const formatResponse = (resp) => {
  const out = {
    kind: resp && resp.$ ? resp.$ : 'invalid',
    error_code: null, txid: null, tx_present: false,
    signable_present: false, reference: null, aborted: null, tx_hex: null,
  }
  if (!resp || typeof resp !== 'object') return out
  if (resp.$ === 'RespError') { out.error_code = resp.error && resp.error.code; return out }
  const r = resp.result || {}
  if (resp.$ === 'RespCreateAction' || resp.$ === 'RespSignAction') {
    out.txid = maybeStr(r.txid)
    out.tx_present = !!(r.tx && r.tx.$ === 'Some')
    out.tx_hex = out.tx_present ? bytesToHex(r.tx.value) : null
    if (r.signableTransaction && r.signableTransaction.$ === 'Some') {
      out.signable_present = true
      out.reference = r.signableTransaction.value.reference
      out.tx_hex = bytesToHex(r.signableTransaction.value.tx)
      out.tx_present = true
    }
    return out
  }
  if (resp.$ === 'RespAbortAction') { out.aborted = r.aborted; return out }
  return out
}

const formatTxOutputs = (outs) => uncons(outs).map((o) => ({
  satoshis: String(u64ToBigInt({ lo: 0, hi: 0 }) * 0n + leToBigInt(uncons(o.satoshis))),
  script: bytesToHex(o.script_pubkey),
}))
const leToBigInt = (bs) => bs.reduce((a, b, i) => a | (BigInt(b) << BigInt(8 * i)), 0n)

const formatOutpoint = (op) => `${bytesToHex(op.txid)}.${op.vout}`

const formatStatus = (st) => {
  if (!st || typeof st !== 'object') return 'invalid'
  if (st.$ === 'Reserved') return `Reserved:${bytesToHex(st.draft_ref)}`
  if (st.$ === 'ChainObserved') return `ChainObserved:${formatStatus(st.local)}`
  return st.$
}

const formatPost = (st) => {
  const drafts = uncons(st.drafts).map((d) => ({
    ref: bytesToHex(d.reference),
    state: d.state && d.state.$,
    reserved: uncons(d.reserved).map(formatOutpoint),
    tx_outputs: formatTxOutputs(d.tx.outputs),
  }))
  const outputs = uncons(st.outputs).map((o) => ({
    outpoint: formatOutpoint(o.outpoint),
    satoshis: String(u64ToBigInt(o.satoshis)),
    locking_script: bytesToHex(o.locking_script),
    basket: o.basket && o.basket.$ === 'Some' ? bytesToUtf8(o.basket.value) : null,
    tags: uncons(o.tags).map((t) => bytesToUtf8(t)),
    status: formatStatus(o.status),
  }))
  return {
    drafts,
    released: uncons(st.released).map((r) => bytesToHex(r)),
    outputs,
    no_send_txids: uncons(st.no_send_txids).map((t) => bytesToHex(t)),
  }
}

const formatEvents = (evs) => uncons(evs).map((e) => {
  if (e.$ === 'Broadcast') return `Broadcast:${bytesToHex(e.txid)}`
  if (e.$ === 'NoSend') return `NoSend:${bytesToHex(e.txid)}`
  if (e.$ === 'SendWith') return `SendWith:${uncons(e.txids).map((t) => bytesToHex(t)).join(',')}`
  if (e.$ === 'StoreInternalized') return `StoreInternalized:${bytesToHex(e.txid)}`
  return String(e.$)
})

const stable = (v) => {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stable(v[k])}`).join(',')}}`
  return JSON.stringify(v)
}

// ---- expected comparison ----

const compareStep = (got, exp) => {
  // returns first mismatched field path or null
  const er = exp.response || {}
  for (const f of ['kind', 'error_code', 'txid', 'tx_present', 'signable_present', 'reference', 'aborted']) {
    if (er[f] !== undefined && stable(er[f]) !== stable(got.response[f])) return `response.${f}`
  }
  if (exp.tx_hex !== undefined && exp.tx_hex !== got.response.tx_hex) return 'tx_hex'
  if (exp.tx_contains !== undefined) {
    const hay = got.response.tx_hex || ''
    for (const needle of exp.tx_contains) if (!hay.includes(needle)) return 'tx_contains'
  }
  if (exp.events !== undefined && stable(exp.events) !== stable(got.events)) return 'events'
  if (exp.post !== undefined && stable(exp.post) !== stable(got.post)) return 'post'
  return null
}

const substRefs = (v, refs) => {
  if (Array.isArray(v)) return v.map((x) => substRefs(x, refs))
  if (v && typeof v === 'object') {
    if (typeof v.$refFrom === 'string') {
      if (!(v.$refFrom in refs)) throw new Error(`unknown $refFrom ${v.$refFrom}`)
      return refs[v.$refFrom]
    }
    const out = {}
    for (const k of Object.keys(v)) out[k] = substRefs(v[k], refs)
    return out
  }
  return v
}

const runValidate = (fx) => {
  const r = lib['validate_request'](convert(fx.input))
  if (r.$ === 'Done') return { value: 'ok' }
  return { value: `fail:${(r.error && r.error.$) || '?'}` }
}

const runTrace = (fx) => {
  if (!Array.isArray(fx.steps) || fx.steps.length === 0) throw new Error('trace row needs steps[]')
  let state = fx.ctx && fx.ctx.tracked_outputs
    ? { $: 'WalletState', drafts: none0(), released: none0(), outputs: buildTrackedOutputs(fx.ctx.tracked_outputs), no_send_txids: none0() }
    : emptyWalletState()
  const refs = {}
  const results = []
  for (const step of fx.steps) {
    const ctx = buildCtx(step.ctx || {}, state)
    const req = convert(substRefs(step.request, refs))
    const outcome = lib['execute_engine'](ctx, req)
    if (!outcome || typeof outcome !== 'object' || !outcome.response) throw new Error(`step ${step.name}: no outcome`)
    const got = {
      response: formatResponse(outcome.response),
      events: formatEvents(outcome.events),
      post: formatPost(outcome.action_state),
    }
    if (got.response.reference) refs[step.name] = got.response.reference
    state = outcome.action_state
    const bad = step.expect ? compareStep(got, step.expect) : null
    results.push({ name: step.name, bad, got })
  }
  return results
}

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
  try {
    if (seen.has(id)) { console.log(`FAIL ${id} field=id got=duplicate`); failures += 1; continue }
    seen.add(id)
    if (fx.capability === 'validate_request') {
      const got = runValidate(fx)
      const want = fx.expected && fx.expected.value
      if (got.value !== want) { console.log(`FAIL ${id} field=value want=${want} got=${got.value}`); failures += 1 }
      else console.log(`PASS ${id}`)
      continue
    }
    if (fx.capability !== 'trace') throw new Error(`unknown capability ${fx.capability}`)
    const results = runTrace(fx)
    const badStep = results.find((r) => r.bad)
    if (badStep) {
      const exp = fx.steps.find((s) => s.name === badStep.name).expect || {}
      const gotVal = badStep.bad === 'tx_contains' ? badStep.got.response.tx_hex
        : badStep.bad.startsWith('response.') ? badStep.got.response[badStep.bad.slice(9)]
        : badStep.bad === 'events' ? badStep.got.events
        : badStep.bad === 'post' ? badStep.got.post
        : badStep.got.response.tx_hex
      const expVal = badStep.bad === 'tx_contains' ? exp.tx_contains
        : badStep.bad.startsWith('response.') ? (exp.response || {})[badStep.bad.slice(9)]
        : exp[badStep.bad]
      console.log(`FAIL ${id} step=${badStep.name} field=${badStep.bad} want=${stable(expVal)} got=${stable(gotVal)}`)
      failures += 1
    } else {
      console.log(`PASS ${id}`)
    }
  } catch (e) {
    console.log(`FAIL ${id} field=harness got=${String((e && e.message) || e).slice(0, 240)}`)
    failures += 1
  }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
