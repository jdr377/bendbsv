#!/usr/bin/env node
/*
 * Track J driver (W3-J01..J12): BEEF V1/V2 wire, graph and Atomic BEEF lanes.
 * Usage: node conformance/core-sweep-3/J/j_driver.mjs <artifact.mjs> <fixtures.jsonl>
 *
 * Host adapter only: hex/view/known conversion into Bend constructors and
 * canonical outcome-string comparison. All parsing, graph, SPV and Atomic
 * decisions run inside the compiled artifact (j_runner.bend forwards to
 * BeefWire.deserialize_checked / deserialize_v2_checked (+ bump-index checks),
 * Graph.graph_verify(_v1), Atomic.verify_atomic, TBytes.deserialize_checked
 * and BeefWire.parse_tx_prefix). No expected values or policy here.
 *
 * Canonical outcomes (expected.value):
 *   wire ok:        Ok bumps=N txs=N idx=e1,e2,...   (checked lanes: OkCheck ...)
 *                     wire2reser: wire summary + reser=<canonical serialize_v2 hex>
 *                     v1 entry: '-' (no bump) or bump index; v2 txid-only: 'T:<hex>'
 *   graph ok:       GraphOk records=N anchored=N agreement=N status=<GraphStatus>
 *   atomic ok:      AtomicOk records=N anchored=N agreement=N status=<AtomicStatus> subject=<hex>
 *   tx ok:          TxOk version=V in=N out=N locktime=L
 *   tx prefix ok:   TxPrefixOk consumed=C version=V in=N out=N locktime=L
 *   any fail:       Fail:<error $ chain joined by '/', outermost first>
 *                     (graph lanes wrap layers as JWire/... or JGraph/...)
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [, , artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node j_driver.mjs <artifact.mjs> <fixtures.jsonl>')
  process.exit(2)
}
const lib = (await import(pathToFileURL(resolve(artifact)))).default

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const listToArray = (l) => { const out = []; let cur = l; while (cur && cur.$ === 'Con') { out.push(cur.head); cur = cur.tail } if (!cur || cur.$ !== 'Nil') throw new Error('invalid compiled list'); return out }
const hexToBytes = (h) => { if (typeof h !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(h)) throw new Error('expected lowercase hex bytes'); return Array.from(Buffer.from(h, 'hex')) }
const bytesHex = (arr) => arr.map((x) => Number(x).toString(16).padStart(2, '0')).join('')
const byteList = (hex) => cons(hexToBytes(hex))
const u64 = (v) => { if (typeof v !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(v)) throw new Error('expected decimal U64 string'); const n = BigInt(v); if (n > 0xffffffffffffffffn) throw new Error('U64 out of range'); return { $: 'U64', lo: Number(n & 0xffffffffn), hi: Number(n >> 32n) } }

function chainView(row) {
  if (row === null || row === undefined) return null
  const parsed = []
  for (const hex of row.headers) {
    const r = lib.parse_header(byteList(hex))
    if (r.$ !== 'Done') throw new Error('fixture header must pass compiled parse_header')
    parsed.push(r.value)
  }
  let anchor
  if (row.anchor_height === null) {
    anchor = { $: 'NoAnchor' }
  } else {
    const idRes = lib.header_id_of(byteList(row.headers[row.anchor_index ?? 0]))
    if (idRes.$ !== 'Done') throw new Error('compiled header_id_of failed for anchor header')
    anchor = { $: 'Anchor', anchor: { $: 'TrustedAnchor', height: u64(row.anchor_height), header_id: idRes.value } }
  }
  return { $: 'ChainView', anchor, base_height: u64(row.base_height), headers: cons(parsed) }
}

const knownList = (row) => cons((row.known ?? []).map((hex) => byteList(hex)))

function errChain(e) {
  const parts = []
  let cur = e
  while (cur && cur.$) { parts.push(cur.$); cur = cur.error }
  return parts.join('/')
}
const fmtFail = (res) => `Fail:${errChain(res.error)}`

function idxEntry(bumpIndex) {
  if (bumpIndex.$ === 'NoBump') return '-'
  if (bumpIndex.$ === 'BumpAt') return String(bumpIndex.index)
  throw new Error('unknown bump index constructor ' + bumpIndex.$)
}
function summarizeV1(beef, checked) {
  const entries = listToArray(beef.txs).map((rec) => idxEntry(rec.bump_index))
  return `${checked ? 'OkCheck' : 'Ok'} bumps=${listToArray(beef.bumps).length} txs=${entries.length} idx=${entries.join(',')}`
}
function summarizeV2(beef, checked) {
  const entries = listToArray(beef.txs).map((rec) => {
    if (rec.$ === 'TxidOnlyV2') return 'T:' + bytesHex(listToArray(rec.txid))
    if (rec.$ === 'RawBeefV2') return idxEntry(rec.bump_index)
    throw new Error('unknown v2 record constructor ' + rec.$)
  })
  return `${checked ? 'OkCheck' : 'Ok'} bumps=${listToArray(beef.bumps).length} txs=${entries.length} idx=${entries.join(',')}`
}
function summarizeTx(tx) {
  return `version=${tx.version} in=${listToArray(tx.inputs).length} out=${listToArray(tx.outputs).length} locktime=${tx.locktime}`
}

function outcome(row) {
  const bs = byteList(row.bytes)
  switch (row.lane) {
    case 'wire1': { const r = lib.wire1(bs); return r.$ === 'Done' ? summarizeV1(r.value, false) : fmtFail(r) }
    case 'wire1c': { const r = lib.wire1_checked(bs); return r.$ === 'Done' ? summarizeV1(r.value, true) : fmtFail(r) }
    case 'wire2': { const r = lib.wire2(bs); return r.$ === 'Done' ? summarizeV2(r.value, false) : fmtFail(r) }
    case 'wire2c': { const r = lib.wire2_checked(bs); return r.$ === 'Done' ? summarizeV2(r.value, true) : fmtFail(r) }
    case 'wire2reser': {
      const r = lib.wire2(bs)
      if (r.$ !== 'Done') return fmtFail(r)
      const rr = lib.wire2_reser(bs)
      return rr.$ === 'Done' ? `${summarizeV2(r.value, false)} reser=${bytesHex(listToArray(rr.value))}` : fmtFail(rr)
    }
    case 'graph1':
    case 'graph2': {
      const r = row.lane === 'graph1' ? lib.graph1(bs, chainView(row.view), knownList(row)) : lib.graph2(bs, chainView(row.view), knownList(row))
      if (r.$ !== 'Done') return fmtFail(r)
      const v = r.value
      return `GraphOk records=${v.n_records} anchored=${v.n_anchored} agreement=${v.n_agreement} status=${v.status.$}`
    }
    case 'atomic': {
      const r = lib.atomic(bs, chainView(row.view), knownList(row))
      if (r.$ !== 'Done') return fmtFail(r)
      const v = r.value
      return `AtomicOk records=${v.n_records} anchored=${v.n_anchored} agreement=${v.n_agreement} status=${v.status.$} subject=${bytesHex(listToArray(v.subject_txid))}`
    }
    case 'tx': { const r = lib.tx_exact(bs); return r.$ === 'Done' ? `TxOk ${summarizeTx(r.value)}` : fmtFail(r) }
    case 'txprefix': {
      const r = lib.tx_prefix(bs)
      if (r.$ !== 'Done') return fmtFail(r)
      const consumed = hexToBytes(row.bytes).length - listToArray(r.value.rest.bytes).length
      return `TxPrefixOk consumed=${consumed} ${summarizeTx(r.value.tx)}`
    }
    default: throw new Error('unknown lane ' + row.lane)
  }
}

const lanes = readFileSync(fixturesPath, 'utf8').split(/\r?\n/).filter((l) => l.trim().length > 0).map(JSON.parse)
if (lanes.length === 0) throw new Error('empty fixture set')
const seen = new Set()
let failures = 0
for (const row of lanes) {
  const id = row.id
  let got
  try { got = outcome(row) } catch (e) { got = `threw:${String((e && e.message) || e).slice(0, 200)}` }
  const want = row.expected && row.expected.value
  if (seen.has(id)) { console.log(`FAIL ${id} duplicate-fixture-id`); failures++; continue }
  seen.add(id)
  if (got === want) console.log(`PASS ${id}`)
  else { console.log(`FAIL ${id} want=${want} got=${got}`); failures++ }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
