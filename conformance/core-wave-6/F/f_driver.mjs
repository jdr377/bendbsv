#!/usr/bin/env node
/*
 * Wave-6 Track F driver: BEEF V2 checked serializer, Atomic codec/verify,
 * and graph lanes over the compiled f_runner artifact.
 * Usage: node conformance/core-wave-6/F/f_driver.mjs <artifact.mjs> <fixtures.jsonl>
 *
 * Host adapter only: hex/view/known conversion and canonical outcome
 * strings. All decisions run inside Bend (BeefWire.serialize_v2,
 * Atomic.atomic_serialize/atomic_parse/verify_atomic,
 * Graph.graph_verify(_v1)). No expected values or policy here.
 *
 * Canonical outcomes (expected.value):
 *   wire2ser ok:  Ok bumps=N txs=N idx=... hex=<reserialized bytes>
 *   wire1ser ok:  Ok bumps=N txs=N idx=... hex=<reserialized bytes> (S15)
 *   wire1 ok:     Ok bumps=N txs=N idx=...
 *   typed ok:     Ok hex=<serialized bytes>
 *   atomic_parse: Ok subject=<hex> bumps=N txs=N idx=...
 *   atomic_verify:AtomicOk records=N anchored=N agreement=N status=S subject=<hex>
 *   graph ok:     GraphOk records=N anchored=N agreement=N status=S
 *   any fail:     Fail:<error $ chain joined by '/'>
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [, , artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) { console.error('usage: node f_driver.mjs <artifact.mjs> <fixtures.jsonl>'); process.exit(2) }
const lib = (await import(pathToFileURL(resolve(artifact)))).default

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const listToArray = (l) => { const out = []; let cur = l; while (cur && cur.$ === 'Con') { out.push(cur.head); cur = cur.tail } if (!cur || cur.$ !== 'Nil') throw new Error('invalid compiled list'); return out }
const hexToBytes = (h) => { if (typeof h !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(h)) throw new Error('expected lowercase hex bytes'); return Array.from(Buffer.from(h, 'hex')) }
const bytesHex = (arr) => arr.map((x) => { const n = Number(x); return n <= 0xff ? n.toString(16).padStart(2, '0') : 'X' + n.toString(16) }).join('')
const byteList = (hex) => cons(hexToBytes(hex))
const u64 = (v) => { const n = BigInt(v); return { $: 'U64', lo: Number(n & 0xffffffffn), hi: Number(n >> 32n) } }

function chainView(row) {
  const parsed = []
  for (const hex of row.headers) {
    const r = lib.parse_header(byteList(hex))
    if (r.$ !== 'Done') throw new Error('fixture header must pass compiled parse_header')
    parsed.push(r.value)
  }
  let anchor
  if (row.anchor_height === null) anchor = { $: 'NoAnchor' }
  else {
    const idRes = lib.header_id_of(byteList(row.headers[row.anchor_index ?? 0]))
    if (idRes.$ !== 'Done') throw new Error('compiled header_id_of failed')
    anchor = { $: 'Anchor', anchor: { $: 'TrustedAnchor', height: u64(row.anchor_height), header_id: idRes.value } }
  }
  return { $: 'ChainView', anchor, base_height: u64(row.base_height), headers: cons(parsed) }
}
const knownList = (row) => cons((row.known ?? []).map((hex) => byteList(hex)))
const errChain = (e) => { const p = []; let cur = e; while (cur && cur.$) { p.push(cur.$); cur = cur.error } return p.join('/') }
const fmtFail = (res) => `Fail:${errChain(res.error)}`
function idxEntry(b) { if (b.$ === 'NoBump') return '-'; if (b.$ === 'BumpAt') return String(b.index); throw new Error('bad bump index ' + b.$) }
function summarizeV1(beef) { const e = listToArray(beef.txs).map((r) => idxEntry(r.bump_index)); return `bumps=${listToArray(beef.bumps).length} txs=${e.length} idx=${e.join(',')}` }
function summarizeV2(beef) {
  const e = listToArray(beef.txs).map((r) => r.$ === 'TxidOnlyV2' ? 'T:' + bytesHex(listToArray(r.txid)) : idxEntry(r.bump_index))
  return `bumps=${listToArray(beef.bumps).length} txs=${e.length} idx=${e.join(',')}`
}

function outcome(row) {
  switch (row.lane) {
    case 'wire1': { const r = lib.wire1(byteList(row.bytes)); return r.$ === 'Done' ? `Ok ${summarizeV1(r.value)}` : fmtFail(r) }
    case 'wire2': { const r = lib.wire2(byteList(row.bytes)); return r.$ === 'Done' ? `Ok ${summarizeV2(r.value)}` : fmtFail(r) }
    case 'wire2ser': {
      const r = lib.ser_wire2(byteList(row.bytes))
      if (r.$ !== 'Done') return fmtFail(r)
      const p = lib.wire2(byteList(row.bytes))
      if (p.$ !== 'Done') return fmtFail(p)
      return `Ok ${summarizeV2(p.value)} hex=${bytesHex(listToArray(r.value))}`
    }
    case 'wire1ser': {
      const r = lib.ser_wire1(byteList(row.bytes))
      if (r.$ !== 'Done') return fmtFail(r)
      const p = lib.wire1(byteList(row.bytes))
      if (p.$ !== 'Done') return fmtFail(p)
      return `Ok ${summarizeV1(p.value)} hex=${bytesHex(listToArray(r.value))}`
    }
    case 'typed_txidonly': { const r = lib.ser_typed_txidonly(cons(row.txid_bytes)); return r.$ === 'Done' ? `Ok hex=${bytesHex(listToArray(r.value))}` : fmtFail(r) }
    case 'typed_bumpidx': { const r = lib.ser_typed_bumpidx(row.index, row.bumps); return r.$ === 'Done' ? `Ok hex=${bytesHex(listToArray(r.value))}` : fmtFail(r) }
    case 'typed_rawscript': { const r = lib.ser_typed_rawscript(row.script_byte); return r.$ === 'Done' ? `Ok hex=${bytesHex(listToArray(r.value))}` : fmtFail(r) }
    case 'typed_v1_bumpidx': { const r = lib.ser_typed_v1_bumpidx(row.index, row.bumps); return r.$ === 'Done' ? `Ok hex=${bytesHex(listToArray(r.value))}` : fmtFail(r) }
    case 'typed_v1_rawscript': { const r = lib.ser_typed_v1_rawscript(row.script_byte); return r.$ === 'Done' ? `Ok hex=${bytesHex(listToArray(r.value))}` : fmtFail(r) }
    case 'typed_atomic': { const r = lib.ser_typed_atomic(cons(row.subject_bytes), row.inner_kind); return r.$ === 'Done' ? `Ok hex=${bytesHex(listToArray(r.value))}` : fmtFail(r) }
    case 'atomic_parse': {
      const r = lib.atomic_parse_lane(byteList(row.bytes))
      if (r.$ !== 'Done') return fmtFail(r)
      return `Ok subject=${bytesHex(listToArray(r.value.subject_txid))} ${summarizeV2(r.value.inner)}`
    }
    case 'atomic_verify': {
      const r = lib.atomic_verify_lane(byteList(row.bytes), chainView(row.view), knownList(row))
      if (r.$ !== 'Done') return fmtFail(r)
      const v = r.value
      return `AtomicOk records=${v.n_records} anchored=${v.n_anchored} agreement=${v.n_agreement} status=${v.status.$} subject=${bytesHex(listToArray(v.subject_txid))}`
    }
    case 'graph1':
    case 'graph2': {
      const r = row.lane === 'graph1' ? lib.graph1(byteList(row.bytes), chainView(row.view), knownList(row)) : lib.graph2(byteList(row.bytes), chainView(row.view), knownList(row))
      if (r.$ !== 'Done') return fmtFail(r)
      const v = r.value
      return `GraphOk records=${v.n_records} anchored=${v.n_anchored} agreement=${v.n_agreement} status=${v.status.$}`
    }
    default: throw new Error('unknown lane ' + row.lane)
  }
}

const rows = readFileSync(fixturesPath, 'utf8').split(/\r?\n/).filter((l) => l.trim()).map(JSON.parse)
if (!rows.length) throw new Error('empty fixture set')
const seen = new Set(); let failures = 0
for (const row of rows) {
  let got
  try { got = outcome(row) } catch (e) { got = `threw:${String((e && e.message) || e).slice(0, 200)}` }
  const want = row.expected && row.expected.value
  if (seen.has(row.id)) { console.log(`FAIL ${row.id} duplicate-fixture-id`); failures++; continue }
  seen.add(row.id)
  if (got === want) console.log(`PASS ${row.id}`)
  else { console.log(`FAIL ${row.id} want=${want} got=${got}`); failures++ }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
