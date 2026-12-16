#!/usr/bin/env node
/*
 * S06 rcv trace driver SKETCH — UNRUN (Worker C). Coordinator runs it.
 * Adapted from conformance/core-wave-6/G/driver.mjs rcv lane (conversions and
 * canonical serializations copied; see NOTES.md s6). Artifact must export the
 * s06_* wrappers from s06_trace_runner.bend (prepare via
 * scripts/conformance.py --prepare-artifact). Rows assert exact serialized
 * Bend state; `credit_host_expected` is host-lane documentation only and is
 * NOT asserted here (credit lives on the WalletState/OP40 lane, NOTES s4/s8).
 *
 * Usage: node conformance/core-wave-8/S06/driver.mjs <artifact.mjs> <fixture.jsonl>
 * Prints PASS/FAIL per row, then RESULT ok|fail. Exit 0/1/2 as in G driver.
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node conformance/core-wave-8/S06/driver.mjs <artifact.mjs> <fixture.jsonl>')
  console.log('RESULT fail')
  process.exit(2)
}

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const uncons = (l) => { const out = []; while (l && l.$ === 'Con') { out.push(l.head); l = l.tail } return out }
const bytesHex = (l) => Buffer.from(uncons(l)).toString('hex')
const u64 = (n) => { const v = BigInt(n); return { $: 'U64', lo: Number(v & 0xffffffffn), hi: Number(v >> 32n) } }
const u64dec = (u) => ((BigInt(u.hi >>> 0) << 32n) | BigInt(u.lo >>> 0)).toString()

let lib
try {
  lib = (await import(pathToFileURL(resolve(artifact)))).default
} catch (e) {
  console.error(`harness: cannot import artifact: ${String((e && e.message) || e)}`)
  console.log('RESULT fail')
  process.exit(2)
}
const NEED = { counter: 's06_counter', allocate: 's06_allocate', discover: 's06_discover', unsee: 's06_unsee', adopt: 's06_adopt_receipt', decide: 's06_decide_str', finish: 's06_finish' }
for (const name of Object.values(NEED)) {
  if (typeof lib[name] !== 'function') {
    console.error(`harness: artifact missing export ${name}`)
    console.log('RESULT fail')
    process.exit(2)
  }
}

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
const serState = (s) =>
  `src=${bytesHex(s.source_id)};gen=${u64dec(s.generation)};cursor=${u64dec(s.next_cursor)};` +
  `seen=${uncons(s.seen_outpoints).map(bytesHex).join('|')}`
const serReceipt = (s) =>
  `next=${u64dec(s.next_index)};entries=` +
  uncons(s.entries).map((en) =>
    `${u64dec(en.index)}:${en.active ? 1 : 0}:${uncons(en.seen).map(bytesHex).join('|')}`).join(';')

const runRow = (fx) => {
  const inp = fx.input || {}
  switch (fx.capability) {
    case 'counter':
      return u64dec(lib['s06_counter'](buildReceiptState(inp.state)))
    case 'allocate': {
      const r = lib['s06_allocate'](buildReceiptState(inp.state))
      if (r.$ === 'IndexExhausted') return 'exhausted'
      if (r.$ !== 'Allocated') throw new Error(`s06_allocate: unknown result ${r.$}`)
      return `allocated:${u64dec(r.index)}:${serReceipt(r.state)}`
    }
    case 'discover':
      return serReceipt(lib['s06_discover'](buildReceiptState(inp.state), u64(inp.index), cons(inp.outpoint), buildIngestion(inp.ingestion)))
    case 'unsee':
      return serReceipt(lib['s06_unsee'](buildReceiptState(inp.state), u64(inp.index), cons(inp.outpoint)))
    case 'adopt':
      return serReceipt(lib['s06_adopt_receipt'](Boolean(inp.saved), buildReceiptState(inp.candidate), buildReceiptState(inp.live)))
    case 'decide':
      return lib['s06_decide_str'](buildEvent(inp.event), buildState(inp.state))
    case 'finish':
      return serState(lib['s06_finish'](buildEvent(inp.event), buildState(inp.state), buildIngestion(inp.ingestion)))
    default:
      throw new Error(`unknown capability ${fx.capability}`)
  }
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
  let got
  try {
    got = runRow(fx)
  } catch (e) {
    console.log(`FAIL ${fx.id} field=harness got=${String((e && e.message) || e).slice(0, 200)}`)
    failures += 1
    continue
  }
  if (seen.has(fx.id)) { console.log(`FAIL ${fx.id} field=id got=duplicate`); failures += 1; continue }
  seen.add(fx.id)
  const want = (fx.expected || {}).value
  if (want !== undefined && want !== got) {
    console.log(`FAIL ${fx.id} field=value want=${want} got=${got}`)
    failures += 1
  } else {
    console.log(`PASS ${fx.id}`)
  }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
