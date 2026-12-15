#!/usr/bin/env node
/*
 * W3-K08 driver: host adapter only (hex/U64/U256 conversion and canonical
 * outcome comparison). Extension, fork and confirmation decisions all run
 * inside the compiled artifact (k08_runner.bend -> HC production symbols).
 * Ops:
 *   extend_tip_raw / compare_fork_raw  (historical rows w3-k08-01..08, unchanged)
 *   confirmations                      (new policy lane: supplied tip vs subject/required)
 *   extend_and_confirm                 (new policy lane over extend_tip_raw)
 * Expected verdict forms:
 *   {verdict:"Confirmed", depth}
 *   {verdict:"InsufficientConfirmations", depth, required}
 *   {verdict:"FutureHeight", subject_height, tip_height}
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixturePath] = process.argv.slice(2)
if (!artifact || !fixturePath) {
  console.error('usage: node k08_driver.mjs <artifact.mjs> <fixtures.jsonl>')
  process.exit(2)
}
const library = (await import(pathToFileURL(resolve(artifact)))).default

function list(items) {
  let result = { $: 'Nil' }
  for (let i = items.length - 1; i >= 0; i--) result = { $: 'Con', head: items[i], tail: result }
  return result
}
function hexBytes(value) {
  if (typeof value !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(value)) throw new Error('expected lowercase hex bytes')
  return list(Buffer.from(value, 'hex'))
}
function listHex(items) {
  const bytes = []
  while (items.$ === 'Con') { bytes.push(items.head); items = items.tail }
  if (items.$ !== 'Nil') throw new Error('invalid compiled byte list')
  return Buffer.from(bytes).toString('hex')
}
function u64(value) {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(value)) throw new Error('expected decimal U64 string')
  const n = BigInt(value)
  if (n > 0xffffffffffffffffn) throw new Error('U64 out of range')
  return { $: 'U64', lo: Number(n & 0xffffffffn), hi: Number(n >> 32n) }
}
function u64Dec(v) { return ((BigInt(v.hi >>> 0) << 32n) | BigInt(v.lo >>> 0)).toString(10) }
function u256FromBeHex(hex) {
  const m = library.u256_from_be_bytes(hexBytes(hex))
  if (m.$ !== 'Some') throw new Error(`invalid U256 BE hex: ${hex}`)
  return m.value
}
function u256ToBeHex(v) { return listHex(library.u256_to_be_bytes(v)) }
function makeTip(row) {
  return { $: 'ChainTip', height: u64(row.height), header_id: hexBytes(row.header_id), cumulative_work: u256FromBeHex(row.cumulative_work_be) }
}
function errorLabel(err) {
  if (err.$ === 'SpvError') return `SpvError/${err.error.$}`
  return err.$
}
function checkVerdict(v, expected) {
  if (v.$ !== expected.verdict) return `verdict mismatch: expected ${expected.verdict}, got ${v.$}`
  if (v.$ === 'Confirmed') {
    return u64Dec(v.depth) === expected.depth ? null : `depth mismatch: expected ${expected.depth}, got ${u64Dec(v.depth)}`
  }
  if (v.$ === 'InsufficientConfirmations') {
    if (u64Dec(v.depth) !== expected.depth) return `depth mismatch: expected ${expected.depth}, got ${u64Dec(v.depth)}`
    return u64Dec(v.required) === expected.required ? null : `required mismatch: expected ${expected.required}, got ${u64Dec(v.required)}`
  }
  if (v.$ === 'FutureHeight') {
    if (u64Dec(v.subject_height) !== expected.subject_height) return `subject_height mismatch: expected ${expected.subject_height}, got ${u64Dec(v.subject_height)}`
    return u64Dec(v.tip_height) === expected.tip_height ? null : `tip_height mismatch: expected ${expected.tip_height}, got ${u64Dec(v.tip_height)}`
  }
  return `unknown ConfirmationVerdict tag ${v.$}`
}
function checkResultVerdict(res, expected) {
  if ('error' in expected) {
    if (res.$ !== 'Fail') return `expected error ${expected.error}, got Done`
    const got = errorLabel(res.error)
    return got === expected.error ? null : `expected ${expected.error}, got ${got}`
  }
  if (res.$ !== 'Done') return `expected Done, got Fail(${errorLabel(res.error)})`
  return checkVerdict(res.value, expected)
}

function runFixture(row) {
  if (row.op === 'extend_tip_raw') {
    const res = library.extend_tip_raw(makeTip(row.tip), list(row.headers_hex.map(hexBytes)))
    if ('error' in row.expected) {
      if (res.$ !== 'Fail') return `expected error ${row.expected.error}, got Done`
      const got = errorLabel(res.error)
      return got === row.expected.error ? null : `expected ${row.expected.error}, got ${got}`
    }
    if (res.$ !== 'Done') return `expected Done, got Fail(${errorLabel(res.error)})`
    const out = res.value
    if (u64Dec(out.tip.height) !== row.expected.height) return `height mismatch: expected ${row.expected.height}, got ${u64Dec(out.tip.height)}`
    if (listHex(out.tip.header_id) !== row.expected.header_id) return `header_id mismatch: expected ${row.expected.header_id}, got ${listHex(out.tip.header_id)}`
    if (u256ToBeHex(out.tip.cumulative_work) !== row.expected.cumulative_work_be) return `cumulative_work mismatch: expected ${row.expected.cumulative_work_be}, got ${u256ToBeHex(out.tip.cumulative_work)}`
    if (u64Dec(out.added_count) !== row.expected.added_count) return `added_count mismatch: expected ${row.expected.added_count}, got ${u64Dec(out.added_count)}`
    if (u256ToBeHex(out.batch_work) !== row.expected.batch_work_be) return `batch_work mismatch: expected ${row.expected.batch_work_be}, got ${u256ToBeHex(out.batch_work)}`
    return null
  }
  if (row.op === 'compare_fork_raw') {
    const res = library.compare_fork_raw(makeTip(row.ancestor), list(row.current_hex.map(hexBytes)), list(row.candidate_hex.map(hexBytes)))
    if ('error' in row.expected) {
      if (res.$ !== 'Fail') return `expected error ${row.expected.error}, got Done`
      const got = errorLabel(res.error)
      return got === row.expected.error ? null : `expected ${row.expected.error}, got ${got}`
    }
    if (res.$ !== 'Done') return `expected Done, got Fail(${errorLabel(res.error)})`
    const dec = res.value
    if (dec.$ !== row.expected.decision) return `decision mismatch: expected ${row.expected.decision}, got ${dec.$}`
    if (dec.$ === 'ReorgTo') {
      if (u64Dec(dec.common_ancestor_height) !== row.expected.common_ancestor_height) return `ancestor_height mismatch: ${u64Dec(dec.common_ancestor_height)}`
      if (u64Dec(dec.detached_count) !== row.expected.detached_count) return `detached_count mismatch: ${u64Dec(dec.detached_count)}`
      if (u64Dec(dec.new_tip.height) !== row.expected.new_tip_height) return `new_tip_height mismatch: ${u64Dec(dec.new_tip.height)}`
      if (listHex(dec.new_tip.header_id) !== row.expected.new_tip_id) return `new_tip_id mismatch: ${listHex(dec.new_tip.header_id)}`
      if (u256ToBeHex(dec.new_tip.cumulative_work) !== row.expected.new_tip_work_be) return `new_tip_work mismatch: expected ${row.expected.new_tip_work_be}, got ${u256ToBeHex(dec.new_tip.cumulative_work)}`
      return null
    }
    if (dec.$ === 'KeepCurrent') {
      if (u64Dec(dec.current_tip.height) !== row.expected.current_tip_height) return `current_tip_height mismatch: ${u64Dec(dec.current_tip.height)}`
      if (listHex(dec.current_tip.header_id) !== row.expected.current_tip_id) return `current_tip_id mismatch: ${listHex(dec.current_tip.header_id)}`
      if (u256ToBeHex(dec.current_tip.cumulative_work) !== row.expected.current_tip_work_be) return `current_tip_work mismatch: ${u256ToBeHex(dec.current_tip.cumulative_work)}`
      if (u64Dec(dec.candidate_tip.height) !== row.expected.candidate_tip_height) return `candidate_tip_height mismatch: ${u64Dec(dec.candidate_tip.height)}`
      if (listHex(dec.candidate_tip.header_id) !== row.expected.candidate_tip_id) return `candidate_tip_id mismatch: ${listHex(dec.candidate_tip.header_id)}`
      if (u256ToBeHex(dec.candidate_tip.cumulative_work) !== row.expected.candidate_tip_work_be) return `candidate_tip_work mismatch: ${u256ToBeHex(dec.candidate_tip.cumulative_work)}`
      return null
    }
    return `unknown ForkDecision tag ${dec.$}`
  }
  if (row.op === 'confirmations') {
    const v = library.confirmations(makeTip(row.tip), u64(row.subject_height), u64(row.required_confirmations))
    return checkVerdict(v, row.expected)
  }
  if (row.op === 'extend_and_confirm') {
    const res = library.extend_and_confirm(makeTip(row.tip), list(row.headers_hex.map(hexBytes)), u64(row.subject_height), u64(row.required_confirmations))
    return checkResultVerdict(res, row.expected)
  }
  return `unknown op ${row.op}`
}

const lines = readFileSync(fixturePath, 'utf8').split(/\r?\n/).filter((l) => l.trim().length > 0)
let failed = 0
for (const line of lines) {
  const row = JSON.parse(line)
  let err
  try { err = runFixture(row) } catch (e) { err = `threw:${String((e && e.message) || e).slice(0, 200)}` }
  if (err === null) console.log(`PASS ${row.id}`)
  else { console.log(`FAIL ${row.id} ${err}`); failed++ }
}
console.log(failed === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failed === 0 ? 0 : 1)
