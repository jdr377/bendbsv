#!/usr/bin/env node
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixturePath] = process.argv.slice(2)
if (!artifact || !fixturePath) {
  console.error('usage: node header_chain_driver.mjs <artifact.mjs> <fixtures.jsonl>')
  process.exit(2)
}
const library = (await import(pathToFileURL(resolve(artifact)))).default

function list(items) {
  let result = { $: 'Nil' }
  for (let i = items.length - 1; i >= 0; i--) {
    result = { $: 'Con', head: items[i], tail: result }
  }
  return result
}

function hexBytes(value) {
  if (typeof value !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(value)) {
    throw new Error('expected lowercase hex bytes')
  }
  return list(Buffer.from(value, 'hex'))
}

function listHex(items) {
  const bytes = []
  while (items.$ === 'Con') {
    bytes.push(items.head)
    items = items.tail
  }
  if (items.$ !== 'Nil') throw new Error('invalid compiled byte list')
  return Buffer.from(bytes).toString('hex')
}

function u64(value) {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(value)) {
    throw new Error('expected decimal U64 string')
  }
  const n = BigInt(value)
  if (n > 0xffffffffffffffffn) throw new Error('U64 out of range')
  return { $: 'U64', lo: Number(n & 0xffffffffn), hi: Number(n >> 32n) }
}

function u64Dec(v) {
  const n = (BigInt(v.hi >>> 0) << 32n) | BigInt(v.lo >>> 0)
  return n.toString(10)
}

function u256FromBeHex(hex) {
  const m = library.u256_from_be_bytes(hexBytes(hex))
  if (m.$ !== 'Some') throw new Error(`invalid U256 BE hex: ${hex}`)
  return m.value
}

function u256ToBeHex(v) {
  return listHex(library.u256_to_be_bytes(v))
}

function makeTip(row) {
  return {
    $: 'ChainTip',
    height: u64(row.height),
    header_id: hexBytes(row.header_id),
    cumulative_work: u256FromBeHex(row.cumulative_work_be),
  }
}

function errorLabel(err) {
  if (err.$ === 'SpvError') {
    return `SpvError/${err.error.$}`
  }
  return err.$
}

function runFixture(row) {
  if (row.op === 'block_work') {
    const res = library.block_work(row.bits >>> 0)
    if ('error' in row.expected) {
      if (res.$ !== 'Fail') return `expected error ${row.expected.error}, got Done`
      const got = errorLabel(res.error)
      return got === row.expected.error ? null : `expected ${row.expected.error}, got ${got}`
    }
    if (res.$ !== 'Done') return `expected Done, got Fail(${errorLabel(res.error)})`
    const gotHex = u256ToBeHex(res.value)
    return gotHex === row.expected.work_be_hex
      ? null
      : `work mismatch: expected ${row.expected.work_be_hex}, got ${gotHex}`
  }

  if (row.op === 'extend_tip_raw') {
    const tip = makeTip(row.tip)
    const rawHeaders = list(row.headers_hex.map(hexBytes))
    const res = library.extend_tip_raw(tip, rawHeaders)
    if ('error' in row.expected) {
      if (res.$ !== 'Fail') return `expected error ${row.expected.error}, got Done`
      const got = errorLabel(res.error)
      return got === row.expected.error ? null : `expected ${row.expected.error}, got ${got}`
    }
    if (res.$ !== 'Done') return `expected Done, got Fail(${errorLabel(res.error)})`
    const out = res.value
    const gotHeight = u64Dec(out.tip.height)
    const gotId = listHex(out.tip.header_id)
    const gotWork = u256ToBeHex(out.tip.cumulative_work)
    const gotAdded = u64Dec(out.added_count)
    const gotBatch = u256ToBeHex(out.batch_work)
    if (gotHeight !== row.expected.height) return `height mismatch: expected ${row.expected.height}, got ${gotHeight}`
    if (gotId !== row.expected.header_id) return `header_id mismatch: expected ${row.expected.header_id}, got ${gotId}`
    if (gotWork !== row.expected.cumulative_work_be) return `cumulative_work mismatch: expected ${row.expected.cumulative_work_be}, got ${gotWork}`
    if (gotAdded !== row.expected.added_count) return `added_count mismatch: expected ${row.expected.added_count}, got ${gotAdded}`
    if (gotBatch !== row.expected.batch_work_be) return `batch_work mismatch: expected ${row.expected.batch_work_be}, got ${gotBatch}`
    return null
  }

  if (row.op === 'compare_fork_raw') {
    const anc = makeTip(row.ancestor)
    const cur = list(row.current_hex.map(hexBytes))
    const cand = list(row.candidate_hex.map(hexBytes))
    const res = library.compare_fork_raw(anc, cur, cand)
    if ('error' in row.expected) {
      if (res.$ !== 'Fail') return `expected error ${row.expected.error}, got Done`
      const got = errorLabel(res.error)
      return got === row.expected.error ? null : `expected ${row.expected.error}, got ${got}`
    }
    if (res.$ !== 'Done') return `expected Done, got Fail(${errorLabel(res.error)})`
    const dec = res.value
    if (dec.$ !== row.expected.decision) return `decision mismatch: expected ${row.expected.decision}, got ${dec.$}`
    if (dec.$ === 'ReorgTo') {
      const gotAncH = u64Dec(dec.common_ancestor_height)
      const gotDet = u64Dec(dec.detached_count)
      const gotH = u64Dec(dec.new_tip.height)
      const gotId = listHex(dec.new_tip.header_id)
      const gotW = u256ToBeHex(dec.new_tip.cumulative_work)
      if (gotAncH !== row.expected.common_ancestor_height) return `ancestor_height mismatch: ${gotAncH}`
      if (gotDet !== row.expected.detached_count) return `detached_count mismatch: ${gotDet}`
      if (gotH !== row.expected.new_tip_height) return `new_tip_height mismatch: ${gotH}`
      if (gotId !== row.expected.new_tip_id) return `new_tip_id mismatch: ${gotId}`
      if (gotW !== row.expected.new_tip_work_be) return `new_tip_work mismatch: expected ${row.expected.new_tip_work_be}, got ${gotW}`
      return null
    }
    if (dec.$ === 'KeepCurrent') {
      const gotCurH = u64Dec(dec.current_tip.height)
      const gotCurId = listHex(dec.current_tip.header_id)
      const gotCurW = u256ToBeHex(dec.current_tip.cumulative_work)
      const gotCandH = u64Dec(dec.candidate_tip.height)
      const gotCandId = listHex(dec.candidate_tip.header_id)
      const gotCandW = u256ToBeHex(dec.candidate_tip.cumulative_work)
      if (gotCurH !== row.expected.current_tip_height) return `current_tip_height mismatch: ${gotCurH}`
      if (gotCurId !== row.expected.current_tip_id) return `current_tip_id mismatch: ${gotCurId}`
      if (gotCurW !== row.expected.current_tip_work_be) return `current_tip_work mismatch: ${gotCurW}`
      if (gotCandH !== row.expected.candidate_tip_height) return `candidate_tip_height mismatch: ${gotCandH}`
      if (gotCandId !== row.expected.candidate_tip_id) return `candidate_tip_id mismatch: ${gotCandId}`
      if (gotCandW !== row.expected.candidate_tip_work_be) return `candidate_tip_work mismatch: ${gotCandW}`
      return null
    }
    return `unknown ForkDecision tag ${dec.$}`
  }

  return `unknown op ${row.op}`
}

const lines = readFileSync(fixturePath, 'utf8').split(/\r?\n/).filter((l) => l.trim().length > 0)
let failed = 0
for (const line of lines) {
  const row = JSON.parse(line)
  const err = runFixture(row)
  if (err === null) {
    console.log(`PASS ${row.id}`)
  } else {
    console.log(`FAIL ${row.id} ${err}`)
    failed++
  }
}
console.log(failed === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failed === 0 ? 0 : 1)
