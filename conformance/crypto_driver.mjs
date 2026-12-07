#!/usr/bin/env node
/*
 * CHECKSIG SigContext driver for the retained crypto regression fixtures
 * (bsv-plan-crypto-regressions).
 *
 * Usage: node conformance/crypto_driver.mjs <artifact.mjs> <checksig.jsonl>
 *
 * This host adapter is limited to byte/constructor conversion and result
 * comparison. It contains NO cryptographic or consensus logic: the
 * freshly compiled Bend library (dependency-aware artifact of
 * pkgs/script/signature_ops.bend) computes the operations, this file
 * converts hex to Bend runtime values, calls them, and compares.
 *
 * Expected kinds in checksig.jsonl:
 *   "stack"  value: "true-push" | "false-push" | "empty"
 *     Done{ScriptStack} is classified by its items: no items -> "empty";
 *     top item with exactly byte [1] -> "true-push";
 *     top item with zero bytes -> "false-push"; anything else fails.
 *   "error"  value: the exact SigOpError constructor name
 *     Fail{...} reports its variant; Done{...} is a mismatch.
 * Exit code: 0 iff every fixture id is reported exactly once as PASS,
 * 1 on any mismatch/unknown id/missing id, 2 on harness failure.
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node crypto_driver.mjs <artifact.mjs> <checksig.jsonl>')
  process.exit(2)
}
const here = dirname(fileURLToPath(import.meta.url))
const artifactPath = resolve(artifact)

const lib = (await import(pathToFileURL(artifactPath))).default

const U32List = (bytes) => {
  let l = { $: 'Nil' }
  for (let i = bytes.length - 1; i >= 0; i--) l = { $: 'Con', head: bytes[i], tail: l }
  return l
}
const hexToBytes = (h) => {
  if (h === '') return []
  const out = []
  for (let i = 0; i < h.length; i += 2) out.push(parseInt(h.substr(i, 2), 16))
  return out
}
const listToBytes = (l) => { const out = []; let cur = l; while (cur && cur.$ === 'Con') { out.push(cur.head); cur = cur.tail } return out }
const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }

const item = (b) => ({ $: 'StackBytes', bytes: U32List(hexToBytes(b)) })
const mkStack = (itemsTopFirst) => ({ $: 'ScriptStack', items: cons(itemsTopFirst) })

const pushInst = (enc, dataHex, offset) => ({ $: 'Push', encoding: { $: enc }, data: U32List(hexToBytes(dataHex)), offset, nonminimal: false })
const smallInt = (opcode, offset) => ({ $: 'SmallInt', opcode, offset })
const instructionsOf = (scriptHex) => {
  const bytes = hexToBytes(scriptHex)
  const out = []
  let off = 0
  while (off < bytes.length) {
    const op = bytes[off]
    if (op >= 0x01 && op <= 0x4b) {
      out.push(pushInst('DirectPush', bytes.slice(off + 1, off + 1 + op).map((b) => b.toString(16).padStart(2, '0')).join(''), off))
      off += 1 + op
    } else if (op === 0xac || op === 0x76 || op === 0xa9 || op === 0x88) {
      out.push(smallInt(op, off))
      off += 1
    } else {
      throw new Error('unsupported opcode 0x' + op.toString(16) + ' in subscript')
    }
  }
  return cons(out)
}
const u64 = (n) => ({ $: 'U64', lo: n >>> 0, hi: Math.floor(n / 4294967296) })

const mkInputs = (tx) => tx.inputs.map((i) => ({ $: 'Input', txid: U32List(hexToBytes(i.txid)), vout: i.vout, sequence: i.sequence }))
const mkOutputs = (tx) => tx.outputs.map((o) => ({ $: 'Output', satoshis: u64(o.amount), script: U32List(hexToBytes(o.script)) }))
const ctxOf = (fx) => {
  const t = fx.context.tx
  const f = fx.context.flags
  return {
    $: 'SigContext',
    fork_id_enabled: !!f.fork_id_enabled,
    ignore_chronicle: !!f.ignore_chronicle,
    nullfail: !!f.nullfail,
    require_low_s: !!f.require_low_s,
    chronicle_enabled: !!f.chronicle_enabled,
    null_dummy: !!f.null_dummy,
    version: t.version,
    locktime: t.locktime,
    inputs: cons(mkInputs(t)),
    outputs: cons(mkOutputs(t)),
    input_index: fx.context.input_index,
    script: { $: 'Script', instructions: instructionsOf(fx.context.script) },
    code_separator: fx.context.separator == null ? { $: 'None' } : { $: 'Some', value: fx.context.separator },
    source_satoshis: u64(fx.context.source_satoshis),
  }
}

const stackVerdict = (res) => {
  // Done{ScriptStack} -> 'empty' | 'true-push' | 'false-push' | 'other'
  if (res.$ === 'Done') {
    const st = res.value
    const first = st && st.items
    if (!first || first.$ === 'Nil') return 'empty'
    const top = first.head
    const bytes = top.$ === 'StackBytes' ? listToBytes(top.bytes) : null
    if (bytes == null) return 'other'
    if (bytes.length === 1 && bytes[0] === 1) return 'true-push'
    if (bytes.length === 0) return 'false-push'
    return 'other'
  }
  if (res.$ === 'Fail') return `Fail(${res.error.$})`
  return `Unexpected(${typeof res})`
}

const lanes = readFileSync(fixturesPath, 'utf8').split('\n').filter((l) => l.trim().length > 0).map((l) => JSON.parse(l))

let failures = 0
const seen = new Set()
for (const fx of lanes) {
  const label = fx.id
  let out
  try {
    const ctx = ctxOf(fx)
    const stack = mkStack(fx.stack.map(item))
    const op = { checksig: 'checksig', checksigverify: 'checksigverify', checkmultisig: 'checkmultisig', checkmultisigverify: 'checkmultisigverify' }[fx.capability]
    if (!op) throw new Error('unknown capability ' + fx.capability)
    out = lib[op](stack, ctx)
  } catch (e) {
    out = { $: 'Threw', message: String(e).slice(0, 200) }
  }
  const got = stackVerdict(out)
  const want = fx.expected.value
  let ok
  if (fx.expected.kind === 'stack') {
    ok = got === want
  } else if (fx.expected.kind === 'error') {
    ok = got === `Fail(${want})`
  } else {
    ok = false
  }
  if (seen.has(label)) {
    console.log(`FAIL ${label} duplicate-fixture-id`)
    failures += 1
    continue
  }
  seen.add(label)
  if (ok) {
    console.log(`PASS ${label}`)
  } else {
    console.log(`FAIL ${label} want=${want} got=${got}`)
    failures += 1
  }
}
const ids = new Set(lanes.map((l) => l.id))
for (const id of ids) {
  if (!seen.has(id)) {
    console.log(`FAIL ${id} no-verdict-reported`)
    failures += 1
  }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
if (failures !== 0) process.exit(1)
process.exit(0)
