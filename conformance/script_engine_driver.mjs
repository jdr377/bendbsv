#!/usr/bin/env node
/*
 * Script-engine fixture driver for the composed Script machine
 * (bsv-plan-script-engine).
 *
 * Usage: node conformance/script_engine_driver.mjs <artifact.mjs> <fixtures.jsonl> [pins.json]
 *
 * Host adapter limited to byte/constructor conversion and result comparison.
 * No VM/parser/cryptographic logic: scripts are parsed by the Bend library
 * itself (binary:parse_script) and executed by the freshly compiled
 * interpreter (--prepare-artifact from pkgs/script/interpreter.bend).
 *
 * Expected kinds in fixtures.jsonl:
 *   "outcome" with value:
 *     "verified" | "invalid:<Leaf>" | "unsupported:missing-context" |
 *     "resource-limit"
 * Exit code: 0 iff every fixture id is reported exactly once as PASS,
 *            1 on any mismatch, 2 on harness failure.
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'

const [,, artifact, fixturesPath, pinsPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node script_engine_driver.mjs <artifact.mjs> <fixtures.jsonl> [pins.json]')
  process.exit(2)
}
const here = dirname(fileURLToPath(import.meta.url))
const repo = resolve(here, '..')
const pinsFile = pinsPath ? resolve(pinsPath) : join(repo, 'conformance', 'fixtures', 'script-engine', 'pins.json')
const pins = JSON.parse(readFileSync(pinsFile, 'utf8'))
const hexToBytes = (h) => (h === '' ? [] : Array.from({ length: h.length / 2 }, (_, i) => parseInt(h.substr(i * 2, 2), 16)))
const U32List = (bytes) => {
  let l = { $: 'Nil' }
  for (let i = bytes.length - 1; i >= 0; i--) l = { $: 'Con', head: bytes[i], tail: l }
  return l
}
const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const u64 = (n) => ({ $: 'U64', lo: n >>> 0, hi: Math.floor(n / 4294967296) })
const P = (k) => hexToBytes(pins[k])

const lib = (await import(pathToFileURL(resolve(artifact)))).default
const parseScript = lib['parse_script'] || lib['binary:parse_script']
const evaluateScript = lib['evaluate_script']

const mkCtx = (script, overrides) => {
  const f = (overrides && overrides.flags) || {}
  const sats = (overrides && overrides.source_satoshis) ?? pins.tx_source_satoshis
  return {
    $: 'SigContext',
    fork_id_enabled: f.fork_id_enabled ?? true,
    ignore_chronicle: f.ignore_chronicle ?? false,
    nullfail: f.nullfail ?? false,
    require_low_s: f.require_low_s ?? false,
    chronicle_enabled: f.chronicle_enabled ?? false,
    null_dummy: f.null_dummy ?? true,
    version: pins.tx_version,
    locktime: pins.tx_locktime,
    inputs: cons([{ $: 'Input', txid: U32List(P('tx_input_txid')), vout: pins.tx_input_vout, sequence: pins.tx_input_sequence }]),
    outputs: cons([
      { $: 'Output', satoshis: u64(pins.tx_output_0_satoshis), script: U32List(P('tx_output_0_script')) },
      { $: 'Output', satoshis: u64(pins.tx_output_1_satoshis), script: U32List(P('tx_output_1_script')) },
    ]),
    input_index: pins.tx_input_index,
    script,
    code_separator: { $: 'None' },
    source_satoshis: u64(sats),
  }
}

const render = (res) => {
  if (!res || typeof res !== 'object') return 'Threw'
  if (res.$ === 'Verified') return 'verified'
  if (res.$ === 'ResourceLimit') return 'resource-limit'
  if (res.$ === 'Unsupported') {
    const w = res.what
    if (w && w.$ === 'Opcode') return `unsupported:opcode-${w.opcode}`
    if (w && w.$ === 'MissingContext') return 'unsupported:missing-context'
    return 'unsupported:unknown'
  }
  if (res.$ === 'Invalid') {
    const f = res.failure
    if (!f) return 'invalid:?'
    if (f.$ === 'FalseFinalTop') return 'invalid:FalseFinalTop'
    const w = f.what
    return `invalid:${(w && w.$) || '?'}`
  }
  return 'unexpected'
}

const lanes = readFileSync(fixturesPath, 'utf8').split('\n').filter((l) => l.trim().length > 0).map((l) => JSON.parse(l))
let failures = 0
const seen = new Set()
for (const fx of lanes) {
  const id = fx.id
  let got = 'Threw'
  try {
    const parsedUnlock = parseScript(U32List(hexToBytes(fx.input.unlock)))
    const parsedLock = parseScript(U32List(hexToBytes(fx.input.lock)))
    if (parsedUnlock.$ !== 'Done' || parsedLock.$ !== 'Done') {
      throw new Error(`script parse failed unlock=${parsedUnlock.$} lock=${parsedLock.$}`)
    }
    const sigPresent = fx.input.sig_present !== false
    const sats = fx.input.source_satoshis ?? undefined
    const ctx = sigPresent ? mkCtx(parsedLock.value, {
      flags: { ...fx.context.flags, ...fx.context.sig_flags },
      source_satoshis: sats,
    }) : null
    const pol = fx.context.flags
    const policy = {
      $: 'PolicyWithMinimal',
      chronicle_enabled: !!pol.chronicle_enabled,
      nullfail: !!pol.nullfail,
      require_low_s: !!pol.require_low_s,
      null_dummy: pol.null_dummy !== false,
      require_minimal: !!pol.require_minimal,
    }
    const sig = sigPresent ? { $: 'Some', value: ctx } : { $: 'None' }
    const res = evaluateScript(fx.context.u_fuel, fx.context.l_fuel, parsedUnlock.value.instructions, parsedLock.value.instructions, policy, sig)
    got = render(res)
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
