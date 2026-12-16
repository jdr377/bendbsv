#!/usr/bin/env node
/*
 * S16 driver SKETCH -- UNRUN (Worker F). Coordinator runs it via agent_job.
 * Pattern adapted from conformance/core-wave-8/S06/driver.mjs and
 * conformance/core-wave-6/G/driver.mjs (conversions copied).
 * Artifact must export the s16_* wrappers from s16_runner.bend (prepare via
 * scripts/conformance.py --prepare-artifact). Capabilities:
 *   jcs_canonical      -> s16_jcs_canonical_str(bytes) : String
 *   export_header      -> s16_export_header_str(brc,title,version) : String
 *   timestamp          -> s16_timestamp_str(text) : String
 *   envelope_counting  -> s16_import_counting(bytes, dummy_pw_bytes)
 *                         : (stage & calls:Nat & kib:U32), serialized
 *                           "stage;calls=N;kib=N" (stub stops before GCM)
 *   argon2_port        -> s16_argon2id_port_str() : String
 *   validate_brc38 / canonical_brc38 -> Phase-2 wrappers
 *                         s16_validate_brc38 / s16_canonical_brc38 : String
 *                         (missing export FAILs only those rows, by design)
 * Missing export for a row = FAIL field=export (no abort). Exit 0/1/2.
 * UNRUN RISK: tuple (&) and Nat JS shapes in the generated artifact are
 * handled defensively below; coordinator adjusts to the actual artifact.
 *
 * Usage: node conformance/core-wave-8/S16/driver.mjs <artifact.mjs> <fixture.jsonl>
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node conformance/core-wave-8/S16/driver.mjs <artifact.mjs> <fixture.jsonl>')
  console.log('RESULT fail')
  process.exit(2)
}

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const bytesToCons = (arr) => cons(arr)
const hexToBytes = (h) => Array.from(Buffer.from(h || '', 'hex'))
const natStr = (v) => {
  if (typeof v === 'bigint' || typeof v === 'number') return String(v)
  if (Array.isArray(v)) return natStr(v[0])
  if (v && typeof v === 'object') return String(v.value ?? v.n ?? JSON.stringify(v))
  return String(v)
}
const tuple3 = (r) => {
  // Bend (String & Nat & U32) compiles right-nested: Tuple(fst, Tuple(fst, snd))
  if (r && r.$ === 'Tuple' && r.snd && r.snd.$ === 'Tuple') return [r.fst, r.snd.fst, r.snd.snd]
  if (Array.isArray(r)) return r
  throw new Error(`envelope_counting: unexpectedly tuple shape ${JSON.stringify(r)}`)
}
const asString = (r) => {
  if (typeof r === 'string') return r
  if (r && typeof r === 'object' && typeof r.$ === 'string') {
    if (r.$ === 'Done') return asString(r.value ?? r[0])
    if (r.$ === 'Fail') return 'Fail:' + JSON.stringify(r.error ?? r.value ?? r[0])
  }
  return String(r)
}

let lib
try {
  lib = (await import(pathToFileURL(resolve(artifact)))).default
} catch (e) {
  console.error(`harness: cannot import artifact: ${String((e && e.message) || e)}`)
  console.log('RESULT fail')
  process.exit(2)
}

const EXPORT_FOR = {
  jcs_canonical: 's16_jcs_canonical_str',
  export_header: 's16_export_header_str',
  timestamp: 's16_timestamp_str',
  envelope_counting: 's16_import_counting',
  argon2_port: 's16_argon2id_port_str',
  validate_brc38: 's16_validate_brc38',
  canonical_brc38: 's16_canonical_brc38',
}
const DUMMY_PW = [112, 119] // "pw" placeholder; NFC is a host duty, never done here

// HOST_ONLY model of oracle import_doc validate-then-commit (dest snapshot).
// Pure Bend validators return Fail before any commit point exists; the JS
// only assigns dest on Done. This models the future host composition and is
// NOT Bend evidence (see NOTES.md s5).
let dest = 'SENTINEL'

const runRow = (fx) => {
  const expName = EXPORT_FOR[fx.capability]
  if (!expName) throw new Error(`unknown capability ${fx.capability}`)
  if (typeof lib[expName] !== 'function') {
    const e = new Error(`missing export ${expName}`)
    e.missingExport = true
    throw e
  }
  const inp = fx.input || {}
  switch (fx.capability) {
    case 'jcs_canonical':
      return asString(lib.s16_jcs_canonical_str(bytesToCons(hexToBytes(inp.bytes_hex))))
    case 'export_header':
      return asString(lib.s16_export_header_str(inp.brc, inp.title, inp.version))
    case 'timestamp':
      return asString(lib.s16_timestamp_str(inp.text))
    case 'envelope_counting': {
      const [stage, calls, kib] = tuple3(lib.s16_import_counting(bytesToCons(hexToBytes(inp.bytes_hex)), bytesToCons(DUMMY_PW)))
      return `${stage};calls=${natStr(calls)};kib=${natStr(kib)}`
    }
    case 'argon2_port':
      return asString(lib.s16_argon2id_port_str())
    case 'validate_brc38': {
      const before = dest
      const got = asString(lib.s16_validate_brc38(bytesToCons(hexToBytes(inp.bytes_hex))))
      if (got === 'ok') dest = inp.bytes_hex
      else if (dest !== before) return got + ';dest-changed=BAD'
      return got
    }
    case 'canonical_brc38':
      return asString(lib.s16_canonical_brc38(bytesToCons(hexToBytes(inp.bytes_hex))))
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
  if (seen.has(fx.id)) { console.log(`FAIL ${fx.id} field=id got=duplicate`); failures += 1; continue }
  seen.add(fx.id)
  let got
  try {
    got = runRow(fx)
  } catch (e) {
    console.log(`FAIL ${fx.id} field=${e.missingExport ? 'export' : 'harness'} got=${String((e && e.message) || e).slice(0, 200)}`)
    failures += 1
    continue
  }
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
