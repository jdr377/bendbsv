#!/usr/bin/env node
/*
 * Wave 9 BRC-38 typed-document driver (N08-N16).
 * Companion to conformance/core-wave-9/brc38/brc38_runner.bend.
 * Usage: node driver.mjs <artifact.mjs> <fixture.jsonl>
 * Missing export for a row = FAIL field=export (no abort). Exit 0/1/2.
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node conformance/core-wave-9/brc38/driver.mjs <artifact.mjs> <fixture.jsonl>')
  console.log('RESULT fail')
  process.exit(2)
}

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const hexToBytes = (h) => Array.from(Buffer.from(h || '', 'hex'))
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
  validate_brc38: 'w9_validate',
  canonical_brc38: 'w9_canonical',
  validated_canonical_brc38: 'w9_validated_canonical',
  open_validate_brc38: 'w9_open_validate',
}

const runRow = (fx) => {
  const expName = EXPORT_FOR[fx.capability]
  if (!expName) throw new Error(`unknown capability ${fx.capability}`)
  if (typeof lib[expName] !== 'function') {
    const e = new Error(`missing export ${expName}`)
    e.missingExport = true
    throw e
  }
  const inp = fx.input || {}
  if (fx.capability === 'open_validate_brc38') {
    return asString(lib[expName](cons(hexToBytes(inp.bytes_hex)), cons(hexToBytes(inp.key_hex))))
  }
  return asString(lib[expName](cons(hexToBytes(inp.bytes_hex))))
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
