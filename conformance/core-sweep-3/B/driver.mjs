#!/usr/bin/env node
/*
 * Wave-3 Track B thin adapter for pkgs/crypto/brc43_contract.bend.
 *
 * Usage: node conformance/core-sweep-3/B/driver.mjs <artifact.mjs> <fixture.jsonl>
 *   (artifact = --prepare-artifact of pkgs/crypto/brc43_contract.bend)
 *
 * Conversions and serialization only: JSON strings are handed to the real
 * Bend constructors parse_security_level / make_protocol_name / make_key_id
 * (and make_explicit_counterparty for explicit peers), the typed triple is
 * assembled, and invoice43_bytes / protocol_name_bytes / key_id_bytes /
 * derive_child run inside the compiled artifact. No normalization, level
 * mapping, expected values, or case dispatch live here: an out-of-range
 * level string reaches Bend unchanged and fails there.
 *
 * Row capability: "invoice". Expected fields compared (only those present):
 *   value     "ok" | "fail:Invalid"
 *   invoice   lowercase hex of invoice43_bytes
 *   normalized lowercase hex of protocol_name_bytes
 *   key       lowercase hex of key_id_bytes
 *   sec       lowercase hex of the derived child public key (Public op)
 * Prints one PASS/FAIL line per row (FAIL names the mismatched field),
 * then RESULT ok|fail. Exit 0 iff all rows pass, 1 on mismatch, 2 on
 * harness failure (usage / missing artifact export / malformed row).
 * W3-B03 is deliberately NOT handled here: it uses the interface100
 * validate_request driver (see registers/B.json card.route).
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node conformance/core-sweep-3/B/driver.mjs <artifact.mjs> <fixture.jsonl>')
  console.log('RESULT fail')
  process.exit(2)
}

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const uncons = (l) => { const out = []; while (l && l.$ === 'Con') { out.push(l.head); l = l.tail } return out }
const bytesToHex = (l) => Buffer.from(uncons(l)).toString('hex')
const hexToBytes = (h) => Array.from(Buffer.from(h, 'hex'))

let lib
try {
  lib = (await import(pathToFileURL(resolve(artifact)))).default
} catch (e) {
  console.error(`harness: cannot import artifact: ${String((e && e.message) || e)}`)
  console.log('RESULT fail')
  process.exit(2)
}
for (const fn of ['parse_security_level', 'make_protocol_name', 'make_key_id',
  'make_explicit_counterparty', 'invoice43_bytes', 'protocol_name_bytes', 'key_id_bytes', 'derive_child']) {
  if (typeof lib[fn] !== 'function') {
    console.error(`harness: artifact missing export ${fn}`)
    console.log('RESULT fail')
    process.exit(2)
  }
}

const failValue = (r) => `fail:${(r && r.error && r.error.$) || '?'}`

// Returns {value, fields} or throws on malformed rows (no policy here).
const runRow = (fx) => {
  if (fx.capability !== 'invoice') throw new Error(`unknown capability ${fx.capability}`)
  const inp = fx.input || {}
  if (typeof inp.level !== 'string' || typeof inp.protocol !== 'string' || typeof inp.keyID !== 'string') {
    throw new Error('row input must carry string level/protocol/keyID')
  }
  const lv = lib['parse_security_level'](inp.level)
  if (lv.$ === 'Fail') return { value: failValue(lv), fields: {} }
  const pn = lib['make_protocol_name'](inp.protocol)
  if (pn.$ === 'Fail') return { value: failValue(pn), fields: {} }
  const ki = lib['make_key_id'](inp.keyID)
  if (ki.$ === 'Fail') return { value: failValue(ki), fields: {} }
  const inv = { $: 'Invoice43', level: lv.value, name: pn.value, key: ki.value }
  const fields = {
    invoice: bytesToHex(lib['invoice43_bytes'](inv)),
    normalized: bytesToHex(lib['protocol_name_bytes'](pn.value)),
    key: bytesToHex(lib['key_id_bytes'](ki.value)),
  }
  if (inp.priv !== undefined || inp.counterparty !== undefined) {
    if (typeof inp.priv !== 'string' || !inp.counterparty) throw new Error('derivation row needs priv + counterparty')
    let cp
    if (inp.counterparty.$ === 'Explicit') {
      const made = lib['make_explicit_counterparty'](cons(inp.counterparty.sec))
      if (made.$ === 'Fail') return { value: failValue(made), fields }
      cp = made.value
    } else if (inp.counterparty.$ === 'Self' || inp.counterparty.$ === 'Anyone') {
      cp = { $: inp.counterparty.$ }
    } else {
      throw new Error(`unknown counterparty ${inp.counterparty.$}`)
    }
    const res = lib['derive_child'](cons(hexToBytes(inp.priv)), inv, cp, { $: 'Public' })
    if (res.$ === 'Fail') return { value: failValue(res), fields }
    if (!res.value || res.value.$ !== 'ChildPublic') return { value: 'unexpected', fields }
    fields.sec = bytesToHex(res.value.sec)
  }
  return { value: 'ok', fields }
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
  let got
  try {
    got = runRow(fx)
  } catch (e) {
    console.log(`FAIL ${id} field=harness got=${String((e && e.message) || e).slice(0, 200)}`)
    failures += 1
    continue
  }
  if (seen.has(id)) { console.log(`FAIL ${id} field=id got=duplicate`); failures += 1; continue }
  seen.add(id)
  const exp = fx.expected || {}
  if (got.value !== exp.value) {
    console.log(`FAIL ${id} field=value want=${exp.value} got=${got.value}`)
    failures += 1
    continue
  }
  let bad = null
  for (const f of ['invoice', 'normalized', 'key', 'sec']) {
    if (exp[f] !== undefined && exp[f] !== got.fields[f]) { bad = f; break }
  }
  if (bad) {
    console.log(`FAIL ${id} field=${bad} want=${exp[bad]} got=${got.fields[bad]}`)
    failures += 1
  } else {
    console.log(`PASS ${id}`)
  }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
