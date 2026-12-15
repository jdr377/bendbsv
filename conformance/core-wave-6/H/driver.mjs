#!/usr/bin/env node
/* Wave-6 Track H thin adapter: converts hex args to Bend values, calls the
 * real pure symbols in http402_wave6_runner.bend, compares the returned
 * canonical string to the frozen expected value. No policy here.
 * Usage: node conformance/core-wave-6/H/driver.mjs <artifact.mjs> <fixture.jsonl>
 * Prints PASS/FAIL per row; exit 0 iff all pass, 1 on mismatch, 2 on harness error.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixtures] = process.argv.slice(2)
if (!artifact || !fixtures) {
  console.error('usage: driver.mjs <artifact.mjs> <fixtures.jsonl>')
  console.log('RESULT fail')
  process.exit(2)
}
let bend
try {
  bend = (await import(pathToFileURL(resolve(artifact)).href)).default
} catch (e) {
  console.error(`harness: cannot import artifact: ${String(e && e.message || e)}`)
  console.log('RESULT fail')
  process.exit(2)
}

function list(items) {
  let tail = { $: 'Nil' }
  for (let i = items.length - 1; i >= 0; i--) tail = { $: 'Con', head: items[i], tail }
  return tail
}
const bl = (buf) => list(Array.from(buf))
function fromBendStr(s) {
  if (typeof s === 'string') return s
  const out = []
  let cur = s
  while (cur && cur.$ === 'SCon') {
    const ch = cur.head
    out.push(String.fromCodePoint(typeof ch === 'number' ? ch : ch.code))
    cur = cur.tail
  }
  return out.join('')
}
function u32le(buf) {
  if (buf.length !== 4) throw new Error(`expected 4-byte u32, got ${buf.length}`)
  return buf.readUInt32LE(0)
}
function outcome(cap, a) {
  switch (cap) {
    case 'w6h_suffix':
      return fromBendStr(bend.w6h_suffix(bl(a[0])))
    case 'w6h_simple_challenge':
      return fromBendStr(bend.w6h_simple_challenge(bl(a[0]), bl(a[1])))
    case 'w6h_simple':
      return fromBendStr(bend.w6h_simple(
        u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), bl(a[5]), bl(a[6]),
        bl(a[7]), bl(a[8]), bl(a[9]), bl(a[10]), bl(a[11]), bl(a[12]),
        u32le(a[13]), u32le(a[14]), u32le(a[15])))
    case 'w6h_p2pkh_req':
      return fromBendStr(bend.w6h_p2pkh_req(...a.map(bl)))
    case 'w6h_p2pkh_base':
      return fromBendStr(bend.w6h_p2pkh_base(bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3])))
    case 'w6h_p2pkh_signed':
      return fromBendStr(bend.w6h_p2pkh_signed(bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), bl(a[5])))
    case 'w6h_p2pkh_shape':
      return fromBendStr(bend.w6h_p2pkh_shape(bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4])))
    case 'w6h_x402':
      return fromBendStr(bend.w6h_x402(bl(a[0]), bl(a[1]), u32le(a[2]), u32le(a[3])))
    default:
      throw new Error(`unknown w6h capability ${cap}`)
  }
}

const seen = new Set()
let failures = 0
for (const line of readFileSync(fixtures, 'utf8').trimEnd().split('\n')) {
  if (!line.trim()) continue
  const fx = JSON.parse(line)
  const { id, capability, args, expected } = fx
  if (typeof id !== 'string' || seen.has(id) || expected?.kind !== 'value' ||
      !Array.isArray(args) || args.some(x => typeof x !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(x))) {
    console.error(`harness: invalid or duplicate fixture ${id}`)
    console.log('RESULT fail')
    process.exit(2)
  }
  seen.add(id)
  try {
    const got = outcome(capability, args.map(x => Buffer.from(x, 'hex')))
    if (got === expected.value) {
      console.log(`PASS ${id}`)
    } else {
      console.log(`FAIL ${id} expected ${expected.value}, got ${got}`)
      failures++
    }
  } catch (e) {
    console.log(`FAIL ${id} ${e.message}`)
    failures++
  }
}
console.log(failures === 0 ? 'RESULT ok' : `RESULT fail (${failures})`)
process.exit(failures === 0 ? 0 : 1)
