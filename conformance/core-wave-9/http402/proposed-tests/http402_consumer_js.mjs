#!/usr/bin/env node
/* Proposed N36 JS lane for OP_HTTP402 (bsv-h1wa.10).
 *
 * UNRUN: OP_HTTP402 and these exports do not exist yet; the consumer build is
 * coordinator-owned. Usage once built:
 *   node http402_consumer_js.mjs <built consumer.mjs> [vectors.json]
 *
 * Compares caller outcomes only: no policy is reimplemented here. The same
 * vector file feeds http402_consumer_c.c.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [consumerPath, vectorsPath] = process.argv.slice(2)
if (!consumerPath) {
  console.error('usage: http402_consumer_js.mjs <consumer.mjs> [vectors.json]')
  process.exit(2)
}
let c
try {
  c = await import(pathToFileURL(resolve(consumerPath)).href)
} catch (e) {
  console.log(`FAIL harness cannot-import-consumer ${String(e && e.message || e).slice(0, 200)}`)
  console.log('RESULT fail')
  process.exit(1)
}
for (const fn of ['http402SimplePreflight', 'http402VerifyP2pkh', 'http402Settle']) {
  if (typeof c[fn] !== 'function') {
    console.log(`FAIL harness missing-export-${fn}`)
    console.log('RESULT fail')
    process.exit(1)
  }
}

const vectors = JSON.parse(readFileSync(vectorsPath || new URL('./http402_consumer_vectors.json', import.meta.url), 'utf8'))
const fromHex = (h) => Uint8Array.from(Buffer.from(h || '', 'hex'))

function parseStage(s) {
  if (s.startsWith('refused:')) return { stage: 'refused', reason: s.slice('refused:'.length) }
  if (s.startsWith('preflight:')) return { stage: 'preflight', decision: s.slice('preflight:'.length) }
  if (s.startsWith('verified:')) return { stage: 'verified', paidSats: BigInt(s.slice('verified:'.length)) }
  const m = /^settled:(\d+):(new|from-record)$/.exec(s)
  if (!m) throw new Error(`bad expected stage ${s}`)
  return { stage: 'settled', paidSats: BigInt(m[1]), servedFromRecord: m[2] === 'from-record' }
}

function fieldDiff(got, expected) {
  for (const k of Object.keys(expected)) {
    if (got[k] !== expected[k]) return `${k}: expected ${String(expected[k])}, got ${String(got[k])}`
  }
  return null
}

let failed = 0
function report(id, err) {
  if (err === null) console.log(`PASS ${id}`)
  else { console.log(`FAIL ${id} ${err}`); failed++ }
}

for (const row of vectors.preflight) {
  try {
    const got = c.http402SimplePreflight(row.request)
    report(row.id, got.status === 'ok' ? fieldDiff(got, { decision: row.expected.decision }) : `status ${got.status}`)
  } catch (e) { report(row.id, `threw:${String(e && e.message || e).slice(0, 160)}`) }
}

for (const row of vectors.p2pkh) {
  try {
    const got = c.http402VerifyP2pkh({ ...row.request, rawtx: fromHex(row.request.rawtx) })
    if (got.status !== row.expected.status) report(row.id, `status: expected ${row.expected.status}, got ${got.status}`)
    else if (got.status === 'ok' && BigInt(got.paidSats) !== BigInt(row.expected.paidSats)) report(row.id, `paidSats: expected ${row.expected.paidSats}, got ${got.paidSats}`)
    else report(row.id, null)
  } catch (e) { report(row.id, `threw:${String(e && e.message || e).slice(0, 160)}`) }
}

for (const row of vectors.stage) {
  try {
    const r = row.request
    const got = c.http402Settle({
      profile: r.profile,
      preflight: r.preflight,
      original: { method: r.original[0], url: r.original[1], body: r.original[2] },
      paid: { method: r.paid[0], url: r.paid[1], body: r.paid[2] },
      nowMs: BigInt(r.nowMs),
      time: String(r.timeMs),
      expiresAtMs: BigInt(r.expiresAtMs),
      chainPresent: r.chainPresent,
      offerBound: r.offerBound,
      verification: r.verification,
      paidSats: BigInt(r.paidSats),
      wallet: r.wallet,
      walletIsMerge: r.walletIsMerge,
      durable: r.durable,
      durableTxid: fromHex(r.durableTxid),
      broadcast: r.broadcast,
    })
    report(row.id, got.status === 'ok' ? fieldDiff(got, parseStage(row.expected)) : `status ${got.status}`)
  } catch (e) { report(row.id, `threw:${String(e && e.message || e).slice(0, 160)}`) }
}

console.log(failed === 0 ? 'RESULT ok' : `RESULT fail (${failed})`)
process.exit(failed === 0 ? 0 : 1)
