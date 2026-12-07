#!/usr/bin/env node
/*
 * Wallet-amounts fixture driver for the WideCandidate/WideBasket/WideWallet
 * path (bsv-plan-wallet-amounts).
 *
 * Usage: node conformance/wallet_amounts_driver.mjs <artifact.mjs> <fixtures.jsonl>
 *
 * Host adapter only: JSON -> Bend constructor conversion and result comparison.
 * No wallet logic lives here; the checked two-word (U64) arithmetic, dedup,
 * conflict rejection and BRC-46 name normalization all run inside the freshly
 * compiled artifact (--prepare-artifact from pkgs/wallet/amounts.bend).
 *
 * Capabilities in fixtures.jsonl:
 *   wide_balance  input: wallet            expected: ok {lo,hi} | fail:<tag>
 *   insert_output input: wallet,name,cand  expected: ok {wallet} (invalid names are explicit no-ops)
 *   remove_output input: wallet,name,cand  expected: ok {wallet}
 *   move_output   input: wallet,from,to,cand expected: ok {wallet} | fail:MoveSourceMissing|fail:NameInvalid
 *   normalize     input: name              expected: ok {name}
 *   valid_name    input: name              expected: ok {valid}
 *   from_legacy   input: legacy candidate  expected: ok {some:{lo,hi}} | ok {none:true}
 *
 * Exit code: 0 iff every fixture id is reported exactly once as PASS,
 *            1 on any mismatch, 2 on harness failure.
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node wallet_amounts_driver.mjs <artifact.mjs> <fixtures.jsonl>')
  process.exit(2)
}
const here = dirname(fileURLToPath(import.meta.url))

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const listToArray = (l) => { const out = []; let cur = l; while (cur && cur.$ === 'Con') { out.push(cur.head); cur = cur.tail } return out }

const lib = (await import(pathToFileURL(resolve(artifact)))).default

const mkCandidate = (c) => ({ $: 'WideCandidate', txid: cons(c.txid), vout: c.vout, satoshis: { $: 'U64', lo: c.satoshis.lo, hi: c.satoshis.hi }, script_pubkey: cons(c.script_pubkey) })
const mkWallet = (w) => ({ $: 'WideWallet', baskets: cons(w.baskets.map((b) => ({ $: 'WideBasket', name: b.name, outputs: cons(b.outputs.map(mkCandidate)) }))) })
const mkFromLegacy = (c) => ({ $: 'UtxoCandidate', txid: cons(c.txid), vout: c.vout, satoshis: c.satoshis, script_pubkey: cons(c.script_pubkey) })

const eqList = (a, b, eq) => {
  const xs = listToArray(a), ys = listToArray(b)
  return xs.length === ys.length && xs.every((x, i) => eq(x, ys[i]))
}
const eqCandidate = (a, b) => a && b &&
  eqList(a.txid, b.txid, (x, y) => x === y) &&
  a.vout === b.vout &&
  a.satoshis.lo === b.satoshis.lo && a.satoshis.hi === b.satoshis.hi &&
  eqList(a.script_pubkey, b.script_pubkey, (x, y) => x === y)
const eqBasket = (a, b) => a && b && a.name === b.name && eqList(a.outputs, b.outputs, eqCandidate)
const eqWallet = (a, b) => a && b && a.$ === 'WideWallet' && b.$ === 'WideWallet' && eqList(a.baskets, b.baskets, eqBasket)

const cmpCandidate = (a, b) => {
  const ta = listToArray(a.txid), tb = listToArray(b.txid)
  for (let i = 0; i < Math.min(ta.length, tb.length); i++) { if (ta[i] !== tb[i]) return ta[i] - tb[i] }
  return ta.length - tb.length
}

const errTag = (res) => {
  if (!res) return 'unexpected'
  if (res.$ === 'Done') return { ok: res.value }
  if (res.$ === 'Fail') return { fail: res.error && res.error.$ ? res.error.$ : '?' }
  return { fail: '?' }
}
const balanceOf = (res) => {
  if (res.$ === 'Done') return { ok: res.value }
  if (res.$ === 'Fail') return { fail: res.error && res.error.$ ? res.error.$ : '?' }
  return { fail: '?' }
}

const handleLane = (fx) => {
  const input = fx.input || {}
  switch (fx.capability) {
    case 'wide_balance': {
      const res = lib['wide_balance'](mkWallet(input))
      if (res.$ === 'Done') {
        const v = res.value
        return fx.expected.value === 'ok' && Number(v.lo) === Number(fx.expected.lo) && Number(v.hi) === Number(fx.expected.hi) ? 'ok' : `balance-mismatch lo=${v.lo} hi=${v.hi}`
      }
      if (res.$ === 'Fail') {
        const tag = res.error && res.error.$ ? res.error.$ : '?'
        return fx.expected.value === `fail:${tag}` ? 'ok' : `expected ${fx.expected.value}, got fail:${tag}`
      }
      return 'unexpected'
    }
    case 'insert_output': {
      const res = lib['insert_output'](mkWallet(input.wallet), input.name, mkCandidate(input.candidate))
      const want = fx.expected.wallet ? mkWallet(fx.expected.wallet) : null
      return want && eqWallet(res, want) ? 'ok' : 'wallet-mismatch'
    }
    case 'remove_output': {
      const res = lib['remove_output'](mkWallet(input.wallet), input.name, mkCandidate(input.candidate))
      const want = fx.expected.wallet ? mkWallet(fx.expected.wallet) : null
      return want && eqWallet(res, want) ? 'ok' : 'wallet-mismatch'
    }
    case 'insert_output_checked':
    case 'remove_output_checked': {
      const res = lib[fx.capability](mkWallet(input.wallet), input.name, mkCandidate(input.candidate))
      const verdict = errTag(res)
      if (verdict.fail) {
        return fx.expected.value === `fail:${verdict.fail}` ? 'ok' : `expected ${fx.expected.value}, got fail:${verdict.fail}`
      }
      const want = fx.expected.wallet ? mkWallet(fx.expected.wallet) : null
      return fx.expected.value === 'ok' && want && eqWallet(verdict.ok, want) ? 'ok' : 'wallet-mismatch'
    }
    case 'move_output': {
      const res = lib['move_output'](mkWallet(input.wallet), input.from, input.to, mkCandidate(input.candidate))
      if (res.$ === 'Fail') {
        const tag = res.error && res.error.$ ? res.error.$ : '?'
        return fx.expected.value === `fail:${tag}` ? 'ok' : `expected ${fx.expected.value}, got fail:${tag}`
      }
      if (res.$ === 'Done') {
        const want = fx.expected.wallet ? mkWallet(fx.expected.wallet) : null
        return want && eqWallet(res.value, want) ? 'ok' : 'wallet-mismatch'
      }
      return 'unexpected'
    }
    case 'normalize': {
      const res = lib['normalize_brc46_name'](input.name)
      return fx.expected.name === res ? 'ok' : `name-mismatch got=${JSON.stringify(res)}`
    }
    case 'valid_name': {
      const res = lib['valid_brc46_name'](input.name)
      return Boolean(res) === Boolean(fx.expected.valid) ? 'ok' : 'valid-mismatch'
    }
    case 'from_legacy': {
      const res = lib['from_legacy_fields'](cons(input.txid), input.vout, input.satoshis, cons(input.script_pubkey))
      if (fx.expected.none) return res && res.$ === 'None' ? 'ok' : `expected none, got ${JSON.stringify(res)}`
      if (res && res.$ === 'Some') {
        const v = res.value
        return Number(v.satoshis.lo) === Number(fx.expected.some.lo) && Number(v.satoshis.hi) === Number(fx.expected.some.hi) ? 'ok' : 'some-mismatch'
      }
      return `expected some, got ${JSON.stringify(res)}`
    }
    default:
      return 'unsupported-capability:' + fx.capability
  }
}

const lines = readFileSync(resolve(fixturesPath), 'utf8').split('\n').filter((l) => l.trim().length > 0)
const seen = new Set()
let failures = 0
for (const line of lines) {
  let fx
  try { fx = JSON.parse(line) } catch { console.error('FAIL parse-error: fixture line is not JSON'); failures++; continue }
  if (!fx || typeof fx.id !== 'string' || seen.has(fx.id)) { console.log(`FAIL ${fx && fx.id || '(missing-id)'} duplicate-or-missing-id`); failures++; continue }
  seen.add(fx.id)
  let outcome
  try { outcome = handleLane(fx) } catch (e) { outcome = 'exception:' + (e && e.message ? e.message : String(e)) }
  if (outcome === 'ok') {
    console.log(`PASS ${fx.id}`)
  } else {
    console.log(`FAIL ${fx.id} ${outcome}`)
    failures++
  }
}
process.exit(failures === 0 ? 0 : 1)
