// BRC-0181-R030, wallet/0181.md L646. Synthetic signing decision only.
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import assert from 'node:assert/strict'

const plan = JSON.parse(execFileSync('python', ['-B', 'scripts/conformance.py',
  '--prepare-artifact', 'pkgs/protocols/spend_policy.bend'], { encoding: 'utf8' }))
const sp = (await import(pathToFileURL(resolve(plan.artifact)).href)).default
const list = xs => xs.reduceRight((tail, head) => ({ $: 'Con', head, tail }), { $: 'Nil' })
const u = lo => ({ $: 'U64', lo, hi: 0 })
const digest = Array.from({length: 32}, (_, i) => i)
const CAND = { $: 'Some', value: { $: 'PolicyRevision', account_id: list([7, 0, 0, 0, 0, 0, 0, 0]), origin_token: list([97]), issued_at: u(200), nonce: list([97]), payload_fingerprint: list(Array(32).fill(9)) } }
const DUREMPTY = { $: 'DurableRevisionEmpty' }
function sign(frozen, presented) {
  const state = { $: 'LedgerState', frozen, frozen_reason: 'manual freeze',
    period_spent: u(1), spent_total: u(1), actions_in_window: u(1),
    distinct_seen_dests: u(0), period_new_dests: u(0), burst_count: u(1) }
  const pending = { $: 'Reservation', seq: u(0), debit: u(1), txid: list(digest),
    reserved_inputs: list([]), dests: list([]), status: { $: 'Pending' },
    now: u(0), new_dests: u(0) }
  const ledger = { $: 'LifecycleLedger', state, next_seq: u(1), entries: list([pending]) }
  return sp.signing_authorization(ledger, u(0), list(presented), u(2000), u(0), CAND, DUREMPTY).$
}
const live = sign(false, digest)
const changed = sign(false, [255, ...digest.slice(1)])
const frozen = sign(true, digest)
console.log({ live, changed, frozen })
assert.equal(live, 'SignPermitted')
assert.equal(changed, 'ChangedTransactionRefused')
assert.equal(frozen, 'SignFrozen', 'BRC-0181-R030 requires in-flight refusal')
