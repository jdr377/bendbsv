// Wave-6 Track A spend-policy lane (A03/A04, BRC-0181-R019/R025/R030).
// Frozen expectations in cases.json, derived from pinned 0181.md text:
// SS5.2 check 6 (line 362): dcaps = caps of dests PRESENT in the request
//   carrying a dest_caps entry; REJECT iff total > min(dcaps).
// SS5.3 (lines 397-422): five ordered fee checks before signing.
// SS6 (lines 544-573): seq-identity rollback, settled-once.
// SS9 (lines 644-650): freeze denies in-flight; expiry auto-revokes;
//   supersession needs durable state; unavailable durable refuses.
// Signing-gate expectations use the wave-6 signing_authorization signature
// (ledger, seq, presented, now, expiry_epoch, candidate, durable). On the
// base revision the extra arguments are ignored by the JS artifact and the
// expiry/supersession cases fail RED (SignPermitted instead of refusal).
// Harness premise (same bound as check_spend_freeze_trace.mjs): synthetic
// VerifiedPolicyEnvelope values prove binding logic over a supplied verified
// snapshot, never signature authenticity.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import assert from 'node:assert/strict'

const plan = JSON.parse(execFileSync('python', ['-B', 'scripts/conformance.py',
  '--prepare-artifact', 'pkgs/protocols/spend_policy.bend'], { encoding: 'utf8' }))
const sp = (await import(pathToFileURL(resolve(plan.artifact)).href)).default

const list = xs => xs.reduceRight((tail, head) => ({ $: 'Con', head, tail }), { $: 'Nil' })
function unlist(node) {
  const out = []; let cur = node
  while (cur.$ === 'Con') { out.push(cur.head); cur = cur.tail }
  assert.equal(cur.$, 'Nil'); return out
}
const u = n => { const v = BigInt(n); return { $: 'U64', lo: Number(v & 0xffffffffn), hi: Number((v >> 32n) & 0xffffffffn) } }
const uval = o => BigInt(o.lo) + (BigInt(o.hi) << 32n)
const bytesOf = s => Array.from(s).map(ch => ch.codePointAt(0))
const strOf = node => String.fromCodePoint(...unlist(node))
const member = (k, v) => ({ $: 'PacketMember', key: k, value: v })
const pstr = s => ({ $: 'PacketString', text: s })
const pint = n => ({ $: 'PacketInteger', value: { $: 'PacketJsonInteger', magnitude: u(n), negative: false } })
const pbool = b => ({ $: 'PacketBoolean', value: b })
const parr = xs => ({ $: 'PacketArray', elements: list(xs) })

const AGENT = 'agent-a1'
const p2pkhScript = h => [118, 169, 20, ...Array(20).fill(h), 136, 172]
const p2pkhDest = h => 'p2pkh:' + h.toString(16).padStart(2, '0').repeat(20)
const DEST_A = p2pkhDest(0x11), DEST_B = p2pkhDest(0x22), DEST_C = p2pkhDest(0x33), DEST_X = p2pkhDest(0x44)
const draftBytes = [10, 20, 30, 40, 50]
const commitment = [...createHash('sha256').update(Buffer.from(draftBytes)).digest()]

function policyObj(f) {
  return {
    $: 'PolicyRecord',
    expiry_epoch: u(f.expiry), per_tx_cap: u(f.per_tx), period_cap: u(f.period_cap),
    period_window_s: u(f.period_window), total_budget: u(f.total_budget), rate_limit: u(f.rate),
    dest_caps_min: u(f.dest_min), has_dest_caps: f.has_dest,
    escalate_over_per_tx: f.esc_tx, escalate_off_allowlist: f.esc_off,
    cb_burst_per_s: u(f.cb_burst), cb_max_new_dests: u(f.cb_dests),
  }
}
function makeEnvelope({ fields, max_fee = 100, origin = AGENT, allowlist = [], caps = [], issued_at = 200, nonce = 'a1', digestFill = 9 }) {
  const rows = [
    ['account_id', pint(7)], ['cb_burst_per_s', pint(fields.cb_burst)], ['cb_max_new_dests', pint(fields.cb_dests)],
    ['dest_allowlist', parr(allowlist.map(pstr))], ['dest_caps', parr(caps.map(([d, c]) => parr([pstr(d), pint(c)])))],
    ['escalate_off_allowlist', pbool(fields.esc_off)], ['escalate_over_per_tx', pbool(fields.esc_tx)],
    ['expiry_epoch', pint(fields.expiry)], ['issued_at', pint(issued_at)], ['max_fee', pint(max_fee)],
    ['nonce', pstr(nonce)], ['origin_token', pstr(origin)], ['per_tx_cap', pint(fields.per_tx)],
    ['period_cap', pint(fields.period_cap)], ['period_window_s', pint(fields.period_window)],
    ['rate_limit', pint(fields.rate)], ['total_budget', pint(fields.total_budget)],
  ]
  return {
    $: 'VerifiedPolicyEnvelope', payload: list(rows.map(([k, v]) => member(k, v))),
    digest: list(Array(32).fill(digestFill)), canonical: list([]),
  }
}
function ledgerObj(state = {}) {
  const s = { frozen: false, frozen_reason: 'manual freeze', period_spent: 0n, spent_total: 0n, actions_in_window: 0n, distinct_seen_dests: 0n, period_new_dests: 0n, burst_count: 0n, ...state }
  return {
    $: 'LifecycleLedger',
    state: {
      $: 'LedgerState', frozen: s.frozen, frozen_reason: s.frozen_reason,
      period_spent: u(s.period_spent), spent_total: u(s.spent_total), actions_in_window: u(s.actions_in_window),
      distinct_seen_dests: u(s.distinct_seen_dests), period_new_dests: u(s.period_new_dests), burst_count: u(s.burst_count),
    },
    next_seq: u(s.next_seq ?? 0n), entries: list(s.entries ?? []),
  }
}
const outpoint = (byte, vout) => ({ $: 'Outpoint', txid: list(Array(32).fill(byte)), vout })
const out = (h, amt) => ({ $: 'PolicyOutput', script: { $: 'PolicyRawScript', bytes: list(p2pkhScript(h)) }, satoshis: u(amt) })
function verdictStr(v) {
  if (v.$ === 'AllowAuto') return 'allow-auto:' + v.reason
  if (v.$ === 'Escalate') return 'escalate:' + v.reason
  return 'reject:' + v.reason
}
function assertUnchanged(before, after, label) {
  assert.equal(JSON.stringify(after), JSON.stringify(before), `${label}: ledger unchanged`)
}
function counters(ledger) {
  const s = ledger.state
  return {
    frozen: s.frozen, period_spent: uval(s.period_spent), spent_total: uval(s.spent_total),
    actions_in_window: uval(s.actions_in_window), distinct_seen_dests: uval(s.distinct_seen_dests),
    period_new_dests: uval(s.period_new_dests), burst_count: uval(s.burst_count), next_seq: uval(ledger.next_seq),
  }
}
const rev = ({ issued = 200, nonce = 'a1', acct = [7, 0, 0, 0, 0, 0, 0, 0], fp = 9 } = {}) => ({
  $: 'PolicyRevision', account_id: list(acct), origin_token: list(bytesOf(AGENT)),
  issued_at: u(issued), nonce: list(bytesOf(nonce)), payload_fingerprint: list(Array(32).fill(fp)),
})
const candidate = { $: 'Some', value: rev() }
const durableCurrent = { $: 'DurableRevisionCurrent', revision: rev() }
const durableSuperseded = { $: 'DurableRevisionCurrent', revision: rev({ issued: 300 }) }
const durableUnavailable = { $: 'DurableRevisionUnavailable' }
const durableEmpty = { $: 'DurableRevisionEmpty' }
// Wave-6 signing call: (ledger, seq, presented, now, expiry, candidate, durable)
const sign = (ledger, seq, presented, now, expiry, cand, durable) =>
  sp.signing_authorization(ledger, u(seq), list(presented), u(now), u(expiry), cand, durable)

const MUTATE = process.env.W6A_MUTATE === '1'
let failures = 0
function check(id, fn) {
  try { fn(); console.log(`PASS ${id}`) }
  catch (e) { failures += 1; console.log(`FAIL ${id} ${String(e.message || e).slice(0, 300)}`) }
}

// ---------- A03: dest_caps present-only (SS5.2 check 6) ----------
const F3 = { expiry: 0, per_tx: 100000, period_cap: 1000000, period_window: 3600, total_budget: 1000000, rate: 1000000, dest_min: 10, has_dest: true, esc_tx: false, esc_off: false, cb_burst: 0, cb_dests: 0 }
const pol3 = policyObj(F3)
// Caps: A=10 (tight), B=1000. C allowlisted uncapped. Global min = 10.
const env3 = () => makeEnvelope({ fields: F3, max_fee: 100, allowlist: [DEST_C], caps: [[DEST_A, 10], [DEST_B, 1000]] })
const draft3 = (outputs, over = {}) => sp.reserve_draft_spend(
  over.envelope ?? env3(), over.policy ?? pol3, list(outputs), list(draftBytes),
  list(over.inputs ?? [outpoint(9, 0)]), list(bytesOf(AGENT)), u(over.now ?? 2000),
  over.knowledge ?? { $: 'NoFeeTracking' }, over.durable ?? durableEmpty, over.ledger ?? ledgerObj())

check('a03-destcaps-b-500-permitted', () => {
  // Present dcaps = [1000]; total 500 <= 1000 -> ALLOW (SS5.2 check 6).
  // Mutant control flips this expectation (see W6A_MUTATE below).
  const led = ledgerObj(); const o = draft3([out(0x22, 500)], { ledger: led })
  const want = MUTATE ? 'reject:over per-destination cap' : 'Reserved'
  assert.equal(o.$, want, JSON.stringify(o.verdict ?? o))
  if (!MUTATE) {
    assert.equal(uval(o.ledger.state.spent_total), 500n)
    assert.deepEqual(unlist(o.reservation.txid), commitment)
    assert.deepEqual(unlist(o.reservation.dests).map(strOf), [DEST_B])
  }
})
console.log(MUTATE ? 'FAIL a03-destcaps-b-500-permitted mutant-expectation-applied' : 'PASS a03-destcaps-b-500-permitted-control-note')
check('a03-destcaps-b-1000-boundary', () => {
  const o = draft3([out(0x22, 1000)])
  assert.equal(o.$, 'Reserved', 'total == present cap passes check 6')
})
check('a03-destcaps-b-1001-forbidden', () => {
  const led = ledgerObj(); const o = draft3([out(0x22, 1001)], { ledger: led })
  assert.equal(o.$, 'ReserveRefused'); assert.equal(verdictStr(o.verdict), 'reject:over per-destination cap')
  assertUnchanged(led, o.ledger, 'b-1001')
})
check('a03-destcaps-a-50-forbidden', () => {
  const led = ledgerObj(); const o = draft3([out(0x11, 50)], { ledger: led })
  assert.equal(o.$, 'ReserveRefused'); assert.equal(verdictStr(o.verdict), 'reject:over per-destination cap')
  assertUnchanged(led, o.ledger, 'a-50')
})
check('a03-destcaps-a5-b500-total-vs-min', () => {
  // Normative check 6 compares TOTAL (505) with min(present dcaps)=10.
  const led = ledgerObj(); const o = draft3([out(0x11, 5), out(0x22, 500)], { ledger: led })
  assert.equal(o.$, 'ReserveRefused'); assert.equal(verdictStr(o.verdict), 'reject:over per-destination cap')
  assertUnchanged(led, o.ledger, 'a5-b500')
})
check('a03-destcaps-uncapped-c-permitted', () => {
  // C is allowlisted, carries no dest_caps entry: dcaps empty -> check 6 passes.
  const o = draft3([out(0x33, 500)])
  assert.equal(o.$, 'Reserved', 'no present dcaps entry must not inherit global min')
  assert.equal(uval(o.ledger.state.spent_total), 500n)
})
check('a03-altered-payout-over-pertx', () => {
  const led = ledgerObj()
  const pol = policyObj({ ...F3, dest_min: 0, has_dest: false })
  const env = makeEnvelope({ fields: pol3 && { ...F3, dest_min: 0, has_dest: false }, max_fee: 100, allowlist: [DEST_B] })
  const o = sp.reserve_draft_spend(env, pol, list([out(0x22, 200000)]), list(draftBytes), list([outpoint(9, 0)]), list(bytesOf(AGENT)), u(2000), { $: 'NoFeeTracking' }, durableEmpty, led)
  assert.equal(o.$, 'ReserveRefused'); assert.equal(verdictStr(o.verdict), 'reject:over per-tx cap')
  assertUnchanged(led, o.ledger, 'altered payout')
})
check('a03-altered-change-off-allowlist', () => {
  // Change output to a destination in neither allowlist nor dest_caps.
  const led = ledgerObj(); const o = draft3([out(0x22, 400), out(0x44, 100)], { ledger: led })
  assert.equal(o.$, 'ReserveRefused'); assert.equal(verdictStr(o.verdict), 'reject:off-allowlist destination(s)')
  assertUnchanged(led, o.ledger, 'altered change')
})
check('a03-fee-over-maxfee', () => {
  const led = ledgerObj()
  const o = draft3([out(0x22, 500)], { ledger: led, knowledge: { $: 'KnownFee', fee: u(101) } })
  assert.equal(o.$, 'ReserveRefused'); assert.equal(verdictStr(o.verdict), 'reject:fee cap exceeded')
  assertUnchanged(led, o.ledger, 'fee over')
})
check('a03-fee-at-maxfee-debits-once', () => {
  const o = draft3([out(0x22, 500)], { knowledge: { $: 'KnownFee', fee: u(100) } })
  assert.equal(o.$, 'Reserved')
  assert.equal(uval(o.ledger.state.spent_total), 600n, 'debit = payout + fee exactly once')
})
check('a03-input-substitution-host-attested', () => {
  // Documented boundary: inputs are the builder report (host attests they
  // correspond to draft_bytes). Substitution changes the recorded reserved
  // inputs but not payout, debit or commitment. End-to-end correspondence
  // is a host duty (TRACE.md gap), not asserted here as Bend-enforced.
  const o1 = draft3([out(0x22, 500)], { inputs: [outpoint(9, 0)] })
  const o2 = draft3([out(0x22, 500)], { inputs: [outpoint(8, 3)] })
  assert.equal(o1.$, 'Reserved'); assert.equal(o2.$, 'Reserved')
  assert.deepEqual(unlist(o1.reservation.txid), unlist(o2.reservation.txid))
  assert.equal(uval(o2.ledger.state.spent_total), 500n)
  assert.equal(uval(unlist(o2.reservation.reserved_inputs)[0].txid.head), 8)
})

// ---------- A04: signing-time freeze/expiry/supersession/durable ----------
const F4 = { expiry: 3000, per_tx: 1000, period_cap: 100000, period_window: 3600, total_budget: 100000, rate: 100, dest_min: 0, has_dest: false, esc_tx: false, esc_off: false, cb_burst: 0, cb_dests: 0 }
const pol4 = policyObj(F4)
const env4 = () => makeEnvelope({ fields: F4, max_fee: 100, allowlist: [DEST_X] })
function reserve4(ledger) {
  const o = sp.reserve_draft_spend(env4(), pol4, list([out(0x44, 100)]), list(draftBytes),
    list([outpoint(9, 0)]), list(bytesOf(AGENT)), u(2000), { $: 'NoFeeTracking' }, durableCurrent, ledger)
  assert.equal(o.$, 'Reserved', JSON.stringify(o.verdict ?? o))
  return o
}
check('a04-sign-permitted-before-expiry', () => {
  const o = reserve4(ledgerObj())
  const e = sign(o.ledger, 0, commitment, 2500, 3000, candidate, durableCurrent)
  assert.equal(e.$, 'SignPermitted')
})
check('a04-sign-expired-refused-rollback-releases-input', () => {
  const o = reserve4(ledgerObj())
  const before = structuredClone(o.ledger)
  const e = sign(o.ledger, 0, commitment, 3000, 3000, candidate, durableCurrent)
  assert.equal(e.$, 'SignPolicyExpired', `got ${e.$}`)
  assert.equal(sp.signing_effect_str(e), 'sign:policy-expired')
  assertUnchanged(before, o.ledger, 'expired signing attempt has no effect')
  const rb = sp.rollback_reservation(o.ledger, u(0))
  assert.equal(sp.rollback_result_effect(rb).$, 'RollbackReCredited')
  assert.equal(uval(sp.rollback_result_effect(rb).debit), 100n)
  const c = counters(sp.rollback_result_ledger(rb))
  assert.equal(c.spent_total, 0n); assert.equal(c.period_spent, 0n)
  // Held input releasable: same outpoint reserves again on the rolled-back ledger.
  const again = reserve4(sp.rollback_result_ledger(rb))
  assert.equal(uval(again.reservation.seq), 1n)
})
check('a04-sign-frozen-wins-over-expiry', () => {
  const o = reserve4(ledgerObj())
  const frozen = structuredClone(o.ledger); frozen.state.frozen = true
  const e = sign(frozen, 0, commitment, 4000, 3000, candidate, durableSuperseded)
  assert.equal(e.$, 'SignFrozen')
})
check('a04-sign-superseded-refused-rollback', () => {
  const o = reserve4(ledgerObj())
  const e = sign(o.ledger, 0, commitment, 2500, 3000, candidate, durableSuperseded)
  assert.equal(e.$, 'SignPolicySuperseded', `got ${e.$}`)
  assert.equal(sp.signing_effect_str(e), 'sign:policy-superseded')
  const rb = sp.rollback_reservation(o.ledger, u(0))
  assert.equal(sp.rollback_result_effect(rb).$, 'RollbackReCredited')
  assert.equal(counters(sp.rollback_result_ledger(rb)).spent_total, 0n)
})
check('a04-sign-unavailable-durable-refused', () => {
  const o = reserve4(ledgerObj())
  const e = sign(o.ledger, 0, commitment, 2500, 3000, candidate, durableUnavailable)
  assert.equal(e.$, 'SignAuthorityUnavailable', `got ${e.$}`)
  const e2 = sign(o.ledger, 0, commitment, 2500, 3000, { $: 'None' }, durableCurrent)
  assert.equal(e2.$, 'SignAuthorityUnavailable', `candidate-missing got ${e2.$}`)
})
check('a04-sign-first-install-durable-permitted', () => {
  const o = reserve4(ledgerObj())
  const e = sign(o.ledger, 0, commitment, 2500, 3000, candidate, durableEmpty)
  assert.equal(e.$, 'SignPermitted')
})
check('a04-sign-changed-digest-refused', () => {
  const o = reserve4(ledgerObj())
  const e = sign(o.ledger, 0, [255, ...commitment.slice(1)], 2500, 3000, candidate, durableCurrent)
  assert.equal(e.$, 'ChangedTransactionRefused')
})
check('a04-overlap-out-of-order-rollback', () => {
  const first = reserve4(ledgerObj())
  const secondIn = [outpoint(7, 1)]
  const o2 = sp.reserve_draft_spend(env4(), pol4, list([out(0x44, 30)]), list([1, 2, 3]),
    list(secondIn), list(bytesOf(AGENT)), u(2000), { $: 'NoFeeTracking' }, durableCurrent, first.ledger)
  assert.equal(o2.$, 'Reserved')
  assert.equal(counters(o2.ledger).spent_total, 130n)
  const rb0 = sp.rollback_reservation(o2.ledger, u(0))
  assert.equal(sp.rollback_result_effect(rb0).$, 'RollbackReCredited')
  assert.equal(counters(sp.rollback_result_ledger(rb0)).spent_total, 30n, 'only seq1 debit survives')
  const rb1 = sp.rollback_reservation(sp.rollback_result_ledger(rb0), u(1))
  assert.equal(counters(sp.rollback_result_ledger(rb1)).spent_total, 0n)
})
check('a04-input-reuse-refused', () => {
  const first = reserve4(ledgerObj())
  const o2 = sp.reserve_draft_spend(env4(), pol4, list([out(0x44, 30)]), list([1, 2, 3]),
    list([outpoint(9, 0)]), list(bytesOf(AGENT)), u(2000), { $: 'NoFeeTracking' }, durableCurrent, first.ledger)
  assert.equal(o2.$, 'ReserveRefused')
  assert.equal(verdictStr(o2.verdict), 'reject:input already reserved')
  assertUnchanged(first.ledger, o2.ledger, 'input reuse')
})
check('a04-pruned-window-underflow-fail-closed', () => {
  // Host pruned the pending period contribution: rollback must refuse and
  // change nothing (W5-04 bound; reconciliation driver is a host duty).
  const o = reserve4(ledgerObj())
  const pruned = structuredClone(o.ledger)
  pruned.state.period_spent = u(0); pruned.state.spent_total = u(0)
  const rb = sp.rollback_reservation(pruned, u(0))
  assert.equal(sp.rollback_result_effect(rb).$, 'RollbackUnderflowRefused')
  assert.equal(JSON.stringify(sp.rollback_result_ledger(rb)), JSON.stringify(pruned))
})

console.log(failures === 0 ? 'RESULT ok' : `RESULT fail (${failures} failures)`)
process.exit(failures === 0 ? 0 : 1)
