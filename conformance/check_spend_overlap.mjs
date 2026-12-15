// W5-04 overlap/settlement checker for pkgs/protocols/spend_policy.bend.
// BRC-181 S6 (atomic ledger, identity-based commit/rollback by seq, settled
// reservations ignore second commit/rollback) and S5.2/S5.3 check order.
//
// The JS model below is written from the BRC-181 S5/S6 text (checked sums,
// identity rollback removing exactly the reservation's own seq entries,
// settled-once idempotence), not by copying Bend code paths. Every Bend
// counter (period_spent, spent_total, actions_in_window, burst_count,
// period_new_dests, distinct_seen_dests, next_seq) and every surviving
// reservation is compared against the model after every operation.
//
// Snapshot guarantees vs host durability (documented bounds):
//   * This pure layer operates on a supplied LifecycleLedger snapshot.
//     Atomic check->reserve->debit under one lock, persistence of every
//     counter and the freeze flag across restart, monotonic clock, coin
//     holding/exclusion and broadcast stay HOST duties (S6/S7). The
//     "restart" scenario here is a JSON deep-copy of the snapshot value,
//     which proves value-level continuation, not durability.
//   * Seq uniqueness within supplied entries is a snapshot
//     well-formedness assumption on the host-supplied ledger.
//   * distinct_seen_dests may carry a seeded base count for destinations
//     not represented in entries; rollback/reserve preserve that base
//     (entries represent the seen set beyond the seed).
//   * Pruned-window bound: the host must not prune a Pending entry's
//     period contribution while it is still pending. If period_spent was
//     already pruned below the pending debit, rollback fails closed with
//     RollbackUnderflowRefused and changes nothing (witness below); the
//     S5.6 reconciliation driver that prevents/prunes such state is a
//     host duty.
//
// Frozen expectations were fixed in this test commit BEFORE the Bend fix.
// On base a5ec115 this checker is RED (reserve_draft_spend and the input
// reservation-overlap refusal do not exist).
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import assert from 'node:assert/strict'

const plan = JSON.parse(execFileSync('python', ['-B', 'scripts/conformance.py',
  '--prepare-artifact', 'pkgs/protocols/spend_policy.bend'], { encoding: 'utf8' }))
const sp = (await import(pathToFileURL(resolve(plan.artifact)).href)).default

const list = xs => xs.reduceRight((tail, head) => ({ $: 'Con', head, tail }), { $: 'Nil' })
function unlist(node) {
  const out = []
  let cur = node
  while (cur.$ === 'Con') { out.push(cur.head); cur = cur.tail }
  assert.equal(cur.$, 'Nil')
  return out
}
const u = n => { const v = BigInt(n); return { $: 'U64', lo: Number(v & 0xffffffffn), hi: Number((v >> 32n) & 0xffffffffn) } }
const uval = o => BigInt(o.lo) + (BigInt(o.hi) << 32n)
const bytesOf = s => Array.from(s).map(ch => ch.codePointAt(0))
const strOf = node => String.fromCodePoint(...unlist(node))
const AGENT = 'agent-a1'
const p2pkhScript = h => [118, 169, 20, ...Array(20).fill(h), 136, 172]
const p2pkhDest = h => 'p2pkh:' + h.toString(16).padStart(2, '0').repeat(20)
const DESTS = [0x11, 0x22, 0x33, 0x44].map(p2pkhDest)
const outpoint = (byte, vout) => ({ $: 'Outpoint', txid: list(Array(32).fill(byte)), vout })
const inputKey = (byte, vout) => `${byte}:${vout}`

const FIELDS = { expiry: 0, per_tx: 100000, period_cap: 1000000, period_window: 3600, total_budget: 1000000, rate: 1000000, dest_min: 0, has_dest: false, esc_tx: false, esc_off: false, cb_burst: 0, cb_dests: 0 }
function policyObj(f) {
  return {
    $: 'PolicyRecord', expiry_epoch: u(f.expiry), per_tx_cap: u(f.per_tx), period_cap: u(f.period_cap),
    period_window_s: u(f.period_window), total_budget: u(f.total_budget), rate_limit: u(f.rate),
    dest_caps_min: u(f.dest_min), has_dest_caps: f.has_dest, escalate_over_per_tx: f.esc_tx,
    escalate_off_allowlist: f.esc_off, cb_burst_per_s: u(f.cb_burst), cb_max_new_dests: u(f.cb_dests),
  }
}
const member = (k, v) => ({ $: 'PacketMember', key: k, value: v })
const pstr = s => ({ $: 'PacketString', text: s })
const pint = n => ({ $: 'PacketInteger', value: { $: 'PacketJsonInteger', magnitude: u(n), negative: false } })
const pbool = b => ({ $: 'PacketBoolean', value: b })
const parr = xs => ({ $: 'PacketArray', elements: list(xs) })
function makeEnvelope(fields, { max_fee = 1000, allowlist = DESTS } = {}) {
  const rows = [
    ['account_id', pint(7)], ['cb_burst_per_s', pint(fields.cb_burst)], ['cb_max_new_dests', pint(fields.cb_dests)],
    ['dest_allowlist', parr(allowlist.map(pstr))], ['dest_caps', parr([])],
    ['escalate_off_allowlist', pbool(fields.esc_off)], ['escalate_over_per_tx', pbool(fields.esc_tx)],
    ['expiry_epoch', pint(fields.expiry)], ['issued_at', pint(1752710400)], ['max_fee', pint(max_fee)],
    ['nonce', pstr('a1b2c3d4e5f60718')], ['origin_token', pstr(AGENT)],
    ['per_tx_cap', pint(fields.per_tx)], ['period_cap', pint(fields.period_cap)],
    ['period_window_s', pint(fields.period_window)], ['rate_limit', pint(fields.rate)], ['total_budget', pint(fields.total_budget)],
  ]
  return { $: 'VerifiedPolicyEnvelope', payload: list(rows.map(([k, v]) => member(k, v))), digest: list(Array(32).fill(9)), canonical: list([]) }
}
const ENV = makeEnvelope(FIELDS)
const POL = policyObj(FIELDS)
const EMPTY_DURABLE = { $: 'DurableRevisionEmpty' }
function emptyLedger() {
  return {
    $: 'LifecycleLedger',
    state: { $: 'LedgerState', frozen: false, frozen_reason: 'manual freeze', period_spent: u(0), spent_total: u(0), actions_in_window: u(0), distinct_seen_dests: u(0), period_new_dests: u(0), burst_count: u(0) },
    next_seq: u(0), entries: list([]),
  }
}
function bendCounters(ledger) {
  const s = ledger.state
  return {
    period_spent: uval(s.period_spent), spent_total: uval(s.spent_total),
    actions_in_window: uval(s.actions_in_window), distinct_seen_dests: uval(s.distinct_seen_dests),
    period_new_dests: uval(s.period_new_dests), burst_count: uval(s.burst_count), next_seq: uval(ledger.next_seq),
  }
}
function bendEntries(ledger) {
  return unlist(ledger.entries).map(e => ({
    seq: uval(e.seq), debit: uval(e.debit), txidLen: unlist(e.txid).length,
    inputs: unlist(e.reserved_inputs).map(o => `${unlist(o.txid)[0]}:${o.vout}`),
    dests: unlist(e.dests).map(strOf), status: e.status.$, now: uval(e.now), new_dests: uval(e.new_dests),
  }))
}

// --- Independent model (BRC-181 S5.2/S5.3/S6 semantics) ------------------
class Model {
  constructor(fields = FIELDS) {
    this.f = fields
    this.entries = new Map() // seq (BigInt as string) -> entry
    this.nextSeq = 0n
    this.period_spent = 0n; this.spent_total = 0n; this.actions = 0n
    this.burst = 0n; this.period_new = 0n; this.distinct = 0n
  }
  surviving() { return [...this.entries.values()].filter(e => e.status !== 'RolledBack') }
  uniqueNew(dests, excludeSeq = null) {
    const elsewhere = new Set()
    for (const e of this.surviving()) {
      if (excludeSeq !== null && e.seq === excludeSeq) continue
      for (const d of e.dests) elsewhere.add(d)
    }
    const seen = new Set(); let n = 0n
    for (const d of dests) {
      if (!seen.has(d) && !elsewhere.has(d)) n++
      seen.add(d)
    }
    return n
  }
  // Returns {outcome:'Reserved',seq} or {outcome:'ReserveRefused',reason}
  // or {outcome:'ReserveRefusedOverflow'} applying S5.2 -> S5.3 -> overlap.
  reserve({ total, fee = 0n, dests, inputs, now, origin = AGENT }) {
    const f = this.f
    const reject = reason => ({ outcome: 'ReserveRefused', reason })
    if (f.expiry !== 0 && now >= BigInt(f.expiry)) return reject('policy expired')
    if (origin === 'local-unspecified' || origin !== AGENT) return reject('origin not bound to this agent policy')
    if (total > BigInt(f.per_tx)) return reject('over per-tx cap')
    const off = dests.filter(d => !DESTS.includes(d)).length
    if (off > 0) return reject('off-allowlist destination(s)')
    if (this.period_spent + total > BigInt(f.period_cap)) return reject('over period cap')
    if (this.actions >= BigInt(f.rate)) return reject('rate limit exceeded')
    if (this.spent_total + total > BigInt(f.total_budget)) return reject('total budget exhausted')
    // S5.3 post-build (fee known or structurally absent = 0 in these scenarios)
    if (fee > 1000n) return reject('fee cap exceeded')
    if (this.period_spent + total + fee > BigInt(f.period_cap)) return reject('period cap exceeded')
    if (this.spent_total + total + fee > BigInt(f.total_budget)) return reject('total budget exhausted')
    // Input reservation overlap (surviving entries + duplicates in request)
    const held = new Set(this.surviving().flatMap(e => e.inputs))
    const seenIn = new Set()
    for (const k of inputs) {
      if (held.has(k) || seenIn.has(k)) return reject('input already reserved')
      seenIn.add(k)
    }
    if (this.nextSeq >= (1n << 64n) - 1n) return { outcome: 'ReserveRefusedOverflow' }
    const seq = this.nextSeq++
    const debit = total + fee
    const newDests = this.uniqueNew(dests, seq)
    this.entries.set(String(seq), { seq, debit, dests: [...dests], inputs: [...inputs], status: 'Pending', now, new_dests: newDests })
    this.spent_total += debit; this.period_spent += debit; this.actions += 1n; this.burst += 1n
    this.period_new += newDests; this.distinct += newDests
    return { outcome: 'Reserved', seq }
  }
  commit(seq) {
    const e = this.entries.get(String(seq))
    if (!e) return 'CommitUnknown'
    if (e.status === 'Settled') return 'CommitAlreadySettled'
    if (e.status === 'RolledBack') return 'CommitNotPending'
    e.status = 'Settled'; return 'CommitSettled'
  }
  rollback(seq) {
    const e = this.entries.get(String(seq))
    if (!e) return 'RollbackUnknown'
    if (e.status === 'Settled') return 'RollbackAlreadySettled'
    if (e.status === 'RolledBack') return 'RollbackAlreadyRolledBack'
    const distinctSub = this.uniqueNew(e.dests, e.seq)
    if (this.period_spent < e.debit || this.spent_total < e.debit || this.actions < 1n || this.burst < 1n ||
        this.period_new < e.new_dests || this.distinct < distinctSub) return 'RollbackUnderflowRefused'
    this.period_spent -= e.debit; this.spent_total -= e.debit; this.actions -= 1n; this.burst -= 1n
    this.period_new -= e.new_dests; this.distinct -= distinctSub
    e.status = 'RolledBack'; return 'RollbackReCredited'
  }
  counters() {
    return { period_spent: this.period_spent, spent_total: this.spent_total, actions_in_window: this.actions, burst_count: this.burst, period_new_dests: this.period_new, distinct_seen_dests: this.distinct, next_seq: this.nextSeq }
  }
  entryList() {
    return [...this.entries.values()].sort((a, b) => (a.seq < b.seq ? -1 : 1)).map(e => ({ seq: e.seq, debit: e.debit, inputs: [...e.inputs], dests: [...e.dests], status: e.status, now: e.now, new_dests: e.new_dests }))
  }
}
function assertMatchesModel(ledger, model, label) {
  assert.deepEqual(bendCounters(ledger), model.counters(), `${label}: counters`)
  const want = model.entryList()
  const got = bendEntries(ledger)
  assert.equal(got.length, want.length, `${label}: entry count`)
  for (let i = 0; i < want.length; i++) {
    assert.equal(got[i].seq, want[i].seq, `${label}: entry ${i} seq`)
    assert.equal(got[i].debit, want[i].debit, `${label}: entry ${i} debit`)
    assert.deepEqual(got[i].inputs, want[i].inputs, `${label}: entry ${i} inputs`)
    assert.deepEqual(got[i].dests, want[i].dests, `${label}: entry ${i} dests`)
    assert.equal(got[i].status, want[i].status, `${label}: entry ${i} status`)
    assert.equal(got[i].now, want[i].now, `${label}: entry ${i} now`)
    assert.equal(got[i].new_dests, want[i].new_dests, `${label}: entry ${i} new_dests`)
    assert.equal(got[i].txidLen, 32, `${label}: entry ${i} txid length`)
  }
}
// Drive the real Bend draft path. amounts[i] is paid to destHashBytes[i].
function bendReserveDraft(ledger, { dests, amounts, inputs, now = 2000n, fee = null, draftTag = 1 }) {
  const outputs = dests.map((d, i) => ({
    $: 'PolicyOutput',
    script: { $: 'PolicyRawScript', bytes: list(p2pkhScript(d)) },
    satoshis: u(amounts[i]),
  }))
  return sp.reserve_draft_spend(
    ENV, POL, list(outputs), list([draftTag, ...Array.from({ length: 31 }, (_, i) => i)]),
    list(inputs.map(([b, v]) => outpoint(b, v))), list(bytesOf(AGENT)), u(now),
    fee === null ? { $: 'NoFeeTracking' } : { $: 'KnownFee', fee: u(fee) },
    EMPTY_DURABLE, ledger,
  )
}
function verdictStr(v) {
  if (v.$ === 'AllowAuto') return 'allow-auto:' + v.reason
  if (v.$ === 'Escalate') return 'escalate:' + v.reason
  return 'reject:' + v.reason
}
function applyReserve(ledger, model, spec, label) {
  const total = spec.amounts.reduce((a, b) => a + BigInt(b), 0n)
  const fee = spec.fee ?? 0n
  const destStrs = spec.dests.map(p2pkhDest)
  const inputKeys = spec.inputs.map(([b, v]) => inputKey(b, v))
  const m = model.reserve({ total, fee: BigInt(fee), dests: destStrs, inputs: inputKeys, now: BigInt(spec.now ?? 2000n) })
  const before = JSON.stringify(ledger)
  const o = bendReserveDraft(ledger, spec)
  if (m.outcome === 'Reserved') {
    assert.equal(o.$, 'Reserved', `${label}: Bend reserved (${JSON.stringify(o.verdict ?? o.$)})`)
    assert.equal(uval(o.reservation.seq), m.seq, `${label}: seq`)
    ledger = o.ledger
  } else if (m.outcome === 'ReserveRefusedOverflow') {
    assert.equal(o.$, 'ReserveRefusedOverflow', label)
    assert.equal(JSON.stringify(o.ledger), before, `${label}: unchanged`)
  } else {
    assert.equal(o.$, 'ReserveRefused', `${label}: Bend refused`)
    assert.equal(verdictStr(o.verdict), 'reject:' + m.reason, label)
    assert.equal(JSON.stringify(o.ledger), before, `${label}: unchanged`)
  }
  assertMatchesModel(ledger, model, label)
  return ledger
}
function applyCommit(ledger, model, seq, label) {
  const want = model.commit(BigInt(seq))
  const pair = sp.commit_reservation(ledger, u(seq))
  assert.equal(sp.commit_result_effect(pair).$, want, label)
  const next = sp.commit_result_ledger(pair)
  assertMatchesModel(next, model, label)
  return next
}
function applyRollback(ledger, model, seq, label) {
  const want = model.rollback(BigInt(seq))
  const pair = sp.rollback_reservation(ledger, u(seq))
  assert.equal(sp.rollback_result_effect(pair).$, want, label)
  const next = sp.rollback_result_ledger(pair)
  assertMatchesModel(next, model, label)
  return next
}

// ============ Deterministic settlement scenarios ============
{
  // Two pending, same timestamp, shared destination; then distinct dest.
  let led = emptyLedger(), m = new Model()
  led = applyReserve(led, m, { dests: [0x11], amounts: [100], inputs: [[1, 0]] }, 'shared A')
  led = applyReserve(led, m, { dests: [0x11], amounts: [30], inputs: [[2, 0]] }, 'shared B same now')
  assert.equal(m.distinct, 1n); assert.equal(m.period_new, 1n)
  led = applyReserve(led, m, { dests: [0x22], amounts: [50], inputs: [[3, 0]] }, 'distinct C')
  assert.equal(m.distinct, 2n); assert.equal(m.period_new, 2n)
  // Out-of-order rollback: seq0 while seq1+seq2 pending, then commit seq1.
  led = applyRollback(led, m, 0, 'rollback A first')
  assert.equal(m.distinct, 2n, 'X still seen via B')
  led = applyCommit(led, m, 1, 'commit B after A rollback')
  // Rollback after another committed: rollback seq2 (distinct dest).
  led = applyRollback(led, m, 2, 'rollback C after B commit')
  assert.equal(m.spent_total, 30n)
  console.log('deterministic overlap: ok')
}
{
  // Settled replay: double commit, rollback-after-settle, commit-after-rollback.
  let led = emptyLedger(), m = new Model()
  led = applyReserve(led, m, { dests: [0x11], amounts: [100], inputs: [[5, 0]] }, 'replay reserve')
  led = applyCommit(led, m, 0, 'commit once')
  led = applyCommit(led, m, 0, 'double commit inert')
  led = applyRollback(led, m, 0, 'rollback after settle inert')
  led = applyCommit(led, m, 99, 'commit unknown')
  led = applyRollback(led, m, 99, 'rollback unknown')
  console.log('settled replay: ok')
}
{
  let led = emptyLedger(), m = new Model()
  led = applyReserve(led, m, { dests: [0x11], amounts: [40], inputs: [[6, 0]] }, 'rb-then-commit reserve')
  led = applyRollback(led, m, 0, 'rollback first')
  led = applyCommit(led, m, 0, 'commit after rollback inert')
  led = applyRollback(led, m, 0, 'double rollback inert')
  console.log('rollback replay: ok')
}
{
  // Restart: JSON deep-copy of the snapshot value, then continue on the copy.
  let led = emptyLedger(), m = new Model()
  led = applyReserve(led, m, { dests: [0x11], amounts: [100], inputs: [[7, 0]] }, 'restart A')
  led = applyReserve(led, m, { dests: [0x22], amounts: [30], inputs: [[8, 0]] }, 'restart B')
  led = applyCommit(led, m, 0, 'restart commit A')
  const copy = JSON.parse(JSON.stringify(led))
  const beforeCopy = JSON.stringify(led)
  const continued = applyRollback(copy, m, 1, 'rollback B on restarted copy')
  assert.equal(JSON.stringify(led), beforeCopy, 'original snapshot untouched by copy continuation')
  assert.equal(m.spent_total, 100n)
  console.log('restart snapshot copy: ok')
}
{
  // Input reuse refusal (W5-03 substituted input / W5-04): surviving entry
  // holds the input; duplicates within one request; rolled-back frees it.
  let led = emptyLedger(), m = new Model()
  led = applyReserve(led, m, { dests: [0x11], amounts: [100], inputs: [[9, 0]] }, 'held A')
  led = applyReserve(led, m, { dests: [0x22], amounts: [10], inputs: [[9, 0]] }, 'reuse held input refused')
  led = applyReserve(led, m, { dests: [0x22], amounts: [10], inputs: [[10, 1], [10, 1]] }, 'duplicate within request refused')
  led = applyRollback(led, m, 0, 'rollback A frees input')
  led = applyReserve(led, m, { dests: [0x22], amounts: [10], inputs: [[9, 0]] }, 'reuse after rollback allowed')
  console.log('input reuse: ok')
}
{
  // Seq overflow: next_seq = 2^64-1, valid matching core reserve -> overflow.
  const led = emptyLedger()
  led.next_seq = u((1n << 64n) - 1n)
  const before = JSON.stringify(led)
  const req = { $: 'SpendRequest', total: u(100), now: u(2000), origin: list(bytesOf(AGENT)), expected_origin: list(bytesOf(AGENT)), off_allowlist: u(0), new_distinct_dests: u(1) }
  const o = sp.reserve_autonomous_spend(ENV, POL, req, { $: 'NoFeeTracking' }, list(Array(32).fill(3)), list([outpoint(11, 0)]), list([list(bytesOf(DESTS[0]))]), led)
  assert.equal(o.$, 'ReserveRefusedOverflow')
  assert.equal(JSON.stringify(o.ledger), before)
  console.log('seq overflow: ok')
}
{
  // Pruned-window witness: period_spent already pruned to exclude the
  // pending entry (period_spent=0, spent_total=100, debit=100). Rollback
  // must fail closed (RollbackUnderflowRefused) and change nothing.
  const pend = {
    $: 'Reservation', seq: u(0), debit: u(100), txid: list(Array(32).fill(4)),
    reserved_inputs: list([outpoint(12, 0)]), dests: list([list(bytesOf(DESTS[0]))]),
    status: { $: 'Pending' }, now: u(2000), new_dests: u(1),
  }
  const led = {
    $: 'LifecycleLedger',
    state: { $: 'LedgerState', frozen: false, frozen_reason: 'manual freeze', period_spent: u(0), spent_total: u(100), actions_in_window: u(1), distinct_seen_dests: u(1), period_new_dests: u(1), burst_count: u(1) },
    next_seq: u(1), entries: list([pend]),
  }
  const before = JSON.stringify(led)
  const pair = sp.rollback_reservation(led, u(0))
  assert.equal(sp.rollback_result_effect(pair).$, 'RollbackUnderflowRefused')
  assert.equal(JSON.stringify(sp.rollback_result_ledger(pair)), before)
  console.log('pruned-window rollback underflow: ok')
}

// ============ Randomised-but-seeded sequence vs model ============
{
  function mulberry32(seed) {
    let a = seed >>> 0
    return () => {
      a |= 0; a = (a + 0x6d2b79f5) | 0
      let t = Math.imul(a ^ (a >>> 15), 1 | a)
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296
    }
  }
  const rnd = mulberry32(0xc0ffee)
  const pick = n => Math.floor(rnd() * n)
  let led = emptyLedger(), m = new Model()
  let freshInput = 100
  let allocated = []
  for (let step = 0; step < 200; step++) {
    const roll = rnd()
    if (roll < 0.55 || allocated.length === 0) {
      const now = 2000n + BigInt(step) // deterministic supplied clock per step
      const useReuse = rnd() < 0.08 && m.surviving().length > 0
      let inputs
      if (useReuse) {
        const live = m.surviving()[pick(m.surviving().length)]
        inputs = [live.inputs[0].split(':').map(Number)]
      } else {
        inputs = [[freshInput++, pick(3)]]
        if (rnd() < 0.15) inputs.push([freshInput++, pick(3)])
      }
      const two = rnd() < 0.3
      const amt1 = 1 + pick(60)
      const spec = {
        dests: [[0x11, 0x22, 0x33, 0x44][pick(4)]],
        amounts: [amt1], inputs, now, draftTag: step + 1,
      }
      if (two) { spec.dests.push([0x11, 0x22, 0x33, 0x44][pick(4)]); spec.amounts.push(1 + pick(30)) }
      if (rnd() < 0.2) spec.fee = pick(4)
      const beforeSeq = m.nextSeq
      led = applyReserve(led, m, spec, `random step ${step} reserve`)
      if (m.nextSeq > beforeSeq) allocated.push(Number(m.nextSeq - 1n))
    } else if (roll < 0.7) {
      const seq = allocated[pick(allocated.length)]
      led = applyCommit(led, m, seq, `random step ${step} commit ${seq}`)
    } else if (roll < 0.9) {
      const seq = allocated[pick(allocated.length)]
      led = applyRollback(led, m, seq, `random step ${step} rollback ${seq}`)
    } else {
      const before = JSON.stringify(led)
      led = JSON.parse(JSON.stringify(led))
      assert.equal(JSON.stringify(led), before, `random step ${step} restart copy`)
      assertMatchesModel(led, m, `random step ${step} restart`)
    }
  }
  console.log(`randomised seeded sequence: ok (200 ops, final spent_total=${m.spent_total}, entries=${m.entries.size})`)
}

console.log('check_spend_overlap: PASS (deterministic overlap + settled replay + restart + seeded 200-op model comparison)')
