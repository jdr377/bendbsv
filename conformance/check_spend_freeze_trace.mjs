// W5-01/W5-02/W5-03 trace checker for pkgs/protocols/spend_policy.bend.
// BRC-181 S9 freeze must deny in-flight signing (0181.md line 646, check 1
// line 357: "A freeze denies everything, in-flight included"), S3-S5 signed
// policy envelope binding, and S5/S6 draft binding.
//
// Frozen expectations were fixed in this test commit BEFORE the Bend fix.
// On base a5ec115 this checker is RED: the frozen probe returned
// SignPermitted for a frozen ledger, and envelope_with_policy /
// reserve_draft_spend / draft_commitment did not exist.
//
// Harness trust premise (documented bound, not authenticity): this checker
// constructs VerifiedPolicyEnvelope values directly (via the Bend
// test-support builder envelope_with_policy, or literal PacketMember
// payloads). In production only the output of verify_policy_envelope over a
// pinned issuer may be passed to these decisions; synthetic construction
// here proves the binding/settlement logic over a supplied verified
// snapshot, never signature authenticity.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import assert from 'node:assert/strict'

const plan = JSON.parse(execFileSync('python', ['-B', 'scripts/conformance.py',
  '--prepare-artifact', 'pkgs/protocols/spend_policy.bend'], { encoding: 'utf8' }))
const sp = (await import(pathToFileURL(resolve(plan.artifact)).href)).default

// --- Bend value helpers -------------------------------------------------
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
const BASE = { expiry: 0, per_tx: 1000, period_cap: 100000, period_window: 3600, total_budget: 100000, rate: 10, dest_min: 0, has_dest: false, esc_tx: false, esc_off: false, cb_burst: 0, cb_dests: 0 }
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
function frozenCopy(ledger, frozen) {
  const c = structuredClone(ledger)
  c.state.frozen = frozen
  return c
}
function counters(ledger) {
  const s = ledger.state
  return {
    frozen: s.frozen, period_spent: uval(s.period_spent), spent_total: uval(s.spent_total),
    actions_in_window: uval(s.actions_in_window), distinct_seen_dests: uval(s.distinct_seen_dests),
    period_new_dests: uval(s.period_new_dests), burst_count: uval(s.burst_count),
    next_seq: uval(ledger.next_seq), entries: unlist(ledger.entries).length,
  }
}
function assertCounters(ledger, want, label) {
  const got = counters(ledger)
  for (const [k, v] of Object.entries(want)) assert.equal(got[k], v, `${label}: counter ${k}`)
}
function verdictStr(v) {
  if (v.$ === 'AllowAuto') return 'allow-auto:' + v.reason
  if (v.$ === 'Escalate') return 'escalate:' + v.reason
  return 'reject:' + v.reason
}
function outcomeLedger(o) {
  assert.ok(['Reserved', 'ReserveRefused', 'ReserveRefusedOverflow'].includes(o.$), `outcome ${o.$}`)
  return o.ledger
}
function assertUnchanged(before, after, label) {
  assert.equal(JSON.stringify(after), JSON.stringify(before), `${label}: ledger must be unchanged`)
}

// Literal PacketMember envelope (Vector A/B fields), sharing field source
// with policyObj so binding matches are exact by construction.
const member = (k, v) => ({ $: 'PacketMember', key: k, value: v })
const pstr = s => ({ $: 'PacketString', text: s })
const pint = n => ({ $: 'PacketInteger', value: { $: 'PacketJsonInteger', magnitude: u(n), negative: false } })
const pbool = b => ({ $: 'PacketBoolean', value: b })
const parr = xs => ({ $: 'PacketArray', elements: list(xs) })
function makeEnvelope({ fields, max_fee = 100, origin = 'agent-a1', allowlist = [], caps = [], issued_at = 1752710400, nonce = 'a1b2c3d4e5f60718', account_id = 7, digestFill = 9, omit = [] }) {
  const rows = [
    ['account_id', pint(account_id)],
    ['cb_burst_per_s', pint(fields.cb_burst)],
    ['cb_max_new_dests', pint(fields.cb_dests)],
    ['dest_allowlist', parr(allowlist.map(pstr))],
    ['dest_caps', parr(caps.map(([d, c]) => parr([pstr(d), pint(c)])))],
    ['escalate_off_allowlist', pbool(fields.esc_off)],
    ['escalate_over_per_tx', pbool(fields.esc_tx)],
    ['expiry_epoch', pint(fields.expiry)],
    ['issued_at', pint(issued_at)],
    ['max_fee', pint(max_fee)],
    ['nonce', pstr(nonce)],
    ['origin_token', pstr(origin)],
    ['per_tx_cap', pint(fields.per_tx)],
    ['period_cap', pint(fields.period_cap)],
    ['period_window_s', pint(fields.period_window)],
    ['rate_limit', pint(fields.rate)],
    ['total_budget', pint(fields.total_budget)],
  ]
  return {
    $: 'VerifiedPolicyEnvelope',
    payload: list(rows.filter(([k]) => !omit.includes(k)).map(([k, v]) => member(k, v))),
    digest: list(Array(32).fill(digestFill)), canonical: list([]),
  }
}
const outpoint = (byte, vout) => ({ $: 'Outpoint', txid: list(Array(32).fill(byte)), vout })
const p2pkhScript = h => [118, 169, 20, ...Array(20).fill(h), 136, 172]
const p2pkhDest = h => 'p2pkh:' + h.toString(16).padStart(2, '0').repeat(20)
const DEST_X = p2pkhDest(0x11), DEST_Y = p2pkhDest(0x22), DEST_Z = p2pkhDest(0x33)
const SCRIPT_CAPS_DEST = 'script:76649d1560a19192282962c83a535b543b544dcf4da3d7ef89d428083435479f'
const AGENT = 'agent-a1'
const txid32 = Array.from({ length: 32 }, (_, i) => 200 - i)
// W6-A04 signing context: no-expiry, first-install durable (allows).
const CAND = { $: 'Some', value: { $: 'PolicyRevision', account_id: list([7, 0, 0, 0, 0, 0, 0, 0]), origin_token: list(bytesOf('agent-a1')), issued_at: u(200), nonce: list(bytesOf('a1')), payload_fingerprint: list(Array(32).fill(9)) } }
const DUREMPTY = { $: 'DurableRevisionEmpty' }

function coreReq({ total = 100, now = 2000, origin = AGENT, expected = AGENT, off = 0, nw = 1 } = {}) {
  return { $: 'SpendRequest', total: u(total), now: u(now), origin: list(bytesOf(origin)), expected_origin: list(bytesOf(expected)), off_allowlist: u(off), new_distinct_dests: u(nw) }
}

// ======================= A. freeze trace (W5-01) ========================
{
  const pol = policyObj(BASE)
  // Actual reserve path via the Bend test-support builder (matching envelope).
  const env = sp.envelope_with_policy(pol, u(100), list(bytesOf(AGENT)), list([]), list([]))
  const led0 = ledgerObj()
  const reserved = sp.reserve_autonomous_spend(env, pol, coreReq({ total: 100 }), { $: 'NoFeeTracking' }, list(txid32), list([outpoint(7, 0)]), list([list(bytesOf(DEST_X))]), led0)
  assert.equal(reserved.$, 'Reserved')
  assert.equal(uval(reserved.reservation.seq), 0n)
  assert.equal(unlist(reserved.reservation.txid).length, 32)
  const led1 = reserved.ledger
  assertCounters(led1, { spent_total: 100n, period_spent: 100n, actions_in_window: 1n, distinct_seen_dests: 1n, period_new_dests: 1n, burst_count: 1n, next_seq: 1n, entries: 1 }, 'A reserve')

  // Unfrozen neighbours on the actual reserved ledger.
  assert.equal(sp.signing_authorization(led1, u(0), list(txid32), u(2000), u(0), CAND, DUREMPTY).$, 'SignPermitted')
  assert.equal(sp.signing_authorization(led1, u(0), list([255, ...txid32.slice(1)]), u(2000), u(0), CAND, DUREMPTY).$, 'ChangedTransactionRefused')
  assert.equal(sp.signing_authorization(led1, u(9), list(txid32), u(2000), u(0), CAND, DUREMPTY).$, 'SignUnknownReservation')

  // Freeze the snapshot (harness rebuild, same entries/counters).
  const frozen = frozenCopy(led1, true)
  const fx = sp.signing_authorization(frozen, u(0), list(txid32), u(2000), u(0), CAND, DUREMPTY)
  assert.equal(fx.$, 'SignFrozen', 'frozen ledger must refuse signing (BRC-0181-R030)')
  assert.equal(sp.signing_effect_str(fx), 'sign:frozen')
  // Frozen wins before lookup: unknown seq and changed digest also SignFrozen.
  assert.equal(sp.signing_authorization(frozen, u(9), list(txid32), u(2000), u(0), CAND, DUREMPTY).$, 'SignFrozen')
  assert.equal(sp.signing_authorization(frozen, u(0), list([255]), u(2000), u(0), CAND, DUREMPTY).$, 'SignFrozen')
  // Signing attempt is pure: counters unchanged.
  assertCounters(frozen, { spent_total: 100n, period_spent: 100n, entries: 1 }, 'A frozen signing attempt')

  // Settlement remains available while frozen; rollback preserves frozen flag.
  const rb = sp.rollback_reservation(frozen, u(0))
  assert.equal(sp.rollback_result_effect(rb).$, 'RollbackReCredited')
  assert.equal(uval(sp.rollback_result_effect(rb).debit), 100n)
  const ledRb = sp.rollback_result_ledger(rb)
  assertCounters(ledRb, { frozen: true, spent_total: 0n, period_spent: 0n, actions_in_window: 0n, distinct_seen_dests: 0n, period_new_dests: 0n, burst_count: 0n, next_seq: 1n, entries: 1 }, 'A rollback exact re-credit')
  assert.equal(sp.signing_authorization(ledRb, u(0), list(txid32), u(2000), u(0), CAND, DUREMPTY).$, 'SignFrozen', 'rollback preserves frozen; no unfreeze function')
  // Isolate status on an unfrozen snapshot rebuild (harness only): after
  // rollback the seq is no longer pending.
  const ledRbLive = frozenCopy(ledRb, false)
  assert.equal(sp.signing_authorization(ledRbLive, u(0), list(txid32), u(2000), u(0), CAND, DUREMPTY).$, 'SignNotPending')

  // Reserve again after rollback: re-debits exactly once, seq not reused.
  const again = sp.reserve_autonomous_spend(env, pol, coreReq({ total: 100 }), { $: 'NoFeeTracking' }, list(txid32), list([outpoint(7, 0)]), list([list(bytesOf(DEST_X))]), ledRbLive)
  assert.equal(again.$, 'Reserved')
  assert.equal(uval(again.reservation.seq), 1n)
  assertCounters(again.ledger, { spent_total: 100n, period_spent: 100n, actions_in_window: 1n, distinct_seen_dests: 1n, period_new_dests: 1n, burst_count: 1n, next_seq: 2n, entries: 2 }, 'A re-reserve after rollback')

  // Settled neighbour: commit first (unfrozen), signing => already-settled.
  const committed = sp.commit_reservation(led1, u(0))
  assert.equal(sp.commit_result_effect(committed).$, 'CommitSettled')
  assert.equal(sp.signing_authorization(sp.commit_result_ledger(committed), u(0), list(txid32), u(2000), u(0), CAND, DUREMPTY).$, 'SignAlreadySettled')
  // Commit also available while frozen.
  const committedFrozen = sp.commit_reservation(frozen, u(0))
  assert.equal(sp.commit_result_effect(committedFrozen).$, 'CommitSettled')
  assertCounters(sp.commit_result_ledger(committedFrozen), { frozen: true, spent_total: 100n }, 'A commit while frozen')

  // Malformed-input guard: frozen probe's synthetic unfrozen positive
  // control still passes (no pre-validation rejecting its synthetic ledger).
  const synthState = { $: 'LedgerState', frozen: false, frozen_reason: 'manual freeze', period_spent: u(1), spent_total: u(1), actions_in_window: u(1), distinct_seen_dests: u(0), period_new_dests: u(0), burst_count: u(1) }
  const synthPending = { $: 'Reservation', seq: u(0), debit: u(1), txid: list(Array.from({ length: 32 }, (_, i) => i)), reserved_inputs: list([]), dests: list([]), status: { $: 'Pending' }, now: u(0), new_dests: u(0) }
  const synth = { $: 'LifecycleLedger', state: synthState, next_seq: u(1), entries: list([synthPending]) }
  assert.equal(sp.signing_authorization(synth, u(0), list(Array.from({ length: 32 }, (_, i) => i)), u(2000), u(0), CAND, DUREMPTY).$, 'SignPermitted')
  assert.equal(sp.signing_authorization(frozenCopy(synth, true), u(0), list(Array.from({ length: 32 }, (_, i) => i)), u(2000), u(0), CAND, DUREMPTY).$, 'SignFrozen')
  console.log('A freeze trace: ok')
}

// ================== B. envelope binding (W5-02) =========================
{
  // Vector A fields (0181.md Test Vectors): per_tx 100, period 1e9/3600,
  // total 1000, rate 1000000, max_fee 100, expiry 0, allowlist p2pkh:111...
  const VA = { expiry: 0, per_tx: 100, period_cap: 1000000000, period_window: 3600, total_budget: 1000, rate: 1000000, dest_min: 0, has_dest: false, esc_tx: false, esc_off: false, cb_burst: 0, cb_dests: 0 }
  const envA = sp.envelope_with_policy(policyObj(VA), u(100), list(bytesOf('agt-marketplace-bidder-01')), list(['p2pkh:1111111111111111111111111111111111111111']), list([]))
  const reqA = total => coreReq({ total, origin: 'agt-marketplace-bidder-01', expected: 'agt-marketplace-bidder-01' })
  const fresh = () => ledgerObj()

  // Matching positive control.
  {
    const led = fresh()
    const o = sp.reserve_autonomous_spend(envA, policyObj(VA), reqA(100), { $: 'NoFeeTracking' }, list(txid32), list([outpoint(8, 0)]), list([list(bytesOf(DEST_X))]), led)
    assert.equal(o.$, 'Reserved', 'matching envelope must allow')
    assertCounters(o.ledger, { spent_total: 100n }, 'B matching')
  }
  // Combined permissive supplied record vs restrictive Vector A envelope.
  {
    const permissive = policyObj({ ...VA, expiry: 999999999, per_tx: 1000, period_cap: 2000000000, total_budget: 2000, rate: 2000000 })
    const led = fresh()
    const o = sp.reserve_autonomous_spend(envA, permissive, reqA(500), { $: 'NoFeeTracking' }, list(txid32), list([outpoint(8, 0)]), list([list(bytesOf(DEST_X))]), led)
    assert.equal(o.$, 'ReserveRefused')
    assert.equal(verdictStr(o.verdict), 'reject:signed policy envelope mismatch')
    assertUnchanged(led, o.ledger, 'B combined permissive')
  }
  // Per-axis isolated mismatches (signed restrictive, supplied loosened in
  // exactly one field, request otherwise passes the supplied record).
  const S0 = { ...BASE, expiry: 3000 }
  const axis = (label, signedFields, suppliedFields, envExtra, reqOpts) => {
    const env = makeEnvelope({ fields: signedFields, ...envExtra })
    const led = fresh()
    const o = sp.reserve_autonomous_spend(env, policyObj(suppliedFields), coreReq(reqOpts), { $: 'NoFeeTracking' }, list(txid32), list([outpoint(8, 0)]), list([list(bytesOf(DEST_X))]), led)
    assert.equal(o.$, 'ReserveRefused', label)
    assert.equal(verdictStr(o.verdict), 'reject:signed policy envelope mismatch', label)
    assertUnchanged(led, o.ledger, label)
  }
  axis('B expiry axis', S0, { ...S0, expiry: 4000 }, {}, { total: 500, now: 2000 })
  axis('B per-tx axis', { ...S0, per_tx: 100 }, { ...S0, per_tx: 1000 }, {}, { total: 500 })
  axis('B period axis', { ...S0, period_cap: 200 }, { ...S0, period_cap: 100000 }, {}, { total: 500 })
  axis('B total axis', { ...S0, total_budget: 200 }, { ...S0, total_budget: 100000 }, {}, { total: 500 })
  // Destination axis: signed dest_caps [(scriptDest,5000)] projects to
  // has_dest_caps=True, dest_caps_min=5000; supplied lacks/loosens it.
  axis('B dest axis has=false', { ...S0, dest_min: 5000, has_dest: true }, S0, { caps: [[SCRIPT_CAPS_DEST, 5000]] }, { total: 100 })
  axis('B dest axis min loosened', { ...S0, dest_min: 5000, has_dest: true }, { ...S0, dest_min: 5001, has_dest: true }, { caps: [[SCRIPT_CAPS_DEST, 5000]] }, { total: 100 })

  // Vector B projection: non-empty dest_caps => has=True, min=5000.
  {
    const VB = { expiry: 0, per_tx: 100000, period_cap: 1000000000, period_window: 3600, total_budget: 1000000000, rate: 1000000, dest_min: 5000, has_dest: true, esc_tx: false, esc_off: false, cb_burst: 3, cb_dests: 2 }
    const envB = makeEnvelope({ fields: VB, max_fee: 5000, origin: 'agt-marketplace-bidder-01', allowlist: ['p2pkh:1111111111111111111111111111111111111111'], caps: [[SCRIPT_CAPS_DEST, 5000]], nonce: '0f0e0d0c0b0a0908' })
    const proj = sp.envelope_policy_record(envB)
    assert.equal(proj.$, 'Some')
    assert.equal(proj.value.has_dest_caps, true)
    assert.equal(uval(proj.value.dest_caps_min), 5000n)
    assert.equal(uval(proj.value.per_tx_cap), 100000n)
    assert.equal(sp.policy_record_eq(proj.value, policyObj(VB)), true)
    assert.equal(sp.policy_record_eq(proj.value, policyObj({ ...VB, dest_min: 5001 })), false)
    // Malformed dest_caps row (bare string, not a pair) => projection None.
    const badCaps = { $: 'VerifiedPolicyEnvelope', payload: list(unlist(envB.payload).map(m => m.key === 'dest_caps' ? member('dest_caps', parr([pstr('nope')])) : m)), digest: envB.digest, canonical: envB.canonical }
    assert.equal(sp.envelope_policy_record(badCaps).$, 'None')
    // Missing dest_caps member => None (fail closed, never unlimited).
    assert.equal(sp.envelope_policy_record(makeEnvelope({ fields: VB, omit: ['dest_caps'] })).$, 'None')
  }
  // Incomplete: max-fee-only envelope (historical synthetic shape).
  {
    const led = fresh()
    const o = sp.reserve_autonomous_spend(sp.envelope_with_max_fee(u(100)), policyObj(VA), reqA(100), { $: 'NoFeeTracking' }, list(txid32), list([outpoint(8, 0)]), list([list(bytesOf(DEST_X))]), led)
    assert.equal(o.$, 'ReserveRefused')
    assert.equal(verdictStr(o.verdict), 'reject:signed policy envelope incomplete')
    assertUnchanged(led, o.ledger, 'B incomplete max-fee-only')
  }
  // Incomplete wins over matching: complete policy fields but no max_fee.
  {
    const led = fresh()
    const env = makeEnvelope({ fields: S0, omit: ['max_fee'] })
    const o = sp.reserve_autonomous_spend(env, policyObj(S0), coreReq({ total: 100 }), { $: 'NoFeeTracking' }, list(txid32), list([outpoint(8, 0)]), list([list(bytesOf(DEST_X))]), led)
    assert.equal(o.$, 'ReserveRefused')
    assert.equal(verdictStr(o.verdict), 'reject:signed policy envelope incomplete')
    assertUnchanged(led, o.ledger, 'B incomplete missing max_fee')
  }
  console.log('B envelope binding: ok')
}

// ==================== C. draft binding (W5-03) ==========================
{
  const fields = { ...BASE, expiry: 0, rate: 100 }
  const pol = policyObj(fields)
  const env = makeEnvelope({ fields, max_fee: 100, origin: AGENT, allowlist: [DEST_X, DEST_Y] })
  const out = (destByte, amt) => ({ $: 'PolicyOutput', script: { $: 'PolicyRawScript', bytes: list(p2pkhScript(destByte)) }, satoshis: u(amt) })
  const draftBytes = [10, 20, 30, 40, 50]
  const emptyDurable = { $: 'DurableRevisionEmpty' }
  const draft = (over = {}) => sp.reserve_draft_spend(
    over.envelope ?? env, pol,
    over.outputs ?? list([out(0x11, 100)]),
    list(over.draftBytes ?? draftBytes),
    list(over.inputs ?? [outpoint(9, 0)]),
    list(bytesOf(over.origin ?? AGENT)),
    u(over.now ?? 2000),
    over.knowledge ?? { $: 'NoFeeTracking' },
    over.durable ?? emptyDurable,
    over.ledger ?? ledgerObj(),
  )

  // draft_commitment is SHA-256 of the exact unsigned draft bytes (32 bytes).
  {
    const c = unlist(sp.draft_commitment(list(draftBytes)))
    const want = [...createHash('sha256').update(Buffer.from(draftBytes)).digest()]
    assert.deepEqual(c, want)
    assert.equal(c.length, 32)
  }
  // Positive: derived payout/dests govern; commitment stored.
  const ok = draft()
  assert.equal(ok.$, 'Reserved', `draft positive verdict: ${JSON.stringify(ok.verdict)}`)
  assert.equal(ok.reservation.txid.$, 'Con')
  assert.deepEqual(unlist(ok.reservation.txid), unlist(sp.draft_commitment(list(draftBytes))))
  assertCounters(ok.ledger, { spent_total: 100n, distinct_seen_dests: 1n }, 'C positive')
  assert.deepEqual(unlist(ok.reservation.dests).map(strOf), [DEST_X])

  // Changed draft after reservation.
  assert.equal(sp.signing_authorization_draft(ok.ledger, u(0), list(draftBytes), u(2000), u(0), CAND, DUREMPTY).$, 'SignPermitted')
  assert.equal(sp.signing_authorization_draft(ok.ledger, u(0), list([10, 20, 30, 40, 51]), u(2000), u(0), CAND, DUREMPTY).$, 'ChangedTransactionRefused')
  assert.equal(sp.signing_authorization_draft(frozenCopy(ok.ledger, true), u(0), list(draftBytes), u(2000), u(0), CAND, DUREMPTY).$, 'SignFrozen')

  // Mismatched destination (derived off-allowlist).
  {
    const led = ledgerObj()
    const o = draft({ outputs: list([out(0x33, 100)]), ledger: led })
    assert.equal(o.$, 'ReserveRefused')
    assert.equal(verdictStr(o.verdict), 'reject:off-allowlist destination(s)')
    assertUnchanged(led, o.ledger, 'C mismatched destination')
  }
  // Changed value: derived payout 2000 over per-tx 1000 (no caller claim).
  {
    const led = ledgerObj()
    const o = draft({ outputs: list([out(0x11, 2000)]), ledger: led })
    assert.equal(verdictStr(o.verdict), 'reject:over per-tx cap')
    assertUnchanged(led, o.ledger, 'C changed value')
  }
  // Invalid draft outputs (value on OP_RETURN data output): one stable string.
  {
    const led = ledgerObj()
    const bad = { $: 'PolicyOutput', script: { $: 'PolicyRawScript', bytes: list([106, 4, 0xde, 0xad, 0xbe, 0xef]) }, satoshis: u(5) }
    const o = draft({ outputs: list([bad]), ledger: led })
    assert.equal(o.$, 'ReserveRefused')
    assert.equal(verdictStr(o.verdict), 'reject:invalid draft outputs')
    assertUnchanged(led, o.ledger, 'C invalid outputs')
  }
  // Revoked binding: origin != envelope origin_token.
  {
    const led = ledgerObj()
    const o = draft({ origin: 'other-agent', ledger: led })
    assert.equal(verdictStr(o.verdict), 'reject:origin not bound to this agent policy')
    assertUnchanged(led, o.ledger, 'C revoked binding')
  }
  // Mismatched digest length: short presented (signing), short stored (core
  // reserve), and short stored + identical short presented must not permit.
  assert.equal(sp.signing_authorization(ok.ledger, u(0), list([1, 2, 3]), u(2000), u(0), CAND, DUREMPTY).$, 'ChangedTransactionRefused')
  {
    const led = ledgerObj()
    const env2 = makeEnvelope({ fields, max_fee: 100, origin: AGENT, allowlist: [DEST_X] })
    const o = sp.reserve_autonomous_spend(env2, pol, coreReq({ total: 100 }), { $: 'NoFeeTracking' }, list([1, 2, 3]), list([outpoint(9, 1)]), list([list(bytesOf(DEST_X))]), led)
    assert.equal(o.$, 'ReserveRefused')
    assert.equal(verdictStr(o.verdict), 'reject:draft commitment invalid')
    assertUnchanged(led, o.ledger, 'C short stored reserve')
  }
  {
    const pend = { $: 'Reservation', seq: u(0), debit: u(100), txid: list([1, 2, 3]), reserved_inputs: list([]), dests: list([]), status: { $: 'Pending' }, now: u(2000), new_dests: u(1) }
    const led = { $: 'LifecycleLedger', state: ledgerObj().state, next_seq: u(1), entries: list([pend]) }
    assert.equal(sp.signing_authorization(led, u(0), list([1, 2, 3]), u(2000), u(0), CAND, DUREMPTY).$, 'ChangedTransactionRefused')
  }
  // Superseded / unavailable / empty authority (literal envelope with
  // issued_at=200, nonce=a1, account 7, digest 32x9).
  const rev = ({ issued = 200, nonce = 'a1', acct = [7, 0, 0, 0, 0, 0, 0, 0], fp = 9 } = {}) => ({
    $: 'PolicyRevision', account_id: list(acct), origin_token: list(bytesOf(AGENT)),
    issued_at: u(issued), nonce: list(bytesOf(nonce)), payload_fingerprint: list(Array(32).fill(fp)),
  })
  const env200 = makeEnvelope({ fields, max_fee: 100, origin: AGENT, allowlist: [DEST_X], issued_at: 200, nonce: 'a1', digestFill: 9 })
  const relStr = (cand, dur) => sp.envelope_authority_relation_str(sp.envelope_authority_relation(cand, dur))
  assert.equal(relStr({ $: 'None' }, emptyDurable), 'authority:candidate-missing')
  assert.equal(relStr({ $: 'Some', value: rev() }, { $: 'DurableRevisionUnavailable' }), 'authority:unavailable')
  assert.equal(relStr({ $: 'Some', value: rev() }, emptyDurable), 'authority:first-install')
  assert.equal(relStr({ $: 'Some', value: rev() }, { $: 'DurableRevisionCurrent', revision: rev() }), 'authority:current-equal')
  assert.equal(relStr({ $: 'Some', value: rev({ issued: 300 }) }, { $: 'DurableRevisionCurrent', revision: rev() }), 'authority:supersede')
  assert.equal(relStr({ $: 'Some', value: rev() }, { $: 'DurableRevisionCurrent', revision: rev({ issued: 300 }) }), 'authority:superseded')
  assert.equal(relStr({ $: 'Some', value: rev({ fp: 8 }) }, { $: 'DurableRevisionCurrent', revision: rev() }), 'authority:superseded', 'equal order, different fingerprint')
  assert.equal(relStr({ $: 'Some', value: rev({ acct: [8, 0, 0, 0, 0, 0, 0, 0] }) }, { $: 'DurableRevisionCurrent', revision: rev() }), 'authority:superseded', 'different key')
  {
    const led = ledgerObj()
    const o = draft({ envelope: env200, durable: { $: 'DurableRevisionCurrent', revision: rev({ issued: 300 }) }, ledger: led })
    assert.equal(o.$, 'ReserveRefused')
    assert.equal(verdictStr(o.verdict), 'reject:signed policy superseded')
    assertUnchanged(led, o.ledger, 'C superseded')
  }
  {
    const led = ledgerObj()
    const o = draft({ envelope: env200, durable: { $: 'DurableRevisionUnavailable' }, ledger: led })
    assert.equal(verdictStr(o.verdict), 'reject:signed policy authority unavailable')
    assertUnchanged(led, o.ledger, 'C unavailable')
  }
  {
    const o = draft({ envelope: env200, durable: { $: 'DurableRevisionCurrent', revision: rev() }, ledger: ledgerObj() })
    assert.equal(o.$, 'Reserved', 'equal current authority allows')
    const o2 = draft({ envelope: env200, durable: emptyDurable, ledger: ledgerObj() })
    assert.equal(o2.$, 'Reserved', 'empty durable (first install) allows')
    const o3 = draft({ envelope: env200, durable: { $: 'DurableRevisionCurrent', revision: rev({ issued: 100 }) }, ledger: ledgerObj() })
    assert.equal(o3.$, 'Reserved', 'greater candidate supersedes current')
  }
  {
    // Candidate missing (no nonce field) => incomplete, never first-install.
    const led = ledgerObj()
    const envNoNonce = makeEnvelope({ fields, max_fee: 100, origin: AGENT, allowlist: [DEST_X], omit: ['nonce'] })
    const o = draft({ envelope: envNoNonce, ledger: led })
    assert.equal(verdictStr(o.verdict), 'reject:signed policy envelope incomplete')
    assertUnchanged(led, o.ledger, 'C candidate missing')
  }
  console.log('C draft binding: ok')
}

console.log('check_spend_freeze_trace: PASS (freeze trace, envelope binding, draft binding)')
