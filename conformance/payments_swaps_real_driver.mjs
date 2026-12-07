import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixtures] = process.argv.slice(2)
if (!artifact || !fixtures) {
  throw new Error('usage: payments_swaps_real_driver.mjs <artifact.mjs> <fixtures.jsonl>')
}
const { default: bend } = await import(pathToFileURL(resolve(artifact)).href)

function list(items) {
  let tail = { $: 'Nil' }
  for (let i = items.length - 1; i >= 0; i--) {
    tail = { $: 'Con', head: items[i], tail }
  }
  return tail
}
function bl(buf) { return list(Array.from(buf)) }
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
    case 'remit_brc29':
      return fromBendStr(bend.fixture_remit_brc29(
        u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]),
        bl(a[4]), bl(a[5]), bl(a[6]), bl(a[7]), bl(a[8]), u32le(a[9]), u32le(a[10]), bl(a[11])
      ))
    case 'http_pay_brc105':
      return fromBendStr(bend.fixture_http_pay_brc105(
        u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]),
        bl(a[4]), bl(a[5]), bl(a[6]), bl(a[7]), bl(a[8]), bl(a[9]), bl(a[10]), u32le(a[11])
      ))
    case 'http_pay_sig':
      return fromBendStr(bend.fixture_http_pay_sig(bl(a[0]), bl(a[1]), bl(a[2])))
    case 'http402_simple':
      return fromBendStr(bend.fixture_http402_simple(
        u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]),
        bl(a[4]), bl(a[5]), bl(a[6]), bl(a[7]), bl(a[8]), bl(a[9]), bl(a[10]), bl(a[11]), bl(a[12])
      ))
    case 'http402_p2pkh':
      return fromBendStr(bend.fixture_http402_p2pkh(bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4])))
    case 'pcw_policy':
      return fromBendStr(bend.fixture_pcw_policy(bl(a[0]), u32le(a[1]), u32le(a[2]), u32le(a[3]), bl(a[4]), bl(a[5])))
    case 'pcw_invoice':
      return fromBendStr(bend.fixture_pcw_invoice(bl(a[0]), bl(a[1]), bl(a[2]), u32le(a[3]), bl(a[4]), bl(a[5]), bl(a[6])))
    case 'pcw_channel':
      return fromBendStr(bend.fixture_pcw_channel(
        u32le(a[0]), u32le(a[1]), u32le(a[2]), u32le(a[3]),
        u32le(a[4]), u32le(a[5]), u32le(a[6]), u32le(a[7]), u32le(a[8]), u32le(a[9]),
        bl(a[10]), bl(a[11]), bl(a[12]), bl(a[13]), bl(a[14]), bl(a[15])
      ))
    case 'swaps_attest':
      return fromBendStr(bend.fixture_swaps_attest(bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4])))
    case 'swaps_beef':
      return fromBendStr(bend.fixture_swaps_beef(u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]), bl(a[4])))
    case 'swaps_htlc':
      return fromBendStr(bend.fixture_swaps_htlc(bl(a[0]), bl(a[1]), bl(a[2])))
    case 'swaps_msg_sig':
      return fromBendStr(bend.fixture_swaps_msg_sig(bl(a[0]), bl(a[1]), bl(a[2])))
    case 'swaps_timelock':
      return fromBendStr(bend.fixture_swaps_timelock(
        u32le(a[0]), u32le(a[1]), u32le(a[2]), u32le(a[3]), u32le(a[4]), u32le(a[5]), u32le(a[6]), u32le(a[7])
      ))
    case 'dpp_sig':
      return fromBendStr(bend.fixture_dpp_sig(bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4])))
    case 'dpp_beef':
      return fromBendStr(bend.fixture_dpp_beef(u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]), bl(a[4])))
    case 'payid_cert':
      return fromBendStr(bend.fixture_payid_cert(
        bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), u32le(a[5]), bl(a[6]), bl(a[7]), bl(a[8])
      ))
    case 'payid_req_sig':
      return fromBendStr(bend.fixture_payid_req_sig(bl(a[0]), bl(a[1]), bl(a[2])))
    case 'airgap_signed':
      return fromBendStr(bend.fixture_airgap_signed(bl(a[0]), u32le(a[1]), bl(a[2]), bl(a[3])))
    case 'airgap_beef':
      return fromBendStr(bend.fixture_airgap_beef(u32le(a[0]), u32le(a[1]), u32le(a[2]), bl(a[3]), bl(a[4]), bl(a[5])))
    default:
      throw new Error(`unknown payments-swaps-real fixture capability ${cap}`)
  }
}

const seen = new Set()
const lines = readFileSync(fixtures, 'utf8').trimEnd().split('\n')
for (const line of lines) {
  const fixture = JSON.parse(line)
  const { id, capability, args, expected } = fixture
  if (typeof id !== 'string' || seen.has(id) || expected?.kind !== 'value' ||
      !Array.isArray(args) || args.some(a => typeof a !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(a))) {
    throw new Error(`invalid or duplicate payments-swaps-real fixture ${id}`)
  }
  seen.add(id)
  try {
    const got = outcome(capability, args.map(arg => Buffer.from(arg, 'hex')))
    if (got === expected.value) {
      console.log(`PASS ${id}`)
    } else {
      console.log(`FAIL ${id} expected ${expected.value}, got ${got}`)
      process.exitCode = 1
    }
  } catch (error) {
    console.log(`FAIL ${id} ${error.message}`)
    process.exitCode = 1
  }
}
