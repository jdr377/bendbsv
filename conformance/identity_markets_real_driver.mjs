import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixtures] = process.argv.slice(2)
if (!artifact || !fixtures) {
  throw new Error('usage: identity_markets_real_driver.mjs <artifact.mjs> <fixtures.jsonl>')
}
const { default: bend } = await import(pathToFileURL(resolve(artifact)).href)

function list(items) {
  let tail = { $: 'Nil' }
  for (let i = items.length - 1; i >= 0; i--) {
    tail = { $: 'Con', head: items[i], tail }
  }
  return tail
}

function bl(buf) {
  return list(Array.from(buf))
}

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
    case 'names_binding':
      return fromBendStr(bend.fixture_names_binding(bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4])))
    case 'names_sig_hex':
      return fromBendStr(bend.fixture_names_sig_hex(bl(a[0])))
    case 'idtok_issuer_cert':
      return fromBendStr(bend.fixture_idtok_issuer_cert(
        bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), u32le(a[5]), bl(a[6]), bl(a[7]), bl(a[8])
      ))
    case 'idtok_chain_proof':
      return fromBendStr(bend.fixture_idtok_chain_proof(
        u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]), bl(a[4])
      ))
    case 'idtok_compliance':
      return fromBendStr(bend.fixture_idtok_compliance(
        u32le(a[0]), bl(a[1]), u32le(a[2]), bl(a[3]), bl(a[4]), bl(a[5])
      ))
    case 'idtok_cert_binding':
      return fromBendStr(bend.fixture_idtok_cert_binding(
        bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), u32le(a[5]), bl(a[6]), bl(a[7]), bl(a[8]),
        bl(a[9]),
        bl(a[10]), bl(a[11]), bl(a[12]), bl(a[13]), bl(a[14]), u32le(a[15]), bl(a[16]), bl(a[17]), bl(a[18]),
        bl(a[19])
      ))
    case 'idapp_cert':
      return fromBendStr(bend.fixture_idapp_cert(
        bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), u32le(a[5]), bl(a[6]), bl(a[7]), bl(a[8]),
        bl(a[9]), u32le(a[10]), u32le(a[11])
      ))
    case 'idapp_statement':
      return fromBendStr(bend.fixture_idapp_statement(bl(a[0]), bl(a[1]), bl(a[2])))
    case 'idisc_cert':
      return fromBendStr(bend.fixture_idisc_cert(
        bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), u32le(a[5]), bl(a[6]), bl(a[7]), bl(a[8])
      ))
    case 'idisc_hash':
      return fromBendStr(bend.fixture_idisc_hash(u32le(a[0]), bl(a[1]), bl(a[2])))
    case 'onecolor_transfer':
      return fromBendStr(bend.fixture_onecolor_transfer(
        bl(a[0]), u32le(a[1]), u32le(a[2]), u32le(a[3]), u32le(a[4]), u32le(a[5]), bl(a[6]), bl(a[7]), bl(a[8])
      ))
    case 'pt_merkle_sig':
      return fromBendStr(bend.fixture_pt_merkle_sig(
        bl(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), bl(a[5])
      ))
    case 'pt_id_det_certs':
      return fromBendStr(bend.fixture_pt_id_det_certs(
        bl(a[0]), bl(a[1]), bl(a[2]), bl(a[3]), bl(a[4]),
        bl(a[5]), bl(a[6]), bl(a[7]), bl(a[8]), bl(a[9]), u32le(a[10]), bl(a[11]), bl(a[12]), bl(a[13]),
        bl(a[14]), bl(a[15]), bl(a[16]), bl(a[17]), bl(a[18]), u32le(a[19]), bl(a[20]), bl(a[21]), bl(a[22])
      ))
    case 'pt_indexing':
      return fromBendStr(bend.fixture_pt_indexing(
        bl(a[0]), bl(a[1]), bl(a[2]), u32le(a[3]), bl(a[4]), bl(a[5])
      ))
    case 'tm_offer_sig':
      return fromBendStr(bend.fixture_tm_offer_sig(
        bl(a[0]), bl(a[1]), u32le(a[2]), u32le(a[3]), bl(a[4]), bl(a[5]), bl(a[6]), bl(a[7])
      ))
    case 'tm_settlement':
      return fromBendStr(bend.fixture_tm_settlement(
        bl(a[0]), bl(a[1]), u32le(a[2]), u32le(a[3]), bl(a[4]), bl(a[5]),
        bl(a[6]), bl(a[7]), bl(a[8]), bl(a[9]),
        u32le(a[10]), u32le(a[11]), u32le(a[12]), u32le(a[13]),
        u32le(a[14]), u32le(a[15]), u32le(a[16]), u32le(a[17]),
        bl(a[18]), u32le(a[19])
      ))
    case 'tm_accum':
      return fromBendStr(bend.fixture_tm_accum(
        bl(a[0]), bl(a[1]), u32le(a[2]), u32le(a[3]), u32le(a[4]), u32le(a[5]),
        u32le(a[6]), u32le(a[7]), u32le(a[8]), u32le(a[9]), bl(a[10]), bl(a[11])
      ))
    case 'ap_signed_event':
      return fromBendStr(bend.fixture_ap_signed_event(
        u32le(a[0]), u32le(a[1]), bl(a[2]), bl(a[3]), bl(a[4]), bl(a[5]), bl(a[6]), u32le(a[7])
      ))
    default:
      throw new Error(`unknown identity-markets-real fixture capability ${cap}`)
  }
}

const seen = new Set()
const lines = readFileSync(fixtures, 'utf8').trimEnd().split('\n')
for (const line of lines) {
  const fixture = JSON.parse(line)
  const { id, capability, args, expected } = fixture
  if (typeof id !== 'string' || seen.has(id) || expected?.kind !== 'value' ||
      !Array.isArray(args) || args.some(a => typeof a !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(a))) {
    throw new Error(`invalid or duplicate identity-markets-real fixture ${id}`)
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
