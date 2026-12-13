#!/usr/bin/env node
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixturePath] = process.argv.slice(2)
if (!artifact || !fixturePath) {
  console.error('usage: node spv_package_driver.mjs <artifact.mjs> <fixtures.jsonl>')
  process.exit(2)
}
const library = (await import(pathToFileURL(resolve(artifact)))).default

function list(items) {
  let result = { $: 'Nil' }
  for (let i = items.length - 1; i >= 0; i--) {
    result = { $: 'Con', head: items[i], tail: result }
  }
  return result
}

function hexBytes(value, length) {
  if (typeof value !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(value)) {
    throw new Error('expected lowercase hex bytes')
  }
  const bytes = Buffer.from(value, 'hex')
  if (length !== undefined && bytes.length !== length) {
    throw new Error('incorrect fixed-width byte field')
  }
  return list(bytes)
}

function listHex(items) {
  const bytes = []
  while (items.$ === 'Con') {
    bytes.push(items.head)
    items = items.tail
  }
  if (items.$ !== 'Nil') throw new Error('invalid compiled byte list')
  return Buffer.from(bytes).toString('hex')
}

function u64(value) {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(value)) {
    throw new Error('expected decimal U64 string')
  }
  const number = BigInt(value)
  if (number > 0xffffffffffffffffn) throw new Error('U64 out of range')
  return { $: 'U64', lo: Number(number & 0xffffffffn), hi: Number(number >> 32n) }
}

function chainView(row) {
  if (row.canonical_headers !== undefined) {
    const headers = row.canonical_headers.map(({ height, id, header }) => {
      const parsed = library.parse_header(hexBytes(header, 80))
      if (parsed.$ !== 'Done') throw new Error('invalid canonical fixture header')
      return { $: 'CanonicalHeader', height: u64(height), header_id: hexBytes(id, 32), header: parsed.value }
    })
    const view = library.canonical_view(list(headers))
    if (view.$ === 'None') return null
    if (view.$ !== 'Some') throw new Error('unknown canonical view result')
    return view.value
  }
  const anchor = row.anchor === null
    ? { $: 'NoAnchor' }
    : { $: 'Anchor', anchor: {
      $: 'TrustedAnchor',
      height: u64(row.anchor.height),
      header_id: hexBytes(row.anchor.id, 32),
    } }
  const headers = row.headers_hex.map((hex) => {
    const parsed = library.parse_header(hexBytes(hex, 80))
    if (parsed.$ !== 'Done') {
      throw new Error('fixture header must pass the compiled wire parser')
    }
    return parsed.value
  })
  return { $: 'ChainView', anchor, base_height: u64(row.base_height), headers: list(headers) }
}

function policy(row) {
  if (!Number.isSafeInteger(row.budget) || row.budget < 0 || typeof row.chronicle !== 'boolean') {
    throw new Error('invalid Script profile')
  }
  const finality = row.finality === null
    ? { $: 'UnspecifiedFinality' }
    : { $: 'AuthenticatedFinality', height: u64(row.finality.height), median_time_past: u64(row.finality.median_time_past) }
  return {
    $: 'PackagePolicy',
    script: {
      $: 'Policy',
      chronicle_enabled: row.chronicle,
      nullfail: false,
      require_low_s: true,
      null_dummy: true,
    },
    budget_per_script: row.budget,
    finality,
    minimum_tx_fee: u64(row.minimum_tx_fee),
    fork_id_enabled: true,
    ignore_chronicle: false,
  }
}

function paymentTerms(row) {
  if (row === undefined || row === null) {
    return { $: 'PaymentTerms', locktime: 0, sequences: { $: 'AllFinalSequences' } }
  }
  const locktime = row.locktime ?? 0
  if (!Number.isInteger(locktime) || locktime < 0 || locktime > 0xffffffff) {
    throw new Error('invalid payment_terms.locktime')
  }
  if (row.sequences === undefined || row.sequences === null) {
    return { $: 'PaymentTerms', locktime, sequences: { $: 'AllFinalSequences' } }
  }
  if (!Array.isArray(row.sequences)) {
    throw new Error('invalid payment_terms.sequences')
  }
  for (const s of row.sequences) {
    if (!Number.isInteger(s) || s < 0 || s > 0xffffffff) {
      throw new Error('invalid sequence in payment_terms.sequences')
    }
  }
  return { $: 'PaymentTerms', locktime, sequences: { $: 'ExactSequences', sequences: list(row.sequences) } }
}

function errorDetail(error) {
  if (error.$ === 'GraphFailure') {
    const nested = error.error
    return nested.error ? 'GraphFailure/' + nested.$ + '/' + nested.error.$ : 'GraphFailure/' + nested.$
  }
  if (error.$ === 'ScriptInvalid') {
    return 'ScriptInvalid/' + error.input_index + '/' + error.failure.$
  }
  if (error.$ === 'PaymentTermsSequenceMismatch') {
    return 'PaymentTermsSequenceMismatch/' + error.input_index
  }
  if (error.$ === 'PaymentScriptMismatch' || error.$ === 'PaymentAmountShort') {
    return error.$ + '/' + error.expected_index
  }
  return error.$
}

function expectedOutputs(rows) {
  if (!Array.isArray(rows)) throw new Error('expected_outputs must be an array')
  return list(rows.map((item) => ({
    $: 'ExpectedOutput',
    locking_script: hexBytes(item.locking_script_hex),
    satoshis: u64(item.satoshis),
  })))
}

function outcome(row) {
  if (row.profile === 'required-header-heights') {
    const result = library.required_header_heights(hexBytes(row.bytes))
    if (result.$ === 'Fail') return { error: errorDetail(result.error) }
    if (result.$ !== 'Done') throw new Error('unknown compiled proof height result')
    const heights = []
    let remaining = result.value
    while (remaining.$ === 'Con') {
      const height = remaining.head
      heights.push(((BigInt(height.hi) << 32n) | BigInt(height.lo)).toString())
      remaining = remaining.tail
    }
    if (remaining.$ !== 'Nil') throw new Error('invalid compiled proof height list')
    return { heights }
  }
  if (row.mode !== 'beef' && row.mode !== 'atomic') throw new Error('invalid package mode')
  const profile = row.profile ?? 'generic-package'
  if (profile === 'brc67-receipt') {
    const checked = library.verify_receipt(
      row.mode === 'atomic',
      hexBytes(row.bytes),
      chainView(row.view),
      policy(row.policy),
      paymentTerms(row.payment_terms),
    )
    if (checked.$ === 'Fail') return { error: errorDetail(checked.error) }
    if (checked.$ !== 'Done' || checked.value.$ !== 'ReceiptVerified') {
      throw new Error('unknown compiled receipt verification result')
    }
    const result = checked.value
    const subjectFee = (BigInt(result.subject_fee.hi) << 32n) | BigInt(result.subject_fee.lo)
    const totalFee = (BigInt(result.total_fee.hi) << 32n) | BigInt(result.total_fee.lo)
    return { txid: listHex(result.txid), subject_fee: subjectFee.toString(), total_fee: totalFee.toString() }
  }
  if (profile === 'brc9-payment') {
    const view = chainView(row.view)
    if (view === null) return { error: 'InvalidCanonicalView' }
    const checked = library.verify_payment(
      row.mode === 'atomic',
      hexBytes(row.bytes),
      view,
      policy(row.policy),
      paymentTerms(row.payment_terms),
      expectedOutputs(row.expected_outputs),
    )
    if (checked.$ === 'Fail') return { error: errorDetail(checked.error) }
    if (checked.$ !== 'Done' || checked.value.$ !== 'PaymentFulfilled') {
      throw new Error('unknown compiled payment verification result')
    }
    const result = checked.value
    const subjectFee = (BigInt(result.subject_fee.hi) << 32n) | BigInt(result.subject_fee.lo)
    const totalFee = (BigInt(result.total_fee.hi) << 32n) | BigInt(result.total_fee.lo)
    return { txid: listHex(result.txid), subject_fee: subjectFee.toString(), total_fee: totalFee.toString() }
  }
  if (profile !== 'generic-package') throw new Error('invalid profile: ' + profile)
  const view = chainView(row.view)
  if (view === null) return { error: 'InvalidCanonicalView' }
  const checked = library.verify(row.mode === 'atomic', hexBytes(row.bytes), view, policy(row.policy))
  if (checked.$ === 'Fail') return { error: errorDetail(checked.error) }
  if (checked.$ !== 'Done' || checked.value.$ !== 'FullSpvVerified') {
    throw new Error('unknown compiled verification result')
  }
  const result = checked.value
  const fee = (BigInt(result.total_fee.hi) << 32n) | BigInt(result.total_fee.lo)
  return { txid: listHex(result.txid), total_fee: fee.toString() }
}

const fixtures = readFileSync(fixturePath, 'utf8').split(/\r?\n/).filter((line) => line.trim()).map(JSON.parse)
const seen = new Set()
let failures = 0
if (fixtures.length === 0) throw new Error('empty SPV fixture set')
for (const row of fixtures) {
  if (!/^[a-z0-9-]+$/.test(row.id) || seen.has(row.id)) throw new Error('invalid or repeated fixture id')
  seen.add(row.id)
  try {
    const actual = outcome(row)
    if (JSON.stringify(actual) !== JSON.stringify(row.expected)) {
      failures++
      console.log('FAIL ' + row.id + ' ' + JSON.stringify(actual))
    } else {
      console.log('PASS ' + row.id)
    }
  } catch (error) {
    failures++
    console.log('FAIL ' + row.id + ' ' + error.message)
  }
}
console.log(failures ? 'RESULT fail' : 'RESULT ok')
process.exitCode = failures ? 1 : 0
