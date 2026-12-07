import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'

const [artifactArg, option, ...extra] = process.argv.slice(2)
if (!artifactArg || (option && option !== '--mutate-expectation') || extra.length) {
  throw new Error('usage: node raw_decoder_driver.mjs <artifact.mjs> [--mutate-expectation]')
}
const artifact = resolve(artifactArg)
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const manifest = JSON.parse(readFileSync(join(repo, 'scripts/build-manifest.json'), 'utf8')).raw_decoder
const fixtureFile = readFileSync(join(repo, manifest.fixtures))
const wireFile = readFileSync(join(repo, manifest.reused_fixtures))
const rows = (file) => file.toString('utf8').split(/\r?\n/).filter((line) => line.trim()).map(JSON.parse)
const fixtures = rows(fixtureFile)
const wireFixtures = new Map(rows(wireFile).map((row) => [row.id, row]))
const ids = fixtures.map(({ id }) => id)
if (!ids.length || new Set(ids).size !== ids.length || !isDeepStrictEqual(ids, manifest.fixture_ids)) {
  throw new Error('raw decoder fixture IDs differ from the manifest')
}
const sha256 = (data) => createHash('sha256').update(data).digest('hex')
const words = (data) => {
  if (!Array.isArray(data)) throw new Error('expected U32 input array')
  return data.map(u32)
}
function u32(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error('value outside unsigned 32-bit ABI: ' + value)
  }
  return value
}
function list(values) {
  return values.reduceRight((tail, head) => ({ $: 'Con', head, tail }), { $: 'Nil' })
}
function fromList(term, convert) {
  const items = []
  let current = term
  while (current?.$ === 'Con') {
    items.push(convert(current.head))
    current = current.tail
  }
  if (current?.$ !== 'Nil') throw new Error('unterminated Bend list')
  return items
}
function inputBytes(input) {
  if ('words' in input) return words(input.words)
  const hex = 'wire_fixture' in input ? wireFixtures.get(input.wire_fixture)?.args?.[0] : input.hex
  if (typeof hex !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(hex)) {
    throw new Error('invalid or missing fixture hex')
  }
  return Array.from(Buffer.from(hex, 'hex'))
}
function tagged(record, name) {
  if (record?.$ !== name) throw new Error('expected Bend ' + name + ' constructor')
  return record
}
function byteHex(term) {
  return fromList(term, (byte) => {
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) throw new Error('invalid decoded byte')
    return byte.toString(16).padStart(2, '0')
  }).join('')
}
function inputRecord(record) {
  const input = tagged(record, 'TxInBytes')
  const previous = tagged(input.prevout, 'Outpoint')
  return {
    previous_hash: byteHex(previous.txid),
    output_index: u32(previous.vout),
    unlocking_script: byteHex(input.script_sig),
    sequence: u32(input.sequence),
  }
}
function outputRecord(record) {
  const output = tagged(record, 'TxOutBytes')
  return { amount: byteHex(output.satoshis), locking_script: byteHex(output.script_pubkey) }
}
function normalized(result) {
  if (result?.$ === 'Fail') {
    const error = result.error?.$
    if (!['BadByte', 'Truncated', 'Trailing', 'NonMinimal', 'TooLong', 'Unsupported'].includes(error)) {
      throw new Error('invalid typed failure')
    }
    return { error }
  }
  const tx = tagged(tagged(result, 'Done').value, 'TransactionBytes')
  return {
    version: u32(tx.version),
    inputs: fromList(tx.inputs, inputRecord),
    outputs: fromList(tx.outputs, outputRecord),
    locktime: u32(tx.locktime),
  }
}

const { default: runner } = await import(pathToFileURL(artifact).href)
if (typeof runner?.decode_raw !== 'function') throw new Error('artifact is missing the decode_raw export')
const failures = []
const start = performance.now()
for (const { id, input, expected, input_source, expected_source } of fixtures) {
  if (!input_source || !expected_source?.clauses?.length || !expected_source.basis) {
    throw new Error(id + ': incomplete independent fixture provenance')
  }
  const actual = normalized(runner.decode_raw(list(inputBytes(input))))
  const want = structuredClone(expected)
  if (option && id === manifest.negative_control) {
    want.outputs[0].amount = '00' + want.outputs[0].amount.slice(2)
    if (isDeepStrictEqual(want, expected)) throw new Error('negative control did not alter the expected amount')
  }
  if (isDeepStrictEqual(actual, want)) {
    console.log('PASS ' + id)
  } else {
    failures.push(id)
    console.log('FAIL ' + id + ' expected ' + JSON.stringify(want) + ' got ' + JSON.stringify(actual))
  }
}
console.log(JSON.stringify({
  backend: 'esm',
  node: process.version,
  artifact_sha256: sha256(readFileSync(artifact)),
  corpus_sha256: sha256(fixtureFile),
  reused_corpus_sha256: sha256(wireFile),
  fixture_ids: ids,
  failures,
  peak_rss_kb: process.resourceUsage().maxRSS,
  seconds: (performance.now() - start) / 1000,
}))
console.log(failures.length ? 'RESULT fail' : 'RESULT ok')
process.exitCode = failures.length ? 1 : 0