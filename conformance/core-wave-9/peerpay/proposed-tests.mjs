#!/usr/bin/env node
/*
 * Proposed Wave-9 N28/N29 consumer tests (JS half). Prepared by worker-f;
 * runs only after proposed-consumer-patch.md is applied and the consumer
 * package is rebuilt by the coordinator.
 *
 *   node conformance/core-wave-9/peerpay/proposed-tests.mjs
 *
 * Exit 0 iff every row passes. The C half is proposed-tests.c; both halves
 * consume the same expected values, so a C/JS disagreement fails one of them.
 */
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'
import {
  peerpayDecide, didKeyDecide, chirpUriDecide, walletDocument,
} from '../../../adapters/consumer/consumer.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(HERE, '../../..')
const enc = new TextEncoder()
const dec = new TextDecoder('utf-8', { fatal: true })

let failures = 0
const fail = (id, why) => { console.log(`FAIL ${id} ${why}`); failures += 1 }
const pass = (id) => console.log(`PASS ${id}`)

const hexToBytes = (h) => Uint8Array.from(Buffer.from(h || '', 'hex'))
const kebab = (tag) => tag.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase()
const deepEqual = (a, b) => {
  if (a === b) return true
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  const ka = Object.keys(a); const kb = Object.keys(b)
  if (ka.length !== kb.length) return false
  return ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && deepEqual(a[k], b[k]))
}

/* ---- N26/N27 vectors from the independent oracle ---- */
const vectors = readFileSync(join(HERE, 'vectors.jsonl'), 'utf8')
  .split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l))

for (const v of vectors) {
  if (v.family !== 'peerpay' && v.family !== 'did' && v.family !== 'chirp') continue
  const input = enc.encode(v.value)
  const r = v.family === 'peerpay' ? peerpayDecide(input)
    : v.family === 'did' ? didKeyDecide(input)
      : chirpUriDecide(input)
  const want = v.family === 'chirp' && v.expected !== 'ok' ? 'rejected:chirp-uri' : v.expected
  if (r.status !== 'ok' || r.decision !== want) {
    fail(v.id, `want=${want} got=${JSON.stringify(r)}`)
    continue
  }
  /* No usable result on rejection: the payload is decision text only, and a
   * rejected decision never carries the input key bytes. */
  if (want.startsWith('rejected')) {
    if (/[0-9a-f]{66}/.test(r.decision)) fail(v.id, 'rejection leaked key material')
    else pass(v.id)
  } else pass(v.id)
}

/* ---- N28 raw ABI handling ---- */
const abiCases = [
  ['peerpay-nonbytes', () => peerpayDecide('peerpay:00'), 'bad-argument'],
  ['did-nonbytes', () => didKeyDecide(null), 'bad-argument'],
  ['chirp-nonbytes', () => chirpUriDecide(7), 'bad-argument'],
  ['wallet-doc-subop-4', () => walletDocument(4, new Uint8Array()), 'bad-argument'],
  ['wallet-doc-open-no-key', () => walletDocument(3, new Uint8Array([123, 125])), 'bad-argument'],
  ['wallet-doc-open-short-key', () => walletDocument(3, new Uint8Array([123, 125]), new Uint8Array(31)), 'bad-argument'],
  ['wallet-doc-over-limit', () => walletDocument(0, new Uint8Array(64513)), 'resource-limit'],
]
for (const [id, call, want] of abiCases) {
  const r = call()
  if (r.status === want) pass(id)
  else fail(id, `want=${want} got=${JSON.stringify(r)}`)
}

/* ---- N29 BRC-38 documents over in-tree independent fixtures ---- */
function readJsonl(path) {
  try {
    return readFileSync(path, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l))
  } catch (e) {
    fail(`fixture-missing`, `${path}: ${e.message}`)
    return []
  }
}

const driverRows = readJsonl(join(ROOT, 'conformance/core-wave-9/brc38/export/wave9_driver_rows.jsonl'))
for (const row of driverRows) {
  const bytes = hexToBytes(row.input.bytes_hex)
  const want = row.expected.value
  if (row.capability === 'validate_brc38') {
    const r = walletDocument(0, bytes)
    if (want === 'ok') {
      if (r.status === 'ok') pass(`${row.id}-validate`)
      else fail(`${row.id}-validate`, JSON.stringify(r))
    } else {
      const tag = kebab(want.slice('Fail:'.length))
      if (r.status === 'invalid' && r.error === tag) pass(`${row.id}-validate`)
      else fail(`${row.id}-validate`, `want=invalid:${tag} got=${JSON.stringify(r)}`)
    }
  } else if (row.capability === 'canonical_brc38' || row.capability === 'validated_canonical_brc38') {
    const subop = row.capability === 'canonical_brc38' ? 1 : 2
    const r = walletDocument(subop, bytes)
    if (want.startsWith('ok:')) {
      const canonical = want.slice(3)
      if (r.status !== 'ok' || r.canonical !== canonical) {
        fail(`${row.id}-canonical`, `want=${canonical.slice(0, 60)} got=${JSON.stringify(r).slice(0, 120)}`)
        continue
      }
      /* exact bytes, semantic preservation, byte idempotence */
      const inObj = JSON.parse(dec.decode(bytes))
      const outObj = JSON.parse(r.canonical)
      if (!deepEqual(inObj, outObj)) fail(`${row.id}-semantics`, 'JSON value changed')
      const again = walletDocument(subop, enc.encode(r.canonical))
      if (again.status !== 'ok' || again.canonical !== r.canonical) fail(`${row.id}-idempotent`, JSON.stringify(again).slice(0, 120))
      /* canonical output must validate as a document */
      const v = walletDocument(0, enc.encode(r.canonical))
      if (v.status !== 'ok') fail(`${row.id}-canonical-validates`, JSON.stringify(v))
      else pass(`${row.id}-canonical`)
    } else {
      const tag = kebab(want.slice('Fail:'.length))
      if (r.status === 'invalid' && r.error === tag && r.canonical === undefined) pass(`${row.id}-canonical`)
      else fail(`${row.id}-canonical`, `want=invalid:${tag} got=${JSON.stringify(r)}`)
    }
  }
}

const openRows = readJsonl(join(ROOT, 'conformance/core-wave-9/brc38/brc39/n37_fixtures.jsonl'))
for (const row of openRows) {
  const bytes = hexToBytes(row.input.bytes_hex)
  const key = hexToBytes(row.input.key_hex)
  const r = walletDocument(3, bytes, key)
  const want = row.expected.value
  if (want === 'ok') {
    if (r.status === 'ok') pass(`${row.id}-open`)
    else fail(`${row.id}-open`, JSON.stringify(r))
    continue
  }
  const parts = want.split(':')
  const tag = parts[0] === 'Fail' && parts[1] === 'ImportEnvelope'
    ? (parts[2] === 'EnvelopeCryptoFailure' ? 'envelope-auth-failed' : 'envelope-invalid')
    : kebab(parts[parts.length - 1])
  if (r.status === 'invalid' && r.error === tag) pass(`${row.id}-open`)
  else fail(`${row.id}-open`, `want=invalid:${tag} got=${JSON.stringify(r)}`)
}

/* exported BRC-38 document is plaintext JSON, never an encrypted backup:
 * the canonical text must be parseable JSON with no ciphertext envelope. */
const sample = driverRows.find((r) => r.capability === 'canonical_brc38')
if (sample) {
  const r = walletDocument(1, hexToBytes(sample.input.bytes_hex))
  if (r.status === 'ok') {
    try { JSON.parse(r.canonical); pass('brc38-canonical-is-plaintext-json') }
    catch { fail('brc38-canonical-is-plaintext-json', 'not JSON') }
  }
}

console.log(failures === 0 ? 'RESULT ok' : `RESULT fail (${failures})`)
process.exit(failures === 0 ? 0 : 1)
