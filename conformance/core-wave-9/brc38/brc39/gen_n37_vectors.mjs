#!/usr/bin/env node
/*
 * N37 fixture generator: BRC-39 published Vector 1 -> open under the supplied
 * Argon2id-derived key -> typed BRC-38 validation.
 *
 * Source of truth: conformance/fixtures/outpoint-metadata/brc39_vectors.jsonl
 * (the same published bytes the retained authenticated_backup.mjs lane checks
 * against BRC-39 SS14.1). This generator never runs Bend and never derives a
 * key: the vector's derivedKey is supplied, exactly as a host would after its
 * Argon2id + NFC duties.
 *
 * Usage: node gen_n37_vectors.mjs [--write fixtures.jsonl]
 */
import { createCipheriv, createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = join(HERE, '..', '..', '..', '..')
const rows = readFileSync(join(ROOT, 'conformance/fixtures/outpoint-metadata/brc39_vectors.jsonl'), 'utf8')
  .trim().split(/\r?\n/).map(JSON.parse)
const v = rows[0]

const hex = (t) => Buffer.from(t, 'hex')
const sha256 = (b) => createHash('sha256').update(b).digest('hex')
const key = hex(v.derivedKey)
const nonce = hex(v.nonce)
const header = hex(v.header)
const salt = hex(v.salt)

function seal(plaintext) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return Buffer.concat([header, salt, nonce, ct, cipher.getAuthTag()])
}

const plaintext = Buffer.from(v.plaintext)
const file = seal(plaintext)
if (file.length !== 987 || sha256(file) !== v.fileSha256) {
  throw Error(`Vector 1 mismatch: len=${file.length} sha=${sha256(file)}`)
}

// Authenticated but semantically invalid: same-length header edit inside the
// GCM plaintext, re-sealed with the vector key/nonce (test-only reuse).
const badHeader = Buffer.from(plaintext.toString('utf8').replace('"brc":38', '"brc":39'))
if (badHeader.equals(plaintext) || badHeader.length !== plaintext.length) {
  throw Error('header mutation did not apply at equal length')
}
const badFile = seal(badHeader)
const emptyFile = seal(Buffer.alloc(0))

const row = (id, bytes, keyBytes, expected, oracle, note) => ({
  id, group: 'N37', capability: 'open_validate_brc38',
  input: { bytes_hex: bytes.toString('hex'), key_hex: keyBytes.toString('hex') },
  expected: { value: expected }, oracle, note,
})

const out = [
  row('w9-n37-vector1-open-validate', file, key, 'ok',
    'BRC-39 SS14.1 published Vector 1 file (987 B, sha256 ' + v.fileSha256 + ') + derivedKey; BRC-38 typed validation accepts the plaintext',
    'positive: authenticated plaintext is a complete BRC-38 document; no NFC/Argon2id performed here'),
  row('w9-n37-authenticated-invalid-header', badFile, key, 'Fail:ImportDocument:BadExportHeader',
    'GCM authentic (re-sealed with the vector key), BRC-38 SS4 header rejects brc=39',
    'invalid authenticated contents cannot reach a commit point'),
  row('w9-n37-authenticated-empty', emptyFile, key, 'Fail:ImportDocument:BadDocument',
    'GCM authentic empty plaintext; BRC-38 parse rejects',
    'empty authenticated payload is not a BRC-38 document'),
  row('w9-n37-wrong-key', file, hex(rows[1].derivedKey), 'Fail:ImportEnvelope:EnvelopeCryptoFailure',
    'AES-256-GCM authentication fails under a different 32-byte key',
    'authentication failure is reported before any BRC-38 parse'),
]

const args = process.argv.slice(2)
const payload = out.map((r) => JSON.stringify(r)).join('\n') + '\n'
if (args[0] === '--write') {
  writeFileSync(args[1] || join(HERE, 'n37_fixtures.jsonl'), payload)
  console.log(`wrote ${out.length} rows`)
} else {
  process.stdout.write(payload)
}
