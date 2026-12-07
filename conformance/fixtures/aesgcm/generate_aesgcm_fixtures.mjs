#!/usr/bin/env node
/*
 * Regenerate the retained AES-GCM regression fixtures.
 *
 * Expected bytes NEVER come from the Bend implementation. They are produced by
 * node:crypto (aes-256-gcm / aes-192-gcm / aes-128-gcm / ECB), the same native
 * backend used by the pinned SDK SymmetricKey fast path. AES FIPS-197 block
 * vectors are pinned and asserted as an independent cross-check.
 *
 * Usage: node conformance/fixtures/aesgcm/generate_aesgcm_fixtures.mjs
 */
import { createCipheriv, createDecipheriv } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const lanes = []
const ORACLE = {
  oracle: 'node:crypto createCipheriv/createDecipheriv (aes-*-gcm, aes-*-ecb)',
  revision: 'Node.js built-in crypto',
  note: 'independent of the Bend implementation under test',
}

const fixture = (id, capability, args, kind, value, source) => ({
  id, capability, args, expected: { kind, value }, source,
})

const hex = (n, f = (i) => i & 0xff) => Array.from({ length: n }, (_, i) => f(i))
const hx = (bytes) => Buffer.from(bytes).toString('hex')

function encrypt(key, iv, aad, pt) {
  const cipher = createCipheriv(`aes-${key.length * 8}-gcm`, Buffer.from(key), Buffer.from(iv))
  if (aad.length > 0) cipher.setAAD(Buffer.from(aad))
  const ct = Buffer.concat([cipher.update(Buffer.from(pt)), cipher.final()])
  const tag = cipher.getAuthTag()
  return { ct: new Uint8Array(ct), tag: new Uint8Array(tag) }
}

function aesBlock(key, block) {
  const cipher = createCipheriv(`aes-${key.length * 8}-ecb`, Buffer.from(key), null)
  cipher.setAutoPadding(false)
  return new Uint8Array(Buffer.concat([cipher.update(Buffer.from(block)), cipher.final()]))
}

// ---------- FIPS-197 AES block vectors (pinned cross-check) ----------
const FIPS_BLOCK = Buffer.from('00112233445566778899aabbccddeeff', 'hex')
const blockHex = FIPS_BLOCK.toString('hex')
const FIPS = [
  ['aes-block-128', hex(16), '69c4e0d86a7b0430d8cdb78070b4c55a'],
  ['aes-block-192', hex(24), 'dda97ca4864cdfe06eaf70a0ec0d7191'],
  ['aes-block-256', hex(32), '8ea2b7ca516745bfeafc49904b496089'],
]
for (const [id, key, expected] of FIPS) {
  const got = hx(aesBlock(key, FIPS_BLOCK))
  if (got !== expected) throw new Error(`${id} FIPS pin drift: ${got} != ${expected}`)
  lanes.push(fixture(id, 'aes-block', [hx(key), blockHex], 'hex', got,
    { oracle: 'FIPS 197 Appendix C vector, cross-checked with node:crypto ECB', revision: 'FIPS 197', note: expected }))
}

// ---------- GCM positive vectors ----------
const KEY256 = hex(32, (i) => (i * 7 + 1) & 0xff)
const KEY128 = hex(16, (i) => (i * 11 + 2) & 0xff)
const IV32 = hex(32, (i) => (0xa0 + i) & 0xff)
const IV12 = hex(12, (i) => (0x30 + i) & 0xff)
const AAD = hex(5, (i) => (0x10 + i) & 0xff)

const POSITIVES = [
  ['gcm-empty-iv32', KEY256, IV32, [], [], 'empty plaintext, SDK 32-byte IV'],
  ['gcm-one-byte-iv32', KEY256, IV32, [], [0x42], 'one-byte plaintext'],
  ['gcm-15-byte-iv32', KEY256, IV32, [], hex(15, (i) => 0x40 + i), 'one byte short of a block'],
  ['gcm-16-byte-iv32', KEY256, IV32, [], hex(16, (i) => 0x40 + i), 'one full block'],
  ['gcm-17-byte-iv32', KEY256, IV32, [], hex(17, (i) => 0x40 + i), 'one byte past a block'],
  ['gcm-aad-iv32', KEY256, IV32, AAD, hex(33, (i) => 0x60 + i), 'with AAD'],
  ['gcm-12-byte-iv', KEY256, IV12, [], hex(19, (i) => 0x70 + i), 'standard 12-byte IV'],
  ['gcm-aes128', KEY128, IV32, AAD, hex(20, (i) => 0x80 + i), 'AES-128 key profile'],
]
const positives = []
for (const [id, key, iv, aad, pt, note] of POSITIVES) {
  const { ct, tag } = encrypt(key, iv, aad, pt)
  const bundle = hx([...ct, ...tag])
  positives.push({ id, key, iv, aad, pt, ct, tag, bundle })
  lanes.push(fixture(id, 'gcm-enc', [hx(key), hx(iv), hx(aad), hx(pt)], 'hex', bundle,
    dict(ORACLE, { note: 'encrypt ' + note })))
  lanes.push(fixture(id + '-decrypt', 'gcm-dec',
    [hx(key), hx(iv), hx(aad), hx(ct), hx(tag)], 'hex', hx(pt),
    dict(ORACLE, { note: 'decrypt ' + note })))
}

// ---------- authentication rejection (no plaintext on failure) ----------
function flip(bytes, i) {
  const b = new Uint8Array(bytes)
  b[i] ^= 0x01
  return b
}
const base = positives[5] // aad-iv32
lanes.push(fixture('gcm-reject-flipped-tag', 'gcm-dec',
  [hx(base.key), hx(base.iv), hx(base.aad), hx(base.ct), hx(flip(base.tag, 0))],
  'error', 'AuthenticationFailed', dict(ORACLE, { note: 'single-bit tag corruption' })))
lanes.push(fixture('gcm-reject-flipped-aad', 'gcm-dec',
  [hx(base.key), hx(base.iv), hx(flip(base.aad, 0)), hx(base.ct), hx(base.tag)],
  'error', 'AuthenticationFailed', dict(ORACLE, { note: 'AAD is authenticated' })))
lanes.push(fixture('gcm-reject-flipped-ct', 'gcm-dec',
  [hx(base.key), hx(base.iv), hx(base.aad), hx(flip(base.ct, 3)), hx(base.tag)],
  'error', 'AuthenticationFailed', dict(ORACLE, { note: 'ciphertext is authenticated' })))
lanes.push(fixture('gcm-reject-flipped-iv', 'gcm-dec',
  [hx(base.key), hx(flip(base.iv, 0)), hx(base.aad), hx(base.ct), hx(base.tag)],
  'error', 'AuthenticationFailed', dict(ORACLE, { note: 'IV is bound to the tag' })))
lanes.push(fixture('gcm-reject-wrong-key', 'gcm-dec',
  [hx(flip(base.key, 7)), hx(base.iv), hx(base.aad), hx(base.ct), hx(base.tag)],
  'error', 'AuthenticationFailed', dict(ORACLE, { note: 'wrong key cannot authenticate' })))
lanes.push(fixture('gcm-reject-short-tag', 'gcm-dec',
  [hx(base.key), hx(base.iv), hx(base.aad), hx(base.ct), hx(base.tag.slice(0, 15))],
  'error', 'BadTagLength', dict(ORACLE, { note: 'tag length must be 16' })))

// ---------- typed parameter rejection ----------
lanes.push(fixture('gcm-reject-empty-iv', 'gcm-enc',
  [hx(KEY256), '', '', hx([1, 2, 3])],
  'error', 'EmptyIV', dict(ORACLE, { note: 'empty IV rejected' })))
lanes.push(fixture('gcm-reject-bad-key', 'gcm-enc',
  [hx(hex(15)), hx(IV32), '', hx([1, 2, 3])],
  'error', 'BadKeyLength', dict(ORACLE, { note: '15-byte key rejected' })))

function dict(base, extra) {
  return { ...base, ...extra }
}

writeFileSync(new URL('./fixtures.jsonl', import.meta.url),
  lanes.map((x) => JSON.stringify(x)).join('\n') + '\n')
writeFileSync(new URL('./aesgcm_batch.txt', import.meta.url),
  lanes.map((x) => [x.id, x.capability, ...x.args, x.expected.kind, x.expected.value].join('|')).join('\n') + '\n')
console.log('wrote', lanes.length, 'lanes to fixtures.jsonl and aesgcm_batch.txt')
