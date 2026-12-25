import assert from 'node:assert/strict';
import { createCipheriv, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('usage: client.mjs <pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'esm/consumer.mjs')).href);

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const vecLines = readFileSync(
  path.join(ROOT, 'conformance/fixtures/outpoint-metadata/brc39_vectors.jsonl'),
  'utf8',
).trim().split('\n').map((l) => JSON.parse(l));
const vec1 = vecLines.find((v) => v.id === 'brc39-vector1-authenticated');
const vec2 = vecLines.find((v) => v.id === 'brc39-toolbox-authenticated');
assert.ok(vec1 && vec2);

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const sha256Hex = (b) => createHash('sha256').update(b).digest('hex');

let cases = 0;

// 1. Independent Node crypto AES-256-GCM oracle for Vector 1
const ptBytes = Buffer.from(vec1.plaintext, 'utf8');
const key1 = fromHex(vec1.derivedKey);
const salt1 = fromHex(vec1.salt);
const nonce1 = fromHex(vec1.nonce);
const hdr1 = fromHex(vec1.header);

const cipher = createCipheriv('aes-256-gcm', key1, nonce1, { authTagLength: 16 });
const oracleCt = Buffer.concat([cipher.update(ptBytes), cipher.final()]);
const oracleTag = cipher.getAuthTag();
const oracleEnv = Buffer.concat([hdr1, salt1, nonce1, oracleCt, oracleTag]);
assert.equal(oracleEnv.length, 987);
assert.equal(sha256Hex(oracleEnv), vec1.fileSha256);

// 2. Pure-Bend seal reproduces Vector 1 byte-for-byte (exact 987B SHA-256)
const sealed = core.brc39SealEnvelope({
  plaintext: ptBytes,
  key: key1,
  salt: salt1,
  nonce: nonce1,
  iterations: 7,
  memoryKiB: 131072,
  parallelism: 1,
  validateBrc38: true,
});
assert.equal(sealed.status, 'ok');
assert.equal(sealed.envelope.length, 987);
assert.equal(sha256Hex(sealed.envelope), vec1.fileSha256);
assert.equal(Buffer.compare(Buffer.from(sealed.envelope), oracleEnv), 0);
cases++;

// 3. Parse header & open Vector 1 with full BRC-38 validation
const parsed1 = core.brc39ParseHeader(sealed.envelope);
assert.equal(parsed1.status, 'ok');
assert.equal(parsed1.header.version, 1);
assert.equal(parsed1.header.innerFormat, 38);
assert.equal(parsed1.header.kdfType, 1);
assert.equal(parsed1.header.iterations, 7);
assert.equal(parsed1.header.memoryKiB, 131072);
assert.equal(parsed1.header.parallelism, 1);
assert.equal(parsed1.header.hashLength, 32);

const opened1 = core.brc39OpenEnvelope(sealed.envelope, key1, { validateBrc38: true });
assert.equal(opened1.status, 'ok');
assert.equal(opened1.plaintext.length, 874);
assert.equal(sha256Hex(opened1.plaintext), vec1.expected[1]);
cases += 2;

// 4. Vector 2: real Wallet Toolbox 2.14.4 file opens in pure Bend with BRC-38 validation
const file2 = fromHex(vec2.file);
assert.equal(sha256Hex(file2), vec2.fileSha256);
const key2 = fromHex(vec2.derivedKey);
const opened2 = core.brc39OpenEnvelope(file2, key2, { validateBrc38: true });
assert.equal(opened2.status, 'ok');
assert.equal(opened2.plaintext.length, 874);
assert.equal(sha256Hex(opened2.plaintext), vec2.expected[1]);
cases++;

// 5. All §14.3 hostile header rejections pre-derivation
function mutateEnv(fn) {
  const copy = Uint8Array.from(sealed.envelope);
  fn(copy);
  return copy;
}
const hostileCases = [
  ['bad-magic', mutateEnv((b) => { b[0] = 0x58; }), 'invalid-format'],
  ['bad-version', mutateEnv((b) => { b[4] = 0x02; }), 'invalid-format'],
  ['bad-protector', mutateEnv((b) => { b[5] = 0x02; }), 'invalid-format'],
  ['bad-inner', mutateEnv((b) => { b[6] = 0x27; }), 'invalid-format'],
  ['bad-kdf', mutateEnv((b) => { b[7] = 0x02; }), 'invalid-format'],
  ['bad-flags', mutateEnv((b) => { b[8] = 0x01; }), 'invalid-format'],
  ['salt-7', mutateEnv((b) => { b[9] = 7; }), 'invalid-format'],
  ['nonce-0', mutateEnv((b) => { b[10] = 0; }), 'invalid-format'],
  ['iter-0', mutateEnv((b) => { b[14] = 0; }), 'invalid-format'],
  ['mem-0', mutateEnv((b) => { b[16] = 0; }), 'invalid-format'],
  ['par-0', mutateEnv((b) => { b[19] = 0; }), 'invalid-format'],
  ['hashlen-16', mutateEnv((b) => { b[20] = 16; }), 'invalid-format'],
  ['mem-lt-8p', mutateEnv((b) => { b[16] = 0; b[18] = 7; b[19] = 1; }), 'invalid-format'],
  ['iter-15', mutateEnv((b) => { b[14] = 15; }), 'resource-limit'],
  ['mem-262145', mutateEnv((b) => { new DataView(b.buffer).setUint32(15, 262145, false); }), 'resource-limit'],
  ['par-5', mutateEnv((b) => { b[19] = 5; }), 'resource-limit'],
  ['u32max-mem', mutateEnv((b) => { new DataView(b.buffer).setUint32(15, 0xffffffff, false); }), 'resource-limit'],
  ['reserved-nonzero', mutateEnv((b) => { b[32] = 0x01; }), 'invalid-format'],
  ['truncated', sealed.envelope.slice(0, 64), 'invalid-format'],
];
for (const [id, buf, want] of hostileCases) {
  const got = core.brc39ParseHeader(buf);
  assert.equal(got.status, want, `${id}: got=${got.status} want=${want}`);
  cases++;
}

// 6. AEAD authentication & BRC-38 post-open validation failures
const wrongKey = Uint8Array.from(key1); wrongKey[0] ^= 0xff;
assert.equal(core.brc39OpenEnvelope(sealed.envelope, wrongKey).status, 'auth-failed');
assert.equal(core.brc39OpenEnvelope(mutateEnv((b) => { b[120] ^= 0x01; }), key1).status, 'auth-failed');
assert.equal(core.brc39OpenEnvelope(mutateEnv((b) => { b[986] ^= 0x80; }), key1).status, 'auth-failed');

// Authenticated non-BRC-38 payload rejected when validateBrc38=true, accepted when false
const rawSeal = core.brc39SealEnvelope({
  plaintext: Buffer.from('{}', 'utf8'),
  key: key1,
  salt: salt1,
  nonce: nonce1,
  iterations: 1,
  memoryKiB: 64,
  parallelism: 1,
  validateBrc38: false,
});
assert.equal(rawSeal.status, 'ok');
assert.equal(core.brc39OpenEnvelope(rawSeal.envelope, key1, { validateBrc38: false }).status, 'ok');
assert.equal(core.brc39OpenEnvelope(rawSeal.envelope, key1, { validateBrc38: true }).status, 'invalid-format');
assert.equal(core.brc39SealEnvelope({
  plaintext: Buffer.from('{}', 'utf8'),
  key: key1,
  salt: salt1,
  nonce: nonce1,
  iterations: 1,
  memoryKiB: 64,
  parallelism: 1,
  validateBrc38: true,
}).status, 'invalid-format');
cases += 7;

console.log(`JS_BRC39_OK cases=${cases}`);
