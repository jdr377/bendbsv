#!/usr/bin/env node
// Sweep 8 S13: offline split -> discard original secret state ->
// reconstruct -> recover -> derive one pinned public identity, through
// the public JS consumer. The expected identity is computed INDEPENDENTLY
// below (Node crypto PBKDF2 + BigInt secp256k1 BIP32, no Bend code), then
// the original mnemonic/key material is dropped; only recovery shares
// plus the expected identity string are retained for the comparison.
//
// Usage: node offline_recovery_demo.mjs <built-esm-dir> [normal|mutant-identity]
import { createHash, createHmac, pbkdf2Sync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir, mode = 'normal'] = process.argv.slice(2);
if (!esmDir) { console.error('usage: node offline_recovery_demo.mjs <built-esm-dir> [mode]'); process.exit(2); }
const consumer = await import(pathToFileURL(join(esmDir, 'consumer.mjs')).href);
const vectors = JSON.parse(readFileSync(new URL('../../fixtures/recovery/recovery_vectors.json', import.meta.url), 'utf8'));
const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');

// --- independent expected identity (NO Bend): BIP39 seed + BIP32 m/0'/0' ---
const P = (1n << 256n) - (1n << 32n) - 977n;
const N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
const G = [
  BigInt('0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'),
  BigInt('0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'),
];
const mod = (a) => ((a % P) + P) % P;
function pointAdd(a, b) {
  if (!a) return b;
  if (!b) return a;
  let lam;
  if (a[0] === b[0]) {
    lam = mod(3n * a[0] * a[0] * modinv(2n * a[1]));
  } else {
    lam = mod((b[1] - a[1]) * modinv(b[0] - a[0]));
  }
  const x = mod(lam * lam - a[0] - b[0]);
  return [x, mod(lam * (a[0] - x) - a[1])];
}
function modinv(a) {
  let e = P - 2n, r = 1n; a = mod(a);
  while (e > 0n) { if (e & 1n) r = r * a % P; a = a * a % P; e >>= 1n; }
  return r;
}
function pointMul(k, pt = G) {
  let r = null, b = pt;
  while (k > 0n) { if (k & 1n) r = pointAdd(r, b); b = pointAdd(b, b); k >>= 1n; }
  return r;
}
const sha256 = (b) => createHash('sha256').update(b).digest();
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58check(payload) {
  const full = Buffer.concat([payload, sha256(sha256(payload)).subarray(0, 4)]);
  let n = BigInt('0x' + full.toString('hex'));
  let s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  let lead = 0; while (lead < full.length && full[lead] === 0) lead++;
  return '1'.repeat(lead) + s;
}
function fingerprint(priv) {
  const [x, y] = pointMul(BigInt('0x' + priv.toString('hex')));
  const comp = Buffer.concat([Buffer.from([y & 1n ? 3 : 2]), Buffer.from(x.toString(16).padStart(64, '0'), 'hex')]);
  // BIP32 fingerprint = hash160(compressed pubkey)[:4], hash160 = ripemd160(sha256(x))
  return createHash('ripemd160').update(sha256(comp)).digest().subarray(0, 4);
}
function serializeXprv({ priv, chain, depth, childNum, parentFp }) {
  const payload = Buffer.alloc(78);
  payload.writeUInt32BE(0x0488ade4, 0);
  payload[4] = depth;
  Buffer.from(parentFp).copy(payload, 5);
  payload.writeUInt32BE(childNum, 9);
  Buffer.from(chain).copy(payload, 13);
  payload[45] = 0;
  Buffer.from(priv).copy(payload, 46);
  return base58check(payload);
}
function deriveIndependent(sentence) {
  const seed = pbkdf2Sync(sentence, 'mnemonic', 2048, 64, 'sha512');
  const I = createHmac('sha512', 'Bitcoin seed').update(seed).digest();
  let node = { priv: I.subarray(0, 32), chain: I.subarray(32, 64), depth: 0, childNum: 0, parentFp: Buffer.alloc(4) };
  for (const idx of [0x80000000, 0x80000000]) {
    const data = Buffer.concat([Buffer.from([0]), node.priv, (() => { const b = Buffer.alloc(4); b.writeUInt32BE(idx); return b; })()]);
    const h = createHmac('sha512', node.chain).update(data).digest();
    const il = BigInt('0x' + h.subarray(0, 32).toString('hex'));
    const childPriv = ((il + BigInt('0x' + node.priv.toString('hex'))) % N).toString(16).padStart(64, '0');
    node = {
      priv: Buffer.from(childPriv, 'hex'), chain: h.subarray(32, 64),
      depth: node.depth + 1, childNum: idx, parentFp: fingerprint(node.priv),
    };
  }
  return serializeXprv(node);
}

const sentence = vectors.mnemonic.words.join(' ');
const expectedIdentity = deriveIndependent(sentence);

let failures = 0;
const check = (id, cond, detail = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'} ${id} ${detail}`);
  if (!cond) failures++;
};

// --- split the BRC-157 entropy key 2-of-3 (deterministic public tape) ---
const tapeBlocks = Array.from({ length: 9 }, (_, i) => createHash('sha256').update('brc140-' + i).digest());
tapeBlocks[1] = Buffer.alloc(32, 255);
const seed64 = Uint8Array.from({ length: 64 }, (_, i) => i);
let keeper = {
  entropyKey: hex(vectors.mnemonic.key),
  sentence,
};
const split = consumer.splitRecoveryShares({
  key: keeper.entropyKey, n: 2, m: 3, seed: seed64,
  tape: Uint8Array.from(Buffer.concat(tapeBlocks.slice(0, 5))),
});
check('s13-01-split', split.status === 'ok' && split.shares.length === 3, split.status);
const retainedShares = split.shares ? [split.shares[2], split.shares[0]] : [];

// --- discard ALL original secret state (key, sentence, seed material) ---
keeper = null;

// --- reconstruct -> recover -> seed (public consumer only, from shares) ---
const viaShares = consumer.seedFromRecoveryShares({ shares: retainedShares, width: 16 });
check('s13-02-seed-from-shares', viaShares.status === 'ok', viaShares.status);
if (viaShares.status !== 'ok') { console.log('RESULT fail'); process.exit(1); }

// --- derive pinned identity m/0'/0' through public HD entrypoints ---
const master = consumer.hdMaster(viaShares.seed);
check('s13-03-master', master.status === 'ok', master.status);
const child1 = consumer.hdDeriveChild(master.xprv, 0x80000000);
check('s13-03-child-m0h', child1.status === 'ok', child1.status);
const child2 = consumer.hdDeriveChild(child1.key, 0x80000000);
check('s13-03-child-m0h0h', child2.status === 'ok', child2.status);
const want = mode === 'mutant-identity' ? expectedIdentity.slice(0, -1) + '1' : expectedIdentity;
check('s13-04-identity', child2.key === want, `got=${child2.key} want=${want}`);
console.log(`identity=${child2.key}`);
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail');
process.exit(failures === 0 ? 0 : 1);
