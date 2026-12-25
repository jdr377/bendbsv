import assert from 'node:assert/strict';
import { createHash, createHmac, createECDH } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) {
  console.error('Usage: node client.mjs <pkg_dir>');
  process.exit(2);
}

const { consumer } = await import(pathToFileURL(path.join(pkgDir, 'index.mjs')).href);

// Independent BRC-140 dealer oracle (BigInt over Fp + OpenSSL HMAC-SHA512 / secp256k1)
const P = (1n << 256n) - (1n << 32n) - 977n;
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58(n) {
  let s = '';
  do {
    s = ALPHABET[Number(n % 58n)] + s;
    n /= 58n;
  } while (n > 0n);
  return s;
}
const toFp = (buf) => BigInt('0x' + Buffer.from(buf).toString('hex')) % P;
function invFp(n) {
  let x = ((n % P) + P) % P;
  let a = 1n;
  for (let e = P - 2n; e > 0n; e >>= 1n) {
    if (e & 1n) a = (a * x) % P;
    x = (x * x) % P;
  }
  return a;
}
function oracleSplit3of5(keyBuf, seedBuf, tapeBlocks) {
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(keyBuf);
  const sha = createHash('sha256').update(ecdh.getPublicKey(null, 'compressed')).digest();
  const tag = createHash('ripemd160').update(sha).digest('hex').slice(0, 8);
  const [a, b, c, d] = tapeBlocks.map(toFp);
  const points = [[0n, toFp(keyBuf)], [a, b], [c, d]];
  return tapeBlocks.slice(4).map((block, i) => {
    const x = toFp(createHmac('sha512', seedBuf).update(Buffer.from([i, 0])).update(block).digest());
    const y = points.reduce(
      (sum, [u, v]) => sum + points.reduce((term, [w]) => (u === w ? term : (term * (x - w) * invFp(u - w)) % P), v),
      0n,
    );
    return `${base58(x)}.${base58(((y % P) + P) % P)}.3.${tag}`;
  });
}

let cases = 0;

// 1. Published BRC-140 (3, 5) vector
const PUB_KEY = '2589e5f70b70926c94ecc17ba71665e56a2c7c0255bc417867d9da384dca2977';
const PUB_SHARES = [
  '45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43',
  '7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3.CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9.3.2f804d43',
  '9GaS2Tw5sXqqbuigdjwGPwPsQuEFqzqUXo5MAQhdK3es.8MLh2wyE3huyq6hiBXjSkJRucgyKh4jVY6ESq5jNtXRE.3.2f804d43',
];
const pubRec = consumer.reconstructRecoveryShares(PUB_SHARES);
assert.equal(pubRec.status, 'ok');
assert.equal(Buffer.from(pubRec.key).toString('hex'), PUB_KEY);
cases++;

// 2. Exact dealer cross-check against independent BigInt/HMAC oracle (including 0xff*32 mod p reduction)
const secret = Buffer.from(PUB_KEY, 'hex');
const seed = Uint8Array.from({ length: 64 }, (_, i) => i);
const tapeBlocks = Array.from({ length: 9 }, (_, i) => createHash('sha256').update('brc140-' + i).digest());
tapeBlocks[1] = Buffer.alloc(32, 0xff); // exercises reduction mod p
const tapeFlat = Buffer.concat(tapeBlocks);
const expectedShares = oracleSplit3of5(secret, Buffer.from(seed), tapeBlocks);
const split = consumer.splitRecoveryShares({
  key: new Uint8Array(secret),
  n: 3,
  m: 5,
  seed,
  tape: new Uint8Array(tapeFlat),
});
assert.equal(split.status, 'ok');
assert.deepEqual(split.shares, expectedShares);
cases++;

// 3. All 10 C(5, 3) subsets reconstruct identically
let subsetCount = 0;
for (let i = 0; i < 3; i++) {
  for (let j = i + 1; j < 4; j++) {
    for (let k = j + 1; k < 5; k++) {
      const r = consumer.reconstructRecoveryShares([split.shares[k], split.shares[j], split.shares[i]]);
      assert.equal(r.status, 'ok');
      assert.equal(Buffer.from(r.key).toString('hex'), PUB_KEY);
      subsetCount++;
    }
  }
}
assert.equal(subsetCount, 10);
cases++;

// 4. Surplus valid 4th share succeeds; surplus duplicate-x share fails closed (local strict validate-all policy)
const extraOk = consumer.reconstructRecoveryShares([...PUB_SHARES, split.shares[0]]);
assert.equal(extraOk.status, 'ok');
assert.equal(Buffer.from(extraOk.key).toString('hex'), PUB_KEY);
const extraDup = consumer.reconstructRecoveryShares([...PUB_SHARES, PUB_SHARES[0]]);
assert.notEqual(extraDup.status, 'ok');
cases++;

// 5. Below-threshold (< n) fails closed
const shortRes = consumer.reconstructRecoveryShares(PUB_SHARES.slice(0, 2));
assert.notEqual(shortRes.status, 'ok');
cases++;

// 6. Duplicate x and zero x fail closed
assert.notEqual(consumer.reconstructRecoveryShares([PUB_SHARES[0], PUB_SHARES[1], PUB_SHARES[0]]).status, 'ok');
const zeroX = PUB_SHARES[0].replace(/^[^.]+/, '1');
assert.notEqual(consumer.reconstructRecoveryShares([zeroX, PUB_SHARES[1], PUB_SHARES[2]]).status, 'ok');
cases++;

// 7. Tampered y fails integrity tag verification
const parts2 = PUB_SHARES[2].split('.');
const tamperedY = [
  parts2[0],
  parts2[1].slice(0, -1) + (parts2[1].endsWith('2') ? '3' : '2'),
  parts2[2],
  parts2[3],
].join('.');
const tamperedRes = consumer.reconstructRecoveryShares([PUB_SHARES[0], PUB_SHARES[1], tamperedY]);
assert.notEqual(tamperedRes.status, 'ok');
cases++;

// 8. Wrong tag, mixed tags, mixed thresholds, non-canonical Base58, >= p coordinate all fail closed
const badTag = (s) => s.slice(0, -8) + '12345678';
assert.notEqual(consumer.reconstructRecoveryShares(PUB_SHARES.map(badTag)).status, 'ok');
assert.notEqual(consumer.reconstructRecoveryShares([PUB_SHARES[0], PUB_SHARES[1], badTag(PUB_SHARES[2])]).status, 'ok');
assert.notEqual(consumer.reconstructRecoveryShares([PUB_SHARES[0], PUB_SHARES[1], PUB_SHARES[2].replace('.3.', '.2.')]).status, 'ok');
assert.notEqual(consumer.reconstructRecoveryShares(['1' + PUB_SHARES[0], PUB_SHARES[1], PUB_SHARES[2]]).status, 'ok');
assert.notEqual(consumer.reconstructRecoveryShares([PUB_SHARES[0].replace(/^[^.]+/, base58(P)), PUB_SHARES[1], PUB_SHARES[2]]).status, 'ok');
assert.notEqual(consumer.reconstructRecoveryShares([PUB_SHARES[0].replace('.3.', '.03.'), PUB_SHARES[1], PUB_SHARES[2]]).status, 'ok');
cases++;

// 9. Parameter bounds: n=1, n>m, m=257, zero secret, short tape all fail closed
assert.notEqual(consumer.splitRecoveryShares({ key: new Uint8Array(secret), n: 1, m: 2, seed, tape: new Uint8Array(tapeFlat) }).status, 'ok');
assert.notEqual(consumer.splitRecoveryShares({ key: new Uint8Array(secret), n: 4, m: 3, seed, tape: new Uint8Array(tapeFlat) }).status, 'ok');
assert.notEqual(consumer.splitRecoveryShares({ key: new Uint8Array(secret), n: 2, m: 257, seed, tape: new Uint8Array(tapeFlat) }).status, 'ok');
assert.notEqual(consumer.splitRecoveryShares({ key: new Uint8Array(32), n: 2, m: 3, seed, tape: new Uint8Array(tapeFlat) }).status, 'ok');
assert.notEqual(consumer.splitRecoveryShares({ key: new Uint8Array(secret), n: 3, m: 5, seed, tape: new Uint8Array(tapeFlat.subarray(0, 6 * 32)) }).status, 'ok');
cases++;

console.log(`JS_BRC140_OK cases=${cases}`);
