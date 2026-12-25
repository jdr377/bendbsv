import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('Usage: node client.mjs <js_pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'index.mjs')).href);
const brc69 = core.wallet.linkage;

// --- Independent BigInt secp256k1 + SHA-256 BRC-94 oracle ---
const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const G = [GX, GY];

const mod = (a, m) => ((a % m) + m) % m;
function modPow(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}
const invP = (a) => modPow(a, P - 2n, P);
function ptAdd(A, B) {
  if (!A) return B;
  if (!B) return A;
  const [x1, y1] = A;
  const [x2, y2] = B;
  if (x1 === x2) {
    if (mod(y1 + y2, P) === 0n) return null;
    const lam = mod(3n * x1 * x1 * invP(2n * y1), P);
    const x3 = mod(lam * lam - 2n * x1, P);
    return [x3, mod(lam * (x1 - x3) - y1, P)];
  }
  const lam = mod((y2 - y1) * invP(x2 - x1), P);
  const x3 = mod(lam * lam - x1 - x2, P);
  return [x3, mod(lam * (x1 - x3) - y1, P)];
}
function ptMul(k, pt) {
  let r = null;
  let q = pt;
  let s = mod(k, N);
  while (s > 0n) {
    if (s & 1n) r = ptAdd(r, q);
    q = ptAdd(q, q);
    s >>= 1n;
  }
  return r;
}
const biTo32 = (x) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
const enc33 = ([x, y]) => Buffer.concat([Buffer.from([(y & 1n) ? 3 : 2]), biTo32(x)]);
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest();
function oracleChallenge(A, B, S, Sp, R) {
  const digest = sha256(Buffer.concat([enc33(A), enc33(B), enc33(S), enc33(Sp), enc33(R)]));
  return BigInt('0x' + digest.toString('hex')) % N;
}

let cases = 0;

// 1. Cross-check Bend schnorrProve against independent secp256k1 oracle
const a = 0x11223344556677889900aabbccddeeff11223344556677889900aabbccddee07n;
const b = 0x99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbb11n;
const r = 0x4242424242424242424242424242424242424242424242424242424242424242n;
const A = ptMul(a, G);
const B = ptMul(b, G);
const S = ptMul(a, B);
const R = ptMul(r, G);
const Sp = ptMul(r, B);
const e = oracleChallenge(A, B, S, Sp, R);
const z = mod(r + e * a, N);
// Sanity check both oracle equations
const lhs1 = ptMul(z, G);
const rhs1 = ptAdd(R, ptMul(e, A));
assert.deepEqual(lhs1, rhs1);
const lhs2 = ptMul(z, B);
const rhs2 = ptAdd(Sp, ptMul(e, S));
assert.deepEqual(lhs2, rhs2);

const proved = brc69.schnorrProve({
  proverPriv: biTo32(a),
  counterparty: enc33(B),
  nonceR: biTo32(r),
});
assert.equal(proved.status, 'ok');
assert.equal(proved.prover, enc33(A).toString('hex'));
assert.equal(proved.sharedSecret, enc33(S).toString('hex'));
assert.equal(proved.r, enc33(R).toString('hex'));
assert.equal(proved.sPrime, enc33(Sp).toString('hex'));
assert.equal(proved.z, biTo32(z).toString('hex'));
assert.equal(proved.proofBytes.length, 98);
cases++;

// 2. Public-key-only verification matches oracle challenge
const verified = brc69.schnorrVerify({
  prover: enc33(A),
  counterparty: enc33(B),
  sharedSecret: enc33(S),
  proof: proved.proofBytes,
});
assert.equal(verified.status, 'ok');
assert.equal(verified.verifiedProof, true);
assert.equal(verified.challenge, biTo32(e).toString('hex'));
cases++;

// 3. Minimal-length variable z (strip leading zero bytes) verifies identically
// Pick a nonce rSmall so z = (rSmall + e*a) mod N has leading zero byte, OR forge a valid proof with small z!
// Construct valid proof with exact z = 1: pick arbitrary e? No, search r until z < 2^248 (prob 1/256, ~256 iterations!)
let rMin = 1n;
let zMin = N;
let RMin, SpMin, eMin;
for (let i = 1n; i < 4096n; i++) {
  const Ri = ptMul(i, G);
  const Spi = ptMul(i, B);
  const ei = oracleChallenge(A, B, S, Spi, Ri);
  const zi = mod(i + ei * a, N);
  if (zi > 0n && zi < (1n << 248n)) {
    rMin = i; zMin = zi; RMin = Ri; SpMin = Spi; eMin = ei;
    break;
  }
}
assert.ok(zMin < (1n << 248n), 'failed to find leading-zero z');
const zHex = zMin.toString(16);
const zMinimalBytes = Buffer.from(zHex.length % 2 ? '0' + zHex : zHex, 'hex');
assert.ok(zMinimalBytes.length >= 1 && zMinimalBytes.length < 32);
const minimalProof = Buffer.concat([enc33(RMin), enc33(SpMin), zMinimalBytes]);
const verMin = brc69.schnorrVerify({
  prover: enc33(A),
  counterparty: enc33(B),
  sharedSecret: enc33(S),
  proof: minimalProof,
});
assert.equal(verMin.status, 'ok');
assert.equal(verMin.challenge, biTo32(eMin).toString('hex'));
cases++;

// 4. Distinguishing Equation-1-PASS / Equation-2-FAIL forgery (wrong S = S + G)
const Sfake = ptAdd(S, G);
const efake = oracleChallenge(A, B, Sfake, Sp, R);
const zfake = mod(r + efake * a, N);
// Confirm Eq 1 genuinely passes: zfake*G == R + efake*A
assert.deepEqual(ptMul(zfake, G), ptAdd(R, ptMul(efake, A)));
// Confirm Eq 2 genuinely fails: zfake*B != Sp + efake*Sfake
assert.notDeepEqual(ptMul(zfake, B), ptAdd(Sp, ptMul(efake, Sfake)));
const eq2Forgery = Buffer.concat([enc33(R), enc33(Sp), biTo32(zfake)]);
const resEq2 = brc69.schnorrVerify({
  prover: enc33(A),
  counterparty: enc33(B),
  sharedSecret: enc33(Sfake),
  proof: eq2Forgery,
});
assert.notEqual(resEq2.status, 'ok');
cases++;

// 5. Distinguishing Equation-1-FAIL (tampered R)
const badR = new Uint8Array(proved.proofBytes);
badR[0] ^= 0x01;
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(A), counterparty: enc33(B), sharedSecret: enc33(S), proof: badR,
}).status, 'ok');
cases++;

// 6. Cross-party replay rejected (swapped A and B)
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(B), counterparty: enc33(A), sharedSecret: enc33(S), proof: proved.proofBytes,
}).status, 'ok');
cases++;

// 7. Self-linkage rejected on prove and verify
assert.notEqual(brc69.schnorrProve({
  proverPriv: biTo32(a), counterparty: enc33(A), nonceR: biTo32(r),
}).status, 'ok');
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(A), counterparty: enc33(A), sharedSecret: enc33(S), proof: proved.proofBytes,
}).status, 'ok');
cases++;

// 8. Invalid scalars (z = 0, z = N) rejected
const proofZeroZ = Buffer.concat([enc33(R), enc33(Sp), Buffer.alloc(32)]);
const proofOrderZ = Buffer.concat([enc33(R), enc33(Sp), biTo32(N)]);
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(A), counterparty: enc33(B), sharedSecret: enc33(S), proof: proofZeroZ,
}).status, 'ok');
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(A), counterparty: enc33(B), sharedSecret: enc33(S), proof: proofOrderZ,
}).status, 'ok');
cases++;

// 9. Bad widths (66B, 99B) rejected
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(A), counterparty: enc33(B), sharedSecret: enc33(S), proof: proved.proofBytes.slice(0, 66),
}).status, 'ok');
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(A), counterparty: enc33(B), sharedSecret: enc33(S), proof: Buffer.concat([proved.proofBytes, Buffer.from([1])]),
}).status, 'ok');
cases++;

// 10. Off-curve / hybrid / infinity points rejected
const offCurve = Buffer.from('02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f', 'hex');
assert.notEqual(brc69.schnorrProve({
  proverPriv: biTo32(a), counterparty: offCurve, nonceR: biTo32(r),
}).status, 'ok');
assert.notEqual(brc69.schnorrVerify({
  prover: enc33(A), counterparty: offCurve, sharedSecret: enc33(S), proof: proved.proofBytes,
}).status, 'ok');
cases++;

// 11. End-to-end BRC-72 + BRC-94 encrypted revelation verifies identically
const v = 0x3333333333333333333333333333333333333333333333333333333333333333n;
const V = ptMul(v, G);
const iv1 = Buffer.alloc(32, 0x11);
const iv2 = Buffer.alloc(32, 0x22);
const encRev = brc69.revealCounterparty({
  proverPriv: biTo32(a),
  counterparty: enc33(B),
  verifier: enc33(V),
  revelationTime: '2026-12-26T00:00:00.000Z',
  nonceR: biTo32(r),
  ivLinkage: iv1,
  ivProof: iv2,
});
assert.equal(encRev.status, 'ok');
const decRev = brc69.decryptCounterparty({
  verifierPriv: biTo32(v),
  prover: encRev.prover,
  counterparty: encRev.counterparty,
  verifier: encRev.verifier,
  revelationTime: encRev.revelationTime,
  encryptedLinkage: encRev.encryptedLinkage,
  encryptedLinkageProof: encRev.encryptedLinkageProof,
});
assert.equal(decRev.status, 'ok');
assert.equal(decRev.sharedSecret, enc33(S).toString('hex'));
assert.equal(decRev.challenge, biTo32(e).toString('hex'));
cases++;

console.log(`JS_BRC94_OK cases=${cases}`);
