import assert from 'node:assert/strict';
import { createHash, createHmac, pbkdf2Sync } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) {
  console.error('Usage: node client.mjs <pkg_dir>');
  process.exit(2);
}

const { consumer } = await import(pathToFileURL(path.join(pkgDir, 'index.mjs')).href);

// Independent Base58Check decode + BIP-32 oracle for verifying m/0'/0' private key hex
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const SEC_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
function b58decode(str) {
  let n = 0n;
  for (const ch of str) {
    const idx = ALPHABET.indexOf(ch);
    assert.ok(idx >= 0, `bad base58 char ${ch}`);
    n = n * 58n + BigInt(idx);
  }
  const bytes = [];
  while (n > 0n) {
    bytes.push(Number(n & 0xffn));
    n >>= 8n;
  }
  bytes.reverse();
  let lead = 0;
  while (lead < str.length && str[lead] === '1') lead++;
  const raw = Buffer.concat([Buffer.alloc(lead), Buffer.from(bytes)]);
  const payload = raw.subarray(0, raw.length - 4);
  const cksum = raw.subarray(raw.length - 4);
  const expect = createHash('sha256').update(createHash('sha256').update(payload).digest()).digest().subarray(0, 4);
  assert.deepEqual(cksum, expect);
  return payload;
}
function xprvPrivHex(xprv) {
  const payload = b58decode(xprv);
  assert.equal(payload.length, 78);
  assert.equal(payload[45], 0);
  return payload.subarray(46, 78).toString('hex');
}
function oracleRootKeyM0h0h(mnemonic, passphrase = '') {
  const seed = pbkdf2Sync(mnemonic.normalize('NFKD'), ('mnemonic' + passphrase).normalize('NFKD'), 2048, 64, 'sha512');
  const I0 = createHmac('sha512', 'Bitcoin seed').update(seed).digest();
  let k = BigInt('0x' + I0.subarray(0, 32).toString('hex'));
  let c = I0.subarray(32);
  for (const idx of [0x80000000, 0x80000000]) {
    const data = Buffer.alloc(37);
    data[0] = 0;
    Buffer.from(k.toString(16).padStart(64, '0'), 'hex').copy(data, 1);
    data.writeUInt32BE(idx >>> 0, 33);
    const I = createHmac('sha512', c).update(data).digest();
    k = (BigInt('0x' + I.subarray(0, 32).toString('hex')) + k) % SEC_N;
    c = I.subarray(32);
  }
  return { seedHex: seed.toString('hex'), rootPrivHex: k.toString(16).padStart(64, '0') };
}

let cases = 0;

// 1. BRC-157 worked example: 7f*16 -> 12 words -> m/0'/0' == 27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55
const WORKED_WORDS = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const WORKED_ROOT_HEX = '27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55';
const ent16 = new Uint8Array(16).fill(0x7f);
const mnRes = consumer.mnemonicFromEntropy(ent16);
assert.equal(mnRes.status, 'ok');
assert.equal(mnRes.mnemonic, WORKED_WORDS);

const seedRes = consumer.brc157SeedFromMnemonic(WORKED_WORDS, '');
assert.equal(seedRes.status, 'ok');
const oracle = oracleRootKeyM0h0h(WORKED_WORDS, '');
assert.equal(oracle.rootPrivHex, WORKED_ROOT_HEX);
assert.equal(Buffer.from(seedRes.seed).toString('hex'), oracle.seedHex);

const master = consumer.hdMaster(seedRes.seed);
assert.equal(master.status, 'ok');
const m0h = consumer.hdDeriveChild(master.xprv, 0x80000000);
assert.equal(m0h.status, 'ok');
const m0h0h = consumer.hdDeriveChild(m0h.key, 0x80000000);
assert.equal(m0h0h.status, 'ok');
assert.equal(xprvPrivHex(m0h0h.key), WORKED_ROOT_HEX);
cases++;

// 2. Multi-profile derivation m/0'/0', m/0'/1', m/0'/2'
const m0h1h = consumer.hdDeriveChild(m0h.key, 0x80000001);
const m0h2h = consumer.hdDeriveChild(m0h.key, 0x80000002);
assert.equal(m0h1h.status, 'ok');
assert.equal(m0h2h.status, 'ok');
const profKeys = new Set([xprvPrivHex(m0h0h.key), xprvPrivHex(m0h1h.key), xprvPrivHex(m0h2h.key)]);
assert.equal(profKeys.size, 3);
cases++;

// 3. Full interchangeable share <-> mnemonic <-> m/0'/0' root loop
const paddedKey = new Uint8Array(32);
paddedKey.set(ent16, 16);
const rngSeed = Uint8Array.from({ length: 64 }, (_, i) => (i * 3 + 1) & 0xff);
const tape = Buffer.concat(Array.from({ length: 5 }, (_, i) => createHash('sha256').update('brc157-' + i).digest()));
const split = consumer.splitRecoveryShares({ key: paddedKey, n: 2, m: 3, seed: rngSeed, tape: new Uint8Array(tape) });
assert.equal(split.status, 'ok');
assert.equal(split.shares.length, 3);
for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
  const pair = [split.shares[a], split.shares[b]];
  const rec = consumer.reconstructRecoveryShares(pair);
  assert.equal(rec.status, 'ok');
  assert.deepEqual(Buffer.from(rec.key), Buffer.from(paddedKey));
  for (const width of [16, null]) {
    const eRec = consumer.recoverEntropy('b5613e96', rec.key, width);
    assert.equal(eRec.status, 'ok');
    assert.deepEqual(Buffer.from(eRec.entropy), Buffer.from(ent16));
    const mRec = consumer.recoverMnemonic('b5613e96', rec.key, width);
    assert.equal(mRec.status, 'ok');
    assert.equal(mRec.mnemonic, WORKED_WORDS);
    const sRec = consumer.seedFromRecoveryShares({ shares: pair, width, passphrase: '' });
    assert.equal(sRec.status, 'ok');
    assert.deepEqual(Buffer.from(sRec.seed), Buffer.from(seedRes.seed));
  }
}
cases++;

// 4. Fallback 3-zero (32B) vs 4-zero (28B) boundary, non-zero trim refusal, wrong tag refusal
const k3z = Buffer.from('0000000169696969696969696969696969696969696969696969696969696969', 'hex');
const k4z = Buffer.from('0000000001696969696969696969696969696969696969696969696969696969', 'hex');
const r3 = consumer.recoverEntropy('b1b06ebd', new Uint8Array(k3z), null);
assert.equal(r3.status, 'ok');
assert.equal(r3.entropy.length, 32);
const r4 = consumer.recoverEntropy('9f7376b1', new Uint8Array(k4z), null);
assert.equal(r4.status, 'ok');
assert.equal(r4.entropy.length, 28);
assert.notEqual(consumer.recoverEntropy('b1b06ebd', new Uint8Array(k3z), 16).status, 'ok');
assert.notEqual(consumer.recoverEntropy('deadbeef', paddedKey, 16).status, 'ok');
cases++;

// 5. Strict validation: zero-entropy and >= n valid BIP-39 sentences MUST reject on BRC-157
const ZERO_MN = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const GE_N_MN = 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote';
assert.equal(consumer.seedFromMnemonic(ZERO_MN, '').status, 'ok', 'generic BIP-39 accepts zero-entropy');
assert.notEqual(consumer.brc157SeedFromMnemonic(ZERO_MN, '').status, 'ok', 'BRC-157 MUST reject zero-entropy');
assert.notEqual(consumer.brc157SeedFromMnemonic(GE_N_MN, '').status, 'ok', 'BRC-157 MUST reject >= n entropy');
cases++;

// 6. Passphrase distinctness + NFKD composed vs decomposed parity on both mnemonic and share paths
const sPassC = consumer.brc157SeedFromMnemonic(WORKED_WORDS, 'caf\u00e9');
const sPassD = consumer.brc157SeedFromMnemonic(WORKED_WORDS, 'cafe\u0301');
const sShPassC = consumer.seedFromRecoveryShares({ shares: [split.shares[0], split.shares[1]], width: 16, passphrase: 'caf\u00e9' });
const sShPassD = consumer.seedFromRecoveryShares({ shares: [split.shares[0], split.shares[1]], width: 16, passphrase: 'cafe\u0301' });
assert.equal(sPassC.status, 'ok');
assert.equal(sPassD.status, 'ok');
assert.equal(sShPassC.status, 'ok');
assert.equal(sShPassD.status, 'ok');
assert.deepEqual(Buffer.from(sPassC.seed), Buffer.from(sPassD.seed));
assert.deepEqual(Buffer.from(sShPassC.seed), Buffer.from(sPassC.seed));
assert.deepEqual(Buffer.from(sShPassD.seed), Buffer.from(sPassC.seed));
assert.notDeepEqual(Buffer.from(sPassC.seed), Buffer.from(seedRes.seed));
cases++;

console.log(`JS_BRC157_OK cases=${cases}`);
