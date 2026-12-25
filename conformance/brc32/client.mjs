import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('Usage: node client.mjs <js_pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'index.mjs')).href);
const { consumer } = core;

const ALPH = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58checkDecode(str) {
  let n = 0n;
  for (const ch of str) {
    const idx = ALPH.indexOf(ch);
    assert.ok(idx >= 0, 'bad base58 char');
    n = n * 58n + BigInt(idx);
  }
  const bytes = [];
  while (n > 0n) { bytes.push(Number(n & 0xffn)); n >>= 8n; }
  bytes.reverse();
  let lead = 0;
  for (const ch of str) { if (ch === '1') lead++; else break; }
  const full = Buffer.concat([Buffer.alloc(lead), Buffer.from(bytes)]);
  const body = full.subarray(0, full.length - 4);
  const chk = full.subarray(full.length - 4);
  const h = crypto.createHash('sha256').update(crypto.createHash('sha256').update(body).digest()).digest();
  assert.deepEqual(chk, h.subarray(0, 4));
  return body;
}

let cases = 0;

// 1. Cross-check Bend hdMaster against independent node:crypto HMAC-SHA512("Bitcoin seed", seed)
const seed1 = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
const oracleI = crypto.createHmac('sha512', Buffer.from('Bitcoin seed')).update(seed1).digest();
const m = consumer.hdMaster(seed1);
assert.equal(m.status, 'ok');
const mBody = b58checkDecode(m.xprv);
assert.equal(mBody.length, 78);
assert.deepEqual(mBody.subarray(0, 4), Buffer.from([0x04, 0x88, 0xad, 0xe4]));
assert.deepEqual(mBody.subarray(13, 45), oracleI.subarray(32, 64)); // chain code
assert.equal(mBody[45], 0x00);
assert.deepEqual(mBody.subarray(46, 78), oracleI.subarray(0, 32)); // master priv
cases++;

// 2. Determinism: identical seed yields identical master
assert.equal(consumer.hdMaster(seed1).xprv, m.xprv);
cases++;

// 3. Vector 1 full chain m -> m/0' -> m/0'/1 -> m/0'/1/2'/2/1000000000
const m0h = consumer.hdDeriveChild(m.xprv, 0x80000000);
assert.equal(m0h.key, 'xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7');
const m0hPub = consumer.hdNeuter(m0h.key);
assert.equal(m0hPub.xpub, 'xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw');
const c1Priv = consumer.hdDeriveChild(m0h.key, 1);
const c1PubFromPriv = consumer.hdNeuter(c1Priv.key);
const c1PubDirect = consumer.hdDeriveChild(m0hPub.xpub, 1);
assert.equal(c1PubDirect.key, c1PubFromPriv.xpub);
assert.equal(c1PubDirect.key, 'xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ');
cases++;

// 4. Hardened child from xpub MUST fail closed
assert.notEqual(consumer.hdDeriveChild(m0hPub.xpub, 0x80000000).status, 'ok');
assert.notEqual(consumer.hdDeriveChild(m0hPub.xpub, 0xffffffff).status, 'ok');
cases++;

// 5. BIP32 Vector 2 max normal & max hardened indices (m/0/2147483647'/1/2147483646'/2)
const seed2 = Buffer.from('fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542', 'hex');
let cur = consumer.hdMaster(seed2).xprv;
for (const idx of [0, 0xffffffff, 1, 0xfffffffe, 2]) {
  const step = consumer.hdDeriveChild(cur, idx);
  assert.equal(step.status, 'ok');
  cur = step.key;
}
assert.equal(cur, 'xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j');
assert.equal(consumer.hdNeuter(cur).xpub, 'xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt');
cases++;

// 6. Invalid seed lengths (<16 or >64) rejected
assert.notEqual(consumer.hdMaster(Buffer.alloc(15, 1)).status, 'ok');
assert.notEqual(consumer.hdMaster(Buffer.alloc(65, 1)).status, 'ok');
cases++;

// 7. Bad Base58Check xpub rejected
const badXpub = m0hPub.xpub.slice(0, -1) + (m0hPub.xpub.endsWith('w') ? 'x' : 'w');
assert.notEqual(consumer.hdDeriveChild(badXpub, 0).status, 'ok');
cases++;

console.log(`JS_BRC32_OK cases=${cases}`);
