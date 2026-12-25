import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('Usage: node client.mjs <js_pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'index.mjs')).href);
const { consumer } = core;

let cases = 0;

// 1. Cross-check published BRC-75 vector against independent node:crypto PBKDF2-HMAC-SHA512 + SHA-256
const phrase = 'dial tunnel valid cry exhaust stand match purse hope since demand palace';
const oracleSeed = crypto.pbkdf2Sync(Buffer.from(phrase.normalize('NFKD')), Buffer.from('mnemonic'), 2048, 64, 'sha512');
const oraclePriv = crypto.createHash('sha256').update(oracleSeed).digest();
assert.equal(oraclePriv.toString('hex'), '1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250');

const gotSeed = consumer.seedFromMnemonic(phrase, '');
assert.equal(gotSeed.status, 'ok');
assert.equal(Buffer.from(gotSeed.seed).toString('hex'), oracleSeed.toString('hex'));

const gotKey = consumer.brc75KeyFromMnemonic(phrase, '');
assert.equal(gotKey.status, 'ok');
assert.equal(Buffer.from(gotKey.privateKey).toString('hex'), oraclePriv.toString('hex'));
const gotPub = consumer.publicKeyFromPrivate(gotKey.privateKey);
assert.equal(Buffer.from(gotPub.publicKey).toString('hex'), '021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db');
cases++;

// 2. C==JS NFKD parity: JS composed '\u00e9' matches NFKD decomposed 'e\u0301' and independent PBKDF2 oracle
const zeroPhrase = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const nfkdExpected = 'f37f8652bf7004d4bd4ba7702e70e647f54965758656423dde58d64fa725c1e8be1b0416864e10f714c0730e46f9676079b4fd4f72fcf0c09a120ae65589c091';
const sComp = consumer.seedFromMnemonic(zeroPhrase, '\u00e9');
const sDecomp = consumer.seedFromMnemonic(zeroPhrase, 'e\u0301');
assert.equal(sComp.status, 'ok');
assert.equal(Buffer.from(sComp.seed).toString('hex'), nfkdExpected);
assert.equal(Buffer.from(sDecomp.seed).toString('hex'), nfkdExpected);
cases++;

// 3. Scheme separation: BRC-75 SHA-256(seed) != BIP32 HMAC-SHA512("Bitcoin seed", seed)
const bip32Master = consumer.hdMaster(gotSeed.seed);
assert.equal(bip32Master.status, 'ok');
const bip32Priv = crypto.createHmac('sha512', Buffer.from('Bitcoin seed')).update(oracleSeed).digest().subarray(0, 32);
assert.notEqual(Buffer.from(gotKey.privateKey).toString('hex'), bip32Priv.toString('hex'));
cases++;

// 4. Stepped entropy widths {16, 20, 24, 28, 32} -> {12, 15, 18, 21, 24} words
for (const [bytes, words] of [[16, 12], [20, 15], [24, 18], [28, 21], [32, 24]]) {
  const m = consumer.mnemonicFromEntropy(Buffer.alloc(bytes, 0x7f));
  assert.equal(m.status, 'ok');
  assert.equal(m.mnemonic.split(' ').length, words);
}
assert.notEqual(consumer.mnemonicFromEntropy(Buffer.alloc(15, 1)).status, 'ok');
assert.notEqual(consumer.mnemonicFromEntropy(Buffer.alloc(17, 1)).status, 'ok');
assert.notEqual(consumer.mnemonicFromEntropy(Buffer.alloc(33, 1)).status, 'ok');
cases++;

// 5. Invalid checksum, unknown word, 13-word mnemonic, invalid UTF-8 passphrase all fail closed
assert.notEqual(consumer.brc75KeyFromMnemonic('abandon '.repeat(12).trim()).status, 'ok');
assert.notEqual(consumer.brc75KeyFromMnemonic('abandon '.repeat(11) + 'notaword').status, 'ok');
assert.notEqual(consumer.brc75KeyFromMnemonic('abandon '.repeat(12) + 'about').status, 'ok');
assert.notEqual(consumer.seedFromMnemonic(zeroPhrase, Uint8Array.of(0x80)).status, 'ok');
cases++;

console.log(`JS_BRC75_OK cases=${cases}`);
