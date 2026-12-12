import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const consumer = await import(pathToFileURL(join(process.argv[2], 'consumer.mjs')));
const wallet = await import(pathToFileURL(join(process.argv[2], 'wallet.mjs')));
const v = Object.fromEntries(Object.entries(JSON.parse(readFileSync(0, 'utf8')))
  .map(([k, hex]) => [k, Uint8Array.from(Buffer.from(hex, 'hex'))]));
const text = b => new TextDecoder().decode(b);
const inspect = consumer.inspectRawTx;
assert.deepEqual(inspect(v.raw), {status:'ok', txid:v.txid, amountLE:v.first});
assert.equal(inspect(v.wide).status, 'ok'); // Lossless wire values, not Bitcoin validity.
assert.equal(inspect(v.nonminimal).status, 'non-minimal');
assert.equal(inspect(v.raw.slice(0, -1)).status, 'truncated');
assert.equal(inspect(Uint8Array.of(...v.raw, 0)).status, 'trailing');
assert.equal(inspect(new Uint8Array(65537)).status, 'resource-limit');
assert.equal(inspect(v.frame).status, 'too-long'); // Observation at this revision only.
assert.deepEqual(consumer.txInputOutpoints(v.raw).outpoints, [{txid:v.point.slice(0,32), vout:0x04030201}]);
assert.deepEqual(consumer.asmDecode(text(v.assembly)).script, v.script);
assert.equal(consumer.asmEncode(v.script).asm, text(v.assembly));
assert.notEqual(consumer.asmEncode(Uint8Array.of(76,2,1)).status, 'ok');
console.log('JS short ASM:', consumer.asmDecode(text(v.sasm)).status);
const nonminimal = Uint8Array.of(76, 2, 17, 34);
const rendered = consumer.asmEncode(nonminimal);
assert.equal(rendered.status, 'ok');
assert.deepEqual(consumer.asmDecode(rendered.asm).script, Uint8Array.of(2, 17, 34));
assert.equal(consumer.asmDecode('abc').status, 'invalid-format');
assert.deepEqual(consumer.p2pkhLockScript(v.pkh).script, v.lock);
assert.deepEqual(consumer.p2pkhUnlockScript(v.sig, 65, v.pub).script, v.unlock);
const digest = amount => consumer.sighashDigest(v.draft,
  {inputIndex:0, sourceSatoshis:amount, subscript:v.lock, sighashScope:65}).digest;
assert.deepEqual(digest(100000n), v.sighash);
const verify = (hash, signature, key) => consumer.ecdsaVerify(hash, signature, key).valid === true;
assert(verify(v.sighash, v.sig, v.pub));
assert(!verify(digest(100001n), v.sig, v.pub));
assert(!verify(v.sighash, v.sig, v.wrong_pub));
const tampered = v.sig.slice();
tampered[tampered.length-1] ^= 1;
assert(!verify(v.sighash, tampered, v.pub));
for (const securityLevel of [0,1,2]) {
  const derive = (protocolName, wantPrivate) => wallet.brc43Derive({securityLevel, protocolName,
    keyId:'1', counterparty:'self', forSelf:true, wantPrivate, privateKey:new Uint8Array(32).fill(7)});
  for (const privateMode of [false,true]) {
    assert.equal(derive('  AdMiNtest ', privateMode).status, 'invalid-format');
  }
  assert.equal(derive('  3241645161D8 ',true).status, 'permission-denied');
  assert.equal(derive('  3241645161D8 ',false).status, 'ok');
  assert.equal(derive('3241645161d8x',true).status, 'ok');
}
console.log('JS foundations OK');

if (process.argv[3]) {
  const address = await import(pathToFileURL(join(process.argv[3], 'src/runtime/address.mjs')));
  for (const [network, value] of [['mainnet', '1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU'],
    ['testnet', 'mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis']]) {
    const decoded = address.p2pkhAddressToLockingScript(value, { network });
    assert.equal(address.lockingScriptToP2pkhAddress(decoded.lockingScript, network), value);
    assert.throws(() => address.p2pkhAddressToLockingScript(value.slice(0,-1) + '2'));
    assert.throws(() => address.p2pkhAddressToLockingScript(value, {network: network === 'mainnet' ? 'testnet' : 'mainnet'}));
  }
  console.log('Wallet BRC-16 addresses OK');
}
