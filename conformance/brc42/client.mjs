// Run beside an unmodified checkout of the wallet kit with a verified local core.
import { runInNewContext } from 'node:vm';
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, verify } from 'node:crypto';
import assert from 'node:assert/strict';
import * as core from '@bendbsv/core/consumer';
import { createLocalKeyProvider, WalletRuntime, MemoryCasStore, MemoryChainProvider } from '@bendbsv/wallet-kit';

const bytes = h => Buffer.from(h, 'hex');
const hex = b => Buffer.from(b).toString('hex');
const sha = b => createHash('sha256').update(b).digest();
const hash256 = b => sha(sha(b));
const pub = b => createPublicKey({
  format: 'der', type: 'spki',
  key: Buffer.concat([bytes('3036301006072a8648ce3d020106052b8104000a032200'), b]),
});
const { cases, signatures, payment } = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const names = { 0: 'ok', 1: 'bad-argument', 24: 'crypto-invalid' };
const roles = [core.brc42DerivePrivate, core.brc42DerivePublic, core.brc42RecipientPublic];
for (const { id, mode, sk, peer, invoice, want, status, master } of cases) {
  const secret = bytes(sk), peerKey = bytes(peer), inv = bytes(invoice);
  const value = mode === 0 ? 'privateKey' : 'publicKey';
  const result = roles[mode](secret, peerKey, inv);
  assert.equal(result.status, names[status], id);
  if (status) assert.deepEqual(Object.keys(result), ['status'], id);
  else {
    assert.equal(hex(result[value]), want, id);
    assert.deepEqual(roles[mode](secret, peerKey, inv.toString('utf8')), result, id);
  }
  if (mode === 2) {
    const message = Buffer.from(id);
    const signed = core.brc42SignDigest(secret, peerKey, inv, sha(message));
    assert.equal(signed.status, names[status], id);
    if (status) assert.deepEqual(Object.keys(signed), ['status'], id);
    else {
      assert.deepEqual(Object.keys(signed).sort(), ['signature', 'status'], id);
      assert.equal(hex(signed.signature), signatures[id], id);
      assert(verify('sha256', message, pub(bytes(want)), signed.signature), id);
      assert(!verify('sha256', message, pub(bytes(master)), signed.signature), id);
      assert(!verify('sha256', Buffer.from(id + '!'), pub(bytes(want)), signed.signature), id);
    }
  }
  console.log('PASS', id);
}
const alice = bytes(payment.a), bob = bytes(payment.b);
const payer = createLocalKeyProvider({ identityPriv: alice });
const payee = createLocalKeyProvider({ identityPriv: bob });
assert.throws(() => createLocalKeyProvider({ identityPriv: bob, fundingPriv: bob }), /distinct funding/);
assert.equal(hex(payee.fundingPub), payment.funding);
assert.equal(core.brc42RecipientPublic(bob, payer.identityPub, '\ud800').status, 'bad-argument');
assert.equal(core.brc42SignDigest(bob, payer.identityPub, 'ok', Buffer.alloc(31)).status, 'bad-argument');
assert.equal(hex(core.brc42DerivePublic(bob, payer.identityPub, 'x'.repeat(64512)).publicKey), payment.limit);
assert.equal(core.brc42DerivePublic(bob, payer.identityPub, Buffer.alloc(64513)).status, 'resource-limit');

const protocol = { securityLevel: 2, protocolName: 'wallet test', keyId: '1' };
const remote = payer.derivePublicKey({ ...protocol, counterparty: payee.identityPub });
const derivation = { ...protocol, counterparty: payer.identityPub };
const local = payee.derivePublicKey({ ...derivation, forSelf: true });
assert.equal(hex(remote), payment.expected);
assert.equal(hex(local), payment.expected);
assert.notEqual(hex(local), hex(payee.identityPub));
assert.equal(payee.exportPrivateKey, undefined);

// Build a synthetic single-input spend. Independently serialize the ForkID
// ALL preimage and verify the actual wallet's unlocking signature in OpenSSL.
const lock = key => Buffer.concat([bytes('76a914'), createHash('ripemd160').update(sha(key)).digest(), bytes('88ac')]);
const version = bytes('02000000'), input = bytes('11'.repeat(32) + '00000000');
const seq = bytes('ffffffff'), output = bytes('84030000000000000151'), time = bytes('00000000');
const draftTx = Buffer.concat([version, bytes('01'), input, bytes('00'), seq, bytes('01'), output, time]);
const source = lock(remote);
const request = { draftTx, inputIndex: 0, sourceSatoshis: 1000n, sourceLockingScript: source, derivation };
const result = payee.signInput(request);
assert.equal(result.status, 'ok');
assert.deepEqual(Object.keys(result).sort(), ['status', 'unlockingScript']);
const script = Buffer.from(result.unlockingScript);
assert.equal(script.length, script[0] + 35);
assert.equal(script[script[0]], 0x41);
assert.equal(script[script[0] + 1], 33);
assert.equal(hex(script.subarray(-33)), payment.expected);
const preimage = Buffer.concat([version, hash256(input), hash256(seq), input, bytes('19'), source,
  bytes('e803000000000000'), seq, hash256(output), time, bytes('41000000')]);
const sig = script.subarray(1, script[0]);
assert(verify('sha256', sha(preimage), pub(remote), sig));
assert(!verify('sha256', sha(preimage), pub(payee.identityPub), sig));
for (const secret of [bob, bytes(payment.child)]) assert(!script.includes(secret));
for (const change of [{ sourceLockingScript: lock(payee.identityPub) },
                      { derivation: { ...derivation, keyId: '2' } }]) {
  assert.deepEqual(payee.signInput({ ...request, ...change }), { status: 'signer-key-mismatch' });
}
// Issue two public-counterparty receive keys, reopening the same store.
const store = new MemoryCasStore();
const open = () => new WalletRuntime({ store, chain: new MemoryChainProvider(),
  keys: createLocalKeyProvider({ identityPriv: bob }), approval: { authorize: async () => 'authorized' } });
for (const [index, expected] of payment.receive.entries()) {
  const address = await open().createReceiveAddress();
  assert.equal(address.index, index);
  assert.equal(address.keyId, 'recv ' + index);
  assert.equal(hex(address.pubKey), expected);
  assert.equal(hex(address.lockingScript), hex(lock(bytes(expected))));
  const records = await open().listReceiveAddresses();
  assert.equal(records.length, index + 1);
  assert.equal(records[index].lockingScriptHex, hex(lock(bytes(expected))));
  assert.equal(records[index].address, address.address);
}
// Run the sibling's actual receive handler with a minimal DOM and message
// adapter. This checks ordering and disclosure text, not browser rendering.
async function checkDisclosure({ keyId, address }, source) {
  const html = readFileSync('extension/wallet.html', 'utf8');
  const risk = html.match(/<p id="receive-risk" hidden>(.*?)<\/p>/s)?.[1];
  assert.match(risk, /<code id="child-key"><\/code>/);
  assert.match(risk, /private key can recover your wallet identity private key/);
  assert.match(html, /<output id="address" hidden>/);
  const elements = new Map();
  const el = id => {
    if (!elements.has(id)) elements.set(id, { hidden: true, textContent: '', replaceChildren() {} });
    return elements.get(id);
  };
  let visible = false;
  Object.defineProperty(el('address'), 'hidden', {
    get: () => !visible,
    set: hidden => {
      if (!hidden) {
        assert.equal(el('receive-risk').hidden, false, 'disclosure-before-address');
        assert.equal(el('child-key').textContent, keyId, 'disclosure-child');
        assert.equal(el('address').textContent, address);
      }
      visible = !hidden;
    },
  });
  const replies = {
    status: { unlocked: true, initialized: true, requests: [], height: 0, origins: [] },
    pendingPayments: { reviews: [], prepared: [] },
    showReceiveAddress: { address, keyId },
  };
  runInNewContext(source, {
    document: { getElementById: el }, setInterval() {},
    chrome: { runtime: { sendMessage: async ({ method }) => ({ ok: true, value: replies[method] }) } },
  });
  await el('receive').onclick();
  assert.equal(el('message').textContent, '');
  assert(visible);
}
const handler = readFileSync('extension/wallet.js', 'utf8');
const [entry] = await open().listReceiveAddresses();
await checkDisclosure(entry, handler);
await assert.rejects(checkDisclosure(entry, handler.replace("element('receive-risk').hidden = false;", '')),
  /disclosure-before-address/);
console.log('WALLET_BKDS_OK child=' + payment.expected + ' forkid=verified master=refused invoice-change=refused');
