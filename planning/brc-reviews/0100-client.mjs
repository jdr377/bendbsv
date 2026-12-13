// Offline BRC-100 review. Run with Node 22+ and the sibling wallet's installed core.
// node planning/brc-reviews/0100-client.mjs ../bendbsv-wallet
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const walletDir = resolve(process.argv[2] ?? '../bendbsv-wallet');
const load = file => import(pathToFileURL(join(walletDir, file)));
const { wallet } = await load('node_modules/@bendbsv/core/index.mjs');
const { MemoryChainProvider, createNodeDesktopWallet, deterministicEntropy } = await load('index.mjs');
const { handleBrc100 } = await load('extension/brc100.mjs');
const { createPaymentRequests } = await load('extension/payments.mjs');
const bytes = hex => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = data => Buffer.from(data).toString('hex');
const sha = data => createHash('sha256').update(data).digest();
const hash = data => sha(sha(data));
const origin = 'https://client.example';
const stranger = 'https://other.example';

// Host-only setup. Reuse the synthetic 5000 satoshi parent and easy-target
// header from bendbsv-wallet/test/run_all.mjs. No broadcasting or real funds.
function openHost(dataDir) {
  const parent = bytes('02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101' +
    'ffffffff0188130000000000001976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000');
  const id = Uint8Array.from(hash(parent));
  const script = bytes('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
  const proof = bytes('fde80301020002' + hex(id) + '0100249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b12');
  const header = bytes('01000000' + '00'.repeat(32) +
    '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000');
  const beef = bytes('0200beef01' + hex(proof) + '010100' + hex(parent));
  const chain = new MemoryChainProvider({
    baseHeight: 1000n, headers: [header], anchor: { height: 1000n, id: Uint8Array.from(hash(header)) },
    inputBeefs: new Map([[hex(id), beef]]), parentRawTx: parent, bumpBytes: proof,
  });
  const { runtime } = createNodeDesktopWallet({
    dataDir, walletFile: 'offline.json', identityPriv: bytes('00'.repeat(31) + '0b'),
    fundingPriv: bytes('00'.repeat(31) + '07'), chain, allowedOrigins: [origin, stranger],
    entropy: deterministicEntropy('bc'.repeat(16)),
    initialState: { ...wallet.emptyWalletState(), outputs: [{
      txid: id, vout: 0, satoshis: 5000n, lockingScript: script, basket: 'default',
      tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }] },
  });
  const getAuthorizedWallet = () => runtime;
  const ui = createPaymentRequests({ getAuthorizedWallet, onQueued() {} });
  return async (method, args, site = origin) => {
    const controller = new AbortController();
    const withSignal = fn => (...params) => fn(...params, controller.signal);
    // Approve either synthetic origin to isolate origin binding from UI denial.
    // No approval ticket or host values pass back to the client.
    const tick = setInterval(() => {
      for (const review of ui.list()) {
        void ui.decide(review.reference, [origin, stranger].includes(review.origin));
      }
    }, 10);
    try {
      return await handleBrc100({ method, args: structuredClone(args) }, site, {
        version: 'review', getAuthorizedWallet, createPayment: withSignal(ui.create),
        signPayment: withSignal(ui.sign), abortPayment: ui.abort,
      });
    } finally {
      clearInterval(tick);
      controller.abort();
    }
  };
}

function parseEnvelope(tx) {
  assert(Array.isArray(tx) && tx.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255));
  const b = Buffer.from(tx);
  assert.equal(hex(b.subarray(0, 4)), '01010101');
  assert.equal(hex(b.subarray(36, 41)), '0200beef01');
  // One 73-byte BUMP, a count of two, one proved 87-byte parent and
  // one unmined subject. Fixed-layout oracle only for the synthetic fixture.
  const marker = 41 + 73 + 3;
  assert.equal(hex(b.subarray(marker - 3, marker)), '020100');
  const parent = b.subarray(marker, marker + 87);
  assert.equal(hex(hash(parent)), 'e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
  assert.equal(b[marker + 87], 0);
  const raw = b.subarray(marker + 88);
  assert.equal(hex(hash(raw)), hex(b.subarray(4, 36)));
  assert.equal(hex(raw.subarray(5, 37)), hex(hash(parent)));
  assert.equal(raw.readUInt32LE(37), 0);
  return raw;
}

// Independent caller. The client receives a method transport only. The raw
// transaction check targets the fixed one-input, short-script synthetic case.
async function client(connect) {
  const pay = {
    description: 'Public client payment', version: 2, options: { signAndProcess: false, randomizeOutputs: false },
    outputs: [{ satoshis: 1234, lockingScript: '76a914' + 'ab'.repeat(20) + '88ac', outputDescription: 'Fruit order' }],
  };
  let call = connect();
  await assert.rejects(call('createAction', { ...pay, description: 'four' }), { code: 6 });
  const abandoned = (await call('createAction', pay)).signableTransaction;
  assert.deepEqual(await connect()('abortAction', { reference: abandoned.reference }), { aborted: true });
  await assert.rejects(connect()('signAction', { reference: abandoned.reference, spends: {} }), { code: 1, message: 'The prepared payment is unavailable.' });
  const draft = await connect()('createAction', pay);
  assert.deepEqual(Object.keys(draft), ['signableTransaction']);
  const { reference, tx } = draft.signableTransaction;
  assert.ok(reference.length && Buffer.from(reference, 'base64').toString('base64') === reference);
  const unsigned = parseEnvelope(tx);
  assert.equal(unsigned[41], 0);
  const request = { reference, spends: {} };
  call = connect();
  await assert.rejects(call('signAction', request, stranger), { code: 1, message: 'The prepared payment is unavailable.' });
  const signed = await call('signAction', request);
  const raw = parseEnvelope(signed.tx);
  assert.deepEqual(raw.subarray(0, 41), unsigned.subarray(0, 41));
  assert.deepEqual(raw.subarray(42 + raw[41]), unsigned.subarray(42 + unsigned[41]));
  assert.equal(hex(hash(raw).reverse()), signed.txid);
  assert.equal(raw.readUInt32LE(), 2);
  assert.equal(raw[4], 1);
  assert.ok(raw[41] > 0 && raw[41] < 253);
  const count = 46 + raw[41];
  assert.equal(raw[count], 2);
  assert.equal(raw.readBigUInt64LE(count + 1), 1234n);
  assert.equal(raw[count + 9], 25);
  assert.equal(hex(raw.subarray(count + 10, count + 35)), pay.outputs[0].lockingScript);
  await assert.rejects(connect()('signAction', request), { code: 1, message: 'The prepared payment is unavailable.' });
  console.log('PASS BRC-100 extension create, abort, restart, origin denial, public sign, txid, output and replay');
}

const path = mkdtempSync(join(tmpdir(), 'bend-brc100-review-'));
try {
  await client(() => openHost(path));
} finally {
  rmSync(path, { recursive: true, force: true });
}
