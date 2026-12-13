// Live wallet regression for bsv-av1e.16: two concurrent pending drafts from different origins
// through bendbsv-wallet's extension/brc100.mjs dispatcher, verifying a later snapshot cannot
// substitute another caller's reference, and confirming cross-origin signAction/abortAction refusal.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const walletDir = resolve(process.argv[2] ?? '../bendbsv-wallet');
const load = (file) => import(pathToFileURL(join(walletDir, file)));
const { consumer, wallet } = await load('node_modules/@bendbsv/core/index.mjs');
const { MemoryChainProvider, createNodeDesktopWallet, deterministicEntropy, buildMinedAtomicBeef } = await load('index.mjs');
const { handleBrc100 } = await load('extension/brc100.mjs');
const { createPaymentRequests } = await load('extension/payments.mjs');

const bytes = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = (data) => Buffer.from(data).toString('hex');
const sha = (data) => createHash('sha256').update(data).digest();
const hash = (data) => sha(sha(data));

const originA = 'https://origin-a.example';
const originB = 'https://origin-b.example';
const deniedOrigin = 'https://unapproved.example';

const identityPriv = bytes('00'.repeat(31) + '0b');
const fundingPriv = bytes('00'.repeat(31) + '07');
const onePriv = bytes('00'.repeat(31) + '01');
const identityPub = consumer.publicKeyFromPrivate(identityPriv).publicKey;
const recv0Pub = consumer.brc42DerivePublic(onePriv, identityPub, '2-3241645161d8-recv 0').publicKey;
const recv0Script = consumer.p2pkhLockScript(consumer.hash160(recv0Pub).digest).script;

function buildFixtures() {
  // Two distinct locking scripts (funding script + BRC-155 recv 0) so BRC-221 puts them in
  // separate script groups and two concurrent pending drafts from different origins can coexist.
  const fundingScript = bytes('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
  const parent1 = bytes(
    '02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101ffffffff01' +
    '881300000000000019' + hex(fundingScript) + '00000000',
  );
  const parent2 = bytes(
    '02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020102ffffffff01' +
    'a00f00000000000019' + hex(recv0Script) + '00000000',
  );
  const id1 = Uint8Array.from(hash(parent1));
  const id2 = Uint8Array.from(hash(parent2));
  const root = hash(Buffer.concat([Buffer.from(id1), Buffer.from(id2)]));
  const proof1 = bytes('fde80301020002' + hex(id1) + '0100' + hex(id2));
  const proof2 = bytes('fde80301020000' + hex(id1) + '0102' + hex(id2));
  const prefix = Buffer.concat([
    Buffer.from('01000000', 'hex'),
    Buffer.alloc(32),
    root,
    Buffer.from('00f15365ffff7f20', 'hex'),
  ]);
  let header = null;
  for (let nonce = 0; nonce < 100000; nonce++) {
    const nbuf = Buffer.alloc(4);
    nbuf.writeUInt32LE(nonce, 0);
    const cand = Buffer.concat([prefix, nbuf]);
    const h = hash(cand);
    if (h[31] < 0x7f) { header = Uint8Array.from(cand); break; }
  }
  assert.ok(header);
  const beef1 = bytes('0200beef01' + hex(proof1) + '010100' + hex(parent1));
  const beef2 = bytes('0200beef01' + hex(proof2) + '010100' + hex(parent2));
  const atomic2 = buildMinedAtomicBeef({ txid: id2, rawTx: parent2, bumpBytes: proof2 });
  return { fundingScript, parent1, parent2, id1, id2, proof1, proof2, header, anchorId: Uint8Array.from(hash(header)), beef1, beef2, atomic2 };
}

const fx = buildFixtures();

function openHost(dataDir) {
  const chain = new MemoryChainProvider({
    baseHeight: 1000n, headers: [fx.header], anchor: { height: 1000n, id: fx.anchorId },
    inputBeefs: new Map([[hex(fx.id1), fx.beef1], [hex(fx.id2), fx.beef2]]),
    parentRawTx: fx.parent1, bumpBytes: fx.proof1,
  });
  const { runtime } = createNodeDesktopWallet({
    dataDir, walletFile: 'dual-origin.json',
    identityPriv, fundingPriv,
    chain, allowedOrigins: [originA, originB],
    entropy: deterministicEntropy('de'.repeat(16)),
    initialState: {
      ...wallet.emptyWalletState(),
      outputs: [
        { txid: fx.id1, vout: 0, satoshis: 5000n, lockingScript: fx.fundingScript, basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null },
      ],
    },
  });
  const getAuthorizedWallet = () => runtime;
  const ui = createPaymentRequests({ getAuthorizedWallet, onQueued() {} });
  const call = async (method, args, site) => {
    const controller = new AbortController();
    const withSignal = (fn) => (...params) => fn(...params, controller.signal);
    const tick = setInterval(() => {
      for (const review of ui.list()) {
        void ui.decide(review.reference, [originA, originB].includes(review.origin));
      }
    }, 10);
    try {
      return await handleBrc100({ method, args: structuredClone(args) }, site, {
        version: 'review-16', getAuthorizedWallet,
        createPayment: withSignal(ui.create),
        signPayment: withSignal(ui.sign),
        abortPayment: ui.abort,
      });
    } finally {
      clearInterval(tick);
      controller.abort();
    }
  };
  call.runtime = runtime;
  return call;
}

const dir = mkdtempSync(join(tmpdir(), 'bend-av1e16-dual-origin-'));
try {
  // Seed the second UTXO via BRC-155 receive address 0 so both UTXOs have distinct locking scripts
  const boot = openHost(dir);
  await boot.runtime.createReceiveAddress({ origin: originA });
  await boot.runtime.internalizeDeposit({
    origin: originA,
    atomicBeef: fx.atomic2,
    outputIndex: 0,
    role: 'receive',
    index: 0,
    derivationPrefix: 'recv',
    derivationSuffix: '0',
    spvOptions: {
      mode: 'atomic', baseHeight: 1000n, anchor: { height: 1000n, id: fx.anchorId },
      headers: [fx.header], flags: 25, scriptWork: 4096, minimumFee: 0n, finality: null,
    },
  });
  const payA = {
    description: 'Origin A payment', version: 2,
    options: { signAndProcess: false, randomizeOutputs: false },
    outputs: [{ satoshis: 1111, lockingScript: '76a914' + 'aa'.repeat(20) + '88ac', outputDescription: 'Item A' }],
  };
  const payB = {
    description: 'Origin B payment', version: 2,
    options: { signAndProcess: false, randomizeOutputs: false },
    outputs: [{ satoshis: 2222, lockingScript: '76a914' + 'bb'.repeat(20) + '88ac', outputDescription: 'Item B' }],
  };

  // Denied origin cannot create a draft
  await assert.rejects(openHost(dir)('createAction', payA, deniedOrigin));

  // Create two concurrent pending drafts from different origins across fresh host instances (reloaded from disk)
  const draftA = (await openHost(dir)('createAction', payA, originA)).signableTransaction;
  const draftB = (await openHost(dir)('createAction', payB, originB)).signableTransaction;
  assert.notEqual(draftA.reference, draftB.reference);

  // Cross-origin substitution must fail for BOTH signAction and abortAction
  await assert.rejects(openHost(dir)('signAction', { reference: draftB.reference, spends: {} }, originA));
  await assert.rejects(openHost(dir)('abortAction', { reference: draftB.reference }, originA), { code: 8 });
  await assert.rejects(openHost(dir)('signAction', { reference: draftA.reference, spends: {} }, originB));
  await assert.rejects(openHost(dir)('abortAction', { reference: draftA.reference }, originB), { code: 8 });
  // Even local defaultOrigin must not silently sign a dApp's draft
  await assert.rejects(
    openHost(dir).runtime.signPreparedSend({ reference: draftA.reference, origin: 'wallet://desktop', reviewPayment: () => true }),
    { status: 'unknown-reference' },
  );

  // After those refusals, origin A cleanly signs draftA and origin B cleanly aborts draftB
  const signedA = await openHost(dir)('signAction', { reference: draftA.reference, spends: {} }, originA);
  assert.equal(typeof signedA.txid, 'string');
  assert.equal(signedA.txid.length, 64);
  const abortedB = await openHost(dir)('abortAction', { reference: draftB.reference }, originB);
  assert.deepEqual(abortedB, { aborted: true });
  // Replay of signed draftA or aborted draftB rejected
  await assert.rejects(openHost(dir)('signAction', { reference: draftA.reference, spends: {} }, originA), { code: 1 });
  await assert.rejects(openHost(dir)('signAction', { reference: draftB.reference, spends: {} }, originB), { code: 1 });

  console.log(`PASS dual-origin concurrent pending drafts (originA signed ${signedA.txid.slice(0, 16)}, originB aborted cleanly, cross-origin denied)`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
