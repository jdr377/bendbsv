import crypto from 'node:crypto';
/**
 * Wave 2 Acceptance Harness: Headless Two-Wallet Send -> Atomic CAS Commit ->
 * Crash/Restart -> Broadcast Retry -> Recipient internalizeAction + listOutputs
 *
 * Exercises both local custody AND an isolated/delegated signer double over
 * zero-dependency @bendbsv/core (`consumer` + `wallet`), plus all required
 * negative controls.
 */

import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const [, , index] = process.argv;
const { consumer, wallet } = await import(pathToFileURL(index));

const toHex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const concat = (...arrs) => {
  const len = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

/* --- Real Mined Funding Anchor & Parent UTXO (from actions100 fixtures) --- */
// Private key k = 7 -> compressed pubkey 025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc
// hash160 = 5dedfbf9ea599dd4e3ca6a80b333c472fd0b3f69
const ALICE_FUNDING_PRIV = new Uint8Array(32); ALICE_FUNDING_PRIV[31] = 7;
const ALICE_ID_PRIV = new Uint8Array(32); ALICE_ID_PRIV[31] = 11;
const BOB_ID_PRIV = new Uint8Array(32); BOB_ID_PRIV[31] = 42;

const PARENT_TXID = fromHex('e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
const PARENT_RAW_TX = fromHex(
  '02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101' +
  'ffffffff0188130000000000001976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000'
);
const PARENT_SCRIPT = fromHex('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
const PARENT_SATOSHIS = 5000n;
const BUMP_BYTES = fromHex(
  'fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100' +
  '249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b12'
);
const ANCHOR_ID = fromHex('3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938');
const BLOCK_HEADER = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000'
);
const INPUT_BEEF = concat(
  fromHex('0200beef01'), BUMP_BYTES, new Uint8Array([0x01, 0x01, 0x00]), PARENT_RAW_TX
);

const SPV_BEEF = {
  mode: 'beef', baseHeight: 1000n, anchor: { height: 1000n, id: ANCHOR_ID },
  headers: [BLOCK_HEADER], flags: 25, scriptWork: 4096, minimumFee: 0n, finality: null,
};
const SPV_ATOMIC = { ...SPV_BEEF, mode: 'atomic' };

/* --- Layer 3 Adapters: Deterministic CAS Store & Mock Network --- */

class CasConflictError extends Error {
  constructor(expected, actual) {
    super(`CAS conflict: expected v${expected}, store at v${actual}`);
    this.code = 'CAS_CONFLICT';
  }
}

class CasWalletStore {
  constructor(initialState) {
    this.version = 0;
    this.stateBytes = wallet.encodeWalletState(initialState);
    this.outbox = []; // { id, kind, txidHex, signedTx, delivered }
    this.nextOutboxId = 1;
  }

  load() {
    return {
      version: this.version,
      stateBytes: this.stateBytes.slice(),
      outbox: this.outbox.map((e) => ({ ...e, signedTx: e.signedTx?.slice() ?? null })),
    };
  }

  commitCas(expectedVersion, nextStateBytes, newOutboxEntries = []) {
    if (expectedVersion !== this.version) {
      throw new CasConflictError(expectedVersion, this.version);
    }
    this.stateBytes = nextStateBytes.slice();
    for (const entry of newOutboxEntries) {
      this.outbox.push({ id: this.nextOutboxId++, delivered: false, ...entry });
    }
    this.version += 1;
    return this.version;
  }

  markDelivered(outboxId) {
    const item = this.outbox.find((e) => e.id === outboxId);
    if (item) item.delivered = true;
  }
}

class MockChainAndNetwork {
  constructor() {
    this.broadcasts = new Map();
    this.failNextBroadcast = false;
    this.broadcastAttempts = 0;
  }

  broadcast(txidHex, signedTx) {
    this.broadcastAttempts += 1;
    if (this.failNextBroadcast) {
      this.failNextBroadcast = false;
      throw new Error('simulated transient network error');
    }
    // Idempotent broadcast
    this.broadcasts.set(txidHex, signedTx.slice());
    return { accepted: true, txidHex };
  }

  packageAtomicBeef(txidBytes, signedTx) {
    // 01010101 || subject_txid || 0200beef || 1 bump || 2 txs: [parent(hasBump=1,idx=0), subject(hasBump=0)]
    return concat(
      fromHex('01010101'),
      txidBytes,
      fromHex('0200beef01'),
      BUMP_BYTES,
      new Uint8Array([0x02, 0x01, 0x00]),
      PARENT_RAW_TX,
      new Uint8Array([0x00]),
      signedTx,
    );
  }
}

/* --- Layer 3 Signer Adapters: Local Custody vs Isolated Delegated Signer --- */

const BUILD_SECRET = Uint8Array.from({ length: 32 }, (_, i) => i + 1);

function sumRawTxOutputs(rawTx) {
  const dv = new DataView(rawTx.buffer, rawTx.byteOffset, rawTx.byteLength);
  let pos = 4; // version
  const readVarInt = () => {
    const b = rawTx[pos++];
    if (b < 0xfd) return b;
    if (b === 0xfd) { const v = dv.getUint16(pos, true); pos += 2; return v; }
    if (b === 0xfe) { const v = dv.getUint32(pos, true); pos += 4; return v; }
    throw new Error('unsupported varint');
  };
  const vinCount = readVarInt();
  for (let i = 0; i < vinCount; ++i) {
    pos += 36; // txid + vout
    const slen = readVarInt();
    pos += slen + 4; // script + sequence
  }
  const voutCount = readVarInt();
  let total = 0n;
  for (let i = 0; i < voutCount; ++i) {
    total += dv.getBigUint64(pos, true);
    pos += 8;
    const slen = readVarInt();
    pos += slen;
  }
  return total;
}

function makeLocalCustodySigner(fundingPriv, identityPriv) {
  const fundingPub = consumer.publicKeyFromPrivate(fundingPriv);
  const identityPub = consumer.publicKeyFromPrivate(identityPriv);
  assert.equal(fundingPub.status, 'ok');
  assert.equal(identityPub.status, 'ok');
  return {
    kind: 'local',
    fundingPub: fundingPub.publicKey,
    identityPub: identityPub.publicKey,
    deriveBrc29Pub(recipientPub, prefix, suffix) {
      const r = wallet.brc43Derive({
        securityLevel: 2, protocolName: '3241645161d8', keyId: `${prefix} ${suffix}`,
        counterparty: recipientPub, forSelf: false, wantPrivate: false, privateKey: identityPriv,
      });
      assert.equal(r.status, 'ok');
      return r.publicKey;
    },
    signInput({ draftTx, inputIndex, sourceSatoshis, sourceLockingScript }) {
      const dig = consumer.sighashDigest(draftTx, {
        inputIndex, sourceSatoshis, subscript: sourceLockingScript,
        sighashScope: consumer.sighashFlags.all | consumer.sighashFlags.forkId,
      });
      assert.equal(dig.status, 'ok');
      const sig = consumer.ecdsaSign(dig.digest, fundingPriv, { lowS: true });
      assert.equal(sig.status, 'ok');
      const ulk = consumer.p2pkhUnlockScript(sig.signature, 0x41, fundingPub.publicKey);
      assert.equal(ulk.status, 'ok');
      return { status: 'ok', unlockingScript: ulk.script };
    },
  };
}

function makeDelegatedSignerDouble(fundingPriv, identityPriv, { maxFeeSatoshis }) {
  // Private keys are strictly closed inside this hardware-signer boundary.
  const privF = fundingPriv.slice();
  const privI = identityPriv.slice();
  const fundingPub = consumer.publicKeyFromPrivate(privF).publicKey;
  const identityPub = consumer.publicKeyFromPrivate(privI).publicKey;

  return {
    kind: 'delegated-isolated',
    fundingPub,
    identityPub,
    exportPrivateKey() {
      throw new Error('private key export forbidden by isolated signer boundary');
    },
    deriveBrc29Pub(recipientPub, prefix, suffix) {
      const r = wallet.brc43Derive({
        securityLevel: 2, protocolName: '3241645161d8', keyId: `${prefix} ${suffix}`,
        counterparty: recipientPub, forSelf: false, wantPrivate: false, privateKey: privI,
      });
      assert.equal(r.status, 'ok');
      return r.publicKey;
    },
    signInput({ draftTx, inputIndex, sourceSatoshis, sourceLockingScript }) {
      // Independent inspection inside isolated signer before touching private key
      const inspected = consumer.inspectRawTx(draftTx);
      if (inspected.status !== 'ok') return { status: 'signer-invalid-tx' };
      const fee = sourceSatoshis - sumRawTxOutputs(draftTx);
      if (fee < 0n || fee > maxFeeSatoshis) {
        return { status: 'signer-fee-policy-exceeded' };
      }
      const dig = consumer.sighashDigest(draftTx, {
        inputIndex, sourceSatoshis, subscript: sourceLockingScript,
        sighashScope: consumer.sighashFlags.all | consumer.sighashFlags.forkId,
      });
      if (dig.status !== 'ok') return { status: dig.status };
      const sig = consumer.ecdsaSign(dig.digest, privF, { lowS: true });
      if (sig.status !== 'ok') return { status: sig.status };
      const ulk = consumer.p2pkhUnlockScript(sig.signature, 0x41, fundingPub);
      if (ulk.status !== 'ok') return { status: ulk.status };
      return { status: 'ok', unlockingScript: ulk.script };
    },
  };
}

/* --- Layer 2 Headless Wallet Runtime (composes BendBSV + CAS Store + Signer) --- */

class HeadlessWalletRuntime {
  constructor({ store, signer, network, receivePriv = null }) {
    this.store = store;
    this.signer = signer;
    this.network = network;
    this.receivePriv = receivePriv;
  }

  prepareAndSignSend({ recipientPub, amountSatoshis, feeSatoshis, prefix, suffix, changeScript }) {
    // 1. Derive recipient BRC-29 P2PKH locking script
    const derivedPub = this.signer.deriveBrc29Pub(recipientPub, prefix, suffix);
    const derivedH160 = consumer.hash160(derivedPub);
    assert.equal(derivedH160.status, 'ok');
    const recipientLock = consumer.p2pkhLockScript(derivedH160.digest);
    assert.equal(recipientLock.status, 'ok');

    // 2. Load scoped working set + pick spendable funding UTXO
    const snap1 = this.store.load();
    const state1 = wallet.decodeWalletState(snap1.stateBytes);
    const spendable = state1.outputs.find((o) => o.status === 'unspent');
    assert.ok(spendable, 'no spendable funding UTXO');

    // 3. Build unsigned draft transaction via Wave 1 consumer.buildTx
    const built = consumer.buildTx({
      version: 2,
      locktime: 0,
      satPerKb: Number(feeSatoshis),
      dustFloor: 546n,
      maxAttempts: 8,
      changeScript,
      secret: BUILD_SECRET,
      sources: [{
        txid: spendable.txid, vout: spendable.vout,
        satoshis: spendable.satoshis, unlockingSize: 107,
        sequence: 0xffffffff, lockingScript: spendable.lockingScript,
        groupKey: new Uint8Array([1]),
      }],
      recipients: [{ satoshis: amountSatoshis, lockingScript: recipientLock.script }],
    });
    assert.equal(built.status, 'ok');

    // 4. Transition 1: wallet.createAction + atomic CAS commit
    const created = wallet.createAction({
      state: snap1.stateBytes,
      reference: crypto.randomBytes(24),
      draftTx: built.rawTx,
      inputBeef: INPUT_BEEF,
      spv: SPV_BEEF,
      sources: [{ txid: spendable.txid, outputs: [{ satoshis: spendable.satoshis, lockingScript: spendable.lockingScript }] }],
      reserved: [{ txid: spendable.txid, vout: spendable.vout }],
      newOutputs: [{ outputIndex: 1, basket: 'change', tags: ['change'], customInstructions: null }],
    });
    assert.equal(created.status, 'ok');
    this.store.commitCas(snap1.version, created.nextStateBytes);

    // The signer receives only the public draft reply and its own source data.
    const reply = wallet.signableTransaction({ state: created.nextStateBytes, inputBeef: INPUT_BEEF, spv: SPV_BEEF });
    assert.equal(reply.status, 'ok');
    const returned = structuredClone(reply.signableTransaction);
    const partial = wallet.atomicSubject(returned.tx);
    assert.equal(partial.status, 'ok');
    const parentPackage = consumer.decodeAtomicBeef(returned.tx);
    assert.equal(parentPackage.status, 'ok');
    const prevouts = consumer.txInputOutpoints(partial.rawTx);
    assert.equal(prevouts.status, 'ok');
    const sources = consumer.beefSourceOutputs(parentPackage.beef, prevouts.outpoints);
    assert.equal(sources.status, 'ok');
    assert.equal(sources.outputs.length, 1);
    const [source] = sources.outputs;
    const sigRes = this.signer.signInput({
      draftTx: partial.rawTx, inputIndex: 0,
      sourceSatoshis: source.satoshis, sourceLockingScript: source.lockingScript,
    });
    assert.equal(sigRes.status, 'ok');

    // 6. Transition 2: wallet.signAction + atomic CAS commit WITH durable outbox entry
    const snap2 = this.store.load();
    const signed = wallet.signAction({
      state: snap2.stateBytes,
      reference: returned.reference,
      spends: [{ inputIndex: 0, unlockingScript: sigRes.unlockingScript }],
      spv: SPV_BEEF,
    });
    assert.equal(signed.status, 'ok');
    const packet = wallet.actionBeef({ rawTx: signed.signedTx, inputBeef: INPUT_BEEF, spv: SPV_BEEF });
    assert.equal(packet.status, 'ok');
    const outboxEntries = signed.events
      .filter((e) => e.kind === 'broadcast')
      .map((e) => ({ kind: 'broadcast', txidHex: toHex(e.txid), txid: e.txid, signedTx: signed.signedTx }));
    assert.equal(outboxEntries.length, 1);
    this.store.commitCas(snap2.version, signed.nextStateBytes, outboxEntries);

    return { txid: signed.txid, fee: signed.fee, signedTx: signed.signedTx, tx: packet.tx };
  }

  drainOutbox() {
    const snap = this.store.load();
    const delivered = [];
    for (const item of snap.outbox) {
      if (item.delivered) continue;
      if (item.kind === 'broadcast') {
        this.network.broadcast(item.txidHex, item.signedTx);
        this.store.markDelivered(item.id);
        delivered.push(item);
      }
    }
    return delivered;
  }

  internalizePayment({ atomicBeef, prefix, suffix, senderIdentityKey, spv = SPV_ATOMIC }) {
    const snap = this.store.load();
    const res = wallet.internalizeAction({
      state: snap.stateBytes,
      atomicBeef,
      walletPriv: this.receivePriv,
      outputs: [{
        outputIndex: 0, protocol: 'wallet-payment',
        derivationPrefix: prefix, derivationSuffix: suffix, senderIdentityKey,
      }],
      spv,
    });
    if (res.status !== 'ok') return res;
    this.store.commitCas(snap.version, res.nextStateBytes);
    return res;
  }

  listOutputs({ permission = 'authorized', basket = null, tags = [] }) {
    const snap = this.store.load();
    const st = wallet.decodeWalletState(snap.stateBytes);
    const rows = st.outputs.map((o, idx) => ({
      txid: o.txid,
      vout: o.vout,
      basket: o.basket ?? new Uint8Array(0),
      tags: o.tags,
      satoshis: o.satoshis,
      spendable: o.status === 'unspent',
      createdAt: BigInt(idx + 1),
    }));
    return wallet.listOutputs({ permission, tagMode: 'any', limit: 100, offset: 0, basket, tags, rows });
  }
}

function makeAliceInitialState() {
  return {
    ...wallet.emptyWalletState(),
    outputs: [{
      txid: PARENT_TXID, vout: 0, satoshis: PARENT_SATOSHIS, lockingScript: PARENT_SCRIPT,
      basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }],
  };
}

function runEndToEndScenario(label, makeAliceSigner) {
  const network = new MockChainAndNetwork();
  const aliceStore = new CasWalletStore(makeAliceInitialState());
  const bobStore = new CasWalletStore(wallet.emptyWalletState());
  const bobPub = consumer.publicKeyFromPrivate(BOB_ID_PRIV).publicKey;
  const aliceChangeLock = consumer.p2pkhLockScript(consumer.hash160(makeAliceSigner().identityPub).digest).script;

  // Step 1: Alice prepares, signs, and atomically commits to CAS store
  let alice = new HeadlessWalletRuntime({ store: aliceStore, signer: makeAliceSigner(), network });
  const sendRes = alice.prepareAndSignSend({
    recipientPub: bobPub,
    amountSatoshis: 3000n,
    feeSatoshis: 1000n, // 1000 sat/KB -> deterministic positive fee (< 2000 sats)
    prefix: 'inv2026',
    suffix: label,
    changeScript: aliceChangeLock,
  });
  assert.ok(sendRes.fee > 0n);

  // Step 2: Simulate process crash BEFORE broadcast drains!
  alice = null;
  assert.equal(network.broadcasts.size, 0);

  // Step 3: Restart runtime solely from durable CasWalletStore + inject transient network failure
  const aliceRestarted = new HeadlessWalletRuntime({ store: aliceStore, signer: makeAliceSigner(), network });
  network.failNextBroadcast = true;
  assert.throws(() => aliceRestarted.drainOutbox(), /simulated transient network error/);
  assert.equal(network.broadcasts.size, 0);

  // Step 4: Retry outbox -> idempotent broadcast succeeds
  const delivered = aliceRestarted.drainOutbox();
  assert.equal(delivered.length, 1);
  assert.equal(network.broadcasts.size, 1);
  // Second drain is a no-op
  assert.equal(aliceRestarted.drainOutbox().length, 0);

  // Step 5: Package Atomic BEEF & deliver to Bob -> Bob internalizes + verifies SPV & BRC-29
  const atomicBeef = sendRes.tx;
  assert.deepEqual(atomicBeef, network.packageAtomicBeef(sendRes.txid, sendRes.signedTx));
  const bob = new HeadlessWalletRuntime({ store: bobStore, signer: null, network, receivePriv: BOB_ID_PRIV });
  const internRes = bob.internalizePayment({
    atomicBeef, prefix: 'inv2026', suffix: label, senderIdentityKey: makeAliceSigner().identityPub,
  });
  assert.equal(internRes.status, 'ok');
  assert.equal(toHex(internRes.txid), toHex(sendRes.txid));

  // Step 6: Verify balances via permission-gated listOutputs
  const bobOuts = bob.listOutputs({ permission: 'authorized', basket: 'default' });
  assert.equal(bobOuts.status, 'ok');
  assert.equal(bobOuts.total, 1);
  assert.equal(bobOuts.satoshis, 3000n);

  const aliceChange = aliceRestarted.listOutputs({ permission: 'authorized', basket: 'change' });
  assert.equal(aliceChange.status, 'ok');
  assert.equal(aliceChange.total, 1);
  assert.equal(aliceChange.satoshis, PARENT_SATOSHIS - 3000n - sendRes.fee);

  return { aliceStore, bobStore, bob, atomicBeef, sendRes, senderIdentityKey: makeAliceSigner().identityPub };
}

/* === Run Scenario A: Local Custody + Crash/Restart + Broadcast Retry === */
const localRun = runEndToEndScenario('local', () => makeLocalCustodySigner(ALICE_FUNDING_PRIV, ALICE_ID_PRIV));

/* === Run Scenario B: Isolated Delegated Signer Double === */
const isolatedSigner = makeDelegatedSignerDouble(ALICE_FUNDING_PRIV, ALICE_ID_PRIV, { maxFeeSatoshis: 1000n });
assert.throws(() => isolatedSigner.exportPrivateKey(), /forbidden by isolated signer boundary/);
// Verify isolated signer refuses a transaction exceeding its fee policy
const badFeeDraft = consumer.buildTx({
  version: 2, locktime: 0, satPerKb: 10000, dustFloor: 546n, maxAttempts: 8,
  changeScript: PARENT_SCRIPT, secret: BUILD_SECRET,
  sources: [{
    txid: PARENT_TXID, vout: 0, satoshis: 5000n, unlockingSize: 107,
    sequence: 0xffffffff, lockingScript: PARENT_SCRIPT, groupKey: new Uint8Array([1]),
  }],
  recipients: [{ satoshis: 1000n, lockingScript: PARENT_SCRIPT }],
});
assert.equal(badFeeDraft.status, 'ok');
assert.equal(isolatedSigner.signInput({
  draftTx: badFeeDraft.rawTx, inputIndex: 0, sourceSatoshis: 5000n, sourceLockingScript: PARENT_SCRIPT,
}).status, 'signer-fee-policy-exceeded');

const delegatedRun = runEndToEndScenario('delegated', () => isolatedSigner);
assert.equal(localRun.bob.listOutputs({ basket: 'default' }).satoshis, 3000n);
assert.equal(delegatedRun.bob.listOutputs({ basket: 'default' }).satoshis, 3000n);

/* === Run Scenario C: Negative Controls === */
// C1. Denied permission
assert.equal(localRun.bob.listOutputs({ permission: 'denied', basket: 'default' }).status, 'permission-denied');

// C2. Concurrent CAS conflict + duplicate outpoint reservation
{
  const store = new CasWalletStore(makeAliceInitialState());
  const snapA = store.load();
  const snapB = store.load(); // concurrent reader at same version
  const built = consumer.buildTx({
    version: 2, locktime: 0, satPerKb: 1000, dustFloor: 546n, maxAttempts: 8,
    changeScript: PARENT_SCRIPT, secret: BUILD_SECRET,
    sources: [{
      txid: PARENT_TXID, vout: 0, satoshis: 5000n, unlockingSize: 107,
      sequence: 0xffffffff, lockingScript: PARENT_SCRIPT, groupKey: new Uint8Array([1]),
    }],
    recipients: [{ satoshis: 3000n, lockingScript: PARENT_SCRIPT }],
  });
  assert.equal(built.status, 'ok');
  const common = {
    draftTx: built.rawTx, inputBeef: INPUT_BEEF, spv: SPV_BEEF,
    sources: [{ txid: PARENT_TXID, outputs: [{ satoshis: 5000n, lockingScript: PARENT_SCRIPT }] }],
    reserved: [{ txid: PARENT_TXID, vout: 0 }],
    newOutputs: [],
  };
  const cA = wallet.createAction({ ...common, state: snapA.stateBytes, reference: 'race-a' });
  const cB = wallet.createAction({ ...common, state: snapB.stateBytes, reference: 'race-b' });
  assert.equal(cA.status, 'ok');
  assert.equal(cB.status, 'ok');
  store.commitCas(snapA.version, cA.nextStateBytes);
  assert.throws(() => store.commitCas(snapB.version, cB.nextStateBytes), CasConflictError);
  // Retrying B against fresh store snapshot hits BendBSV's outpoint-reserved guard!
  const freshSnap = store.load();
  const cBRetry = wallet.createAction({ ...common, state: freshSnap.stateBytes, reference: 'race-b' });
  assert.equal(cBRetry.status, 'outpoint-reserved');
}

// C3. Duplicate delivery to Bob is rejected natively by BendBSV without mutating store or balance
{
  const prevVersion = localRun.bobStore.version;
  const dup = localRun.bob.internalizePayment({
    atomicBeef: localRun.atomicBeef, prefix: 'inv2026', suffix: 'local',
    senderIdentityKey: localRun.senderIdentityKey,
  });
  assert.equal(dup.status, 'bad-argument');
  assert.equal(localRun.bobStore.version, prevVersion);
  assert.equal(localRun.bob.listOutputs({ basket: 'default' }).satoshis, 3000n);
}

// C4. Missing chain trust (untrusted-anchor) does not mutate store
{
  const freshBobStore = new CasWalletStore(wallet.emptyWalletState());
  const freshBob = new HeadlessWalletRuntime({ store: freshBobStore, signer: null, network: null, receivePriv: BOB_ID_PRIV });
  const untrusted = freshBob.internalizePayment({
    atomicBeef: localRun.atomicBeef, prefix: 'inv2026', suffix: 'local',
    senderIdentityKey: localRun.senderIdentityKey,
    spv: { ...SPV_ATOMIC, anchor: null },
  });
  assert.equal(untrusted.status, 'untrusted-anchor');
  assert.equal(freshBobStore.version, 0);
}

// C5. Wrong BRC-29 suffix does not mutate store
{
  const freshBobStore = new CasWalletStore(wallet.emptyWalletState());
  const freshBob = new HeadlessWalletRuntime({ store: freshBobStore, signer: null, network: null, receivePriv: BOB_ID_PRIV });
  const mismatch = freshBob.internalizePayment({
    atomicBeef: localRun.atomicBeef, prefix: 'inv2026', suffix: 'wrong-suffix',
    senderIdentityKey: localRun.senderIdentityKey,
  });
  assert.equal(mismatch.status, 'brc29-mismatch');
  assert.equal(freshBobStore.version, 0);
}

// C6. abortAction releases reservation and blocks signing the aborted ref
{
  const bobSnap = localRun.bobStore.load();
  const bobState = wallet.decodeWalletState(bobSnap.stateBytes);
  const bobUtxo = bobState.outputs[0];
  const draftBob = consumer.buildTx({
    version: 2, locktime: 0, satPerKb: 1000, dustFloor: 546n, maxAttempts: 8,
    changeScript: bobUtxo.lockingScript, secret: BUILD_SECRET,
    sources: [{
      txid: bobUtxo.txid, vout: bobUtxo.vout, satoshis: bobUtxo.satoshis, unlockingSize: 107,
      sequence: 0xffffffff, lockingScript: bobUtxo.lockingScript, groupKey: new Uint8Array([1]),
    }],
    recipients: [{ satoshis: 1500n, lockingScript: PARENT_SCRIPT }],
  });
  assert.equal(draftBob.status, 'ok');
  const bobCreate = wallet.createAction({
    state: bobSnap.stateBytes, reference: 'bob-abort-1', draftTx: draftBob.rawTx,
    spv: SPV_BEEF,
    sources: [{ txid: bobUtxo.txid, outputs: [{ satoshis: bobUtxo.satoshis, lockingScript: bobUtxo.lockingScript }] }],
    reserved: [{ txid: bobUtxo.txid, vout: bobUtxo.vout }],
    newOutputs: [],
  });
  assert.equal(bobCreate.status, 'ok');
  const bobRef = bobCreate.nextState.drafts.at(-1).reference;
  const bobAborted = wallet.abortAction(bobCreate.nextStateBytes, bobRef);
  assert.equal(bobAborted.status, 'ok');
  assert.equal(wallet.signAction({
    state: bobAborted.nextStateBytes, reference: bobRef, spends: [], spv: SPV_BEEF,
  }).status, 'released-reference');
  const bobReCreate = wallet.createAction({
    state: bobAborted.nextStateBytes, reference: 'bob-fresh-2', draftTx: draftBob.rawTx,
    spv: SPV_BEEF,
    sources: [{ txid: bobUtxo.txid, outputs: [{ satoshis: bobUtxo.satoshis, lockingScript: bobUtxo.lockingScript }] }],
    reserved: [{ txid: bobUtxo.txid, vout: bobUtxo.vout }],
    newOutputs: [],
  });
  assert.equal(bobReCreate.status, 'ok');
}

console.log('E2E_OK local=ok delegated=ok crash_retry=ok negative_controls=6/6');
