import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const { consumer, wallet } = await import(pathToFileURL(process.argv[2]).href);
const f = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const bytes = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = (value) => Buffer.from(value).toString('hex');
const proof = ({ height, id, header }) => ({ height: BigInt(height), id: bytes(id), header: bytes(header) });
const headers = f.headers.map(proof);
const draftTx = bytes(f.draft);
const inputs = consumer.txInputOutpoints(draftTx);
assert.equal(inputs.status, 'ok');
assert.equal(inputs.outpoints.map(({ txid, vout }) => {
  const le = Buffer.alloc(4);
  le.writeUInt32LE(vout);
  return hex(txid) + hex(le);
}).join(''), f.orderedOutpoints);
assert.equal(consumer.txInputOutpoints(draftTx.slice(0, -1)).status, 'invalid-format');
const sources = f.sources.map((source) => ({ txid: bytes(source.txid), vout: 0,
  satoshis: BigInt(source.amount), lockingScript: bytes(source.script), unlockingSize: 107 }));
const build = { version: 2, satPerKb: 100, dustFloor: 1n, secret: bytes('01' + '00'.repeat(31)),
  recipients: [{ satoshis: 10800n, lockingScript: bytes(f.lockingScript) }], sources };
const built = consumer.buildTx(build);
assert.equal(built.status, 'ok');
assert.equal(built.inputTotal, 10900n);
assert.equal(built.outputTotal, 10800n);
assert.equal(built.fee, 100n);
assert.equal(consumer.txInputOutpoints(built.rawTx).outpoints.length, 2);
console.log('selection', hex(built.rawTx));
assert.equal(consumer.buildTx({ ...build, sources: sources.slice(0, 1) }).status, 'insufficient-funds');
const merged = consumer.mergeBeef(bytes(f.oldBeef), bytes(f.recentBeef));
assert.equal(merged.status, 'ok');
const spv = { mode: 'beef', canonicalHeaders: headers };
const request = { state: bytes(f.state), reference: 'm4', draftTx, inputBeef: merged.beef, spv };
const created = wallet.createAction(request);
assert.equal(created.status, 'ok');
assert.equal(created.nextState.outputs.filter((row) => row.status === 'reserved').length, 2);
console.log('create', hex(created.nextStateBytes));

const spends = f.unlockingScripts.map((script, inputIndex) => ({ inputIndex, unlockingScript: bytes(script) }));
const signed = wallet.signAction({ state: created.nextStateBytes, reference: 'm4', spends, spv });
assert.equal(signed.status, 'ok');
assert.equal(hex(signed.txid), f.signedId);
assert.equal(hex(signed.signedTx), f.signed);
assert.equal(signed.nextState.outputs.filter((row) => row.status === 'spent').length, 2);
console.log('signed', hex(signed.signedTx));

function balance(state, label) {
  const [confirmed, pending] = f.balances[label].map(BigInt);
  assert.deepEqual(wallet.balanceBreakdown(state), { status: 'ok', confirmed, pending });
}
const externalHeader = proof(f.externalHeader);
const externalReplacement = proof(f.externalReplacement);
const observe = (state, key, canonicalHeaders) => wallet.observeMined({
  state, atomicBeef: bytes(f[key]), spv: { mode: 'atomic', canonicalHeaders },
});
const reconcile = (state, tipHeight, canonicalHeaders) => wallet.reconcileChain({
  state, tipHeight, canonicalHeaders,
});
balance(bytes(f.state), 'legacy');
const confirmed = observe(bytes(f.state), 'recentAtomic', headers.slice(1));
assert.equal(confirmed.status, 'ok');
assert.equal(confirmed.nextState.version, 2);
assert.equal(confirmed.nextState.outputs[1].confirmation.height, headers[1].height);
balance(confirmed.nextStateBytes, 'fundingMined');
console.log('funding-mined', hex(confirmed.nextStateBytes));
assert.equal(observe(confirmed.nextStateBytes, 'externalAtomic', [externalReplacement]).status, 'invalid-receipt');
assert.equal(observe(confirmed.nextStateBytes, 'pendingAtomic', headers.slice(0, 1)).status, 'missing-spend-evidence');
const observed = observe(confirmed.nextStateBytes, 'externalAtomic', [externalHeader]);
assert.equal(observed.status, 'ok');
assert.equal(hex(observed.nextState.outputs[0].chainSpend.txid), f.externalId);
assert.equal(observed.nextState.outputs[1].chainSpend, undefined);
const reopened = wallet.encodeWalletState(wallet.decodeWalletState(observed.nextStateBytes));
assert.equal(hex(reopened), hex(observed.nextStateBytes));
balance(reopened, 'externalMined');
console.log('external-mined', hex(reopened));

assert.equal(reconcile(reopened, externalHeader.height, headers.slice(1)).status, 'missing-dependency');
const stillMined = reconcile(reopened, externalHeader.height, [headers[1], externalHeader]);
assert.equal(stillMined.status, 'ok');
assert.equal(hex(stillMined.nextStateBytes), hex(reopened));
const detached = reconcile(reopened, externalReplacement.height, [headers[1], externalReplacement]);
assert.equal(detached.status, 'ok');
assert.equal(hex(detached.nextStateBytes), hex(confirmed.nextStateBytes));
balance(detached.nextStateBytes, 'fundingMined');
console.log('spend-detached', hex(detached.nextStateBytes));
const short = reconcile(reopened, headers[0].height, []);
assert.equal(short.status, 'ok');
assert.equal(hex(short.nextStateBytes), f.state);
balance(short.nextStateBytes, 'bothDetached');
console.log('both-detached', hex(short.nextStateBytes));

const reservedConflict = observe(created.nextStateBytes, 'externalAtomic', [externalHeader]);
assert.equal(reservedConflict.status, 'ok');
assert.equal(wallet.signAction({ state: reservedConflict.nextStateBytes, reference: 'm4', spends, spv }).status,
  'outpoint-not-spendable');
const restoredReservation = reconcile(reservedConflict.nextStateBytes, externalReplacement.height, [externalReplacement]);
assert.equal(restoredReservation.status, 'ok');
assert.equal(hex(restoredReservation.nextStateBytes), hex(created.nextStateBytes));

const signedConflict = observe(signed.nextStateBytes, 'externalAtomic', [externalHeader]);
assert.equal(signedConflict.status, 'ok');
const restoredSigned = reconcile(signedConflict.nextStateBytes, externalReplacement.height, [externalReplacement]);
assert.equal(restoredSigned.status, 'ok');
assert.equal(hex(restoredSigned.nextStateBytes), hex(signed.nextStateBytes));
balance(restoredSigned.nextStateBytes, 'localSigned');
console.log('local-locks retained');

for (const canonicalHeaders of [headers.slice(1), [headers[0], proof(f.replacement)]]) {
  assert.equal(wallet.createAction({ ...request, spv: { ...spv, canonicalHeaders } }).status, 'invalid-receipt');
}
assert.equal(wallet.createAction({ ...request, inputBeef: bytes(f.oldBeef) }).status, 'invalid-receipt');
assert.equal(wallet.createAction({ ...request, reserved: inputs.outpoints.slice(0, 1) }).status, 'bad-argument');
console.log('missing-replaced-and-overridden-evidence rejected');

const received = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef: bytes(f.pendingAtomic), walletPriv: bytes('00'.repeat(31) + '01'),
  outputs: [{ outputIndex: 0, protocol: 'basket-insertion', basket: 'fixture' }],
  spv: { mode: 'atomic', canonicalHeaders: headers.slice(0, 1) },
});
assert.equal(received.status, 'ok');
assert.equal(hex(received.txid), f.pendingId);
console.log('internalize', hex(received.nextStateBytes));

for (const [mode, vector] of Object.entries(f.distribution)) {
  const result = consumer.buildDistribution({
    mode, version: 2, dustFloor: 1n, satPerKb: vector.rate, outputScripts: vector.scripts.map(bytes),
    sources: mode === 'split' ? [{ ...sources[0], satoshis: BigInt(f.wideAmount) }] : sources,
  });
  assert.equal(result.status, 'ok');
  assert.equal(hex(result.rawTx), vector.raw);
  assert.equal(result.fee, BigInt(vector.fee));
  assert.equal(result.change, 0n);
  assert.equal(result.inputTotal, BigInt(vector.inputTotal));
  assert.equal(result.outputTotal, BigInt(vector.outputTotal));
  assert.equal(result.signedSize, vector.signedSize);
  console.log(mode, hex(result.rawTx));
}

const distribution = { version: 2, dustFloor: 1n, satPerKb: 1001, outputScripts: [bytes(f.lockingScript)] };
assert.equal(consumer.buildDistribution({ ...distribution, mode: 'sweep', sources: [sources[0], sources[0]] }).status, 'bad-argument');
assert.equal(consumer.buildDistribution({ ...distribution, mode: 'consolidate', sources: [sources[0]] }).status, 'bad-argument');
assert.equal(consumer.buildDistribution({ ...distribution, mode: 'split', sources: [sources[0]], dustFloor: 2000n,
  outputScripts: f.distribution.split.scripts.map(bytes) }).status, 'insufficient-funds');
console.log('distribution-invalid-cases rejected');
