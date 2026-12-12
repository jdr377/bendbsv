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
const ordered = [sources[1], sources[0]];
const sourceProof = consumer.beefSourceOutputs(bytes(f.recentBeef), [ordered[0]]);
assert.deepEqual(sourceProof, { status: 'ok', outputs: [{ satoshis: 6000n, lockingScript: ordered[0].lockingScript }] });
assert.equal(consumer.beefSourceOutputs(bytes(f.recentBeef), [ordered[1]]).status, 'missing-dependency');
const sourceRow = Buffer.alloc(12);
sourceRow.writeBigUInt64LE(6000n);
sourceRow.writeUInt32LE(ordered[0].lockingScript.length, 8);
console.log('required-source', hex(Buffer.concat([sourceRow, ordered[0].lockingScript])));
const required = { ...build, requiredInputCount: 1, sources: ordered, changeScript: bytes(f.lockingScript), maxAttempts: 8 };
const requiredOnly = consumer.buildTxWithRequired({ ...required, recipients: [{ satoshis: 1000n, lockingScript: bytes(f.lockingScript) }] });
assert.equal(requiredOnly.status, 'ok');
assert.equal(requiredOnly.inputTotal, 6000n);
assert.ok(requiredOnly.change > 0n);
console.log('required-only', hex(requiredOnly.rawTx));
const requiredMixed = consumer.buildTxWithRequired(required);
assert.equal(requiredMixed.status, 'ok');
assert.equal(requiredMixed.inputTotal, 10900n);
assert.equal(requiredMixed.fee, 38n);
assert.equal(requiredMixed.change, 62n);
assert.deepEqual(consumer.txInputOutpoints(requiredMixed.rawTx).outpoints, ordered.map(({ txid, vout }) => ({ txid, vout })));
console.log('required-plus-wallet', hex(requiredMixed.rawTx));
const bothRequired = consumer.buildTxWithRequired({ ...required, requiredInputCount: 2 });
assert.deepEqual(bothRequired, requiredMixed);
console.log('both-required', hex(bothRequired.rawTx));
assert.equal(consumer.buildTxWithRequired({ ...required, sources: ordered.slice(0, 1) }).status, 'insufficient-funds');
assert.equal(consumer.buildTxWithRequired({ ...required, requiredInputCount: 3 }).status, 'bad-argument');
assert.equal(consumer.buildTxWithRequired({ ...required, sources: [ordered[0], ordered[0]] }).status, 'bad-argument');
assert.equal(consumer.buildTx({ ...build, sources: sources.slice(0, 1) }).status, 'insufficient-funds');
const merged = consumer.mergeBeef(bytes(f.oldBeef), bytes(f.recentBeef));
assert.equal(merged.status, 'ok');
const spv = { mode: 'beef', canonicalHeaders: headers };
const request = { state: bytes(f.state), reference: 'm4', draftTx, inputBeef: merged.beef, spv };
const created = wallet.createAction(request);
assert.equal(created.status, 'ok');
assert.equal(created.nextState.outputs.filter((row) => row.status === 'reserved').length, 2);
console.log('create', hex(created.nextStateBytes));

const action = f.generalizedAction;
const generalized = consumer.buildTxWithRequired({
  ...required, requiredInputCount: 2, changeScript: null,
  recipients: action.recipients.map(({ satoshis, script }) => ({ satoshis: BigInt(satoshis), lockingScript: bytes(script) })),
});
assert.equal(generalized.status, 'ok');
assert.equal(hex(generalized.rawTx), action.draft);
console.log('generalized-output-plan', hex(generalized.rawTx));
const initialSpend = { inputIndex: 0, unlockingScript: bytes(action.initialSpends[0]) };
const actionRequest = { ...request, draftTx: generalized.rawTx, initialSpends: [initialSpend] };
const actionDraft = wallet.createAction(actionRequest);
assert.equal(actionDraft.status, 'ok');
const signAction = (state) => wallet.signAction({
  state, reference: request.reference, spv,
  spends: [{ inputIndex: 1, unlockingScript: bytes(action.initialSpends[1]) }],
});
const actionSigned = signAction(actionDraft.nextStateBytes);
assert.equal(actionSigned.status, 'ok');
assert.equal(hex(actionSigned.signedTx), action.signed);
console.log('presigned-signed', hex(actionSigned.signedTx));
const changedAction = wallet.createAction({ ...actionRequest, draftTx: bytes(action.changedDraft) });
assert.equal(changedAction.status, 'ok');
assert.equal(signAction(changedAction.nextStateBytes).status, 'script-invalid');
assert.equal(wallet.createAction({ ...actionRequest, initialSpends: [initialSpend, initialSpend] }).status, 'invalid-format');
console.log('presigned-tamper-and-duplicate rejected');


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

const importVector = f.mixedImport;
const importSpec = [
  { protocol: 'wallet-payment', outputIndex: 0, derivationPrefix: importVector.prefix,
    derivationSuffix: importVector.suffix, senderIdentityKey: bytes(importVector.sender) },
  { protocol: 'basket-insertion', outputIndex: 1, basket: importVector.basket,
    customInstructions: importVector.instructions, tags: [importVector.tag] },
];
const importOptions = {
  state: wallet.emptyWalletState(), atomicBeef: bytes(importVector.atomic), walletPriv: bytes('00'.repeat(31) + '01'),
  outputs: importSpec, spv: { mode: 'atomic', canonicalHeaders: [proof(importVector.header)] },
};
assert.equal(hex(wallet.encodeInternalizeSpecs(importSpec)), importVector.specs);
const mixedImported = wallet.internalizeAction(importOptions);
assert.equal(mixedImported.status, 'ok');
assert.equal(hex(mixedImported.txid), importVector.txid);
assert.equal(mixedImported.nextState.outputs.length, 2);
console.log('mixed-import', hex(mixedImported.nextStateBytes));
const wrong = [{ ...importSpec[0], derivationSuffix: 'YmFkCg==' }, importSpec[1]];
assert.equal(hex(wallet.encodeInternalizeSpecs(wrong)), importVector.wrongSpecs);
assert.equal(wallet.internalizeAction({ ...importOptions, outputs: wrong }).status, 'brc29-mismatch');
assert.equal(wallet.internalizeAction({ ...importOptions, state: mixedImported.nextStateBytes }).status, 'bad-argument');
assert.equal(wallet.internalizeAction({ ...importOptions, spv: { mode: 'atomic', canonicalHeaders: headers } }).status, 'invalid-receipt');
console.log('mixed-import-remittance-replay-and-header rejected');

const desktop = f.desktopFlow;
const desktopBuild = consumer.buildTx({
  ...build, sources: [{ txid: bytes(importVector.txid), vout: 0, satoshis: 2500n,
    lockingScript: bytes(desktop.sourceScript), unlockingSize: 107 }],
  changeScript: bytes(desktop.changeScript),
  recipients: desktop.recipients.map(({ satoshis, script }) => ({ satoshis: BigInt(satoshis), lockingScript: bytes(script) })),
});
assert.equal(desktopBuild.status, 'ok');
assert.equal(desktopBuild.fee, BigInt(desktop.fee));
assert.equal(desktopBuild.change, BigInt(desktop.change));
assert.equal(hex(desktopBuild.rawTx), desktop.draft);
const desktopBeef = consumer.decodeAtomicBeef(bytes(importVector.atomic));
assert.equal(desktopBeef.status, 'ok');
const desktopState = wallet.createAction({
  state: mixedImported.nextStateBytes, reference: 'desktop', draftTx: desktopBuild.rawTx,
  inputBeef: desktopBeef.beef, spv: { mode: 'beef', canonicalHeaders: [proof(importVector.header)] },
  newOutputs: [{ outputIndex: 2, basket: 'change' }],
});
assert.equal(desktopState.status, 'ok');
const desktopSigned = wallet.signAction({
  state: desktopState.nextStateBytes, reference: 'desktop', spends: [{ inputIndex: 0, unlockingScript: bytes(desktop.unlock) }],
});
assert.equal(desktopSigned.status, 'ok');
assert.equal(hex(desktopSigned.signedTx), desktop.signed);
assert.equal(hex(desktopSigned.txid), desktop.txid);
console.log('desktop-receive-and-spend', hex(desktopSigned.txid));

const desktopConflict = f.desktopCompeting;
const observeDesktop = (state, header) => wallet.observeMined({
  state, atomicBeef: bytes(desktopConflict.atomic), spv: { mode: 'atomic', canonicalHeaders: [proof(header)] },
});
assert.equal(observeDesktop(desktopState.nextStateBytes, desktopConflict.replacement).status, 'invalid-receipt');
const conflictingDesktop = observeDesktop(desktopState.nextStateBytes, desktopConflict.header);
assert.equal(conflictingDesktop.status, 'ok');
assert.equal(wallet.signAction({
  state: conflictingDesktop.nextStateBytes, reference: 'desktop',
  spends: [{ inputIndex: 0, unlockingScript: bytes(desktop.unlock) }],
}).status, 'outpoint-not-spendable');
const reorgDesktop = wallet.reconcileChain({
  state: conflictingDesktop.nextStateBytes, tipHeight: BigInt(desktopConflict.replacement.height),
  canonicalHeaders: [proof(desktopConflict.replacement)],
});
assert.equal(reorgDesktop.status, 'ok');
assert.equal(hex(reorgDesktop.nextStateBytes), hex(desktopState.nextStateBytes));
console.log('desktop-competing-spend-detached');

const desktopHeld = wallet.signAction({
  state: desktopState.nextStateBytes, reference: 'desktop', noSend: true,
  spends: [{ inputIndex: 0, unlockingScript: bytes(desktop.unlock) }],
});
assert.equal(desktopHeld.status, 'ok');
const held = f.desktopHeldChild;
const heldChild = wallet.createAction({
  state: desktopHeld.nextStateBytes, reference: 'held-child', draftTx: bytes(held.draft),
  inputBeef: bytes(held.beef), spv: { mode: 'beef', canonicalHeaders: [proof(importVector.header)] },
});
assert.equal(heldChild.status, 'ok');
const publishChild = (sendWith) => wallet.signAction({
  state: heldChild.nextStateBytes, reference: 'held-child', sendWith: sendWith.map(bytes),
  spends: [{ inputIndex: 0, unlockingScript: bytes(held.unlock) }],
});
assert.equal(publishChild([]).status, 'bad-argument');
assert.equal(publishChild([desktop.txid, desktop.txid]).status, 'bad-argument');
assert.equal(publishChild([desktop.txid]).status, 'ok');
const signedHeldChild = wallet.signAction({
  state: heldChild.nextStateBytes, reference: 'held-child', noSend: true,
  spends: [{ inputIndex: 0, unlockingScript: bytes(held.unlock) }],
});
assert.equal(signedHeldChild.status, 'ok');
// Signing an unrelated draft must also enforce closure of the held batch.
const combined = {
  ...signedHeldChild.nextState,
  drafts: [...signedHeldChild.nextState.drafts, ...created.nextState.drafts],
  outputs: [...signedHeldChild.nextState.outputs, ...created.nextState.outputs],
};
const signWithBatch = (ids) => wallet.signAction({
  state: combined, reference: 'm4', spends, spv, sendWith: ids.map(bytes),
});
assert.equal(signWithBatch([held.txid]).status, 'bad-argument');
assert.equal(signWithBatch([held.txid, desktop.txid]).status, 'ok');
const release = (txids) => wallet.releaseHeldActions({ state: signedHeldChild.nextStateBytes, txids: txids.map(bytes) });
assert.equal(release([held.txid]).status, 'bad-argument');
assert.equal(release([desktop.txid, desktop.txid]).status, 'bad-argument');
assert.equal(release(['ab'.repeat(32)]).status, 'bad-argument');
const releasedDesktop = release([held.txid, desktop.txid]);
assert.equal(releasedDesktop.status, 'ok');
assert.deepEqual(releasedDesktop.nextState.noSendTxids, []);
assert.equal(wallet.releaseHeldActions({ state: releasedDesktop.nextStateBytes, txids: [bytes(desktop.txid)] }).status, 'bad-argument');
console.log('desktop-held-batch-released', hex(consumer.hash256(releasedDesktop.nextStateBytes).digest));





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

const protectedFixture = f.protected;
const terms = {
  label: protectedFixture.label, amount: BigInt(protectedFixture.amount), satPerKb: 1000, dustFloor: 1n,
  now: 100n, height: headers[1].height, recipientScript: bytes(protectedFixture.recipientScript),
  reclaimScript: bytes(protectedFixture.reclaimScript),
};
assert.deepEqual(wallet.quoteProtectedPayment(terms),
  { status: 'ok', anchorSatoshis: 6000n, reclaimSatoshis: terms.amount });
assert.equal(wallet.quoteProtectedPayment({ ...terms, label: 'p nosend expiry never' }).status, 'unsupported');
const sealRequest = {
  ...terms, state: bytes(f.state), accepted: true,
  anchor: { txid: bytes(protectedFixture.anchor).slice(0, 32), vout: 0 },
  anchorScript: bytes(protectedFixture.anchorScript), rootTx: bytes(protectedFixture.root),
  reclaimTx: bytes(protectedFixture.reclaim), beef: bytes(f.recentBeef), spv: { mode: 'beef', canonicalHeaders: headers.slice(1) },
};
assert.equal(wallet.sealProtectedPayment({ ...sealRequest, accepted: false }).status, 'missing-dependency');
assert.equal(wallet.sealProtectedPayment({ ...sealRequest, reclaimTx: sealRequest.rootTx }).status, 'invalid-format');
const sealed = wallet.sealProtectedPayment(sealRequest);
assert.equal(sealed.status, 'ok');
assert.equal(wallet.decodeProtectedPayment(sealed.recordBytes).deadline, 110n);
assert.equal(wallet.decodeWalletState(sealed.nextStateBytes).outputs[1].status, 'spent');
assert.equal(wallet.createAction({ state: sealed.nextStateBytes, reference: 'legacy-bypass',
  draftTx: sealRequest.rootTx }).status, 'outpoint-not-spendable');
console.log('protected-sealed', hex(sealed.recordBytes));
console.log('protected-state', hex(sealed.nextStateBytes));
const lifecycle = f.protectedLifecycle;
const issue = { state: sealed.nextStateBytes, recordBytes: sealed.recordBytes, network: 'mainnet' };
assert.equal(hex(wallet.protectedLifecycleMessage(issue).message), lifecycle.message);
const carrier = { signer: bytes(lifecycle.signer), signature: bytes(lifecycle.signature) };
const checkedLifecycle = wallet.protectedLifecycleMessage({ ...issue, ...carrier });
assert.equal(hex(checkedLifecycle.message), lifecycle.message);
assert.equal(wallet.protectedLifecycleMessage({ ...issue, ...carrier, network: 'testnet' }).status, 'bad-argument');
assert.equal(wallet.protectedLifecycleMessage({ ...issue, state: bytes(f.state) }).status, 'bad-argument');
console.log('protected-lifecycle', hex(checkedLifecycle.message));

const tick = (state, recordBytes, now, observation) =>
  wallet.advanceProtectedPayment({ state, recordBytes, now, height: terms.height, observation });
const startPublish = { state: sealed.nextStateBytes, recordBytes: sealed.recordBytes,
  txid: consumer.hash256(sealRequest.rootTx).digest, consent: true, now: 109n, height: terms.height };
assert.equal(wallet.beginProtectedPublication({ ...startPublish, consent: false }).status, 'bad-argument');
assert.equal(wallet.beginProtectedPublication({ ...startPublish, txid: new Uint8Array(32) }).status, 'bad-argument');
assert.equal(wallet.beginProtectedPublication({ ...startPublish, now: 110n }).status, 'invalid-transition');
const publishing = wallet.beginProtectedPublication(startPublish);
assert.equal(publishing.status, 'ok');
assert.equal(wallet.decodeProtectedPayment(publishing.recordBytes).phase, 'publishing');
assert.equal(wallet.beginProtectedPublication({ ...startPublish, state: publishing.nextStateBytes }).status, 'outpoint-not-spendable');
const inFlight = tick(publishing.nextStateBytes, publishing.recordBytes, 110n, 'anchor-unspent');
assert.equal(inFlight.directive, 'hold');
assert.equal(hex(inFlight.recordBytes), hex(publishing.recordBytes));
console.log('protected-publishing', hex(publishing.recordBytes));
console.log('protected-publication-fence', hex(publishing.nextStateBytes));
const rejectedPublish = tick(publishing.nextStateBytes, publishing.recordBytes, 110n, 'publication-rejected');
assert.equal(tick(rejectedPublish.nextStateBytes, rejectedPublish.recordBytes, 110n, 'anchor-unspent').directive, 'submit-reclaim');
const acceptedPublish = tick(publishing.nextStateBytes, publishing.recordBytes, 110n, 'root-accepted');
assert.equal(tick(acceptedPublish.nextStateBytes, acceptedPublish.recordBytes, 111n, 'anchor-unspent').directive, 'hold');
console.log('protected-publication-rejected', hex(rejectedPublish.recordBytes));
console.log('protected-publication-accepted', hex(acceptedPublish.recordBytes));
const waiting = tick(sealed.nextStateBytes, sealed.recordBytes, 109n, 'anchor-unspent');
assert.equal(waiting.directive, 'hold');
const noStatus = tick(sealed.nextStateBytes, sealed.recordBytes, 110n, 'unknown');
assert.equal(noStatus.directive, 'hold');
const revoking = tick(noStatus.nextStateBytes, noStatus.recordBytes, 109n, 'anchor-unspent');
assert.equal(revoking.directive, 'submit-reclaim');
console.log('protected-revoking', hex(revoking.recordBytes));
const observedRoot = tick(sealed.nextStateBytes, sealed.recordBytes, 105n, 'root-accepted');
assert.equal(tick(observedRoot.nextStateBytes, observedRoot.recordBytes, 110n, 'anchor-unspent').directive, 'hold');

const reclaimHeader = proof(protectedFixture.reclaimHeader);
const proofResult = wallet.observeMined({ state: revoking.nextStateBytes, atomicBeef: bytes(protectedFixture.reclaimAtomic),
  spv: { mode: 'atomic', canonicalHeaders: [reclaimHeader] } });
assert.equal(proofResult.status, 'ok');
const won = tick(proofResult.nextStateBytes, revoking.recordBytes, 111n, 'unknown');
assert.equal(won.directive, 'reclaim-won');
assert.deepEqual(wallet.balanceBreakdown(won.nextStateBytes), { status: 'ok', confirmed: terms.amount, pending: 4900n });
console.log('protected-reclaimed', hex(won.nextStateBytes));
const detachedReclaim = reconcile(won.nextStateBytes, reclaimHeader.height, [proof(protectedFixture.reclaimReplacement)]);
assert.equal(detachedReclaim.status, 'ok');
assert.deepEqual(wallet.balanceBreakdown(detachedReclaim.nextStateBytes), { status: 'ok', confirmed: 0n, pending: 4900n });
assert.equal(tick(detachedReclaim.nextStateBytes, won.recordBytes, 112n, 'anchor-unspent').directive, 'submit-reclaim');
console.log('protected-reclaim-detached', hex(detachedReclaim.nextStateBytes));

const wonAfterAcceptance = tick(proofResult.nextStateBytes, observedRoot.recordBytes, 111n, 'unknown');
assert.equal(wonAfterAcceptance.directive, 'reclaim-won');
assert.equal(tick(detachedReclaim.nextStateBytes, wonAfterAcceptance.recordBytes, 112n, 'anchor-unspent').directive, 'hold');
console.log('protected-acceptance-sticky');

const batch = f.protectedBatch;
const graph = { state: sealed.nextStateBytes, rootRecords: [sealed.recordBytes], now: 109n, height: terms.height,
  children: [bytes(batch.child), bytes(batch.grandchild)], requested: [bytes(batch.grandchildId)],
  beef: bytes(batch.beef), spv: sealRequest.spv };
const plan = wallet.planProtectedBatch(graph);
assert.equal(plan.status, 'ok');
assert.deepEqual(plan.members.map(({ txid }) => hex(txid)), [batch.rootId, batch.childId, batch.grandchildId]);
const childSigning = {
  ...graph, children: [], draftTx: bytes(batch.childDraft), heldScript: sealRequest.recipientScript,
  beef: bytes(batch.childBeef),
};
const childPrepared = wallet.planProtectedChildSigning(childSigning);
assert.equal(childPrepared.status, 'ok');
assert.equal(hex(childPrepared.commitment), batch.childCommitment);
assert.equal(childPrepared.signedTx.length, 0);
assert.deepEqual(childPrepared.rootIds.map(hex), [batch.rootId]);
assert.deepEqual(childPrepared.sources, [{ satoshis: terms.amount, lockingScript: sealRequest.recipientScript }]);
console.log('protected-signable-child', hex(childPrepared.commitment));
const childPayload = bytes(batch.childSpends);
const childUnlockLen = childPayload[7] | childPayload[8] << 8;
const childComplete = {
  ...childSigning, commitment: bytes(batch.childCommitment),
  spends: [{ inputIndex: 0, unlockingScript: childPayload.slice(9, 9 + childUnlockLen) }],
};
assert.equal(wallet.planProtectedChildSigning({ ...childComplete, commitment: new Uint8Array(32) }).status, 'invalid-format');
assert.equal(wallet.planProtectedChildSigning({ ...childComplete, now: 110n }).status, 'invalid-transition');
assert.equal(wallet.planProtectedChildSigning({ ...childComplete, heldScript: sealRequest.reclaimScript }).status, 'outpoint-not-spendable');
assert.equal(wallet.planProtectedChildSigning({ ...childComplete, noSend: false }).status, 'bad-argument');
const childSigned = wallet.planProtectedChildSigning(childComplete);
assert.equal(childSigned.status, 'ok');
assert.equal(hex(childSigned.signedTx), batch.child);
console.log('protected-signed-child', hex(childSigned.signedTx));
const color = f.protectedColor;
const colorPoint = { txid: bytes(color.point).slice(0, 32), vout: 0 };
const colorHeader = { height: BigInt(color.header.height), id: bytes(color.header.id), header: bytes(color.header.header) };
const tokenFacts = wallet.describeProtectedTokens({ beef: bytes(color.beef), points: [colorPoint] });
assert.deepEqual(tokenFacts, { status: 'ok', tokens: [{ point: colorPoint, asset: colorPoint, units: 9n }] });
console.log('protected-token-source', color.point + color.point + '0900000000000000');
const colorAdmission = { point: tokenFacts.tokens[0].point, asset: tokenFacts.tokens[0].asset };
const colorSigning = {
  ...childSigning, draftTx: bytes(color.draft), beef: bytes(color.beef), height: colorHeader.height,
  spv: { mode: 'beef', canonicalHeaders: [headers[1], colorHeader] }, tokenAdmissions: [colorAdmission],
};
const colorPrepared = wallet.planProtectedChildSigning(colorSigning);
assert.equal(colorPrepared.status, 'ok');
assert.equal(colorPrepared.signedTx.length, 0);
assert.equal(hex(colorPrepared.commitment), color.commitment);
console.log('protected-token-signable', hex(colorPrepared.commitment));
assert.equal(wallet.planProtectedChildSigning({ ...colorSigning, tokenAdmissions: [] }).status, 'invalid-format');
assert.equal(wallet.planProtectedChildSigning({
  ...colorSigning, tokenAdmissions: [{ ...colorAdmission, asset: { ...colorPoint, txid: new Uint8Array(32) } }],
}).status, 'invalid-format');
for (const draft of [color.overDraft, color.burnDraft, color.carrierDraft]) {
  assert.equal(wallet.planProtectedChildSigning({ ...colorSigning, draftTx: bytes(draft) }).status, 'invalid-format');
}
assert.equal(wallet.planProtectedChildSigning({ ...colorSigning, rootRecords: [] }).status, 'invalid-format');
const colorSigned = wallet.planProtectedChildSigning({
  ...colorSigning, commitment: colorPrepared.commitment,
  spends: color.unlocking.map((script, inputIndex) => ({ inputIndex, unlockingScript: bytes(script) })),
});
assert.equal(colorSigned.status, 'ok');
assert.equal(hex(colorSigned.signedTx), color.signed);
console.log('protected-token-signed', hex(colorSigned.signedTx));
const colorPlan = wallet.planProtectedBatch({
  ...colorSigning, children: [colorSigned.signedTx], requested: [bytes(color.signedId)],
});
assert.equal(colorPlan.status, 'ok');
assert.deepEqual(colorPlan.members.map(({ txid }) => hex(txid)), [batch.rootId, color.signedId]);
console.log('protected-token-publication', hex(colorPlan.members[1].txid));
const nextColor = { ...colorSigning, beef: bytes(color.nextBeef), draftTx: bytes(color.nextDraft), children: [colorSigned.signedTx] };
assert.equal(wallet.planProtectedChildSigning(nextColor).status, 'invalid-format');
const nextColorPrepared = wallet.planProtectedChildSigning({
  ...nextColor, tokenAdmissions: [colorAdmission, { point: { txid: bytes(color.signedId), vout: 0 }, asset: colorPoint }],
});
assert.equal(nextColorPrepared.status, 'ok');
assert.equal(nextColorPrepared.signedTx.length, 0);
console.log('protected-token-successor', hex(nextColorPrepared.commitment));
for (const member of plan.members) {
  assert.deepEqual(member.roots.map(hex), [batch.rootId]);
  console.log('protected-batch-member', hex(member.txid));
}
const foreignPolicy = {
  rootTx: sealRequest.rootTx, txid: bytes(batch.rootId), anchor: sealRequest.anchor, network: 'mainnet',
  mode: 'timestamp', deadline: 110n, signer: carrier.signer, signature: carrier.signature, trustedSigner: carrier.signer,
  statementBytes: bytes(lifecycle.message).slice(new TextEncoder().encode('BRC177-LIFECYCLE-V1\n').length), accepted: false,
};
const delivery = { network: 'mainnet', roots: [foreignPolicy], ancestors: [bytes(batch.child)],
  children: [bytes(batch.grandchild)], requested: [bytes(batch.grandchildId)],
  beef: graph.beef, spv: graph.spv, now: 109n, height: graph.height };
const foreignPlan = wallet.planProtectedDelivery(delivery);
assert.deepEqual(foreignPlan, plan);
for (const member of foreignPlan.members) console.log('protected-delivery-member', hex(member.txid));
const foreignGraph = { network: delivery.network, roots: [foreignPolicy], ancestors: [] };
const foreignSigning = { ...childSigning, state: bytes(f.state), rootRecords: [], delivery: foreignGraph };
assert.deepEqual(wallet.planProtectedChildSigning(foreignSigning), childPrepared);
console.log('protected-foreign-signable-child', batch.childCommitment);
const foreignComplete = { ...childComplete, ...foreignSigning, now: 110n };
assert.equal(wallet.planProtectedChildSigning(foreignComplete).status, 'invalid-transition');
const observedForeign = { ...foreignPolicy, accepted: true };
const completeWithRoot = (root) => wallet.planProtectedChildSigning({
  ...foreignComplete, delivery: { ...foreignGraph, roots: [root] },
});
const changedPolicy = foreignPolicy.statementBytes.slice();
changedPolicy[changedPolicy.length - 2] ^= 1;
assert.equal(completeWithRoot({ ...observedForeign, statementBytes: changedPolicy }).status, 'invalid-format');
assert.equal(completeWithRoot({ ...observedForeign, trustedSigner: new Uint8Array(33) }).status, 'invalid-format');
const foreignSigned = completeWithRoot(observedForeign);
assert.deepEqual(foreignSigned, childSigned);
console.log('protected-foreign-signed-child', hex(foreignSigned.signedTx));
const colorDelivered = wallet.planProtectedChildSigning({
  ...colorSigning, state: bytes(f.state), rootRecords: [], delivery: foreignGraph, commitment: colorPrepared.commitment,
  spends: color.unlocking.map((script, inputIndex) => ({ inputIndex, unlockingScript: bytes(script) })),
});
assert.deepEqual(colorDelivered, colorSigned);
assert.deepEqual(wallet.planProtectedDelivery({
  ...foreignGraph, beef: colorSigning.beef, height: colorSigning.height, now: 109n, spv: colorSigning.spv,
  children: [colorSigned.signedTx], requested: [bytes(color.signedId)], tokenAdmissions: [colorAdmission],
}), colorPlan);
console.log('protected-token-delivery', color.signedId);
assert.equal(wallet.planProtectedDelivery({ ...delivery, now: 110n }).status, 'invalid-transition');
assert.deepEqual(wallet.planProtectedDelivery({ ...delivery, now: 110n, roots: [{ ...foreignPolicy, accepted: true }] }), plan);
assert.equal(wallet.planProtectedDelivery({ ...delivery, ancestors: [] }).status, 'invalid-format');
assert.equal(wallet.planProtectedDelivery({ ...delivery, requested: [bytes(batch.childId)] }).status, 'invalid-format');
assert.equal(wallet.planProtectedDelivery({ ...delivery, requested: [bytes(batch.rootId)] }).status, 'invalid-format');
assert.equal(wallet.planProtectedDelivery({ ...delivery, network: 'testnet' }).status, 'invalid-format');
assert.equal(wallet.planProtectedDelivery({ ...delivery, roots: [foreignPolicy, foreignPolicy] }).status, 'invalid-format');
assert.equal(wallet.planProtectedDelivery({ ...delivery, roots: [{ ...foreignPolicy, trustedSigner: new Uint8Array(33) }] }).status, 'invalid-format');
const alteredStatement = foreignPolicy.statementBytes.slice();
alteredStatement[alteredStatement.length - 2] ^= 1;
assert.equal(wallet.planProtectedDelivery({ ...delivery, roots: [{ ...foreignPolicy, statementBytes: alteredStatement }] }).status, 'invalid-format');
assert.notEqual(wallet.planProtectedDelivery({ ...delivery, beef: sealRequest.beef }).status, 'ok');
const join = f.protectedJoin;
const joinDeadline = BigInt(join.heightDeadline);
const ownAnchor = { txid: bytes(join.anchor).slice(0, 32), vout: 0 };
const ownRoot = wallet.sealProtectedPayment({ ...sealRequest, state: bytes(join.state),
  anchor: ownAnchor, anchorScript: bytes(join.anchorScript), amount: BigInt(join.amount),
  recipientScript: bytes(join.recipientScript), reclaimScript: bytes(join.reclaimScript),
  rootTx: bytes(join.root), reclaimTx: bytes(join.reclaim), label: 'p nosend expiry blockheight ' + join.heightDeadline,
  beef: bytes(f.mixed.callerBeef), spv: { mode: 'beef', canonicalHeaders: headers.slice(0, 1) },
});
assert.equal(ownRoot.status, 'ok');
const joinedDelivery = { ...delivery, ancestors: [], children: [bytes(join.child)], requested: [bytes(join.childId)],
  beef: bytes(join.beef), spv: { mode: 'beef', canonicalHeaders: headers },
  local: { state: ownRoot.nextStateBytes, rootRecords: [ownRoot.recordBytes] } };
const joinedPlan = wallet.planProtectedDelivery(joinedDelivery);
assert.equal(joinedPlan.status, 'ok');
assert.deepEqual(joinedPlan.members.map(({ txid, roots }) => [hex(txid), roots.map(hex)]), [
  [batch.rootId, [batch.rootId]], [join.rootId, [join.rootId]], [join.childId, [join.rootId, batch.rootId]],
]);
for (const member of joinedPlan.members) {
  console.log('protected-delivery-joined', hex(member.txid));
  for (const root of member.roots) console.log('protected-delivery-inherited', hex(root));
}
const joinedSigning = {
  ...foreignSigning, ...joinedDelivery.local, draftTx: bytes(join.childDraft), beef: joinedDelivery.beef, spv: joinedDelivery.spv,
};
const joinedPrepared = wallet.planProtectedChildSigning(joinedSigning);
assert.equal(joinedPrepared.status, 'ok');
assert.equal(hex(joinedPrepared.commitment), join.childCommitment);
assert.equal(joinedPrepared.signedTx.length, 0);
assert.deepEqual(joinedPrepared.rootIds.map(hex), [join.rootId, batch.rootId]);
assert.deepEqual(joinedPrepared.sources.map(({ satoshis }) => satoshis), [terms.amount, BigInt(join.amount)]);
console.log('protected-joined-signable-child', hex(joinedPrepared.commitment));
const joinedComplete = { ...joinedSigning, commitment: joinedPrepared.commitment,
  spends: join.childUnlocking.map((script, inputIndex) => ({ inputIndex, unlockingScript: bytes(script) })),
};
assert.equal(wallet.planProtectedChildSigning({ ...joinedComplete, height: joinDeadline }).status, 'invalid-transition');
assert.equal(wallet.planProtectedChildSigning({
  ...joinedComplete, spends: joinedComplete.spends.map((spend) => ({ ...spend, inputIndex: 0 })),
}).status, 'invalid-format');
const joinedSigned = wallet.planProtectedChildSigning(joinedComplete);
assert.equal(joinedSigned.status, 'ok');
assert.equal(hex(joinedSigned.signedTx), join.child);
console.log('protected-joined-signed-child', hex(joinedSigned.signedTx));
assert.equal(wallet.planProtectedDelivery({ ...joinedDelivery, now: 110n }).status, 'invalid-transition');
assert.equal(wallet.planProtectedDelivery({ ...joinedDelivery, height: joinDeadline }).status, 'invalid-transition');
assert.deepEqual(wallet.planProtectedDelivery({ ...joinedDelivery, now: 110n, roots: [{ ...foreignPolicy, accepted: true }] }), joinedPlan);
const ownedAccepted = wallet.advanceProtectedPayment({ state: ownRoot.nextStateBytes, recordBytes: ownRoot.recordBytes,
  now: 109n, height: joinDeadline, observation: 'root-accepted' });
assert.equal(ownedAccepted.status, 'ok');
assert.deepEqual(wallet.planProtectedDelivery({ ...joinedDelivery, height: joinDeadline,
  local: { state: ownedAccepted.nextStateBytes, rootRecords: [ownedAccepted.recordBytes] } }), joinedPlan);
assert.equal(wallet.planProtectedDelivery({ ...joinedDelivery, local: { ...joinedDelivery.local, state: bytes(join.state) } }).status, 'outpoint-not-spendable');
assert.equal(wallet.planProtectedDelivery({ ...joinedDelivery, local: { state: sealed.nextStateBytes, rootRecords: [sealed.recordBytes] } }).status, 'outpoint-not-spendable');
assert.equal(wallet.planProtectedDelivery({ ...joinedDelivery, requested: [bytes(batch.rootId)] }).status, 'invalid-format');
assert.equal(wallet.planProtectedBatch({ ...graph, now: 110n }).status, 'invalid-transition');
assert.equal(wallet.planProtectedBatch({ ...graph, rootRecords: [observedRoot.recordBytes], now: 110n }).status, 'ok');
assert.equal(wallet.planProtectedBatch({ ...graph, children: graph.children.toReversed() }).status, 'invalid-format');
assert.equal(wallet.planProtectedBatch({ ...graph, children: [bytes(batch.child), bytes(batch.sibling)] }).status, 'invalid-format');
assert.equal(wallet.planProtectedBatch({ ...graph, requested: [new Uint8Array(32)] }).status, 'invalid-format');
assert.notEqual(wallet.planProtectedBatch({ ...graph, beef: sealRequest.beef }).status, 'ok');

const prepared = wallet.prepareProtectedPayment({ ...sealRequest, rootTx: bytes(protectedFixture.draft) });
assert.equal(prepared.status, 'ok');
const preparedRecord = wallet.decodeProtectedPayment(prepared.recordBytes);
assert.equal(preparedRecord.phase, 'signable');
assert.equal(wallet.protectedLifecycleMessage({ ...issue, state: prepared.nextStateBytes, recordBytes: prepared.recordBytes }).status, 'bad-argument');
assert.equal(preparedRecord.deadline, 110n);
assert.equal(hex(preparedRecord.rootTx), protectedFixture.draft);
assert.equal(wallet.prepareProtectedPayment(sealRequest).status, 'invalid-format');
console.log('protected-prepared', hex(prepared.recordBytes));
console.log('protected-prepared-state', hex(prepared.nextStateBytes));

const signOptions = { state: prepared.nextStateBytes, recordBytes: prepared.recordBytes, now: 109n, height: terms.height,
  unlockingScript: bytes(protectedFixture.unlock), beef: sealRequest.beef, spv: sealRequest.spv };
assert.equal(wallet.canSignProtectedPayment(signOptions).status, 'ok');
assert.equal(wallet.completeProtectedPayment({ ...signOptions, now: 110n }).status, 'invalid-transition');
assert.equal(wallet.completeProtectedPayment({ ...signOptions, unlockingScript: bytes(protectedFixture.weakUnlock) }).status, 'invalid-format');
assert.equal(wallet.completeProtectedPayment({ ...signOptions, spv: { ...signOptions.spv, canonicalHeaders: [] } }).status, 'invalid-receipt');

const completed = wallet.completeProtectedPayment(signOptions);
assert.equal(completed.status, 'ok');
assert.equal(hex(wallet.decodeProtectedPayment(completed.recordBytes).rootTx), protectedFixture.root);
assert.equal(hex(completed.recordBytes), hex(sealed.recordBytes));
assert.equal(wallet.canSignProtectedPayment({ ...signOptions, state: completed.nextStateBytes }).status, 'outpoint-not-spendable');
assert.equal(tick(completed.nextStateBytes, prepared.recordBytes, 110n, 'anchor-unspent').status, 'outpoint-not-spendable');
console.log('protected-completed', hex(completed.nextStateBytes));

const cancelling = tick(prepared.nextStateBytes, prepared.recordBytes, 110n, 'unknown');
assert.equal(cancelling.directive, 'hold');
assert.equal(wallet.decodeProtectedPayment(cancelling.recordBytes).phase, 'cancelling');
assert.equal(wallet.canSignProtectedPayment({ ...signOptions, state: cancelling.nextStateBytes }).status, 'outpoint-not-spendable');
const released = tick(cancelling.nextStateBytes, cancelling.recordBytes, 109n, 'anchor-unspent');
assert.equal(released.directive, 'anchor-released');
assert.equal(wallet.decodeProtectedPayment(released.recordBytes).phase, 'cancelled');
assert.equal(hex(released.nextStateBytes), f.state);
assert.equal(tick(released.nextStateBytes, released.recordBytes, 120n, 'anchor-unspent').directive, 'hold');
console.log('protected-unreleased-expired', hex(released.recordBytes));

const merge = (local, remote) => wallet.mergeProtectedPayment({
  state: local.nextStateBytes, recordBytes: local.recordBytes,
  peerState: remote.nextStateBytes, peerRecordBytes: remote.recordBytes,
});
const syncCancel = merge(prepared, released);
assert.equal(syncCancel.status, 'ok');
assert.equal(wallet.decodeProtectedPayment(syncCancel.recordBytes).phase, 'cancelling');
assert.equal(hex(syncCancel.nextStateBytes), hex(cancelling.nextStateBytes));
console.log('protected-sync-cancellation', hex(syncCancel.recordBytes));
const syncExposure = merge(released, completed);
assert.equal(syncExposure.status, 'ok');
assert.equal(wallet.decodeProtectedPayment(syncExposure.recordBytes).phase, 'revoking');
assert.equal(wallet.canSignProtectedPayment({ ...signOptions, state: syncExposure.nextStateBytes }).status, 'outpoint-not-spendable');
assert.deepEqual(merge(syncExposure, completed), syncExposure);
console.log('protected-sync-exposure', hex(syncExposure.recordBytes));
console.log('protected-sync-reserved', hex(syncExposure.nextStateBytes));
const imported = merge({ nextStateBytes: bytes(f.state) }, completed);
assert.equal(imported.status, 'ok');
assert.equal(hex(imported.recordBytes), hex(completed.recordBytes));
assert.deepEqual(wallet.balanceBreakdown(imported.nextStateBytes), wallet.balanceBreakdown(completed.nextStateBytes));
assert.deepEqual(merge(imported, prepared), imported);
const uncertain = merge(revoking, publishing);
assert.equal(uncertain.status, 'ok');
assert.equal(uncertain.revokePending, true);
assert.deepEqual(merge(publishing, revoking), uncertain);
assert.equal(tick(uncertain.nextStateBytes, uncertain.recordBytes, 111n, 'anchor-unspent').directive, 'hold');
console.log('protected-sync-inflight', hex(uncertain.recordBytes));
assert.equal(merge(uncertain, observedRoot).revokePending, false);
assert.equal(wallet.decodeProtectedPayment(merge(uncertain, observedRoot).recordBytes).phase, 'root-observed');
assert.equal(merge(prepared, { ...completed, nextStateBytes: bytes(f.state) }).status, 'outpoint-not-spendable');
const anotherDeadline = wallet.sealProtectedPayment({ ...sealRequest, label: 'p nosend expiry seconds 20' });
assert.equal(merge(completed, anotherDeadline).status, 'invalid-format');
const emptyReplica = { nextStateBytes: wallet.encodeWalletState(wallet.emptyWalletState()) };
assert.equal(merge(emptyReplica, prepared).status, 'outpoint-not-spendable');
const shadow = merge(emptyReplica, completed);
assert.equal(shadow.status, 'ok');
assert.deepEqual(wallet.balanceBreakdown(shadow.nextStateBytes), { status: 'ok', confirmed: 0n, pending: 0n });
assert.equal(wallet.decodeWalletState(shadow.nextStateBytes).outputs[0].confirmation, undefined);
console.log('protected-sync-shadow', hex(shadow.nextStateBytes));
const discardedProof = merge(completed, won);
assert.equal(discardedProof.status, 'ok');
assert.deepEqual(wallet.balanceBreakdown(discardedProof.nextStateBytes), wallet.balanceBreakdown(completed.nextStateBytes));
assert.equal(hex(merge(won, completed).nextStateBytes), hex(won.nextStateBytes));
console.log('protected-sync-local-proof', hex(merge(won, completed).nextStateBytes));
const outcomes = ['queued', 'uncertain', 'accepted', 'rejected', 'expired'];
const intentId = bytes(batch.grandchildId);
const localOutcomes = outcomes.flatMap((status) => Array(5).fill(status));
const peerOutcomes = outcomes.flatMap(() => outcomes);
const intent = { localId: intentId, local: localOutcomes, peerId: intentId, peer: peerOutcomes };
const expectedMerge = '0123411211222223123441244';
const joined = wallet.mergeProtectedIntent(intent);
assert.equal(joined.status, 'ok');
const joinedCodes = joined.results.map((state) => outcomes.indexOf(state)).join('');
assert.equal(joinedCodes, expectedMerge);
assert.deepEqual(wallet.mergeProtectedIntent({ ...intent, local: peerOutcomes, peer: localOutcomes }), joined);
assert.deepEqual(wallet.mergeProtectedIntent({ ...intent, local: joined.results, peer: joined.results }), joined);
assert.deepEqual(wallet.mergeProtectedIntent({ ...intent, local: [] }).results, peerOutcomes);
assert.equal(wallet.mergeProtectedIntent({ ...intent, peerId: bytes(batch.childId) }).status, 'invalid-format');
assert.equal(wallet.mergeProtectedIntent({ ...intent, peer: ['accepted'] }).status, 'invalid-format');
assert.equal(wallet.mergeProtectedIntent({ ...intent, peer: ['invalid'] }).status, 'bad-argument');
console.log('protected-sync-intent', joinedCodes);

const fence = (state, kind, action, txn, ticket) => wallet.protectedPublisherFence({ state, kind, action, txid: bytes(txn), ticket });
const originalId = batch.rootId;
const reclaimId = batch.childId;
const firstTicket = new Uint8Array(32).fill(17);
const secondTicket = new Uint8Array(32).fill(42);
const rootClaim = fence(undefined, 'root', 'claim', originalId, firstTicket);
assert.equal(rootClaim.granted, true);
assert.equal(fence(rootClaim.state, 'root', 'claim', originalId, secondTicket).granted, false);
const heldReclaim = fence(rootClaim.state, 'reclaim', 'claim', reclaimId, secondTicket);
assert.equal(heldReclaim.granted, false);
assert.equal(hex(heldReclaim.attempt.ticket), hex(firstTicket));
assert.equal(fence(heldReclaim.state, 'root', 'reject', originalId, secondTicket).status, 'invalid-transition');
const winner = fence(heldReclaim.state, 'root', 'accept', originalId, firstTicket);
assert.equal(fence(winner.state, 'reclaim', 'claim', reclaimId, secondTicket).granted, false);
const reclaimOnly = fence(heldReclaim.state, 'root', 'reject', originalId, firstTicket);
assert.equal(fence(reclaimOnly.state, 'root', 'claim', originalId, secondTicket).granted, false);
const reclaimClaim = fence(reclaimOnly.state, 'reclaim', 'claim', reclaimId, secondTicket);
assert.equal(reclaimClaim.granted, true);
const reclaimRejected = fence(reclaimClaim.state, 'reclaim', 'reject', reclaimId, secondTicket);
assert.equal(fence(reclaimRejected.state, 'reclaim', 'claim', originalId, firstTicket).granted, false);
assert.equal(fence(reclaimRejected.state, 'reclaim', 'claim', reclaimId, firstTicket).granted, true);
const childClaim = fence(undefined, 'child', 'claim', reclaimId, firstTicket);
assert.equal(fence(childClaim.state, 'child', 'claim', reclaimId, secondTicket).granted, false);
assert.equal(fence(childClaim.state, 'child', 'claim', originalId, secondTicket).granted, false);
console.log('protected-publisher-fence', hex(heldReclaim.state));
console.log('protected-publisher-reclaim', hex(reclaimRejected.state));

const acceptedReclaim = fence(reclaimClaim.state, 'reclaim', 'accept', reclaimId, secondTicket);
const oldHeader = proof(protectedFixture.reclaimHeader);
const newHeader = proof(protectedFixture.reclaimReplacement);
const chainFence = (state, action, chain, txid = reclaimId) => wallet.protectedPublisherFence({
  state, kind: 'reclaim', action, txid: bytes(txid), ticket: firstTicket, chain,
});
const minedReclaim = chainFence(acceptedReclaim.state, 'mined', { height: oldHeader.height, blockId: oldHeader.id });
assert.equal(minedReclaim.status, 'ok');
assert.equal(minedReclaim.mined.height, oldHeader.height);
const detachedHeader = { height: oldHeader.height, blockId: newHeader.id, detachedId: oldHeader.id };
assert.equal(chainFence(minedReclaim.state, 'retry', { ...detachedHeader, blockId: oldHeader.id }).granted, false);
assert.equal(chainFence(minedReclaim.state, 'retry', { ...detachedHeader, height: oldHeader.height + 1n }).granted, false);
assert.equal(chainFence(minedReclaim.state, 'retry', { ...detachedHeader, detachedId: newHeader.id }).granted, false);
assert.equal(chainFence(minedReclaim.state, 'retry', detachedHeader, originalId).granted, false);
const detachedRetry = chainFence(minedReclaim.state, 'retry', detachedHeader);
assert.equal(detachedRetry.granted, true);
assert.equal(chainFence(detachedRetry.state, 'retry', detachedHeader).granted, false);
assert.equal(fence(detachedRetry.state, 'root', 'claim', originalId, secondTicket).granted, false);
const acceptedRetry = fence(detachedRetry.state, 'reclaim', 'accept', reclaimId, firstTicket);
assert.equal(chainFence(acceptedRetry.state, 'retry', detachedHeader).granted, false);
console.log('protected-publisher-mined-reclaim', hex(minedReclaim.state));
console.log('protected-publisher-detached-retry', hex(detachedRetry.state));

const mixed = f.mixed;
const externalDescriptor = { txid: bytes(mixed.callerInputs).slice(0, 32), vout: 0, unlockingSize: 107 };
const mixedOptions = {
  ...terms, amount: BigInt(mixed.amount), callerInputs: [externalDescriptor], state: bytes(f.state),
  beef: bytes(mixed.callerBeef), spv: { mode: 'beef', canonicalHeaders: headers.slice(0, 1) },
};
assert.deepEqual(wallet.quoteProtectedPayment(mixedOptions),
  { status: 'ok', anchorSatoshis: 6000n, reclaimSatoshis: terms.amount, callerSatoshis: BigInt(mixed.callerSatoshis) });
assert.equal(wallet.quoteProtectedPayment({ ...mixedOptions, callerInputs: [externalDescriptor, externalDescriptor] }).status,
  'invalid-format');
const asWalletCoin = wallet.decodeWalletState(bytes(f.state));
asWalletCoin.outputs.push({ ...asWalletCoin.outputs[0], txid: externalDescriptor.txid });
assert.equal(wallet.quoteProtectedPayment({ ...mixedOptions, state: asWalletCoin }).status, 'invalid-format');
const mixedPrepared = wallet.prepareProtectedPayment({
  ...sealRequest, ...mixedOptions, beef: bytes(mixed.mergedBeef), spv: { mode: 'beef', canonicalHeaders: headers },
});
assert.equal(mixedPrepared.status, 'ok');
const mixedRecord = wallet.decodeProtectedPayment(mixedPrepared.recordBytes);
assert.equal(hex(mixedRecord.rootTx), mixed.draft);
assert.equal(mixedRecord.signedSizeBudget, 340);
assert.equal(hex(mixedRecord.reclaimTx), protectedFixture.reclaim);
console.log('protected-callers-prepared', hex(mixedPrepared.recordBytes));
console.log('protected-callers-state', hex(mixedPrepared.nextStateBytes));

const mixedComplete = { state: mixedPrepared.nextStateBytes, recordBytes: mixedPrepared.recordBytes,
  now: 109n, height: terms.height, beef: bytes(mixed.mergedBeef), spv: { mode: 'beef', canonicalHeaders: headers },
  spends: mixed.unlocking.map((script, inputIndex) => ({ inputIndex, unlockingScript: bytes(script) })) };
assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, spends: mixedComplete.spends.slice(0, 1) }).status, 'invalid-format');
assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, spends: mixedComplete.spends.map((spend) => ({ ...spend, inputIndex: 0 })) }).status, 'invalid-format');
assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, spends: [
  mixedComplete.spends[0], { ...mixedComplete.spends[1], sequenceNumber: 0xffffffff },
] }).status, 'invalid-format');
assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, noSend: false }).status, 'bad-argument');
assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, sendWith: [externalDescriptor.txid] }).status, 'bad-argument');
assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, beef: bytes(f.recentBeef) }).status, 'missing-dependency');
assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, now: 110n }).status, 'invalid-transition');
const callerSig = mixedComplete.spends[1].unlockingScript;
const overBudget = new Uint8Array(callerSig.length + 128);
overBudget.set(callerSig);
const invalidSig = callerSig.slice();
invalidSig[8] ^= 1;
for (const [unlockingScript, status] of [[overBudget, 'invalid-format'], [invalidSig, 'script-invalid']]) {
  assert.equal(wallet.completeProtectedPayment({ ...mixedComplete, spends: [
    mixedComplete.spends[0], { inputIndex: 1, unlockingScript },
  ] }).status, status);
}
const mixedSigned = wallet.completeProtectedPayment(mixedComplete);
assert.equal(mixedSigned.status, 'ok');
assert.equal(hex(wallet.decodeProtectedPayment(mixedSigned.recordBytes).rootTx), mixed.signed);
console.log('protected-callers-signed', hex(mixedSigned.recordBytes));
console.log('protected-callers-signed-state', hex(mixedSigned.nextStateBytes));
const mixedExpired = tick(mixedPrepared.nextStateBytes, mixedPrepared.recordBytes, 110n, 'anchor-unspent');
assert.equal(mixedExpired.directive, 'anchor-released');
assert.equal(hex(mixedExpired.nextStateBytes), f.state);
console.log('protected-callers-expired', hex(mixedExpired.recordBytes));
