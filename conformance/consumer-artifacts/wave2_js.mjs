import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const [, , index] = process.argv;
const { consumer, wallet } = await import(pathToFileURL(index));

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const utf8 = (s) => new TextEncoder().encode(s);

function encodeEvents(events) {
  const parts = [];
  const u16 = (v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); return b; };
  parts.push(u16(events.length));
  for (const ev of events) {
    if (ev.kind === 'broadcast') { parts.push(new Uint8Array([0]), ev.txid); }
    else if (ev.kind === 'store-internalized') { parts.push(new Uint8Array([1]), ev.txid); }
    else if (ev.kind === 'no-send') { parts.push(new Uint8Array([2]), ev.txid); }
    else if (ev.kind === 'send-with') { parts.push(new Uint8Array([3]), u16(ev.txids.length), ...ev.txids); }
  }
  const len = parts.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function encodeListResult(res) {
  const parts = [];
  const u16 = (v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); return b; };
  const u32 = (v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return b; };
  const u64 = (v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return b; };
  parts.push(u32(res.total), u64(res.satoshis), u16(res.rows.length));
  for (const r of res.rows) {
    parts.push(r.txid, u32(r.vout), u16(r.basket.length), r.basket, u16(r.tags.length));
    for (const t of r.tags) parts.push(u16(t.length), t);
    parts.push(u64(r.satoshis), new Uint8Array([Number(r.spendable)]), u64(r.createdAt));
  }
  const len = parts.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

const priv1 = new Uint8Array(32); priv1[31] = 1;
const priv2 = new Uint8Array(32); priv2[31] = 2;
const priv42 = new Uint8Array(32); priv42[31] = 42;
const pub1 = consumer.publicKeyFromPrivate(priv1).publicKey;
const pub2 = consumer.publicKeyFromPrivate(priv2).publicKey;
const pub42 = consumer.publicKeyFromPrivate(priv42).publicKey;

// Same independent affine oracle as wave2_c.c. No normalization of key IDs.
const invoiceOptions = { securityLevel: 2, protocolName: '  Payments ', privateKey: priv1 };
for (const [keyId, expected] of [
  ['\u00e9', '0355b39606a283754e600b0dfbd315e38ec788dc1131f524ece61b21c6a17c2fcc'],
  ['e\u0301', '03a37033cd741a31f0ded23b031c5e31dd77c2f695fa2b8495464c94ed08eeb91b'],
  ['a\0b', '03517ba0fb9c240624d4663ad29c5e65280f1bee95e290b509c75bb116e076ff02'],
  ['a'.repeat(799), '027e39c351a268a0f83950b6a6731f8e5fc91d7b5bd95ee531283dc5af08d0736f'],
  ['a'.repeat(800), '03aa8b2b5693ed8ba1fae1fa027317fb35f6e7cc65369789d4f0fd7f28a70d4bd5'],
]) {
  const result = wallet.brc43Derive({ ...invoiceOptions, keyId });
  assert.equal(result.status, 'ok');
  assert.equal(toHex(result.publicKey), expected);
  assert.equal(toHex(consumer.brc42DerivePublic(priv1, pub1, '2-payments-' + keyId).publicKey), expected);
  console.log('invoice_utf8', expected);
}
// BRC-43 rules apply the alphabet after trimming and lowercasing.
// Python brc42_child_pub(1, 1, b'2-keyring-A-a', False) fixes the expected key.
assert.equal(toHex(wallet.brc43Derive({ ...invoiceOptions, protocolName: '\u00a0\u212aEYRING\u3000', keyId: 'A-a' }).publicKey), '03f17f1e5e978482b831b881b8a4a933bde216fa5c9e570d3640df978a70416423');
for (const protocolName of ['pay\u00a0ments', '\u200bpayments', '\u00a0AdMiN data', '\u3000P scheme']) {
  assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, protocolName, keyId: 'A-a' }).status, 'ok');
}
// Normalized protocol boundaries. Key ID stays byte-for-byte unchanged.
assert.equal(toHex(wallet.brc43Derive({ ...invoiceOptions, protocolName: 'abcde', keyId: 'A-a' }).publicKey), '03ec4c477454b7c3733fe7f235aee577bc23874641e116d70001350f995da3a71f');
assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, protocolName: 'abcd', keyId: 'A-a' }).status, 'ok');
assert.equal(toHex(wallet.brc43Derive({ ...invoiceOptions, protocolName: '' + 'a'.repeat(400), keyId: 'A-a' }).publicKey), '0360cbc305a2b6379f62788432ffe809a661c2105281555f7178b23495f0f186c9');
assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, protocolName: '' + 'a'.repeat(401), keyId: 'A-a' }).status, 'ok');
assert.equal(toHex(wallet.brc43Derive({ ...invoiceOptions, protocolName: 'specific linkage revelation ' + 'b'.repeat(402), keyId: 'A-a' }).publicKey), '0392c15ef674a6100d7c680281607c20d329c6ba868464054c0da470e24d537154');
assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, protocolName: 'specific linkage revelation ' + 'b'.repeat(403), keyId: 'A-a' }).status, 'ok');
assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, protocolName: 'xpecific linkage revelation ' + 'a'.repeat(373), keyId: 'A-a' }).status, 'ok');
assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, protocolName: 'abcde protocol', keyId: 'A-a' }).status, 'ok');
assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, protocolName: 'ab  cd', keyId: 'A-a' }).status, 'ok');
for (const keyId of ['\ud800', 'a'.repeat(801)]) {
  assert.notEqual(wallet.brc43Derive({ ...invoiceOptions, keyId }).status, 'ok');
}

/* 1. BRC-43 Key Derivation */
const rSelf = wallet.brc43Derive({
  securityLevel: 2, protocolName: 'payments', keyId: 'inv-1',
  counterparty: 'self', forSelf: false, wantPrivate: false, privateKey: priv1,
});
assert.equal(rSelf.status, 'ok');
console.log('brc43_self_pub', toHex(rSelf.publicKey));

const rAny = wallet.brc43Derive({
  securityLevel: 0, protocolName: 'public', keyId: '1',
  counterparty: 'anyone', forSelf: false, wantPrivate: false, privateKey: priv1,
});
assert.equal(rAny.status, 'ok');
console.log('brc43_anyone_pub', toHex(rAny.publicKey));

const rPairPriv = wallet.brc43Derive({
  securityLevel: 2, protocolName: 'payments', keyId: 'inv-42',
  counterparty: pub1, forSelf: true, wantPrivate: true, privateKey: priv42,
});
const rPairPub = wallet.brc43Derive({
  securityLevel: 2, protocolName: 'payments', keyId: 'inv-42',
  counterparty: pub42, forSelf: false, wantPrivate: false, privateKey: priv1,
});
assert.equal(rPairPriv.status, 'ok');
assert.equal(rPairPub.status, 'ok');
assert.equal(toHex(consumer.publicKeyFromPrivate(rPairPriv.privateKey).publicKey), toHex(rPairPub.publicKey));
console.log('brc43_pair_local_pub', toHex(consumer.publicKeyFromPrivate(rPairPriv.privateKey).publicKey));
console.log('brc43_pair_pub', toHex(rPairPub.publicKey));

/* BRC-44: BRC-29 payment namespace blocks private export, allows symmetric public derivation */
assert.equal(wallet.brc43Derive({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pref01 suff02',
  counterparty: pub1, forSelf: true, wantPrivate: true, privateKey: priv42,
}).status, 'permission-denied');
const rBrc29Self = wallet.brc43Derive({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pref01 suff02',
  counterparty: pub1, forSelf: true, wantPrivate: false, privateKey: priv42,
});
const rBrc29Peer = wallet.brc43Derive({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pref01 suff02',
  counterparty: pub42, forSelf: false, wantPrivate: false, privateKey: priv1,
});
assert.equal(rBrc29Self.status, 'ok');
assert.equal(rBrc29Peer.status, 'ok');
assert.equal(toHex(rBrc29Self.publicKey), toHex(rBrc29Peer.publicKey));
console.log('brc43_brc29_pub', toHex(rBrc29Peer.publicKey));

assert.equal(wallet.brc43Derive({
  securityLevel: 2, protocolName: 'bad!name', keyId: '1',
  counterparty: 'self', forSelf: false, wantPrivate: false, privateKey: priv1,
}).status, 'invalid-format');
assert.equal(wallet.brc43Derive({
  securityLevel: 2, protocolName: 'admin secret', keyId: '1',
  counterparty: 'self', forSelf: false, wantPrivate: false, privateKey: priv1,
}).status, 'invalid-format');

/* 2. BRC-77 Signed Messages */
const kid77a = new Uint8Array(32).fill(0x11);
const kid77d = new Uint8Array(32).fill(0x22);
const msg77a = utf8('hello brc77 anyone');
const msg77d = utf8('hello brc77 designated');

const s77a = wallet.brc77Sign({ signerPriv: priv1, keyId: kid77a, message: msg77a });
assert.equal(s77a.status, 'ok');
console.log('brc77_anyone_env', toHex(s77a.envelope));
const v77a = wallet.brc77Verify(s77a.envelope, msg77a);
assert.equal(v77a.status, 'ok');
assert.equal(toHex(v77a.signerPub), toHex(pub1));
const badMsg = msg77a.slice(); badMsg[0] ^= 0x01;
assert.equal(wallet.brc77Verify(s77a.envelope, badMsg).status, 'crypto-invalid');

const s77d = wallet.brc77Sign({ signerPriv: priv1, verifierPub: pub2, keyId: kid77d, message: msg77d });
assert.equal(s77d.status, 'ok');
console.log('brc77_desig_env', toHex(s77d.envelope));
const v77d = wallet.brc77Verify(s77d.envelope, msg77d, priv2);
assert.equal(v77d.status, 'ok');
assert.equal(toHex(v77d.signerPub), toHex(pub1));
assert.equal(wallet.brc77Verify(s77d.envelope, msg77d, priv42).status, 'wrong-recipient');

/* 3. BRC-78 Encrypted Messages (BRC-78 forbids well-known anyone key 1) */
const priv7 = new Uint8Array(32); priv7[31] = 7;
const kid78 = new Uint8Array(32).fill(0x33);
const iv78 = new Uint8Array(32).fill(0x44);
const pt78 = utf8('secret brc78 payload');
assert.equal(wallet.brc78Encrypt({
  senderPriv: priv1, recipientPub: pub2, keyId: kid78, iv: iv78, plaintext: pt78,
}).status, 'crypto-invalid');
const e78 = wallet.brc78Encrypt({
  senderPriv: priv2, recipientPub: pub42, keyId: kid78, iv: iv78, plaintext: pt78,
});
assert.equal(e78.status, 'ok');
console.log('brc78_env', toHex(e78.envelope));
const d78 = wallet.brc78Decrypt(e78.envelope, priv42);
assert.equal(d78.status, 'ok');
assert.equal(toHex(d78.senderPub), toHex(pub2));
assert.equal(toHex(d78.plaintext), toHex(pt78));
console.log('brc78_pt', toHex(d78.plaintext));

assert.equal(wallet.brc78Decrypt(e78.envelope, priv7).status, 'wrong-recipient');
const badEnv = e78.envelope.slice(); badEnv[badEnv.length - 1] ^= 0x01;
assert.equal(wallet.brc78Decrypt(badEnv, priv42).status, 'auth-failed');

/* 4. BRC-100 Scoped Working-Set Lifecycle */
const parentTxid = fromHex('e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
const draftTx = fromHex(
  '0200000001e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0000000000ffffffff' +
  '0194110000000000001976a914362995a6e6922a04e0b832a80bc56c33709a42d288ac00000000'
);
const inputBeef = fromHex(
  '0200beef01fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100' +
  '249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b120101000200000001000000000000' +
  '0000000000000000000000000000000000000000000000000000ffffffff020101ffffffff018813000000000000' +
  '1976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000'
);
const anchorId = fromHex('3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938');
const header = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000'
);
const parentScript = fromHex('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
const unlockSig = fromHex(
  '47304402205bfc87225def04ac4813b81b6f9daf9b8baf8aa37f054709204108d1d0b00310022073fe8f971caaaa42' +
  '7782e471ae1e351769bb945afa9f77485163181fce0618204121025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e' +
  '0330e39ce92bddedcac4f9bc'
);
const atomicBeef = fromHex(
  '01010101c1c1007680b64313159b61c7bc8947ffb5ff504e1c576d9dd1b1624e6a7052c80200beef01fde8030102' +
  '0002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100249a6c5c967b9301d88b' +
  'b7f67ef6749668571e71eb103c45ee069f46842b4b12020100020000000100000000000000000000000000000000' +
  '00000000000000000000000000000000ffffffff020101ffffffff0188130000000000001976a9145dedfbf9ea59' +
  '9dd4e3ca6a80b333c472fd0b3f6988ac00000000000200000001e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8fa' +
  'f11efc597f01a1494e0c6ffa000000006a47304402207fb89d235560d61c5c15d2d317468c837c6e370f7665cd01' +
  '36eeeaece1db7bd402207d0aa1f5fa1ff11a3f0fbcb9c1aa5351e2dfd590e22621dd272cbbf7d72024a64121025c' +
  'bdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bcffffffff02b80b0000000000001976' +
  'a91400d906c5dda8e97ca9368f5042d286dcd4fb9e2588acdc05000000000000015100000000'
);
const senderPub = fromHex('02e22fbe15c0af8ccc5780c0735f84dbe9a790badee8245c06c7ca37331cb36980');

const spvBeef = {
  mode: 'beef', baseHeight: 1000n, anchor: { height: 1000n, id: anchorId },
  headers: [header], flags: 25, scriptWork: 4096, minimumFee: 0n, finality: null,
};
const spvAtomic = { ...spvBeef, mode: 'atomic' };
const subject = { txid: parentTxid, vout: 0, satoshis: 5000n };
const pageFor = (row, spv = spvBeef) => wallet.pageBeef({ rows: [row], beef: inputBeef, spv });
const packet = pageFor(subject);
assert.equal(packet.status, 'ok');
assert.deepEqual(packet.beef, inputBeef);
console.log('page_beef', toHex(packet.beef));
assert.deepEqual(pageFor(subject, { canonicalHeaders: [{ height: 1000n, id: anchorId, header }] }).beef, inputBeef);
for (const patch of [{ satoshis: 5001n }, { vout: 1 }, { txid: new Uint8Array(32) }])
  assert.equal(pageFor({ ...subject, ...patch }).status, 'invalid-receipt');
assert.notEqual(pageFor(subject, { ...spvBeef, anchor: null }).status, 'ok');

const initState = {
  ...wallet.emptyWalletState(),
  outputs: [{
    txid: parentTxid, vout: 0, satoshis: 5000n, lockingScript: parentScript,
    basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
  }],
};

const commonCreate = {
  draftTx, inputBeef, spv: spvBeef,
  sources: [{ txid: parentTxid, outputs: [{ satoshis: 5000n, lockingScript: parentScript }] }],
  reserved: [{ txid: parentTxid, vout: 0 }],
  newOutputs: [{ outputIndex: 0, basket: 'change-basket', tags: ['chg'], customInstructions: null }],
};

/* 4a. create -> dup/conflict negatives -> abort -> sign rejected */
const cAbort = wallet.createAction({ ...commonCreate, state: initState, reference: 'ref-abort-01' });
assert.equal(cAbort.status, 'ok');
const abortResult = wallet.signableTransaction({ state: cAbort.nextStateBytes, inputBeef, spv: spvBeef });
assert.equal(abortResult.status, 'ok');
const abortDraft = abortResult.signableTransaction;
assert.deepEqual(wallet.atomicSubject(abortDraft.tx).rawTx, draftTx);
console.log('abort_partial', toHex(abortDraft.tx));
console.log('create_abort_state', toHex(cAbort.nextStateBytes));
console.log('create_abort_events', toHex(encodeEvents(cAbort.events)));

assert.equal(wallet.createAction({
  ...commonCreate, state: cAbort.nextStateBytes, reference: abortDraft.reference,
}).status, 'duplicate-reference');
assert.equal(wallet.createAction({
  ...commonCreate, state: cAbort.nextStateBytes, reference: 'ref-conflict-02',
}).status, 'outpoint-reserved');

const ab = wallet.abortAction(cAbort.nextStateBytes, abortDraft.reference);
assert.equal(ab.status, 'ok');
assert.equal(wallet.signableTransaction({ state: ab.nextStateBytes, inputBeef, spv: spvBeef }).status, 'bad-argument');
console.log('abort_state', toHex(ab.nextStateBytes));

assert.equal(wallet.signAction({
  state: ab.nextStateBytes, reference: abortDraft.reference,
  spends: [{ inputIndex: 0, unlockingScript: unlockSig }], spv: spvBeef,
}).status, 'released-reference');

/* 4b. create -> tampered sig rejected -> signAction ok -> re-sign rejected */
const cAlpha = wallet.createAction({ ...commonCreate, state: ab.nextStateBytes, reference: 'ref-alpha-01' });
assert.equal(cAlpha.status, 'ok');
const alphaResult = wallet.signableTransaction({ state: cAlpha.nextStateBytes, inputBeef, spv: spvBeef });
assert.equal(alphaResult.status, 'ok');
const alphaDraft = alphaResult.signableTransaction;
assert.deepEqual(wallet.atomicSubject(alphaDraft.tx).rawTx, draftTx);
console.log('alpha_partial', toHex(alphaDraft.tx));
console.log('create_alpha_state', toHex(cAlpha.nextStateBytes));

const badUnlock = unlockSig.slice(); badUnlock[7] ^= 0x01;
assert.equal(wallet.signAction({
  state: cAlpha.nextStateBytes, reference: alphaDraft.reference,
  spends: [{ inputIndex: 0, unlockingScript: badUnlock }], spv: spvBeef,
}).status, 'script-invalid');

const signed = wallet.signAction({
  state: cAlpha.nextStateBytes, reference: alphaDraft.reference,
  spends: [{ inputIndex: 0, unlockingScript: unlockSig }], spv: spvBeef,
});
assert.equal(signed.status, 'ok');
assert.equal(wallet.signableTransaction({ state: signed.nextStateBytes, inputBeef, spv: spvBeef }).status, 'bad-argument');
assert.equal(signed.fee, 500n);
console.log('sign_txid', toHex(signed.txid));
console.log('sign_fee', signed.fee.toString());
console.log('sign_tx', toHex(signed.signedTx));
console.log('sign_state', toHex(signed.nextStateBytes));
console.log('sign_events', toHex(encodeEvents(signed.events)));
const delivered = wallet.actionBeef({ rawTx: signed.signedTx, inputBeef, spv: spvBeef });
assert.equal(delivered.status, 'ok');
assert.deepEqual(delivered.tx.slice(4, 36), signed.txid);
assert.deepEqual(wallet.atomicSubject(delivered.tx).rawTx, signed.signedTx);
assert.notDeepEqual(delivered.tx, alphaDraft.tx);
console.log('sign_atomic', toHex(delivered.tx));

assert.equal(wallet.signAction({
  state: signed.nextStateBytes, reference: alphaDraft.reference,
  spends: [{ inputIndex: 0, unlockingScript: unlockSig }], spv: spvBeef,
}).status, 'invalid-transition');

/* 4c. internalizeAction */
const specs = [
  {
    outputIndex: 0, protocol: 'wallet-payment',
    derivationPrefix: 'pref01', derivationSuffix: 'suff02', senderIdentityKey: senderPub,
  },
  {
    outputIndex: 1, protocol: 'basket-insertion',
    basket: 'tokens-basket', customInstructions: '{"memo":"verified"}', tags: ['asset-tag'],
  },
];
const intern = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv: priv42, outputs: specs, spv: spvAtomic,
});
assert.equal(intern.status, 'ok');
console.log('intern_txid', toHex(intern.txid));
console.log('intern_state', toHex(intern.nextStateBytes));
console.log('intern_events', toHex(encodeEvents(intern.events)));

const releaseBasket = 'tokens assets';
const releasable = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv: priv42, spv: spvAtomic,
  outputs: [specs[0], { ...specs[1], basket: releaseBasket }],
});
assert.equal(releasable.status, 'ok');
const release = { state: releasable.nextStateBytes, txid: releasable.txid, vout: 1, basket: releaseBasket };
assert.equal(wallet.relinquishOutput({ ...release, basket: 'other tokens' }).status, 'invalid-transition');
assert.equal(wallet.relinquishOutput({ ...release, vout: 2 }).status, 'invalid-transition');
assert.equal(wallet.relinquishOutput({ ...release, basket: 'default' }).status, 'bad-argument');
const relinquished = wallet.relinquishOutput(release);
assert.equal(relinquished.status, 'ok');
assert.deepEqual(relinquished.nextState.outputs, releasable.nextState.outputs.map(row =>
  row.vout === release.vout ? { ...row, basket: null } : row));
assert.equal(relinquished.nextState.outputs.find(row => row.vout === release.vout).status, 'unspent');
assert.equal(wallet.relinquishOutput({ ...release, state: relinquished.nextStateBytes }).status, 'invalid-transition');
console.log('relinquished_state', toHex(relinquished.nextStateBytes));

assert.equal(wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv: priv42, outputs: specs,
  spv: { ...spvAtomic, anchor: null },
}).status, 'untrusted-anchor');
assert.equal(wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv: priv42,
  outputs: [{
    outputIndex: 0, protocol: 'wallet-payment',
    derivationPrefix: 'pref01', derivationSuffix: 'wrong-suffix', senderIdentityKey: senderPub,
  }],
  spv: spvAtomic,
}).status, 'brc29-mismatch');

assert.deepEqual(wallet.atomicSubject(atomicBeef).rawTx, atomicBeef.slice(205));
assert.equal(wallet.atomicSubject(atomicBeef.slice(0, -1)).status, 'bad-argument');
const historyRows = Array.from({ length: 11 }, (_, i) => ({
  txid: Uint8Array.of(i, ...new Uint8Array(31)), satoshis: BigInt(i + 1), labels: i % 2 ? ['pay', 'odd'] : ['pay'],
}));
const historyRequest = { permission: 'authorized', rows: historyRows, labels: ['pay', 'odd'] };
for (const [offset, labelQueryMode, total, ids] of [
  [0, 'any', 11, [0,1,2,3,4,5,6,7,8,9]], [10, 'any', 11, [10]], [0, 'all', 5, [1,3,5,7,9]],
]) {
  const page = wallet.listActions({ ...historyRequest, offset, labelQueryMode });
  assert.equal(page.total, total);
  assert.deepEqual(page.rows.map(row => row.txid[0]), ids);
}
assert.equal(wallet.listActions({ ...historyRequest, labels: [] }).total, 11);
assert.equal(wallet.listActions({ ...historyRequest, permission: 'denied' }).status, 'permission-denied');
assert.equal(wallet.listActions({ ...historyRequest, offset: -1 }).status, 'bad-argument');

/* 4d. listOutputs */
const rows = [
  { txid: intern.txid, vout: 0, basket: 'default', tags: [], satoshis: 3000n, spendable: true, createdAt: 100n },
  { txid: intern.txid, vout: 1, basket: 'tokens-basket', tags: ['asset-tag'], satoshis: 1500n, spendable: true, createdAt: 101n },
];
const listed = wallet.listOutputs({
  permission: 'authorized', tagMode: 'any', limit: 100, offset: 0, basket: 'default', tags: [], rows,
});
assert.equal(listed.status, 'ok');
assert.equal(listed.total, 1);
assert.equal(listed.satoshis, 3000n);
console.log('list_out', toHex(encodeListResult(listed)));
const eleven = Array.from({ length: 11 }, (_, vout) => ({ ...rows[0], vout }));
for (const offset of [0, 10]) {
  const page = wallet.listOutputs({ permission: 'authorized', basket: 'default', rows: eleven, offset });
  assert.equal(page.total, 11);
  assert.equal(page.rows.length, offset === 0 ? 10 : 1);
  console.log('list_page_' + offset, toHex(encodeListResult(page)));
}

const directional = Array.from({ length: 6 }, (_, i) => ({
  ...rows[0], vout: i === 5 ? 0 : i, spendable: i !== 4, createdAt: BigInt(100 + i),
  tags: [i === 3 ? 'other' : 'pay'], satoshis: BigInt(3000 + i),
}));
for (const offset of [-1, -2]) {
  const page = wallet.listOutputs({ basket: 'default', tagMode: 'all', tags: ['pay'], rows: directional, offset, limit: 2 });
  assert.equal(page.total, 3);
  assert.equal(page.satoshis, 9003n);
  assert.deepEqual(page.rows.map(r => r.vout), offset === -1 ? [2, 1] : [1, 0]);
  console.log(offset === -1 ? 'list_minus_one' : 'list_minus_two', toHex(encodeListResult(page)));
}
for (const offset of [4294967296, -4294967297, 0.5])
  assert.equal(wallet.listOutputs({ rows, offset }).status, 'bad-argument');

assert.equal(wallet.listOutputs({
  permission: 'denied', tagMode: 'any', limit: 100, offset: 0, basket: 'default', tags: [], rows,
}).status, 'permission-denied');
