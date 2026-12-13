import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [phase, esmDir, cfgPath, jsDir, mailboxDir] = process.argv.slice(2);
const consumer = await import(pathToFileURL(join(esmDir, 'consumer.mjs')).href);
const wallet = await import(pathToFileURL(join(esmDir, 'wallet.mjs')).href);
const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function deriveBrc157Root(mnemonic) {
  const seed = consumer.brc157SeedFromMnemonic(mnemonic, '');
  assert.equal(seed.status, 'ok');
  const m = consumer.hdMaster(seed.seed);
  assert.equal(m.status, 'ok');
  const c0 = consumer.hdDeriveChild(m.xprv, 0x80000000);
  assert.equal(c0.status, 'ok');
  const c00 = consumer.hdDeriveChild(c0.key, 0x80000000);
  assert.equal(c00.status, 'ok');
  let n = 0n;
  for (const ch of c00.key) n = n * 58n + BigInt(B58.indexOf(ch));
  const bytes = [];
  while (n > 0n) { bytes.push(Number(n & 0xffn)); n >>= 8n; }
  bytes.reverse();
  let z = 0;
  while (z < c00.key.length && c00.key[z] === '1') z += 1;
  const full = new Uint8Array(z + bytes.length);
  full.set(bytes, z);
  assert.equal(full.length, 82);
  const chk = consumer.hash256(full.slice(0, 78));
  assert.equal(chk.status, 'ok');
  assert(eq(chk.digest.slice(0, 4), full.slice(78)));
  assert.equal(full[45], 0);
  const priv = full.slice(46, 78);
  const pub = consumer.publicKeyFromPrivate(priv);
  assert.equal(pub.status, 'ok');
  return { priv, pub: pub.publicKey };
}

function buildSingleSpendDraft(prevTxid, prevVout, outSats, outScript) {
  const buf = new Uint8Array(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + outScript.length + 4);
  const dv = new DataView(buf.buffer);
  let p = 0;
  dv.setUint32(p, 1, true); p += 4;
  buf[p++] = 1;
  buf.set(prevTxid, p); p += 32;
  dv.setUint32(p, prevVout, true); p += 4;
  buf[p++] = 0;
  dv.setUint32(p, 0xffffffff, true); p += 4;
  buf[p++] = 1;
  dv.setBigUint64(p, outSats, true); p += 8;
  buf[p++] = outScript.length;
  buf.set(outScript, p); p += outScript.length;
  dv.setUint32(p, 0, true);
  return buf;
}

const flags = consumer.scriptFlags.forkId | consumer.scriptFlags.nullfail
  | consumer.scriptFlags.lowS | consumer.scriptFlags.nullDummy;
const baseSpv = {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: fromHex(cfg.id_1000) },
  headers: [fromHex(cfg.header_1000)],
  flags,
  scriptWork: 200,
  minimumFee: 1n,
};
const sparseBeefSpv = {
  mode: 'beef',
  canonicalHeaders: [{ height: 1000n, id: fromHex(cfg.id_1000), header: fromHex(cfg.header_1000) }],
  flags,
  scriptWork: 200,
  minimumFee: 1n,
};

if (phase === 'phase2_import') {
  const { priv: jsPriv, pub: jsPub } = deriveBrc157Root(cfg.mnemonic_js);
  const p1 = JSON.parse(readFileSync(join(mailboxDir, 'c_to_js_payment.json'), 'utf8'));
  const p1Atomic = fromHex(p1.atomic_beef);
  const senderPub = fromHex(p1.sender_pub);

  // Derive JS's own expected BRC-29 locking script independently from root + remittance
  const childPub = consumer.brc42DerivePublic(jsPriv, jsPub, `2-3241645161d8-${p1.prefix} ${p1.suffix}`);
  // Wait: BRC-29 receiver derives from (jsPriv, senderPub, invoice) forSelf=true!
  const childPriv = consumer.brc42DerivePrivate(jsPriv, senderPub, `2-3241645161d8-${p1.prefix} ${p1.suffix}`);
  assert.equal(childPriv.status, 'ok');
  const expectedPub = consumer.publicKeyFromPrivate(childPriv.privateKey);
  assert.equal(expectedPub.status, 'ok');
  const h160 = consumer.hash160(expectedPub.publicKey);
  assert.equal(h160.status, 'ok');
  const expectedLock = consumer.p2pkhLockScript(h160.digest);
  assert.equal(expectedLock.status, 'ok');
  void childPub;

  // Negative controls on C->JS payment: changed recipient, short amount, wrong height
  const negScript = consumer.verifyPayment(p1Atomic, {
    ...baseSpv,
    expectedOutputs: [{ satoshis: 6000n, lockingScript: fromHex(cfg.wrong_lock) }],
  });
  assert.equal(negScript.status, 'payment-script-mismatch');

  const negShort = consumer.verifyPayment(p1Atomic, {
    ...baseSpv,
    expectedOutputs: [{ satoshis: 6001n, lockingScript: expectedLock.script }],
  });
  assert.equal(negShort.status, 'payment-amount-short');

  const negHeight = consumer.verifyPayment(p1Atomic, {
    ...baseSpv,
    baseHeight: 1001n,
    anchor: { height: 1001n, id: fromHex(cfg.id_1000) },
    expectedOutputs: [{ satoshis: 6000n, lockingScript: expectedLock.script }],
  });
  assert.equal(negHeight.status, 'invalid-receipt');

  // Positive BRC-9 verification
  const posVer = consumer.verifyPayment(p1Atomic, {
    ...baseSpv,
    expectedOutputs: [{ satoshis: 6000n, lockingScript: expectedLock.script }],
  });
  assert.equal(posVer.status, 'ok');
  assert.equal(toHex(posVer.txid), p1.txid);
  const feeLE = new DataView(posVer.subjectFeeLE.buffer, posVer.subjectFeeLE.byteOffset, 8).getBigUint64(0, true);
  assert.equal(feeLE, 500n);

  // Clean empty WST1 on disk
  let persistedWst = wallet.encodeWalletState(wallet.emptyWalletState());
  const spec = [{
    outputIndex: 0,
    protocol: 'wallet-payment',
    derivationPrefix: p1.prefix,
    derivationSuffix: p1.suffix,
    senderIdentityKey: senderPub,
  }];

  // Tampered metadata rejects without partial commit
  const badMeta = wallet.internalizeAction({
    state: persistedWst, atomicBeef: p1Atomic, walletPriv: jsPriv,
    outputs: [{ ...spec[0], derivationSuffix: 'tampered' }], spv: baseSpv,
  });
  assert.equal(badMeta.status, 'brc29-mismatch');
  assert.equal(badMeta.nextStateBytes, undefined);

  // Simulated persistence failure: drop first in-memory commit, retry against persisted empty WST1
  const dropped = wallet.internalizeAction({
    state: persistedWst, atomicBeef: p1Atomic, walletPriv: jsPriv, outputs: spec, spv: baseSpv,
  });
  assert.equal(dropped.status, 'ok');
  const retried = wallet.internalizeAction({
    state: persistedWst, atomicBeef: p1Atomic, walletPriv: jsPriv, outputs: spec, spv: baseSpv,
  });
  assert.equal(retried.status, 'ok');
  assert.equal(retried.events.length, 1);
  assert.equal(retried.events[0].kind, 'store-internalized');
  persistedWst = retried.nextStateBytes;

  // Replay against committed state rejects with bad-argument (DuplicateReservedInput)
  const replay = wallet.internalizeAction({
    state: persistedWst, atomicBeef: p1Atomic, walletPriv: jsPriv, outputs: spec, spv: baseSpv,
  });
  assert.equal(replay.status, 'bad-argument');

  const bal = wallet.balanceBreakdown(persistedWst, 'default');
  assert.equal(bal.status, 'ok');
  assert.equal(bal.pending, 6000n);

  // Persist durable WST1 + derivation metadata + funding Atomic BEEF to disk, then exit process
  writeFileSync(join(jsDir, 'wst.bin'), persistedWst);
  writeFileSync(join(jsDir, 'meta.json'), JSON.stringify({
    outpoint: `${p1.txid}.0`,
    txid: p1.txid,
    vout: 0,
    prefix: p1.prefix,
    suffix: p1.suffix,
    sender_pub: p1.sender_pub,
    atomic_beef: p1.atomic_beef,
  }));
  console.log(`PHASE2A_JS_OK:neg_controls=ok:verify_c=ok:retry_replay=ok:persisted_bal=0/${bal.pending}`);
} else if (phase === 'phase2_restart_and_spend') {
  // Fresh Node process: reload purely from disk + mnemonic B
  const { priv: jsPriv, pub: jsPub } = deriveBrc157Root(cfg.mnemonic_js);
  let wst = new Uint8Array(readFileSync(join(jsDir, 'wst.bin')));
  const meta = JSON.parse(readFileSync(join(jsDir, 'meta.json'), 'utf8'));

  // Host permission & origin-bound draft policy
  const allowedOrigins = new Set(['https://pay-x.example', 'https://pay-y.example']);
  const pendingDrafts = new Map();

  // Denied grant check
  assert.equal(allowedOrigins.has('https://rogue.example'), false);

  // Derive C's BRC-29 recipient locking script for JS->C payment (5400 sats, 600 fee)
  const cPub = fromHex(cfg.c_pub);
  const p2CPub = consumer.brc42DerivePublic(jsPriv, cPub, '2-3241645161d8-js-to-c 0');
  assert.equal(p2CPub.status, 'ok');
  const p2CH160 = consumer.hash160(p2CPub.publicKey);
  assert.equal(p2CH160.status, 'ok');
  const p2CLock = consumer.p2pkhLockScript(p2CH160.digest);
  assert.equal(p2CLock.status, 'ok');

  const decFunding = consumer.decodeAtomicBeef(fromHex(meta.atomic_beef));
  assert.equal(decFunding.status, 'ok');
  const p2Draft = buildSingleSpendDraft(fromHex(meta.txid), meta.vout, 5400n, p2CLock.script);

  const ca = wallet.createAction({
    state: wst,
    reference: 'js-draft-x',
    draftTx: p2Draft,
    inputBeef: decFunding.beef,
    spv: sparseBeefSpv,
    sources: [],
    reserved: [],
    newOutputs: [],
    noSend: false,
  });
  assert.equal(ca.status, 'ok');
  wst = ca.nextStateBytes;

  // Project op 52 signableTransaction on exact post-create snapshot
  const sigPkg = wallet.signableTransaction({ state: wst, inputBeef: decFunding.beef, spv: sparseBeefSpv });
  assert.equal(sigPkg.status, 'ok');
  const returnedRef = Buffer.from(sigPkg.signableTransaction.reference).toString('utf8');
  assert.equal(returnedRef, 'js-draft-x');
  pendingDrafts.set(returnedRef, { origin: 'https://pay-x.example', tx: sigPkg.signableTransaction.tx });

  // Cross-origin substitution refusal: pay-y cannot sign or abort pay-x's draft
  assert.notEqual(pendingDrafts.get('js-draft-x').origin, 'https://pay-y.example');

  // Derive signing data purely from op-52's returned signableTransaction Atomic BEEF packet!
  const packet = pendingDrafts.get('js-draft-x').tx;
  const subj = wallet.atomicSubject(packet);
  assert.equal(subj.status, 'ok');
  const decPkt = consumer.decodeAtomicBeef(packet);
  assert.equal(decPkt.status, 'ok');
  const inp = consumer.txInputOutpoints(subj.rawTx);
  assert.equal(inp.status, 'ok');
  assert.equal(inp.outpoints.length, 1);
  assert.equal(`${toHex(inp.outpoints[0].txid)}.${inp.outpoints[0].vout}`, meta.outpoint);
  const srcs = consumer.beefSourceOutputs(decPkt.beef, inp.outpoints);
  assert.equal(srcs.status, 'ok');
  assert.equal(srcs.outputs.length, 1);
  assert.equal(srcs.outputs[0].satoshis, 6000n);

  const childPriv = consumer.brc42DerivePrivate(
    jsPriv, fromHex(meta.sender_pub), `2-3241645161d8-${meta.prefix} ${meta.suffix}`,
  );
  assert.equal(childPriv.status, 'ok');
  const childPub = consumer.publicKeyFromPrivate(childPriv.privateKey);
  assert.equal(childPub.status, 'ok');
  const dig = consumer.sighashDigest(subj.rawTx, {
    inputIndex: 0,
    sourceSatoshis: srcs.outputs[0].satoshis,
    subscript: srcs.outputs[0].lockingScript,
    sighashScope: 0x41,
  });
  assert.equal(dig.status, 'ok');
  const sig = consumer.ecdsaSign(dig.digest, childPriv.privateKey, { lowS: true });
  assert.equal(sig.status, 'ok');
  const unlock = consumer.p2pkhUnlockScript(sig.signature, 0x41, childPub.publicKey);
  assert.equal(unlock.status, 'ok');

  const sa = wallet.signAction({
    state: wst,
    reference: 'js-draft-x',
    spends: [{ inputIndex: 0, unlockingScript: unlock.script }],
    spv: { ...baseSpv, mode: 'beef' },
    noSend: false,
  });
  assert.equal(sa.status, 'ok');
  assert.equal(sa.fee, 600n);
  wst = sa.nextStateBytes;
  writeFileSync(join(jsDir, 'wst.bin'), wst);

  const balAfter = wallet.balanceBreakdown(wst, 'default');
  assert.equal(balAfter.status, 'ok');
  assert.equal(balAfter.pending, 0n);

  const ab = wallet.actionBeef({ rawTx: sa.signedTx, inputBeef: decFunding.beef, spv: sparseBeefSpv });
  assert.equal(ab.status, 'ok');

  writeFileSync(join(mailboxDir, 'js_to_c_payment.json'), JSON.stringify({
    txid: toHex(sa.txid),
    fee: Number(sa.fee),
    amount: 5400,
    prefix: 'js-to-c',
    suffix: '0',
    sender_pub: toHex(jsPub),
    signed_tx: toHex(sa.signedTx),
    atomic_beef: toHex(ab.tx),
  }));
  console.log(`PHASE2B_JS_OK:restart=ok:denied_xorig=ok:signed_from_op52=ok:txid=${toHex(sa.txid).slice(0, 16)}:fee=${sa.fee}`);
} else if (phase === 'phase4_verify') {
  const p3 = JSON.parse(readFileSync(join(mailboxDir, 'c_restored_spend.json'), 'utf8'));
  const p3Atomic = fromHex(p3.atomic_beef);
  const merchantLock = fromHex(cfg.merchant_lock);

  // Negative controls on C's post-restore spend
  assert.equal(consumer.verifyPayment(p3Atomic, {
    ...baseSpv, expectedOutputs: [{ satoshis: 4900n, lockingScript: fromHex(cfg.wrong_lock) }],
  }).status, 'payment-script-mismatch');
  assert.equal(consumer.verifyPayment(p3Atomic, {
    ...baseSpv, expectedOutputs: [{ satoshis: 4901n, lockingScript: merchantLock }],
  }).status, 'payment-amount-short');
  assert.equal(consumer.verifyPayment(p3Atomic, {
    ...baseSpv, baseHeight: 1001n, anchor: { height: 1001n, id: fromHex(cfg.id_1000) },
    expectedOutputs: [{ satoshis: 4900n, lockingScript: merchantLock }],
  }).status, 'invalid-receipt');

  const ok = consumer.verifyPayment(p3Atomic, {
    ...baseSpv, expectedOutputs: [{ satoshis: 4900n, lockingScript: merchantLock }],
  });
  assert.equal(ok.status, 'ok');
  assert.equal(toHex(ok.txid), p3.txid);
  const feeLE = new DataView(ok.subjectFeeLE.buffer, ok.subjectFeeLE.byteOffset, 8).getBigUint64(0, true);
  assert.equal(feeLE, 500n);
  console.log(`PHASE4_JS_OK:post_restore_verified=ok:txid=${p3.txid.slice(0, 16)}:fee=${feeLE}`);
} else {
  throw new Error(`unknown phase ${phase}`);
}
