import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc29/consumer.mjs <pkg-index.mjs> <vectors.json>')
  process.exit(2)
}

const pkg = await import(pathToFileURL(pkgIndex).href)
const core = { ...pkg.consumer, ...pkg.wallet }
const v = JSON.parse(readFileSync(vectorsPath, 'utf8'))

function hex(s) {
  return Uint8Array.from(Buffer.from(s, 'hex'))
}
function eqBytes(a, b) {
  return a && b && a.length === b.length && a.every((x, i) => x === b[i])
}
function req(cond, msg) {
  if (!cond) {
    console.error('FAIL', msg)
    process.exit(1)
  }
}

let count = 0
function pass(id) {
  console.log('PASS', id)
  count++
}

const senderPriv = hex(v.sender_priv_hex)
const senderPub = hex(v.sender_pub_hex)
const receiverPriv = hex(v.receiver_priv_hex)
const receiverPub = hex(v.receiver_pub_hex)
const anyonePub = hex(v.anyone_pub_hex)
const expectedStdPub = hex(v.expected_std_pub_hex)
const expectedStdLock = hex(v.expected_std_lock_hex)
const paymentAtomic = hex(v.payment_atomic_hex)
const paymentTxid = hex(v.payment_txid_hex)
const brc197Atomic = hex(v.brc197_atomic_hex)
const nmPrefixAtomic = hex(v.nm_prefix_atomic_hex)
const nmPrefixTxid = hex(v.nm_prefix_txid_hex)
const nmNonAnyoneAtomic = hex(v.nm_non_anyone_atomic_hex)
const nmNonAnyoneTxid = hex(v.nm_non_anyone_txid_hex)
const anyoneAtomic = hex(v.anyone_atomic_hex)
const anyoneTxid = hex(v.anyone_txid_hex)
const unicodeAtomic = hex(v.unicode_atomic_hex)
const unicodeTxid = hex(v.unicode_txid_hex)
const multiAtomic = hex(v.multi_atomic_hex)
const multiTxid = hex(v.multi_txid_hex)
const spendDraftTx = hex(v.spend_draft_tx_hex)
const spendDestLock = hex(v.spend_dest_lock_hex)

const baseSpv = {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: hex(v.id_1000_hex) },
  headers: [hex(v.header_1000_hex)],
  flags: 29,
  scriptWork: 200,
  minimumFee: 1n,
}

const emptyState = { version: 1, drafts: [], released: [], outputs: [], noSendTxids: [] }

// 1. brc29-public-derive-ok (R004/R005)
const pubDer = core.brc43Derive({
  securityLevel: 2,
  protocolName: '3241645161d8',
  keyId: 'pay-std-1 out-0',
  privateKey: senderPriv,
  counterparty: receiverPub,
  forSelf: false,
  wantPrivate: false,
})
req(pubDer.status === 'ok' && eqBytes(pubDer.publicKey, expectedStdPub), 'brc29-public-derive-ok')
pass('brc29-public-derive-ok')

// 2. brc29-private-derive-denied (R006 / BRC-44)
const privDer = core.brc43Derive({
  securityLevel: 2,
  protocolName: '3241645161d8',
  keyId: 'pay-std-1 out-0',
  privateKey: receiverPriv,
  counterparty: senderPub,
  forSelf: true,
  wantPrivate: true,
})
req(privDer.status === 'permission-denied', `brc29-private-derive-denied got ${privDer.status}`)
pass('brc29-private-derive-denied')

// 3. brc29-untrusted-anchor-rejected (R018/R020)
const untrusted = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: { ...baseSpv, anchor: null },
})
req(untrusted.status === 'untrusted-anchor', `brc29-untrusted-anchor-rejected got ${untrusted.status}`)
pass('brc29-untrusted-anchor-rejected')

// 4. brc29-wrong-suffix-rejected (R019)
const badSuf = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-WRONG', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(badSuf.status === 'brc29-mismatch', `brc29-wrong-suffix-rejected got ${badSuf.status}`)
pass('brc29-wrong-suffix-rejected')

// 5. brc29-wrong-sender-rejected (R019)
const badSnd = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: anyonePub }],
  spv: baseSpv,
})
req(badSnd.status === 'brc29-mismatch', `brc29-wrong-sender-rejected got ${badSnd.status}`)
pass('brc29-wrong-sender-rejected')

// 6. brc29-wrong-index-rejected (R010/R015)
const badIdx = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 1, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(badIdx.status === 'brc29-mismatch', `brc29-wrong-index-rejected got ${badIdx.status}`)
const oobIdx = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 9, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(oobIdx.status === 'bad-argument', `brc29-oob-index got ${oobIdx.status}`)
pass('brc29-wrong-index-rejected')

// 7. brc29-empty-prefix-rejected & brc29-empty-suffix-rejected (R004/R014)
const emptyPre = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: '', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(emptyPre.status === 'invalid-format', `brc29-empty-prefix-rejected got ${emptyPre.status}`)
pass('brc29-empty-prefix-rejected')

const emptySuf = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: '', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(emptySuf.status === 'invalid-format', `brc29-empty-suffix-rejected got ${emptySuf.status}`)
pass('brc29-empty-suffix-rejected')

// 8. brc29-brc197-fixed-child-rejected (R003 MUST_NOT)
const brc197 = core.internalizeAction({
  state: emptyState,
  atomicBeef: brc197Atomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'brc197', derivationSuffix: 'authority', senderIdentityKey: anyonePub }],
  spv: baseSpv,
})
req(brc197.status === 'invalid-format', `brc29-brc197-fixed-child-rejected got ${brc197.status}`)
pass('brc29-brc197-fixed-child-rejected')

// 9. brc29-nearmiss-prefix-brc197-only-ok (0029.md:56-58)
const nmPre = core.internalizeAction({
  state: emptyState,
  atomicBeef: nmPrefixAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'brc197', derivationSuffix: 'out1', senderIdentityKey: anyonePub }],
  spv: baseSpv,
})
req(nmPre.status === 'ok' && eqBytes(nmPre.txid, nmPrefixTxid), `brc29-nearmiss-prefix-brc197-only-ok got ${nmPre.status}`)
pass('brc29-nearmiss-prefix-brc197-only-ok')

// 10. brc29-nearmiss-authority-non-anyone-ok (0029.md:56-58)
const nmNonAny = core.internalizeAction({
  state: emptyState,
  atomicBeef: nmNonAnyoneAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'brc197', derivationSuffix: 'authority', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(nmNonAny.status === 'ok' && eqBytes(nmNonAny.txid, nmNonAnyoneTxid), `brc29-nearmiss-authority-non-anyone-ok got ${nmNonAny.status}`)
pass('brc29-nearmiss-authority-non-anyone-ok')

// 11. brc29-anyone-1g-ordinary-ok (R007)
const anyOk = core.internalizeAction({
  state: emptyState,
  atomicBeef: anyoneAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-any', derivationSuffix: '1', senderIdentityKey: anyonePub }],
  spv: baseSpv,
})
req(anyOk.status === 'ok' && eqBytes(anyOk.txid, anyoneTxid), `brc29-anyone-1g-ordinary-ok got ${anyOk.status}`)
pass('brc29-anyone-1g-ordinary-ok')

// 12. brc29-unicode-and-b64looking-text-ok (R014)
const uniOk = core.internalizeAction({
  state: emptyState,
  atomicBeef: unicodeAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'AAF/gP8=', derivationSuffix: 'café-支払', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(uniOk.status === 'ok' && eqBytes(uniOk.txid, unicodeTxid), `brc29-unicode-and-b64looking-text-ok got ${uniOk.status}`)
pass('brc29-unicode-and-b64looking-text-ok')

// 13. brc29-multi-output-dup-index-rejected (R015)
const dupIdx = core.internalizeAction({
  state: emptyState,
  atomicBeef: multiAtomic,
  walletPriv: receiverPriv,
  outputs: [
    { outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-multi', derivationSuffix: 's0', senderIdentityKey: senderPub },
    { outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-multi', derivationSuffix: 's0', senderIdentityKey: senderPub },
  ],
  spv: baseSpv,
})
req(dupIdx.status === 'bad-argument', `brc29-multi-output-dup-index-rejected got ${dupIdx.status}`)
pass('brc29-multi-output-dup-index-rejected')

// 14. brc29-multi-output-ok (R002/R015)
const multiOk = core.internalizeAction({
  state: emptyState,
  atomicBeef: multiAtomic,
  walletPriv: receiverPriv,
  outputs: [
    { outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-multi', derivationSuffix: 's0', senderIdentityKey: senderPub },
    { outputIndex: 1, protocol: 'wallet-payment', derivationPrefix: 'pay-multi', derivationSuffix: 's1', senderIdentityKey: senderPub },
  ],
  spv: baseSpv,
})
req(multiOk.status === 'ok' && eqBytes(multiOk.txid, multiTxid), `brc29-multi-output-ok got ${multiOk.status}`)
const mbal = core.balanceBreakdown(multiOk.nextStateBytes, 'default')
req(mbal.status === 'ok' && mbal.confirmed === 0n && mbal.pending === 4500n, 'multi_balance')
pass('brc29-multi-output-ok')

// 15. brc29-internalize-ok + replay-rejected (R008/R019)
const intOk = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(intOk.status === 'ok' && eqBytes(intOk.txid, paymentTxid) && intOk.events.length === 1 && intOk.events[0].kind === 'store-internalized', 'brc29-internalize-ok')
const bal1 = core.balanceBreakdown(intOk.nextStateBytes, 'default')
req(bal1.status === 'ok' && bal1.confirmed === 0n && bal1.pending === 5000n, 'bal_5000')
pass('brc29-internalize-ok')

const replay = core.internalizeAction({
  state: intOk.nextStateBytes,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(replay.status === 'bad-argument', `brc29-replay-rejected got ${replay.status}`)
pass('brc29-replay-rejected')

// 16. brc29-synthetic-5bytes-rejected-as-beef (R018)
const syn5 = core.internalizeAction({
  state: emptyState,
  atomicBeef: Uint8Array.from([0, 1, 127, 128, 255]),
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(syn5.status !== 'ok', 'brc29-synthetic-5bytes-rejected-as-beef')
pass('brc29-synthetic-5bytes-rejected-as-beef')

// 17. brc29-restart-and-spend-ok (R006/R008/R019)
const persistedState = Uint8Array.from(intOk.nextStateBytes)
const childPriv = core.brc42DerivePrivate(receiverPriv, senderPub, '2-3241645161d8-pay-std-1 out-0')
req(childPriv.status === 'ok', 'brc42DerivePrivate')
const childPub = core.publicKeyFromPrivate(childPriv.privateKey)
req(childPub.status === 'ok' && eqBytes(childPub.publicKey, expectedStdPub), 'childPub match')

const decAtomic = core.decodeAtomicBeef(paymentAtomic)
req(decAtomic.status === 'ok', `decodeAtomicBeef got ${decAtomic.status}`)

const beefSpv = { ...baseSpv, mode: 'beef' }
const created = core.createAction({
  state: persistedState,
  reference: 'brc29-spend-ref-1',
  draftTx: spendDraftTx,
  inputBeef: decAtomic.beef,
  spv: {
    mode: 'beef',
    canonicalHeaders: [{ height: 1000n, id: hex(v.id_1000_hex), header: hex(v.header_1000_hex) }],
    flags: 29,
    scriptWork: 200,
    minimumFee: 1n,
  },
})
req(created.status === 'ok', `createAction got ${created.status}`)

const sh = core.sighashDigest(spendDraftTx, {
  inputIndex: 0,
  sourceSatoshis: 5000n,
  subscript: expectedStdLock,
  sighashScope: 0x41,
})
req(sh.status === 'ok', 'sighash')
const sig = core.ecdsaSign(sh.digest, childPriv.privateKey)
req(sig.status === 'ok', 'ecdsaSign')
const unlock = core.p2pkhUnlockScript(sig.signature, 0x41, childPub.publicKey)
req(unlock.status === 'ok', 'p2pkhUnlockScript')

const signed = core.signAction({
  state: created.nextStateBytes,
  reference: 'brc29-spend-ref-1',
  spends: [{ inputIndex: 0, unlockingScript: unlock.script }],
  spv: beefSpv,
})
req(signed.status === 'ok', `signAction got ${signed.status}`)

const abeef = core.actionBeef({ rawTx: signed.signedTx, inputBeef: decAtomic.beef, spv: beefSpv })
req(abeef.status === 'ok', `actionBeef got ${abeef.status}`)

const verified = core.verifyPayment(abeef.tx, {
  ...baseSpv,
  expectedOutputs: [{ lockingScript: spendDestLock, satoshis: 4500n }],
})
const fee500 = Uint8Array.of(0xf4, 0x01, 0, 0, 0, 0, 0, 0)
req(verified.status === 'ok' && eqBytes(verified.subjectFeeLE, fee500), `verifyPayment got ${verified.status}`)
pass('brc29-restart-and-spend-ok')

// 18. JS boundary cases (R007 literal "anyone", R011/R021 bare base64 string, R013 explicit base64 decode -> internalize)
const litAnyone = core.internalizeAction({
  state: emptyState,
  atomicBeef: paymentAtomic,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-any', derivationSuffix: '1', senderIdentityKey: 'anyone' }],
  spv: baseSpv,
})
req(litAnyone.status === 'bad-argument', `js-literal-anyone-rejected got ${litAnyone.status}`)
pass('js-literal-anyone-rejected')

const bareB64 = core.internalizeAction({
  state: emptyState,
  atomicBeef: Buffer.from(paymentAtomic).toString('base64'),
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(bareB64.status === 'bad-argument', `js-bare-base64-string-rejected got ${bareB64.status}`)
pass('js-bare-base64-string-rejected')

const explicitB64Decoded = Uint8Array.from(Buffer.from(Buffer.from(paymentAtomic).toString('base64'), 'base64'))
const afterB64 = core.internalizeAction({
  state: emptyState,
  atomicBeef: explicitB64Decoded,
  walletPriv: receiverPriv,
  outputs: [{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'pay-std-1', derivationSuffix: 'out-0', senderIdentityKey: senderPub }],
  spv: baseSpv,
})
req(afterB64.status === 'ok' && eqBytes(afterB64.txid, paymentTxid), `js-explicit-b64-decoded-ok got ${afterB64.status}`)
pass('js-explicit-b64-decoded-ok')

console.log(`JS_BRC29_OK count=${count}`)
