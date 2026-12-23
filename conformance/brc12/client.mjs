// Independent JS & wallet-kit consumer check for BRC-12 end-to-end acceptance.
// Consumes only the public @bendbsv/core and @bendbsv/wallet-kit packages.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as core from '@bendbsv/core/consumer';
import { createLocalKeyProvider, createCompanionSignerDevice } from '@bendbsv/wallet-kit';

const bytes = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest();
const hash256 = (b) => sha(sha(b));
const spkiPub = (sec) => createPublicKey({
  format: 'der',
  type: 'spki',
  key: Buffer.concat([bytes('3036301006072a8648ce3d020106052b8104000a032200'), sec]),
});

const STATUS_NAMES = {
  0: 'ok',
  1: 'bad-argument',
  2: 'bad-byte',
  3: 'truncated',
  4: 'trailing',
  5: 'non-minimal',
  6: 'too-long',
  7: 'unsupported',
  8: 'no-output',
  17: 'resource-limit',
  29: 'invalid-format',
  46: 'frame-bad-magic',
  47: 'frame-bad-version',
  48: 'frame-bad-reserved',
  49: 'frame-txid-mismatch',
  50: 'frame-truncated-header',
  51: 'frame-truncated-payload',
};

const { cases } = JSON.parse(readFileSync(process.argv[2], 'utf8'));

let jsCases = 0;
for (const c of cases) {
  const input = bytes(c.in_hex);
  const wantStatus = STATUS_NAMES[c.status];
  if (c.kind === 'raw') {
    const r = core.inspectRawTx(input);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.txid), c.want_txid, `${c.id}: txid`);
      assert.equal(hex(r.amountLE), c.want_extra, `${c.id}: amountLE`);
    }
  } else if (c.kind === 'outpoints') {
    const r = core.txInputOutpoints(input);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      const rebuilt = Buffer.concat(r.outpoints.map((op) => {
        const idx = Buffer.alloc(4);
        idx.writeUInt32LE(op.vout, 0);
        return Buffer.concat([Buffer.from(op.txid), idx]);
      }));
      assert.equal(hex(rebuilt), c.want_extra, `${c.id}: outpoints`);
    }
  } else if (c.kind === 'frame_encode') {
    const r = core.txFrameEncodeRaw(input);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.frame), c.want_extra, `${c.id}: frame bytes`);
    }
  } else if (c.kind === 'frame_exact' || c.kind === 'frame_stream') {
    const r = c.kind === 'frame_exact'
      ? core.txFrameDecodeExact(input)
      : core.txFrameDecodeStream(input);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.txid), c.want_txid, `${c.id}: frame txid`);
      assert.equal(hex(r.payload), c.want_extra, `${c.id}: frame payload`);
      assert.equal(hex(r.leftover), c.want_left, `${c.id}: frame leftover`);
    }
  } else {
    throw new Error(`unknown kind ${c.kind}`);
  }
  console.log('PASS', c.id);
  jsCases += 1;
}

// JS resource-limit boundary (> 65536 bytes)
const big = new Uint8Array(65537);
assert.equal(core.inspectRawTx(big).status, 'resource-limit', 'js-raw-resource-limit');
assert.equal(core.txFrameDecodeExact(big).status, 'resource-limit', 'js-frame-resource-limit');
assert.equal(core.txFrameEncodeRaw(big).status, 'resource-limit', 'js-frame-encode-resource-limit');
console.log('PASS js-resource-limits');

// Downstream unmodified @bendbsv/wallet-kit consumption:
// Build a real signed transaction via local + companion providers, inspect raw BRC-12 tx,
// wrap in BRC-12 v1 frame, stream-concatenate two frames, decode both and verify OpenSSL sig.
const lockP2pkh = (pub) => Buffer.concat([
  bytes('76a914'), createHash('ripemd160').update(sha(pub)).digest(), bytes('88ac'),
]);
const alicePriv = Buffer.alloc(32); alicePriv[31] = 2;
const bobPriv = Buffer.alloc(32); bobPriv[31] = 3;
const payer = createLocalKeyProvider({ identityPriv: alicePriv });
const providers = [
  ['local', createLocalKeyProvider({ identityPriv: bobPriv })],
  ['companion', createCompanionSignerDevice({ identityPriv: bobPriv, confirmSpend: () => true })],
];

for (const [label, payee] of providers) {
  const pub = payee.derivePublicKey({
    securityLevel: 2, protocolName: '3241645161d8', keyId: 'brc12 frame',
    counterparty: payer.identityPub, forSelf: true,
  });
  const srcScript = lockP2pkh(pub);
  const dstScript = lockP2pkh(payer.identityPub);
  const version = bytes('02000000');
  const prevOut = bytes('102030405060708090a0b0c0d0e0f001112131415161718191a1b1c1d1e1f10201000000');
  const seq = bytes('feffffff');
  const outAmount = bytes('e803000000000000'); // 1000 sats LE
  const outChunk = Buffer.concat([outAmount, Buffer.from([dstScript.length]), dstScript]);
  const locktime = bytes('00000000');
  const draftTx = Buffer.concat([version, bytes('01'), prevOut, bytes('00'), seq, bytes('01'), outChunk, locktime]);

  const signed = payee.signInput({
    draftTx,
    inputIndex: 0,
    sourceSatoshis: 1500n,
    sourceLockingScript: srcScript,
    derivation: {
      securityLevel: 2, protocolName: '3241645161d8', keyId: 'brc12 frame', counterparty: payer.identityPub,
    },
  });
  assert.equal(signed.status, 'ok', `${label}: signInput`);
  const ulen = signed.unlockingScript.length;
  assert(ulen < 0xfd);
  const signedTx = Buffer.concat([
    version, bytes('01'), prevOut, Buffer.from([ulen]), Buffer.from(signed.unlockingScript),
    seq, bytes('01'), outChunk, locktime,
  ]);

  // 1. Inspect raw signed tx through BRC-12 consumer API
  const insp = core.inspectRawTx(signedTx);
  assert.equal(insp.status, 'ok', `${label}: inspectRawTx signed tx`);
  const expectedTxid = hash256(signedTx);
  assert.equal(hex(insp.txid), hex(expectedTxid), `${label}: TXID matches independent double-SHA256`);
  assert.equal(hex(insp.amountLE), hex(outAmount), `${label}: first output LE amount`);

  // 2. Wrap in BRC-12 44-byte frame, verify header fields, decode exact & stream back-to-back
  const enc = core.txFrameEncodeRaw(signedTx);
  assert.equal(enc.status, 'ok', `${label}: txFrameEncodeRaw`);
  assert.equal(enc.frame.length, 44 + signedTx.length, `${label}: 44 + payload length`);
  assert.equal(hex(enc.frame.subarray(0, 8)), 'e3e1f3e802bf0100', `${label}: canonical header prefix`);
  assert.equal(hex(enc.frame.subarray(8, 40)), hex(expectedTxid), `${label}: header internal TXID`);
  assert.equal(new DataView(enc.frame.buffer, enc.frame.byteOffset + 40, 4).getUint32(0, false), signedTx.length);

  const decExact = core.txFrameDecodeExact(enc.frame);
  assert.equal(decExact.status, 'ok', `${label}: txFrameDecodeExact`);
  assert.equal(hex(decExact.payload), hex(signedTx), `${label}: exact payload roundtrip`);
  assert.equal(decExact.leftover.length, 0, `${label}: exact leftover empty`);

  // Stream decode of two concatenated frames
  const streamBuf = Buffer.concat([Buffer.from(enc.frame), Buffer.from(enc.frame)]);
  const first = core.txFrameDecodeStream(streamBuf);
  assert.equal(first.status, 'ok', `${label}: stream frame 1`);
  assert.equal(hex(first.leftover), hex(enc.frame), `${label}: stream leftover is frame 2`);
  const second = core.txFrameDecodeExact(first.leftover);
  assert.equal(second.status, 'ok', `${label}: stream frame 2 exact`);
  assert.equal(hex(second.payload), hex(signedTx), `${label}: frame 2 payload`);

  // Verify the unlocking script extracted from the decoded frame verifies under OpenSSL
  const ulk = Buffer.from(signed.unlockingScript);
  const preimage = Buffer.concat([
    version, hash256(prevOut), hash256(seq), prevOut, Buffer.from([srcScript.length]), srcScript,
    bytes('dc05000000000000'), seq, hash256(outChunk), locktime, bytes('41000000'),
  ]);
  assert(verify('sha256', sha(preimage), spkiPub(pub), ulk.subarray(1, ulk[0])), `${label}: OpenSSL verify`);
  console.log(`PASS wallet-${label}`);
}

console.log(`WALLET_BRC12_OK js_cases=${jsCases} providers=local,companion`);
