import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('Usage: node client.mjs <js_pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'index.mjs')).href);
const brc69 = core.wallet.linkage;

const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const biTo32 = (x) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');

let cases = 0;

// 1. Proof-Type 0 empty payload -> OK, explicitly unverified
const z0 = brc69.parseSpecificProofEnvelope(Uint8Array.of(0));
assert.equal(z0.status, 'ok');
assert.equal(z0.proofType, 0);
assert.equal(z0.verifiedProof, false);
cases++;

// 2. Empty envelope rejected
assert.notEqual(brc69.parseSpecificProofEnvelope(new Uint8Array(0)).status, 'ok');
cases++;

// 3. Proof-Type 0 with non-empty payload rejected
assert.notEqual(brc69.parseSpecificProofEnvelope(Uint8Array.of(0, 1)).status, 'ok');
assert.notEqual(brc69.parseSpecificProofEnvelope(Uint8Array.of(0, 0)).status, 'ok');
cases++;

// 4. Reserved Proof-Types 1..255 rejected with unsupported
for (const tag of [1, 2, 127, 254, 255]) {
  const res = brc69.parseSpecificProofEnvelope(Uint8Array.of(tag));
  assert.equal(res.status, 'unsupported', `tag ${tag} should be unsupported, got ${res.status}`);
  const res2 = brc69.parseSpecificProofEnvelope(Uint8Array.of(tag, 0xde, 0xad));
  assert.equal(res2.status, 'unsupported');
}
cases++;

// 5. Counterparty wire format R(33)||S'(33)||z(1..32B)
const r33 = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(32, 0xaa)]);
const sp33 = Buffer.concat([Buffer.from([0x03]), Buffer.alloc(32, 0xbb)]);

// 67B minimal 1-byte z
const p67 = brc69.parseCounterpartyProof(Buffer.concat([r33, sp33, Buffer.from([0x07])]));
assert.equal(p67.status, 'ok');
assert.equal(p67.r, r33.toString('hex'));
assert.equal(p67.sPrime, sp33.toString('hex'));
assert.equal(p67.z, '00'.repeat(31) + '07');
assert.deepEqual(Buffer.from(p67.zRaw), Buffer.from([0x07]));
cases++;

// 98B full 32-byte z
const zMax = biTo32(N - 1n);
const p98 = brc69.parseCounterpartyProof(Buffer.concat([r33, sp33, zMax]));
assert.equal(p98.status, 'ok');
assert.equal(p98.z, zMax.toString('hex'));
assert.equal(p98.zRaw.length, 32);
cases++;

// Rejected counterparty widths & scalars
assert.notEqual(brc69.parseCounterpartyProof(Buffer.concat([r33, sp33])).status, 'ok'); // 66B
assert.notEqual(brc69.parseCounterpartyProof(Buffer.concat([r33, sp33, Buffer.alloc(33, 1)])).status, 'ok'); // 99B
assert.notEqual(brc69.parseCounterpartyProof(Buffer.concat([r33, sp33, Buffer.from([0])])).status, 'ok'); // z=0
assert.notEqual(brc69.parseCounterpartyProof(Buffer.concat([r33, sp33, biTo32(N)])).status, 'ok'); // z=n
const badR = Buffer.from(r33); badR[0] = 0x04;
assert.notEqual(brc69.parseCounterpartyProof(Buffer.concat([badR, sp33, Buffer.from([1])])).status, 'ok');
const badSp = Buffer.from(sp33); badSp[0] = 0x06;
assert.notEqual(brc69.parseCounterpartyProof(Buffer.concat([r33, badSp, Buffer.from([1])])).status, 'ok');
cases++;

// 6. End-to-end BRC-72 + BRC-97 encrypted specific revelation + forged encrypted proof controls
const aPriv = Buffer.from('0000000000000000000000000000000000000000000000000000000000000007', 'hex');
const bPub = '03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb'; // scalar 11
const vPriv = Buffer.from('0000000000000000000000000000000000000000000000000000000000000013', 'hex'); // scalar 19
const vPub = core.consumer.publicKeyFromPrivate(vPriv);
assert.equal(vPub.status, 'ok');
const ivL = Buffer.alloc(32, 0x31);
const ivP = Buffer.alloc(32, 0x32);
const rev = brc69.revealSpecific({
  proverPriv: aPriv,
  counterparty: bPub,
  verifier: vPub.publicKey,
  securityLevel: 1,
  protocolName: 'demo linkage',
  keyId: 'key-97',
  ivLinkage: ivL,
  ivProof: ivP,
});
assert.equal(rev.status, 'ok');
assert.equal(rev.proofType, 0);
// BRC-2 framing: IV(32) || plaintext(1: [0x00]) || tag(16) = 49 bytes
assert.equal(rev.encryptedLinkageProof.length, 49);

const dec = brc69.decryptSpecific({
  verifierPriv: vPriv,
  prover: rev.prover,
  counterparty: rev.counterparty,
  verifier: rev.verifier,
  securityLevel: rev.protocolID[0],
  protocolName: rev.protocolID[1],
  keyId: rev.keyID,
  encryptedLinkage: rev.encryptedLinkage,
  encryptedLinkageProof: rev.encryptedLinkageProof,
});
assert.equal(dec.status, 'ok');
assert.equal(dec.proofType, 0);
cases++;

// 7. Re-encrypt a Proof-Type 1 envelope under the real BRC-72 specific transport key -> decryptSpecific rejects as unsupported!
const forgedType1 = core.wallet.brc2Encrypt({
  securityLevel: 2,
  protocolName: 'specific linkage revelation 1 demo linkage',
  keyId: 'key-97',
  counterparty: vPub.publicKey,
  iv: Buffer.alloc(32, 0x44),
  plaintext: Uint8Array.of(1),
  privateKey: aPriv,
});
assert.equal(forgedType1.status, 'ok');
const decType1 = brc69.decryptSpecific({
  verifierPriv: vPriv,
  prover: rev.prover,
  counterparty: rev.counterparty,
  verifier: rev.verifier,
  securityLevel: rev.protocolID[0],
  protocolName: rev.protocolID[1],
  keyId: rev.keyID,
  encryptedLinkage: rev.encryptedLinkage,
  encryptedLinkageProof: forgedType1.ciphertext,
});
assert.equal(decType1.status, 'unsupported');
cases++;

// 8. Re-encrypt a Proof-Type 0 non-empty payload [0, 99] -> decryptSpecific rejects!
const forgedZeroNonEmpty = core.wallet.brc2Encrypt({
  securityLevel: 2,
  protocolName: 'specific linkage revelation 1 demo linkage',
  keyId: 'key-97',
  counterparty: vPub.publicKey,
  iv: Buffer.alloc(32, 0x45),
  plaintext: Uint8Array.of(0, 99),
  privateKey: aPriv,
});
assert.equal(forgedZeroNonEmpty.status, 'ok');
const decZeroBad = brc69.decryptSpecific({
  verifierPriv: vPriv,
  prover: rev.prover,
  counterparty: rev.counterparty,
  verifier: rev.verifier,
  securityLevel: rev.protocolID[0],
  protocolName: rev.protocolID[1],
  keyId: rev.keyID,
  encryptedLinkage: rev.encryptedLinkage,
  encryptedLinkageProof: forgedZeroNonEmpty.ciphertext,
});
assert.notEqual(decZeroBad.status, 'ok');
cases++;

// 9. Plaintext [0x00] passed directly as encryptedLinkageProof fails closed (must be BRC-72 encrypted)
const decPlain = brc69.decryptSpecific({
  verifierPriv: vPriv,
  prover: rev.prover,
  counterparty: rev.counterparty,
  verifier: rev.verifier,
  securityLevel: rev.protocolID[0],
  protocolName: rev.protocolID[1],
  keyId: rev.keyID,
  encryptedLinkage: rev.encryptedLinkage,
  encryptedLinkageProof: Uint8Array.of(0),
});
assert.notEqual(decPlain.status, 'ok');
cases++;

console.log(`JS_BRC97_OK cases=${cases}`);
