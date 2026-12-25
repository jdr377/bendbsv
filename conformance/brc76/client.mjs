import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('usage: client.mjs <pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'esm/consumer.mjs')).href);

const sha256 = (b) => createHash('sha256').update(b).digest();
const hash256 = (b) => sha256(sha256(b));

function varint(n) {
  if (n < 0xfd) return Buffer.from([n]);
  const b = Buffer.alloc(3);
  b[0] = 0xfd;
  b.writeUInt16LE(n, 1);
  return b;
}

function serializeTx(inputs, outputs, locktime = 0) {
  const parts = [Buffer.from([2, 0, 0, 0]), varint(inputs.length)];
  for (const inp of inputs) {
    const vout = Buffer.alloc(4); vout.writeUInt32LE(inp.vout, 0);
    const seq = Buffer.alloc(4); seq.writeUInt32LE(inp.seq ?? 0xffffffff, 0);
    parts.push(Buffer.from(inp.txid), vout, varint(inp.script.length), Buffer.from(inp.script), seq);
  }
  parts.push(varint(outputs.length));
  for (const out of outputs) {
    const sats = Buffer.alloc(8); sats.writeBigUInt64LE(BigInt(out.satoshis), 0);
    parts.push(sats, varint(out.script.length), Buffer.from(out.script));
  }
  const lt = Buffer.alloc(4); lt.writeUInt32LE(locktime, 0);
  parts.push(lt);
  return Buffer.concat(parts);
}

function buildBump1Leaf(height, txid) {
  return Buffer.concat([varint(height), Buffer.from([1, 1, 0, 2]), Buffer.from(txid)]);
}

function mineHeader(prevHash, merkleRoot, nBits = 0x207fffff) {
  const hdr = Buffer.alloc(80);
  hdr.writeUInt32LE(1, 0);
  Buffer.from(prevHash).copy(hdr, 4);
  Buffer.from(merkleRoot).copy(hdr, 36);
  hdr.writeUInt32LE(1700000000, 68);
  hdr.writeUInt32LE(nBits, 72);
  for (let nonce = 0; nonce < 100000; nonce++) {
    hdr.writeUInt32LE(nonce, 76);
    const h = hash256(hdr);
    if (h[31] < 0x80) return { header: Uint8Array.from(hdr), id: Uint8Array.from(h) };
  }
  throw new Error('failed to mine synthetic PoW header');
}

// Build a synthetic mined parent tx (OP_TRUE output) and an unmined child tx spending it.
const parentPrev = Buffer.alloc(32, 0x11);
const parentRaw = serializeTx(
  [{ txid: parentPrev, vout: 0, script: Buffer.from([0x51]) }],
  [{ satoshis: 1000n, script: Buffer.from([0x51]) }],
);
const parentTxid = Uint8Array.from(hash256(parentRaw));

const childRaw = serializeTx(
  [{ txid: parentTxid, vout: 0, script: Buffer.alloc(0) }],
  [{ satoshis: 900n, script: Buffer.from([0x51]) }],
);
const childTxid = Uint8Array.from(hash256(childRaw));

const bumpParent = Uint8Array.from(buildBump1Leaf(1000, parentTxid));
const mined1000 = mineHeader(Buffer.alloc(32, 0x00), parentTxid);

// Build BRC-62 V1 BEEF + BRC-95 Atomic BEEF for child spending parent
const beefV1 = Buffer.concat([
  Buffer.from([0x01, 0x00, 0xbe, 0xef]),
  Buffer.from([1]),
  bumpParent,
  Buffer.from([2]),
  parentRaw, Buffer.from([1, 0]),
  childRaw, Buffer.from([0]),
]);
const encAtom = core.encodeAtomicBeef(childTxid, Uint8Array.from(beefV1));
assert.equal(encAtom.status, 'ok');
const childAtomic = encAtom.atomicBeef;

let cases = 0;

// 1. Step 4 decision table (independent oracle: !hasTx => RequestTransaction, else metaMatches ? NoAction : RequestMetadata)
for (const [hasTx, metaOk, want] of [
  [false, false, 'RequestTransaction'],
  [false, true, 'RequestTransaction'],
  [true, true, 'NoAction'],
  [true, false, 'RequestMetadata'],
]) {
  const r = core.gaspNextStep(hasTx, metaOk);
  assert.equal(r.status, 'ok');
  assert.equal(r.decision, want);
  cases++;
}

// 2. Step 3 INV validation + spent-input binding
const metaHash = Uint8Array.from(sha256(Buffer.from('gasp-meta-v1')));
assert.equal(core.gaspValidateInv({
  txid: parentTxid,
  vout: 0,
  metadataHash: metaHash,
}).status, 'ok');

// Raw child tx with matching spent input passes
assert.equal(core.gaspValidateInv({
  txid: childTxid,
  vout: 0,
  rawTx: Uint8Array.from(childRaw),
  proofKind: 2,
  proofBytes: childAtomic,
  metadataHash: metaHash,
  spent: [{ txid: parentTxid, vout: 0, metadataHash: metaHash }],
}).status, 'ok');

// Raw child tx with WRONG spent input vout fails binding!
assert.equal(core.gaspValidateInv({
  txid: childTxid,
  vout: 0,
  rawTx: Uint8Array.from(childRaw),
  proofKind: 2,
  proofBytes: childAtomic,
  spent: [{ txid: parentTxid, vout: 1, metadataHash: metaHash }],
}).status, 'invalid-format');

// Raw child tx with missing spent input fails binding!
assert.equal(core.gaspValidateInv({
  txid: childTxid,
  vout: 0,
  rawTx: Uint8Array.from(childRaw),
  spent: [],
}).status, 'invalid-format');

// Short txid fails
assert.equal(core.gaspValidateInv({
  txid: parentTxid.slice(0, 31),
  vout: 0,
}).status, 'invalid-format');
cases += 5;

// 3. Step 3 & Step 6 proof-anchored scanInv (MinedBump + AtomicAncestry + silent-ignore negatives)
const scanMined = core.gaspScanInv({
  txid: parentTxid,
  vout: 0,
  rawTx: Uint8Array.from(parentRaw),
  proofKind: 1,
  proofBytes: bumpParent,
  baseHeight: 1000n,
  anchor: { height: 1000n, id: mined1000.id },
  headers: [mined1000.header],
});
assert.equal(scanMined.status, 'ok');
assert.equal(scanMined.outcome, 'Accepted');

const scanAtomic = core.gaspScanInv({
  txid: childTxid,
  vout: 0,
  rawTx: Uint8Array.from(childRaw),
  proofKind: 2,
  proofBytes: childAtomic,
  baseHeight: 1000n,
  anchor: { height: 1000n, id: mined1000.id },
  headers: [mined1000.header],
});
assert.equal(scanAtomic.status, 'ok');
assert.equal(scanAtomic.outcome, 'Accepted');

// Negative 1: wrong vout (out of range) -> Rejected (invalid-receipt)
assert.equal(core.gaspScanInv({
  txid: parentTxid,
  vout: 1,
  rawTx: Uint8Array.from(parentRaw),
  proofKind: 1,
  proofBytes: bumpParent,
  baseHeight: 1000n,
  anchor: { height: 1000n, id: mined1000.id },
  headers: [mined1000.header],
}).status, 'invalid-receipt');

// Negative 2: mismatched txid -> Rejected
const wrongId = Uint8Array.from(parentTxid); wrongId[0] ^= 0xff;
assert.equal(core.gaspScanInv({
  txid: wrongId,
  vout: 0,
  rawTx: Uint8Array.from(parentRaw),
  proofKind: 1,
  proofBytes: bumpParent,
  baseHeight: 1000n,
  anchor: { height: 1000n, id: mined1000.id },
  headers: [mined1000.header],
}).status, 'invalid-receipt');

// Negative 3: wrong anchor -> Rejected (unanchored BUMP never accepted)
const wrongAnchor = Uint8Array.from(mined1000.id); wrongAnchor[0] ^= 0x01;
assert.equal(core.gaspScanInv({
  txid: parentTxid,
  vout: 0,
  rawTx: Uint8Array.from(parentRaw),
  proofKind: 1,
  proofBytes: bumpParent,
  baseHeight: 1000n,
  anchor: { height: 1000n, id: wrongAnchor },
  headers: [mined1000.header],
}).status, 'invalid-receipt');

// Negative 4: corrupted Atomic BEEF proof -> Rejected
const badAtomic = Uint8Array.from(childAtomic); badAtomic[badAtomic.length - 1] ^= 0xff;
assert.equal(core.gaspScanInv({
  txid: childTxid,
  vout: 0,
  rawTx: Uint8Array.from(childRaw),
  proofKind: 2,
  proofBytes: badAtomic,
  baseHeight: 1000n,
  anchor: { height: 1000n, id: mined1000.id },
  headers: [mined1000.header],
}).status, 'invalid-receipt');
cases += 6;

console.log(`JS_BRC76_OK cases=${cases}`);
