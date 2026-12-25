import core from './consumer_core.mjs';

export const ABI_VERSION = 1;
export const limits = Object.freeze({
  rawBytes: 65536,
  receiptBytes: 131072,
  dataBytes: 64512,
  replyBytes: 65024,
  headers: 256,
  mainnetStateBytes: 5957,
  sequences: 1024,
  scriptWork: 4096,
  buildSources: 64,
  buildRecipients: 64,
});
export const scriptFlags = Object.freeze({
  forkId: 1, chronicle: 2, nullfail: 4, lowS: 8, nullDummy: 16, ignoreChronicle: 32,
});
export const sighashFlags = Object.freeze({
  all: 0x01,
  none: 0x02,
  single: 0x03,
  chronicle: 0x20,
  forkId: 0x40,
  anyoneCanPay: 0x80,
});
export const hashAlgorithms = Object.freeze({
  sha256: 0,
  hash256: 1,
  hash160: 2,
  ripemd160: 3,
});

const statuses = [
  'ok', 'bad-argument', 'bad-byte', 'truncated', 'trailing', 'non-minimal', 'too-long',
  'unsupported', 'no-output', 'invalid-receipt', 'untrusted-anchor', 'missing-finality-context',
  'missing-spend-evidence', 'subject-fee-not-positive', 'payment-terms-mismatch',
  'script-invalid', 'missing-dependency', 'resource-limit', 'fee-below-policy',
  'worker-start-failed', 'worker-failed', 'worker-protocol', 'worker-deadline', 'runtime-failed',
  'crypto-invalid', 'auth-failed', 'low-s-required', 'buffer-too-small',
  'insufficient-funds', 'invalid-format',
  'duplicate-reference', 'unknown-reference', 'released-reference', 'outpoint-reserved',
  'outpoint-not-spendable', 'invalid-transition', 'brc29-mismatch', 'permission-denied',
  'wrong-recipient', 'invalid-difficulty', 'payment-script-mismatch', 'payment-amount-short',
  'missing-reference', 'address-bad-checksum', 'address-wrong-version', 'address-network-mismatch',
  'frame-bad-magic', 'frame-bad-version', 'frame-bad-reserved', 'frame-txid-mismatch',
  'frame-truncated-header', 'frame-truncated-payload',
];

const OP_HASH = 3;
const OP_PUBKEY = 4;
const OP_ECDSA_SIGN = 5;
const OP_ECDSA_VERIFY = 6;
const OP_BRC42 = 7;
const OP_HMAC = 8;
const OP_GCM_ENC = 9;
const OP_GCM_DEC = 10;
const OP_HD = 11;
const OP_SCRIPT = 12;
const OP_SIGHASH = 13;
const OP_BUILD_TX = 14;
const OP_SPV = 15;
const OP_HEADER_CHAIN_VERIFY_BATCH = 16;
const OP_HEADER_CHAIN_COMPARE_FORK = 17;
const OP_SPV_AT_HEIGHTS = 18;
const OP_BEEF_HEIGHTS = 19;
const OP_BEEF_MERGE = 20;
const OP_ATOMIC_DECODE = 21;
const OP_ATOMIC_ENCODE = 22;
const OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH = 23;
const OP_TX_INPUT_OUTPOINTS = 24;
const OP_BEEF_SOURCE_OUTPUTS = 25;
const OP_VERIFY_PAYMENT = 26;
const OP_BRC36_CODEC = 27;
const OP_BRC36_VERIFY = 28;
const OP_TSC_VERIFY = 29;
const OP_TX_FRAME = 30;
const OP_BUMP = 70;
const OP_SPV_KNOWN = 77;
const OP_VAULT154 = 78;
const OP_WALLET_DATA = 79;
const OP_GASP76 = 80;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder('utf-8', { fatal: true });

const failed = (code) => ({ status: statuses[code] });
const runtimeFailed = () => ({ status: 'runtime-failed' });
const HAS_SAB = typeof SharedArrayBuffer === 'function';
const isBytes = (value, width) => value instanceof Uint8Array
  && !(HAS_SAB && value.buffer instanceof SharedArrayBuffer)
  && (width === undefined || value.length === width);
const isU8 = (value) => Number.isInteger(value) && value >= 0 && value <= 0xff;
const isU32 = (value) => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
const isU64 = (value) => typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn;
const isPubSec = (value) => isBytes(value, 33) || isBytes(value, 65);
const isChainTip = (value) => value !== null && typeof value === 'object'
  && isU64(value.height) && isBytes(value.headerId, 32) && isBytes(value.cumulativeWork, 32);

function list(items, map) {
  let tail = { $: 'Nil' };
  for (let i = items.length - 1; i >= 0; --i) {
    tail = { $: 'Con', head: map ? map(items[i]) : items[i], tail };
  }
  return tail;
}

function u32Bytes(word) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, word, true);
  return out;
}

function u64Bytes(word) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, word, true);
  return out;
}

function readU64LE(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0, true);
}

function readU32LE(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, true);
}

function domainStatusAllowed(op, code) {
  if (code === 1 || code === 7 || code === 17) return true;
  if (op === 1) return code >= 2 && code <= 8;
  if (op === 2 || op === OP_SPV || op === OP_SPV_AT_HEIGHTS || op === OP_BEEF_HEIGHTS) {
    return code >= 9 && code <= 18;
  }
  if (op === OP_SPV_KNOWN) {
    return (code >= 9 && code <= 18) || code === 29;
  }
  if (op === OP_VERIFY_PAYMENT) {
    return (code >= 9 && code <= 18) || code === 40 || code === 41;
  }
  if (op === OP_BRC36_CODEC) {
    return code === 29;
  }
  if (op === OP_BRC36_VERIFY) {
    return (code >= 8 && code <= 18) || code === 29 || code === 40 || code === 41;
  }
  if (op === OP_TSC_VERIFY) {
    return (code >= 3 && code <= 6) || code === 9 || code === 10 || code === 16 || code === 29;
  }
  if (op === OP_TX_FRAME) {
    return code === 29 || (code >= 46 && code <= 51);
  }
  if (op === OP_BUMP) {
    return code === 3 || code === 4 || code === 5 || code === 9 || code === 29;
  }
  if (op >= OP_BEEF_MERGE && op <= OP_ATOMIC_ENCODE) return code === 9;
  if (op === OP_HASH || op === OP_HMAC) return code === 2;
  if (op === OP_PUBKEY || op === OP_ECDSA_SIGN || op === OP_BRC42) return code === 24;
  if (op === OP_ECDSA_VERIFY) return code === 24 || code === 26;
  if (op === OP_GCM_ENC || op === OP_GCM_DEC) return code === 2 || code === 25;
  if (op === OP_SCRIPT) return code === 29 || code === 6 || code === 15
    || code === 43 || code === 44 || code === 45;
  if (op === OP_HD || op === OP_TX_INPUT_OUTPOINTS) return code === 29;
  if (op === OP_SIGHASH) return code >= 2 && code <= 7;
  if (op === OP_BUILD_TX) return code === 28;
  if (op === OP_BEEF_SOURCE_OUTPUTS) return code === 9 || code === 16;
  if (op === OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH && code === 39) return true;
  if (op === OP_HEADER_CHAIN_VERIFY_BATCH || op === OP_HEADER_CHAIN_COMPARE_FORK
      || op === OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH) {
    return code === 3 || code === 4 || code === 9 || code === 24 || code === 29;
  }
  if (op === OP_VAULT154) return code === 29 || code === 37;
  if (op === OP_WALLET_DATA) return code === 24 || code === 25 || code === 29 || code === 35;
  if (op === OP_GASP76) return code === 9 || code === 29;
  return false;
}

function drainBytes(node, exactLen) {
  const out = [];
  let cur = node;
  while (cur.$ === 'Con') {
    if (!isU32(cur.head) || cur.head > 255 || out.length >= limits.replyBytes) return null;
    out.push(cur.head);
    cur = cur.tail;
  }
  if (cur.$ !== 'Nil') return null;
  if (exactLen !== null && out.length !== exactLen) return null;
  return Uint8Array.from(out);
}

function callBridge(op, fields, exactLen = null) {
  try {
    const wire = op >= OP_HASH ? [new Uint8Array([66, 83, 86, op]), ...fields] : fields;
    let value = core.consumer_eval(list(wire, (field) => list(field)));
    if (!value || value.$ !== 'Con') return { ok: false, res: runtimeFailed() };
    const code = value.head;
    value = value.tail;
    if (code !== 0) {
      return {
        ok: false,
        res: domainStatusAllowed(op, code) && value.$ === 'Nil' ? failed(code) : runtimeFailed(),
      };
    }
    const payload = drainBytes(value, exactLen);
    if (payload === null) return { ok: false, res: runtimeFailed() };
    return { ok: true, payload };
  } catch {
    return { ok: false, res: runtimeFailed() };
  }
}

function decodeUtf8(bytes) {
  try {
    return utf8Dec.decode(bytes);
  } catch {
    return null;
  }
}

/* --- BRC-12 & BRC-67 (ABI v1 baseline) --- */

export function inspectRawTx(raw) {
  if (!isBytes(raw)) return failed(1);
  if (raw.length > limits.rawBytes) return failed(17);
  const r = callBridge(1, [raw], 40);
  if (!r.ok) return r.res;
  return { status: 'ok', txid: r.payload.slice(0, 32), amountLE: r.payload.slice(32) };
}

export function verifyReceipt(bytes, options) {
  if (!isBytes(bytes) || !options || typeof options !== 'object') return failed(1);
  const { mode, baseHeight, anchor = null, headers, flags, scriptWork, minimumFee,
    finality = null, terms = null } = options;
  const locktime = terms?.locktime ?? 0;
  const sequences = terms?.sequences ?? null;
  if ((mode !== 'beef' && mode !== 'atomic') || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || !isU32(flags) || flags > 63
      || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))
      || (terms !== null && typeof terms !== 'object') || !isU32(locktime)
      || (sequences !== null && !Array.isArray(sequences))) return failed(1);
  if (bytes.length > limits.receiptBytes || headers.length > limits.headers
      || (sequences !== null && sequences.length > limits.sequences)
      || scriptWork > limits.scriptWork) return failed(17);

  for (const header of headers) if (!isBytes(header, 80)) return failed(1);
  if (sequences !== null) {
    for (const sequence of sequences) if (!isU32(sequence)) return failed(1);
  }
  const meta = new Uint8Array(11);
  meta.set([Number(mode === 'atomic'), Number(anchor !== null), Number(finality !== null),
    Number(sequences !== null), flags]);
  const metaView = new DataView(meta.buffer);
  metaView.setUint16(5, scriptWork, true);
  metaView.setUint32(7, locktime, true);
  const sequenceBytes = new Uint8Array((sequences?.length ?? 0) * 4);
  const sequenceView = new DataView(sequenceBytes.buffer);
  sequences?.forEach((sequence, i) => sequenceView.setUint32(i * 4, sequence, true));
  const r = callBridge(2, [
    bytes, meta, u64Bytes(baseHeight), u64Bytes(anchor?.height ?? 0n),
    anchor?.id ?? new Uint8Array(32), u64Bytes(minimumFee), u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n), sequenceBytes, ...headers,
  ], 40);
  if (!r.ok) return r.res;
  return { status: 'ok', txid: r.payload.slice(0, 32), subjectFeeLE: r.payload.slice(32) };
}

export function verifyPayment(bytes, options) {
  if (!isBytes(bytes) || !options || typeof options !== 'object') return failed(1);
  const { mode, baseHeight, anchor = null, headers, flags, scriptWork, minimumFee,
    finality = null, terms = null, expectedOutputs } = options;
  const locktime = terms?.locktime ?? 0;
  const sequences = terms?.sequences ?? null;
  if ((mode !== 'beef' && mode !== 'atomic') || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || !isU32(flags) || flags > 63
      || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))
      || (terms !== null && typeof terms !== 'object') || !isU32(locktime)
      || (sequences !== null && !Array.isArray(sequences))
      || !Array.isArray(expectedOutputs)) return failed(1);
  if (bytes.length > limits.receiptBytes || headers.length > limits.headers
      || (sequences !== null && sequences.length > limits.sequences)
      || scriptWork > limits.scriptWork
      || expectedOutputs.length > limits.buildRecipients) return failed(17);

  for (const header of headers) if (!isBytes(header, 80)) return failed(1);
  if (sequences !== null) {
    for (const sequence of sequences) if (!isU32(sequence)) return failed(1);
  }
  const expectedFields = [];
  for (const item of expectedOutputs) {
    if (!item || typeof item !== 'object' || !isU64(item.satoshis) || !isBytes(item.lockingScript)) return failed(1);
    if (item.lockingScript.length > limits.dataBytes) return failed(17);
    expectedFields.push(u64Bytes(item.satoshis), item.lockingScript);
  }
  const meta = new Uint8Array(13);
  meta.set([Number(mode === 'atomic'), Number(anchor !== null), Number(finality !== null),
    Number(sequences !== null), flags]);
  const metaView = new DataView(meta.buffer);
  metaView.setUint16(5, scriptWork, true);
  metaView.setUint32(7, locktime, true);
  metaView.setUint16(11, expectedOutputs.length, true);
  const sequenceBytes = new Uint8Array((sequences?.length ?? 0) * 4);
  const sequenceView = new DataView(sequenceBytes.buffer);
  sequences?.forEach((sequence, i) => sequenceView.setUint32(i * 4, sequence, true));
  const r = callBridge(OP_VERIFY_PAYMENT, [
    bytes, meta, u64Bytes(baseHeight), u64Bytes(anchor?.height ?? 0n),
    anchor?.id ?? new Uint8Array(32), u64Bytes(minimumFee), u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n), sequenceBytes, ...expectedFields, ...headers,
  ], 40);
  if (!r.ok) return r.res;
  return { status: 'ok', txid: r.payload.slice(0, 32), subjectFeeLE: r.payload.slice(32) };
}

/* --- BRC-9 / BRC-62 general SPV --- */

export function verifySpv(bytes, options) {
  if (!isBytes(bytes) || !options || typeof options !== 'object') return failed(1);
  const { mode, baseHeight, anchor = null, headers, flags, scriptWork, minimumFee,
    finality = null } = options;
  if ((mode !== 'beef' && mode !== 'atomic') || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || !isU32(flags) || flags > 63
      || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))) return failed(1);
  if (bytes.length > limits.receiptBytes || headers.length > limits.headers
      || scriptWork > limits.scriptWork) return failed(17);
  for (const header of headers) if (!isBytes(header, 80)) return failed(1);

  const meta = new Uint8Array(6);
  meta.set([Number(mode === 'atomic'), Number(anchor !== null), Number(finality !== null), flags]);
  new DataView(meta.buffer).setUint16(4, scriptWork, true);
  const r = callBridge(OP_SPV, [
    bytes, meta, u64Bytes(baseHeight), u64Bytes(anchor?.height ?? 0n),
    anchor?.id ?? new Uint8Array(32), u64Bytes(minimumFee), u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n), ...headers,
  ], 40);
  if (!r.ok) return r.res;
  return { status: 'ok', txid: r.payload.slice(0, 32), totalFeeLE: r.payload.slice(32) };
}

function encodeCompactSize(n) {
  if (!Number.isInteger(n) || n < 0) return null;
  if (n < 253) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(253, n & 0xff, (n >>> 8) & 0xff);
  if (n <= 0xffffffff) return Uint8Array.of(254, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff);
  return null;
}

function encodeKnownSource(src) {
  if (!src || typeof src !== 'object' || !isBytes(src.txid, 32) || !Array.isArray(src.outputs)) return null;
  const nEnc = encodeCompactSize(src.outputs.length);
  if (!nEnc) return null;
  const parts = [Uint8Array.of(1), src.txid, nEnc];
  let total = 1 + 32 + nEnc.length;
  for (const out of src.outputs) {
    if (!out || typeof out !== 'object' || !isU64(out.satoshis) || !isBytes(out.lockingScript)) return null;
    const scLen = encodeCompactSize(out.lockingScript.length);
    if (!scLen) return null;
    parts.push(u64Bytes(out.satoshis), scLen, out.lockingScript);
    total += 8 + scLen.length + out.lockingScript.length;
    if (total > 1 + limits.rawBytes) return 'limit';
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    merged.set(p, off);
    off += p.length;
  }
  return merged;
}

export function verifySpvWithKnown(bytes, options) {
  if (!isBytes(bytes) || !options || typeof options !== 'object') return failed(1);
  const {
    mode, baseHeight, anchor = null, headers, flags, scriptWork, minimumFee,
    finality = null, knownTransactions = [], knownSources = [],
  } = options;
  if ((mode !== 'beef' && mode !== 'atomic') || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || !isU32(flags) || flags > 63
      || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))
      || !Array.isArray(knownTransactions) || !Array.isArray(knownSources)) return failed(1);
  const knownCount = knownTransactions.length + knownSources.length;
  if (bytes.length > limits.receiptBytes || headers.length > limits.headers
      || scriptWork > limits.scriptWork || knownCount > limits.buildSources) return failed(17);
  for (const header of headers) if (!isBytes(header, 80)) return failed(1);

  const knownFields = [];
  for (const rawTx of knownTransactions) {
    if (!isBytes(rawTx)) return failed(1);
    if (rawTx.length > limits.rawBytes) return failed(17);
    const tagged = new Uint8Array(1 + rawTx.length);
    tagged[0] = 0;
    tagged.set(rawTx, 1);
    knownFields.push(tagged);
  }
  for (const src of knownSources) {
    const encSrc = encodeKnownSource(src);
    if (encSrc === null) return failed(1);
    if (encSrc === 'limit') return failed(17);
    knownFields.push(encSrc);
  }

  const meta = new Uint8Array(8);
  meta.set([Number(mode === 'atomic'), Number(anchor !== null), Number(finality !== null), flags]);
  const mv = new DataView(meta.buffer);
  mv.setUint16(4, scriptWork, true);
  mv.setUint16(6, knownCount, true);
  const r = callBridge(OP_SPV_KNOWN, [
    bytes, meta, u64Bytes(baseHeight), u64Bytes(anchor?.height ?? 0n),
    anchor?.id ?? new Uint8Array(32), u64Bytes(minimumFee), u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n), ...knownFields, ...headers,
  ], 41);
  if (!r.ok) return r.res;
  const tier = r.payload[0];
  if (tier !== 0 && tier !== 1) return runtimeFailed();
  return {
    status: 'ok',
    trustTier: tier === 0 ? 'full-spv' : 'known-assumed',
    txid: r.payload.slice(1, 33),
    totalFeeLE: r.payload.slice(33, 41),
  };
}

export function verifySpvAtHeights(bytes, options) {
  if (!isBytes(bytes) || !options || typeof options !== 'object') return failed(1);
  const { mode, headers, flags, scriptWork, minimumFee, finality = null } = options;
  if ((mode !== 'beef' && mode !== 'atomic') || !Array.isArray(headers)
      || !isU32(flags) || flags > 63 || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))) return failed(1);
  if (bytes.length > limits.receiptBytes || headers.length > limits.headers
      || scriptWork > limits.scriptWork) return failed(17);
  const meta = new Uint8Array(5);
  meta.set([Number(mode === 'atomic'), Number(finality !== null), flags]);
  new DataView(meta.buffer).setUint16(3, scriptWork, true);
  const fields = [bytes, meta, u64Bytes(minimumFee), u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n)];
  for (const entry of headers) {
    if (!entry || !isU64(entry.height) || !isBytes(entry.id, 32) || !isBytes(entry.header, 80)) return failed(1);
    fields.push(u64Bytes(entry.height), entry.id, entry.header);
  }
  const r = callBridge(OP_SPV_AT_HEIGHTS, fields, 40);
  if (!r.ok) return r.res;
  return { status: 'ok', txid: r.payload.slice(0, 32), totalFeeLE: r.payload.slice(32) };
}

function callBeefOperation(op, fields) {
  if (fields.some((field) => !isBytes(field))) return { ok: false, res: failed(1) };
  if (fields.some((field) => field.length > limits.receiptBytes)) return { ok: false, res: failed(17) };
  return callBridge(op, fields);
}

export function beefRequiredHeights(bytes) {
  const r = callBeefOperation(OP_BEEF_HEIGHTS, [bytes]);
  if (!r.ok) return r.res;
  if (r.payload.length % 8 !== 0) return runtimeFailed();
  const heights = [];
  for (let offset = 0; offset < r.payload.length; offset += 8) heights.push(readU64LE(r.payload, offset));
  return { status: 'ok', heights };
}

export function mergeBeef(left, right) {
  const r = callBeefOperation(OP_BEEF_MERGE, [left, right]);
  return r.ok ? { status: 'ok', beef: r.payload } : r.res;
}

export function decodeAtomicBeef(bytes) {
  const r = callBeefOperation(OP_ATOMIC_DECODE, [bytes]);
  if (!r.ok) return r.res;
  if (r.payload.length <= 32) return runtimeFailed();
  return { status: 'ok', subjectTxid: r.payload.slice(0, 32), beef: r.payload.slice(32) };
}

export function encodeAtomicBeef(subjectTxid, beef) {
  if (!isBytes(subjectTxid, 32)) return failed(1);
  const r = callBeefOperation(OP_ATOMIC_ENCODE, [subjectTxid, beef]);
  return r.ok ? { status: 'ok', atomicBeef: r.payload } : r.res;
}

/* --- BRC-9 Pure PoW Header-Chain & Competing-Fork Reorg --- */

function decodeChainTip(payload, offset) {
  return {
    height: readU64LE(payload, offset),
    headerId: payload.slice(offset + 8, offset + 40),
    cumulativeWork: payload.slice(offset + 40, offset + 72),
  };
}

export function headerChainVerifyBatch(tip, headers) {
  if (!isChainTip(tip) || !Array.isArray(headers) || headers.length === 0) return failed(1);
  if (headers.length > limits.headers) return failed(17);
  for (const header of headers) if (!isBytes(header, 80)) return failed(1);
  const r = callBridge(
    OP_HEADER_CHAIN_VERIFY_BATCH,
    [u64Bytes(tip.height), tip.headerId, tip.cumulativeWork, ...headers],
    112,
  );
  if (!r.ok) return r.res;
  return {
    status: 'ok',
    tip: decodeChainTip(r.payload, 0),
    addedCount: readU64LE(r.payload, 72),
    batchWork: r.payload.slice(80, 112),
  };
}

export function headerChainVerifyMainnetBatch(state, headers) {
  if (!isBytes(state) || !Array.isArray(headers) || headers.length === 0) return failed(1);
  if (headers.length > limits.headers || state.length > limits.mainnetStateBytes) return failed(17);
  for (const header of headers) if (!isBytes(header, 80)) return failed(1);
  const r = callBridge(OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH, [state, ...headers]);
  if (!r.ok) return r.res;
  if (r.payload.length < 117 || r.payload[72] !== 1) return runtimeFailed();
  const tip = decodeChainTip(r.payload, 0);
  const expected = 77 + 40 * (tip.height >= 146n ? 147 : Number(tip.height) + 1);
  if (r.payload.length !== expected) return runtimeFailed();
  return { status: 'ok', tip, state: r.payload };
}

export function headerChainCompareFork(ancestor, currentHeaders, candidateHeaders) {
  if (!isChainTip(ancestor) || !Array.isArray(currentHeaders) || !Array.isArray(candidateHeaders)) {
    return failed(1);
  }
  if (currentHeaders.length > limits.headers || candidateHeaders.length > limits.headers) {
    return failed(17);
  }
  for (const header of currentHeaders) if (!isBytes(header, 80)) return failed(1);
  for (const header of candidateHeaders) if (!isBytes(header, 80)) return failed(1);
  const counts = new Uint8Array(4);
  const cv = new DataView(counts.buffer);
  cv.setUint16(0, currentHeaders.length, true);
  cv.setUint16(2, candidateHeaders.length, true);
  const r = callBridge(
    OP_HEADER_CHAIN_COMPARE_FORK,
    [u64Bytes(ancestor.height), ancestor.headerId, ancestor.cumulativeWork, counts, ...currentHeaders, ...candidateHeaders],
  );
  if (!r.ok) return r.res;
  if (r.payload.length === 145 && r.payload[0] === 0) {
    return {
      status: 'ok',
      decision: 'keep-current',
      currentTip: decodeChainTip(r.payload, 1),
      candidateTip: decodeChainTip(r.payload, 73),
    };
  }
  if (r.payload.length === 89 && r.payload[0] === 1) {
    return {
      status: 'ok',
      decision: 'reorg',
      commonAncestorHeight: readU64LE(r.payload, 1),
      detachedCount: readU64LE(r.payload, 9),
      newTip: decodeChainTip(r.payload, 17),
    };
  }
  return runtimeFailed();
}

/* --- Hashing --- */

export function hash(algorithm, data) {
  const alg = typeof algorithm === 'string' ? hashAlgorithms[algorithm] : algorithm;
  if (!Number.isInteger(alg) || alg < 0 || alg > 3 || !isBytes(data)) return failed(1);
  if (data.length > limits.dataBytes) return failed(17);
  const expected = alg <= 1 ? 32 : 20;
  const r = callBridge(OP_HASH, [new Uint8Array([alg]), data], expected);
  return r.ok ? { status: 'ok', digest: r.payload } : r.res;
}

export const sha256 = (data) => hash(0, data);
export const hash256 = (data) => hash(1, data);
export const hash160 = (data) => hash(2, data);
export const ripemd160 = (data) => hash(3, data);

/* --- Keys, ECDSA (RFC 6979) & BRC-42 --- */

export function publicKeyFromPrivate(priv) {
  if (!isBytes(priv, 32)) return failed(1);
  const r = callBridge(OP_PUBKEY, [priv], 33);
  return r.ok ? { status: 'ok', publicKey: r.payload } : r.res;
}

export function ecdsaSign(digest, priv, options = {}) {
  if (!isBytes(digest, 32) || !isBytes(priv, 32) || !options || typeof options !== 'object') return failed(1);
  const lowS = options.lowS ?? true;
  if (typeof lowS !== 'boolean') return failed(1);
  const r = callBridge(OP_ECDSA_SIGN, [new Uint8Array([Number(lowS)]), digest, priv]);
  return r.ok ? { status: 'ok', signature: r.payload } : r.res;
}

export function ecdsaVerify(digest, derSig, pubSec, options = {}) {
  if (!isBytes(digest, 32) || !isBytes(derSig) || derSig.length === 0
      || !isPubSec(pubSec) || !options || typeof options !== 'object') return failed(1);
  const lowS = options.lowS ?? true;
  if (typeof lowS !== 'boolean') return failed(1);
  if (derSig.length > 80) return failed(24);
  const r = callBridge(OP_ECDSA_VERIFY, [new Uint8Array([Number(lowS)]), digest, derSig, pubSec], 1);
  if (!r.ok) return r.res;
  return r.payload[0] === 1 ? { status: 'ok', valid: true } : runtimeFailed();
}

// These operations belong inside the signer. DerivePrivate is a privileged
// compatibility primitive. Never forward its result to a wallet application.
function bkds(mode, priv, peer, invoice, digest) {
  if (typeof invoice === 'string' && /[\uD800-\uDFFF]/u.test(invoice)) return failed(1);
  const inv = typeof invoice === 'string' ? utf8Enc.encode(invoice) : invoice;
  if (!isBytes(priv, 32) || !isPubSec(peer) || !isBytes(inv) ||
      (mode === 3 && !isBytes(digest, 32))) return failed(1);
  if (inv.length > limits.dataBytes) return failed(17);
  const fields = [Uint8Array.of(mode), priv, peer, inv];
  if (mode === 3) fields.push(digest);
  const r = callBridge(OP_BRC42, fields, mode === 3 ? undefined : mode === 0 ? 32 : 33);
  if (!r.ok) return r.res;
  if (mode === 3) return { status: 'ok', signature: r.payload };
  if (mode === 0) return { status: 'ok', privateKey: r.payload };
  return { status: 'ok', publicKey: r.payload };
}

export function brc42DerivePrivate(priv, counterpartyPubSec, invoice) {
  return bkds(0, priv, counterpartyPubSec, invoice);
}

export function brc42DerivePublic(priv, counterpartyPubSec, invoice) {
  return bkds(1, priv, counterpartyPubSec, invoice);
}

export function brc42RecipientPublic(recipientPriv, senderPubSec, invoice) {
  return bkds(2, recipientPriv, senderPubSec, invoice);
}

export function brc42SignDigest(recipientPriv, senderPubSec, invoice, digest) {
  return bkds(3, recipientPriv, senderPubSec, invoice, digest);
}

/* --- HMAC-SHA256 & BRC-2 AES-GCM --- */

export function hmacSha256(key, data) {
  if (!isBytes(key) || !isBytes(data)) return failed(1);
  if (key.length > limits.dataBytes || data.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HMAC, [key, data], 32);
  return r.ok ? { status: 'ok', mac: r.payload } : r.res;
}

export function aesGcmEncrypt(key, iv, aad, plaintext) {
  if (!isBytes(key) || (key.length !== 16 && key.length !== 24 && key.length !== 32)
      || !isBytes(iv) || iv.length === 0 || !isBytes(aad) || !isBytes(plaintext)) return failed(1);
  if (iv.length > limits.dataBytes || aad.length > limits.dataBytes
      || plaintext.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_GCM_ENC, [key, iv, aad, plaintext], 16 + plaintext.length);
  if (!r.ok) return r.res;
  return { status: 'ok', tag: r.payload.slice(0, 16), ciphertext: r.payload.slice(16) };
}

export function aesGcmDecrypt(key, iv, aad, tag, ciphertext) {
  if (!isBytes(key) || (key.length !== 16 && key.length !== 24 && key.length !== 32)
      || !isBytes(iv) || iv.length === 0 || !isBytes(aad) || !isBytes(tag, 16)
      || !isBytes(ciphertext)) return failed(1);
  if (iv.length > limits.dataBytes || aad.length > limits.dataBytes
      || ciphertext.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_GCM_DEC, [key, iv, aad, tag, ciphertext], ciphertext.length);
  return r.ok ? { status: 'ok', plaintext: r.payload } : r.res;
}

/* --- BRC-32 HD Keys & BRC-75 / BIP-39 Mnemonics --- */

export function hdMaster(seed) {
  if (!isBytes(seed)) return failed(1);
  if (seed.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([0]), seed]);
  if (!r.ok) return r.res;
  const xprv = decodeUtf8(r.payload);
  return xprv !== null ? { status: 'ok', xprv } : runtimeFailed();
}

export function hdDeriveChild(keyB58, index) {
  if (typeof keyB58 !== 'string' || !isU32(index)) return failed(1);
  const keyBytes = utf8Enc.encode(keyB58);
  if (keyBytes.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([1]), keyBytes, u32Bytes(index)]);
  if (!r.ok) return r.res;
  const key = decodeUtf8(r.payload);
  return key !== null ? { status: 'ok', key } : runtimeFailed();
}

export function hdNeuter(xprvB58) {
  if (typeof xprvB58 !== 'string') return failed(1);
  const keyBytes = utf8Enc.encode(xprvB58);
  if (keyBytes.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([2]), keyBytes]);
  if (!r.ok) return r.res;
  const xpub = decodeUtf8(r.payload);
  return xpub !== null ? { status: 'ok', xpub } : runtimeFailed();
}

export function mnemonicFromEntropy(entropy) {
  if (!isBytes(entropy)) return failed(1);
  if (entropy.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([3]), entropy]);
  if (!r.ok) return r.res;
  const mnemonic = decodeUtf8(r.payload);
  return mnemonic !== null ? { status: 'ok', mnemonic } : runtimeFailed();
}

function mnemonicSeed(operation, mnemonic, passphrase) {
  const pass = typeof passphrase === 'string' ? utf8Enc.encode(passphrase.normalize('NFKD')) : passphrase;
  if (typeof mnemonic !== 'string' || !isBytes(pass)) return failed(1);
  const mnBytes = utf8Enc.encode(mnemonic);
  if (mnBytes.length > limits.dataBytes || pass.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([operation]), mnBytes, pass], 64);
  return r.ok ? { status: 'ok', seed: r.payload } : r.res;
}

export function seedFromMnemonic(mnemonic, passphrase = new Uint8Array(0)) {
  return mnemonicSeed(4, mnemonic, passphrase);
}

export function brc157SeedFromMnemonic(mnemonic, passphrase = new Uint8Array(0)) {
  return mnemonicSeed(6, mnemonic, passphrase);
}

export function brc75KeyFromMnemonic(mnemonic, passphrase = new Uint8Array(0)) {
  const pass = typeof passphrase === 'string' ? utf8Enc.encode(passphrase.normalize('NFKD')) : passphrase;
  if (typeof mnemonic !== 'string' || !isBytes(pass)) return failed(1);
  const mnBytes = utf8Enc.encode(mnemonic);
  if (mnBytes.length > limits.dataBytes || pass.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([5]), mnBytes, pass], 32);
  return r.ok ? { status: 'ok', privateKey: r.payload } : r.res;
}

/* --- BRC-140/157 recovery shares (OP_HD subops 7-11, Sweep 8 S12) ---
 * Secrets (key, seed, tape, shares, recovered entropy/seed) are never
 * logged or echoed on failure: failures return a bare status. The 8-hex
 * integrity tag is a public checksum and the only safe recovery field. */
function u16leBytes(v) { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); return b; }
function recoverWidthByte(width) {
  if (width === null || width === undefined) return 0;
  return [16, 20, 24, 28, 32].includes(width) ? width : -1;
}
function shareFieldBytes(shares) {
  if (!Array.isArray(shares)) return null;
  const out = [];
  for (const s of shares) {
    const b = typeof s === 'string' ? utf8Enc.encode(s) : s;
    if (!isBytes(b) || b.length > limits.dataBytes) return null;
    out.push(b);
  }
  return out;
}

export function splitRecoveryShares({ key, n, m, seed, tape } = {}) {
  if (!isBytes(key, 32) || !isBytes(seed, 64) || !isBytes(tape) || tape.length === 0 || tape.length % 32 !== 0
      || !Number.isInteger(n) || !Number.isInteger(m) || n < 0 || m < 0 || n > 0xffff || m > 0xffff) return failed(1);
  if (m > 256 || tape.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([7]), key, u16leBytes(n), u16leBytes(m), seed, tape]);
  if (!r.ok) return r.res;
  const shares = [];
  let start = 0;
  for (let i = 0; i <= r.payload.length; i++) {
    if (i === r.payload.length || r.payload[i] === 10) {
      const text = decodeUtf8(r.payload.slice(start, i));
      if (text === null || text.length === 0) return runtimeFailed();
      shares.push(text);
      start = i + 1;
    }
  }
  return { status: 'ok', shares };
}

export function reconstructRecoveryShares(shares) {
  const fields = shareFieldBytes(shares);
  if (fields === null || fields.length === 0) return failed(1);
  if (fields.length > 256) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([8]), ...fields], 32);
  return r.ok ? { status: 'ok', key: r.payload } : r.res;
}

function recoverCommon(operation, tag, key, width) {
  const wb = recoverWidthByte(width);
  if (typeof tag !== 'string' || tag.length !== 8 || !isBytes(key, 32) || wb < 0) return failed(1);
  return { fields: [new Uint8Array([operation]), utf8Enc.encode(tag), key, new Uint8Array([wb])] };
}

export function recoverEntropy(tag, key, width = null) {
  const c = recoverCommon(9, tag, key, width);
  if (c.status) return c;
  const r = callBridge(OP_HD, c.fields);
  return r.ok ? { status: 'ok', entropy: r.payload } : r.res;
}

export function recoverMnemonic(tag, key, width = null) {
  const c = recoverCommon(10, tag, key, width);
  if (c.status) return c;
  const r = callBridge(OP_HD, c.fields);
  if (!r.ok) return r.res;
  const mnemonic = decodeUtf8(r.payload);
  return mnemonic !== null ? { status: 'ok', mnemonic } : runtimeFailed();
}

export function seedFromRecoveryShares({ shares, width = null, passphrase = new Uint8Array(0) } = {}) {
  const pass = typeof passphrase === 'string' ? utf8Enc.encode(passphrase.normalize('NFKD')) : passphrase;
  const wb = recoverWidthByte(width);
  const fields = shareFieldBytes(shares);
  if (!isBytes(pass) || wb < 0 || fields === null || fields.length === 0) return failed(1);
  if (fields.length > 256 || pass.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_HD, [new Uint8Array([11]), new Uint8Array([wb]), pass, ...fields], 64);
  return r.ok ? { status: 'ok', seed: r.payload } : r.res;
}

/* --- BRC-16 P2PKH Scripts & BRC-106 ASM --- */

export function p2pkhLockScript(pubKeyHash) {
  if (!isBytes(pubKeyHash, 20)) return failed(1);
  const r = callBridge(OP_SCRIPT, [new Uint8Array([0]), pubKeyHash], 25);
  return r.ok ? { status: 'ok', script: r.payload } : r.res;
}

export function p2pkhUnlockScript(derSig, sighashType, pubSec) {
  if (!isBytes(derSig) || derSig.length === 0 || !isU8(sighashType) || !isPubSec(pubSec)) return failed(1);
  if (derSig.length > 80) return failed(29);
  const r = callBridge(OP_SCRIPT, [new Uint8Array([1]), new Uint8Array([sighashType]), derSig, pubSec]);
  return r.ok ? { status: 'ok', script: r.payload } : r.res;
}

/* --- BRC-16 Base58Check addresses (W6-D, OP_SCRIPT subops 4-7) --- */

const networkCode = (network) => network === 'mainnet' ? 0 : network === 'testnet' ? 1 : -1;

export function p2pkhAddressEncode(pubKeyHash, network = 'mainnet') {
  if (!isBytes(pubKeyHash, 20)) return failed(1);
  const code = networkCode(network);
  if (code < 0) return failed(1);
  const r = callBridge(OP_SCRIPT, [new Uint8Array([4]), new Uint8Array([code]), pubKeyHash]);
  if (!r.ok) return r.res;
  const address = decodeUtf8(r.payload);
  return address !== null ? { status: 'ok', address } : runtimeFailed();
}

export function p2pkhAddressDecode(address, network = null) {
  if (typeof address !== 'string') return failed(1);
  const bytes = utf8Enc.encode(address);
  if (bytes.length > 35) return failed(6);
  if (network === null) {
    const r = callBridge(OP_SCRIPT, [new Uint8Array([6]), bytes], 21);
    if (!r.ok) return r.res;
    const pubKeyHash = r.payload.slice(1, 21);
    const lock = p2pkhLockScript(pubKeyHash);
    if (lock.status !== 'ok') return lock;
    return {
      status: 'ok',
      network: r.payload[0] === 0 ? 'mainnet' : 'testnet',
      pubKeyHash,
      lockingScript: lock.script,
    };
  }
  const code = networkCode(network);
  if (code < 0) return failed(1);
  const r = callBridge(OP_SCRIPT, [new Uint8Array([5]), new Uint8Array([code]), bytes], 46);
  if (!r.ok) return r.res;
  return {
    status: 'ok',
    network,
    pubKeyHash: r.payload.slice(1, 21),
    lockingScript: r.payload.slice(21, 46),
  };
}

export function p2pkhLockingScriptToAddress(script, network = 'mainnet') {
  if (!isBytes(script)) return failed(1);
  if (script.length > limits.dataBytes) return failed(17);
  const code = networkCode(network);
  if (code < 0) return failed(1);
  const r = callBridge(OP_SCRIPT, [new Uint8Array([7]), new Uint8Array([code]), script]);
  if (!r.ok) return r.res;
  const address = decodeUtf8(r.payload);
  return address !== null ? { status: 'ok', address } : runtimeFailed();
}

/* --- BRC-12 transaction frame (OP_TX_FRAME modes 0/1/2) --- */

function txFrameDecode(mode, frame) {
  if (!isBytes(frame)) return failed(1);
  if (frame.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_TX_FRAME, [new Uint8Array([mode]), frame]);
  if (!r.ok) return r.res;
  const p = r.payload;
  if (p.length < 40) return runtimeFailed();
  const plen = new DataView(p.buffer, p.byteOffset + 32, 4).getUint32(0, false);
  const llen = new DataView(p.buffer, p.byteOffset + 36, 4).getUint32(0, false);
  if (p.length !== 40 + llen + plen) return runtimeFailed();
  return {
    status: 'ok',
    txid: p.slice(0, 32),
    payload: p.slice(40 + llen),
    leftover: p.slice(40, 40 + llen),
  };
}

export function txFrameDecodeExact(frame) {
  return txFrameDecode(0, frame);
}

export function txFrameDecodeStream(frame) {
  return txFrameDecode(1, frame);
}

export function txFrameEncodeRaw(rawTx) {
  if (!isBytes(rawTx)) return failed(1);
  if (rawTx.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_TX_FRAME, [new Uint8Array([2]), rawTx]);
  return r.ok ? { status: 'ok', frame: r.payload } : r.res;
}

/* --- BRC-74 standalone BUMP operations (OP_BUMP modes 0..4) --- */

export function bumpValidate(bump) {
  if (!isBytes(bump)) return failed(1);
  if (bump.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_BUMP, [new Uint8Array([0]), bump], 41);
  if (!r.ok) return r.res;
  const p = r.payload;
  const blockHeight = new DataView(p.buffer, p.byteOffset, 8).getBigUint64(0, true);
  return {
    status: 'ok',
    blockHeight,
    treeHeight: p[8],
    root: p.slice(9, 41),
  };
}

export function bumpCombine(left, right) {
  if (!isBytes(left) || !isBytes(right)) return failed(1);
  if (left.length > limits.rawBytes || right.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_BUMP, [new Uint8Array([1]), left, right]);
  return r.ok ? { status: 'ok', bump: r.payload } : r.res;
}

export function bumpToJson(bump) {
  if (!isBytes(bump)) return failed(1);
  if (bump.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_BUMP, [new Uint8Array([2]), bump]);
  if (!r.ok) return r.res;
  const json = decodeUtf8(r.payload);
  return json !== null ? { status: 'ok', json } : runtimeFailed();
}

export function bumpFromJson(json) {
  let bytes;
  if (typeof json === 'string') {
    bytes = utf8Enc.encode(json);
  } else if (isBytes(json)) {
    bytes = json;
  } else {
    return failed(1);
  }
  if (bytes.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_BUMP, [new Uint8Array([3]), bytes]);
  return r.ok ? { status: 'ok', bump: r.payload } : r.res;
}

export function bumpTrim(bump) {
  if (!isBytes(bump)) return failed(1);
  if (bump.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_BUMP, [new Uint8Array([4]), bump]);
  return r.ok ? { status: 'ok', bump: r.payload } : r.res;
}

export function asmEncode(script) {
  if (!isBytes(script)) return failed(1);
  if (script.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_SCRIPT, [new Uint8Array([2]), script]);
  if (!r.ok) return r.res;
  const asm = decodeUtf8(r.payload);
  return asm !== null ? { status: 'ok', asm } : runtimeFailed();
}

export function asmDecode(asmText) {
  if (typeof asmText !== 'string') return failed(1);
  const bytes = utf8Enc.encode(asmText);
  if (bytes.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_SCRIPT, [new Uint8Array([3]), bytes]);
  return r.ok ? { status: 'ok', script: r.payload } : r.res;
}

/* --- BIP-143/FORKID Sighash & BRC-221 Transaction Builder --- */

export function sighashDigest(rawTx, options) {
  if (!isBytes(rawTx) || !options || typeof options !== 'object') return failed(1);
  const { inputIndex, sourceSatoshis, subscript, sighashScope = 0x41 } = options;
  if (!isU32(inputIndex) || !isU64(sourceSatoshis) || !isBytes(subscript) || !isU32(sighashScope)) return failed(1);
  if (rawTx.length > limits.rawBytes || subscript.length > limits.dataBytes) return failed(17);
  const meta = new Uint8Array(8);
  const view = new DataView(meta.buffer);
  view.setUint32(0, inputIndex, true);
  view.setUint32(4, sighashScope, true);
  const r = callBridge(OP_SIGHASH, [meta, u64Bytes(sourceSatoshis), subscript, rawTx], 32);
  return r.ok ? { status: 'ok', digest: r.payload } : r.res;
}

export function txInputOutpoints(raw) {
  if (!isBytes(raw)) return failed(1);
  if (raw.length > limits.rawBytes) return failed(17);
  const r = callBridge(OP_TX_INPUT_OUTPOINTS, [raw]);
  if (!r.ok) return r.res;
  if (r.payload.length % 36 !== 0) return runtimeFailed();
  const outpoints = [];
  for (let offset = 0; offset < r.payload.length; offset += 36) {
    outpoints.push({ txid: r.payload.slice(offset, offset + 32), vout: readU32LE(r.payload, offset + 32) });
  }
  return { status: 'ok', outpoints };
}

function buildTransaction(request, distribution = 0, requiredCount = 0) {
  if (!request || typeof request !== 'object') return failed(1);
  const {
    version = 1,
    locktime = 0,
    satPerKb,
    dustFloor,
    maxAttempts = 8,
    changeScript = null,
    secret,
    sources,
    recipients,
  } = request;
  if (!isU32(version) || !isU32(locktime) || !isU32(satPerKb) || !isU64(dustFloor)
      || !isU8(maxAttempts) || (changeScript !== null && !isBytes(changeScript))
      || !isBytes(secret) || !Array.isArray(sources) || !Array.isArray(recipients)) return failed(1);
  if (sources.length > limits.buildSources || recipients.length > limits.buildRecipients
      || secret.length > limits.dataBytes
      || (changeScript !== null && changeScript.length > limits.dataBytes)) return failed(17);

  const meta = new Uint8Array(requiredCount ? 25 : distribution ? 23 : 22);
  const mv = new DataView(meta.buffer);
  mv.setUint32(0, version, true);
  mv.setUint32(4, locktime, true);
  mv.setUint32(8, satPerKb, true);
  mv.setBigUint64(12, dustFloor, true);
  meta[20] = maxAttempts;
  meta[21] = Number(changeScript !== null);
  if (distribution) meta[22] = distribution;
  if (requiredCount) mv.setUint16(23, requiredCount, true);

  const counts = new Uint8Array(4);
  const cv = new DataView(counts.buffer);
  cv.setUint16(0, sources.length, true);
  cv.setUint16(2, recipients.length, true);

  const fields = [meta, secret, changeScript ?? new Uint8Array(0), counts];
  for (const s of sources) {
    if (!s || typeof s !== 'object' || !isBytes(s.txid, 32) || !isU32(s.vout)
        || !isU64(s.satoshis) || !isU32(s.unlockingSize)
        || !isU32(s.sequence ?? 0xffffffff) || !isBytes(s.lockingScript)
        || !isBytes(s.groupKey ?? new Uint8Array(0))) return failed(1);
    const groupKey = s.groupKey ?? new Uint8Array(0);
    if (s.lockingScript.length > limits.dataBytes || groupKey.length > limits.dataBytes) return failed(17);
    const sm = new Uint8Array(52);
    sm.set(s.txid, 0);
    const sv = new DataView(sm.buffer);
    sv.setUint32(32, s.vout, true);
    sv.setBigUint64(36, s.satoshis, true);
    sv.setUint32(44, s.unlockingSize, true);
    sv.setUint32(48, s.sequence ?? 0xffffffff, true);
    fields.push(sm, s.lockingScript, groupKey);
  }
  for (const rcp of recipients) {
    if (!rcp || typeof rcp !== 'object' || !isU64(rcp.satoshis) || !isBytes(rcp.lockingScript)) return failed(1);
    if (rcp.lockingScript.length > limits.dataBytes) return failed(17);
    fields.push(u64Bytes(rcp.satoshis), rcp.lockingScript);
  }

  const r = callBridge(OP_BUILD_TX, fields);
  if (!r.ok) return r.res;
  if (r.payload.length < 36) return runtimeFailed();
  return {
    status: 'ok',
    fee: readU64LE(r.payload, 0),
    change: readU64LE(r.payload, 8),
    inputTotal: readU64LE(r.payload, 16),
    outputTotal: readU64LE(r.payload, 24),
    signedSize: readU32LE(r.payload, 32),
    rawTx: r.payload.slice(36),
  };
}

export function buildTx(request) {
  return buildTransaction(request);
}

export function buildTxWithRequired(request) {
  const count = request?.requiredInputCount;
  if (!isU32(count) || count === 0 || !Array.isArray(request.sources) || count > request.sources.length) return failed(1);
  return buildTransaction(request, 4, count);
}

export function beefSourceOutputs(beef, outpoints) {
  if (!isBytes(beef) || !Array.isArray(outpoints) || outpoints.length === 0) return failed(1);
  if (outpoints.length > limits.buildSources || beef.length > limits.receiptBytes) return failed(17);
  const packed = new Uint8Array(outpoints.length * 36);
  const view = new DataView(packed.buffer);
  for (const [index, row] of outpoints.entries()) {
    if (!row || !isBytes(row.txid, 32) || !isU32(row.vout)) return failed(1);
    packed.set(row.txid, index * 36);
    view.setUint32(index * 36 + 32, row.vout, true);
  }
  const result = callBridge(OP_BEEF_SOURCE_OUTPUTS, [beef, packed]);
  if (!result.ok) return result.res;
  const outputs = [];
  let offset = 0;
  for (let i = 0; i < outpoints.length; i += 1) {
    if (offset + 12 > result.payload.length) return runtimeFailed();
    const satoshis = readU64LE(result.payload, offset);
    const size = readU32LE(result.payload, offset + 8);
    offset += 12;
    if (offset + size > result.payload.length) return runtimeFailed();
    outputs.push({ satoshis, lockingScript: result.payload.slice(offset, offset + size) });
    offset += size;
  }
  return offset === result.payload.length ? { status: 'ok', outputs } : runtimeFailed();
}

export function buildDistribution(request) {
  if (!request || !Array.isArray(request.outputScripts)) return failed(1);
  const modes = ['sweep', 'split', 'consolidate'];
  const mode = modes.indexOf(request.mode) + 1;
  if (!mode) return failed(1);
  if (request.outputScripts.length > limits.buildRecipients) return failed(17);
  return buildTransaction({
    version: request.version,
    locktime: request.locktime,
    satPerKb: request.satPerKb,
    dustFloor: request.dustFloor,
    sources: request.sources,
    secret: new Uint8Array(0),
    recipients: request.outputScripts.map((lockingScript) => ({ satoshis: 0n, lockingScript })),
  }, mode);
}

/* --- BRC-36 Portable Outpoint Metadata & Verified Output Binding --- */

function unpackBrc36Record(payload) {
  if (payload.length < 53) return null;
  const hasScript = payload[44];
  if (hasScript > 1) return null;
  const scriptLen = readU32LE(payload, 45);
  if ((hasScript === 0 && scriptLen !== 0) || scriptLen > payload.length - 53) return null;
  const txLen = readU32LE(payload, 49 + scriptLen);
  if (txLen !== payload.length - 53 - scriptLen) return null;
  return {
    txid: payload.slice(0, 32),
    vout: readU32LE(payload, 32),
    satoshis: readU64LE(payload, 36),
    lockingScript: hasScript === 1 ? payload.slice(49, 49 + scriptLen) : null,
    tx: payload.slice(53 + scriptLen),
  };
}

function brc36Encode(sub, record) {
  if (!record || typeof record !== 'object') return failed(1);
  const { txid, vout, satoshis, lockingScript = null, tx } = record;
  if (!isBytes(txid, 32) || !isU32(vout) || !isU64(satoshis)
      || (lockingScript !== null && !isBytes(lockingScript)) || !isBytes(tx)) return failed(1);
  if ((lockingScript !== null && lockingScript.length > limits.dataBytes)
      || tx.length > limits.receiptBytes) return failed(17);
  const hasScript = lockingScript !== null ? 1 : 0;
  return callBridge(OP_BRC36_CODEC, [
    new Uint8Array([sub]),
    txid,
    u32Bytes(vout),
    u64Bytes(satoshis),
    new Uint8Array([hasScript]),
    lockingScript ?? new Uint8Array(0),
    tx,
  ]);
}

export function brc36EncodeBinary(record) {
  const r = brc36Encode(0, record);
  return r.ok ? { status: 'ok', bytes: r.payload } : r.res;
}

export function brc36EncodeJson(record) {
  const r = brc36Encode(2, record);
  if (!r.ok) return r.res;
  const json = decodeUtf8(r.payload);
  return json !== null ? { status: 'ok', json } : runtimeFailed();
}

export function brc36DecodeBinary(bytes) {
  if (!isBytes(bytes)) return failed(1);
  if (bytes.length > limits.receiptBytes) return failed(17);
  const r = callBridge(OP_BRC36_CODEC, [new Uint8Array([1]), bytes]);
  if (!r.ok) return r.res;
  const record = unpackBrc36Record(r.payload);
  return record !== null ? { status: 'ok', record } : runtimeFailed();
}

export function brc36DecodeJson(json) {
  const bytes = typeof json === 'string' ? utf8Enc.encode(json) : json;
  if (!isBytes(bytes)) return failed(1);
  if (bytes.length > limits.receiptBytes) return failed(17);
  const r = callBridge(OP_BRC36_CODEC, [new Uint8Array([3]), bytes]);
  if (!r.ok) return r.res;
  const record = unpackBrc36Record(r.payload);
  return record !== null ? { status: 'ok', record } : runtimeFailed();
}

function brc36Verify(format, payload, options) {
  if (!isBytes(payload) || !options || typeof options !== 'object') return failed(1);
  const { mode = 'atomic', baseHeight, anchor = null, headers, flags, scriptWork, minimumFee,
    finality = null } = options;
  if ((mode !== 'beef' && mode !== 'atomic') || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || !isU32(flags) || flags > 63
      || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))) return failed(1);
  if (payload.length > limits.receiptBytes || headers.length > limits.headers
      || scriptWork > limits.scriptWork) return failed(17);
  for (const header of headers) if (!isBytes(header, 80)) return failed(1);

  const meta = new Uint8Array(6);
  meta.set([Number(mode === 'atomic'), Number(anchor !== null), Number(finality !== null), flags]);
  new DataView(meta.buffer).setUint16(4, scriptWork, true);
  const r = callBridge(OP_BRC36_VERIFY, [
    new Uint8Array([format]), payload, meta, u64Bytes(baseHeight), u64Bytes(anchor?.height ?? 0n),
    anchor?.id ?? new Uint8Array(32), u64Bytes(minimumFee), u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n), ...headers,
  ]);
  if (!r.ok) return r.res;
  if (r.payload.length < 44) return runtimeFailed();
  return {
    status: 'ok',
    outpoint: {
      txid: r.payload.slice(0, 32),
      vout: readU32LE(r.payload, 32),
      satoshis: readU64LE(r.payload, 36),
      lockingScript: r.payload.slice(44),
    },
  };
}

export function brc36VerifyBinary(bytes, options) {
  return brc36Verify(0, bytes, options);
}

export function brc36VerifyJson(json, options) {
  const bytes = typeof json === 'string' ? utf8Enc.encode(json) : json;
  return brc36Verify(1, bytes, options);
}

export function verifyTscProof(proof, options) {
  if (!isBytes(proof) || !options || typeof options !== 'object') return failed(1);
  const {
    headers,
    allowLegacyTargets = false,
    checkPow = false,
    claimedHeight = null,
    expectedTxid = null,
  } = options;
  if (typeof allowLegacyTargets !== 'boolean' || typeof checkPow !== 'boolean'
      || !Array.isArray(headers)
      || (claimedHeight !== null && !isU64(claimedHeight))
      || (expectedTxid !== null && !isBytes(expectedTxid, 32))) {
    return failed(1);
  }
  if (proof.length > limits.receiptBytes || headers.length > limits.headers) return failed(17);
  const records = [];
  for (const h of headers) {
    if (!h || typeof h !== 'object' || !isU64(h.height) || !isBytes(h.id, 32) || !isBytes(h.header, 80)) {
      return failed(1);
    }
    records.push(u64Bytes(h.height), h.id, h.header);
  }
  const flags = (allowLegacyTargets ? 1 : 0)
    | (checkPow ? 2 : 0)
    | (claimedHeight !== null ? 4 : 0)
    | (expectedTxid !== null ? 8 : 0);
  const r = callBridge(OP_TSC_VERIFY, [
    proof,
    new Uint8Array([flags]),
    claimedHeight !== null ? u64Bytes(claimedHeight) : new Uint8Array(0),
    expectedTxid !== null ? expectedTxid : new Uint8Array(0),
    ...records,
  ]);
  if (!r.ok) return r.res;
  if (r.payload.length !== 104) return runtimeFailed();
  return {
    status: 'ok',
    verified: {
      height: readU64LE(r.payload, 0),
      blockHash: r.payload.slice(8, 40),
      txid: r.payload.slice(40, 72),
      merkleRoot: r.payload.slice(72, 104),
    },
  };
}

/* --- Spine E Waves 2c-3b: BRC-154 (OP 78), BRC-38/39/40 (OP 79), BRC-76 (OP 80) --- */

function lifecycleCode(status) {
  if (status === 'active') return 0;
  if (status === 'sunset') return 1;
  if (status === 'retired') return 2;
  return -1;
}

export function vault154CheckInfo(name, authMethods) {
  if (typeof name !== 'string' || !Array.isArray(authMethods) || authMethods.length > 64) return failed(1);
  const fields = [new Uint8Array([0]), utf8Enc.encode(name)];
  for (const m of authMethods) {
    if (typeof m !== 'string') return failed(1);
    fields.push(utf8Enc.encode(m));
  }
  const r = callBridge(OP_VAULT154, fields);
  return r.ok ? { status: 'ok' } : r.res;
}

export function vault154CheckEnroll(lifecycleStatus, share) {
  const lc = lifecycleCode(lifecycleStatus);
  if (lc < 0 || typeof share !== 'string') return failed(1);
  const r = callBridge(OP_VAULT154, [new Uint8Array([1]), new Uint8Array([lc]), utf8Enc.encode(share)]);
  return r.ok ? { status: 'ok' } : r.res;
}

export function vault154CheckRetrieve(lifecycleStatus, { retireAtEpoch = null, nowEpoch = 0n } = {}) {
  const lc = lifecycleCode(lifecycleStatus);
  const hasRet = retireAtEpoch !== null && retireAtEpoch !== undefined;
  if (lc < 0 || !isU64(nowEpoch) || (hasRet && !isU64(retireAtEpoch))) return failed(1);
  const r = callBridge(OP_VAULT154, [
    new Uint8Array([2]),
    new Uint8Array([lc, hasRet ? 1 : 0]),
    u64Bytes(hasRet ? retireAtEpoch : 0n),
    u64Bytes(nowEpoch),
  ]);
  return r.ok ? { status: 'ok', allowed: true } : r.res;
}

export function vault154CheckDepositPlan(origins, shares) {
  if (!Array.isArray(origins) || !Array.isArray(shares) || origins.length > 64 || shares.length > 64) return failed(1);
  const fields = [new Uint8Array([3]), new Uint8Array([origins.length])];
  for (const o of origins) {
    if (typeof o !== 'string') return failed(1);
    fields.push(utf8Enc.encode(o));
  }
  for (const s of shares) {
    if (typeof s !== 'string') return failed(1);
    fields.push(utf8Enc.encode(s));
  }
  const r = callBridge(OP_VAULT154, fields);
  return r.ok ? { status: 'ok' } : r.res;
}

export function brc38Validate(document) {
  const bytes = typeof document === 'string' ? utf8Enc.encode(document) : document;
  if (!isBytes(bytes)) return failed(1);
  if (bytes.length > limits.receiptBytes) return failed(17);
  const r = callBridge(OP_WALLET_DATA, [new Uint8Array([0]), bytes]);
  return r.ok ? { status: 'ok' } : r.res;
}

export function brc38Canonical(document) {
  const bytes = typeof document === 'string' ? utf8Enc.encode(document) : document;
  if (!isBytes(bytes)) return failed(1);
  if (bytes.length > limits.receiptBytes) return failed(17);
  const r = callBridge(OP_WALLET_DATA, [new Uint8Array([1]), bytes]);
  if (!r.ok) return r.res;
  const text = decodeUtf8(r.payload);
  return text !== null ? { status: 'ok', canonical: text, bytes: r.payload } : runtimeFailed();
}

export function brc38ValidatedCanonical(document) {
  const bytes = typeof document === 'string' ? utf8Enc.encode(document) : document;
  if (!isBytes(bytes)) return failed(1);
  if (bytes.length > limits.receiptBytes) return failed(17);
  const r = callBridge(OP_WALLET_DATA, [new Uint8Array([2]), bytes]);
  if (!r.ok) return r.res;
  const text = decodeUtf8(r.payload);
  return text !== null ? { status: 'ok', canonical: text, bytes: r.payload } : runtimeFailed();
}

export function brc38SelectExport(sourceSnapshot, userId) {
  const bytes = typeof sourceSnapshot === 'string' ? utf8Enc.encode(sourceSnapshot) : sourceSnapshot;
  if (!isBytes(bytes)) return failed(1);
  if (bytes.length > limits.receiptBytes) return failed(17);
  const idBig = typeof userId === 'number' && Number.isInteger(userId) ? BigInt(userId) : userId;
  if (typeof idBig !== 'bigint') return failed(1);
  const neg = idBig < 0n ? 1 : 0;
  const mag = neg ? -idBig : idBig;
  if (!isU64(mag)) return failed(1);
  const r = callBridge(OP_WALLET_DATA, [new Uint8Array([3]), bytes, new Uint8Array([neg]), u64Bytes(mag)]);
  if (!r.ok) return r.res;
  const text = decodeUtf8(r.payload);
  return text !== null ? { status: 'ok', canonical: text, bytes: r.payload } : runtimeFailed();
}

export function brc39ParseHeader(envelopeBytes) {
  if (!isBytes(envelopeBytes)) return failed(1);
  if (envelopeBytes.length > limits.receiptBytes) return failed(17);
  const r = callBridge(OP_WALLET_DATA, [new Uint8Array([4]), envelopeBytes]);
  if (!r.ok) return r.res;
  if (r.payload.length < 15) return runtimeFailed();
  const saltLength = r.payload[3];
  const nonceLength = r.payload[4];
  if (r.payload.length !== 15 + saltLength + nonceLength) return runtimeFailed();
  return {
    status: 'ok',
    header: {
      version: r.payload[0],
      innerFormat: r.payload[1],
      kdfType: r.payload[2],
      saltLength,
      nonceLength,
      parallelism: r.payload[5],
      hashLength: r.payload[6],
      iterations: readU32LE(r.payload, 7),
      memoryKiB: readU32LE(r.payload, 11),
      salt: r.payload.slice(15, 15 + saltLength),
      nonce: r.payload.slice(15 + saltLength),
    },
  };
}

export function brc39SealEnvelope({
  plaintext,
  key,
  salt,
  nonce,
  iterations = 7,
  memoryKiB = 131072,
  parallelism = 1,
  validateBrc38 = true,
} = {}) {
  const pt = typeof plaintext === 'string' ? utf8Enc.encode(plaintext) : plaintext;
  if (!isBytes(pt) || !isBytes(key) || !isBytes(salt) || !isBytes(nonce)
      || !isU32(iterations) || !isU32(memoryKiB) || !isU8(parallelism)
      || typeof validateBrc38 !== 'boolean') return failed(1);
  if (pt.length > limits.receiptBytes) return failed(17);
  const params = new Uint8Array(10);
  const dv = new DataView(params.buffer);
  dv.setUint32(0, iterations, true);
  dv.setUint32(4, memoryKiB, true);
  params[8] = parallelism;
  params[9] = validateBrc38 ? 1 : 0;
  const r = callBridge(OP_WALLET_DATA, [new Uint8Array([5]), pt, key, salt, nonce, params]);
  return r.ok ? { status: 'ok', envelope: r.payload } : r.res;
}

export function brc39OpenEnvelope(envelopeBytes, key, { validateBrc38 = true } = {}) {
  if (!isBytes(envelopeBytes) || !isBytes(key) || typeof validateBrc38 !== 'boolean') return failed(1);
  if (envelopeBytes.length > limits.receiptBytes) return failed(17);
  const r = callBridge(OP_WALLET_DATA, [new Uint8Array([6]), envelopeBytes, key, new Uint8Array([validateBrc38 ? 1 : 0])]);
  return r.ok ? { status: 'ok', plaintext: r.payload } : r.res;
}

export function brc40ValidateOffsets(names) {
  if (!Array.isArray(names) || names.length === 0 || names.length > 32) return failed(1);
  const fields = [new Uint8Array([7])];
  for (const n of names) {
    if (typeof n !== 'string') return failed(1);
    fields.push(utf8Enc.encode(n));
  }
  const r = callBridge(OP_WALLET_DATA, fields);
  return r.ok ? { status: 'ok' } : r.res;
}

export function brc40AdvanceCycle({
  since = null,
  counts,
  entityEmptyStates,
  cycleMaxUpdated = null,
} = {}) {
  if ((since !== null && typeof since !== 'string')
      || (cycleMaxUpdated !== null && typeof cycleMaxUpdated !== 'string')
      || !Array.isArray(counts) || counts.length !== 12
      || !Array.isArray(entityEmptyStates) || entityEmptyStates.length !== 12) return failed(1);
  const countsBuf = new Uint8Array(48);
  const dv = new DataView(countsBuf.buffer);
  for (let i = 0; i < 12; i++) {
    if (!isU32(counts[i])) return failed(1);
    dv.setUint32(i * 4, counts[i], true);
  }
  const statesBuf = new Uint8Array(12);
  for (let i = 0; i < 12; i++) {
    if (typeof entityEmptyStates[i] !== 'boolean') return failed(1);
    statesBuf[i] = entityEmptyStates[i] ? 1 : 0;
  }
  const r = callBridge(OP_WALLET_DATA, [
    new Uint8Array([8]),
    since !== null ? utf8Enc.encode(since) : new Uint8Array(0),
    countsBuf,
    statesBuf,
    cycleMaxUpdated !== null ? utf8Enc.encode(cycleMaxUpdated) : new Uint8Array(0),
  ]);
  if (!r.ok) return r.res;
  if (r.payload.length < 49) return runtimeFailed();
  const complete = r.payload[0] === 1;
  const outCounts = [];
  for (let i = 0; i < 12; i++) outCounts.push(readU32LE(r.payload, 1 + i * 4));
  const sinceBytes = r.payload.slice(49);
  const outSince = sinceBytes.length === 0 ? null : decodeUtf8(sinceBytes);
  if (sinceBytes.length > 0 && outSince === null) return runtimeFailed();
  return { status: 'ok', complete, counts: outCounts, since: outSince };
}

export function brc40IdMapAdvance({ existingLocalId = null, producerId, localId } = {}) {
  const hasEx = existingLocalId !== null && existingLocalId !== undefined;
  const p = typeof producerId === 'number' ? BigInt(producerId) : producerId;
  const l = typeof localId === 'number' ? BigInt(localId) : localId;
  const e = hasEx ? (typeof existingLocalId === 'number' ? BigInt(existingLocalId) : existingLocalId) : 0n;
  if (!isU64(p) || !isU64(l) || !isU64(e)) return failed(1);
  const r = callBridge(OP_WALLET_DATA, [
    new Uint8Array([9]),
    new Uint8Array([hasEx ? 1 : 0]),
    u64Bytes(e),
    u64Bytes(p),
    u64Bytes(l),
  ], 16);
  if (!r.ok) return r.res;
  return { status: 'ok', producerId: readU64LE(r.payload, 0), localId: readU64LE(r.payload, 8) };
}

export function gaspValidateInv({
  txid,
  vout,
  rawTx = null,
  proofKind = 0,
  proofBytes = null,
  metadataHash = null,
  spent = [],
} = {}) {
  if (!isBytes(txid) || !isU32(vout)
      || (rawTx !== null && !isBytes(rawTx))
      || !isU8(proofKind)
      || (proofBytes !== null && !isBytes(proofBytes))
      || (metadataHash !== null && !isBytes(metadataHash))
      || !Array.isArray(spent)) return failed(1);
  const spentBuf = new Uint8Array(spent.length * 68);
  const dv = new DataView(spentBuf.buffer);
  for (let i = 0; i < spent.length; i++) {
    const item = spent[i];
    if (!item || !isBytes(item.txid, 32) || !isU32(item.vout) || !isBytes(item.metadataHash, 32)) return failed(1);
    spentBuf.set(item.txid, i * 68);
    dv.setUint32(i * 68 + 32, item.vout, true);
    spentBuf.set(item.metadataHash, i * 68 + 36);
  }
  const r = callBridge(OP_GASP76, [
    new Uint8Array([0]),
    txid,
    u32Bytes(vout),
    rawTx ?? new Uint8Array(0),
    new Uint8Array([proofKind]),
    proofBytes ?? new Uint8Array(0),
    metadataHash ?? new Uint8Array(0),
    spentBuf,
  ]);
  return r.ok ? { status: 'ok' } : r.res;
}

export function gaspNextStep(hasTx, metadataMatches) {
  if (typeof hasTx !== 'boolean' || typeof metadataMatches !== 'boolean') return failed(1);
  const r = callBridge(OP_GASP76, [new Uint8Array([1]), new Uint8Array([hasTx ? 1 : 0, metadataMatches ? 1 : 0])], 1);
  if (!r.ok) return r.res;
  const names = ['NoAction', 'RequestTransaction', 'RequestMetadata'];
  const decision = names[r.payload[0]];
  return decision ? { status: 'ok', decision } : runtimeFailed();
}

export function gaspScanInv({
  txid,
  vout,
  rawTx,
  proofKind,
  proofBytes,
  baseHeight = 0n,
  anchor = null,
  headers = [],
  flags = 0,
  scriptWork = 4096,
  minimumFee = 0n,
  finality = null,
} = {}) {
  if (!isBytes(txid, 32) || !isU32(vout) || !isBytes(rawTx)
      || (proofKind !== 1 && proofKind !== 2) || !isBytes(proofBytes)
      || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || !isU32(flags) || flags > 63
      || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))) return failed(1);
  for (const h of headers) if (!isBytes(h, 80)) return failed(1);
  const meta = new Uint8Array(6);
  meta.set([0, Number(anchor !== null), Number(finality !== null), flags]);
  new DataView(meta.buffer).setUint16(4, scriptWork, true);
  const r = callBridge(OP_GASP76, [
    new Uint8Array([2]),
    txid,
    u32Bytes(vout),
    rawTx,
    new Uint8Array([proofKind]),
    proofBytes,
    meta,
    u64Bytes(baseHeight),
    u64Bytes(anchor?.height ?? 0n),
    anchor?.id ?? new Uint8Array(32),
    u64Bytes(minimumFee),
    u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n),
    ...headers,
  ]);
  return r.ok ? { status: 'ok', outcome: 'Accepted' } : r.res;
}
