import core from './wallet_core.mjs';
import { certificateApi } from './wallet_certificates.mjs';
import { brc103Api } from './wallet_brc103.mjs';
import { brc104Api } from './wallet_brc104.mjs';
import { brc116Api } from './wallet_brc116.mjs';
import { brc69Api } from './wallet_brc69.mjs';
import { brc100WireApi } from './wallet_brc100.mjs';

export const certificates = certificateApi(callWallet);
export const brc103 = brc103Api(callWallet);
export const brc104 = brc104Api(callWallet);
export const brc116 = brc116Api(callWallet);
export const linkage = brc69Api(callWallet);
export const brc100Wire = brc100WireApi({ walletWire100Request, walletWire100Response });

export const ABI_VERSION = 1;
export const STATE_VERSION = 1;

const MAX_RAW_BYTES = 65536;
const MAX_RECEIPT_BYTES = 131072;
const MAX_REPLY_BYTES = 65024;
const MAX_DATA_BYTES = 64512;
const MAX_HEADERS = 256;
const MAX_SCRIPT_WORK = 4096;

const OP_BRC43 = 32;
const OP_BRC77_SIGN = 33;
const OP_BRC77_VERIFY = 34;
const OP_BRC78_ENC = 35;
const OP_BRC78_DEC = 36;
const OP_WALLET_CREATE = 37;
const OP_WALLET_SIGN = 38;
const OP_WALLET_ABORT = 39;
const OP_WALLET_INTERNALIZE = 40;
const OP_WALLET_LIST_OUTPUTS = 41;
const OP_WALLET_CREATE_SPARSE = 42;
const OP_WALLET_INTERNALIZE_SPARSE = 43;
const OP_WALLET_OBSERVE_MINED = 44;
const OP_WALLET_RECONCILE_CHAIN = 45;
const OP_WALLET_BALANCE_BREAKDOWN = 46;
const OP_WALLET_NOSEND = 47;
const OP_WALLET_COLOR207 = 48;
const OP_WALLET_PAGE_BEEF = 49;
const OP_WALLET_LIST_ACTIONS = 50;
const OP_WALLET_ATOMIC_SUBJECT = 51;
const OP_WALLET_SIGNABLE = 52;
const OP_WALLET_ACTION_BEEF = 53;
const OP_WALLET_WIRE100 = 54;
const OP_WALLET_RELINQUISH_OUTPUT = 55;
const OP_WALLET_RECEIVE_DISCOVER = 57;
const OP_WALLET_RECEIVE_ADOPT = 58;
const OP_WALLET_RECEIVE_ALLOCATE = 59;
const OP_WALLET_RECEIVE_UNSEE = 60;
const OP_WALLET_RECEIVE_DECIDE = 61;
const OP_WALLET_RECEIVE_FINISH = 62;
const OP_WALLET_RECEIVE_PRUNE = 63;
const OP_WALLET_RECEIVE_DEEP_RESURRECT = 64;
const OP_WALLET_RECEIVE_RECOVER = 65;
const OP_WALLET_RECEIVE_GAP = 69;
const OP_BRC3 = 71;
const OP_BRC2 = 72;
const OP_BRC103 = 73;
const OP_BRC104 = 74;
const OP_BRC116 = 75;
const OP_BRC69_LINKAGE = 76;

const statuses = [
  'ok', 'bad-argument', 'bad-byte', 'truncated', 'trailing', 'non-minimal', 'too-long',
  'unsupported', 'no-output', 'invalid-receipt', 'untrusted-anchor', 'missing-finality-context',
  'missing-spend-evidence', 'subject-fee-not-positive', 'payment-terms-mismatch',
  'script-invalid', 'missing-dependency', 'resource-limit', 'fee-below-policy',
  'worker-start-failed', 'worker-failed', 'worker-protocol', 'worker-deadline', 'runtime-failed',
  'crypto-invalid', 'auth-failed', 'low-s-required', 'buffer-too-small',
  'insufficient-funds', 'invalid-format',
  'duplicate-reference', 'unknown-reference', 'released-reference',
  'outpoint-reserved', 'outpoint-not-spendable', 'invalid-transition',
  'brc29-mismatch', 'permission-denied', 'wrong-recipient', 'invalid-difficulty',
  'payment-script-mismatch', 'payment-amount-short', 'missing-reference',
];

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder('utf-8', { fatal: true });
const failed = (code) => ({ status: statuses[code] ?? 'runtime-failed' });
const runtimeFailed = () => ({ status: 'runtime-failed' });
const HAS_SAB = typeof SharedArrayBuffer === 'function';
const isBytes = (v, width) => v instanceof Uint8Array
  && !(HAS_SAB && v.buffer instanceof SharedArrayBuffer)
  && (width === undefined || v.length === width);
const isU32 = (v) => Number.isInteger(v) && v >= 0 && v <= 0xffffffff;
const isU64 = (v) => typeof v === 'bigint' && v >= 0n && v <= 0xffffffffffffffffn;
const toBytes = (v) => (typeof v === 'string' ? utf8Enc.encode(v) : v);

function list(items, map) {
  let tail = { $: 'Nil' };
  for (let i = items.length - 1; i >= 0; --i) {
    tail = { $: 'Con', head: map ? map(items[i]) : items[i], tail };
  }
  return tail;
}

function u64Bytes(word) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, word, true);
  return out;
}

function concatBytes(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

class Writer {
  constructor() { this.chunks = []; }
  u8(v) { this.chunks.push(new Uint8Array([v & 0xff])); }
  u16(v) { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); this.chunks.push(b); }
  u32(v) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); this.chunks.push(b); }
  u64(v) { this.chunks.push(u64Bytes(v)); }
  raw(b) { this.chunks.push(b); }
  blob(b) { this.u16(b.length); this.raw(b); }
  optBlob(b) { if (b == null) { this.u8(0); } else { this.u8(1); this.blob(b); } }
  blobs(arr) { this.u16(arr.length); for (const b of arr) this.blob(b); }
  txids(arr) { this.u16(arr.length); for (const t of arr) this.raw(t); }
  finish() { return concatBytes(this.chunks); }
}

class Reader {
  constructor(bytes) { this.b = bytes; this.pos = 0; this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); }
  need(n) { if (this.pos + n > this.b.length) throw new Error('eof'); }
  u8() { this.need(1); return this.b[this.pos++]; }
  u16() { this.need(2); const v = this.dv.getUint16(this.pos, true); this.pos += 2; return v; }
  u32() { this.need(4); const v = this.dv.getUint32(this.pos, true); this.pos += 4; return v; }
  u64() { this.need(8); const v = this.dv.getBigUint64(this.pos, true); this.pos += 8; return v; }
  exact(n) { this.need(n); const out = this.b.slice(this.pos, this.pos + n); this.pos += n; return out; }
  blob() { return this.exact(this.u16()); }
  optBlob() {
    const tag = this.u8();
    if (tag > 1) throw new Error('invalid optional field tag');
    return tag === 0 ? null : this.blob();
  }
  blobs() { const n = this.u16(); const out = []; for (let i = 0; i < n; ++i) out.push(this.blob()); return out; }
  txids() { const n = this.u16(); const out = []; for (let i = 0; i < n; ++i) out.push(this.exact(32)); return out; }
  done() { return this.pos === this.b.length; }
}

function writeSources(w, sources) {
  w.u16(sources.length);
  for (const s of sources) {
    w.raw(s.txid);
    w.u16(s.outputs.length);
    for (const o of s.outputs) {
      w.u64(o.satoshis);
      w.blob(o.lockingScript);
    }
  }
}

function readSources(r) {
  const n = r.u16();
  const out = [];
  for (let i = 0; i < n; ++i) {
    const txid = r.exact(32);
    const m = r.u16();
    const outputs = [];
    for (let j = 0; j < m; ++j) {
      outputs.push({ satoshis: r.u64(), lockingScript: r.blob() });
    }
    out.push({ txid, outputs });
  }
  return out;
}

function writeOutpoints(w, ops) {
  w.u16(ops.length);
  for (const op of ops) {
    w.raw(op.txid);
    w.u32(op.vout);
  }
}

function readOutpoints(r) {
  const n = r.u16();
  const out = [];
  for (let i = 0; i < n; ++i) out.push({ txid: r.exact(32), vout: r.u32() });
  return out;
}

function writeDraftOuts(w, outs) {
  w.u16(outs.length);
  for (const o of outs) {
    w.u32(o.outputIndex);
    w.optBlob(o.basket == null ? null : toBytes(o.basket));
    w.blobs((o.tags ?? []).map(toBytes));
    w.optBlob(o.customInstructions == null ? null : toBytes(o.customInstructions));
  }
}

function readDraftOuts(r) {
  const n = r.u16();
  const out = [];
  for (let i = 0; i < n; ++i) {
    out.push({
      outputIndex: r.u32(),
      basket: r.optBlob(),
      tags: r.blobs(),
      customInstructions: r.optBlob(),
    });
  }
  return out;
}

/* --- Canonical WST1/WST2 Scoped Working-Set & EVS1 Outbox Codecs --- */

function encodeInclusion(inclusion) {
  if (!isU64(inclusion.height) || !isBytes(inclusion.blockId, 32)) {
    throw new RangeError('invalid wallet chain inclusion');
  }
  return concatBytes([u64Bytes(inclusion.height), inclusion.blockId]);
}

function encodeChainSpend(spend) {
  if (!isBytes(spend.txid, 32)) throw new RangeError('invalid wallet chain spend txid');
  return concatBytes([spend.txid, encodeInclusion(spend)]);
}

function readInclusion(r) {
  const inclusion = { height: r.u64(), blockId: r.exact(32) };
  if (!r.done()) throw new Error('trailing wallet chain inclusion bytes');
  return inclusion;
}

export function emptyWalletState() {
  return { version: STATE_VERSION, drafts: [], released: [], outputs: [], noSendTxids: [] };
}

export function encodeWalletState(state) {
  const w = new Writer();
  const outputs = state.outputs ?? [];
  const observed = outputs.some((o) => o.confirmation || o.chainSpend);
  w.raw(Uint8Array.of(87, 83, 84, observed ? 2 : STATE_VERSION));
  const drafts = state.drafts ?? [];
  w.u16(drafts.length);
  for (const d of drafts) {
    w.blob(toBytes(d.reference));
    w.u8(d.state === 'signed' ? 1 : d.state === 'aborted' ? 2 : 0);
    w.blob(d.rawTx);
    writeSources(w, d.sources ?? []);
    writeOutpoints(w, d.reserved ?? []);
    writeDraftOuts(w, d.newOutputs ?? []);
  }
  w.blobs((state.released ?? []).map(toBytes));
  w.u16(outputs.length);
  for (const o of outputs) {
    w.raw(o.txid);
    w.u32(o.vout);
    w.u64(o.satoshis);
    w.blob(o.lockingScript);
    w.optBlob(o.basket == null ? null : toBytes(o.basket));
    w.blobs((o.tags ?? []).map(toBytes));
    w.optBlob(o.customInstructions == null ? null : toBytes(o.customInstructions));
    if (o.confirmation || o.chainSpend) w.u8(3);
    if (o.status === 'spent') {
      w.u8(2);
    } else if (o.status === 'reserved') {
      w.u8(1);
      w.blob(toBytes(o.reservedBy));
    } else {
      w.u8(0);
    }
    if (o.confirmation || o.chainSpend) {
      w.optBlob(o.confirmation ? encodeInclusion(o.confirmation) : null);
      w.optBlob(o.chainSpend ? encodeChainSpend(o.chainSpend) : null);
    }
  }
  w.txids(state.noSendTxids ?? []);
  return w.finish();
}

export function decodeWalletState(bytes) {
  const r = new Reader(bytes);
  const magic = r.exact(4);
  const version = magic[3];
  if (magic[0] !== 87 || magic[1] !== 83 || magic[2] !== 84 || (version !== 1 && version !== 2)) {
    throw new Error('invalid wallet state header');
  }
  const nd = r.u16();
  const drafts = [];
  for (let i = 0; i < nd; ++i) {
    const reference = r.blob();
    const stTag = r.u8();
    const state = stTag === 1 ? 'signed' : stTag === 2 ? 'aborted' : 'pending';
    const rawTx = r.blob();
    const sources = readSources(r);
    const reserved = readOutpoints(r);
    const newOutputs = readDraftOuts(r);
    drafts.push({ reference, state, rawTx, sources, reserved, newOutputs });
  }
  const released = r.blobs();
  const no = r.u16();
  const outputs = [];
  let observed = false;
  for (let i = 0; i < no; ++i) {
    const txid = r.exact(32);
    const vout = r.u32();
    const satoshis = r.u64();
    const lockingScript = r.blob();
    const basket = r.optBlob();
    const tags = r.blobs();
    const customInstructions = r.optBlob();
    const tag = r.u8();
    const sTag = tag === 3 && version === 2 ? r.u8() : tag;
    if (sTag > 2) throw new Error('invalid wallet output status');
    const status = sTag === 2 ? 'spent' : sTag === 1 ? 'reserved' : 'unspent';
    const reservedBy = sTag === 1 ? r.blob() : null;
    const output = { txid, vout, satoshis, lockingScript, basket, tags, customInstructions, status, reservedBy };
    if (tag === 3) {
      observed = true;
      const funding = r.optBlob();
      const spending = r.optBlob();
      if (!funding && !spending) throw new Error('empty wallet chain evidence');
      if (funding) output.confirmation = readInclusion(new Reader(funding));
      if (spending) {
        const spend = new Reader(spending);
        const spendingTxid = spend.exact(32);
        output.chainSpend = { txid: spendingTxid, ...readInclusion(spend) };
      }
    }
    outputs.push(output);
  }
  const noSendTxids = r.txids();
  if (!r.done() || observed !== (version === 2)) throw new Error('invalid wallet state');
  return { version, drafts, released, outputs, noSendTxids };
}

export function decodeAdapterEvents(bytes) {
  const r = new Reader(bytes);
  const n = r.u16();
  const events = [];
  for (let i = 0; i < n; ++i) {
    const kind = r.u8();
    if (kind === 0) events.push({ kind: 'broadcast', txid: r.exact(32) });
    else if (kind === 1) events.push({ kind: 'store-internalized', txid: r.exact(32) });
    else if (kind === 2) events.push({ kind: 'no-send', txid: r.exact(32) });
    else if (kind === 3) events.push({ kind: 'send-with', txids: r.txids() });
    else throw new Error('unknown event kind');
  }
  if (!r.done()) throw new Error('trailing EVS1 bytes');
  return events;
}

function drainBytes(node, exactLen) {
  const out = [];
  let cur = node;
  while (cur.$ === 'Con') {
    if (!isU32(cur.head) || cur.head > 255 || out.length >= MAX_REPLY_BYTES) return null;
    out.push(cur.head);
    cur = cur.tail;
  }
  if (cur.$ !== 'Nil') return null;
  if (exactLen !== null && out.length !== exactLen) return null;
  return Uint8Array.from(out);
}

function callWallet(op, fields, exactLen = null) {
  try {
    const wire = [new Uint8Array([66, 83, 86, op]), ...fields];
    let value = core.wallet_eval(list(wire, (f) => list(f)));
    if (!value || value.$ !== 'Con') return { ok: false, res: runtimeFailed() };
    const code = value.head;
    value = value.tail;
    if (code !== 0) {
      return { ok: false, res: value.$ === 'Nil' && statuses[code] ? failed(code) : runtimeFailed() };
    }
    const payload = drainBytes(value, exactLen);
    if (payload === null) return { ok: false, res: runtimeFailed() };
    return { ok: true, payload };
  } catch {
    return { ok: false, res: runtimeFailed() };
  }
}

function encodeSpvFields(spv) {
  const {
    mode = 'atomic', baseHeight = 0n, anchor = null, headers = [],
    flags = 25, scriptWork = 4096, minimumFee = 0n, finality = null,
  } = spv ?? {};
  if ((mode !== 'beef' && mode !== 'atomic') || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || headers.length > MAX_HEADERS
      || !isU32(flags) || flags > 63 || !isU32(scriptWork) || scriptWork > MAX_SCRIPT_WORK
      || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))) {
    return null;
  }
  for (const h of headers) if (!isBytes(h, 80)) return null;
  const meta = new Uint8Array(6);
  meta.set([Number(mode === 'atomic'), Number(anchor !== null), Number(finality !== null), flags]);
  new DataView(meta.buffer).setUint16(4, scriptWork, true);
  return {
    meta,
    base: u64Bytes(baseHeight),
    anchorH: u64Bytes(anchor?.height ?? 0n),
    anchorId: anchor?.id ?? new Uint8Array(32),
    minFee: u64Bytes(minimumFee),
    finH: u64Bytes(finality?.height ?? 0n),
    finMtp: u64Bytes(finality?.medianTimePast ?? 0n),
    headers,
  };
}

function encodeCanonicalHeaders(records) {
  if (!Array.isArray(records) || records.length > MAX_HEADERS) return null;
  const fields = [];
  for (const record of records) {
    if (!record || !isU64(record.height) || !isBytes(record.id, 32) || !isBytes(record.header, 80)) return null;
    fields.push(u64Bytes(record.height), record.id, record.header);
  }
  return fields;
}

function encodeSparseSpvFields(spv, policy) {
  const headers = encodeCanonicalHeaders(spv.canonicalHeaders);
  if (!headers || !policy) return null;
  const { meta, minFee, finH, finMtp } = policy;
  return [Uint8Array.of(meta[0], ...meta.slice(2)), minFee, finH, finMtp, ...headers];
}

/* --- BRC-43 Key Derivation --- */

export function brc43Derive(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const {
    securityLevel, protocolName, keyId, counterparty = 'self',
    forSelf = false, wantPrivate = false, privateKey,
  } = options;
  if (!Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2
      || typeof protocolName !== 'string' || typeof keyId !== 'string'
      || /[\uD800-\uDFFF]/u.test(protocolName) || /[\uD800-\uDFFF]/u.test(keyId)
    || typeof forSelf !== 'boolean' || typeof wantPrivate !== 'boolean'
      || !isBytes(privateKey, 32)) return failed(1);
  let cpMode = 0;
  let cpPub = new Uint8Array(0);
  if (counterparty === 'self') cpMode = 0;
  else if (counterparty === 'anyone') cpMode = 1;
  else if (isBytes(counterparty, 33) || isBytes(counterparty, 65)) { cpMode = 2; cpPub = counterparty; }
  else return failed(1);

  const meta = new Uint8Array([securityLevel, cpMode, Number(forSelf), Number(wantPrivate)]);
  const r = callWallet(
    OP_BRC43,
    [meta, privateKey, utf8Enc.encode(protocolName), utf8Enc.encode(keyId), cpPub],
    wantPrivate ? 32 : 33,
  );
  if (!r.ok) return r.res;
  return wantPrivate
    ? { status: 'ok', privateKey: r.payload }
    : { status: 'ok', publicKey: r.payload };
}

/* --- BRC-3 Digital Signature Creation & Verification (OP 71) --- */

function parseBrc3Counterparty(counterparty) {
  if (counterparty === 'self') return { mode: 0, pub: new Uint8Array(0) };
  if (counterparty === 'anyone') return { mode: 1, pub: new Uint8Array(0) };
  if (isBytes(counterparty, 33)) return { mode: 2, pub: counterparty };
  return null;
}

export function brc3CreateSignature(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const {
    securityLevel, protocolName, keyId, counterparty = 'anyone',
    data = undefined, hashToDirectlySign = undefined, privateKey,
  } = options;
  if (!Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2
      || typeof protocolName !== 'string' || typeof keyId !== 'string'
      || /[\uD800-\uDFFF]/u.test(protocolName) || /[\uD800-\uDFFF]/u.test(keyId)
      || !isBytes(privateKey, 32)) return failed(1);
  const cp = parseBrc3Counterparty(counterparty);
  if (!cp) return failed(1);
  const hasData = data !== undefined && data !== null;
  const hasHash = hashToDirectlySign !== undefined && hashToDirectlySign !== null;
  if (hasData === hasHash) return failed(1);
  const payload = hasHash ? hashToDirectlySign : toBytes(data);
  if (!isBytes(payload)) return failed(1);
  const protoBytes = utf8Enc.encode(protocolName);
  const kidBytes = utf8Enc.encode(keyId);
  if (protoBytes.length > MAX_DATA_BYTES || kidBytes.length > MAX_DATA_BYTES
      || payload.length > MAX_DATA_BYTES) return failed(17);
  const meta = new Uint8Array([0, securityLevel, cp.mode, Number(hasHash)]);
  const r = callWallet(OP_BRC3, [meta, privateKey, protoBytes, kidBytes, cp.pub, payload]);
  return r.ok ? { status: 'ok', signature: r.payload } : r.res;
}

export function brc3VerifySignature(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const {
    securityLevel, protocolName, keyId, counterparty = 'self',
    forSelf = false, data = undefined, hashToDirectlyVerify = undefined,
    signature, privateKey,
  } = options;
  if (!Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2
      || typeof protocolName !== 'string' || typeof keyId !== 'string'
      || /[\uD800-\uDFFF]/u.test(protocolName) || /[\uD800-\uDFFF]/u.test(keyId)
      || typeof forSelf !== 'boolean' || !isBytes(signature) || !isBytes(privateKey, 32)) return failed(1);
  const cp = parseBrc3Counterparty(counterparty);
  if (!cp) return failed(1);
  const hasData = data !== undefined && data !== null;
  const hasHash = hashToDirectlyVerify !== undefined && hashToDirectlyVerify !== null;
  if (hasData === hasHash) return failed(1);
  const payload = hasHash ? hashToDirectlyVerify : toBytes(data);
  if (!isBytes(payload)) return failed(1);
  const protoBytes = utf8Enc.encode(protocolName);
  const kidBytes = utf8Enc.encode(keyId);
  if (protoBytes.length > MAX_DATA_BYTES || kidBytes.length > MAX_DATA_BYTES
      || payload.length > MAX_DATA_BYTES) return failed(17);
  if (signature.length > 128) return failed(29);
  const meta = new Uint8Array([1, securityLevel, cp.mode, Number(hasHash), Number(forSelf)]);
  const r = callWallet(OP_BRC3, [meta, privateKey, protoBytes, kidBytes, cp.pub, payload, signature], 1);
  if (!r.ok) return r.res;
  return r.payload[0] === 1 ? { status: 'ok', valid: true } : runtimeFailed();
}

/** BRC-2 authenticated encryption (OP 72, bsv-av1e.58).
 * Caller MUST supply a fresh CSPRNG 32-byte iv on every call.
 * counterparty defaults to 'self'; counterparty='anyone' MUST NOT be represented as confidential. */
export function brc2Encrypt(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const {
    securityLevel, protocolName, keyId, counterparty = 'self',
    iv, plaintext, privateKey,
  } = options;
  const pt = toBytes(plaintext);
  if (!Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2
      || typeof protocolName !== 'string' || typeof keyId !== 'string'
      || /[\uD800-\uDFFF]/u.test(protocolName) || /[\uD800-\uDFFF]/u.test(keyId)
      || !isBytes(iv) || !isBytes(pt) || !isBytes(privateKey, 32)) return failed(1);
  const cp = parseBrc3Counterparty(counterparty);
  if (!cp) return failed(1);
  const protoBytes = utf8Enc.encode(protocolName);
  const kidBytes = utf8Enc.encode(keyId);
  if (protoBytes.length > MAX_DATA_BYTES || kidBytes.length > MAX_DATA_BYTES
      || pt.length > MAX_DATA_BYTES) return failed(17);
  if (iv.length > 64) return failed(29);
  const meta = new Uint8Array([0, securityLevel, cp.mode]);
  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, iv, pt]);
  return r.ok ? { status: 'ok', ciphertext: r.payload } : r.res;
}

/** BRC-2 authenticated decryption (OP 72, bsv-av1e.58). counterparty defaults to 'self'. */
export function brc2Decrypt(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const {
    securityLevel, protocolName, keyId, counterparty = 'self',
    ciphertext, privateKey,
  } = options;
  if (!Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2
      || typeof protocolName !== 'string' || typeof keyId !== 'string'
      || /[\uD800-\uDFFF]/u.test(protocolName) || /[\uD800-\uDFFF]/u.test(keyId)
      || !isBytes(ciphertext) || !isBytes(privateKey, 32)) return failed(1);
  const cp = parseBrc3Counterparty(counterparty);
  if (!cp) return failed(1);
  const protoBytes = utf8Enc.encode(protocolName);
  const kidBytes = utf8Enc.encode(keyId);
  if (protoBytes.length > MAX_DATA_BYTES || kidBytes.length > MAX_DATA_BYTES
      || ciphertext.length > MAX_REPLY_BYTES) return failed(17);
  const meta = new Uint8Array([1, securityLevel, cp.mode]);
  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, ciphertext]);
  return r.ok ? { status: 'ok', plaintext: r.payload } : r.res;
}

/** BRC-2 HMAC-SHA256 creation (OP 72, bsv-av1e.58). counterparty defaults to 'self'. */
export function brc2CreateHmac(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const {
    securityLevel, protocolName, keyId, counterparty = 'self',
    data, privateKey,
  } = options;
  const msg = toBytes(data);
  if (!Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2
      || typeof protocolName !== 'string' || typeof keyId !== 'string'
      || /[\uD800-\uDFFF]/u.test(protocolName) || /[\uD800-\uDFFF]/u.test(keyId)
      || !isBytes(msg) || !isBytes(privateKey, 32)) return failed(1);
  const cp = parseBrc3Counterparty(counterparty);
  if (!cp) return failed(1);
  const protoBytes = utf8Enc.encode(protocolName);
  const kidBytes = utf8Enc.encode(keyId);
  if (protoBytes.length > MAX_DATA_BYTES || kidBytes.length > MAX_DATA_BYTES
      || msg.length > MAX_DATA_BYTES) return failed(17);
  const meta = new Uint8Array([2, securityLevel, cp.mode]);
  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, msg], 32);
  return r.ok ? { status: 'ok', hmac: r.payload } : r.res;
}

/** BRC-2 HMAC-SHA256 verification (OP 72, bsv-av1e.58). counterparty defaults to 'self'. */
export function brc2VerifyHmac(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const {
    securityLevel, protocolName, keyId, counterparty = 'self',
    data, hmac, privateKey,
  } = options;
  const msg = toBytes(data);
  if (!Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2
      || typeof protocolName !== 'string' || typeof keyId !== 'string'
      || /[\uD800-\uDFFF]/u.test(protocolName) || /[\uD800-\uDFFF]/u.test(keyId)
      || !isBytes(msg) || !isBytes(hmac) || !isBytes(privateKey, 32)) return failed(1);
  const cp = parseBrc3Counterparty(counterparty);
  if (!cp) return failed(1);
  const protoBytes = utf8Enc.encode(protocolName);
  const kidBytes = utf8Enc.encode(keyId);
  if (protoBytes.length > MAX_DATA_BYTES || kidBytes.length > MAX_DATA_BYTES
      || msg.length > MAX_DATA_BYTES) return failed(17);
  if (hmac.length > 64) return failed(29);
  const meta = new Uint8Array([3, securityLevel, cp.mode]);
  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, msg, hmac], 1);
  if (!r.ok) return r.res;
  return r.payload[0] === 1 ? { status: 'ok', valid: true } : runtimeFailed();
}

/* --- BRC-77 Signed Messages & BRC-78 Encrypted Messages --- */

export function brc77Sign(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const { signerPriv, verifierPub = null, keyId, message } = options;
  const msg = toBytes(message);
  if (!isBytes(signerPriv, 32) || !isBytes(keyId, 32) || !isBytes(msg)
      || (verifierPub !== null && !isBytes(verifierPub, 33))) return failed(1);
  if (msg.length > MAX_DATA_BYTES) return failed(17);
  const designated = verifierPub !== null ? 1 : 0;
  const r = callWallet(OP_BRC77_SIGN, [
    new Uint8Array([designated]), signerPriv, verifierPub ?? new Uint8Array(0), keyId, msg,
  ]);
  return r.ok ? { status: 'ok', envelope: r.payload } : r.res;
}

export function brc77Verify(envelope, message, recipientPriv = null) {
  const msg = toBytes(message);
  if (!isBytes(envelope) || !isBytes(msg)
      || (recipientPriv !== null && !isBytes(recipientPriv, 32))) return failed(1);
  if (envelope.length > MAX_DATA_BYTES || msg.length > MAX_DATA_BYTES) return failed(17);
  const r = callWallet(OP_BRC77_VERIFY, [envelope, msg, recipientPriv ?? new Uint8Array(0)], 33);
  return r.ok ? { status: 'ok', signerPub: r.payload } : r.res;
}

export function brc78Encrypt(options) {
  if (!options || typeof options !== 'object') return failed(1);
  const { senderPriv, recipientPub, keyId, iv, plaintext } = options;
  const pt = toBytes(plaintext);
  if (!isBytes(senderPriv, 32) || !isBytes(recipientPub, 33)
      || !isBytes(keyId, 32) || !isBytes(iv, 32) || !isBytes(pt)) return failed(1);
  if (pt.length > MAX_DATA_BYTES) return failed(17);
  const r = callWallet(OP_BRC78_ENC, [senderPriv, recipientPub, keyId, iv, pt]);
  return r.ok ? { status: 'ok', envelope: r.payload } : r.res;
}

export function brc78Decrypt(envelope, recipientPriv) {
  if (!isBytes(envelope) || !isBytes(recipientPriv, 32)) return failed(1);
  if (envelope.length > MAX_DATA_BYTES) return failed(17);
  const r = callWallet(OP_BRC78_DEC, [envelope, recipientPriv]);
  if (!r.ok) return r.res;
  if (r.payload.length < 33) return runtimeFailed();
  return { status: 'ok', senderPub: r.payload.slice(0, 33), plaintext: r.payload.slice(33) };
}

/* --- Scoped Working-Set BRC-100 Wallet Actions --- */

export function encodeCreatePayload({ noSend = false, sources = [], reserved = [], newOutputs = [], sendWith = [], initialSpends = [] }) {
  const w = new Writer();
  w.u8(Number(noSend));
  writeSources(w, sources);
  writeOutpoints(w, reserved);
  writeDraftOuts(w, newOutputs);
  w.txids(sendWith);
  if (initialSpends.length) writeSpends(w, initialSpends);
  return w.finish();
}

function writeSpends(w, spends) {
  w.u16(spends.length);
  for (const sp of spends) {
    w.u32(sp.inputIndex);
    w.blob(sp.unlockingScript);
    if (sp.sequenceNumber == null) { w.u8(0); } else { w.u8(1); w.u32(sp.sequenceNumber); }
  }
}

export function encodeSignPayload({ noSend = false, spends = [], sendWith = [] }) {
  const w = new Writer();
  w.u8(Number(noSend));
  writeSpends(w, spends);
  w.txids(sendWith);
  return w.finish();
}

export function encodeInternalizeSpecs(specs) {
  if (!Array.isArray(specs)) throw new TypeError('invalid internalize specs');
  const w = new Writer();
  w.u16(specs.length);
  for (const sp of specs) {
    if (!sp || typeof sp !== 'object' || !isU32(sp.outputIndex)) {
      throw new TypeError('invalid internalize output spec');
    }
    w.u32(sp.outputIndex);
    if (sp.protocol === 'wallet-payment' || sp.protocol === 'wallet payment') {
      if (typeof sp.derivationPrefix !== 'string' || typeof sp.derivationSuffix !== 'string' ||
          !isBytes(sp.senderIdentityKey, 33)) {
        throw new TypeError('invalid wallet-payment remittance');
      }
      w.u8(0);
      w.blob(utf8Enc.encode(sp.derivationPrefix));
      w.blob(utf8Enc.encode(sp.derivationSuffix));
      w.blob(sp.senderIdentityKey);
    } else if (sp.protocol === 'basket-insertion' || sp.protocol === 'basket insertion') {
      const basket = toBytes(sp.basket);
      if (!isBytes(basket)) throw new TypeError('invalid basket-insertion remittance');
      w.u8(1);
      w.blob(basket);
      w.optBlob(sp.customInstructions == null ? null : toBytes(sp.customInstructions));
      w.blobs((sp.tags ?? []).map(toBytes));
    } else {
      throw new TypeError('unknown internalize protocol');
    }
  }
  return w.finish();
}

export function encodeListOutputsQuery({
  permission = 'authorized', tagMode = 'any', limit = 10, offset = 0,
  basket = null, tags = [], rows = [],
}) {
  const w = new Writer();
  w.u8(permission === 'authorized' ? 0 : permission === 'prompt-required' ? 1 : 2);
  w.u8((tagMode === 'all' ? 1 : 0) | (offset < 0 ? 2 : 0));
  w.u32(limit);
  w.u32(offset < 0 ? -offset - 1 : offset);
  w.optBlob(basket == null ? null : toBytes(basket));
  w.blobs(tags.map(toBytes));
  w.u16(rows.length);
  for (const row of rows) {
    w.raw(row.txid);
    w.u32(row.vout);
    w.blob(toBytes(row.basket));
    w.blobs((row.tags ?? []).map(toBytes));
    w.u64(row.satoshis);
    w.u8(Number(row.spendable ?? true));
    w.u64(row.createdAt ?? 0n);
  }
  return w.finish();
}

export function createAction(request) {
  if (!request || typeof request !== 'object') return failed(1);
  const stateBytes = isBytes(request.state) ? request.state : encodeWalletState(request.state);
  const ref = toBytes(request.reference);
  const spv = encodeSpvFields(request.spv);
  if (!isBytes(ref) || !isBytes(request.draftTx) || !spv) return failed(1);
  const initial = request.initialSpends === undefined ? [] : request.initialSpends;
  if (!Array.isArray(initial) || initial.some((spend) =>
    !isU32(spend?.inputIndex) || !isBytes(spend.unlockingScript) ||
    (spend.sequenceNumber !== undefined && !isU32(spend.sequenceNumber)))) return failed(1);
  if (initial.length > 0xffff || initial.some((spend) => spend.unlockingScript.length > MAX_DATA_BYTES)) return failed(17);
  const cp = encodeCreatePayload(request);
  const beef = request.inputBeef ?? new Uint8Array(0);
  if (stateBytes.length > MAX_REPLY_BYTES || request.draftTx.length > MAX_RAW_BYTES
      || beef.length > MAX_RECEIPT_BYTES) return failed(17);
  let r;
  if (request.spv?.canonicalHeaders !== undefined) {
    const fields = encodeSparseSpvFields(request.spv, spv);
    if (!fields || fields[0][0] !== 0 || !isBytes(beef)) return failed(1);
    r = callWallet(OP_WALLET_CREATE_SPARSE, [stateBytes, ref, request.draftTx, cp, beef, ...fields]);
  } else {
    r = callWallet(OP_WALLET_CREATE, [
      stateBytes, ref, request.draftTx, cp, beef,
      spv.meta, spv.base, spv.anchorH, spv.anchorId, spv.minFee, spv.finH, spv.finMtp,
      ...spv.headers,
    ]);
  }
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const nextStateBytes = rd.blob();
    const events = decodeAdapterEvents(r.payload.slice(rd.pos));
    return { status: 'ok', nextStateBytes, nextState: decodeWalletState(nextStateBytes), events };
  } catch {
    return runtimeFailed();
  }
}

export function signAction(request) {
  if (!request || typeof request !== 'object') return failed(1);
  const stateBytes = isBytes(request.state) ? request.state : encodeWalletState(request.state);
  const ref = toBytes(request.reference);
  const spv = encodeSpvFields(request.spv);
  if (!isBytes(ref) || !spv) return failed(1);
  if (stateBytes.length > MAX_REPLY_BYTES) return failed(17);
  const sp = encodeSignPayload(request);
  const r = callWallet(OP_WALLET_SIGN, [
    stateBytes, ref, sp, spv.meta, spv.minFee, spv.finH, spv.finMtp,
  ]);
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const txid = rd.exact(32);
    const fee = rd.u64();
    const signedTx = rd.blob();
    const nextStateBytes = rd.blob();
    const events = decodeAdapterEvents(r.payload.slice(rd.pos));
    return { status: 'ok', txid, fee, signedTx, nextStateBytes, nextState: decodeWalletState(nextStateBytes), events };
  } catch {
    return runtimeFailed();
  }
}

export function abortAction(state, reference) {
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  const ref = toBytes(reference);
  if (!isBytes(ref)) return failed(1);
  if (stateBytes.length > MAX_REPLY_BYTES || ref.length > MAX_DATA_BYTES) return failed(17);
  return stateTransition(callWallet(OP_WALLET_ABORT, [stateBytes, ref]));
}

function stateTransition(r) {
  if (!r.ok) return r.res;
  try {
    return { status: 'ok', nextStateBytes: r.payload, nextState: decodeWalletState(r.payload) };
  } catch {
    return runtimeFailed();
  }
}

/** Apply a host-authorized basket removal to the supplied working set. */
export function relinquishOutput(request) {
  if (!request || typeof request !== 'object') return failed(1);
  const { state, basket, txid, vout } = request;
  const name = toBytes(basket);
  if (state == null || !isBytes(name) || name.length < 5 || name.length > 300 ||
      !isBytes(txid, 32) || !isU32(vout)) return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES) return failed(17);
  const point = new Writer();
  point.raw(txid);
  point.u32(vout);
  return stateTransition(callWallet(OP_WALLET_RELINQUISH_OUTPUT, [stateBytes, name, point.finish()]));
}

export function internalizeAction(request) {
  if (!request || typeof request !== 'object') return failed(1);
  const stateBytes = isBytes(request.state) ? request.state : encodeWalletState(request.state);
  const spv = encodeSpvFields(request.spv);
  if (!isBytes(request.atomicBeef) || !isBytes(request.walletPriv, 32) || !spv || !Array.isArray(request.outputs)) {
    return failed(1);
  }
  if (stateBytes.length > MAX_REPLY_BYTES || request.atomicBeef.length > MAX_RECEIPT_BYTES) return failed(17);
  let specs;
  try {
    specs = encodeInternalizeSpecs(request.outputs);
  } catch {
    return failed(1);
  }
  let r;
  if (request.spv?.canonicalHeaders !== undefined) {
    const fields = encodeSparseSpvFields(request.spv, spv);
    if (!fields || fields[0][0] !== 1) return failed(1);
    r = callWallet(OP_WALLET_INTERNALIZE_SPARSE, [stateBytes, request.atomicBeef, request.walletPriv, specs, ...fields]);
  } else {
    r = callWallet(OP_WALLET_INTERNALIZE, [
      stateBytes, request.atomicBeef, request.walletPriv, specs,
      spv.meta, spv.base, spv.anchorH, spv.anchorId, spv.minFee, spv.finH, spv.finMtp,
      ...spv.headers,
    ]);
  }
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const txid = rd.exact(32);
    const nextStateBytes = rd.blob();
    const events = decodeAdapterEvents(r.payload.slice(rd.pos));
    return { status: 'ok', txid, nextStateBytes, nextState: decodeWalletState(nextStateBytes), events };
  } catch {
    return runtimeFailed();
  }
}

// Supply only authorized page rows. The Bend operation binds outpoints and
// amounts to the package, then trims the transaction and proof tables.
export function pageBeef({ rows, beef, spv } = {}) {
  if (!Array.isArray(rows) || !rows.length || !isBytes(beef) || !beef.length || !spv) return failed(1);
  if (beef.length > MAX_RECEIPT_BYTES || rows.length > Math.floor((MAX_REPLY_BYTES - 2) / 57)) return failed(17);
  const w = new Writer();
  w.u16(rows.length);
  for (const row of rows) {
    if (!row || !isBytes(row.txid, 32) || !isU32(row.vout) || !isU64(row.satoshis)) return failed(1);
    w.raw(row.txid);
    w.u32(row.vout);
    w.u16(0);
    w.u16(0);
    w.u64(row.satoshis);
    w.u8(1);
    w.u64(0n);
  }
  return projectPacket(OP_WALLET_PAGE_BEEF, w.finish(), beef, spv);
}

function projectPacket(op, subject, beef, spv) {
  if (!isBytes(subject) || !subject.length || !isBytes(beef) || !beef.length || !spv) return failed(1);
  if (subject.length > MAX_REPLY_BYTES || beef.length > MAX_RECEIPT_BYTES) return failed(17);
  const fields = [subject, beef];
  if (spv.canonicalHeaders) {
    const entries = encodeCanonicalHeaders(spv.canonicalHeaders);
    if (!entries) return failed(1);
    fields.push(Uint8Array.of(1), ...entries);
  } else {
    const view = encodeSpvFields(spv);
    if (!view) return failed(1);
    fields.push(Uint8Array.of(0, view.meta[1]), view.base, view.anchorH, view.anchorId, ...view.headers);
  }
  const r = callWallet(op, fields);
  if (!r.ok) return r.res;
  if (op === OP_WALLET_PAGE_BEEF) return { status: 'ok', beef: r.payload };
  if (op === OP_WALLET_ACTION_BEEF) return { status: 'ok', tx: r.payload };
  try {
    const reader = new Reader(r.payload);
    const reference = reader.blob();
    const tx = r.payload.slice(reader.pos);
    if (!reference.length || !tx.length) return runtimeFailed();
    return { status: 'ok', signableTransaction: { reference, tx } };
  } catch {
    return runtimeFailed();
  }
}

// Use the state from the successful create call, before another transition.
export function signableTransaction({ state, inputBeef, spv } = {}) {
  return projectPacket(OP_WALLET_SIGNABLE, state, inputBeef, spv);
}

// Packaging a raw transaction does not establish script validity.
export function actionBeef({ rawTx, inputBeef, spv } = {}) {
  return projectPacket(OP_WALLET_ACTION_BEEF, rawTx, inputBeef, spv);
}

// Extract only after independently verifying the Atomic BEEF.
export function atomicSubject(atomicBeef) {
  if (!isBytes(atomicBeef) || !atomicBeef.length) return failed(1);
  if (atomicBeef.length > MAX_RECEIPT_BYTES) return failed(17);
  const r = callWallet(OP_WALLET_ATOMIC_SUBJECT, [atomicBeef]);
  return r.ok ? { status: 'ok', rawTx: r.payload } : r.res;
}

// BRC-155 receive transitions over RCV1 ReceiptState blobs (pure Bend).
// ingestion: 0 verification-failed, 1 persistence-failed, 2 internalized
// durably — supply 2 only after internalize succeeded. Persist each
// candidate blob atomically with the wallet state + index metadata, then
// adopt it; a failed save keeps the live blob and the retry recomputes.
function receiveStateResult(r) {
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const state = rd.blob();
    return rd.done() ? { status: 'ok', state } : runtimeFailed();
  } catch { return runtimeFailed(); }
}

// RCV1 wire marshalling for the BRC-155 receipt lane (ops 57-60, 63-65):
// magic "RCV1" | u64le next_index | u16le n_entries | per entry:
// u64le index | u8 active | u16le n_seen | per seen: u16le len + bytes.
// This mirrors the exact-end codec in wallet_bridge.bend and makes no
// protocol decision: the host projects its metadata into the blob, calls
// the pure Bend operation and applies the returned projection.
export function receiptStateBytes({ nextIndex, entries } = {}) {
  if (!isU64(nextIndex) || !Array.isArray(entries) || entries.length > 0xffff) return null;
  const w = new Writer();
  w.raw(new Uint8Array([82, 67, 86, 49]));
  w.u64(nextIndex);
  w.u16(entries.length);
  for (const entry of entries) {
    if (!entry || !isU64(entry.index) || typeof entry.active !== 'boolean' ||
        !Array.isArray(entry.seen) || entry.seen.length > 0xffff ||
        entry.seen.some((point) => !isBytes(point) || point.length > 0xffff)) return null;
    w.u64(entry.index);
    w.u8(entry.active ? 1 : 0);
    w.blobs(entry.seen);
  }
  return w.finish();
}

export function decodeReceiptState(bytes) {
  const r = new Reader(bytes);
  const magic = r.exact(4);
  if (magic[0] !== 82 || magic[1] !== 67 || magic[2] !== 86 || magic[3] !== 49) {
    throw new Error('invalid RCV1 header');
  }
  const nextIndex = r.u64();
  const count = r.u16();
  const entries = [];
  for (let i = 0; i < count; ++i) {
    const index = r.u64();
    const tag = r.u8();
    if (tag > 1) throw new Error('invalid RCV1 active flag');
    entries.push({ index, active: tag === 1, seen: r.blobs() });
  }
  if (!r.done()) throw new Error('trailing RCV1 bytes');
  return { nextIndex, entries };
}

export function receiveDiscover({ state, index, outpoint, ingestion } = {}) {
  if (!isBytes(state) || !isU64(index) || !isBytes(outpoint) ||
      !(ingestion === 0 || ingestion === 1 || ingestion === 2)) return failed(1);
  if (state.length > MAX_DATA_BYTES || outpoint.length > MAX_DATA_BYTES) return failed(17);
  return receiveStateResult(callWallet(OP_WALLET_RECEIVE_DISCOVER,
    [state, u64Bytes(index), outpoint, new Uint8Array([ingestion])]));
}

export function receiveAdopt({ candidate, live, saved } = {}) {
  if (!isBytes(candidate) || !isBytes(live) || typeof saved !== 'boolean') return failed(1);
  if (candidate.length > MAX_DATA_BYTES || live.length > MAX_DATA_BYTES) return failed(17);
  return receiveStateResult(callWallet(OP_WALLET_RECEIVE_ADOPT,
    [candidate, live, new Uint8Array([saved ? 1 : 0])]));
}

export function receiveAllocate(state) {
  if (!isBytes(state)) return failed(1);
  if (state.length > MAX_DATA_BYTES) return failed(17);
  const r = callWallet(OP_WALLET_RECEIVE_ALLOCATE, [state]);
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const disc = rd.u8();
    if (disc === 0) return rd.done() ? { status: 'ok', exhausted: true } : runtimeFailed();
    if (disc !== 1) return runtimeFailed();
    const index = rd.u64();
    const next = rd.blob();
    return rd.done() ? { status: 'ok', exhausted: false, index, state: next } : runtimeFailed();
  } catch { return runtimeFailed(); }
}

export function receiveUnsee({ state, index, outpoint } = {}) {
  if (!isBytes(state) || !isU64(index) || !isBytes(outpoint)) return failed(1);
  if (state.length > MAX_DATA_BYTES || outpoint.length > MAX_DATA_BYTES) return failed(17);
  return receiveStateResult(callWallet(OP_WALLET_RECEIVE_UNSEE,
    [state, u64Bytes(index), outpoint]));
}

// BRC-155 delivery lane (ops 61-62, Sweep 10 T15) and receipt extensions
// (ops 63-65, T16). DSV1/EVT1 encoders below are wire marshalling only; all
// admission/finish/prune/recover decisions are the pure Bend transitions.
// Persist each candidate blob atomically (host CAS/fsync duty), then adopt;
// a failed or withheld save leaves the live blob unchanged so the retry
// recomputes from it and credits exactly once.
export function discoverySourceBytes({ sourceId, generation, nextCursor, seenOutpoints = [] } = {}) {
  if (!isBytes(sourceId) || !isU64(generation) || !isU64(nextCursor) ||
      !Array.isArray(seenOutpoints) || seenOutpoints.some((b) => !isBytes(b))) return null;
  const w = new Writer();
  w.raw(new Uint8Array([68, 83, 86, 49])); // "DSV1"
  w.blob(sourceId); w.u64(generation); w.u64(nextCursor); w.blobs(seenOutpoints);
  return w.finish();
}

export function deliveredEventBytes({ sourceId, generation, cursor, outpoint, satoshis } = {}) {
  if (!isBytes(sourceId) || !isU64(generation) || !isU64(cursor) ||
      !isBytes(outpoint) || !isU64(satoshis)) return null;
  const w = new Writer();
  w.blob(sourceId); w.u64(generation); w.u64(cursor); w.blob(outpoint); w.u64(satoshis);
  return w.finish();
}

const deliveryReasons = ['malformed-event', 'source-mismatch', 'old-generation', 'unknown-generation', 'behind-cursor'];

export function receiveDecide({ state, event } = {}) {
  if (!isBytes(state) || !isBytes(event)) return failed(1);
  if (state.length > MAX_DATA_BYTES || event.length > MAX_DATA_BYTES) return failed(17);
  const r = callWallet(OP_WALLET_RECEIVE_DECIDE, [state, event]);
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const tag = rd.u8();
    if (tag === 0) return rd.done() ? { status: 'ok', decision: 'accept' } : runtimeFailed();
    if (tag === 1) return rd.done() ? { status: 'ok', decision: 'skip-duplicate' } : runtimeFailed();
    if (tag !== 2) return runtimeFailed();
    const reason = deliveryReasons[rd.u8()];
    return reason && rd.done() ? { status: 'ok', decision: 'reject', reason } : runtimeFailed();
  } catch { return runtimeFailed(); }
}

export function receiveFinish({ state, event, ingestion } = {}) {
  if (!isBytes(state) || !isBytes(event) ||
      !(ingestion === 0 || ingestion === 1 || ingestion === 2)) return failed(1);
  if (state.length > MAX_DATA_BYTES || event.length > MAX_DATA_BYTES) return failed(17);
  return receiveStateResult(callWallet(OP_WALLET_RECEIVE_FINISH,
    [state, event, new Uint8Array([ingestion])]));
}

const flagsBytes = (v) => isBytes(v) && [...v].every((b) => b === 0 || b === 1);

export function receivePrune({ state, staleFlags, fundedFlags, ingestion } = {}) {
  if (!isBytes(state) || !flagsBytes(staleFlags) || !flagsBytes(fundedFlags) ||
      !(ingestion === 0 || ingestion === 1 || ingestion === 2)) return failed(1);
  if (state.length > MAX_DATA_BYTES) return failed(17);
  return receiveStateResult(callWallet(OP_WALLET_RECEIVE_PRUNE,
    [state, staleFlags, fundedFlags, new Uint8Array([ingestion])]));
}

export function receiveDeepResurrect({ state, index, funded, ingestion } = {}) {
  if (!isBytes(state) || !isU64(index) || typeof funded !== 'boolean' ||
      !(ingestion === 0 || ingestion === 1 || ingestion === 2)) return failed(1);
  if (state.length > MAX_DATA_BYTES) return failed(17);
  return receiveStateResult(callWallet(OP_WALLET_RECEIVE_DEEP_RESURRECT,
    [state, u64Bytes(index), new Uint8Array([funded ? 1 : 0]), new Uint8Array([ingestion])]));
}

export function receiveRecover({ state, force, counter, count } = {}) {
  if (!isBytes(state) || typeof force !== 'boolean' || !isU64(counter) || !isU32(count)) return failed(1);
  if (state.length > MAX_DATA_BYTES) return failed(17);
  const w = new Writer(); w.u32(count);
  const r = callWallet(OP_WALLET_RECEIVE_RECOVER,
    [state, new Uint8Array([force ? 1 : 0]), u64Bytes(counter), w.finish()]);
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const disc = rd.u8();
    if (disc === 0) return rd.done() ? { status: 'ok', recovered: false } : runtimeFailed();
    if (disc !== 1) return runtimeFailed();
    const next = rd.blob();
    return rd.done() ? { status: 'ok', recovered: true, state: next } : runtimeFailed();
  } catch { return runtimeFailed(); }
}

// GAP1 progress wire for op 69 (incremental BRC-155 gap completion):
// magic "GAP1" | u8 tag (0 scanning, 1 stopped) | u64 cursor | u16 misses |
// u16 gap_limit | u16 n_hits | per hit u64le. Exact canonical form: tag is 0
// or 1 only; a stopped progress carries cursor=stop, misses=0, gap_limit=0;
// a scanning one keeps misses < gap_limit. The compiled Bend bridge enforces
// the same contract, and bounds the resumed body so the u16 length cannot
// wrap. These are wire marshals only: the stop rule and the sparse selection
// stay in Bend (receiveGap).
export function gapProgressBytes({ done = false, cursor, misses = 0, gapLimit = 0, hits = [] } = {}) {
  if (!isU64(cursor) || !isU32(misses) || misses > 0xffff ||
      !isU32(gapLimit) || gapLimit > 0xffff ||
      !Array.isArray(hits) || hits.length > 0xffff || hits.some((h) => !isU64(h))) return null;
  if (done ? (misses !== 0 || gapLimit !== 0) : !(misses < gapLimit)) return null;
  const w = new Writer();
  w.raw(new Uint8Array([71, 65, 80, 49]));
  w.u8(done ? 1 : 0); w.u64(cursor); w.u16(misses); w.u16(gapLimit); w.u16(hits.length);
  for (const h of hits) w.u64(h);
  return w.finish();
}

export function decodeGapProgress(bytes) {
  const r = new Reader(bytes);
  const magic = r.exact(4);
  if (magic[0] !== 71 || magic[1] !== 65 || magic[2] !== 80 || magic[3] !== 49) {
    throw new Error('invalid GAP1 header');
  }
  const tag = r.u8();
  if (tag > 1) throw new Error('invalid GAP1 tag');
  const cursor = r.u64();
  const misses = r.u16();
  const gapLimit = r.u16();
  const count = r.u16();
  const hits = [];
  for (let i = 0; i < count; ++i) hits.push(r.u64());
  if (!r.done()) throw new Error('trailing GAP1 bytes');
  if (tag === 1 ? (misses !== 0 || gapLimit !== 0) : !(misses < gapLimit)) {
    throw new Error('non-canonical GAP1 fields');
  }
  return { done: tag === 1, cursor, misses, gapLimit, hits };
}

export function gapObservationBytes(observations) {
  const code = { empty: 0, activity: 1, unavailable: 2 };
  if (!Array.isArray(observations) || observations.length > 0xffff) return null;
  const out = new Uint8Array(observations.length);
  for (let i = 0; i < observations.length; ++i) {
    const v = typeof observations[i] === 'number' ? observations[i] : code[observations[i]];
    if (!(v === 0 || v === 1 || v === 2)) return null;
    out[i] = v;
  }
  return out;
}

// One bounded incremental decision: fold the new observations, then either
// return resumable progress (incomplete) or the final state/refusal. A partial
// scan never publishes: only a stopped collection reaches the recovery rule.
export function receiveGap({ state, force, progress, gapLimit = 0, observations, frontier } = {}) {
  if (!isBytes(state) || typeof force !== 'boolean' || !isBytes(progress) ||
      !isU32(gapLimit) || gapLimit > 0xffff || !isBytes(observations) || !isU64(frontier)) {
    return failed(1);
  }
  if (state.length > MAX_DATA_BYTES || progress.length > MAX_DATA_BYTES ||
      observations.length > MAX_DATA_BYTES) return failed(17);
  const limit = new Writer(); limit.u32(gapLimit);
  const fr = new Writer(); fr.u64(frontier);
  const r = callWallet(OP_WALLET_RECEIVE_GAP,
    [state, new Uint8Array([force ? 1 : 0]), progress, limit.finish(), observations, fr.finish()]);
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const tag = rd.u8();
    if (tag === 0) {
      const next = rd.blob();
      return rd.done() ? { status: 'ok', decision: 'incomplete', progress: next } : runtimeFailed();
    }
    if (tag === 1) {
      const next = rd.blob();
      return rd.done() ? { status: 'ok', decision: 'recovered', state: next } : runtimeFailed();
    }
    if (tag === 2) return rd.done() ? { status: 'ok', decision: 'refused' } : runtimeFailed();
    return runtimeFailed();
  } catch { return runtimeFailed(); }
}

// The host owns the authorized history snapshot. Bend selects its IDs.
// With includeLabels (op-50 mode bit 2, BRC-153), each row may carry its
// stable reference bytes; Bend returns exactly one wallet-authored
// `reference <lowercase hex>` label per selected row, or status 42
// ('missing-reference') when a selected row has no supplied reference.
// Without includeLabels the legacy txid-only reply is unchanged.
export function listActions({ permission, labels = [], labelQueryMode = 'any', limit = 10, offset = 0, includeLabels = false, rows } = {}) {
  if (!Array.isArray(rows) || !isU32(offset) || !isU32(limit) || !limit || limit > 10000 ||
      typeof includeLabels !== 'boolean' ||
      !['any', 'all'].includes(labelQueryMode) ||
      !['authorized', 'prompt-required', 'denied'].includes(permission)) return failed(1);
  const withTime = rows.some(row => row && row.createdAtMs !== undefined);
  let remaining = MAX_REPLY_BYTES - 14 - (withTime ? 51 : 42) * rows.length;
  if (remaining < 0) return failed(17);
  const w = new Writer();
  function terms(values) {
    if (!Array.isArray(values)) return 1;
    if (values.length * 2 > remaining) return 17;
    w.u16(values.length);
    for (const label of values) {
      if (typeof label !== 'string' || !label || /[\uD800-\uDFFF]/u.test(label)) return 1;
      if (label.length > remaining) return 17;
      const bytes = utf8Enc.encode(label);
      remaining -= 2 + bytes.length;
      if (remaining < 0) return 17;
      w.blob(bytes);
    }
    return 0;
  }
  w.u8(permission === 'authorized' ? 0 : permission === 'prompt-required' ? 1 : 2);
  w.u8((labelQueryMode === 'all' ? 1 : 0) | (withTime ? 2 : 0) | (includeLabels ? 4 : 0));
  w.u32(limit);
  w.u32(offset);
  const error = terms(labels);
  if (error) return failed(error);
  w.u16(rows.length);
  for (const row of rows) {
    if (!row || !isBytes(row.txid, 32) || !isU64(row.satoshis)) return failed(1);
    w.raw(row.txid);
    w.u64(row.satoshis);
    const err = terms(row.labels);
    if (err) return failed(err);
    if (withTime) {
      if (row.createdAtMs == null) {
        w.u8(0);
      } else if (isU64(row.createdAtMs)) {
        w.u8(1);
        w.u64(row.createdAtMs);
      } else {
        return failed(1);
      }
    }
    if (includeLabels) {
      // Absent reference is forwarded as a zero-length blob; Bend decides
      // whether a selected row is thereby incomplete. Supplied bytes count
      // against the same packet budget as the labels above.
      const reference = row.reference;
      if (reference == null) {
        w.blob(new Uint8Array(0));
      } else if (!isBytes(reference)) {
        return failed(1);
      } else if (reference.length > 0xffff || reference.length > remaining) {
        return failed(17);
      } else {
        remaining -= 2 + reference.length;
        if (remaining < 0) return failed(17);
        w.blob(reference);
      }
    }
  }
  const r = callWallet(OP_WALLET_LIST_ACTIONS, [w.finish()]);
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const total = rd.u32();
    if (!includeLabels) {
      const selected = rd.txids().map(txid => ({ txid }));
      if (!rd.done()) return runtimeFailed();
      return { status: 'ok', total, rows: selected };
    }
    // Labels reply: per selected row, txid (32 bytes) then labels
    // (u16 count + UTF-8 blobs) until the payload is exhausted.
    const labelledRows = [];
    while (!rd.done()) {
      const txid = rd.exact(32);
      const labels = rd.blobs().map((label) => utf8Dec.decode(label));
      labelledRows.push({ txid, labels });
    }
    return { status: 'ok', total, rows: labelledRows };
  } catch {
    return runtimeFailed();
  }
}

export function listOutputs(request) {
  if (!request || typeof request !== 'object') return failed(1);
  const { limit = 10, offset = 0, tagMode = 'any' } = request;
  if (!Number.isInteger(limit) || limit < 1 || limit > 10000 ||
      !Number.isInteger(offset) || offset < -4294967296 || offset > 4294967295 ||
      (tagMode !== 'any' && tagMode !== 'all')) return failed(1);
  const q = encodeListOutputsQuery(request);
  if (q.length > MAX_REPLY_BYTES) return failed(17);
  const r = callWallet(OP_WALLET_LIST_OUTPUTS, [q]);
  if (!r.ok) return r.res;
  try {
    const rd = new Reader(r.payload);
    const total = rd.u32();
    const satoshis = rd.u64();
    const n = rd.u16();
    const rows = [];
    for (let i = 0; i < n; ++i) {
      rows.push({
        txid: rd.exact(32),
        vout: rd.u32(),
        basket: rd.blob(),
        tags: rd.blobs(),
        satoshis: rd.u64(),
        spendable: rd.u8() === 1,
        createdAt: rd.u64(),
      });
    }
    if (!rd.done()) return runtimeFailed();
    return { status: 'ok', total, satoshis, rows };
  } catch {
    return runtimeFailed();
  }
}

function walletStateResult(result) {
  if (!result.ok) return result.res;
  try {
    return { status: 'ok', nextStateBytes: result.payload, nextState: decodeWalletState(result.payload) };
  } catch {
    return runtimeFailed();
  }
}

export function releaseHeldActions({ state, txids }) {
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (!Array.isArray(txids) || !txids.length || txids.length > 64 || txids.some((id) => !isBytes(id, 32))) return failed(1);
  if (stateBytes.length > MAX_REPLY_BYTES) return failed(17);
  const payload = new Writer();
  payload.txids(txids);
  return walletStateResult(callWallet(OP_WALLET_NOSEND, [Uint8Array.of(20), stateBytes, payload.finish()]));
}

export function observeMined({ state, atomicBeef, spv }) {
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (!spv || !isBytes(atomicBeef)) return failed(1);
  if (stateBytes.length > MAX_REPLY_BYTES || atomicBeef.length > MAX_RECEIPT_BYTES ||
      spv.canonicalHeaders?.length > MAX_HEADERS || spv.scriptWork > MAX_SCRIPT_WORK) return failed(17);
  const policy = encodeSpvFields(spv);
  const fields = encodeSparseSpvFields(spv, policy);
  if (!fields || fields[0][0] !== 1) return failed(1);
  return walletStateResult(callWallet(OP_WALLET_OBSERVE_MINED, [stateBytes, atomicBeef, ...fields]));
}

export function reconcileChain({ state, tipHeight, canonicalHeaders }) {
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || canonicalHeaders?.length > MAX_HEADERS) return failed(17);
  const fields = encodeCanonicalHeaders(canonicalHeaders);
  if (!isU64(tipHeight) || !fields) return failed(1);
  return walletStateResult(callWallet(OP_WALLET_RECONCILE_CHAIN, [stateBytes, u64Bytes(tipHeight), ...fields]));
}

export function balanceBreakdown(state, basket = null) {
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  const filter = basket == null ? new Uint8Array() : toBytes(basket);
  if (!isBytes(filter)) return failed(1);
  if (filter.length > MAX_DATA_BYTES || stateBytes.length > MAX_REPLY_BYTES) return failed(17);
  const result = callWallet(OP_WALLET_BALANCE_BREAKDOWN, [stateBytes, filter], 16);
  if (!result.ok) return result.res;
  const r = new Reader(result.payload);
  return { status: 'ok', confirmed: r.u64(), pending: r.u64() };
}

function protectedTerms({ amount, satPerKb, dustFloor, recipientScript, reclaimScript }) {
  if (!isU64(amount) || !isU32(satPerKb) || !isU64(dustFloor) ||
      !isBytes(recipientScript, 25) || !isBytes(reclaimScript, 25)) return null;
  const rate = new Writer();
  rate.u32(satPerKb);
  return [u64Bytes(amount), rate.finish(), u64Bytes(dustFloor), recipientScript, reclaimScript];
}

function protectedClock({ now, height }) {
  return isU64(now) && isU64(height) ? [u64Bytes(now), u64Bytes(height)] : null;
}

function encodeCallerInputs(inputs) {
  if (!Array.isArray(inputs) || inputs.length === 0 || inputs.length > 63) return null;
  const w = new Writer();
  for (const input of inputs) {
    if (!isBytes(input?.txid, 32) || !isU32(input?.vout) || !isU32(input?.unlockingSize)) return null;
    w.raw(input.txid);
    w.u32(input.vout);
    w.u32(input.unlockingSize);
  }
  return w.finish();
}

export function quoteProtectedPayment(request) {
  const terms = protectedTerms(request);
  const clock = protectedClock(request);
  if (!terms || !clock || typeof request.label !== 'string') return failed(1);
  const base = [...terms, toBytes(request.label), ...clock];
  const mixed = request.callerInputs !== undefined;
  let result;
  if (mixed) {
    const { state, beef, spv } = request;
    const inputs = encodeCallerInputs(request.callerInputs);
    if (!inputs || !isBytes(beef) || !spv || !state) return failed(1);
    const forSpv = encodeSparseSpvFields(spv, encodeSpvFields(spv));
    if (!forSpv || forSpv[0][0] !== 0) return failed(1);
    const stateBytes = isBytes(state) ? state : encodeWalletState(state);
    if (stateBytes.length > MAX_REPLY_BYTES || beef.length > MAX_RECEIPT_BYTES) return failed(17);
    result = callWallet(OP_WALLET_NOSEND, [Uint8Array.of(6), ...base, inputs, stateBytes, beef, ...forSpv], 24);
  } else {
    result = callWallet(OP_WALLET_NOSEND, [Uint8Array.of(0), ...base], 16);
  }
  if (!result.ok) return result.res;
  const reader = new Reader(result.payload);
  return { status: 'ok', anchorSatoshis: reader.u64(), reclaimSatoshis: reader.u64(), ...(mixed ? { callerSatoshis: reader.u64() } : {}) };
}

export function decodeProtectedPayment(bytes) {
  const reader = new Reader(bytes);
  if (reader.u8() !== 78 || reader.u8() !== 82 || reader.u8() !== 1) throw new Error('invalid protected record version');
  const phase = ['active', 'revoking', 'root-observed', 'signable', 'cancelling', 'cancelled', 'publishing'][reader.u8()];
  const mode = ['timestamp', 'blockheight'][reader.u8()];
  const deadline = reader.u64();
  const anchor = { txid: reader.exact(32), vout: reader.u32() };
  const rootTx = reader.blob();
  const reclaimTx = reader.blob();
  const signedSizeBudget = reader.done() ? null : reader.u64();
  if (!phase || !mode || !reader.done() || signedSizeBudget > 0xffffffffn) throw new Error('invalid protected record');
  return { phase, mode, deadline, anchor, rootTx, reclaimTx, ...(signedSizeBudget === null ? {} : { signedSizeBudget: Number(signedSizeBudget) }) };
}

function protectedTransition(result) {
  if (!result.ok) return result.res;
  try {
    const reader = new Reader(result.payload);
    const directive = ['hold', 'submit-reclaim', 'root-won', 'reclaim-won', 'other-won', 'anchor-released'][reader.u8()];
    const nextStateBytes = reader.blob();
    const recordBytes = reader.blob();
    if (!directive || !reader.done()) return runtimeFailed();
    return { status: 'ok', directive, nextStateBytes, recordBytes };
  } catch {
    return runtimeFailed();
  }
}

function stageProtectedPayment(request, command) {
  const { state, accepted, anchor, anchorScript, rootTx, reclaimTx, beef, spv, label } = request;
  const draft = command === 7 ? encodeCallerInputs(request.callerInputs) : rootTx;
  const terms = protectedTerms(request);
  const clock = protectedClock(request);
  if (!terms || !clock || !spv || typeof label !== 'string' || typeof accepted !== 'boolean' ||
      !isBytes(anchor?.txid, 32) || !isU32(anchor?.vout) || !isBytes(anchorScript, 25) ||
      !isBytes(draft) || !isBytes(reclaimTx) || !isBytes(beef)) return failed(1);
  const fields = encodeSparseSpvFields(spv, encodeSpvFields(spv));
  if (!fields || fields[0][0] !== 0) return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || draft.length > MAX_RAW_BYTES ||
      reclaimTx.length > MAX_RAW_BYTES || beef.length > MAX_RECEIPT_BYTES) return failed(17);
  const point = new Writer();
  point.raw(anchor.txid);
  point.u32(anchor.vout);
  return protectedTransition(callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(command), stateBytes, toBytes(label), ...clock, Uint8Array.of(Number(accepted)), point.finish(),
    anchorScript, draft, reclaimTx, ...terms, beef, ...fields,
  ]));
}

export function sealProtectedPayment(request) {
  return stageProtectedPayment(request, 1);
}

export function prepareProtectedPayment(request) {
  return stageProtectedPayment(request, request.callerInputs === undefined ? 3 : 7);
}

export function canSignProtectedPayment(request) {
  const { state, recordBytes } = request;
  const clock = protectedClock(request);
  if (!clock || !isBytes(recordBytes)) return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || recordBytes.length > MAX_DATA_BYTES) return failed(17);
  const result = callWallet(OP_WALLET_NOSEND, [Uint8Array.of(4), stateBytes, recordBytes, ...clock], 0);
  return result.ok ? { status: 'ok' } : result.res;
}

export function completeProtectedPayment(request) {
  const { state, recordBytes, unlockingScript, beef, spv, spends, noSend = true, sendWith = [] } = request;
  const mixed = spends !== undefined;
  if (mixed && (!Array.isArray(spends) || spends.length > 64 || typeof noSend !== 'boolean' || !Array.isArray(sendWith) ||
      spends.some((spend) => !isU32(spend?.inputIndex) || !isBytes(spend?.unlockingScript) ||
        spend.unlockingScript.length > MAX_DATA_BYTES || (spend.sequenceNumber != null && !isU32(spend.sequenceNumber))) ||
      sendWith.some((txid) => !isBytes(txid, 32)))) return failed(1);
  const unlocking = mixed ? encodeSignPayload({ spends, noSend, sendWith }) : unlockingScript;
  const clock = protectedClock(request);
  if (!clock || !isBytes(recordBytes) || !isBytes(unlocking) || !isBytes(beef) || !spv) return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || recordBytes.length > MAX_DATA_BYTES ||
      unlocking.length > MAX_DATA_BYTES || beef.length > MAX_RECEIPT_BYTES ||
      spv.canonicalHeaders?.length > MAX_HEADERS || spv.scriptWork > MAX_SCRIPT_WORK) return failed(17);
  const fields = encodeSparseSpvFields(spv, encodeSpvFields(spv));
  if (!fields || fields[0][0] !== 0) return failed(1);
  return protectedTransition(callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(mixed ? 8 : 5), stateBytes, recordBytes, ...clock, unlocking, beef, ...fields,
  ]));
}

export function advanceProtectedPayment(request) {
  const { state, recordBytes, revoke = false, observation = 'unknown' } = request;
  const clock = protectedClock(request);
  const observed = ['unknown', 'anchor-unspent', 'root-accepted', 'publication-rejected'].indexOf(observation);
  if (!clock || !isBytes(recordBytes) || observed < 0 || typeof revoke !== 'boolean') return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || recordBytes.length > MAX_DATA_BYTES) return failed(17);
  return protectedTransition(callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(2), stateBytes, recordBytes, ...clock, Uint8Array.of(Number(revoke), observed),
  ]));
}

export function beginProtectedPublication(request) {
  const { state, recordBytes, txid, consent } = request;
  const clock = protectedClock(request);
  if (!clock || !isBytes(recordBytes) || !isBytes(txid, 32) || typeof consent !== 'boolean') return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || recordBytes.length > MAX_DATA_BYTES) return failed(17);
  return protectedTransition(callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(9), stateBytes, recordBytes, ...clock, txid, Uint8Array.of(Number(consent)),
  ]));
}

function batchList(items, limit, width) {
  if (!Array.isArray(items) || items.length > limit ||
      items.some((bytes) => !isBytes(bytes, width) || bytes.length >= MAX_RAW_BYTES)) return null;
  const out = new Writer();
  out.u8(items.length);
  for (const item of items) out.blob(item);
  return out.finish();
}

function tokenPoint(point) {
  if (!isBytes(point?.txid, 32) || !isU32(point.vout)) return null;
  const row = new Writer();
  row.raw(point.txid);
  row.u32(point.vout);
  return row.finish();
}

function protectedBatchFields(spv, evidence = []) {
  if (!Array.isArray(evidence) || evidence.length > 64) return null;
  const fields = encodeSparseSpvFields(spv, encodeSpvFields(spv));
  if (!fields || fields[0][0] !== 0) return null;
  if (!evidence.length) return fields;
  const rows = [];
  for (const item of evidence) {
    const point = tokenPoint(item?.point);
    const asset = tokenPoint(item?.asset);
    if (!point || !asset) return null;
    rows.push(concatBytes([point, asset]));
  }
  fields.splice(4, 0, batchList(rows, 64, 72));
  return fields;
}

export function describeProtectedTokens({ beef, points }) {
  if (!isBytes(beef) || !Array.isArray(points) || points.length > 64) return failed(1);
  if (beef.length > MAX_RECEIPT_BYTES) return failed(17);
  const encoded = batchList(points.map(tokenPoint), 64, 36);
  if (!encoded) return failed(1);
  const result = callWallet(OP_WALLET_NOSEND, [Uint8Array.of(19), encoded, beef]);
  if (!result.ok) return result.res;
  try {
    const reader = new Reader(result.payload);
    const outpoint = () => ({ txid: reader.exact(32), vout: reader.u32() });
    const tokens = points.map(() => ({ point: outpoint(), asset: outpoint(), units: reader.u64() }));
    return reader.done() ? { status: 'ok', tokens } : runtimeFailed();
  } catch {
    return runtimeFailed();
  }
}

export function planProtectedBatch(request) {
  const { state, rootRecords, children, requested, beef, spv } = request;
  const clock = protectedClock(request);
  const roots = batchList(rootRecords, 16);
  const transactions = batchList(children, 48);
  const ids = batchList(requested, 64, 32);
  if (!clock || !roots || !transactions || !ids || !isBytes(beef) || !spv) return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || roots.length > MAX_DATA_BYTES ||
      transactions.length > MAX_RECEIPT_BYTES || beef.length > MAX_RECEIPT_BYTES ||
      spv.canonicalHeaders?.length > MAX_HEADERS || spv.scriptWork > MAX_SCRIPT_WORK) return failed(17);
  const fields = protectedBatchFields(spv, request.tokenAdmissions);
  if (!fields) return failed(1);
  return decodeBatchPlan(callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(10), stateBytes, roots, transactions, ids, beef, ...clock, ...fields,
  ]));
}

function decodeBatchPlan(result) {
  if (!result.ok) return result.res;
  try {
    const reader = new Reader(result.payload);
    const members = reader.blobs().map((bytes) => {
      const row = new Reader(bytes);
      const txid = row.exact(32);
      const roots = row.txids();
      if (!row.done()) throw new Error('trailing protected batch member');
      return { txid, roots };
    });
    return reader.done() ? { status: 'ok', members } : runtimeFailed();
  } catch {
    return runtimeFailed();
  }
}

function encodeDeliveryGraph({ network, roots, ancestors } = {}) {
  const net = ['mainnet', 'testnet'].indexOf(network);
  const upstream = batchList(ancestors, 48);
  if (net < 0 || !upstream || !Array.isArray(roots) || roots.length > 16) return { error: failed(1) };
  const encoded = [];
  for (const root of roots) {
    const chain = ['mainnet', 'testnet'].indexOf(root?.network);
    const mode = ['timestamp', 'blockheight', 'never'].indexOf(root?.mode);
    if (chain < 0 || mode < 0 || !isBytes(root.rootTx) || root.rootTx.length > MAX_DATA_BYTES ||
        !isBytes(root.txid, 32) || !isBytes(root.anchor?.txid, 32) || !isU32(root.anchor.vout) ||
        !isBytes(root.statementBytes) || root.statementBytes.length > 512 || !isBytes(root.signer, 33) ||
        !isBytes(root.trustedSigner, 33) || !isBytes(root.signature) || root.signature.length < 8 || root.signature.length > 72 ||
        !isU64(root.deadline) || typeof root.accepted !== 'boolean') return { error: failed(1) };
    const anchor = new Writer();
    anchor.raw(root.anchor.txid);
    anchor.u32(root.anchor.vout);
    const row = new Writer();
    for (const blob of [root.rootTx, root.txid, anchor.finish(), Uint8Array.of(chain, mode, Number(root.accepted)),
      u64Bytes(root.deadline), root.statementBytes, root.signer, root.signature, root.trustedSigner]) row.blob(blob);
    encoded.push(row.finish());
  }
  const policies = batchList(encoded, 16);
  if (!policies || policies.length > MAX_RECEIPT_BYTES || upstream.length > MAX_RECEIPT_BYTES) return { error: failed(17) };
  return { fields: [Uint8Array.of(net), policies, upstream] };
}

export function planProtectedDelivery(request) {
  const { children, requested, beef, spv, local } = request;
  const clock = protectedClock(request);
  const transactions = batchList(children, 48);
  const ids = batchList(requested, 64, 32);
  if (!clock || !transactions || !ids || !isBytes(beef) || !spv) return failed(1);
  const graph = encodeDeliveryGraph(request);
  if (graph.error) return graph.error;
  if (transactions.length > MAX_RECEIPT_BYTES || beef.length > MAX_RECEIPT_BYTES ||
      spv.canonicalHeaders?.length > MAX_HEADERS || spv.scriptWork > MAX_SCRIPT_WORK) return failed(17);
  const fields = protectedBatchFields(spv, request.tokenAdmissions);
  if (!fields) return failed(1);
  let localFields = [];
  if (local !== undefined) {
    const records = batchList(local?.rootRecords, 16);
    if (!records || !local.state) return failed(1);
    const state = isBytes(local.state) ? local.state : encodeWalletState(local.state);
    if (records.length > MAX_DATA_BYTES || state.length > MAX_REPLY_BYTES) return failed(17);
    localFields = [state, records];
  }
  return decodeBatchPlan(callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(local === undefined ? 15 : 16), ...graph.fields, transactions, ids, beef, ...clock, ...localFields, ...fields,
  ]));
}

export function planProtectedChildSigning(request) {
  const { state, rootRecords, children, draftTx, heldScript, commitment, spends, beef, spv, delivery,
    noSend = true, sendWith = [] } = request;
  const roots = batchList(rootRecords, 16);
  const signedParents = batchList(children, 48);
  const clock = protectedClock(request);
  const complete = commitment !== undefined || spends !== undefined;
  if (!roots || !signedParents || !clock || !isBytes(draftTx) || !isBytes(heldScript, 25) || !isBytes(beef) || !spv ||
      noSend !== true || !Array.isArray(sendWith) || sendWith.length ||
      (complete && (!isBytes(commitment, 32) || !Array.isArray(spends) || !spends.length || spends.length > 64 ||
        spends.some((spend) => !isU32(spend?.inputIndex) || !isBytes(spend.unlockingScript) ||
          spend.unlockingScript.length > MAX_DATA_BYTES || spend.sequenceNumber != null)))) return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  const payload = complete ? encodeSignPayload({ spends, noSend: true }) : new Uint8Array();
  if (stateBytes.length > MAX_REPLY_BYTES || roots.length > MAX_DATA_BYTES || draftTx.length > MAX_DATA_BYTES ||
      payload.length > MAX_DATA_BYTES || signedParents.length > MAX_RECEIPT_BYTES || beef.length > MAX_RECEIPT_BYTES ||
      spv.canonicalHeaders?.length > MAX_HEADERS || spv.scriptWork > MAX_SCRIPT_WORK) return failed(17);
  const fields = protectedBatchFields(spv, request.tokenAdmissions);
  if (!fields) return failed(1);
  const graph = delivery === undefined ? { fields: [] } : encodeDeliveryGraph(delivery ?? {});
  if (graph.error) return graph.error;
  const result = callWallet(OP_WALLET_NOSEND, [Uint8Array.of(delivery === undefined ? 17 : 18),
    stateBytes, roots, signedParents, draftTx, heldScript, commitment ?? new Uint8Array(), payload, beef,
    ...clock, ...graph.fields, ...fields,
  ]);
  if (!result.ok) return result.res;
  try {
    const reader = new Reader(result.payload);
    const id = reader.exact(32);
    const signedTx = reader.blob();
    const sources = Array.from({ length: reader.u16() }, () => ({ satoshis: reader.u64(), lockingScript: reader.blob() }));
    const rootIds = reader.txids();
    return reader.done() && Boolean(signedTx.length) === complete
      ? { status: 'ok', commitment: id, signedTx, sources, rootIds } : runtimeFailed();
  } catch {
    return runtimeFailed();
  }
}

export function protectedLifecycleMessage({ state, recordBytes, network, signer, signature }) {
  const chain = ['mainnet', 'testnet'].indexOf(network);
  if (chain < 0 || !isBytes(recordBytes) || ((signer !== undefined || signature !== undefined) &&
      (!isBytes(signer, 33) || !isBytes(signature) || signature.length < 8 || signature.length > 72))) return failed(1);
  const stateBytes = isBytes(state) ? state : encodeWalletState(state);
  if (stateBytes.length > MAX_REPLY_BYTES || recordBytes.length > MAX_DATA_BYTES) return failed(17);
  const result = callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(11), stateBytes, recordBytes, Uint8Array.of(chain), signer ?? new Uint8Array(), signature ?? new Uint8Array(),
  ]);
  return result.ok ? { status: 'ok', message: result.payload } : result.res;
}

export function mergeProtectedPayment({ state, recordBytes, peerState, peerRecordBytes, revokePending = false }) {
  if ((recordBytes !== undefined && !isBytes(recordBytes)) || !isBytes(peerRecordBytes) || typeof revokePending !== 'boolean') return failed(1);
  const local = isBytes(state) ? state : encodeWalletState(state);
  const remote = isBytes(peerState) ? peerState : encodeWalletState(peerState);
  if (local.length > MAX_REPLY_BYTES || remote.length > MAX_REPLY_BYTES || recordBytes?.length > MAX_DATA_BYTES ||
      peerRecordBytes.length > MAX_DATA_BYTES) return failed(17);
  const result = callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(12), local, recordBytes ?? new Uint8Array(), remote, peerRecordBytes, Uint8Array.of(Number(revokePending)),
  ]);
  if (!result.ok) return result.res;
  try {
    const reader = new Reader(result.payload);
    const flag = reader.u8();
    const nextStateBytes = reader.blob();
    const mergedRecordBytes = reader.blob();
    return flag <= 1 && reader.done()
      ? { status: 'ok', nextStateBytes, recordBytes: mergedRecordBytes, revokePending: Boolean(flag) }
      : runtimeFailed();
  } catch {
    return runtimeFailed();
  }
}

const submissionStates = ['queued', 'uncertain', 'accepted', 'rejected', 'expired'];
const protectedFenceKinds = ['root', 'reclaim', 'child'];

export function protectedPublisherFence({ state = new Uint8Array(), txid, ticket, action, kind, chain }) {
  const op = ['claim', 'accept', 'reject', 'mined', 'retry'].indexOf(action);
  const route = protectedFenceKinds.indexOf(kind);
  if (!isBytes(state) || ![0, 1, 33, 34, 66, 67, 73].includes(state.length) || !isBytes(txid, 32) || !isBytes(ticket, 32) ||
      op < 0 || route < 0 || (op >= 3 && (route !== 1 || !isU64(chain?.height) || !isBytes(chain?.blockId, 32) ||
        (op === 4 && !isBytes(chain.detachedId, 32))))) return failed(1);
  const cmd = Uint8Array.of(op, route);
  const control = op < 3 ? cmd : concatBytes([cmd, u64Bytes(chain.height), chain.blockId, ...(op === 4 ? [chain.detachedId] : [])]);
  const result = callWallet(OP_WALLET_NOSEND, [Uint8Array.of(14), state, txid, ticket, control]);
  if (!result.ok) return result.res;
  const [granted] = result.payload;
  const nextState = result.payload.slice(1);
  if (granted !== 0 && granted !== 1) return runtimeFailed();
  const attempt = nextState[0] === 0 && nextState.length === 67 ? {
    kind: protectedFenceKinds[nextState[1]], txid: nextState.slice(3, 35), ticket: nextState.slice(35),
  } : undefined;
  const mined = nextState[0] === 3 && nextState.length === 73 ? {
    txid: nextState.slice(1, 33), height: new Reader(nextState.slice(33, 41)).u64(), blockId: nextState.slice(41),
  } : undefined;
  return { status: 'ok', granted: granted === 1, state: nextState, attempt, mined };
}

export function mergeProtectedIntent({ localId, local = [], peerId, peer }) {
  if (!isBytes(localId, 32) || !isBytes(peerId, 32) || !Array.isArray(local) || !Array.isArray(peer) ||
      local.length > 64 || !peer.length || peer.length > 64) return failed(1);
  const codes = [...local, ...peer].map((status) => submissionStates.indexOf(status));
  if (codes.some((code) => code < 0)) return failed(1);
  const result = callWallet(OP_WALLET_NOSEND, [
    Uint8Array.of(13), localId, Uint8Array.from(codes.slice(0, local.length)), peerId, Uint8Array.from(codes.slice(local.length)),
  ], peer.length);
  if (!result.ok) return result.res;
  const results = Array.from(result.payload, (code) => submissionStates[code]);
  return results.every(Boolean) ? { status: 'ok', results } : runtimeFailed();
}

/** Trusted host only. Each call projects one BRC-100 request onto the
 * fixed-deploy baseline. See CAPABILITIES.md for the ordered byte fields. */
export function color207(fields) {
  if (!Array.isArray(fields) || ![2, 7, 9, 15].includes(fields.length)) return failed(1);
  for (let i = 0; i < fields.length; i++) {
    if (!isBytes(fields[i])) return failed(1);
    if (fields[i].length > (i === 7 ? MAX_RAW_BYTES : i === 1 ? 2048 : 512)) return failed(17);
  }
  if (fields[0].length !== 2) return failed(1);
  const r = callWallet(OP_WALLET_COLOR207, fields);
  return r.ok ? { status: 'ok', bytes: r.payload } : r.res;
}

/** Decode and canonically re-encode a BRC-100 Wallet Wire request frame (all 28 call codes). */
export function walletWire100Request(frame) {
  if (!isBytes(frame)) return failed(1);
  if (frame.length > MAX_DATA_BYTES) return failed(17);
  const r = callWallet(OP_WALLET_WIRE100, [Uint8Array.of(0), frame]);
  if (!r.ok) return r.res;
  try {
    if (r.payload.length < 2) return runtimeFailed();
    const callCode = r.payload[0];
    const origLen = r.payload[1];
    if (callCode < 1 || callCode > 28 || origLen > 250 || r.payload.length < 2 + origLen) {
      return runtimeFailed();
    }
    const originator = utf8Dec.decode(r.payload.subarray(2, 2 + origLen));
    const canonical = r.payload.slice(2 + origLen);
    return { status: 'ok', callCode, originator, canonical };
  } catch {
    return runtimeFailed();
  }
}

/** Decode and canonically re-encode a BRC-100 Wallet Wire response frame (success or error). */
export function walletWire100Response(request) {
  if (!request || typeof request !== 'object') return failed(1);
  const { callCode, frame, extSpendable = false, isBalance = false } = request;
  if (!Number.isInteger(callCode) || callCode < 0 || callCode > 255
      || !isBytes(frame) || typeof extSpendable !== 'boolean' || typeof isBalance !== 'boolean') {
    return failed(1);
  }
  if (frame.length > MAX_DATA_BYTES) return failed(17);
  const flags = (extSpendable ? 1 : 0) | (isBalance ? 2 : 0);
  const r = callWallet(OP_WALLET_WIRE100, [Uint8Array.of(1, callCode, flags), frame]);
  if (!r.ok) return r.res;
  if (r.payload.length < 1) return runtimeFailed();
  return { status: 'ok', errorCode: r.payload[0], canonical: r.payload.slice(1) };
}
