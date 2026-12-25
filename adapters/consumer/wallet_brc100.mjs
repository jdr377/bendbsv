const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const BRC100_METHODS = [
  null,
  'createAction', 'signAction', 'abortAction', 'listActions',
  'internalizeAction', 'listOutputs', 'relinquishOutput', 'getPublicKey',
  'revealCounterpartyKeyLinkage', 'revealSpecificKeyLinkage', 'encrypt', 'decrypt',
  'createHmac', 'verifyHmac', 'createSignature', 'verifySignature',
  'acquireCertificate', 'listCertificates', 'proveCertificate', 'relinquishCertificate',
  'discoverByIdentityKey', 'discoverByAttributes', 'isAuthenticated', 'waitForAuthentication',
  'getHeight', 'getHeaderForHeight', 'getNetwork', 'getVersion',
];

const METHOD_TO_CODE = Object.fromEntries(BRC100_METHODS.slice(1).map((m, i) => [m, i + 1]));
const MINUS1_BI = 0xffffffffffffffffn;
const ACTION_STATUS_TO_BYTE = {
  completed: 1, unprocessed: 2, sending: 3, unproven: 4,
  unsigned: 5, nosend: 6, nonempty: 7, failed: 8,
};
const BYTE_TO_ACTION_STATUS = [
  null, 'completed', 'unprocessed', 'sending', 'unproven',
  'unsigned', 'nosend', 'nonempty', 'failed',
];
const SEND_WITH_TO_BYTE = { unproven: 1, sending: 2, failed: 3 };
const BYTE_TO_SEND_WITH = [null, 'unproven', 'sending', 'failed'];

function toHex(bs) {
  let s = '';
  for (let i = 0; i < bs.length; i += 1) s += bs[i].toString(16).padStart(2, '0');
  return s;
}

function fromHex(hex, expectedLen) {
  if (hex instanceof Uint8Array) {
    if (expectedLen !== undefined && hex.length !== expectedLen) throw new TypeError('bad byte length');
    return hex;
  }
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new TypeError('invalid hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  if (expectedLen !== undefined && out.length !== expectedLen) throw new TypeError('bad hex length');
  return out;
}

function toBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (Array.isArray(v)) return Uint8Array.from(v);
  if (typeof v === 'string') return enc.encode(v);
  throw new TypeError('expected bytes');
}

function toB64(bs) {
  if (typeof Buffer !== 'undefined') return Buffer.from(bs).toString('base64');
  let bin = '';
  for (let i = 0; i < bs.length; i += 1) bin += String.fromCharCode(bs[i]);
  return btoa(bin);
}

function fromB64(s, expectedLen) {
  if (s instanceof Uint8Array) {
    if (expectedLen !== undefined && s.length !== expectedLen) throw new TypeError('bad b64 len');
    return s;
  }
  if (typeof s !== 'string') throw new TypeError('expected base64');
  let out;
  if (typeof Buffer !== 'undefined') {
    out = Uint8Array.from(Buffer.from(s, 'base64'));
  } else {
    const bin = atob(s);
    out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  }
  if (expectedLen !== undefined && out.length !== expectedLen) throw new TypeError('bad b64 decoded len');
  return out;
}

function parseOutpoint(op) {
  const m = typeof op === 'string' && /^([0-9a-fA-F]{64})\.([0-9]{1,10})$/.exec(op);
  if (!m) throw new TypeError('invalid outpoint');
  const vout = Number(m[2]);
  if (!Number.isInteger(vout) || vout < 0 || vout > 0xffffffff) throw new TypeError('invalid vout');
  return { txid: fromHex(m[1], 32), vout };
}

class WireWriter {
  constructor() { this.parts = []; }
  u8(v) { this.parts.push(Uint8Array.of(v & 0xff)); }
  raw(bs) { this.parts.push(bs); }
  varint(v) {
    let bi = typeof v === 'bigint' ? v : BigInt(v);
    if (bi < 0n) bi = (1n << 64n) + bi;
    if (bi < 0xfdn) {
      this.u8(Number(bi));
    } else if (bi <= 0xffffn) {
      const b = new Uint8Array(3);
      b[0] = 0xfd;
      new DataView(b.buffer).setUint16(1, Number(bi), true);
      this.raw(b);
    } else if (bi <= 0xffffffffn) {
      const b = new Uint8Array(5);
      b[0] = 0xfe;
      new DataView(b.buffer).setUint32(1, Number(bi), true);
      this.raw(b);
    } else {
      const b = new Uint8Array(9);
      b[0] = 0xff;
      new DataView(b.buffer).setBigUint64(1, bi, true);
      this.raw(b);
    }
  }
  minus1() { this.varint(MINUS1_BI); }
  vbytes(bs) { const b = toBytes(bs); this.varint(b.length); this.raw(b); }
  optVbytes(bs) { if (bs == null) this.minus1(); else this.vbytes(bs); }
  vstr(s) { this.vbytes(enc.encode(String(s))); }
  optVstr(s) { if (s == null) this.minus1(); else this.vstr(s); }
  optBool(b) { this.u8(b == null ? 0xff : (b ? 1 : 0)); }
  optU32(v) { if (v == null) this.minus1(); else this.varint(v); }
  strList(xs) { this.varint(xs.length); for (const x of xs) this.vstr(x); }
  optStrList(xs) { if (xs == null) this.minus1(); else this.strList(xs); }
  fixed32List(xs) { this.varint(xs.length); for (const x of xs) this.raw(fromHex(x, 32)); }
  optFixed32List(xs) { if (xs == null) this.minus1(); else this.fixed32List(xs); }
  outpoint(op) { const { txid, vout } = parseOutpoint(op); this.raw(txid); this.varint(vout); }
  optOutpointList(xs) {
    if (xs == null) this.minus1();
    else { this.varint(xs.length); for (const x of xs) this.outpoint(x); }
  }
  kvMap(obj, valUtf8 = true) {
    const entries = Object.entries(obj ?? {});
    this.varint(entries.length);
    for (const [k, v] of entries) {
      this.vstr(k);
      if (valUtf8) this.vstr(v);
      else this.vbytes(typeof v === 'string' ? fromB64(v) : toBytes(v));
    }
  }
  privParams(privileged, reason) {
    this.optBool(privileged);
    if (reason == null) {
      this.u8(0xff);
    } else {
      const rb = enc.encode(reason);
      if (rb.length > 127) throw new RangeError('privilegedReason > 127 bytes');
      this.u8(rb.length);
      this.raw(rb);
    }
  }
  protoId(pid) {
    if (!Array.isArray(pid) || pid.length !== 2) throw new TypeError('invalid protocolID');
    this.u8(pid[0]);
    this.vstr(pid[1]);
  }
  counterparty(cp, defaultMode = 'self') {
    const c = cp === undefined ? defaultMode : cp;
    if (c === 'self') this.u8(11);
    else if (c === 'anyone') this.u8(12);
    else this.raw(fromHex(c, 33));
  }
  keyParams(args, defaultCp = 'self') {
    this.protoId(args.protocolID);
    this.vstr(args.keyID);
    this.counterparty(args.counterparty, defaultCp);
    this.privParams(args.privileged, args.privilegedReason);
  }
  certBlob(c, prefixedSig = false) {
    this.raw(fromB64(c.type, 32));
    this.raw(fromB64(c.serialNumber, 32));
    this.raw(fromHex(c.subject, 33));
    this.raw(fromHex(c.certifier, 33));
    this.outpoint(c.revocationOutpoint);
    this.kvMap(c.fields ?? {}, true);
    const sig = fromHex(c.signature ?? '');
    if (prefixedSig) this.vbytes(sig);
    else this.raw(sig);
  }
  finish() {
    const total = this.parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let pos = 0;
    for (const p of this.parts) { out.set(p, pos); pos += p.length; }
    return out;
  }
}

class WireReader {
  constructor(buf) { this.buf = buf; this.pos = 0; }
  remaining() { return this.buf.length - this.pos; }
  u8() {
    if (this.pos >= this.buf.length) throw new RangeError('eof');
    return this.buf[this.pos++];
  }
  exact(n) {
    if (this.pos + n > this.buf.length) throw new RangeError('eof');
    const s = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  rest() {
    const s = this.buf.slice(this.pos);
    this.pos = this.buf.length;
    return s;
  }
  varintBig() {
    const b = this.u8();
    if (b < 0xfd) return BigInt(b);
    if (b === 0xfd) {
      const s = this.exact(2);
      return BigInt(new DataView(s.buffer, s.byteOffset, 2).getUint16(0, true));
    }
    if (b === 0xfe) {
      const s = this.exact(4);
      return BigInt(new DataView(s.buffer, s.byteOffset, 4).getUint32(0, true));
    }
    const s = this.exact(8);
    return new DataView(s.buffer, s.byteOffset, 8).getBigUint64(0, true);
  }
  varintSigned() {
    const bi = this.varintBig();
    if (bi >= (1n << 63n)) return Number(bi - (1n << 64n));
    return Number(bi);
  }
  varintNum() { return Number(this.varintBig()); }
  optVbytes() {
    const n = this.varintBig();
    if (n === MINUS1_BI) return undefined;
    return this.exact(Number(n));
  }
  vbytes() {
    const b = this.optVbytes();
    if (b === undefined) throw new RangeError('unexpected -1');
    return b;
  }
  vstr() { return dec.decode(this.vbytes()); }
  optVstr() { const b = this.optVbytes(); return b === undefined ? undefined : dec.decode(b); }
  optBool() {
    const b = this.u8();
    if (b === 0xff) return undefined;
    if (b === 0) return false;
    if (b === 1) return true;
    throw new RangeError('bad optBool');
  }
  optU32() {
    const n = this.varintBig();
    return n === MINUS1_BI ? undefined : Number(n);
  }
  strList() {
    const n = this.varintNum();
    const xs = [];
    for (let i = 0; i < n; i += 1) xs.push(this.vstr());
    return xs;
  }
  optStrList() {
    const n = this.varintBig();
    if (n === MINUS1_BI) return undefined;
    const xs = [];
    for (let i = 0n; i < n; i += 1n) xs.push(this.vstr());
    return xs;
  }
  fixed32List() {
    const n = this.varintNum();
    const xs = [];
    for (let i = 0; i < n; i += 1) xs.push(toHex(this.exact(32)));
    return xs;
  }
  optFixed32List() {
    const n = this.varintBig();
    if (n === MINUS1_BI) return undefined;
    const xs = [];
    for (let i = 0n; i < n; i += 1n) xs.push(toHex(this.exact(32)));
    return xs;
  }
  outpoint() {
    const txid = toHex(this.exact(32));
    const vout = this.varintNum();
    return `${txid}.${vout}`;
  }
  optOutpointList() {
    const n = this.varintBig();
    if (n === MINUS1_BI) return undefined;
    const xs = [];
    for (let i = 0n; i < n; i += 1n) xs.push(this.outpoint());
    return xs;
  }
  kvMap(valUtf8 = true) {
    const n = this.varintNum();
    const out = {};
    for (let i = 0; i < n; i += 1) {
      const k = this.vstr();
      out[k] = valUtf8 ? this.vstr() : toB64(this.vbytes());
    }
    return out;
  }
  privParams() {
    const privileged = this.optBool();
    const rlen = this.u8();
    const privilegedReason = rlen === 0xff ? undefined : dec.decode(this.exact(rlen));
    const out = {};
    if (privileged !== undefined) out.privileged = privileged;
    if (privilegedReason !== undefined) out.privilegedReason = privilegedReason;
    return out;
  }
  protoId() {
    const level = this.u8();
    const name = this.vstr();
    return [level, name];
  }
  counterparty() {
    const tag = this.u8();
    if (tag === 11) return 'self';
    if (tag === 12) return 'anyone';
    const rest = this.exact(32);
    const full = new Uint8Array(33);
    full[0] = tag;
    full.set(rest, 1);
    return toHex(full);
  }
  keyParams() {
    const protocolID = this.protoId();
    const keyID = this.vstr();
    const counterparty = this.counterparty();
    return { protocolID, keyID, counterparty, ...this.privParams() };
  }
  certBlob(prefixedSig = false) {
    const type = toB64(this.exact(32));
    const serialNumber = toB64(this.exact(32));
    const subject = toHex(this.exact(33));
    const certifier = toHex(this.exact(33));
    const revocationOutpoint = this.outpoint();
    const fields = this.kvMap(true);
    const signature = toHex(prefixedSig ? this.vbytes() : this.rest());
    return { type, serialNumber, subject, certifier, revocationOutpoint, fields, signature };
  }
}

function encodeReqBody(code, args = {}) {
  const w = new WireWriter();
  switch (code) {
    case 1: { // createAction
      w.vstr(args.description);
      w.optVbytes(args.inputBEEF != null ? toBytes(args.inputBEEF) : null);
      const inputs = args.inputs ?? [];
      w.varint(inputs.length);
      for (const inp of inputs) {
        w.outpoint(inp.outpoint);
        if (inp.unlockingScript !== undefined) {
          w.vbytes(fromHex(inp.unlockingScript));
        } else {
          w.minus1();
          w.varint(inp.unlockingScriptLength);
        }
        w.vstr(inp.inputDescription);
        w.optU32(inp.sequenceNumber);
      }
      const outputs = args.outputs ?? [];
      w.varint(outputs.length);
      for (const out of outputs) {
        w.vbytes(fromHex(out.lockingScript));
        w.varint(out.satoshis);
        w.vstr(out.outputDescription);
        w.optVstr(out.basket);
        w.optVstr(out.customInstructions);
        w.optStrList(out.tags);
      }
      w.optU32(args.lockTime);
      w.optU32(args.version);
      w.optStrList(args.labels);
      const o = args.options;
      if (!o) {
        w.u8(0);
      } else {
        w.u8(1);
        w.optBool(o.signAndProcess);
        w.optBool(o.acceptDelayedBroadcast);
        w.u8(o.trustSelf === 'known' ? 1 : 0xff);
        w.optFixed32List(o.knownTxids);
        w.optBool(o.returnTXIDOnly);
        w.optBool(o.noSend);
        w.optOutpointList(o.noSendChange);
        w.optFixed32List(o.sendWith);
        w.optBool(o.randomizeOutputs);
      }
      break;
    }
    case 2: { // signAction
      const spends = Object.entries(args.spends ?? {});
      w.varint(spends.length);
      for (const [idx, sp] of spends) {
        w.varint(Number(idx));
        w.vbytes(fromHex(sp.unlockingScript));
        w.optU32(sp.sequenceNumber);
      }
      w.vbytes(fromB64(args.reference));
      const o = args.options;
      if (!o) {
        w.u8(0);
      } else {
        w.u8(1);
        w.optBool(o.acceptDelayedBroadcast);
        w.optBool(o.returnTXIDOnly);
        w.optBool(o.noSend);
        w.optFixed32List(o.sendWith);
      }
      break;
    }
    case 3: // abortAction
      w.vbytes(fromB64(args.reference));
      break;
    case 4: { // listActions
      w.strList(args.labels ?? []);
      w.u8(args.labelQueryMode === 'any' ? 1 : args.labelQueryMode === 'all' ? 2 : 0xff);
      w.optBool(args.includeLabels);
      w.optBool(args.includeInputs);
      w.optBool(args.includeInputSourceLockingScripts);
      w.optBool(args.includeInputUnlockingScripts);
      w.optBool(args.includeOutputs);
      w.optBool(args.includeOutputLockingScripts);
      w.optU32(args.limit);
      w.optU32(args.offset);
      w.optBool(args.seekPermission);
      break;
    }
    case 5: { // internalizeAction
      w.vbytes(toBytes(args.tx));
      const outs = args.outputs ?? [];
      w.varint(outs.length);
      for (const o of outs) {
        w.varint(o.outputIndex);
        if (o.protocol === 'wallet payment' || o.protocol === 'wallet-payment') {
          const r = o.paymentRemittance;
          w.u8(1);
          w.raw(fromHex(r.senderIdentityKey, 33));
          w.vbytes(fromB64(r.derivationPrefix));
          w.vbytes(fromB64(r.derivationSuffix));
        } else {
          const r = o.insertionRemittance;
          w.u8(2);
          w.vstr(r.basket);
          w.optVstr(r.customInstructions);
          w.optStrList(r.tags);
        }
      }
      w.optStrList(args.labels);
      w.vstr(args.description);
      w.optBool(args.seekPermission);
      break;
    }
    case 6: { // listOutputs
      w.vstr(args.basket);
      w.optStrList(args.tags);
      w.u8(args.tagQueryMode === 'all' ? 1 : args.tagQueryMode === 'any' ? 2 : 0xff);
      w.u8(args.include === 'locking scripts' ? 1 : args.include === 'entire transactions' ? 2 : 0xff);
      w.optBool(args.includeCustomInstructions);
      w.optBool(args.includeTags);
      w.optBool(args.includeLabels);
      w.optU32(args.limit);
      if (args.offset === undefined) w.varint(0);
      else w.varint(args.offset);
      w.optBool(args.seekPermission);
      if (args.encodingExtension === 1) w.u8(1);
      break;
    }
    case 7: // relinquishOutput
      w.vstr(args.basket);
      w.outpoint(args.output);
      break;
    case 8: { // getPublicKey
      if (args.identityKey === true) {
        w.u8(1);
        w.privParams(args.privileged, args.privilegedReason);
        w.optBool(args.seekPermission);
      } else {
        w.u8(0);
        w.keyParams(args, 'self');
        w.optBool(args.forSelf);
        w.optBool(args.seekPermission);
      }
      break;
    }
    case 9: // revealCounterpartyKeyLinkage
      w.privParams(args.privileged, args.privilegedReason);
      w.raw(fromHex(args.counterparty, 33));
      w.raw(fromHex(args.verifier, 33));
      break;
    case 10: // revealSpecificKeyLinkage
      w.keyParams(args, 'self');
      w.raw(fromHex(args.verifier, 33));
      break;
    case 11: // encrypt
      w.keyParams(args, 'self');
      w.vbytes(toBytes(args.plaintext));
      w.optBool(args.seekPermission);
      break;
    case 12: // decrypt
      w.keyParams(args, 'self');
      w.vbytes(toBytes(args.ciphertext));
      w.optBool(args.seekPermission);
      break;
    case 13: // createHmac
      w.keyParams(args, 'self');
      w.vbytes(toBytes(args.data));
      w.optBool(args.seekPermission);
      break;
    case 14: // verifyHmac
      w.keyParams(args, 'self');
      w.raw(toBytes(args.hmac));
      w.vbytes(toBytes(args.data));
      w.optBool(args.seekPermission);
      break;
    case 15: // createSignature
      w.keyParams(args, 'anyone');
      if (args.hashToDirectlySign !== undefined) {
        w.u8(2);
        w.raw(toBytes(args.hashToDirectlySign));
      } else {
        w.u8(1);
        w.vbytes(toBytes(args.data));
      }
      w.optBool(args.seekPermission);
      break;
    case 16: // verifySignature
      w.keyParams(args, 'self');
      w.optBool(args.forSelf);
      w.vbytes(toBytes(args.signature));
      if (args.hashToDirectlyVerify !== undefined) {
        w.u8(2);
        w.raw(toBytes(args.hashToDirectlyVerify));
      } else {
        w.u8(1);
        w.vbytes(toBytes(args.data));
      }
      w.optBool(args.seekPermission);
      break;
    case 17: { // acquireCertificate
      w.raw(fromB64(args.type, 32));
      w.raw(fromHex(args.certifier, 33));
      w.kvMap(args.fields ?? {}, true);
      w.privParams(args.privileged, args.privilegedReason);
      if (args.acquisitionProtocol === 'direct') {
        w.u8(1);
        w.raw(fromB64(args.serialNumber, 32));
        w.outpoint(args.revocationOutpoint);
        w.vbytes(fromHex(args.signature));
        if (args.keyringRevealer === 'certifier') w.u8(11);
        else w.raw(fromHex(args.keyringRevealer, 33));
        w.kvMap(args.keyringForSubject ?? {}, false);
      } else {
        w.u8(2);
        w.vstr(args.certifierUrl);
      }
      break;
    }
    case 18: { // listCertificates
      const certs = args.certifiers ?? [];
      w.varint(certs.length);
      for (const c of certs) w.raw(fromHex(c, 33));
      const types = args.types ?? [];
      w.varint(types.length);
      for (const t of types) w.raw(fromB64(t, 32));
      w.optU32(args.limit);
      w.optU32(args.offset);
      w.privParams(args.privileged, args.privilegedReason);
      break;
    }
    case 19: // proveCertificate
      w.certBlob(args.certificate, true);
      w.strList(args.fieldsToReveal ?? []);
      w.raw(fromHex(args.verifier, 33));
      w.privParams(args.privileged, args.privilegedReason);
      break;
    case 20: // relinquishCertificate
      w.raw(fromB64(args.type, 32));
      w.raw(fromB64(args.serialNumber, 32));
      w.raw(fromHex(args.certifier, 33));
      break;
    case 21: // discoverByIdentityKey
      w.raw(fromHex(args.identityKey, 33));
      w.optU32(args.limit);
      w.optU32(args.offset);
      w.optBool(args.seekPermission);
      break;
    case 22: // discoverByAttributes
      w.kvMap(args.attributes ?? {}, true);
      w.optU32(args.limit);
      w.optU32(args.offset);
      w.optBool(args.seekPermission);
      break;
    case 23:
    case 24:
    case 25:
    case 27:
    case 28:
      break;
    case 26: // getHeaderForHeight
      w.varint(args.height);
      break;
    default:
      throw new RangeError('unknown call code');
  }
  return w.finish();
}

function decodeReqBody(code, body) {
  const rd = new WireReader(body);
  let extSpendable = false;
  let isBalance = false;
  let args = {};
  switch (code) {
    case 1: {
      args.description = rd.vstr();
      const ib = rd.optVbytes();
      if (ib !== undefined) args.inputBEEF = Array.from(ib);
      const nin = rd.varintNum();
      const inputs = [];
      for (let i = 0; i < nin; i += 1) {
        const inp = { outpoint: rd.outpoint() };
        const ulk = rd.optVbytes();
        if (ulk !== undefined) inp.unlockingScript = toHex(ulk);
        else inp.unlockingScriptLength = rd.varintNum();
        inp.inputDescription = rd.vstr();
        const seq = rd.optU32();
        if (seq !== undefined) inp.sequenceNumber = seq;
        inputs.push(inp);
      }
      if (inputs.length) args.inputs = inputs;
      const nout = rd.varintNum();
      const outputs = [];
      for (let i = 0; i < nout; i += 1) {
        const o = {
          lockingScript: toHex(rd.vbytes()),
          satoshis: rd.varintNum(),
          outputDescription: rd.vstr(),
        };
        const b = rd.optVstr(); if (b !== undefined) o.basket = b;
        const ci = rd.optVstr(); if (ci !== undefined) o.customInstructions = ci;
        const tg = rd.optStrList(); if (tg !== undefined) o.tags = tg;
        outputs.push(o);
      }
      args.outputs = outputs;
      const lt = rd.optU32(); if (lt !== undefined) args.lockTime = lt;
      const ver = rd.optU32(); if (ver !== undefined) args.version = ver;
      const lbls = rd.optStrList(); if (lbls !== undefined) args.labels = lbls;
      if (rd.u8() === 1) {
        const opts = {};
        const sp = rd.optBool(); if (sp !== undefined) opts.signAndProcess = sp;
        const adb = rd.optBool(); if (adb !== undefined) opts.acceptDelayedBroadcast = adb;
        const ts = rd.u8(); if (ts === 1) opts.trustSelf = 'known';
        const kt = rd.optFixed32List(); if (kt !== undefined) opts.knownTxids = kt;
        const rto = rd.optBool(); if (rto !== undefined) opts.returnTXIDOnly = rto;
        const ns = rd.optBool(); if (ns !== undefined) opts.noSend = ns;
        const nsc = rd.optOutpointList(); if (nsc !== undefined) opts.noSendChange = nsc;
        const sw = rd.optFixed32List(); if (sw !== undefined) opts.sendWith = sw;
        const ro = rd.optBool(); if (ro !== undefined) opts.randomizeOutputs = ro;
        args.options = opts;
      }
      break;
    }
    case 2: {
      const nsp = rd.varintNum();
      const spends = {};
      for (let i = 0; i < nsp; i += 1) {
        const idx = rd.varintNum();
        const unlockingScript = toHex(rd.vbytes());
        const sequenceNumber = rd.optU32();
        spends[idx] = sequenceNumber === undefined ? { unlockingScript } : { unlockingScript, sequenceNumber };
      }
      args.spends = spends;
      args.reference = toB64(rd.vbytes());
      if (rd.u8() === 1) {
        const opts = {};
        const adb = rd.optBool(); if (adb !== undefined) opts.acceptDelayedBroadcast = adb;
        const rto = rd.optBool(); if (rto !== undefined) opts.returnTXIDOnly = rto;
        const ns = rd.optBool(); if (ns !== undefined) opts.noSend = ns;
        const sw = rd.optFixed32List(); if (sw !== undefined) opts.sendWith = sw;
        args.options = opts;
      }
      break;
    }
    case 3:
      args.reference = toB64(rd.vbytes());
      break;
    case 4: {
      args.labels = rd.strList();
      const qm = rd.u8();
      if (qm === 1) args.labelQueryMode = 'any';
      else if (qm === 2) args.labelQueryMode = 'all';
      for (const k of ['includeLabels', 'includeInputs', 'includeInputSourceLockingScripts',
        'includeInputUnlockingScripts', 'includeOutputs', 'includeOutputLockingScripts']) {
        const v = rd.optBool(); if (v !== undefined) args[k] = v;
      }
      const lim = rd.optU32(); if (lim !== undefined) args.limit = lim;
      const off = rd.optU32(); if (off !== undefined) args.offset = off;
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 5: {
      args.tx = Array.from(rd.vbytes());
      const nout = rd.varintNum();
      const outputs = [];
      for (let i = 0; i < nout; i += 1) {
        const outputIndex = rd.varintNum();
        const proto = rd.u8();
        if (proto === 1) {
          outputs.push({
            outputIndex,
            protocol: 'wallet payment',
            paymentRemittance: {
              senderIdentityKey: toHex(rd.exact(33)),
              derivationPrefix: toB64(rd.vbytes()),
              derivationSuffix: toB64(rd.vbytes()),
            },
          });
        } else {
          const rem = { basket: rd.vstr() };
          const ci = rd.optVstr(); if (ci !== undefined) rem.customInstructions = ci;
          const tg = rd.optStrList(); if (tg !== undefined) rem.tags = tg;
          outputs.push({ outputIndex, protocol: 'basket insertion', insertionRemittance: rem });
        }
      }
      args.outputs = outputs;
      const lbls = rd.optStrList(); if (lbls !== undefined) args.labels = lbls;
      args.description = rd.vstr();
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 6: {
      args.basket = rd.vstr();
      isBalance = args.basket.startsWith('balance ');
      const tg = rd.optStrList(); if (tg !== undefined) args.tags = tg;
      const qm = rd.u8();
      if (qm === 1) args.tagQueryMode = 'all';
      else if (qm === 2) args.tagQueryMode = 'any';
      const inc = rd.u8();
      if (inc === 1) args.include = 'locking scripts';
      else if (inc === 2) args.include = 'entire transactions';
      const ici = rd.optBool(); if (ici !== undefined) args.includeCustomInstructions = ici;
      const itg = rd.optBool(); if (itg !== undefined) args.includeTags = itg;
      const ilb = rd.optBool(); if (ilb !== undefined) args.includeLabels = ilb;
      const lim = rd.optU32(); if (lim !== undefined) args.limit = lim;
      args.offset = rd.varintSigned();
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      if (rd.remaining() > 0) {
        const ext = rd.u8();
        if (ext === 1) {
          extSpendable = true;
          args.encodingExtension = 1;
        }
      }
      break;
    }
    case 7:
      args.basket = rd.vstr();
      args.output = rd.outpoint();
      break;
    case 8: {
      const idFlag = rd.u8();
      if (idFlag === 1) {
        args = { identityKey: true, ...rd.privParams() };
      } else {
        args = rd.keyParams();
        const fs = rd.optBool(); if (fs !== undefined) args.forSelf = fs;
      }
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 9:
      args = { ...rd.privParams(), counterparty: toHex(rd.exact(33)), verifier: toHex(rd.exact(33)) };
      break;
    case 10:
      args = { ...rd.keyParams(), verifier: toHex(rd.exact(33)) };
      break;
    case 11: {
      args = { ...rd.keyParams(), plaintext: Array.from(rd.vbytes()) };
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 12: {
      args = { ...rd.keyParams(), ciphertext: Array.from(rd.vbytes()) };
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 13: {
      args = { ...rd.keyParams(), data: Array.from(rd.vbytes()) };
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 14: {
      args = { ...rd.keyParams(), hmac: Array.from(rd.exact(32)), data: Array.from(rd.vbytes()) };
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 15: {
      args = rd.keyParams();
      const mode = rd.u8();
      if (mode === 1) args.data = Array.from(rd.vbytes());
      else args.hashToDirectlySign = Array.from(rd.exact(32));
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 16: {
      args = rd.keyParams();
      const fs = rd.optBool(); if (fs !== undefined) args.forSelf = fs;
      args.signature = Array.from(rd.vbytes());
      const mode = rd.u8();
      if (mode === 1) args.data = Array.from(rd.vbytes());
      else args.hashToDirectlyVerify = Array.from(rd.exact(32));
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 17: {
      const type = toB64(rd.exact(32));
      const certifier = toHex(rd.exact(33));
      const fields = rd.kvMap(true);
      const priv = rd.privParams();
      const proto = rd.u8();
      if (proto === 1) {
        const serialNumber = toB64(rd.exact(32));
        const revocationOutpoint = rd.outpoint();
        const signature = toHex(rd.vbytes());
        const rtag = rd.u8();
        let keyringRevealer;
        if (rtag === 11) keyringRevealer = 'certifier';
        else {
          const full = new Uint8Array(33);
          full[0] = rtag;
          full.set(rd.exact(32), 1);
          keyringRevealer = toHex(full);
        }
        const keyringForSubject = rd.kvMap(false);
        args = {
          type, certifier, fields, ...priv, acquisitionProtocol: 'direct',
          serialNumber, revocationOutpoint, signature, keyringRevealer, keyringForSubject,
        };
      } else {
        args = { type, certifier, fields, ...priv, acquisitionProtocol: 'issuance', certifierUrl: rd.vstr() };
      }
      break;
    }
    case 18: {
      const nc = rd.varintNum();
      const certifiers = [];
      for (let i = 0; i < nc; i += 1) certifiers.push(toHex(rd.exact(33)));
      const nt = rd.varintNum();
      const types = [];
      for (let i = 0; i < nt; i += 1) types.push(toB64(rd.exact(32)));
      args = { certifiers, types };
      const lim = rd.optU32(); if (lim !== undefined) args.limit = lim;
      const off = rd.optU32(); if (off !== undefined) args.offset = off;
      Object.assign(args, rd.privParams());
      break;
    }
    case 19:
      args = {
        certificate: rd.certBlob(true),
        fieldsToReveal: rd.strList(),
        verifier: toHex(rd.exact(33)),
        ...rd.privParams(),
      };
      break;
    case 20:
      args = {
        type: toB64(rd.exact(32)),
        serialNumber: toB64(rd.exact(32)),
        certifier: toHex(rd.exact(33)),
      };
      break;
    case 21: {
      args = { identityKey: toHex(rd.exact(33)) };
      const lim = rd.optU32(); if (lim !== undefined) args.limit = lim;
      const off = rd.optU32(); if (off !== undefined) args.offset = off;
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 22: {
      args = { attributes: rd.kvMap(true) };
      const lim = rd.optU32(); if (lim !== undefined) args.limit = lim;
      const off = rd.optU32(); if (off !== undefined) args.offset = off;
      const sp = rd.optBool(); if (sp !== undefined) args.seekPermission = sp;
      break;
    }
    case 23:
    case 24:
    case 25:
    case 27:
    case 28:
      break;
    case 26:
      args = { height: rd.varintNum() };
      break;
    default:
      throw new RangeError('unknown call code');
  }
  return { args, extSpendable, isBalance };
}

function encodeRespBody(code, result = {}, { extSpendable = false, isBalance = false } = {}) {
  const w = new WireWriter();
  w.u8(0); // success
  switch (code) {
    case 1: { // createAction
      if (result.txid !== undefined) { w.u8(1); w.raw(fromHex(result.txid, 32)); } else w.u8(0);
      if (result.tx !== undefined) { w.u8(1); w.vbytes(toBytes(result.tx)); } else w.u8(0);
      w.optOutpointList(result.noSendChange);
      if (result.sendWithResults == null) {
        w.minus1();
      } else {
        w.varint(result.sendWithResults.length);
        for (const sw of result.sendWithResults) {
          w.raw(fromHex(sw.txid, 32));
          w.u8(SEND_WITH_TO_BYTE[sw.status] ?? 3);
        }
      }
      if (result.signableTransaction) {
        w.u8(1);
        w.vbytes(toBytes(result.signableTransaction.tx));
        w.vbytes(fromB64(result.signableTransaction.reference));
      } else {
        w.u8(0);
      }
      break;
    }
    case 2: { // signAction
      if (result.txid !== undefined) { w.u8(1); w.raw(fromHex(result.txid, 32)); } else w.u8(0);
      if (result.tx !== undefined) { w.u8(1); w.vbytes(toBytes(result.tx)); } else w.u8(0);
      if (result.sendWithResults == null) {
        w.minus1();
      } else {
        w.varint(result.sendWithResults.length);
        for (const sw of result.sendWithResults) {
          w.raw(fromHex(sw.txid, 32));
          w.u8(SEND_WITH_TO_BYTE[sw.status] ?? 3);
        }
      }
      break;
    }
    case 3:
    case 5:
    case 7:
    case 14:
    case 16:
    case 20:
    case 24:
      break;
    case 4: { // listActions
      w.varint(result.totalActions ?? 0);
      for (const a of result.actions ?? []) {
        w.raw(fromHex(a.txid, 32));
        w.varint(a.satoshis);
        w.u8(ACTION_STATUS_TO_BYTE[a.status] ?? 1);
        w.u8(a.isOutgoing ? 1 : 0);
        w.vstr(a.description);
        w.optStrList(a.labels);
        w.varint(a.version);
        w.varint(a.lockTime);
        if (a.inputs == null) {
          w.minus1();
        } else {
          w.varint(a.inputs.length);
          for (const inp of a.inputs) {
            w.outpoint(inp.sourceOutpoint);
            w.varint(inp.sourceSatoshis);
            w.optVbytes(inp.sourceLockingScript != null ? fromHex(inp.sourceLockingScript) : null);
            w.optVbytes(inp.unlockingScript != null ? fromHex(inp.unlockingScript) : null);
            w.vstr(inp.inputDescription);
            w.varint(inp.sequenceNumber);
          }
        }
        if (a.outputs == null) {
          w.minus1();
        } else {
          w.varint(a.outputs.length);
          for (const out of a.outputs) {
            w.varint(out.outputIndex);
            w.varint(out.satoshis);
            w.optVbytes(out.lockingScript != null ? fromHex(out.lockingScript) : null);
            w.u8(out.spendable ? 1 : 0);
            w.vstr(out.outputDescription);
            w.optVstr(out.basket);
            w.optStrList(out.tags);
            w.optVstr(out.customInstructions);
          }
        }
      }
      break;
    }
    case 6: { // listOutputs
      if (extSpendable) w.minus1();
      w.varint(result.totalOutputs ?? 0);
      if (isBalance) {
        w.minus1();
      } else {
        w.optVbytes(result.BEEF != null ? toBytes(result.BEEF) : null);
        for (const o of result.outputs ?? []) {
          w.outpoint(o.outpoint);
          w.varint(o.satoshis);
          w.optVbytes(o.lockingScript != null ? fromHex(o.lockingScript) : null);
          if (extSpendable) w.u8(o.spendable ? 1 : 0);
          w.optVstr(o.customInstructions);
          w.optStrList(o.tags);
          w.optStrList(o.labels);
        }
      }
      break;
    }
    case 8: // getPublicKey
      w.raw(fromHex(result.publicKey, 33));
      break;
    case 9: // revealCounterpartyKeyLinkage
      w.raw(fromHex(result.prover, 33));
      w.raw(fromHex(result.verifier, 33));
      w.raw(fromHex(result.counterparty, 33));
      w.vstr(result.revelationTime);
      w.vbytes(toBytes(result.encryptedLinkage));
      w.vbytes(toBytes(result.encryptedLinkageProof));
      break;
    case 10: // revealSpecificKeyLinkage
      w.raw(fromHex(result.prover, 33));
      w.raw(fromHex(result.verifier, 33));
      w.raw(fromHex(result.counterparty, 33));
      w.protoId(result.protocolID);
      w.vstr(result.keyID);
      w.vbytes(toBytes(result.encryptedLinkage));
      w.vbytes(toBytes(result.encryptedLinkageProof));
      w.u8(result.proofType ?? 0);
      break;
    case 11: // encrypt
      w.raw(toBytes(result.ciphertext));
      break;
    case 12: // decrypt
      w.raw(toBytes(result.plaintext));
      break;
    case 13: // createHmac
      w.raw(toBytes(result.hmac));
      break;
    case 15: // createSignature
      w.raw(toBytes(result.signature));
      break;
    case 17: // acquireCertificate
      w.certBlob(result, false);
      break;
    case 18: { // listCertificates
      w.varint(result.totalCertificates ?? 0);
      for (const c of result.certificates ?? []) {
        const cw = new WireWriter();
        cw.certBlob(c, false);
        w.vbytes(cw.finish());
      }
      break;
    }
    case 19: // proveCertificate
      w.kvMap(result.keyringForVerifier ?? {}, false);
      break;
    case 21:
    case 22: { // discoverByIdentityKey / discoverByAttributes
      w.varint(result.totalCertificates ?? 0);
      for (const c of result.certificates ?? []) {
        const cw = new WireWriter();
        cw.certBlob(c, false);
        w.vbytes(cw.finish());
        w.vstr(c.certifierInfo.name);
        w.vstr(c.certifierInfo.iconUrl);
        w.vstr(c.certifierInfo.description);
        w.u8(c.certifierInfo.trust);
        w.kvMap(c.publiclyRevealedKeyring ?? {}, false);
        w.kvMap(c.decryptedFields ?? {}, true);
      }
      break;
    }
    case 23: // isAuthenticated
      w.u8(result.authenticated ? 1 : 0);
      break;
    case 25: // getHeight
      w.varint(result.height);
      break;
    case 26: // getHeaderForHeight
      w.raw(fromHex(result.header, 80));
      break;
    case 27: // getNetwork
      w.u8(result.network === 'mainnet' ? 0 : 1);
      break;
    case 28: // getVersion (pinned 0100.md:2553 VarInt-prefixed UTF-8)
      w.vstr(result.version);
      break;
    default:
      throw new RangeError('unknown call code');
  }
  return w.finish();
}

function decodeRespBody(code, frame, { extSpendable = false, isBalance = false } = {}) {
  const rd = new WireReader(frame);
  const errCode = rd.u8();
  if (errCode !== 0) {
    const message = rd.vstr();
    const stack = rd.optVstr();
    return {
      errorCode: errCode,
      error: {
        isError: true, status: 'error', code: errCode,
        message, description: message, ...(stack !== undefined ? { stack } : {}),
      },
    };
  }
  let result;
  switch (code) {
    case 1: {
      result = {};
      if (rd.u8() === 1) result.txid = toHex(rd.exact(32));
      if (rd.u8() === 1) result.tx = Array.from(rd.vbytes());
      const nsc = rd.optOutpointList(); if (nsc !== undefined) result.noSendChange = nsc;
      const nsw = rd.varintBig();
      if (nsw !== MINUS1_BI) {
        const sw = [];
        for (let i = 0n; i < nsw; i += 1n) {
          sw.push({ txid: toHex(rd.exact(32)), status: BYTE_TO_SEND_WITH[rd.u8()] });
        }
        result.sendWithResults = sw;
      }
      if (rd.u8() === 1) {
        result.signableTransaction = {
          tx: Array.from(rd.vbytes()),
          reference: toB64(rd.vbytes()),
        };
      }
      break;
    }
    case 2: {
      result = {};
      if (rd.u8() === 1) result.txid = toHex(rd.exact(32));
      if (rd.u8() === 1) result.tx = Array.from(rd.vbytes());
      const nsw = rd.varintBig();
      if (nsw !== MINUS1_BI) {
        const sw = [];
        for (let i = 0n; i < nsw; i += 1n) {
          sw.push({ txid: toHex(rd.exact(32)), status: BYTE_TO_SEND_WITH[rd.u8()] });
        }
        result.sendWithResults = sw;
      }
      break;
    }
    case 3: result = { aborted: true }; break;
    case 5: result = { accepted: true }; break;
    case 7: result = { relinquished: true }; break;
    case 14: result = { valid: true }; break;
    case 16: result = { valid: true }; break;
    case 20: result = { relinquished: true }; break;
    case 24: result = { authenticated: true }; break;
    case 4: {
      const totalActions = rd.varintNum();
      const actions = [];
      while (rd.remaining() > 0) {
        const a = {
          txid: toHex(rd.exact(32)),
          satoshis: rd.varintSigned(),
          status: BYTE_TO_ACTION_STATUS[rd.u8()],
          isOutgoing: rd.u8() === 1,
          description: rd.vstr(),
        };
        const lbls = rd.optStrList(); if (lbls !== undefined) a.labels = lbls;
        a.version = rd.varintNum();
        a.lockTime = rd.varintNum();
        const nin = rd.varintBig();
        if (nin !== MINUS1_BI) {
          a.inputs = [];
          for (let i = 0n; i < nin; i += 1n) {
            const inp = { sourceOutpoint: rd.outpoint(), sourceSatoshis: rd.varintNum() };
            const sls = rd.optVbytes(); if (sls !== undefined) inp.sourceLockingScript = toHex(sls);
            const uls = rd.optVbytes(); if (uls !== undefined) inp.unlockingScript = toHex(uls);
            inp.inputDescription = rd.vstr();
            inp.sequenceNumber = rd.varintNum();
            a.inputs.push(inp);
          }
        }
        const nout = rd.varintBig();
        if (nout !== MINUS1_BI) {
          a.outputs = [];
          for (let i = 0n; i < nout; i += 1n) {
            const o = { outputIndex: rd.varintNum(), satoshis: rd.varintNum() };
            const ls = rd.optVbytes(); if (ls !== undefined) o.lockingScript = toHex(ls);
            o.spendable = rd.u8() === 1;
            o.outputDescription = rd.vstr();
            const bk = rd.optVstr(); if (bk !== undefined) o.basket = bk;
            const tg = rd.optStrList(); if (tg !== undefined) o.tags = tg;
            const ci = rd.optVstr(); if (ci !== undefined) o.customInstructions = ci;
            a.outputs.push(o);
          }
        }
        actions.push(a);
      }
      result = { totalActions, actions };
      break;
    }
    case 6: {
      if (extSpendable) rd.varintBig(); // -1 ack
      const totalOutputs = rd.varintNum();
      const beef = rd.optVbytes();
      const outputs = [];
      if (!isBalance) {
        while (rd.remaining() > 0) {
          const o = { outpoint: rd.outpoint(), satoshis: rd.varintNum() };
          const ls = rd.optVbytes(); if (ls !== undefined) o.lockingScript = toHex(ls);
          o.spendable = extSpendable ? (rd.u8() === 1) : true;
          const ci = rd.optVstr(); if (ci !== undefined) o.customInstructions = ci;
          const tg = rd.optStrList(); if (tg !== undefined) o.tags = tg;
          const lb = rd.optStrList(); if (lb !== undefined) o.labels = lb;
          outputs.push(o);
        }
      }
      result = { totalOutputs, ...(beef !== undefined ? { BEEF: Array.from(beef) } : {}), outputs };
      break;
    }
    case 8: result = { publicKey: toHex(rd.exact(33)) }; break;
    case 9:
      result = {
        prover: toHex(rd.exact(33)),
        verifier: toHex(rd.exact(33)),
        counterparty: toHex(rd.exact(33)),
        revelationTime: rd.vstr(),
        encryptedLinkage: Array.from(rd.vbytes()),
        encryptedLinkageProof: Array.from(rd.vbytes()),
      };
      break;
    case 10:
      result = {
        prover: toHex(rd.exact(33)),
        verifier: toHex(rd.exact(33)),
        counterparty: toHex(rd.exact(33)),
        protocolID: rd.protoId(),
        keyID: rd.vstr(),
        encryptedLinkage: Array.from(rd.vbytes()),
        encryptedLinkageProof: Array.from(rd.vbytes()),
        proofType: rd.u8(),
      };
      break;
    case 11: result = { ciphertext: Array.from(rd.rest()) }; break;
    case 12: result = { plaintext: Array.from(rd.rest()) }; break;
    case 13: result = { hmac: Array.from(rd.exact(32)) }; break;
    case 15: result = { signature: Array.from(rd.rest()) }; break;
    case 17: result = rd.certBlob(false); break;
    case 18: {
      const totalCertificates = rd.varintNum();
      const certificates = [];
      while (rd.remaining() > 0) certificates.push(new WireReader(rd.vbytes()).certBlob(false));
      result = { totalCertificates, certificates };
      break;
    }
    case 19: result = { keyringForVerifier: rd.kvMap(false) }; break;
    case 21:
    case 22: {
      const totalCertificates = rd.varintNum();
      const certificates = [];
      while (rd.remaining() > 0) {
        const cert = new WireReader(rd.vbytes()).certBlob(false);
        const certifierInfo = {
          name: rd.vstr(), iconUrl: rd.vstr(), description: rd.vstr(), trust: rd.u8(),
        };
        const publiclyRevealedKeyring = rd.kvMap(false);
        const decryptedFields = rd.kvMap(true);
        certificates.push({ ...cert, certifierInfo, publiclyRevealedKeyring, decryptedFields });
      }
      result = { totalCertificates, certificates };
      break;
    }
    case 23: result = { authenticated: rd.u8() === 1 }; break;
    case 25: result = { height: rd.varintNum() }; break;
    case 26: result = { header: toHex(rd.exact(80)) }; break;
    case 27: result = { network: rd.u8() === 0 ? 'mainnet' : 'testnet' }; break;
    case 28: result = { version: rd.vstr() }; break;
    default: throw new RangeError('unknown call code');
  }
  return { errorCode: 0, result };
}

export function brc100WireApi({ walletWire100Request, walletWire100Response }) {
  function encodeRequest(methodOrCode, args = {}, originator = '') {
    const code = typeof methodOrCode === 'number' ? methodOrCode : METHOD_TO_CODE[methodOrCode];
    if (!Number.isInteger(code) || code < 1 || code > 28) return { status: 'bad-argument' };
    try {
      const origBytes = enc.encode(originator);
      if (origBytes.length > 250) return { status: 'invalid-format' };
      const body = encodeReqBody(code, args);
      const frame = new Uint8Array(2 + origBytes.length + body.length);
      frame[0] = code;
      frame[1] = origBytes.length;
      frame.set(origBytes, 2);
      frame.set(body, 2 + origBytes.length);
      const checked = walletWire100Request(frame);
      if (checked.status !== 'ok') return checked;
      return { status: 'ok', callCode: checked.callCode, originator: checked.originator, frame: checked.canonical };
    } catch {
      return { status: 'bad-argument' };
    }
  }

  function decodeRequest(frame) {
    const checked = walletWire100Request(frame);
    if (checked.status !== 'ok') return checked;
    try {
      const origLen = checked.canonical[1];
      const body = checked.canonical.slice(2 + origLen);
      const { args, extSpendable, isBalance } = decodeReqBody(checked.callCode, body);
      return {
        status: 'ok',
        callCode: checked.callCode,
        method: BRC100_METHODS[checked.callCode],
        originator: checked.originator,
        args,
        extSpendable,
        isBalance,
      };
    } catch {
      return { status: 'invalid-format' };
    }
  }

  function encodeErrorResponse(callCode, code, message, stack = undefined) {
    const c = Number.isInteger(code) && code >= 1 && code <= 255 ? code : 1;
    const w = new WireWriter();
    w.u8(c);
    w.vstr(message || 'Wallet operation failed.');
    w.optVstr(stack);
    const frame = w.finish();
    const checked = walletWire100Response({ callCode, frame, extSpendable: false, isBalance: false });
    if (checked.status !== 'ok') return checked;
    return { status: 'ok', errorCode: checked.errorCode, frame: checked.canonical };
  }

  function encodeResponse(methodOrCode, result, opts = {}) {
    const callCode = typeof methodOrCode === 'number' ? methodOrCode : METHOD_TO_CODE[methodOrCode];
    if (!Number.isInteger(callCode) || callCode < 1 || callCode > 28) return { status: 'bad-argument' };
    if (opts.error) {
      return encodeErrorResponse(callCode, opts.error.code ?? 1, opts.error.description ?? opts.error.message, opts.error.stack);
    }
    try {
      const frame = encodeRespBody(callCode, result, opts);
      const checked = walletWire100Response({
        callCode, frame, extSpendable: Boolean(opts.extSpendable), isBalance: Boolean(opts.isBalance),
      });
      if (checked.status !== 'ok') return checked;
      return { status: 'ok', errorCode: checked.errorCode, frame: checked.canonical };
    } catch {
      return { status: 'bad-argument' };
    }
  }

  function decodeResponse(methodOrCode, frame, opts = {}) {
    const callCode = typeof methodOrCode === 'number' ? methodOrCode : METHOD_TO_CODE[methodOrCode];
    if (!Number.isInteger(callCode) || callCode < 1 || callCode > 28) return { status: 'bad-argument' };
    const checked = walletWire100Response({
      callCode, frame, extSpendable: Boolean(opts.extSpendable), isBalance: Boolean(opts.isBalance),
    });
    if (checked.status !== 'ok') return checked;
    try {
      const decoded = decodeRespBody(callCode, checked.canonical, opts);
      return { status: 'ok', ...decoded };
    } catch {
      return { status: 'invalid-format' };
    }
  }

  async function dispatchWireFrame(frame, walletImpl) {
    const req = decodeRequest(frame);
    if (req.status !== 'ok') {
      const code = frame instanceof Uint8Array && frame.length > 0 && frame[0] >= 1 && frame[0] <= 28 ? frame[0] : 28;
      return encodeErrorResponse(code, 6, `Invalid BRC-100 wire request (${req.status}).`).frame;
    }
    const fn = walletImpl?.[req.method];
    if (typeof fn !== 'function') {
      return encodeErrorResponse(req.callCode, 2, `BRC-100 method ${req.method} is not supported.`).frame;
    }
    try {
      const res = await fn.call(walletImpl, req.args, req.originator || undefined);
      const encRes = encodeResponse(req.callCode, res, {
        extSpendable: req.extSpendable, isBalance: req.isBalance,
      });
      if (encRes.status !== 'ok') {
        return encodeErrorResponse(req.callCode, 1, `Wallet response failed BRC-100 wire validation (${encRes.status}).`).frame;
      }
      return encRes.frame;
    } catch (err) {
      const errCode = Number.isInteger(err?.code) && err.code >= 1 && err.code <= 255 ? err.code : 1;
      const msg = err?.description || err?.message || 'Wallet operation failed.';
      return encodeErrorResponse(req.callCode, errCode, msg).frame;
    }
  }

  function createWireClient(transmit, defaultOriginator = '') {
    const client = {};
    for (let code = 1; code <= 28; code += 1) {
      const method = BRC100_METHODS[code];
      client[method] = async (args = {}, originator = defaultOriginator) => {
        const encReq = encodeRequest(code, args, originator ?? '');
        if (encReq.status !== 'ok') {
          throw Object.assign(new Error(`Invalid ${method} wire request (${encReq.status})`), {
            isError: true, status: 'error', code: 6,
          });
        }
        const replyFrame = await transmit(encReq.frame);
        const extSpendable = code === 6 && args?.encodingExtension === 1;
        const isBalance = code === 6 && typeof args?.basket === 'string' && args.basket.startsWith('balance ');
        const decRes = decodeResponse(code, replyFrame, { extSpendable, isBalance });
        if (decRes.status !== 'ok') {
          throw Object.assign(new Error(`Invalid ${method} wire response (${decRes.status})`), {
            isError: true, status: 'error', code: 1,
          });
        }
        if (decRes.errorCode !== 0) {
          throw Object.assign(new Error(decRes.error.message), decRes.error);
        }
        return decRes.result;
      };
    }
    return client;
  }

  return {
    METHODS: BRC100_METHODS,
    encodeRequest,
    decodeRequest,
    encodeResponse,
    decodeResponse,
    encodeErrorResponse,
    dispatchWireFrame,
    createWireClient,
  };
}
