const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const limit = 64512;
const OP_BRC103 = 73;
const bad = () => ({ status: 'bad-argument' });

const isBytes = (b, size) => b instanceof Uint8Array
  && !(typeof SharedArrayBuffer === 'function' && b.buffer instanceof SharedArrayBuffer)
  && b.length <= limit && (size === undefined || b.length === size);

function join(parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  if (len > limit) throw new RangeError('brc103 frame too large');
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function compactSize(n) {
  if (!Number.isInteger(n) || n < 0) throw new TypeError('invalid compactSize');
  if (n < 253) return Uint8Array.of(n);
  if (n <= 65535) return Uint8Array.of(253, n & 255, n >>> 8);
  throw new RangeError('compactSize overflow');
}

function u32le(v) {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new TypeError('invalid u32');
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v, true);
  return b;
}

function u64le(v) {
  const bi = typeof v === 'bigint' ? v : BigInt(v);
  if (bi < 0n || bi > 0xffffffffffffffffn) throw new RangeError('invalid u64');
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, bi, true);
  return b;
}

function toUtf8(s) {
  if (typeof s === 'string') return enc.encode(s);
  if (isBytes(s)) return s;
  throw new TypeError('expected string or Uint8Array');
}

function framed(b) {
  if (!isBytes(b)) throw new TypeError('expected bytes');
  return join([compactSize(b.length), b]);
}

function encodeTime(time) {
  if (!time || typeof time !== 'object') throw new TypeError('invalid time policy');
  return join([u64le(time.now), u64le(time.sessionTtl ?? 600), u64le(time.maxClockSkew ?? 30)]);
}

function encodeRevView(view) {
  if (!view) return new Uint8Array(0);
  const obs = view.observations ?? [];
  const allow = view.allowDisabledTypes ?? [];
  const parts = [compactSize(obs.length)];
  for (const o of obs) {
    if (!isBytes(o.txid, 32)) throw new TypeError('invalid observation txid');
    const tag = ['unknown', 'unspent', 'spent'].indexOf(o.status);
    if (tag < 0) throw new TypeError('invalid observation status');
    parts.push(o.txid, u32le(o.vout), Uint8Array.of(tag));
  }
  parts.push(compactSize(allow.length));
  for (const tid of allow) {
    if (!isBytes(tid, 32)) throw new TypeError('invalid disabled type id');
    parts.push(tid);
  }
  return join(parts);
}

function encodePolicy(policy) {
  if (!policy) return new Uint8Array(0);
  const certifiers = policy.certifiers ?? [];
  const types = policy.types ?? [];
  const parts = [compactSize(certifiers.length)];
  for (const c of certifiers) {
    if (!isBytes(c, 33)) throw new TypeError('invalid certifier pubkey');
    parts.push(c);
  }
  parts.push(compactSize(types.length));
  for (const t of types) {
    if (!isBytes(t.typeId, 32)) throw new TypeError('invalid cert typeId');
    const fields = t.fields ?? [];
    parts.push(t.typeId, compactSize(fields.length));
    for (const f of fields) parts.push(framed(toUtf8(f)));
  }
  const rev = encodeRevView(policy.revocation ?? { observations: [], allowDisabledTypes: [] });
  parts.push(rev);
  return join(parts);
}

function encodeCerts(certs) {
  if (!certs || certs.length === 0) return new Uint8Array(0);
  const parts = [compactSize(certs.length)];
  for (const c of certs) parts.push(framed(c));
  return join(parts);
}

class Reader {
  constructor(data) { this.data = data; this.pos = 0; }
  read(n) {
    const end = this.pos + n;
    if (end > this.data.length) throw new RangeError('truncated brc103 reply');
    const out = this.data.slice(this.pos, end);
    this.pos = end;
    return out;
  }
  count() {
    const [tag] = this.read(1);
    if (tag < 253) return tag;
    if (tag !== 253) throw new RangeError('unsupported compactSize');
    const [a, b] = this.read(2);
    return a | (b << 8);
  }
  blob() { return this.read(this.count()); }
  rest() { return this.read(this.data.length - this.pos); }
}

function decodePolicy(bytes) {
  const r = new Reader(bytes);
  const cCount = r.count();
  const certifiers = [];
  for (let i = 0; i < cCount; i++) certifiers.push(r.read(33));
  const tCount = r.count();
  const types = [];
  for (let i = 0; i < tCount; i++) {
    const typeId = r.read(32);
    const fCount = r.count();
    const fields = [];
    for (let j = 0; j < fCount; j++) fields.push(dec.decode(r.blob()));
    types.push({ typeId, fields });
  }
  return { certifiers, types };
}

function decodeVerifiedCerts(r) {
  const count = r.count();
  const out = [];
  for (let i = 0; i < count; i++) {
    const certificateBinary = r.blob();
    const fCount = r.count();
    const revealedFields = {};
    for (let j = 0; j < fCount; j++) {
      const name = dec.decode(r.blob());
      const value = dec.decode(r.blob());
      revealedFields[name] = value;
    }
    out.push({ certificateBinary, revealedFields });
  }
  return out;
}

export function brc103Api(callWallet) {
  function run(sub, fields, decode) {
    if (!fields.every(f => isBytes(f))) return bad();
    const r = callWallet(OP_BRC103, [Uint8Array.of(sub), ...fields]);
    if (!r.ok) return r.res;
    return { status: 'ok', ...decode(r.payload) };
  }

  const guard = fn => arg => {
    try { return fn(arg); } catch { return bad(); }
  };

  const initiateHandshake = guard(({ state = new Uint8Array(0), time, localPriv, sessionNonce, expectedPeer = null, certPolicy = null }) => {
    if (!isBytes(localPriv, 32) || !isBytes(sessionNonce, 32)) return bad();
    const exp = expectedPeer == null ? new Uint8Array(0) : expectedPeer;
    return run(0, [state, encodeTime(time), localPriv, sessionNonce, exp, encodePolicy(certPolicy)], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const version = dec.decode(r.blob());
      const identityKey = r.read(33);
      const initialNonce = r.read(32);
      const requestedCertificates = decodePolicy(r.blob());
      return { nextState, message: { version, messageType: 'initialRequest', identityKey, initialNonce, requestedCertificates } };
    });
  });

  const receiveInitialRequest = guard(({ state = new Uint8Array(0), time, localPriv, serverNonce, request, serverPolicy = null, certsToSend = [] }) => {
    if (!isBytes(localPriv, 32) || !isBytes(serverNonce, 32) || !request) return bad();
    return run(1, [
      state, encodeTime(time), localPriv, serverNonce,
      toUtf8(request.version), request.identityKey, request.initialNonce,
      encodePolicy(serverPolicy), encodeCerts(certsToSend),
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const version = dec.decode(r.blob());
      const identityKey = r.read(33);
      const initialNonce = r.read(32);
      const yourNonce = r.read(32);
      const signature = r.blob();
      const requestedCertificates = decodePolicy(r.blob());
      return {
        nextState,
        message: { version, messageType: 'initialResponse', identityKey, initialNonce, yourNonce, certificates: certsToSend, requestedCertificates, signature },
      };
    });
  });

  const receiveInitialResponse = guard(({ state = new Uint8Array(0), time, localPriv, response }) => {
    if (!isBytes(localPriv, 32) || !response) return bad();
    return run(2, [
      state, encodeTime(time), localPriv,
      toUtf8(response.version), response.identityKey, response.initialNonce, response.yourNonce,
      encodeCerts(response.certificates ?? []), response.signature,
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const peerIdentityKey = r.read(33);
      const verifiedCertificates = decodeVerifiedCerts(r);
      return { nextState, peerIdentityKey, verifiedCertificates };
    });
  });

  const sendCertificateRequest = guard(({ state, time, localPriv, sessionNonce, messageNonce, certPolicy }) => {
    if (!isBytes(localPriv, 32) || !isBytes(sessionNonce, 32) || !isBytes(messageNonce, 32)) return bad();
    return run(3, [state, encodeTime(time), localPriv, sessionNonce, messageNonce, encodePolicy(certPolicy)], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const version = dec.decode(r.blob());
      const identityKey = r.read(33);
      const nonce = r.read(32);
      const initialNonce = r.read(32);
      const yourNonce = r.read(32);
      const signature = r.blob();
      const requestedCertificates = decodePolicy(r.blob());
      return {
        nextState,
        message: { version, messageType: 'certificateRequest', identityKey, nonce, initialNonce, yourNonce, requestedCertificates, signature },
      };
    });
  });

  const receiveCertificateRequest = guard(({ state, time, localPriv, message }) => {
    if (!isBytes(localPriv, 32) || !message) return bad();
    return run(4, [
      state, encodeTime(time), localPriv,
      toUtf8(message.version), message.identityKey, message.nonce, message.yourNonce,
      encodePolicy(message.requestedCertificates), message.signature,
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const peerIdentityKey = r.read(33);
      const requestedCertificates = decodePolicy(r.blob());
      return { nextState, peerIdentityKey, requestedCertificates };
    });
  });

  const sendCertificateResponse = guard(({ state, time, localPriv, sessionNonce, messageNonce, certificates = [] }) => {
    if (!isBytes(localPriv, 32) || !isBytes(sessionNonce, 32) || !isBytes(messageNonce, 32)) return bad();
    return run(5, [state, encodeTime(time), localPriv, sessionNonce, messageNonce, encodeCerts(certificates)], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const version = dec.decode(r.blob());
      const identityKey = r.read(33);
      const nonce = r.read(32);
      const initialNonce = r.read(32);
      const yourNonce = r.read(32);
      const signature = r.blob();
      return {
        nextState,
        message: { version, messageType: 'certificateResponse', identityKey, nonce, initialNonce, yourNonce, certificates, signature },
      };
    });
  });

  const receiveCertificateResponse = guard(({ state, time, localPriv, message }) => {
    if (!isBytes(localPriv, 32) || !message) return bad();
    return run(6, [
      state, encodeTime(time), localPriv,
      toUtf8(message.version), message.identityKey, message.nonce, message.yourNonce,
      encodeCerts(message.certificates ?? []), message.signature,
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const peerIdentityKey = r.read(33);
      const verifiedCertificates = decodeVerifiedCerts(r);
      return { nextState, peerIdentityKey, verifiedCertificates };
    });
  });

  const sendGeneral = guard(({ state, time, localPriv, sessionNonce, messageNonce, payload }) => {
    if (!isBytes(localPriv, 32) || !isBytes(sessionNonce, 32) || !isBytes(messageNonce, 32)) return bad();
    const rawPayload = toUtf8(payload);
    return run(7, [state, encodeTime(time), localPriv, sessionNonce, messageNonce, rawPayload], reply => {
      const r = new Reader(reply);
      const nextState = r.blob();
      const version = dec.decode(r.blob());
      const identityKey = r.read(33);
      const nonce = r.read(32);
      const yourNonce = r.read(32);
      const signature = r.blob();
      return {
        nextState,
        message: { version, messageType: 'general', identityKey, nonce, yourNonce, payload: rawPayload, signature },
      };
    });
  });

  const receiveGeneral = guard(({ state, time, localPriv, message }) => {
    if (!isBytes(localPriv, 32) || !message) return bad();
    return run(8, [
      state, encodeTime(time), localPriv,
      toUtf8(message.version), message.identityKey, message.nonce, message.yourNonce,
      toUtf8(message.payload), message.signature,
    ], reply => {
      const r = new Reader(reply);
      const nextState = r.blob();
      const peerIdentityKey = r.read(33);
      const payload = r.rest();
      return { nextState, peerIdentityKey, payload };
    });
  });

  const setRevocationView = guard(({ state, sessionNonce, revocation }) => {
    if (!isBytes(sessionNonce, 32)) return bad();
    return run(9, [state, sessionNonce, encodeRevView(revocation)], reply => {
      const r = new Reader(reply);
      return { nextState: r.blob() };
    });
  });

  return Object.freeze({
    encodeTime,
    encodeRevView,
    encodePolicy,
    encodeCerts,
    initiateHandshake,
    receiveInitialRequest,
    receiveInitialResponse,
    sendCertificateRequest,
    receiveCertificateRequest,
    sendCertificateResponse,
    receiveCertificateResponse,
    sendGeneral,
    receiveGeneral,
    setRevocationView,
  });
}
