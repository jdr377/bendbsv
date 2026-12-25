const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const limit = 64512;
const OP_BRC104 = 74;
const bad = () => ({ status: 'bad-argument' });

const isBytes = (b, size) => b instanceof Uint8Array
  && !(typeof SharedArrayBuffer === 'function' && b.buffer instanceof SharedArrayBuffer)
  && b.length <= limit && (size === undefined || b.length === size);

function join(parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  if (len > limit) throw new RangeError('brc104 frame too large');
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

function normalizeHeaderEntries(headers) {
  if (headers == null) return [];
  if (Array.isArray(headers)) {
    const out = [];
    for (const entry of headers) {
      if (Array.isArray(entry) && entry.length === 2) {
        out.push([entry[0], entry[1]]);
      } else if (entry && typeof entry === 'object' && 'name' in entry && 'value' in entry) {
        out.push([entry.name, entry.value]);
      } else {
        throw new TypeError('invalid header entry');
      }
    }
    return out;
  }
  if (typeof headers === 'object') {
    const out = [];
    for (const [k, v] of Object.entries(headers)) {
      if (Array.isArray(v)) {
        for (const item of v) out.push([k, item]);
      } else if (v !== undefined) {
        out.push([k, String(v)]);
      }
    }
    return out;
  }
  throw new TypeError('invalid headers');
}

function hasDuplicateAuthHeader(entries) {
  const seen = new Set();
  for (const [name] of entries) {
    const lower = (typeof name === 'string' ? name : dec.decode(name)).toLowerCase();
    if (lower.startsWith('x-bsv-auth-')) {
      if (seen.has(lower)) return lower;
      seen.add(lower);
    }
  }
  return null;
}

function encodeHeaders(entries) {
  if (entries.length === 0) return new Uint8Array(0);
  const parts = [compactSize(entries.length)];
  for (const [name, value] of entries) {
    parts.push(framed(toUtf8(name)), framed(toUtf8(value)));
  }
  return join(parts);
}

class Reader {
  constructor(data) { this.data = data; this.pos = 0; }
  read(n) {
    const end = this.pos + n;
    if (end > this.data.length) throw new RangeError('truncated brc104 reply');
    const out = this.data.slice(this.pos, end);
    this.pos = end;
    return out;
  }
  u32() {
    const b = this.read(4);
    return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
  }
  count() {
    const [tag] = this.read(1);
    if (tag < 253) return tag;
    if (tag !== 253) throw new RangeError('unsupported compactSize');
    const [a, b] = this.read(2);
    return a | (b << 8);
  }
  blob() { return this.read(this.count()); }
}

function decodeHeaders(bytes) {
  const r = new Reader(bytes);
  const n = r.count();
  const out = [];
  for (let i = 0; i < n; i++) {
    out.push([dec.decode(r.blob()), dec.decode(r.blob())]);
  }
  return out;
}

function encodeOptBytes(val) {
  if (val == null) return [Uint8Array.of(0), new Uint8Array(0)];
  return [Uint8Array.of(1), toUtf8(val)];
}

export function parseRawHttpHeaders(rawHeaders) {
  if (!Array.isArray(rawHeaders) || rawHeaders.length % 2 !== 0) {
    return { status: 'invalid-format' };
  }
  const pairs = [];
  const authSeen = new Set();
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    const value = rawHeaders[i + 1];
    if (typeof name !== 'string' || typeof value !== 'string') {
      return { status: 'invalid-format' };
    }
    const lower = name.toLowerCase();
    if (lower.startsWith('x-bsv-auth-')) {
      if (authSeen.has(lower)) return { status: 'invalid-format', duplicateHeader: lower };
      authSeen.add(lower);
    }
    pairs.push([name, value]);
  }
  return { status: 'ok', headers: pairs };
}

export function brc104Api(callWallet) {
  function run(sub, fields, decode) {
    if (!fields.every(f => isBytes(f))) return bad();
    const r = callWallet(OP_BRC104, [Uint8Array.of(sub), ...fields]);
    if (!r.ok) return r.res;
    return { status: 'ok', ...decode(r.payload) };
  }

  const guard = fn => arg => {
    try { return fn(arg); } catch { return bad(); }
  };

  const signHttpRequest = guard(({
    state, time, localPriv, sessionNonce, messageNonce, requestId,
    method, path = '', query = null, headers = [], body = null,
  }) => {
    if (!isBytes(localPriv, 32) || !isBytes(sessionNonce, 32) || !isBytes(messageNonce, 32) || !isBytes(requestId, 32)) {
      return bad();
    }
    const entries = normalizeHeaderEntries(headers);
    if (hasDuplicateAuthHeader(entries)) return { status: 'invalid-format' };
    const [qf, qb] = encodeOptBytes(query);
    const [bf, bb] = encodeOptBytes(body);
    return run(0, [
      state, encodeTime(time), localPriv, sessionNonce, messageNonce, requestId,
      toUtf8(method), toUtf8(path), qf, qb, encodeHeaders(entries), bf, bb,
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const version = dec.decode(r.blob());
      const identityKey = r.read(33);
      const nonce = r.read(32);
      const yourNonce = r.read(32);
      const signature = r.blob();
      const preimage = r.blob();
      const signedHeaders = decodeHeaders(r.blob());
      return {
        nextState,
        auth: { version, identityKey, nonce, yourNonce, requestId, signature },
        preimage,
        signedHeaders,
      };
    });
  });

  const verifyHttpRequest = guard(({
    state, time, localPriv, auth, requestId,
    method, path = '', query = null, headers = [], body = null,
  }) => {
    if (!isBytes(localPriv, 32) || !isBytes(requestId, 32) || !auth) return bad();
    const entries = normalizeHeaderEntries(headers);
    if (hasDuplicateAuthHeader(entries)) return { status: 'invalid-format' };
    const [qf, qb] = encodeOptBytes(query);
    const [bf, bb] = encodeOptBytes(body);
    return run(1, [
      state, encodeTime(time), localPriv,
      toUtf8(auth.version), auth.identityKey, auth.nonce, auth.yourNonce, auth.signature,
      requestId, toUtf8(method), toUtf8(path), qf, qb, encodeHeaders(entries), bf, bb,
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const peerIdentityKey = r.read(33);
      const signedPath = dec.decode(r.blob());
      const signedHeaders = decodeHeaders(r.blob());
      return { nextState, peerIdentityKey, signedPath, signedHeaders };
    });
  });

  const signHttpResponse = guard(({
    state, time, localPriv, sessionNonce, messageNonce, requestId,
    statusCode, headers = [], body = null,
  }) => {
    if (!isBytes(localPriv, 32) || !isBytes(sessionNonce, 32) || !isBytes(messageNonce, 32) || !isBytes(requestId, 32)) {
      return bad();
    }
    const entries = normalizeHeaderEntries(headers);
    if (hasDuplicateAuthHeader(entries)) return { status: 'invalid-format' };
    const [bf, bb] = encodeOptBytes(body);
    return run(2, [
      state, encodeTime(time), localPriv, sessionNonce, messageNonce, requestId,
      u32le(statusCode), encodeHeaders(entries), bf, bb,
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const version = dec.decode(r.blob());
      const identityKey = r.read(33);
      const nonce = r.read(32);
      const yourNonce = r.read(32);
      const signature = r.blob();
      const preimage = r.blob();
      const signedHeaders = decodeHeaders(r.blob());
      return {
        nextState,
        auth: { version, identityKey, nonce, yourNonce, requestId, signature },
        preimage,
        signedHeaders,
      };
    });
  });

  const verifyHttpResponse = guard(({
    state, time, localPriv, auth, expectedRequestId, requestId,
    statusCode, headers = [], body = null,
  }) => {
    if (!isBytes(localPriv, 32) || !isBytes(expectedRequestId, 32) || !isBytes(requestId, 32) || !auth) {
      return bad();
    }
    const entries = normalizeHeaderEntries(headers);
    if (hasDuplicateAuthHeader(entries)) return { status: 'invalid-format' };
    const [bf, bb] = encodeOptBytes(body);
    return run(3, [
      state, encodeTime(time), localPriv,
      toUtf8(auth.version), auth.identityKey, auth.nonce, auth.yourNonce, auth.signature,
      expectedRequestId, requestId, u32le(statusCode), encodeHeaders(entries), bf, bb,
    ], payload => {
      const r = new Reader(payload);
      const nextState = r.blob();
      const peerIdentityKey = r.read(33);
      const verifiedStatus = r.u32();
      const signedHeaders = decodeHeaders(r.blob());
      return { nextState, peerIdentityKey, statusCode: verifiedStatus, signedHeaders };
    });
  });

  return {
    parseRawHttpHeaders,
    signHttpRequest,
    verifyHttpRequest,
    signHttpResponse,
    verifyHttpResponse,
  };
}
