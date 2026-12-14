const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const limit = 64512;
const selector = n => Uint8Array.of(n);
const bytes = (b, size) => b instanceof Uint8Array
  && !(typeof SharedArrayBuffer === 'function' && b.buffer instanceof SharedArrayBuffer)
  && b.length <= limit && (size === undefined || b.length === size);
const u32ok = n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
const bad = () => ({ status: 'bad-argument' });

function join(parts) {
  const length = parts.reduce((n, p) => n + p.length, 0);
  if (length > limit) throw new RangeError('certificate bridge frame is too large');
  let off = 0;
  const result = new Uint8Array(length);
  for (const part of parts) {
    result.set(part, off);
    off += part.length;
  }
  return result;
}

function u32(value) {
  if (!u32ok(value)) throw new TypeError('invalid certificate output index');
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, value, true);
  return b;
}

function compactSize(n) {
  if (n < 253) return Uint8Array.of(n);
  if (n <= 65535) return Uint8Array.of(253, n & 255, n >>> 8);
  throw new RangeError('certificate bridge field is too large');
}

function text(value) {
  if (typeof value !== 'string' || dec.decode(enc.encode(value)) !== value) throw new TypeError('invalid certificate text');
  return enc.encode(value);
}

function table(rows) {
  if (!Array.isArray(rows) || rows.length > 256) throw new TypeError('invalid certificate field count');
  const parts = [compactSize(rows.length)];
  const names = new Set();
  for (const [name, value] of rows) {
    const key = text(name);
    if (!key.length || key.length > 50 || names.has(name) || !bytes(value)) throw new TypeError('invalid certificate field');
    names.add(name);
    parts.push(compactSize(key.length), key, compactSize(value.length), value);
  }
  return join(parts);
}

class Reader {
  constructor(data) { this.data = data; this.pos = 0; }
  read(n) {
    const end = this.pos + n;
    if (end > this.data.length) throw new RangeError('truncated certificate bridge reply');
    const field = this.data.slice(this.pos, end);
    this.pos = end;
    return field;
  }
  count() {
    const [tag] = this.read(1);
    if (tag < 253) return tag;
    if (tag !== 253) throw new RangeError('invalid certificate bridge length');
    const [a, b] = this.read(2);
    return a | (b << 8);
  }
  blob() { return this.read(this.count()); }
  table(convert) {
    const n = this.count();
    const rows = [];
    for (let i = 0; i < n; i++) rows.push([dec.decode(this.blob()), convert(this.blob())]);
    return Object.fromEntries(rows);
  }
  rest() { return this.read(this.data.length - this.pos); }
}

const b64 = value => btoa(Array.from(value, n => String.fromCharCode(n)).join(''));
const fromB64 = value => {
  if (typeof value !== 'string' || value.length > limit) throw new TypeError('invalid certificate base64');
  const out = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  if (b64(out) !== value) throw new TypeError('noncanonical certificate base64');
  return out;
};
const hex = value => [...value].map(b => b.toString(16).padStart(2, '0')).join('');
const fromHex = value => {
  if (typeof value !== 'string' || value.length > 2 * limit || !/^(?:[a-f0-9]{2})+$/i.test(value)) throw new TypeError('invalid certificate hex');
  return Uint8Array.from(value.match(/../g), pair => Number.parseInt(pair, 16));
};

function trust(input) {
  if (!bytes(input?.issuer, 33)) throw new TypeError('certificate policy requires an issuer');
  const observation = input.observation;
  let point = new Uint8Array();
  if (observation != null) {
    const tag = ['unknown', 'unspent', 'spent'].indexOf(observation.status);
    if (tag < 0 || !bytes(observation.txid, 32)) throw new TypeError('invalid revocation observation');
    point = join([selector(tag), u32(observation.vout), observation.txid]);
  }
  const allowance = input.allowDisabledType ?? new Uint8Array();
  if (!bytes(allowance, 0) && !bytes(allowance, 32)) throw new TypeError('invalid disabled-type policy');
  return [input.issuer, point, allowance];
}

export function certificateApi(callWallet) {
  function run(op, fields, decode) {
    if (!fields.every(field => bytes(field))) return bad();
    const result = callWallet(56, [selector(op), ...fields]);
    if (!result.ok) return result.res;
    return { status: 'ok', ...decode(result.payload) };
  }

  function inspect(binary) {
    return run(0, [binary], payload => {
      const r = new Reader(payload);
      const type = b64(r.read(32));
      const serialNumber = b64(r.read(32));
      const subject = hex(r.read(33));
      const certifier = hex(r.read(33));
      const txid = hex(r.read(32));
      const vout = new DataView(r.read(4).buffer).getUint32(0, true);
      const fields = r.table(value => dec.decode(value));
      return { certificate: { type, serialNumber, subject, certifier, revocationOutpoint: `${txid}.${vout}`, signature: hex(r.rest()), fields } };
    });
  }

  function serialize(certificate) {
    const { type, serialNumber, subject, certifier, revocationOutpoint, fields, signature } = certificate;
    const match = /^([a-f0-9]{64})\.(0|[1-9][0-9]*)$/i.exec(revocationOutpoint);
    if (!match) return bad();
    const rows = Object.entries(fields).map(([name, value]) => [name, text(value)]);
    return run(5, [fromB64(type), fromB64(serialNumber), fromHex(subject), fromHex(certifier),
      join([u32(Number(match[2])), fromHex(match[1])]), table(rows), fromHex(signature)], binary => ({ binary }));
  }

  function direct({ binary, masterKeyring, revealer, authenticatedRevealer, privateKey, revocation }) {
    return run(1, [binary, table(Object.entries(masterKeyring).map(([name, key]) => [name, fromB64(key)])),
      revealer, authenticatedRevealer, privateKey, ...trust(revocation)], envelope => ({ envelope }));
  }

  function prepare({ type, issuer, salt, fields, privateKey }) {
    const rows = fields.map(({ name, plaintext, key, iv, wrapIv }) => {
      if (![key, iv, wrapIv].every(value => bytes(value, 32))) throw new TypeError('invalid certificate field entropy');
      return [name, join([key, iv, wrapIv, text(plaintext)])];
    });
    return run(2, [type, issuer, salt, table(rows), privateKey], pending => {
      const r = new Reader(pending);
      const type = b64(r.read(32));
      const subject = hex(r.read(33));
      const certifier = hex(r.read(33));
      const clientNonce = b64(r.read(48));
      const fields = new Reader(r.blob()).table(value => dec.decode(value));
      const masterKeyring = r.table(b64);
      return { pending, request: { type, subject, certifier, clientNonce, fields, masterKeyring } };
    });
  }

  function complete({ binary, pending, authenticatedIssuer, serverNonce, privateKey, revocation }) {
    return run(3, [binary, pending, authenticatedIssuer, fromB64(serverNonce), privateKey,
      ...trust(revocation)], envelope => ({ envelope }));
  }

  function disclose({ binary, envelope, revealer, verifier, origin, fields, grant, privateKey, revocation }) {
    return run(4, [binary, envelope, revealer, verifier, text(origin), text(grant.origin), grant.binary,
      grant.verifier, table(fields.map(({ name, iv }) => [name, iv])),
      table(grant.fields.map(name => [name, new Uint8Array()])), privateKey, ...trust(revocation)],
    payload => ({ keyringForVerifier: new Reader(payload).table(b64) }));
  }

  const guard = fn => arg => {
    try { return fn(arg); } catch { return bad(); }
  };
  return Object.freeze({ inspect: guard(inspect), serialize: guard(serialize), direct: guard(direct),
    prepare: guard(prepare), complete: guard(complete), disclose: guard(disclose) });
}
