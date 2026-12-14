import { createCipheriv, createDecipheriv, createECDH, createHmac, createPrivateKey, sign } from 'node:crypto';

const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const point = scalar => {
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(scalarBytes(scalar));
  return ecdh.getPublicKey(null, 'compressed');
};
export const scalarBytes = value => Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
const integer = value => BigInt('0x' + Buffer.from(value).toString('hex'));
const mac = (key, bytes) => createHmac('sha256', key).update(bytes).digest();
export const b64 = bytes => Buffer.from(bytes).toString('base64');
export const base64 = s => Buffer.from(s, 'base64');

export function sharedKey(a, b, invoice) {
  const root = point((a * b) % n);
  const offset = integer(mac(root, Buffer.from(invoice, 'utf8')));
  return point(((a + offset) * (b + offset)) % n).subarray(1);
}

function minimal(bytes) {
  let index = 0;
  while (index < bytes.length - 1 && bytes[index] === 0) ++index;
  return bytes.subarray(index);
}

export function nonce(salt, issuer, subject) {
  const keyId = new TextDecoder().decode(salt);
  return Buffer.concat([salt, mac(minimal(sharedKey(issuer, subject, '2-server hmac-' + keyId)), salt)]);
}

export function serial(client, server, issuer, subject) {
  const key = sharedKey(issuer, subject, '2-certificate issuance-' + b64(server) + b64(client));
  return mac(minimal(key), Buffer.concat([client, server]));
}

export function seal(key, iv, plaintext) {
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  return b64(Buffer.concat([iv, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]));
}

export function open(key, wrapped) {
  const wire = base64(wrapped);
  const decipher = createDecipheriv('aes-256-gcm', key, wire.subarray(0, 32));
  decipher.setAuthTag(wire.subarray(-16));
  return Buffer.concat([decipher.update(wire.subarray(32, -16)), decipher.final()]);
}

function derInt(value) {
  const bytes = minimal(scalarBytes(value));
  return bytes[0] >= 128 ? Buffer.concat([Buffer.of(2, bytes.length + 1, 0), bytes])
    : Buffer.concat([Buffer.of(2, bytes.length), bytes]);
}

function signCore(issuer, invoice, prefix, publicSubject = 1n) {
  const tweak = integer(mac(point((issuer * publicSubject) % n), Buffer.from(invoice)));
  const d = (issuer + tweak) % n;
  const curve = createECDH('secp256k1');
  curve.setPrivateKey(scalarBytes(d));
  const pk = curve.getPublicKey(null, 'uncompressed');
  const base64url = x => x.toString('base64url');
  const key = createPrivateKey({ format: 'jwk', key: {
    kty: 'EC', crv: 'secp256k1', d: base64url(scalarBytes(d)),
    x: base64url(pk.subarray(1, 33)), y: base64url(pk.subarray(33)),
  } });
  const der = sign('sha256', prefix, key);
  const off = 4 + der[3];
  const r = der.subarray(4, off);
  const s = integer(der.subarray(off + 2));
  const body = Buffer.concat([derInt(integer(r)), derInt(s > n / 2n ? n - s : s)]);
  return Buffer.concat([Buffer.of(48, body.length), body]);
}

export function count(value) {
  if (value < 253) return Buffer.of(value);
  const b = Buffer.alloc(3, 253);
  b.writeUInt16LE(value, 1);
  return b;
}

export function frame(value) { return Buffer.concat([count(value.length), value]); }

export function fieldsTable(fields, decode = value => Buffer.from(value, 'utf8')) {
  return Buffer.concat([count(Object.keys(fields).length), ...Object.entries(fields)
    .flatMap(([name, value]) => [frame(Buffer.from(name, 'utf8')), frame(decode(value))])]);
}

export function issueCore({ type, serialNumber, subject, issuer, txid, vout, fields }) {
  const issued = point(issuer);
  const subjectKey = point(subject);
  const prefix = Buffer.concat([type, serialNumber, subjectKey, issued, txid, count(vout), fieldsTable(fields)]);
  const signature = signCore(issuer, '2-certificate signature-' + b64(type) + ' ' + b64(serialNumber), prefix);
  const binary = Buffer.concat([prefix, signature]);
  const certificate = { type: b64(type), serialNumber: b64(serialNumber), subject: subjectKey.toString('hex'),
    certifier: issued.toString('hex'), revocationOutpoint: txid.toString('hex') + '.' + vout,
    fields, signature: signature.toString('hex'), certificateBinary: binary };
  return { binary, certificate };
}

export function fixture() {
  const type = Buffer.alloc(32, 105);
  const issuer = 3n;
  const subject = 4n;
  const revealer = 5n;
  const verifier = 6n;
  const txid = Buffer.from('ab' + 'cd'.repeat(31), 'hex');
  const vout = 257;
  const fieldNames = ['zeta', 'e\u0301'];
  const fields = {};
  const masterKeyring = {};
  const plaintext = ['café', 'independent revealer'];
  for (let i = 0; i < fieldNames.length; ++i) {
    const name = fieldNames[i];
    const key = Buffer.alloc(32, i + 21);
    fields[name] = seal(key, Buffer.alloc(32, i + 51), Buffer.from(plaintext[i], 'utf8'));
    const wrap = sharedKey(subject, revealer, '2-certificate field encryption-' + name);
    masterKeyring[name] = seal(wrap, Buffer.alloc(32, i + 71), key);
  }
  return { type, issuer, subject, revealer, verifier, txid, vout, masterKeyring, fieldNames, plaintext,
    ...issueCore({ type, serialNumber: Buffer.alloc(32, 9), subject, issuer, txid, vout, fields }) };
}
