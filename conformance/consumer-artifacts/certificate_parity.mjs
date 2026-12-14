import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { b64, base64, fixture, issueCore, nonce, open, point, scalarBytes, serial, sharedKey } from './certificate_oracle.mjs';

const [pkg, nativeRunner, worker] = process.argv.slice(2);
assert.ok(pkg && nativeRunner && worker, 'expected ESM wallet module, C caller and native worker paths');
const walletModule = pathToFileURL(resolve(pkg));
const { certificates } = await import(walletModule);
const { certificateApi } = await import(new URL('./wallet_certificates.mjs', walletModule));
const statuses = { 1: 'bad-argument', 10: 'untrusted-anchor', 16: 'missing-dependency',
  17: 'resource-limit', 25: 'auth-failed', 29: 'invalid-format', 37: 'permission-denied' };
const native = certificateApi((op, fields) => {
  assert.equal(op, 56);
  const args = [nativeRunner, worker, String(fields[0][0]), ...fields.slice(1).map(bytes => Buffer.from(bytes).toString('hex') || '-')];
  const command = process.platform === 'win32' ? 'wsl.exe' : args.shift();
  const reply = execFileSync(command, args, { encoding: 'utf8' }).trim();
  const [status, payload] = reply.split(':');
  return status === '0' ? { ok: true, payload: Uint8Array.from(Buffer.from(payload, 'hex')) }
    : { ok: false, res: { status: statuses[status] ?? 'worker-failed' } };
});

const f = fixture();
const key = scalarBytes(f.subject);
const issuer = point(f.issuer);
const revealer = point(f.revealer);
const verifier = point(f.verifier);
const observation = { txid: f.txid, vout: f.vout, status: 'unspent' };
const revocation = { issuer, observation };
const directArgs = { binary: f.binary, masterKeyring: f.masterKeyring, revealer,
  authenticatedRevealer: revealer, privateKey: key, revocation };

function parity(method, args, status = 'ok') {
  const js = certificates[method](args);
  const c = native[method](args);
  assert.deepEqual(c, js, method);
  assert.equal(js.status, status, method);
  return js;
}

const inspected = parity('inspect', f.binary).certificate;
const { certificateBinary, ...oracle } = f.certificate;
assert.deepEqual(inspected, oracle);
assert.deepEqual(Buffer.from(parity('serialize', inspected).binary), f.binary);
const saved = parity('direct', directArgs);
parity('direct', { ...directArgs, authenticatedRevealer: issuer }, 'auth-failed');
parity('direct', { ...directArgs, revocation: { issuer, observation: { ...observation, status: 'unknown' } } }, 'missing-dependency');
parity('direct', { ...directArgs, revocation: { issuer, observation: { ...observation, status: 'spent' } } }, 'auth-failed');
parity('direct', { ...directArgs, revocation: { issuer, observation: { ...observation, vout: f.vout + 1 } } }, 'missing-dependency');

const name = f.fieldNames[1];
const origin = 'https://example.test';
const reveal = { binary: f.binary, envelope: saved.envelope, revealer, verifier, origin,
  fields: [{ name, iv: Buffer.alloc(32, 0x11) }], privateKey: key, revocation,
  grant: { origin, binary: f.binary, verifier, fields: [name] } };
const { keyringForVerifier } = parity('disclose', reveal);
assert.deepEqual(Object.keys(keyringForVerifier), [name]);
const disclosedKey = open(sharedKey(f.subject, f.verifier, '2-certificate field encryption-' + f.certificate.serialNumber + ' ' + name), keyringForVerifier[name]);
assert.equal(open(disclosedKey, f.certificate.fields[name]).toString('utf8'), f.plaintext[1]);
parity('disclose', { ...reveal, origin: 'https://elsewhere.test' }, 'permission-denied');
parity('disclose', { ...reveal, verifier: issuer }, 'permission-denied');
assert.deepEqual(parity('disclose', { ...reveal, fields: [] }).keyringForVerifier, {});
parity('disclose', { ...reveal, grant: { ...reveal.grant, binary: Uint8Array.of(0) } }, 'permission-denied');
parity('disclose', { ...reveal, envelope: Uint8Array.of(0) }, 'invalid-format');
parity('disclose', { ...reveal, grant: { ...reveal.grant, fields: [] } }, 'permission-denied');

// The client salt exercises a leading UTF-8 BOM, an invalid continuation and
// a truncated sequence. The independent Node oracle applies TextDecoder.
const salt = Buffer.from('efbbbf6110e28263f4908080f09f929f', 'hex');
const fields = [{ name, plaintext: f.plaintext[1], key: Buffer.alloc(32, 0x72),
  iv: Buffer.alloc(32, 0x73), wrapIv: Buffer.alloc(32, 0x74) }];
const prepared = parity('prepare', { type: f.type, issuer, salt, fields, privateKey: key });
const client = nonce(salt, f.issuer, f.subject);
assert.equal(prepared.request.clientNonce, b64(client));
const wrap = sharedKey(f.issuer, f.subject, '2-certificate field encryption-' + name);
assert.deepEqual(open(wrap, prepared.request.masterKeyring[name]), fields[0].key);
const server = nonce(Buffer.from('e2a0618080c2a0efbbbff09f9200f190', 'hex'), f.issuer, f.subject);
const expectedSerial = serial(client, server, f.issuer, f.subject);
const signed = issueCore({ ...f, serialNumber: expectedSerial, fields: prepared.request.fields });
const issuedArgs = { pending: prepared.pending, binary: signed.binary,
  authenticatedIssuer: issuer, serverNonce: b64(server), privateKey: key, revocation };
parity('complete', issuedArgs);
parity('complete', { ...issuedArgs, serverNonce: b64(client) }, 'auth-failed');
const changedNonce = base64(issuedArgs.serverNonce);
changedNonce[47] ^= 1;
parity('complete', { ...issuedArgs, serverNonce: b64(changedNonce) }, 'auth-failed');
parity('complete', { ...issuedArgs, authenticatedIssuer: revealer }, 'auth-failed');
const changedClient = prepared.pending.slice();
changedClient[98 + 47] ^= 1;
parity('complete', { ...issuedArgs, pending: changedClient }, 'auth-failed');
const changeSigned = extra => issueCore({ ...f, fields: prepared.request.fields, serialNumber: expectedSerial, ...extra }).binary;
parity('complete', { ...issuedArgs, binary: changeSigned({ issuer: f.revealer }) }, 'auth-failed');
parity('complete', { ...issuedArgs, binary: changeSigned({ subject: f.verifier }) }, 'auth-failed');
parity('complete', { ...issuedArgs, binary: changeSigned({ type: Buffer.alloc(32, 77) }) }, 'auth-failed');
parity('complete', { ...issuedArgs, binary: changeSigned({ serialNumber: f.type }) }, 'auth-failed');
parity('complete', { ...issuedArgs, binary: changeSigned({ fields: f.certificate.fields }) }, 'auth-failed');
parity('complete', { ...issuedArgs, binary: changeSigned({ vout: f.vout + 1 }) }, 'missing-dependency');
parity('complete', { ...issuedArgs, binary: changeSigned({ txid: Buffer.alloc(32, 0x99) }) }, 'missing-dependency');
const badSignature = signed.binary.slice();
badSignature[badSignature.length - 1] ^= 1;
parity('complete', { ...issuedArgs, binary: badSignature }, 'auth-failed');
console.log('CERTIFICATE_PARITY_OK direct issuance signature policy separate-revealer nonce substitutions');
