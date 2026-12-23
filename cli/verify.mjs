#!/usr/bin/env node
// cli/verify.mjs -- offline verification command (bsv-plan-verify-interface + bsv-plan-public-api-v2-cli)
//
// Documented contract (see cli/README.md for the full reference):
//
//   node cli/verify.mjs [--core <artifact.mjs>] --stdin          NDJSON on stdin
//   node cli/verify.mjs [--core <artifact.mjs>] <request.json>   one file: a JSON
//        object or an array of objects (also NDJSON tolerated)
//   node cli/verify.mjs --help
//
// stdout: one structured JSON result per request, one per line.
// stderr: diagnostics (one per malformed request and on IO/backend failure).
//
// Exit codes:
//   0  every request produced a protocol verdict ("invalid" is data, not failure)
//   1  at least one request was malformed, or the input held no requests
//   2  usage error (bad flags)
//   3  IO failure (request file unreadable)
//   4  backend failure (artifact missing or threw)
//   5  (unassigned)
//
// A public verification request never names a desired verdict. Keys
// {want, expected, expected_outcome, expectation} are rejected as malformed.
//
// Environment:
//   BSV_VERIFY_CORE  path to the emitted verify_core artifact (used when
//                    --core is not passed; default:
//                    <repoRoot>/.scratch/verify-cli-build/esm/verify_core.mjs)

import { readFileSync, existsSync } from 'node:fs';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..');
const DEFAULT_CORE = join(REPO, '.scratch', 'verify-cli-build', 'esm', 'verify_core.mjs');

const FORBIDDEN_REQUEST_KEYS = ['want', 'expected', 'expected_outcome', 'expectation'];
function usage() {
  process.stderr.write(
    'usage: node cli/verify.mjs [--core <artifact.mjs>] [--stdin | <request.json>]\n' +
    '       node cli/verify.mjs --help\n');
}

function parseArgs(argv) {
  const out = { core: undefined, file: undefined, stdin: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { out.help = true; continue; }
    if (a === '--core') { if (i + 1 >= argv.length) return { error: '--core requires a path' }; out.core = argv[++i]; continue; }
    if (a.startsWith('--core=')) { out.core = a.slice('--core='.length); continue; }
    if (a === '--stdin') { out.stdin = true; continue; }
    if (a === '--') { continue; }
    if (a.startsWith('--')) return { error: 'unknown flag: ' + a };
    if (out.file) return { error: 'unexpected extra argument: ' + a };
    out.file = a;
  }
  if (out.stdin && out.file) return { error: 'choose --stdin or a request file, not both' };
  return out;
}

function die(msg, code) {
  process.stderr.write('error: ' + msg + '\n');
  process.exit(code);
}

function isHexDigit(c) {
  return (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70);
}
function hexLenBytes(s, what) {
  if (typeof s !== 'string' || s.length % 2 !== 0) return null;
  for (let i = 0; i < s.length; i++) if (!isHexDigit(s.charCodeAt(i))) return null;
  return s.length;
}
function parseHex(s, what, bytes) {
  const n = hexLenBytes(s, what);
  if (n === null) return null;
  if (bytes !== undefined && bytes !== null && n !== bytes * 2) return null;
  const out = new Array(n / 2);
  for (let i = 0; i < n; i += 2) out[i / 2] = parseInt(s.slice(i, i + 2), 16);
  return out;
}
function isUintWithin(x, max) {
  return Number.isInteger(x) && x >= 0 && x <= max;
}
function leU64FromBytes(bytes) {
  const lo = (bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24)) >>> 0;
  const hi = (bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24)) >>> 0;
  return { $: 'U64.U64', lo, hi };
}
const con = (head, tail) => ({ $: 'Con', head, tail });
const nil = { $: 'Nil' };
function bytesToList(bytes) {
  let acc = nil;
  for (let i = bytes.length - 1; i >= 0; i--) acc = con(bytes[i], acc);
  return acc;
}
function listsToList(lists) {
  let acc = nil;
  for (let i = lists.length - 1; i >= 0; i--) acc = con(lists[i], acc);
  return acc;
}
function checkNoDesiredVerdicts(obj) {
  for (const k of FORBIDDEN_REQUEST_KEYS) {
    if (Object.prototype.hasOwnProperty.call(obj, k)) return k;
  }
  return null;
}

function bendResultToJson(r) {
  if (!r || r.$ !== 'VerifyOutcome') return null;
  return { outcome: r.outcome, scope: r.scope, detail: r.detail };
}

function buildChainView(o) {
  // returns {ok: true, ...} or {ok: false, reason}
  if (typeof o !== 'object' || o === null) return { ok: false, reason: 'view: expected an object' };
  const base = parseHex(o.base_le_hex, 'view.base_le_hex', 8);
  if (!base) return { ok: false, reason: 'view.base_le_hex: expected exactly 8-byte hex' };
  if (!Array.isArray(o.headers_hex)) return { ok: false, reason: 'view.headers_hex: expected an array of 80-byte header hex strings' };
  const headers = [];
  for (let i = 0; i < o.headers_hex.length; i++) {
    const h = parseHex(o.headers_hex[i], `view.headers_hex[${i}]`, 80);
    if (!h) return { ok: false, reason: `view.headers_hex[${i}]: expected exactly 80-byte hex` };
    headers.push(h);
  }
  let anchor = null;
  if (Object.prototype.hasOwnProperty.call(o, 'anchor') && o.anchor !== null) {
    const a = o.anchor;
    if (typeof a !== 'object' || a === null) return { ok: false, reason: 'view.anchor: expected an object or null' };
    const height = parseHex(a.height_le_hex, 'view.anchor.height_le_hex', 8);
    if (!height) return { ok: false, reason: 'view.anchor.height_le_hex: expected exactly 8-byte hex' };
    const id = parseHex(a.id_hex, 'view.anchor.id_hex', 32);
    if (!id) return { ok: false, reason: 'view.anchor.id_hex: expected exactly 32-byte hex' };
    anchor = { height: leU64FromBytes(height), id };
  }
  return {
    ok: true,
    anchored: anchor !== null,
    base: leU64FromBytes(base),
    anchorHeight: anchor ? anchor.height : { $: 'U64.U64', lo: 0, hi: 0 },
    anchorId: anchor ? anchor.id : new Array(32).fill(0),
    rawHeaders: headers.map(bytesToList),
  };
}

function parseKnown(o) {
  // returns {ok:true, known: [[b32],[b32]..]} or {ok:false, reason}
  if (o === undefined || o === null || o === 'none') return { ok: true, known: [] };
  if (typeof o !== 'object' || !Array.isArray(o.txids_hex)) return { ok: false, reason: 'known: expected "none" or {"txids_hex": [...]}' };
  const known = [];
  for (let i = 0; i < o.txids_hex.length; i++) {
    const b = parseHex(o.txids_hex[i], `known.txids_hex[${i}]`, 32);
    if (!b) return { ok: false, reason: `known.txids_hex[${i}]: expected exactly 32-byte hex` };
    known.push(b);
  }
  return { ok: true, known };
}

function validateFlags(f) {
  return isUintWithin(f, 0xFFFFFFFF);
}

function inputsFromJson(arr) {
  if (!Array.isArray(arr) || arr.length === 0) return { ok: false, reason: 'context.inputs: expected a non-empty array' };
  const ins = [];
  for (let i = 0; i < arr.length; i++) {
    const entry = arr[i];
    if (typeof entry !== 'object' || entry === null) return { ok: false, reason: `context.inputs[${i}]: expected an object` };
    const txid = parseHex(entry.txid_hex, `context.inputs[${i}].txid_hex`, 32);
    if (!txid) return { ok: false, reason: `context.inputs[${i}].txid_hex: expected exactly 32-byte hex` };
    if (!isUintWithin(entry.vout, 0xFFFFFFFF)) return { ok: false, reason: `context.inputs[${i}].vout: expected an integer 0..4294967295` };
    if (!isUintWithin(entry.sequence, 0xFFFFFFFF)) return { ok: false, reason: `context.inputs[${i}].sequence: expected an integer 0..4294967295` };
    ins.push({ $: 'Input', txid: bytesToList(txid), vout: entry.vout, sequence: entry.sequence });
  }
  return { ok: true, inputs: ins };
}

function outputsFromJson(arr) {
  if (!Array.isArray(arr)) return { ok: false, reason: 'context.outputs: expected an array' };
  const outs = [];
  for (let i = 0; i < arr.length; i++) {
    const entry = arr[i];
    if (typeof entry !== 'object' || entry === null) return { ok: false, reason: `context.outputs[${i}]: expected an object` };
    const sats = parseHex(entry.satoshis_le_hex, `context.outputs[${i}].satoshis_le_hex`, 8);
    if (!sats) return { ok: false, reason: `context.outputs[${i}].satoshis_le_hex: expected exactly 8-byte hex` };
    const script = parseHex(entry.script_hex ?? '', `context.outputs[${i}].script_hex`, null);
    if (script === null) return { ok: false, reason: `context.outputs[${i}].script_hex: expected hex (even length)` };
    outs.push({ $: 'Output', satoshis: leU64FromBytes(sats), script: bytesToList(script) });
  }
  return { ok: true, outputs: outs };
}

function validateScriptContext(ctx) {
  if (typeof ctx !== 'object' || ctx === null) return { ok: false, reason: 'context: expected an object' };
  const req = (k) => Object.prototype.hasOwnProperty.call(ctx, k) ? null : `missing context field: ${k}`;
  const hasInputsArray = Object.prototype.hasOwnProperty.call(ctx, 'inputs');
  const requiredFields = hasInputsArray
    ? ['flags', 'u_fuel', 'l_fuel', 'inputs', 'source_satoshis_le_hex', 'version_le_hex', 'locktime_le_hex', 'input_index', 'outputs']
    : ['flags', 'u_fuel', 'l_fuel', 'txid_hex', 'vout', 'sequence', 'source_satoshis_le_hex', 'version_le_hex', 'locktime_le_hex', 'input_index', 'outputs'];
  for (const k of requiredFields) {
    const missing = req(k);
    if (missing) return { ok: false, reason: missing };
  }
  if (!validateFlags(ctx.flags)) return { ok: false, reason: 'context.flags: expected an integer 0..4294967295' };
  for (const k of ['u_fuel', 'l_fuel']) {
    if (!Number.isSafeInteger(ctx[k]) || ctx[k] < 0 || ctx[k] > Number.MAX_SAFE_INTEGER) return { ok: false, reason: `context.${k}: expected a non-negative safe integer` };
  }
  if (!isUintWithin(ctx.input_index, 0xFFFFFFFF)) return { ok: false, reason: 'context.input_index: expected an integer 0..4294967295' };
  let inputsList;
  if (hasInputsArray) {
    const parsedIns = inputsFromJson(ctx.inputs);
    if (!parsedIns.ok) return parsedIns;
    if (ctx.input_index >= parsedIns.inputs.length) {
      return { ok: false, reason: `context.input_index (${ctx.input_index}) out of range for context.inputs length (${parsedIns.inputs.length})` };
    }
    inputsList = listsToList(parsedIns.inputs);
  } else {
    const txid = parseHex(ctx.txid_hex, 'context.txid_hex', 32);
    if (!txid) return { ok: false, reason: 'context.txid_hex: expected exactly 32-byte hex' };
    for (const k of ['vout', 'sequence']) {
      if (!isUintWithin(ctx[k], 0xFFFFFFFF)) return { ok: false, reason: `context.${k}: expected an integer 0..4294967295` };
    }
    inputsList = listsToList([{ $: 'Input', txid: bytesToList(txid), vout: ctx.vout, sequence: ctx.sequence }]);
  }
  const src = parseHex(ctx.source_satoshis_le_hex, 'context.source_satoshis_le_hex', 8);
  if (!src) return { ok: false, reason: 'context.source_satoshis_le_hex: expected exactly 8-byte hex' };
  const version = parseHex(ctx.version_le_hex, 'context.version_le_hex', 4);
  if (!version) return { ok: false, reason: 'context.version_le_hex: expected exactly 4-byte hex' };
  const locktime = parseHex(ctx.locktime_le_hex, 'context.locktime_le_hex', 4);
  if (!locktime) return { ok: false, reason: 'context.locktime_le_hex: expected exactly 4-byte hex' };
  const outputs = outputsFromJson(ctx.outputs);
  if (!outputs.ok) return outputs;
  const leU32 = (b) => ((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0);
  const leU64 = leU64FromBytes(src);
  return { ok: true, context: {
    inputsList,
    srcSats: leU64,
    version: leU32(version),
    locktime: leU32(locktime),
    inputIndex: ctx.input_index,
    outputsList: listsToList(outputs.outputs),
  } };
}

function parseSpvSpendPolicy(pol) {
  // Default: fork_id(1) | nullfail(4) | require_low_s(8) | null_dummy(16) = 29, budget 200, min_fee 0, no finality
  const zeroU64 = { $: 'U64.U64', lo: 0, hi: 0 };
  if (pol === undefined || pol === null) {
    return { ok: true, flags: 29, budget: 200, minFee: zeroU64, hasFinality: false, finHeight: zeroU64, finMtp: zeroU64 };
  }
  if (typeof pol !== 'object') return { ok: false, reason: 'policy: expected an object' };
  const flags = Object.prototype.hasOwnProperty.call(pol, 'flags') ? pol.flags : 29;
  if (!validateFlags(flags)) return { ok: false, reason: 'policy.flags: expected an integer 0..4294967295' };
  const budget = Object.prototype.hasOwnProperty.call(pol, 'budget') ? pol.budget : 200;
  if (!Number.isSafeInteger(budget) || budget < 0) return { ok: false, reason: 'policy.budget: expected a non-negative safe integer' };
  let minFee = zeroU64;
  if (Object.prototype.hasOwnProperty.call(pol, 'minimum_tx_fee_le_hex') && pol.minimum_tx_fee_le_hex !== null) {
    const feeBytes = parseHex(pol.minimum_tx_fee_le_hex, 'policy.minimum_tx_fee_le_hex', 8);
    if (!feeBytes) return { ok: false, reason: 'policy.minimum_tx_fee_le_hex: expected exactly 8-byte hex' };
    minFee = leU64FromBytes(feeBytes);
  }
  let hasFinality = false;
  let finHeight = zeroU64;
  let finMtp = zeroU64;
  if (Object.prototype.hasOwnProperty.call(pol, 'finality') && pol.finality !== null) {
    const fin = pol.finality;
    if (typeof fin !== 'object') return { ok: false, reason: 'policy.finality: expected an object or null' };
    const h = parseHex(fin.height_le_hex, 'policy.finality.height_le_hex', 8);
    if (!h) return { ok: false, reason: 'policy.finality.height_le_hex: expected exactly 8-byte hex' };
    const m = parseHex(fin.median_time_past_le_hex, 'policy.finality.median_time_past_le_hex', 8);
    if (!m) return { ok: false, reason: 'policy.finality.median_time_past_le_hex: expected exactly 8-byte hex' };
    hasFinality = true;
    finHeight = leU64FromBytes(h);
    finMtp = leU64FromBytes(m);
  }
  return { ok: true, flags, budget, minFee, hasFinality, finHeight, finMtp };
}

function parseExpectedOutputs(arr) {
  if (!Array.isArray(arr)) return { ok: false, reason: 'expected_outputs: expected an array of {satoshis_le_hex, script_hex}' };
  const scripts = [];
  const satoshis = [];
  for (let i = 0; i < arr.length; i++) {
    const entry = arr[i];
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      return { ok: false, reason: `expected_outputs[${i}]: expected an object` };
    }
    for (const k of Object.keys(entry)) {
      if (k !== 'satoshis_le_hex' && k !== 'script_hex') {
        return { ok: false, reason: `expected_outputs[${i}].${k}: unknown field` };
      }
    }
    const sats = parseHex(entry.satoshis_le_hex, `expected_outputs[${i}].satoshis_le_hex`, 8);
    if (!sats) return { ok: false, reason: `expected_outputs[${i}].satoshis_le_hex: expected exactly 8-byte hex` };
    const script = parseHex(entry.script_hex, `expected_outputs[${i}].script_hex`, null);
    if (script === null) return { ok: false, reason: `expected_outputs[${i}].script_hex: expected hex (even length)` };
    scripts.push(bytesToList(script));
    satoshis.push(leU64FromBytes(sats));
  }
  return { ok: true, scripts: listsToList(scripts), satoshis: listsToList(satoshis) };
}

function parsePaymentTerms(terms) {
  if (terms === undefined || terms === null) {
    return { ok: true, locktime: 0, hasSequences: false, sequences: nil };
  }
  if (typeof terms !== 'object' || Array.isArray(terms)) {
    return { ok: false, reason: 'payment_terms: expected an object or null' };
  }
  for (const k of Object.keys(terms)) {
    if (k !== 'locktime' && k !== 'sequences') {
      return { ok: false, reason: `payment_terms.${k}: unknown field` };
    }
  }
  const locktime = Object.prototype.hasOwnProperty.call(terms, 'locktime') ? terms.locktime : 0;
  if (!isUintWithin(locktime, 0xFFFFFFFF)) {
    return { ok: false, reason: 'payment_terms.locktime: expected an integer 0..4294967295' };
  }
  let hasSequences = false;
  let seqList = nil;
  if (Object.prototype.hasOwnProperty.call(terms, 'sequences') && terms.sequences !== null) {
    if (!Array.isArray(terms.sequences)) {
      return { ok: false, reason: 'payment_terms.sequences: expected an array of uint32 integers or null' };
    }
    for (let i = 0; i < terms.sequences.length; i++) {
      if (!isUintWithin(terms.sequences[i], 0xFFFFFFFF)) {
        return { ok: false, reason: `payment_terms.sequences[${i}]: expected an integer 0..4294967295` };
      }
    }
    hasSequences = true;
    seqList = bytesToList(terms.sequences);
  }
  return { ok: true, locktime, hasSequences, sequences: seqList };
}

function parseCertificatePolicyKeys(items, width, path) {
  if (!Array.isArray(items)) return { ok: false, reason: `${path}: expected an array` };
  const parsed = [];
  for (const [i, value] of items.entries()) {
    const key = parseHex(value, `${path}[${i}]`, width);
    if (!key) return { ok: false, reason: `${path}[${i}]: expected exactly ${width}-byte hex` };
    parsed.push(bytesToList(key));
  }
  return { ok: true, value: listsToList(parsed) };
}

function parseCertificateObservations(items) {
  if (!Array.isArray(items)) return { ok: false, reason: 'policy.revocation_outpoints: expected an array' };
  const parsed = [];
  const states = new Map([['spent', 'OutpointSpent'], ['unspent', 'OutpointUnspent'], ['unknown', 'OutpointUnknown']]);
  for (const [i, item] of items.entries()) {
    const path = `policy.revocation_outpoints[${i}]`;
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, reason: `${path}: expected an object` };
    }
    const txid = parseHex(item.txid_hex, `${path}.txid_hex`, 32);
    if (!txid) return { ok: false, reason: `${path}.txid_hex: expected exactly 32-byte hex` };
    if (!isUintWithin(item.vout, 0xFFFFFFFF)) {
      return { ok: false, reason: `${path}.vout: expected an integer 0..4294967295` };
    }
    const state = states.get(item.status);
    if (!state) return { ok: false, reason: `${path}.status: expected spent, unspent, or unknown` };
    parsed.push({ $: 'RevocationObservation', txid: bytesToList(txid), vout: item.vout, state: { $: state } });
  }
  return { ok: true, value: listsToList(parsed) };
}

function parseCertPolicy(pol) {
  if (pol === undefined || pol === null) return { ok: true, value: { $: 'None' } };
  if (typeof pol !== 'object' || Array.isArray(pol)) return { ok: false, reason: 'policy: expected an object or null' };
  const trusted = parseCertificatePolicyKeys(pol.trusted_certifiers_hex ?? [], 33, 'policy.trusted_certifiers_hex');
  if (!trusted.ok) return trusted;
  const legacy = parseCertificatePolicyKeys(pol.revoked_serials_hex ?? [], 32, 'policy.revoked_serials_hex');
  if (!legacy.ok) return legacy;
  const disabled = parseCertificatePolicyKeys(pol.allow_disabled_types_hex ?? [], 32, 'policy.allow_disabled_types_hex');
  if (!disabled.ok) return disabled;
  const observations = parseCertificateObservations(pol.revocation_outpoints ?? []);
  if (!observations.ok) return observations;
  const revocation = { $: 'RevocationView', observations: observations.value, allow_disabled_types: disabled.value };
  return { ok: true, value: { $: 'Some', value: { $: 'OutpointTrustPolicy', trusted_certifiers: trusted.value, revocation } } };
}

function parseCertRecord(rec) {
  if (typeof rec !== 'object' || rec === null) return { ok: false, reason: 'certificate: expected an object' };
  const typeId = parseHex(rec.type_hex, 'certificate.type_hex', 32);
  if (!typeId) return { ok: false, reason: 'certificate.type_hex: expected exactly 32-byte hex' };
  const serial = parseHex(rec.serial_hex, 'certificate.serial_hex', 32);
  if (!serial) return { ok: false, reason: 'certificate.serial_hex: expected exactly 32-byte hex' };
  const subject = parseHex(rec.subject_hex, 'certificate.subject_hex', 33);
  if (!subject) return { ok: false, reason: 'certificate.subject_hex: expected exactly 33-byte hex' };
  const certifier = parseHex(rec.certifier_hex, 'certificate.certifier_hex', 33);
  if (!certifier) return { ok: false, reason: 'certificate.certifier_hex: expected exactly 33-byte hex' };
  const revTxid = parseHex(rec.revocation_txid_hex, 'certificate.revocation_txid_hex', 32);
  if (!revTxid) return { ok: false, reason: 'certificate.revocation_txid_hex: expected exactly 32-byte hex' };
  if (!isUintWithin(rec.revocation_vout, 0xFFFFFFFF)) return { ok: false, reason: 'certificate.revocation_vout: expected an integer 0..4294967295' };
  const sig = parseHex(rec.signature_hex ?? '', 'certificate.signature_hex', null);
  if (sig === null) return { ok: false, reason: 'certificate.signature_hex: expected hex (even length)' };
  if (!Array.isArray(rec.fields)) return { ok: false, reason: 'certificate.fields: expected an array' };
  const fields = [];
  for (let i = 0; i < rec.fields.length; i++) {
    const f = rec.fields[i];
    if (typeof f !== 'object' || f === null) return { ok: false, reason: `certificate.fields[${i}]: expected an object` };
    const name = parseHex(f.name_hex, `certificate.fields[${i}].name_hex`, null);
    if (name === null) return { ok: false, reason: `certificate.fields[${i}].name_hex: expected hex` };
    const val = parseHex(f.value_hex, `certificate.fields[${i}].value_hex`, null);
    if (val === null) return { ok: false, reason: `certificate.fields[${i}].value_hex: expected hex` };
    fields.push({ $: 'CertField', name: bytesToList(name), encrypted_value: bytesToList(val) });
  }
  return {
    ok: true,
    cert: {
      $: 'Certificate',
      type_id: bytesToList(typeId),
      serial: bytesToList(serial),
      subject: bytesToList(subject),
      certifier: bytesToList(certifier),
      revocation_txid: bytesToList(revTxid),
      revocation_vout: rec.revocation_vout,
      fields: listsToList(fields),
      signature: bytesToList(sig),
    },
  };
}

async function callOp(core, req) {
  const op = req.op;
  if (op === 'tx') {
    const tx = parseHex(req.tx_hex, 'tx_hex', null);
    if (tx === null) return { ok: false, reason: 'tx_hex: expected hex (even length, valid digits)' };
    return { ok: true, result: bendResultToJson(core.verify_tx(bytesToList(tx))) };
  }
  if (op === 'txid') {
    const tx = parseHex(req.tx_hex, 'tx_hex', null);
    if (tx === null) return { ok: false, reason: 'tx_hex: expected hex (even length, valid digits)' };
    return { ok: true, result: bendResultToJson(core.verify_txid(bytesToList(tx))) };
  }
  if (op === 'tx-frame') {
    const mode = Object.prototype.hasOwnProperty.call(req, 'mode') ? req.mode : 'exact';
    if (mode !== 'exact' && mode !== 'stream') return { ok: false, reason: 'mode: expected "exact" or "stream"' };
    const fr = parseHex(req.frame_hex, 'frame_hex', null);
    if (fr === null) return { ok: false, reason: 'frame_hex: expected hex (even length, valid digits)' };
    const res = mode === 'stream'
      ? core.verify_tx_frame_stream(bytesToList(fr))
      : core.verify_tx_frame_exact(bytesToList(fr));
    return { ok: true, result: bendResultToJson(res) };
  }
  if (op === 'bump') {
    const bump = parseHex(req.bump_hex, 'bump_hex', null);
    if (bump === null) return { ok: false, reason: 'bump_hex: expected hex (even length, valid digits)' };
    const view = buildChainView(req.view);
    if (!view.ok) return { ok: false, reason: view.reason };
    return { ok: true, result: bendResultToJson(core.verify_bump(
      bytesToList(bump), view.base, view.anchorHeight, bytesToList(view.anchorId),
      view.anchored, listsToList(view.rawHeaders))) };
  }
  if (op === 'beef') {
    const mode = Object.prototype.hasOwnProperty.call(req, 'mode') ? req.mode : 'atomic';
    if (mode !== 'atomic' && mode !== 'graph') return { ok: false, reason: 'mode: expected "atomic" or "graph"' };
    const field = mode === 'graph' ? 'beef_hex' : 'atomic_hex';
    const beef = parseHex(req[field], field, null);
    if (beef === null) return { ok: false, reason: `${field}: expected hex (even length, valid digits)` };
    const view = buildChainView(req.view);
    if (!view.ok) return { ok: false, reason: view.reason };
    const known = parseKnown(Object.prototype.hasOwnProperty.call(req, 'known') ? req.known : 'none');
    if (!known.ok) return { ok: false, reason: known.reason };
    const args = [
      bytesToList(beef), view.base, view.anchorHeight, bytesToList(view.anchorId),
      view.anchored, listsToList(view.rawHeaders), listsToList(known.known.map(bytesToList)),
    ];
    const fn = mode === 'graph' ? core.verify_beef_graph : core.verify_beef;
    return { ok: true, result: bendResultToJson(fn(...args)) };
  }
  if (op === 'script') {
    const unlock = parseHex(req.unlock_hex, 'unlock_hex', null);
    if (unlock === null) return { ok: false, reason: 'unlock_hex: expected hex (even length, valid digits)' };
    const lock = parseHex(req.lock_hex, 'lock_hex', null);
    if (lock === null) return { ok: false, reason: 'lock_hex: expected hex (even length, valid digits)' };
    if (!Object.prototype.hasOwnProperty.call(req, 'context')) {
      return { ok: true, result: bendResultToJson(core.verify_script(
        bytesToList(unlock), bytesToList(lock), 0, 0, 0,
        nil, leU64FromBytes(new Array(8).fill(0)),
        0, 0, 0, nil, false)) };
    }
    const ctx = validateScriptContext(req.context);
    if (!ctx.ok) return { ok: false, reason: ctx.reason };
    const c = ctx.context;
    return { ok: true, result: bendResultToJson(core.verify_script(
      bytesToList(unlock), bytesToList(lock), req.context.flags, req.context.u_fuel, req.context.l_fuel,
      c.inputsList, c.srcSats, c.version, c.locktime, c.inputIndex,
      c.outputsList, true)) };
  }
  if (op === 'spv-spend') {
    const mode = Object.prototype.hasOwnProperty.call(req, 'mode') ? req.mode : 'atomic';
    if (mode !== 'atomic' && mode !== 'beef') return { ok: false, reason: 'mode: expected "atomic" or "beef"' };
    const profile = Object.prototype.hasOwnProperty.call(req, 'profile') && req.profile !== null
      ? req.profile : 'brc67-receipt';
    if (profile !== 'brc67-receipt' && profile !== 'generic-package' && profile !== 'brc9-payment') {
      return { ok: false, reason: 'profile: expected "brc67-receipt", "brc9-payment", or "generic-package"' };
    }
    const field = mode === 'beef' ? 'beef_hex' : 'atomic_hex';
    const raw = parseHex(req[field], field, null);
    if (raw === null) return { ok: false, reason: `${field}: expected hex (even length, valid digits)` };
    const view = buildChainView(req.view);
    if (!view.ok) return { ok: false, reason: view.reason };
    const pol = parseSpvSpendPolicy(req.policy);
    if (!pol.ok) return { ok: false, reason: pol.reason };
    if (profile !== 'brc9-payment' && Object.prototype.hasOwnProperty.call(req, 'expected_outputs') && req.expected_outputs !== null) {
      return { ok: false, reason: 'expected_outputs: only supported with profile "brc9-payment"' };
    }
    if (profile === 'generic-package') {
      if (Object.prototype.hasOwnProperty.call(req, 'payment_terms') && req.payment_terms !== null) {
        return { ok: false, reason: 'payment_terms: only supported with profile "brc67-receipt" or "brc9-payment"' };
      }
      return { ok: true, result: bendResultToJson(core.verify_spv_spend(
        mode === 'atomic', bytesToList(raw),
        view.base, view.anchorHeight, bytesToList(view.anchorId), view.anchored, listsToList(view.rawHeaders),
        pol.flags, pol.budget, pol.minFee, pol.hasFinality, pol.finHeight, pol.finMtp)) };
    }
    const terms = parsePaymentTerms(req.payment_terms);
    if (!terms.ok) return { ok: false, reason: terms.reason };
    if (profile === 'brc9-payment') {
      const exp = parseExpectedOutputs(req.expected_outputs);
      if (!exp.ok) return { ok: false, reason: exp.reason };
      return { ok: true, result: bendResultToJson(core.verify_spv_payment(
        mode === 'atomic', bytesToList(raw),
        view.base, view.anchorHeight, bytesToList(view.anchorId), view.anchored, listsToList(view.rawHeaders),
        pol.flags, pol.budget, pol.minFee, pol.hasFinality, pol.finHeight, pol.finMtp,
        terms.locktime, terms.hasSequences, terms.sequences, exp.scripts, exp.satoshis)) };
    }
    return { ok: true, result: bendResultToJson(core.verify_spv_receipt(
      mode === 'atomic', bytesToList(raw),
      view.base, view.anchorHeight, bytesToList(view.anchorId), view.anchored, listsToList(view.rawHeaders),
      pol.flags, pol.budget, pol.minFee, pol.hasFinality, pol.finHeight, pol.finMtp,
      terms.locktime, terms.hasSequences, terms.sequences)) };
  }
  if (op === 'message') {
    const mode = Object.prototype.hasOwnProperty.call(req, 'mode') ? req.mode : 'signed';
    if (mode !== 'signed' && mode !== 'encrypted') return { ok: false, reason: 'mode: expected "signed" or "encrypted"' };
    const env = parseHex(req.envelope_hex, 'envelope_hex', null);
    if (env === null) return { ok: false, reason: 'envelope_hex: expected hex (even length, valid digits)' };
    let hasPriv = false;
    let priv = new Array(32).fill(0);
    if (Object.prototype.hasOwnProperty.call(req, 'recipient_priv_hex') && req.recipient_priv_hex !== null) {
      const p = parseHex(req.recipient_priv_hex, 'recipient_priv_hex', 32);
      if (!p) return { ok: false, reason: 'recipient_priv_hex: expected exactly 32-byte hex' };
      hasPriv = true;
      priv = p;
    }
    if (mode === 'signed') {
      const msg = parseHex(req.message_hex, 'message_hex', null);
      if (msg === null) return { ok: false, reason: 'message_hex: expected hex (even length, valid digits)' };
      return { ok: true, result: bendResultToJson(core.verify_message_signed(
        bytesToList(env), bytesToList(msg), bytesToList(priv), hasPriv)) };
    }
    return { ok: true, result: bendResultToJson(core.verify_message_encrypted(
      bytesToList(env), bytesToList(priv), hasPriv)) };
  }
  if (op === 'certificate') {
    const pol = parseCertPolicy(req.policy);
    if (!pol.ok) return { ok: false, reason: pol.reason };
    const hasWire = Object.prototype.hasOwnProperty.call(req, 'certificate_hex');
    const hasRec = Object.prototype.hasOwnProperty.call(req, 'certificate');
    if (hasWire && hasRec) return { ok: false, reason: 'provide either certificate_hex or certificate, not both' };
    if (!hasWire && !hasRec) return { ok: false, reason: 'missing certificate_hex or certificate' };
    if (hasWire) {
      const wire = parseHex(req.certificate_hex, 'certificate_hex', null);
      if (wire === null) return { ok: false, reason: 'certificate_hex: expected hex (even length, valid digits)' };
      return { ok: true, result: bendResultToJson(core.verify_certificate_wire(
        bytesToList(wire), pol.value)) };
    }
    const rec = parseCertRecord(req.certificate);
    if (!rec.ok) return { ok: false, reason: rec.reason };
    return { ok: true, result: bendResultToJson(core.verify_certificate_record(
      rec.cert, pol.value)) };
  }
  if (op === 'bsv21-packet') {
    const pkt = parseHex(req.packet_hex, 'packet_hex', null);
    if (pkt === null) return { ok: false, reason: 'packet_hex: expected hex (even length, valid digits)' };
    const view = buildChainView(req.view);
    if (!view.ok) return { ok: false, reason: view.reason };
    const known = parseKnown(Object.prototype.hasOwnProperty.call(req, 'known') ? req.known : 'none');
    if (!known.ok) return { ok: false, reason: known.reason };
    let hasSubject = false;
    let subjectTxid = new Array(32).fill(0);
    let subjectVout = 0;
    const hasSubTxid = Object.prototype.hasOwnProperty.call(req, 'subject_txid_hex') && req.subject_txid_hex !== null;
    const hasSubVout = Object.prototype.hasOwnProperty.call(req, 'subject_vout') && req.subject_vout !== null;
    if (hasSubVout && !hasSubTxid) return { ok: false, reason: 'subject_vout requires subject_txid_hex' };
    if (hasSubTxid) {
      const txid = parseHex(req.subject_txid_hex, 'subject_txid_hex', 32);
      if (!txid) return { ok: false, reason: 'subject_txid_hex: expected exactly 32-byte hex' };
      hasSubject = true;
      subjectTxid = txid;
      if (hasSubVout) {
        if (!isUintWithin(req.subject_vout, 0xFFFFFFFF)) return { ok: false, reason: 'subject_vout: expected an integer 0..4294967295' };
        subjectVout = req.subject_vout >>> 0;
      }
    }
    let requireSpv = true;
    let budget = 1024;
    if (Object.prototype.hasOwnProperty.call(req, 'policy') && req.policy !== null) {
      if (typeof req.policy !== 'object') return { ok: false, reason: 'policy: expected an object or null' };
      if (Object.prototype.hasOwnProperty.call(req.policy, 'require_spv')) {
        if (typeof req.policy.require_spv !== 'boolean') return { ok: false, reason: 'policy.require_spv: expected boolean' };
        requireSpv = req.policy.require_spv;
      }
      if (Object.prototype.hasOwnProperty.call(req.policy, 'budget')) {
        if (!Number.isSafeInteger(req.policy.budget) || req.policy.budget < 0) return { ok: false, reason: 'policy.budget: expected a non-negative safe integer' };
        budget = req.policy.budget;
      }
    }
    return { ok: true, result: bendResultToJson(core.verify_bsv21_packet(
      bytesToList(pkt), hasSubject, bytesToList(subjectTxid), subjectVout,
      view.base, view.anchorHeight, bytesToList(view.anchorId), view.anchored, listsToList(view.rawHeaders),
      listsToList(known.known.map(bytesToList)), requireSpv, budget)) };
  }
  if (op === 'auth-transcript') {
    const zeroU64 = { $: 'U64.U64', lo: 0, hi: 0 };
    const version = parseHex(req.version_hex ?? '302e31', 'version_hex', null);
    if (version === null) return { ok: false, reason: 'version_hex: expected hex' };
    let hasLocalPriv = false;
    let localPriv = new Array(32).fill(0);
    if (Object.prototype.hasOwnProperty.call(req, 'local_priv_hex') && req.local_priv_hex !== null) {
      const p = parseHex(req.local_priv_hex, 'local_priv_hex', 32);
      if (!p) return { ok: false, reason: 'local_priv_hex: expected exactly 32-byte hex' };
      hasLocalPriv = true;
      localPriv = p;
    }
    let hasTime = false;
    let now = zeroU64;
    let ttl = zeroU64;
    let skew = zeroU64;
    if (Object.prototype.hasOwnProperty.call(req, 'time') && req.time !== null) {
      if (typeof req.time !== 'object') return { ok: false, reason: 'time: expected an object or null' };
      const nb = parseHex(req.time.now_le_hex, 'time.now_le_hex', 8);
      const tb = parseHex(req.time.session_ttl_le_hex, 'time.session_ttl_le_hex', 8);
      const sb = parseHex(req.time.max_clock_skew_le_hex, 'time.max_clock_skew_le_hex', 8);
      if (!nb) return { ok: false, reason: 'time.now_le_hex: expected exactly 8-byte hex' };
      if (!tb) return { ok: false, reason: 'time.session_ttl_le_hex: expected exactly 8-byte hex' };
      if (!sb) return { ok: false, reason: 'time.max_clock_skew_le_hex: expected exactly 8-byte hex' };
      hasTime = true;
      now = leU64FromBytes(nb);
      ttl = leU64FromBytes(tb);
      skew = leU64FromBytes(sb);
    }
    if (typeof req.session !== 'object' || req.session === null) return { ok: false, reason: 'session: expected an object' };
    const sNonce = parseHex(req.session.session_nonce_hex, 'session.session_nonce_hex', 32);
    if (!sNonce) return { ok: false, reason: 'session.session_nonce_hex: expected exactly 32-byte hex' };
    const pNonce = parseHex(req.session.peer_nonce_hex, 'session.peer_nonce_hex', 32);
    if (!pNonce) return { ok: false, reason: 'session.peer_nonce_hex: expected exactly 32-byte hex' };
    const sPeerPub = parseHex(req.session.peer_identity_key_hex, 'session.peer_identity_key_hex', 33);
    if (!sPeerPub) return { ok: false, reason: 'session.peer_identity_key_hex: expected exactly 33-byte hex' };
    const luBytes = parseHex(req.session.last_update_le_hex, 'session.last_update_le_hex', 8);
    if (!luBytes) return { ok: false, reason: 'session.last_update_le_hex: expected exactly 8-byte hex' };
    const usedArr = req.session.used_message_nonces_hex ?? [];
    if (!Array.isArray(usedArr)) return { ok: false, reason: 'session.used_message_nonces_hex: expected an array' };
    const usedNonces = [];
    for (let i = 0; i < usedArr.length; i++) {
      const u = parseHex(usedArr[i], `session.used_message_nonces_hex[${i}]`, 32);
      if (!u) return { ok: false, reason: `session.used_message_nonces_hex[${i}]: expected exactly 32-byte hex` };
      usedNonces.push(bytesToList(u));
    }
    if (typeof req.message !== 'object' || req.message === null) return { ok: false, reason: 'message: expected an object' };
    const mPeerPub = parseHex(req.message.identity_key_hex, 'message.identity_key_hex', 33);
    if (!mPeerPub) return { ok: false, reason: 'message.identity_key_hex: expected exactly 33-byte hex' };
    const mNonce = parseHex(req.message.nonce_hex, 'message.nonce_hex', 32);
    if (!mNonce) return { ok: false, reason: 'message.nonce_hex: expected exactly 32-byte hex' };
    const mYourNonce = parseHex(req.message.your_nonce_hex, 'message.your_nonce_hex', 32);
    if (!mYourNonce) return { ok: false, reason: 'message.your_nonce_hex: expected exactly 32-byte hex' };
    const mSig = parseHex(req.message.signature_hex, 'message.signature_hex', null);
    if (mSig === null) return { ok: false, reason: 'message.signature_hex: expected hex' };
    if (typeof req.request !== 'object' || req.request === null) return { ok: false, reason: 'request: expected an object' };
    const rId = parseHex(req.request.request_id_hex, 'request.request_id_hex', 32);
    if (!rId) return { ok: false, reason: 'request.request_id_hex: expected exactly 32-byte hex' };
    const rMeth = parseHex(req.request.method_hex, 'request.method_hex', null);
    if (rMeth === null) return { ok: false, reason: 'request.method_hex: expected hex' };
    const rPath = parseHex(req.request.path_hex, 'request.path_hex', null);
    if (rPath === null) return { ok: false, reason: 'request.path_hex: expected hex' };
    let hasQuery = false;
    let rQuery = [];
    if (Object.prototype.hasOwnProperty.call(req.request, 'query_hex') && req.request.query_hex !== null) {
      const q = parseHex(req.request.query_hex, 'request.query_hex', null);
      if (q === null) return { ok: false, reason: 'request.query_hex: expected hex or null' };
      hasQuery = true;
      rQuery = q;
    }
    const hdrArr = req.request.headers ?? [];
    if (!Array.isArray(hdrArr)) return { ok: false, reason: 'request.headers: expected an array' };
    const hdrNames = [];
    const hdrVals = [];
    for (let i = 0; i < hdrArr.length; i++) {
      const h = hdrArr[i];
      if (typeof h !== 'object' || h === null) return { ok: false, reason: `request.headers[${i}]: expected an object` };
      const hn = parseHex(h.name_hex, `request.headers[${i}].name_hex`, null);
      const hv = parseHex(h.value_hex, `request.headers[${i}].value_hex`, null);
      if (hn === null) return { ok: false, reason: `request.headers[${i}].name_hex: expected hex` };
      if (hv === null) return { ok: false, reason: `request.headers[${i}].value_hex: expected hex` };
      hdrNames.push(bytesToList(hn));
      hdrVals.push(bytesToList(hv));
    }
    let hasBody = false;
    let rBody = [];
    if (Object.prototype.hasOwnProperty.call(req.request, 'body_hex') && req.request.body_hex !== null) {
      const b = parseHex(req.request.body_hex, 'request.body_hex', null);
      if (b === null) return { ok: false, reason: 'request.body_hex: expected hex or null' };
      hasBody = true;
      rBody = b;
    }
    return { ok: true, result: bendResultToJson(core.verify_auth_transcript(
      hasLocalPriv, hasTime, bytesToList(localPriv),
      now, ttl, skew,
      bytesToList(sNonce), bytesToList(pNonce), bytesToList(sPeerPub), leU64FromBytes(luBytes), listsToList(usedNonces),
      bytesToList(version), bytesToList(mPeerPub), bytesToList(mNonce), bytesToList(mYourNonce), bytesToList(mSig),
      bytesToList(rId), bytesToList(rMeth), bytesToList(rPath),
      hasQuery, bytesToList(rQuery), listsToList(hdrNames), listsToList(hdrVals),
      hasBody, bytesToList(rBody))) };
  }
  return { ok: false, reason: `unknown operation: ${String(op)}` };
}

async function processRequest(core, raw, idx, state) {
  let req;
  try { req = JSON.parse(raw); } catch (e) {
    state.malformed++;
    process.stderr.write(`error: request[${idx}]: malformed JSON: ${e.message}\n`);
    const out = { id: null, operation: null, outcome: 'error', scope: null, detail: 'malformed-request-json' };
    process.stdout.write(JSON.stringify(out) + '\n');
    return;
  }
  if (typeof req !== 'object' || req === null || Array.isArray(req)) {
    state.malformed++;
    process.stderr.write(`error: request[${idx}]: expected one JSON object\n`);
    process.stdout.write(JSON.stringify({ id: null, operation: null, outcome: 'error', scope: null, detail: 'malformed-request-shape' }) + '\n');
    return;
  }
  const forbidden = checkNoDesiredVerdicts(req);
  if (forbidden) {
    state.malformed++;
    process.stderr.write(`error: request[${idx}]: key "${forbidden}" is not allowed in a public verification request (requests never name a desired verdict)\n`);
    process.stdout.write(JSON.stringify({ id: typeof req.id === 'string' ? req.id : null, operation: typeof req.op === 'string' ? req.op : null, outcome: 'error', scope: null, detail: `forbidden-key-${forbidden}` }) + '\n');
    return;
  }
  if (typeof req.id !== 'undefined' && typeof req.id !== 'string') {
    state.malformed++;
    process.stderr.write(`error: request[${idx}]: id must be a string\n`);
    process.stdout.write(JSON.stringify({ id: null, operation: typeof req.op === 'string' ? req.op : null, outcome: 'error', scope: null, detail: 'id-not-string' }) + '\n');
    return;
  }
  if (typeof req.op !== 'string') {
    state.malformed++;
    process.stderr.write(`error: request[${idx}]: missing or non-string op\n`);
    process.stdout.write(JSON.stringify({ id: req.id ?? null, operation: null, outcome: 'error', scope: null, detail: 'missing-op' }) + '\n');
    return;
  }
  let out;
  try {
    out = await callOp(core, req);
  } catch (e) {
    state.backendErrors++;
    process.stderr.write(`error: request[${idx}] (${req.id ?? '?'}): backend exception: ${e && e.message ? e.message : e}\n`);
    process.stdout.write(JSON.stringify({ id: req.id ?? null, operation: req.op, outcome: 'error', scope: null, detail: 'backend-exception' }) + '\n');
    return;
  }
  if (!out.ok) {
    state.malformed++;
    process.stderr.write(`error: request[${idx}] (${req.id ?? '?'}): ${out.reason}\n`);
    process.stdout.write(JSON.stringify({ id: req.id ?? null, operation: req.op, outcome: 'error', scope: null, detail: out.reason }) + '\n');
    return;
  }
  if (!out.result) {
    state.backendErrors++;
    process.stderr.write(`error: request[${idx}] (${req.id ?? '?'}): backend returned an unexpected shape\n`);
    process.stdout.write(JSON.stringify({ id: req.id ?? null, operation: req.op, outcome: 'error', scope: null, detail: 'backend-shape' }) + '\n');
    return;
  }
  state.verified++;
  process.stdout.write(JSON.stringify({ id: req.id ?? null, operation: req.op, outcome: out.result.outcome, scope: out.result.scope, detail: out.result.detail }) + '\n');
}

async function readStdinLines() {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const lines = [];
  for await (const l of rl) {
    if (l.trim().length > 0) lines.push(l);
  }
  return lines;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.error) { usage(); die(args.error, 2); }
  if (args.help) { usage(); process.exit(0); }
  const corePath = args.core ?? process.env.BSV_VERIFY_CORE ?? DEFAULT_CORE;
  if (!existsSync(corePath)) {
    die(`core artifact not found: ${corePath} (pass --core <artifact.mjs> or build it first)`, 4);
  }
  let core;
  try {
    core = (await import(pathToFileURL(corePath).href)).default;
  } catch (e) {
    die(`cannot load core artifact ${corePath}: ${e && e.message ? e.message : e}`, 4);
  }
  if (!core) die(`core artifact ${corePath} exports no default facade`, 4);

  const state = { malformed: 0, verified: 0, backendErrors: 0 };

  if (args.stdin) {
    const lines = await readStdinLines();
    let idx = 0;
    for (const line of lines) { idx++; await processRequest(core, line, idx, state); }
    finish(state, idx);
    return;
  }

  if (!args.file) { usage(); die('missing input: pass --stdin or a request file', 2); }
  let text;
  try { text = readFileSync(args.file, 'utf8'); } catch (e) {
    die(`cannot read request file ${args.file}: ${e && e.message ? e.message : e}`, 3);
  }
  let requests = null;
  try {
    const doc = JSON.parse(text);
    if (Array.isArray(doc)) requests = doc.map((r) => JSON.stringify(r));
    else if (doc && typeof doc === 'object') requests = [JSON.stringify(doc)];
    else return die('request file must contain one JSON object or an array of objects', 1);
  } catch (wholeFileError) {
    // tolerate NDJSON files too: one JSON request per line
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
    if (lines.length > 0 && lines.every((l) => l.startsWith('{'))) requests = lines;
    else return die(`malformed JSON in request file ${args.file}: ${wholeFileError.message}`, 1);
  }
  let idx = 0;
  for (const raw of requests) { idx++; await processRequest(core, raw, idx, state); }
  finish(state, idx);
}

function finish(state, count) {
  if (count === 0) {
    process.stderr.write('error: input held no requests\n');
    process.exit(1);
  }
  if (state.backendErrors > 0) process.exit(4);
  if (state.malformed > 0) process.exit(1);
  process.exit(0);
}

main().catch((e) => {
  process.stderr.write(`error: unexpected failure: ${e && e.stack ? e.stack : e}\n`);
  process.exit(4);
});
