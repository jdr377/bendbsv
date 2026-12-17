#!/usr/bin/env node
// Sweep 19 GAP1 canonicality controls for op 69.
//
// One shared raw-frame corpus (gap_frames.json) is driven through two
// boundaries here:
//   * the public JS helper wallet.decodeGapProgress;
//   * the compiled bridge wallet_core.mjs called directly, bypassing that
//     helper, so a rejection proves the Bend boundary itself is strict.
// The C lane (check_gap_tags.c) consumes the same corpus through host.c and
// the wallet worker.
//
// Usage: node check_gap_tags.mjs <consumer-build-dir> [gap_frames.json]
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const build = resolve(process.argv[2] ?? '.');
const corpusPath = resolve(process.argv[3] ?? resolve(HERE, 'gap_frames.json'));
const wallet = await import(pathToFileURL(resolve(build, 'js/esm/wallet.mjs')));
const core = (await import(pathToFileURL(resolve(build, 'js/esm/wallet_core.mjs')))).default;
const corpus = JSON.parse(readFileSync(corpusPath, 'utf8'));

const OP_WALLET_RECEIVE_GAP = 69;
const MAX_GAP1_BYTES = 65021;

// --- independent wire helpers ------------------------------------------------
const u16le = (v) => [v & 0xff, (v >> 8) & 0xff];
const u32le = (v) => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
const u64le = (v) => {
  const out = [];
  let x = BigInt(v);
  for (let i = 0; i < 8; ++i) { out.push(Number(x & 0xffn)); x >>= 8n; }
  return out;
};
const hexBytes = (hex) => Uint8Array.from(hex.match(/../g)?.map((h) => parseInt(h, 16)) ?? []);
const toHex = (bytes) => Buffer.from(bytes).toString('hex');

function gap1({ tag = 0, cursor = 0n, misses = 0, gapLimit = 0, hits = [] } = {}) {
  const out = [71, 65, 80, 49, tag, ...u64le(cursor), ...u16le(misses), ...u16le(gapLimit), ...u16le(hits.length)];
  for (const h of hits) out.push(...u64le(h));
  return Uint8Array.from(out);
}

const emptyState = () => Uint8Array.from([82, 67, 86, 49, ...u64le(0n), ...u16le(0)]);

const bendList = (items) => {
  let tail = { $: 'Nil' };
  for (let i = items.length - 1; i >= 0; --i) tail = { $: 'Con', head: items[i], tail };
  return tail;
};
const bytesList = (bytes) => bendList([...bytes]);

function drain(node) {
  const out = [];
  let cur = node;
  while (cur && cur.$ === 'Con') { out.push(cur.head); cur = cur.tail; }
  if (!cur || cur.$ !== 'Nil') return null;
  return Uint8Array.from(out);
}

function evalRaw(fields) {
  const wire = [Uint8Array.of(66, 83, 86, OP_WALLET_RECEIVE_GAP), ...fields];
  const value = core.wallet_eval(bendList(wire.map(bytesList)));
  if (!value || value.$ !== 'Con') return { code: null, payload: new Uint8Array() };
  return { code: value.head, payload: drain(value.tail) ?? new Uint8Array() };
}

function callGap({ progress, observations, state = emptyState(), force = false, gapLimit = 3, frontier = 0n }) {
  return evalRaw([state, Uint8Array.of(force ? 1 : 0), progress, Uint8Array.from(u32le(gapLimit)),
    observations, Uint8Array.from(u64le(frontier))]);
}

// Reply payload after the status element: [0][u16 len][GAP1] |
// [1][u16 len][RCV1] | [2].
function splitReply({ code, payload }) {
  if (code !== 0) return { code, kind: 'reject', payload };
  const tag = payload[0];
  if (tag === 2) return { code, kind: 'refused', payload };
  const len = payload[1] | (payload[2] << 8);
  if (payload.length !== 3 + len) throw new Error(`inexact reply length ${payload.length} != ${3 + len}`);
  const body = payload.subarray(3);
  if (tag === 0) return { code, kind: 'incomplete', progress: wallet.decodeGapProgress(body), body, payload };
  if (tag === 1) return { code, kind: 'recovered', state: body, payload };
  throw new Error(`bad reply tag ${tag}`);
}

function checkCase(c) {
  const progress = hexBytes(c.progress_hex);
  const observations = hexBytes(c.observations_hex);
  const frame = { progress, observations, gapLimit: c.gap_limit, frontier: BigInt(c.frontier), force: c.force };

  // Boundary 1: public helper.
  let helper = 'n/a';
  if (c.helper !== 'n/a') {
    try { wallet.decodeGapProgress(progress); helper = 'decodes'; }
    catch { helper = 'throws'; }
    if (helper !== c.helper) return `helper ${helper} != ${c.helper}`;
  }

  // Boundary 2: compiled bridge, bypassing the helper.
  const r = splitReply(callGap(frame));
  const e = c.expect;
  if (e.kind === 'reject') {
    if (r.kind !== 'reject' || r.code !== 1) return `core accepted (${r.kind} ${r.code})`;
    if (r.payload.length !== 0) return `core returned ${r.payload.length} output bytes`;
  } else if (e.kind === 'incomplete') {
    if (r.kind !== 'incomplete') return `core ${r.kind} != incomplete`;
    const p = r.progress;
    if (p.done || p.cursor.toString() !== e.cursor || p.misses !== e.misses ||
        p.gapLimit !== e.gap_limit || JSON.stringify(p.hits.map(String)) !== JSON.stringify(e.hits)) {
      return `progress ${JSON.stringify({ done: p.done, cursor: String(p.cursor), misses: p.misses, gapLimit: p.gapLimit, hits: p.hits.map(String) })}`;
    }
  } else if (e.kind === 'recovered') {
    if (r.kind !== 'recovered') return `core ${r.kind} != recovered`;
    if (toHex(r.state) !== e.state_hex) return `state ${toHex(r.state)} != ${e.state_hex}`;
  } else {
    if (r.kind !== 'refused' || r.payload.length !== 1) return `core ${r.kind} != refused`;
  }
  return { helper, core: r.kind };
}

// --- fixed case table: shared corpus + programmatic body-budget boundary -----
let failed = 0;
let total = 0;
const observed = [];
for (const c of corpus.cases) {
  total += 1;
  let outcome;
  try { outcome = checkCase(c); } catch (err) { outcome = `threw ${err && err.message}`; }
  const ok = typeof outcome === 'object';
  observed.push({ id: c.id, expect: c.expect, actual: outcome });
  console.log(`${ok ? 'PASS' : 'FAIL'} ${c.id} helper=${ok ? outcome.helper : '?'} core=${ok ? outcome.core : '-'}${ok ? '' : ' ' + outcome}`);
  if (!ok) failed += 1;
}

// One resumed chunk at the 65021-byte ABI budget and one over it. 8061 hits
// are 64507 bytes; each activity observation appends one 8-byte hit.
const hits8061 = Array.from({ length: 8061 }, (_, i) => BigInt(i));
function budgetCase(id, obsLen, wantHits) {
  total += 1;
  const r = splitReply(callGap({
    progress: gap1({ tag: 0, cursor: 8061n, misses: 0, gapLimit: 3, hits: hits8061 }),
    observations: new Uint8Array(obsLen).fill(1),
  }));
  const ok = wantHits === null
    ? r.kind === 'reject' && r.code === 1 && r.payload.length === 0
    : r.kind === 'incomplete' && r.progress.hits.length === wantHits &&
      r.progress.hits[wantHits - 1] === BigInt(wantHits - 1) && r.payload.length === 65022;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${wantHits === null ? 'rejected' : `hits=${wantHits} reply=${r.payload.length}`}`);
  if (!ok) failed += 1;
}
budgetCase('b-resume-body-at-budget', 64, 8125);
budgetCase('b-resume-body-over-budget', 65, null);

// A stopped collection publishes one 11-byte RCV1 entry per hit. 5909 hits
// give a 65013-byte state (65016-byte reply); 5910 would be 65024 and is
// rejected rather than wrapping the u16 blob length.
function stateBudgetCase(id, nHits, wantBodyLen) {
  total += 1;
  const hits = Array.from({ length: nHits }, (_, i) => BigInt(i));
  const r = splitReply(callGap({
    progress: gap1({ tag: 1, cursor: BigInt(nHits), misses: 0, gapLimit: 0, hits }),
    observations: new Uint8Array(), frontier: BigInt(nHits),
  }));
  const ok = wantBodyLen === null
    ? r.kind === 'reject' && r.code === 1 && r.payload.length === 0
    : r.kind === 'recovered' && r.state.length === wantBodyLen && toHex(r.state.slice(0, 4)) === '52435631';
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${wantBodyLen === null ? 'rejected' : `state=${r.state?.length} reply=${r.payload.length}`}`);
  if (!ok) failed += 1;
}
stateBudgetCase('b-recovered-state-at-budget', 5909, 65013);
stateBudgetCase('b-recovered-state-over-budget', 5910, null);

// Comparator sensitivity: a mutated expectation must not match the observed row.
const control = observed.find((o) => o.id === 'v-prefix-8');
const mutated = { ...control.expect, kind: 'recovered' };
const controlOk = control && JSON.stringify(control.expect) !== JSON.stringify(mutated) &&
  JSON.stringify(control.actual) !== JSON.stringify(mutated);
console.log(`${controlOk ? 'PASS' : 'FAIL'} CONTROL mutated-expectation-rejected`);
if (!controlOk) failed += 1;

if (failed !== 0) {
  console.log(`W19_GAP_TAGS_JS_FAIL ${failed}/${total}`);
  process.exitCode = 1;
} else {
  console.log(`W19_GAP_TAGS_JS_OK ${total}/${total} max-gap1=${MAX_GAP1_BYTES} frames=${corpus.cases.length}`);
}
