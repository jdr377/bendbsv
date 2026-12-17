#!/usr/bin/env node
// Sweep 19 GAP1 canonicality controls for op 69.
//
// The compiled bridge (wallet_core.mjs) is called directly, bypassing the
// wallet.mjs GAP1 helper, so a rejection proves the Bend boundary itself is
// strict. The public helper (wallet.decodeGapProgress) is checked separately
// for the same contract. Frames are built by this file's own encoder, not by
// wallet.gapProgressBytes, so a decoder bug cannot be hidden by a matching
// encoder bug.
//
// Usage: node check_gap_tags.mjs <consumer-build-dir>
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const build = resolve(process.argv[2] ?? '.');
const wallet = await import(pathToFileURL(resolve(build, 'js/esm/wallet.mjs')));
const core = (await import(pathToFileURL(resolve(build, 'js/esm/wallet_core.mjs')))).default;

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

function reply(frame) {
  const { code, payload } = callGap(frame);
  if (code !== 0) return { code, kind: 'rejected', payload };
  const tag = payload[0];
  if (tag === 2) return { code, kind: 'refused', payload };
  const len = payload[1] | (payload[2] << 8);
  if (payload.length !== 3 + len) throw new Error(`inexact reply length ${payload.length} != ${3 + len}`);
  const body = payload.subarray(3);
  if (tag === 0) return { code, kind: 'incomplete', progress: wallet.decodeGapProgress(body), payload };
  if (tag === 1) return { code, kind: 'recovered', state: body, payload };
  throw new Error(`bad reply tag ${tag}`);
}

function rejects(frame) {
  const { code, payload } = callGap(frame);
  if (code !== 1) return `expected status 1, got ${code}`;
  if (payload.length !== 0) return `expected empty output, got ${payload.length} bytes`;
  return true;
}

function accepts(frame, check) {
  const r = reply(frame);
  if (r.code !== 0) return `expected status 0, got ${r.code}`;
  return check(r);
}

function throws(fn, what) {
  try { fn(); } catch { return true; }
  return `expected ${what} to throw`;
}

// --- fixed case table -------------------------------------------------------
const hits8061 = Array.from({ length: 8061 }, (_, i) => BigInt(i));
const obs64 = new Uint8Array(64).fill(1);
const obs65 = new Uint8Array(65).fill(1);
const scanning3 = { tag: 0, cursor: 0n, misses: 0, gapLimit: 3, hits: [] };

const cases = [];
const add = (id, run) => cases.push({ id, run });

// valid controls: the 6/8/9 distinctions and a canonical stopped frame stay.
add('gap-incomplete-control', () => accepts({ progress: gap1(scanning3), observations: Uint8Array.of(0) }, (r) =>
  r.kind === 'incomplete' && r.progress.done === false && r.progress.cursor === 1n &&
  r.progress.misses === 1 && r.progress.gapLimit === 3 && r.progress.hits.length === 0));
add('gap-complete-control', () => accepts({
  progress: gap1({ tag: 0, cursor: 1n, misses: 1, gapLimit: 3, hits: [] }),
  observations: Uint8Array.of(0, 0),
}, (r) => r.kind === 'recovered' && Buffer.from(r.state.subarray(0, 4)).toString() === 'RCV1'));
add('gap-canonical-stopped-control', () => accepts({
  progress: gap1({ tag: 1, cursor: 0n, misses: 0, gapLimit: 0, hits: [] }),
  observations: Uint8Array.of(),
}, (r) => r.kind === 'recovered' && Buffer.from(r.state.subarray(0, 4)).toString() === 'RCV1'));
add('gap-canonical-stopped-refused-control', () => accepts({
  progress: gap1({ tag: 1, cursor: 3n, misses: 0, gapLimit: 0, hits: [0n, 2n] }),
  observations: Uint8Array.of(), frontier: 2n,
}, (r) => r.kind === 'refused'));
add('gap-hit-preserved-on-resume', () => accepts({
  progress: gap1({ tag: 0, cursor: 3n, misses: 0, gapLimit: 3, hits: [0n, 2n] }),
  observations: Uint8Array.of(1),
}, (r) => r.kind === 'incomplete' && r.progress.cursor === 4n && r.progress.misses === 0 &&
  r.progress.hits.length === 3 && r.progress.hits[0] === 0n && r.progress.hits[1] === 2n && r.progress.hits[2] === 3n));

// exact tags and canonical boundary fields.
add('gap-unknown-tag-2', () => rejects({ progress: gap1({ ...scanning3, tag: 2 }), observations: Uint8Array.of() }));
add('gap-unknown-tag-255', () => rejects({ progress: gap1({ ...scanning3, tag: 255 }), observations: Uint8Array.of() }));
add('gap-stopped-with-misses', () => rejects({ progress: gap1({ tag: 1, cursor: 4n, misses: 1, gapLimit: 3, hits: [] }), observations: Uint8Array.of() }));
add('gap-stopped-with-limit', () => rejects({ progress: gap1({ tag: 1, cursor: 4n, misses: 0, gapLimit: 3, hits: [] }), observations: Uint8Array.of() }));
add('gap-stopped-with-both-fields', () => rejects({ progress: gap1({ tag: 1, cursor: 4n, misses: 1, gapLimit: 3, hits: [] }), observations: Uint8Array.of() }));
add('gap-scanning-misses-equal-limit', () => rejects({ progress: gap1({ tag: 0, cursor: 4n, misses: 3, gapLimit: 3, hits: [] }), observations: Uint8Array.of() }));
add('gap-scanning-misses-over-limit', () => rejects({ progress: gap1({ tag: 0, cursor: 4n, misses: 4, gapLimit: 3, hits: [] }), observations: Uint8Array.of() }));
add('gap-scanning-zero-limit', () => rejects({ progress: gap1({ tag: 0, cursor: 0n, misses: 0, gapLimit: 0, hits: [] }), observations: Uint8Array.of() }));

// framing and exact end.
add('gap-bad-magic', () => rejects({ progress: Uint8Array.from([70, 65, 80, 49, 0, ...u64le(0n), ...u16le(0), ...u16le(3), ...u16le(0)]), observations: Uint8Array.of() }));
add('gap-truncated-cursor', () => rejects({ progress: gap1(scanning3).slice(0, 8), observations: Uint8Array.of() }));
add('gap-truncated-hit', () => rejects({ progress: gap1({ tag: 0, cursor: 0n, misses: 0, gapLimit: 3, hits: [0n] }).slice(0, -1), observations: Uint8Array.of() }));
add('gap-trailing-byte', () => rejects({ progress: Uint8Array.from([...gap1(scanning3), 0]), observations: Uint8Array.of() }));

// unknown observation bytes.
add('gap-observation-3', () => rejects({ progress: gap1(scanning3), observations: Uint8Array.of(3) }));
add('gap-observation-255', () => rejects({ progress: gap1(scanning3), observations: Uint8Array.of(255) }));

// resumed-chunk representability: 65021 is the last GAP1 body that fits the
// consumer reply budget; one more hit crosses it (and would wrap the u16
// blob length long before the u16 hit count).
add('gap-resume-body-at-budget', () => accepts({
  progress: gap1({ tag: 0, cursor: 8061n, misses: 0, gapLimit: 3, hits: hits8061 }),
  observations: obs64,
}, (r) => r.kind === 'incomplete' && r.progress.hits.length === 8125 &&
  r.progress.hits[8124] === 8124n && r.payload.length === 65022));
add('gap-resume-body-over-budget', () => rejects({
  progress: gap1({ tag: 0, cursor: 8061n, misses: 0, gapLimit: 3, hits: hits8061 }),
  observations: obs65,
}));

// public helper alignment (same contract, independent of op 69).
add('helper-canonical-stopped', () => {
  const p = wallet.decodeGapProgress(gap1({ tag: 1, cursor: 9n, misses: 0, gapLimit: 0, hits: [1n, 4n] }));
  return p.done === true && p.cursor === 9n && p.hits.length === 2 || 'canonical stopped did not decode';
});
add('helper-stopped-with-fields', () => throws(() => wallet.decodeGapProgress(gap1({ tag: 1, cursor: 9n, misses: 1, gapLimit: 3 })), 'stopped with fields'));
add('helper-scanning-at-limit', () => throws(() => wallet.decodeGapProgress(gap1({ tag: 0, cursor: 9n, misses: 3, gapLimit: 3 })), 'scanning at limit'));
add('helper-unknown-tag', () => throws(() => wallet.decodeGapProgress(gap1({ ...scanning3, tag: 2 })), 'unknown tag'));
add('helper-trailing', () => throws(() => wallet.decodeGapProgress(Uint8Array.from([...gap1(scanning3), 0])), 'trailing byte'));
add('helper-truncated', () => throws(() => wallet.decodeGapProgress(gap1(scanning3).slice(0, -1)), 'truncated hit'));

// --- run --------------------------------------------------------------------
let failed = 0;
for (const c of cases) {
  let outcome;
  try { outcome = c.run(); } catch (e) { outcome = `threw ${e && e.message}`; }
  const ok = outcome === true;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${c.id}${ok ? '' : ' ' + outcome}`);
  if (!ok) failed += 1;
}
const denominator = cases.length;
if (failed !== 0) {
  console.log(`W19_GAP_TAGS_JS_FAIL ${failed}/${denominator}`);
  process.exitCode = 1;
} else {
  console.log(`W19_GAP_TAGS_JS_OK ${denominator}/${denominator} max-gap1=${MAX_GAP1_BYTES}`);
}
