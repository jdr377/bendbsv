#!/usr/bin/env node
// Sweep 14 Part B, Bend lane: execute the shared export corpus against the
// pure compiled-Bend transitions (unsee / prune_state / deep_resurrect in
// pkgs/protocols/receive_discovery.bend, compiled via scripts/conformance.py
// --prepare-artifact). Expected decoded fields come from export-corpus.json,
// derived by hand from pinned BRC-155 lines 67/68/70.
//
// Usage: node export_bend_runner.mjs <artifact.mjs> <corpus.json> [--mutate <case-id>]
// --mutate flips entries[0].active in that case's expected state; the run
// must then fail on exactly that case.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const [artifact, corpusPath, ...rest] = process.argv.slice(2);
const mutateAt = rest.indexOf('--mutate');
const mutateId = mutateAt >= 0 ? rest[mutateAt + 1] : null;
const bend = (await import(pathToFileURL(artifact))).default;
const corpus = JSON.parse(readFileSync(corpusPath, 'utf8'));

function list(values) {
  return Array.from(values).reduceRight((tail, head) => ({ $: 'Con', head, tail }), { $: 'Nil' });
}
function items(xs) {
  const values = [];
  while (xs && xs.$ === 'Con') { values.push(xs.head); xs = xs.tail; }
  if (!xs || xs.$ !== 'Nil') throw new Error('malformed Bend list');
  return values;
}
const u64 = (n) => ({ $: 'U64', lo: n >>> 0, hi: Math.floor(n / 2 ** 32) });
const u64num = (v) => (typeof v === 'number' ? v : v.lo + v.hi * 2 ** 32);
const boolVal = (v) => (typeof v === 'boolean' ? v : v?.$ === 'True');
const bytesOf = (s) => Array.from(Buffer.from(s, 'utf8'));
const strOf = (bs) => Buffer.from(bs, 'utf8').toString('utf8');
const ingestionOf = (n) => ({
  0: { $: 'VerificationFailed' },
  1: { $: 'PersistenceFailed' },
  2: { $: 'InternalizedDurably' },
}[n]);

const toBendState = (st) => ({
  $: 'ReceiptState',
  next_index: u64(st.next_index),
  entries: list(st.entries.map((e) => ({
    $: 'ReceiptEntry',
    index: u64(e.index),
    active: e.active,
    seen: list(e.seen.map((s) => list(bytesOf(s)))),
  }))),
});

const fromBendState = (st) => ({
  next_index: u64num(st.next_index),
  entries: items(st.entries).map((e) => ({
    index: u64num(e.index),
    active: boolVal(e.active),
    seen: items(e.seen).map((bs) => strOf(items(bs))),
  })),
});

let failures = 0;
let tested = 0;
for (const c of corpus.cases) {
  if (c.input_hex) {
    console.log(`SKIP x14-bend-${c.id} byte-decode-malformed-not-in-pure-lane`);
    continue;
  }
  tested += 1;
  const expected = structuredClone(c.expected);
  if (mutateId === c.id) expected.entries[0].active = !expected.entries[0].active;
  const state = toBendState(c.input);
  let actual;
  if (c.op === 'unsee') actual = fromBendState(bend.unsee(state, u64(c.index), list(bytesOf(c.outpoint))));
  else if (c.op === 'prune') actual = fromBendState(bend.prune_state(state, list(c.stale), list(c.funded), ingestionOf(c.ingestion)));
  else if (c.op === 'deep') actual = fromBendState(bend.deep_resurrect(state, u64(c.index), c.funded, ingestionOf(c.ingestion)));
  else throw new Error(`unknown op ${c.op}`);
  const ok = isDeepStrictEqual(actual, expected);
  console.log(`${ok ? 'PASS' : 'FAIL'} x14-bend-${c.id}${ok ? '' : ` want=${JSON.stringify(expected)} got=${JSON.stringify(actual)}`}`);
  if (!ok) failures += 1;
}
console.log(`EXPORT_BEND tested=${tested} failures=${failures}`);
process.exitCode = failures ? 1 : 0;
