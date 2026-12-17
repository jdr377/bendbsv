#!/usr/bin/env node
// Sweep 18 lane A, compiled-Bend runner: incremental BRC-155 gap completion
// (gap_begin / gap_step / gap_fold / gap_decide) over
// pkgs/protocols/receive_discovery.bend. Expected values are hand-derived in
// w18_a_corpus.json, never read back from the implementation.
//
// One JSON line per executed case:
//   {"case": "<id>", "lane": "bend", "result": {...}}
//
// Usage: node w18_a_pure_runner.mjs <artifact.mjs> <corpus.json>
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [artifact, corpusPath] = process.argv.slice(2);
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
const u64 = (s) => {
  const b = BigInt(s);
  return { $: 'U64', lo: Number(b & 0xffffffffn), hi: Number(b >> 32n) };
};
const u64str = (v) => ((BigInt(v.hi) << 32n) | BigInt(v.lo)).toString();

const toBendState = (st) => ({
  $: 'ReceiptState',
  next_index: u64(st.next_index),
  entries: list(st.entries.map((e) => ({
    $: 'ReceiptEntry', index: u64(e.index), active: e.active,
    seen: list(e.seen.map((s) => list(Array.from(Buffer.from(s, 'utf8'))))),
  }))),
});
const fromBendState = (st) => ({
  next_index: u64str(st.next_index),
  entries: items(st.entries).map((e) => ({
    index: u64str(e.index), active: e.active,
    seen: items(e.seen).map((bs) => Buffer.from(items(bs)).toString('utf8')),
  })),
});

const observation = (name) => {
  if (name === 'empty') return { $: 'GapEmpty' };
  if (name === 'activity') return { $: 'GapActivity' };
  if (name === 'unavailable') return { $: 'GapUnavailable' };
  throw new Error(`unknown observation ${name}`);
};

function progressOut(p) {
  if (p.$ === 'GapScanning') {
    return {
      done: false, next: u64str(p.next), misses: Number(p.misses),
      hits: items(p.hits).map(u64str), stop: null,
    };
  }
  if (p.$ === 'GapStopped') {
    return {
      done: true, next: null, misses: 0,
      hits: items(p.hits).map(u64str), stop: u64str(p.stop),
    };
  }
  throw new Error(`malformed progress ${p.$}`);
}

function decisionOut(d) {
  if (d.$ === 'GapIncomplete') return { result: 'incomplete', ...progressOut(d.progress) };
  if (d.$ === 'GapRecovered') return { result: 'recovered', state: fromBendState(d.state) };
  if (d.$ === 'GapRefused') return { result: 'refused' };
  throw new Error(`malformed decision ${d.$}`);
}

const namedState = (c) => corpus.states[c.state];
const fundedList = (c) => list((c.funded ?? []).map((f) => f));
const obsList = (c) => list((c.observations ?? []).map(observation));

for (const c of corpus.cases) {
  let result;
  if (c.kind === 'gap_progress') {
    result = progressOut(bend.gap_fold(bend.gap_begin(c.gap_limit), obsList(c)));
  } else if (c.kind === 'gap_decide') {
    result = decisionOut(bend.gap_decide(toBendState(namedState(c)), c.force,
      bend.gap_fold(bend.gap_begin(c.gap_limit), obsList(c)), u64(c.frontier)));
  } else if (c.kind === 'gap_flags_decide') {
    // Legacy funded-flag entry point (List<Bool>), now strict about completion.
    const r = bend.recover_gap_scan(toBendState(namedState(c)), c.force,
      fundedList(c), c.gap_limit, u64(c.frontier));
    result = r.$ === 'None' ? { result: 'refused-or-incomplete' }
      : { result: 'recovered', state: fromBendState(r.value) };
  } else if (c.kind === 'recover') {
    const r = bend.recover_full(toBendState(namedState(c)), c.force, u64(c.counter), c.count);
    result = r.$ === 'None' ? { result: 'refused' } : { result: 'recovered', state: fromBendState(r.value) };
  } else {
    throw new Error(`unknown kind ${c.kind}`);
  }
  console.log(JSON.stringify({ case: c.id, lane: 'bend', result }));
}
