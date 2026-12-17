#!/usr/bin/env node
// Sweep 17 lane B, compiled-Bend lane: sparse gap recovery (recover_gap /
// recover_gap_scan), full-range recover, allocation and discover over
// pkgs/protocols/receive_discovery.bend, compiled via
// scripts/conformance.py --prepare-artifact.
//
// Expected values come from recovery-corpus.json, hand-derived from the pin.
// One JSON line per executed case:
//   {"case": "<id>", "lane": "bend", "result": {...}}
//
// Usage: node w17_b_pure_runner.mjs <artifact.mjs> <corpus.json>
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
const bytesOf = (s) => Array.from(Buffer.from(s, 'utf8'));
const strOf = (bs) => Buffer.from(bs, 'utf8').toString('utf8');
const ingestion = (name) => ({ $: name });

const toBendState = (st) => ({
  $: 'ReceiptState',
  next_index: u64(st.next_index),
  entries: list(st.entries.map((e) => ({
    $: 'ReceiptEntry', index: u64(e.index), active: e.active,
    seen: list(e.seen.map((s) => list(bytesOf(s)))),
  }))),
});
const fromBendState = (st) => ({
  next_index: u64str(st.next_index),
  entries: items(st.entries).map((e) => ({
    index: u64str(e.index), active: e.active,
    seen: items(e.seen).map((bs) => strOf(items(bs))),
  })),
});
const namedState = (c) => corpus.states[c.state];

for (const c of corpus.cases) {
  let result;
  if (c.kind === 'recover') {
    const r = bend.recover_full(toBendState(namedState(c)), c.force, u64(c.counter), c.count);
    result = r.$ === 'None' ? { result: 'refused' } : { result: 'recovered', state: fromBendState(r.value) };
  } else if (c.kind === 'gap_recover') {
    const hits = items(bend.gap_scan(list(c.funded), c.gap_limit)).map(u64str);
    const r = bend.recover_gap_scan(toBendState(namedState(c)), c.force, list(c.funded), c.gap_limit, u64(c.frontier));
    result = r.$ === 'None' ? { result: 'refused', hits } : { result: 'recovered', hits, state: fromBendState(r.value) };
  } else if (c.kind === 'gap_recover_direct') {
    const r = bend.recover_gap(toBendState(namedState(c)), c.force, list(c.indexes.map(u64)), u64(c.frontier));
    result = r.$ === 'None' ? { result: 'refused' } : { result: 'recovered', state: fromBendState(r.value) };
  } else if (c.kind === 'allocate') {
    const o = bend.allocate_next(toBendState(namedState(c)));
    result = o.$ === 'IndexExhausted' ? { result: 'exhausted' }
      : { index: u64str(o.index), state: fromBendState(o.state) };
  } else if (c.kind === 'compose') {
    let state = toBendState(namedState({ state: c.recover.state }));
    const rec = bend.recover_full(state, c.recover.force, u64(c.recover.counter), c.recover.count);
    if (rec.$ === 'None') throw new Error(`${c.id}: unexpected refusal`);
    state = rec.value;
    let allocated = null;
    for (const step of c.steps) {
      if (step.op === 'alloc') {
        const o = bend.allocate_next(state);
        allocated = u64str(o.index);
        state = o.state;
      } else if (step.op === 'discover') {
        state = bend.discover(state, u64(step.index), list(bytesOf(step.outpoint)), ingestion(step.ingestion));
      } else {
        throw new Error(`unknown step ${step.op}`);
      }
    }
    result = { allocated, state: fromBendState(state) };
  } else {
    continue; // js-only kinds
  }
  console.log(JSON.stringify({ case: c.id, lane: 'bend', result }));
}
