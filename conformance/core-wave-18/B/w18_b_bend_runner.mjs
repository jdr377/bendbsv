#!/usr/bin/env node
// Sweep 18 lane B, compiled-Bend runner: the incremental gap decision
// (gap_begin / gap_fold / gap_decide) over
// pkgs/protocols/receive_discovery.bend, plus the retained full-range recover
// and allocation baselines. Expected values are hand-derived in
// w18_b_corpus.json.
//
// One JSON line per executed step:
//   {"case": "<id>", "step": <n>, "lane": "bend", "result": {...}}
//
// Usage: node w18_b_bend_runner.mjs <artifact.mjs> <corpus.json>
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
const namedState = (c) => corpus.states[c.state];

function incompleteOut(p) {
  return {
    result: 'incomplete', done: false, next: u64str(p.next),
    misses: Number(p.misses), hits: items(p.hits).map(u64str),
  };
}

for (const c of corpus.cases) {
  if (!(c.lanes ?? []).includes('bend')) continue;
  if (c.kind === 'gap') {
    let progress = bend.gap_begin(c.gap_limit);
    c.steps.forEach((step, n) => {
      progress = bend.gap_fold(progress, list(step.observations.map(observation)));
      const d = bend.gap_decide(toBendState(namedState(c)), c.force, progress, u64(c.frontier));
      let result;
      if (d.$ === 'GapIncomplete') { result = incompleteOut(d.progress); progress = d.progress; }
      else if (d.$ === 'GapRecovered') result = { result: 'recovered', state: fromBendState(d.state) };
      else if (d.$ === 'GapRefused') result = { result: 'refused' };
      else throw new Error(`malformed decision ${d.$}`);
      console.log(JSON.stringify({ case: c.id, step: n, lane: 'bend', result }));
    });
  } else if (c.kind === 'recover') {
    const r = bend.recover_full(toBendState(namedState(c)), c.force, u64(c.counter), c.count);
    const result = r.$ === 'None' ? { result: 'refused' } : { result: 'recovered', state: fromBendState(r.value) };
    console.log(JSON.stringify({ case: c.id, step: 0, lane: 'bend', result }));
  } else if (c.kind === 'allocate') {
    const o = bend.allocate_next(toBendState(namedState(c)));
    const result = o.$ === 'IndexExhausted' ? { result: 'exhausted' }
      : { index: u64str(o.index), state: fromBendState(o.state) };
    console.log(JSON.stringify({ case: c.id, step: 0, lane: 'bend', result }));
  }
}
