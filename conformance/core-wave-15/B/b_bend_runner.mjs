#!/usr/bin/env node
// Sweep 15 lane B, compiled-Bend lane: op 59 allocation (allocate_next) and
// op 65 full-range recovery (recover_full) of
// pkgs/protocols/receive_discovery.bend, compiled via
// scripts/conformance.py --prepare-artifact.
//
// Expected decoded fields come from corpus.json, derived by hand from pinned
// BRC-155 lines 65/71. One JSON line per executed case:
//   {"case": "<id>", "lane": "bend", "result": {...}}
//
// Usage: node b_bend_runner.mjs <artifact.mjs> <corpus.json>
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
  next_index: u64str(st.next_index),
  entries: items(st.entries).map((e) => ({
    index: u64str(e.index),
    active: e.active,
    seen: items(e.seen).map((bs) => strOf(items(bs))),
  })),
});

for (const c of corpus.cases) {
  if (c.input_hex) continue; // pure lane has no byte-decode boundary
  let result;
  if (c.op === 'alloc') {
    const o = bend.allocate_next(toBendState(c.input));
    result = o.$ === 'IndexExhausted'
      ? { result: 'exhausted' }
      : { result: 'allocated', index: u64str(o.index), state: fromBendState(o.state) };
  } else {
    const r = bend.recover_full(toBendState(c.input), c.force, u64(c.counter), c.count);
    result = r.$ === 'None'
      ? { result: 'refused' }
      : { result: 'recovered', state: fromBendState(r.value) };
  }
  console.log(JSON.stringify({ case: c.id, lane: 'bend', result }));
}
