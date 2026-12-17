#!/usr/bin/env node
// Sweep 15 lane B, public JS lane: op 59 receiveAllocate / op 65 receiveRecover
// from the verified build's wallet.mjs. Expected values are hand-derived from
// pinned BRC-155 lines 65/71 (corpus.json); this runner only decodes replies
// and normalizes statuses.
//
// Usage: node b_js_runner.mjs <wallet.mjs> <corpus.json>
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [walletPath, corpusPath] = process.argv.slice(2);
const wallet = await import(pathToFileURL(walletPath));
const corpus = JSON.parse(readFileSync(corpusPath, 'utf8'));

const toBytes = (st) => wallet.receiptStateBytes({
  nextIndex: BigInt(st.next_index),
  entries: st.entries.map((e) => ({
    index: BigInt(e.index),
    active: e.active,
    seen: e.seen.map((s) => Buffer.from(s, 'utf8')),
  })),
});
const fromBytes = (bytes) => {
  const decoded = wallet.decodeReceiptState(bytes);
  return {
    next_index: decoded.nextIndex.toString(),
    entries: decoded.entries.map((e) => ({
      index: e.index.toString(),
      active: e.active,
      seen: e.seen.map((b) => Buffer.from(b).toString('utf8')),
    })),
  };
};

for (const c of corpus.cases) {
  const state = c.input_hex
    ? Uint8Array.from(Buffer.from(c.input_hex, 'hex'))
    : toBytes(c.input);
  let result;
  if (c.op === 'alloc') {
    const r = wallet.receiveAllocate(state);
    if (r.status !== 'ok') result = { result: 'malformed', status: r.status };
    else if (r.exhausted) result = { result: 'exhausted' };
    else result = { result: 'allocated', index: r.index.toString(), state: fromBytes(r.state) };
  } else {
    const r = wallet.receiveRecover({
      state, force: c.force, counter: BigInt(c.counter), count: c.count,
    });
    if (r.status !== 'ok') result = { result: 'malformed', status: r.status };
    else if (!r.recovered) result = { result: 'refused' };
    else result = { result: 'recovered', state: fromBytes(r.state) };
  }
  console.log(JSON.stringify({ case: c.id, lane: 'js', result }));
}
