#!/usr/bin/env node
// Sweep 16 lane B, public JS lane: op 65 receiveRecover from the verified
// build's wallet.mjs. Only recover cases run here; gap scan has no ABI.
// Expected values are hand-derived from pinned BRC-155 line 71.
//
// Usage: node b16_js_runner.mjs <wallet.mjs> <corpus.json>
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [walletPath, corpusPath] = process.argv.slice(2);
const wallet = await import(pathToFileURL(walletPath));
const corpus = JSON.parse(readFileSync(corpusPath, 'utf8'));

const toBytes = (st) => wallet.receiptStateBytes({
  nextIndex: BigInt(st.next_index),
  entries: st.entries.map((e) => ({
    index: BigInt(e.index), active: e.active,
    seen: e.seen.map((s) => Buffer.from(s, 'utf8')),
  })),
});
const fromBytes = (bytes) => {
  const decoded = wallet.decodeReceiptState(bytes);
  return {
    next_index: decoded.nextIndex.toString(),
    entries: decoded.entries.map((e) => ({
      index: e.index.toString(), active: e.active,
      seen: e.seen.map((b) => Buffer.from(b).toString('utf8')),
    })),
  };
};

for (const c of corpus.cases) {
  if (c.kind !== 'recover') continue;
  if (c.lanes && !c.lanes.includes('js')) continue;
  const state = c.input_hex
    ? Uint8Array.from(Buffer.from(c.input_hex, 'hex'))
    : toBytes(c.input);
  const r = wallet.receiveRecover({ state, force: c.force, counter: BigInt(c.counter), count: c.count });
  let result;
  if (r.status !== 'ok') result = { result: 'malformed', status: r.status };
  else if (!r.recovered) result = { result: 'refused' };
  else result = { result: 'recovered', state: fromBytes(r.state) };
  console.log(JSON.stringify({ case: c.id, lane: 'js', result }));
}
