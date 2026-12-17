#!/usr/bin/env node
// Sweep 17 lane B, public JS lane on the verified build: RCV1 roundtrip of
// sparse receipt state, allocation on sparse state (op 59), and full-range
// recover (op 65). The sparse gap-recovery decision itself has no ABI in this
// build; that gap is recorded, never substituted by op 65.
//
// Usage: node w17_b_js_runner.mjs <wallet.mjs> <corpus.json>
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
const namedState = (c) => corpus.states[c.state];

for (const c of corpus.cases) {
  if (!(c.lanes ?? []).includes('js')) continue;
  let result;
  if (c.kind === 'roundtrip') {
    result = { result: 'roundtrip', state: fromBytes(toBytes(namedState(c))) };
  } else if (c.kind === 'allocate') {
    const r = wallet.receiveAllocate(toBytes(namedState(c)));
    result = r.status !== 'ok' ? { result: 'error', status: r.status }
      : r.exhausted ? { result: 'exhausted' }
        : { index: r.index.toString(), state: fromBytes(r.state) };
  } else if (c.kind === 'bridge_bad') {
    const good = toBytes(namedState(c));
    const bad = c.suffix_hex
      ? Uint8Array.from([...good, ...Buffer.from(c.suffix_hex, 'hex')])
      : good.slice(0, good.length - c.truncate);
    let decodeThrew = false;
    try { wallet.decodeReceiptState(bad); } catch { decodeThrew = true; }
    const alloc = wallet.receiveAllocate(bad);
    const accepted = !decodeThrew || alloc.status === 'ok';
    result = accepted
      ? { result: 'ACCEPTED', decode_threw: decodeThrew, allocate_status: alloc.status }
      : { result: 'rejected' };
  } else if (c.kind === 'recover') {
    const r = wallet.receiveRecover({
      state: toBytes(namedState(c)), force: c.force,
      counter: BigInt(c.counter), count: c.count,
    });
    result = r.status !== 'ok' ? { result: 'malformed', status: r.status }
      : !r.recovered ? { result: 'refused' }
        : { result: 'recovered', state: fromBytes(r.state) };
  } else {
    continue;
  }
  console.log(JSON.stringify({ case: c.id, lane: 'js', result }));
}
