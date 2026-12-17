#!/usr/bin/env node
// Sweep 18 lane B, public JS lane on the fresh consumer build: the op-69
// incremental gap decision through wallet.mjs (GAP1 codec + receiveGap), plus
// the retained op-65 full-range recover and op-59 allocation baselines.
// Expected values are shared with the Bend and C lanes via w18_b_corpus.json.
//
// Usage: node w18_b_js_runner.mjs <wallet.mjs> <corpus.json>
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

function progressOut(p) {
  return {
    result: 'incomplete', done: p.done, next: p.done ? null : p.cursor.toString(),
    misses: p.done ? 0 : p.misses, hits: p.hits.map((h) => h.toString()),
  };
}

for (const c of corpus.cases) {
  if (!(c.lanes ?? []).includes('js')) continue;
  if (c.kind === 'gap') {
    let progress = new Uint8Array();
    c.steps.forEach((step, n) => {
      const observations = step.observations_hex
        ? Uint8Array.from(Buffer.from(step.observations_hex, 'hex'))
        : wallet.gapObservationBytes(step.observations);
      const r = wallet.receiveGap({
        state: toBytes(namedState(c)), force: c.force, progress,
        gapLimit: c.gap_limit, observations, frontier: BigInt(c.frontier),
      });
      let result;
      if (r.status !== 'ok') result = { result: 'rejected' };
      else if (r.decision === 'incomplete') { result = progressOut(wallet.decodeGapProgress(r.progress)); progress = r.progress; }
      else if (r.decision === 'recovered') result = { result: 'recovered', state: fromBytes(r.state) };
      else result = { result: 'refused' };
      console.log(JSON.stringify({ case: c.id, step: n, lane: 'js', result }));
    });
  } else if (c.kind === 'bad_gap') {
    let progress = wallet.gapProgressBytes({
      ...c.progress,
      cursor: BigInt(c.progress.cursor),
      hits: c.progress.hits.map((h) => BigInt(h)),
    });
    if (c.suffix_hex) progress = Uint8Array.from([...progress, ...Buffer.from(c.suffix_hex, 'hex')]);
    if (c.truncate) progress = progress.slice(0, progress.length - c.truncate);
    const r = wallet.receiveGap({
      state: toBytes(namedState(c)), force: c.force, progress,
      gapLimit: c.gap_limit, observations: wallet.gapObservationBytes(c.observations), frontier: BigInt(c.frontier),
    });
    const result = r.status !== 'ok' ? { result: 'rejected' } : { result: 'ACCEPTED', status: r.status };
    console.log(JSON.stringify({ case: c.id, step: 0, lane: 'js', result }));
  } else if (c.kind === 'recover') {
    const r = wallet.receiveRecover({
      state: toBytes(namedState(c)), force: c.force,
      counter: BigInt(c.counter), count: c.count,
    });
    const result = r.status !== 'ok' ? { result: 'rejected' }
      : !r.recovered ? { result: 'refused' }
        : { result: 'recovered', state: fromBytes(r.state) };
    console.log(JSON.stringify({ case: c.id, step: 0, lane: 'js', result }));
  } else if (c.kind === 'allocate') {
    const r = wallet.receiveAllocate(toBytes(namedState(c)));
    const result = r.status !== 'ok' ? { result: 'rejected' }
      : r.exhausted ? { result: 'exhausted' }
        : { index: r.index.toString(), state: fromBytes(r.state) };
    console.log(JSON.stringify({ case: c.id, step: 0, lane: 'js', result }));
  }
}
