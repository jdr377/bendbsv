#!/usr/bin/env node
// Sweep 14 Part B, JS lane: execute the shared export corpus through the
// public JS consumer surface (receiveUnsee op 60 / receivePrune op 63 /
// receiveDeepResurrect op 64 in the verified build's wallet.mjs).
// Expected decoded fields come from export-corpus.json (hand-derived from
// pinned BRC-155), decoded back with the surface's own RCV1 codec.
//
// Usage: node export_js_runner.mjs <wallet.mjs> <corpus.json> [--mutate <case-id>]
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const [walletPath, corpusPath, ...rest] = process.argv.slice(2);
const mutateAt = rest.indexOf('--mutate');
const mutateId = mutateAt >= 0 ? rest[mutateAt + 1] : null;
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
    next_index: Number(decoded.nextIndex),
    entries: decoded.entries.map((e) => ({
      index: Number(e.index),
      active: e.active,
      seen: e.seen.map((b) => Buffer.from(b).toString('utf8')),
    })),
  };
};

let failures = 0;
let tested = 0;
for (const c of corpus.cases) {
  tested += 1;
  const state = c.input_hex ? Uint8Array.from(Buffer.from(c.input_hex, 'hex')) : toBytes(c.input);
  let result;
  if (c.op === 'unsee') {
    result = wallet.receiveUnsee({ state, index: BigInt(c.index), outpoint: Buffer.from(c.outpoint, 'utf8') });
  } else if (c.op === 'prune') {
    result = wallet.receivePrune({
      state,
      staleFlags: Uint8Array.from(c.stale.map((b) => (b ? 1 : 0))),
      fundedFlags: Uint8Array.from(c.funded.map((b) => (b ? 1 : 0))),
      ingestion: c.ingestion,
    });
  } else if (c.op === 'deep') {
    result = wallet.receiveDeepResurrect({
      state, index: BigInt(c.index), funded: c.funded, ingestion: c.ingestion,
    });
  } else throw new Error(`unknown op ${c.op}`);

  let ok;
  let detail = '';
  if (c.expected_error) {
    ok = result.status === c.expected_error && !('state' in result);
    detail = `want status=${c.expected_error} got status=${result.status} state=${'state' in result ? 'present' : 'absent'}`;
  } else if (result.status !== 'ok') {
    ok = false;
    detail = `want ok got status=${result.status}`;
  } else {
    const expected = structuredClone(c.expected);
    if (mutateId === c.id) expected.entries[0].active = !expected.entries[0].active;
    const actual = fromBytes(result.state);
    ok = isDeepStrictEqual(actual, expected);
    detail = `want=${JSON.stringify(expected)} got=${JSON.stringify(actual)}`;
  }
  console.log(`${ok ? 'PASS' : 'FAIL'} x14-js-${c.id}${ok ? '' : ' ' + detail}`);
  if (!ok) failures += 1;
}
console.log(`EXPORT_JS tested=${tested} failures=${failures}`);
process.exitCode = failures ? 1 : 0;
