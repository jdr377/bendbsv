#!/usr/bin/env node
/* Track D consumer-JS lane: built @bendbsv/core consumer.mjs against
 * bridge_vectors.json (identical bytes to the C lane).
 * Usage: node consumer_check.mjs <consumer.mjs path> <bridge_vectors.json> */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [consumerPath, vectorsPath] = process.argv.slice(2);
if (!consumerPath) { console.error('usage: node consumer_check.mjs <consumer.mjs> <bridge_vectors.json>'); process.exit(2); }
let c;
try { c = await import(pathToFileURL(resolve(consumerPath))); }
catch (e) { console.log(`FAIL harness cannot-import-consumer ${String(e && e.message || e).slice(0, 200)}`); console.log('RESULT fail'); process.exit(1); }
for (const fn of ['p2pkhAddressEncode', 'p2pkhAddressDecode', 'p2pkhLockingScriptToAddress']) {
  if (typeof c[fn] !== 'function') { console.log(`FAIL harness missing-export-${fn}`); console.log('RESULT fail'); process.exit(1); }
}
const hex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => Uint8Array.from(Buffer.from(h || '', 'hex'));

function run(row) {
  if (row.op === 'encode') {
    const r = c.p2pkhAddressEncode(fromHex(row.hash_hex), row.network);
    return { status: r.status, address: r.address };
  }
  if (row.op === 'decode') {
    const r = row.network == null
      ? c.p2pkhAddressDecode(row.address)
      : c.p2pkhAddressDecode(row.address, row.network);
    if (r.status !== 'ok') return { status: r.status };
    return { status: 'ok', network: r.network, hash_hex: hex(r.pubKeyHash), script_hex: hex(r.lockingScript) };
  }
  if (row.op === 'script_to_address') {
    const r = c.p2pkhLockingScriptToAddress(fromHex(row.script_hex), row.network);
    return { status: r.status, address: r.address };
  }
  return { status: `unknown-op-${row.op}` };
}

const data = JSON.parse(readFileSync(vectorsPath || new URL('./bridge_vectors.json', import.meta.url), 'utf8'));
let failed = 0;
for (const row of data.vectors) {
  let err = null;
  try {
    const got = run(row);
    for (const k of Object.keys(row.expected)) if (got[k] !== row.expected[k]) { err = `field ${k}: expected ${row.expected[k]}, got ${got[k]}`; break; }
  } catch (e) { err = `threw:${String(e && e.message || e).slice(0, 200)}`; }
  if (err === null) console.log(`PASS ${row.id}`);
  else { console.log(`FAIL ${row.id} ${err}`); failed++; }
}
console.log(failed === 0 ? 'RESULT ok' : 'RESULT fail');
process.exit(failed === 0 ? 0 : 1);
