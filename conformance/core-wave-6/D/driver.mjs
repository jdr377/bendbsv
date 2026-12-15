#!/usr/bin/env node
/* Track D (bsv-av1e.30) Bend-ESM driver: compiled pkgs/script/address.bend
 * artifact exercised against frozen fixtures.jsonl (independent Python
 * expectations; see generate_fixtures.py). Host conversions only.
 * Usage: node driver.mjs <artifact.mjs> <fixtures.jsonl>
 * Prints PASS/FAIL per row + RESULT ok|fail; exit 0 iff all pass. */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [artifact, fixturePath] = process.argv.slice(2);
if (!artifact || !fixturePath) { console.error('usage: node driver.mjs <artifact.mjs> <fixtures.jsonl>'); process.exit(2); }
let lib;
try { lib = (await import(pathToFileURL(resolve(artifact)))).default; }
catch (e) { console.log(`FAIL harness cannot-import-artifact ${String(e && e.message || e).slice(0, 200)}`); console.log('RESULT fail'); process.exit(1); }
for (const fn of ['p2pkh_address', 'decode_p2pkh_address', 'decode_p2pkh_address_for_network', 'p2pkh_address_of_script', 'p2pkh_lock_bytes_of_address_for_network']) {
  if (typeof lib[fn] !== 'function') { console.log(`FAIL harness missing-export-${fn}`); console.log('RESULT fail'); process.exit(1); }
}

const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l };
const uncons = (l) => { const out = []; while (l && l.$ === 'Con') { out.push(l.head); l = l.tail; } if (!l || l.$ !== 'Nil') throw new Error('bad list'); return out; };
const hexBytes = (hex) => cons(Array.from(Buffer.from(hex || '', 'hex')));
const bytesHex = (l) => Buffer.from(uncons(l)).toString('hex');
function bendString(v) {
  if (typeof v === 'string') return v;
  let out = ''; let cur = v;
  while (cur && cur.$ === 'SCon') {
    const h = cur.head;
    out += String.fromCodePoint(typeof h === 'number' ? h : h.value);
    cur = cur.tail;
  }
  if (!cur || cur.$ !== 'SNil') throw new Error(`bad Bend string ${JSON.stringify(v)?.slice(0, 120)}`);
  return out;
}
const network = (n) => ({ $: n === 'testnet' ? 'Testnet' : 'Mainnet' });
const netName = (v) => v.$ === 'Testnet' ? 'testnet' : v.$ === 'Mainnet' ? 'mainnet' : `?${v.$}`;
const hashHexOf = (h) => bytesHex(h.bytes ?? h);

function outcome(row) {
  let res;
  if (row.op === 'encode') res = lib.p2pkh_address(network(row.network), hexBytes(row.hash_hex));
  else if (row.op === 'encode_raw') res = lib.p2pkh_address(network(row.network), cons(row.hash_ints));
  else if (row.op === 'decode') {
    const dec = row.network == null
      ? lib.decode_p2pkh_address(row.address)
      : lib.decode_p2pkh_address_for_network(network(row.network), row.address);
    if (dec.$ === 'Fail') return { error: dec.error.$ };
    if (dec.$ !== 'Done') return { error: `bad-result-${dec.$}` };
    const lock = lib.p2pkh_lock_bytes_of_address_for_network(network(netName(dec.value.network)), row.address);
    if (lock.$ !== 'Done') return { error: `lock-${lock.error?.$}` };
    return { status: 'ok', network: netName(dec.value.network), hash_hex: hashHexOf(dec.value.hash), script_hex: bytesHex(lock.value) };
  } else if (row.op === 'script_to_address') {
    res = lib.p2pkh_address_of_script(network(row.network), hexBytes(row.script_hex));
    if (res.$ === 'Fail') return { error: res.error.$ };
    if (res.$ !== 'Done') return { error: `bad-result-${res.$}` };
    return { status: 'ok', address: bendString(res.value) };
  } else if (row.op === 'roundtrip') {
    const lock = lib.p2pkh_lock_bytes_of_address_for_network(network(row.network), row.address);
    if (lock.$ === 'Fail') return { error: lock.error.$ };
    if (lock.$ !== 'Done') return { error: `bad-result-${lock.$}` };
    const script = lock.value;
    const back = lib.p2pkh_address_of_script(network(row.network), script);
    if (back.$ !== 'Done') return { error: `back-${back.error?.$}` };
    return { status: 'ok', address: bendString(back.value), script_hex: bytesHex(script) };
  } else return { error: `unknown-op-${row.op}` };
  // encode / encode_raw tail
  if (res.$ === 'Fail') return { error: res.error.$ };
  if (res.$ !== 'Done') return { error: `bad-result-${res.$}` };
  return { status: 'ok', address: bendString(res.value) };
}
const lines = readFileSync(fixturePath, 'utf8').split(/\r?\n/).filter((l) => l.trim());
let failed = 0;
for (const line of lines) {
  const row = JSON.parse(line);
  let err = null;
  try {
    const got = outcome(row);
    const exp = row.expected;
    if ('error' in exp) err = got.error === exp.error ? null : `expected error ${exp.error}, got ${JSON.stringify(got)}`;
    else {
      for (const k of Object.keys(exp)) if (got[k] !== exp[k]) { err = `field ${k}: expected ${exp[k]}, got ${got[k]}`; break; }
      if (!err && got.status !== 'ok') err = `expected ok, got ${JSON.stringify(got)}`;
    }
  } catch (e) { err = `threw:${String(e && e.message || e).slice(0, 200)}`; }
  if (err === null) console.log(`PASS ${row.id}`);
  else { console.log(`FAIL ${row.id} ${err}`); failed++; }
}
console.log(failed === 0 ? 'RESULT ok' : 'RESULT fail');
process.exit(failed === 0 ? 0 : 1);
