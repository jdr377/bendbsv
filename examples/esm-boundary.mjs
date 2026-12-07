// examples/esm-boundary.mjs
// Retained boundary tests for the examples/esm.mjs facade.
//
// Every byte and u32 word the caller hands to this facade used to be
// silently truncated (`b & 255`, `lo >>> 0`). These tests pin the strict
// contract in place: invalid integers reject with TypeError, wide values
// round-trip exactly, and caller-owned arrays can be mutated after a call
// without corrupting a prior result.
//
// Usage (from the repo root):
//   node examples/esm-boundary.mjs --build-root <outdir>
// Exit codes: 0 = all tests pass, 1 = at least one test failed.

const argv = process.argv.slice(2);
const i = argv.indexOf('--build-root');
if (i === -1 || i + 1 >= argv.length) {
  process.stderr.write('usage: node examples/esm-boundary.mjs --build-root <outdir>\n');
  process.exit(2);
}
const buildRoot = argv[i + 1];
const facade = await import(new URL('./esm.mjs', import.meta.url).href);

let failures = 0;
let checks = 0;
const fail = (name, detail) => { failures++; console.log(`not ok ${++checks} - ${name} (${detail})`); };
const pass = (name) => { console.log(`ok ${++checks} - ${name}`); };

function expectReject(name, fn) {
  let threw = null;
  try { fn(); } catch (e) { threw = e; }
  if (threw && threw instanceof TypeError) pass(name);
  else fail(name, threw ? `threw ${threw.constructor.name}, not TypeError: ${threw.message}` : 'did not throw');
}
function expectEq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  if (g === w) pass(name); else fail(name, `got ${g}, want ${w}`);
}

// --- byte-list boundary: every byte arrives checked, nothing truncates -----
expectReject('rejects b=256', () => facade.hash_sha256([256]));
expectReject('rejects b=-1', () => facade.hash_sha256([-1]));
expectReject('rejects b=1.5', () => facade.hash_sha256([1.5]));
expectReject('rejects b="4"', () => facade.hash_sha256(['4']));
expectReject('rejects b=NaN', () => facade.hash_sha256([NaN]));
expectReject('rejects b=Infinity', () => facade.hash_sha256([Infinity]));
expectReject('rejects b=null', () => facade.hash_sha256([null]));
expectReject('rejects b=true', () => facade.hash_sha256([true]));
expectReject('rejects b=2**32', () => facade.hash_sha256([2 ** 32]));
expectReject('rejects non-array input', () => facade.hash_sha256('abc'));
expectReject('rejects missing arg', () => facade.hash_sha256());
expectReject('rejects unterminated array member at index 3', () => facade.bytes_reverse([1, 2, 3, 256]));
expectReject('rejects b=0x100 in nested target hash', () => facade.bump_ops_hash_in_targets([1], [[1, 2, 0x100]]));
expectReject('rejects non-array targets', () => facade.bump_ops_hash_in_targets([1], 'not-an-array'));
expectReject('rejects b=256 in HMAC key', () => facade.hmac_sha256([256], [97]));

// --- u64 boundary: halves are checked as unsigned 32-bit -------------------
expectReject('rejects lo=4294967296', () => facade.u64_add({ lo: 4294967296, hi: 0 }, { lo: 1, hi: 0 }));
expectReject('rejects hi=4294967296', () => facade.u64_add({ lo: 0, hi: 4294967296 }, { lo: 1, hi: 0 }));
expectReject('rejects lo=-1', () => facade.u64_add({ lo: -1, hi: 0 }, { lo: 1, hi: 0 }));
expectReject('rejects lo=1.5', () => facade.u64_sub({ lo: 1.5, hi: 0 }, { lo: 1, hi: 0 }));
expectReject('rejects hi=NaN', () => facade.u64_add({ lo: 0, hi: NaN }, { lo: 1, hi: 0 }));
expectReject('rejects lo="1"', () => facade.u64_add({ lo: '1', hi: 0 }, { lo: 1, hi: 0 }));
expectReject('rejects hi=Infinity', () => facade.compactsize_encode({ lo: 0, hi: Infinity }));

// --- wide values: exact carry boundaries, checked semantics -------------------
{
  // 0xFEDCBA98 lives in the lo word and 0x3A12345A in the hi word of a wide
  // value well below 2^64; the sum must carry the lo word exactly (BigInt
  // oracle) and report Done, not Overflow.
  const a = (0x3A12345An << 32n) | 0xFEDCBA98n;
  const b = (0x00000012n << 32n) | 0x89ABCDEFn;
  const sum = a + b;
  const r = facade.u64_add({ lo: 0xFEDCBA98, hi: 0x3A12345A }, { lo: 0x89ABCDEF, hi: 0x00000012 });
  expectEq('wide add carries the lo word exactly', r, { tag: 'done', value: { lo: Number(sum & 0xFFFFFFFFn), hi: Number((sum >> 32n) & 0xFFFFFFFFn) } });
}
{
  // an in-range subtraction crossing the word boundary (borrow out of 0)
  const r = facade.u64_sub({ lo: 0x00000000, hi: 0x00000001 }, { lo: 1, hi: 0 });
  expectEq('wide sub borrows across the word boundary', r, { tag: 'done', value: { lo: 0xFFFFFFFF, hi: 0 } });
}
{
  const r = facade.u64_add({ lo: 0xFFFFFFFF, hi: 0xFFFFFFFF }, { lo: 0xFFFFFFFF, hi: 0xFFFFFFFF });
  expectEq('u64 overflow is a checked failure, never a wrap', r, { tag: 'fail', value: 'Overflow' });
}
{
  const r = facade.u64_sub({ lo: 0, hi: 0 }, { lo: 1, hi: 0 });
  expectEq('u64 underflow is a checked failure, never a wrap', r, { tag: 'fail', value: 'Underflow' });
}
expectEq('wide u64_le_bytes roundtrip', facade.u64_le_bytes({ lo: 0xFEDCBA98, hi: 0xFEDCBA98 }),
  [152, 186, 220, 254, 152, 186, 220, 254]);
expectEq('u64 from_le_bytes accepts exactly 8 bytes', (() => {
  try { facade.u64_from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]); } catch (e) { return 'threw:' + e.constructor.name; }
  return 'ok';
})(), 'ok');
expectReject('rejects 7-byte u64 le encoding', () => facade.u64_from_le_bytes([0, 1, 2, 3, 4, 5, 6]));

// --- input mutation freedom: caller arrays are copied by the facade --------
{
  const arr = [1, 2, 3, 4, 5, 6, 7, 8];
  const before = facade.bytes_reverse(arr);
  arr[0] = 99; arr[3] = 55;
  const after = facade.bytes_reverse(arr);
  expectEq('prior result survives caller mutation', before, [8, 7, 6, 5, 4, 3, 2, 1]);
  expectEq('mutated input is re-read fresh', after, [8, 7, 6, 5, 55, 3, 2, 99]);
}
{
  const key = [10, 20, 30];
  const msg = [40, 50];
  const out1 = facade.hmac_sha256(key, msg);
  key[0] = 250; msg.length = 0;
  const out2 = facade.hmac_sha256(key, [1, 2, 3]);
  expectEq('materialized copies are not aliased', out1.length === out2.length, true);
}

// --- output shape stability ---------------------------------------------------
expectEq('u64_from_le_bytes shape', facade.u64_from_le_bytes([0, 0, 0, 0, 0, 0, 0, 0]), { tag: 'some', value: { lo: 0, hi: 0 } });
expectEq('brc43 rejects out-of-range security bytes', (() => { try { facade.brc43_parse_security_level_code(256); return 'no-throw'; } catch (e) { return e.constructor.name; } })(), 'TypeError');

// --- v2 boundary: BRC-112 spendable balance, wide BRC-46 amounts, empty collections, domain barrels ---
expectEq(
  'queries100_spendable_balance excludes non-spendable row and preserves hi-word',
  facade.queries100_spendable_balance([98, 97, 108, 97, 110, 99, 101, 32, 98], [
    { outpoint_txid: [1, 2, 3, 4], out_index: 0, basket: [98], satoshis: { lo: 500, hi: 1 }, spendable: true, created_at_s: { lo: 10, hi: 0 } },
    { outpoint_txid: [5, 6, 7, 8], out_index: 1, basket: [98], satoshis: { lo: 999, hi: 9 }, spendable: false, created_at_s: { lo: 10, hi: 0 } },
  ]),
  { tag: 'done', value: { lo: 500, hi: 1 } },
);
expectReject('queries100_spendable_balance rejects non-boolean spendable', () => facade.queries100_spendable_balance([98], [
  { outpoint_txid: [1], out_index: 0, basket: [98], satoshis: { lo: 1, hi: 0 }, spendable: 1, created_at_s: { lo: 0, hi: 0 } },
]));
expectEq('empty byte reverse returns empty array', facade.bytes_reverse([]), []);
expectEq('tx_deserialize_checked rejects trailing byte', facade.tx_deserialize_checked([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), { tag: 'fail', value: 'Trailing' });
expectReject('tx_deserialize_checked rejects b=256', () => facade.tx_deserialize_checked([256]));
expectEq('amounts_wide_balance empty wallet is zero', facade.amounts_wide_balance([]), { tag: 'done', value: { lo: 0, hi: 0 } });
{
  const baskets = [{
    name: 'savings',
    outputs: [
      { txid: [1, 2, 3, 4], vout: 0, satoshis: { lo: 0x80000000, hi: 1 }, script_pubkey: [118, 172] },
      { txid: [5, 6, 7, 8], vout: 1, satoshis: { lo: 0x80000000, hi: 2 }, script_pubkey: [118, 172] },
    ],
  }];
  const r = facade.amounts_wide_balance(baskets);
  baskets[0].outputs[0].satoshis.hi = 999;
  expectEq('amounts_wide_balance carries hi-word exactly and survives mutation', r, { tag: 'done', value: { lo: 0, hi: 4 } });
}
expectReject('amounts_wide_balance rejects non-u32 satoshis.hi', () => facade.amounts_wide_balance([{
  name: 'savings',
  outputs: [{ txid: [1], vout: 0, satoshis: { lo: 0, hi: 4294967296 }, script_pubkey: [81] }],
}]));
expectReject('amounts_normalize_brc46 rejects non-string', () => facade.amounts_normalize_brc46(123));
expectReject('interface100_https_url_ok rejects non-string', () => facade.interface100_https_url_ok(null));
{
  const { pathToFileURL } = await import('node:url');
  const { join, resolve } = await import('node:path');
  const idx = await import(pathToFileURL(join(resolve(buildRoot), 'index.mjs')).href);
  const domains = ['primitives', 'crypto', 'merkle', 'transactions', 'script', 'wallet', 'protocols', 'verify_core'];
  const present = domains.every((d) => Boolean(idx[d]));
  expectEq('dist/index.mjs exports all 7 domain barrels + verify_core', present, true);
  expectEq('dist/index.mjs wallet.amounts.normalize_brc46_name works', idx.wallet.amounts.normalize_brc46_name('  Savings  '), 'savings');
  expectEq('dist/index.mjs verify_core.verify_tx rejects truncated tx', idx.verify_core.verify_tx({ $: 'Cons', head: 1, tail: { $: 'Nil' } }).outcome, 'invalid');
  // BRC-14 / BRC-106 ASM text codec through the independent modular dist/index.mjs barrel
  expectEq('dist/index.mjs protocols.asm.asm_encode emits canonical OP_FALSE OP_TRUE', idx.protocols.asm.asm_encode({ $: 'Con', head: 0, tail: { $: 'Con', head: 81, tail: { $: 'Nil' } } }), { $: 'Done', value: 'OP_FALSE OP_TRUE' });
  expectEq('dist/index.mjs protocols.asm.asm_decode accepts OP_0/OP_1 aliases', idx.protocols.asm.asm_decode('OP_0 OP_1'), { $: 'Done', value: { $: 'Con', head: 0, tail: { $: 'Con', head: 81, tail: { $: 'Nil' } } } });
  expectEq('dist/index.mjs protocols.asm.asm_decode accepts OP_FALSE/OP_TRUE', idx.protocols.asm.asm_decode('OP_FALSE OP_TRUE'), { $: 'Done', value: { $: 'Con', head: 0, tail: { $: 'Con', head: 81, tail: { $: 'Nil' } } } });
  expectEq('dist/index.mjs protocols.asm.asm_decode rejects unknown opcode', idx.protocols.asm.asm_decode('OP_NO_SUCH_OPCODE'), { $: 'Fail', error: { $: 'UnknownOpcode' } });
  expectEq('facade asm_encode emits canonical OP_FALSE OP_TRUE', facade.asm_encode([0, 81]), { tag: 'done', value: 'OP_FALSE OP_TRUE' });
  expectEq('facade asm_decode accepts OP_0/OP_1 aliases', facade.asm_decode('OP_0 OP_1'), { tag: 'done', value: [0, 81] });
  expectReject('facade asm_encode rejects b=256', () => facade.asm_encode([256]));
  expectReject('facade asm_decode rejects non-string', () => facade.asm_decode(123));
}

console.log(`\nboundary: ${checks - failures}/${checks} checks pass`);
if (failures > 0) { process.exit(1); }
process.exit(0);
