// examples/esm.mjs
// ESM facade for the library V1 public surface (library v1).
//
// This facade performs argument/result conversion and dispatch only;
// protocol validation and cryptography stay inside Bend. Each operation is a
// thin adapter over one emitted artifact; the artifacts themselves are
// authoritative. No private thunk-registry helper is exported directly.
//
// Build/run contract:
//   artifacts come from scripts/build.ps1 (one manifest, one build root);
//   the facade never searches for them. Pass the build root explicitly:
//     node examples/esm.mjs --build-root <outdir> corpus
//   or set BSV_BUILD_ROOT. Without one of the two, the process exits with
//   code 2 before importing anything.
//
// Data conventions (matching the emitted runtime):
//   * bytes: plain JS arrays of integers 0..255 (each array element is
//     checked on the way in; 256, -1, fractions, NaN, Infinity, strings,
//     booleans and null all reject instead of truncating)
//   * U64: {lo, hi} with 32-bit unsigned halves (both checked)
//   * Option out: { tag: 'some', value } | { tag: 'none' }
//   * Result out: { tag: 'done', value } | { tag: 'fail', error }
//   * 256-bit values are arrays of u32 words exactly as Bend stores them.
//
// Inputs are copied by this facade before they reach the artifact, so
// mutating a caller's array after a call cannot affect a prior result.

import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));

function failUsage() {
  process.stderr.write('usage: node examples/esm.mjs --build-root <outdir> corpus\n');
  process.stderr.write('  (or set BSV_BUILD_ROOT to the same directory)\n');
  process.exit(2);
}

function parseBuildRoot(argv) {
  const i = argv.indexOf('--build-root');
  if (i >= 0) {
    if (i + 1 >= argv.length) failUsage();
    return argv[i + 1];
  }
  if (process.env.BSV_BUILD_ROOT) return process.env.BSV_BUILD_ROOT;
  return null;
}

const buildRootArg = parseBuildRoot(process.argv.slice(2));
if (!buildRootArg) failUsage();
const BUILD_ROOT = resolve(buildRootArg);

async function loadArtifact(name) {
  const path = join(BUILD_ROOT, 'esm', name);
  try {
    return (await import(pathToFileURL(path).href)).default;
  } catch (e) {
    process.stderr.write(`error: cannot load artifact ${path}: ${e && e.message ? e.message : e}\n`);
    process.exit(3);
  }
}

const u64          = await loadArtifact('u64.mjs');
const bytes        = await loadArtifact('bytes.mjs');
const compactsize  = await loadArtifact('compactsize.mjs');
const validated    = await loadArtifact('validated.mjs');
const fe256        = await loadArtifact('fe256.mjs');
const hash         = await loadArtifact('hash.mjs');
const hmac         = await loadArtifact('hmac.mjs');
const kdf          = await loadArtifact('kdf.mjs');
const aes_gcm      = await loadArtifact('aes_gcm.mjs');
const der          = await loadArtifact('der.mjs');
const scalar256    = await loadArtifact('scalar256.mjs');
const secp256k1    = await loadArtifact('secp256k1_limb.mjs');
const rfc6979      = await loadArtifact('rfc6979.mjs');
const ecdsa_limb   = await loadArtifact('ecdsa_limb.mjs');
const public_key   = await loadArtifact('public_key.mjs');
const templates    = await loadArtifact('templates.mjs');
const interpreter  = await loadArtifact('interpreter.mjs');
const sighash      = await loadArtifact('sighash.mjs');
const sighash_leg  = await loadArtifact('sighash_legacy.bend.mjs');
const templates_e  = await loadArtifact('templates_extra.mjs');
const bump_validate = await loadArtifact('bump_validate.mjs');
const bump_ops     = await loadArtifact('bump_ops.mjs');
const bump_wire    = await loadArtifact('bump_wire.mjs');
const tree         = await loadArtifact('tree.mjs');
const spv          = await loadArtifact('spv.mjs');
const spv_package  = await loadArtifact('spv_package.mjs');
const tsc_wire     = await loadArtifact('tsc_wire.mjs');
const stump_wire   = await loadArtifact('stump_wire.mjs');
const tx_bytes     = await loadArtifact('tx_bytes.mjs');
const amounts      = await loadArtifact('amounts.mjs');
const interface100 = await loadArtifact('interface100.mjs');
const common       = await loadArtifact('common.mjs');
const messages     = await loadArtifact('messages_real.mjs');
const certificates = await loadArtifact('certificates_real.mjs');
const actions      = await loadArtifact('actions100.mjs');
const scriptnum    = await loadArtifact('number.mjs');
const byte_ops     = await loadArtifact('byte_ops.mjs');
const arithmetic   = await loadArtifact('arithmetic.mjs');
const stack        = await loadArtifact('stack.mjs');
const stack_ops    = await loadArtifact('stack_ops.mjs');
const opcodes      = await loadArtifact('opcodes.mjs');
const control      = await loadArtifact('control.mjs');
const signature_ops = await loadArtifact('signature_ops.mjs');
const brc42_mod    = await loadArtifact('brc42_limb.mjs');
const brc43_mod    = await loadArtifact('brc43_contract.mjs');
const verify_core  = await loadArtifact('verify_core.mjs');
const queries100   = await loadArtifact('queries100.mjs');
const asm_mod      = await loadArtifact('asm.mjs');

// --- strict boundary helpers -----------------------------------------------

function describe(v) {
  if (typeof v === 'number' && Number.isNaN(v)) return 'NaN';
  if (v === Infinity) return 'Infinity';
  if (typeof v === 'bigint') return v + 'n';
  return typeof v + ' ' + JSON.stringify(v)?.slice(0, 40);
}
function boundaryError(what, got) {
  throw new TypeError(`esm facade boundary: ${what}; got ${describe(got) ?? String(got)}`);
}
function isUintWithin(x, max) {
  return typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= max;
}
function byteOf(b, what, i) {
  if (!isUintWithin(b, 255)) boundaryError(`${what || 'bytes'}[${i === undefined ? '?' : i}] must be an integer 0..255`, b);
  return b;
}
function u32Of(x, what) {
  if (!isUintWithin(x, 0xFFFFFFFF)) boundaryError(`${what || 'word'} must be an integer 0..4294967295`, x);
  return x;
}
function bytesOf(xs, what) {
  if (!Array.isArray(xs)) boundaryError(`${what || 'bytes'}: expected an array of bytes`, xs);
  for (let i = 0; i < xs.length; i++) byteOf(xs[i], what, i);
  return xs;
}
function wordsOf(xs, what) {
  if (!Array.isArray(xs)) boundaryError(`${what || 'words'}: expected an array of u32 words`, xs);
  for (let i = 0; i < xs.length; i++) u32Of(xs[i], `${what || 'words'}[${i}]`);
  return xs;
}
const l = (xs) => {
  bytesOf(xs, 'byte list');
  let acc = { $: 'Nil' };
  for (let i = xs.length - 1; i >= 0; i--) acc = { $: 'Con', head: xs[i], tail: acc };
  return acc;
};
const l2 = (lists) => lists.reduceRight((acc, xs) => ({ $: 'Con', head: xs, tail: acc }), { $: 'Nil' });
const bl = (xs, what) => {
  const out = [];
  for (let cur = xs, n = 0; cur && cur.$ === 'Con'; cur = cur.tail, n++) {
    if (n > 1_000_000) boundaryError(`${what || 'artifact list'}: absurd length reported`, cur);
    if (!isUintWithin(cur.head, 255)) boundaryError(`${what || 'artifact byte list'}: non-byte element`, cur.head);
    out.push(cur.head);
  }
  return out;
};
const wl = (xs, what) => {
  const out = [];
  for (let cur = xs, n = 0; cur && cur.$ === 'Con'; cur = cur.tail, n++) {
    if (n > 1_000_000) boundaryError(`${what || 'artifact word list'}: absurd length reported`, cur);
    if (!isUintWithin(cur.head, 0xFFFFFFFF)) boundaryError(`${what || 'artifact word list'}: non-u32 element`, cur.head);
    out.push(cur.head);
  }
  return out;
};
const u64pair = (lo, hi) => ({ $: 'U64.U64', lo: u32Of(lo, 'u64.lo'), hi: u32Of(hi, 'u64.hi') });
const fhex = (ws) => wordsOf(ws, 'words').map((x) => x.toString(16).padStart(8, '0')).join('');
const bhex = (bytesIn) => bytesOf(bytesIn, 'hex').map((b) => b.toString(16).padStart(2, '0')).join('');
const beHex = (ws) => [...wordsOf(ws, 'be words')].reverse().flatMap((x) => [x & 255, (x >>> 8) & 255, (x >>> 16) & 255, (x >>> 24) & 255]).map((b) => b.toString(16).padStart(2, '0')).join('');
const limbLE = (x) => [x & 255, (x >>> 8) & 255, (x >>> 16) & 255, (x >>> 24) & 255];
const limbsLE = (ws) => wordsOf(ws, 'words').flatMap(limbLE);
const limbsBE = (ws) => [...wordsOf(ws, 'words')].reverse().flatMap(limbLE);
const bytes8LE = (v) => {
  let x;
  if (typeof v === 'bigint') { if (v < 0n || v >= (1n << 64n)) boundaryError('bytes8LE: expected a 64-bit unsigned value', v); x = v; }
  else if (typeof v === 'number') { if (!isUintWithin(v, Number.MAX_SAFE_INTEGER)) boundaryError('bytes8LE: expected a safe integer or bigint', v); x = BigInt(v); }
  else boundaryError('bytes8LE: expected bigint or safe number', v);
  const out = new Uint8Array(8);
  const dv = new DataView(out.buffer);
  dv.setBigUint64(0, x, true);
  return [...out];
};
const ok = (tag, value) => ({ tag, value });

// --- primitives ------------------------------------------------------------------
export const u64_le_bytes = (v) => bl(u64.to_le_bytes(u64pair(v.lo, v.hi)));
export const u64_be_bytes = (v) => bl(u64.to_be_bytes(u64pair(v.lo, v.hi)));
export const u64_from_le_bytes = (bs) => {
  bytesOf(bs, 'u64 le bytes');
  if (bs.length !== 8) boundaryError('u64_from_le_bytes: expected exactly 8 bytes', bs.length);
  const r = u64.from_le_bytes(l(bs));
  return r.$ === 'Some' ? ok('some', { lo: r.value.lo >>> 0, hi: r.value.hi >>> 0 }) : ok('none');
};
export const u64_add = (a, b) => {
  const r = u64.add(u64pair(a.lo, a.hi), u64pair(b.lo, b.hi));
  return r.$ === 'Done'
    ? ok('done', { lo: r.value.lo >>> 0, hi: r.value.hi >>> 0 })
    : ok('fail', r.error && r.error.$);
};
export const u64_sub = (a, b) => {
  const r = u64.sub(u64pair(a.lo, a.hi), u64pair(b.lo, b.hi));
  return r.$ === 'Done'
    ? ok('done', { lo: r.value.lo >>> 0, hi: r.value.hi >>> 0 })
    : ok('fail', r.error && r.error.$);
};

// --- compactsize -----------------------------------------------------------------
export const compactsize_encode = (v) => bl(compactsize.encode(u64pair(v.lo, v.hi)));

// --- bytes -----------------------------------------------------------------------
export const bytes_reverse = (bs) => bl(bytes.reverse(l(bs)));

// --- validated -------------------------------------------------------------------
export const validated_count_at_least = (n, bs) => {
  bytesOf(bs, 'validated bytes');
  if (!isUintWithin(n, 0xFFFFFFFF)) boundaryError('validated_count_at_least n', n);
  return validated.count_at_least(n, l(bs));
};

// --- hash ------------------------------------------------------------------------
export const hash_sha256 = (bs) => bl(hash.sha256(l(bs)));
export const hash_hash256 = (bs) => bl(hash.hash256(l(bs)));
export const hash_hash160 = (bs) => bl(hash.hash160(l(bs)));
export const hash_ripemd160 = (bs) => bl(hash.ripemd160(l(bs)));

// --- hmac ------------------------------------------------------------------------
export const hmac_sha256 = (key, message) => {
  bytesOf(key, 'hmac key');
  bytesOf(message, 'hmac message');
  return bl(hmac.hmac_sha256(l(key), l(message)));
};

// --- kdf -------------------------------------------------------------------------
export const pbkdf2_sha512 = (password, salt, iterations, dklen) => {
  bytesOf(password, 'pbkdf2 password');
  bytesOf(salt, 'pbkdf2 salt');
  if (!isUintWithin(iterations, 0xFFFFFFFF) || iterations === 0) boundaryError('pbkdf2 iterations must be 1..4294967295', iterations);
  if (!isUintWithin(dklen, 0xFFFFFFFF) || dklen === 0) boundaryError('pbkdf2 dklen must be 1..4294967295', dklen);
  const r = kdf.pbkdf2_sha512(l(password), l(salt), iterations, dklen);
  return r.$ === 'Done' ? ok('done', bl(r.value)) : ok('fail', r.error && r.error.$);
};
export const sha512 = (bs) => bl(kdf.sha512(l(bs)));

// --- aes_gcm ---------------------------------------------------------------------
export const aes_gcm_encrypt = (pt, iv, key, aad) => {
  bytesOf(pt, 'aes-gcm plaintext');
  bytesOf(iv, 'aes-gcm iv');
  bytesOf(key, 'aes-gcm key');
  bytesOf(aad, 'aes-gcm aad');
  const r = aes_gcm.aes_gcm_encrypt(l(pt), l(iv), l(key), l(aad));
  if (r.$ !== 'Done') return ok('fail', r.error && r.error.$);
  return ok('done', { ciphertext: bl(r.value.ciphertext), tag: bl(r.value.tag) });
};
export const aes_gcm_decrypt = (ct, tag, iv, key, aad) => {
  bytesOf(ct, 'aes-gcm ciphertext');
  bytesOf(tag, 'aes-gcm tag');
  bytesOf(iv, 'aes-gcm iv');
  bytesOf(key, 'aes-gcm key');
  bytesOf(aad, 'aes-gcm aad');
  const r = aes_gcm.aes_gcm_decrypt(l(ct), l(tag), l(iv), l(key), l(aad));
  return r.$ === 'Done' ? ok('done', bl(r.value)) : ok('fail', r.error && r.error.$);
};

// --- fe256 / scalar256 -----------------------------------------------------------
const words8 = (f) => [f.l0, f.l1, f.l2, f.l3, f.l4, f.l5, f.l6, f.l7];
const words16 = (s) => [s.d0, s.d1, s.d2, s.d3, s.d4, s.d5, s.d6, s.d7, s.d8, s.d9, s.d10, s.d11, s.d12, s.d13, s.d14, s.d15];
export const fe256_p256_limbs = () => words8(fe256.p256());
export const scalar256_n256_words = () => words16(scalar256.n256());
export const scalar256_small256_words = (n) => {
  if (!isUintWithin(n, 0xFFFFFFFF)) boundaryError('scalar256_small256_words: expected an integer 0..4294967295', n);
  return words16(scalar256.small256s(n));
};

// --- secp256k1 -------------------------------------------------------------------
export const secp256k1_double_eq = () =>
  secp256k1.JacobianEq(secp256k1.CheckedDouble(secp256k1.generator()), secp256k1.twoG());

// --- rfc6979 / ecdsa / der -------------------------------------------------------
export const rfc6979_deterministic = (priv, hash256, limit) => {
  bytesOf(priv, 'rfc6979 private key');
  bytesOf(hash256, 'rfc6979 digest');
  if (!isUintWithin(limit, 0xFFFFFFFF) || limit === 0) boundaryError('rfc6979 limit must be 1..4294967295', limit);
  const r = rfc6979.rfc6979_nonce(l(priv), l(hash256), limit);
  return r.$ === 'Done' ? words16(r.value) : null;
};
export const ecdsa_sign_deterministic = (digest, priv, lowS) => {
  bytesOf(digest, 'ecdsa digest');
  bytesOf(priv, 'ecdsa private key');
  if (typeof lowS !== 'boolean') boundaryError('ecdsa_sign_deterministic: lowS must be a boolean', lowS);
  const r = ecdsa_limb.ecdsa_sign(l(digest), l(priv), lowS);
  return r.$ === 'Done' ? ok('done', true) : ok('fail', r.error && r.error.$);
};
const scalarFromWords = (ws) => {
  wordsOf(ws, 'scalar words');
  if (ws.length !== 16) boundaryError('scalarFromWords: expected 16 words', ws.length);
  const [d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15] = ws.map(
    (w) => u32Of(w, 'scalar word'));
  return { $: 'Scalar256', d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15 };
};
export const der_encode = (rWords, sWords) => {
  const r = der.der_encode({ $: 'DerSig', r: scalarFromWords(rWords), s: scalarFromWords(sWords) });
  return r.$ === 'Done' ? bl(r.value) : null;
};

// --- templates -------------------------------------------------------------------
export const templates_p2pkh_lock_script = () => {
  const bytesHash = hash.hash160(l([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
  const lock = { $: 'P2pkhLock', hash: { $: 'Hash160', bytes: bytesHash } };
  return bl(templates.p2pkh_lock_bytes(lock));
};

// --- interpreter -----------------------------------------------------------------
export const interpreter_op_add = () => {
  const machine = {
    $: 'Machine',
    stack: { $: 'ScriptStack', items: l2([
      { $: 'StackBytes', bytes: l([3]) },
      { $: 'StackBytes', bytes: l([2]) },
    ]) },
    alt: { $: 'ScriptStack', items: { $: 'Nil' } },
    frames: { $: 'Nil' },
    else_used: { $: 'Nil' },
    returning: false,
    code_separator: { $: 'None' },
    halted: false,
  };
  const r = interpreter.exec_num_binary(147, machine);
  return r.$ === 'Done';
};

// --- sighash / sighash_legacy ----------------------------------------------------
export const sighash_all = () => sighash.sighash_all();
export const sighash_legacy_is_chronicle = (scope) => {
  if (!isUintWithin(scope, 0xFFFFFFFF)) boundaryError('sighash_legacy_is_chronicle: scope must be an integer 0..4294967295', scope);
  return sighash_leg.is_chronicle(scope);
};

// --- script pieces ----------------------------------------------------------------
export const number_bool_from_bytes = (bs) => scriptnum.bool_from_bytes(l(bs));
export const byte_ops_op_equal = (a, b) => byte_ops.op_equal(l(a), l(b));
export const arithmetic_op_add = (a, b) => bl(arithmetic.op_add(l(a), l(b)));
export const stack_ops_sm_bytes_to_small_nat = (bs) => {
  bytesOf(bs, 'script number bytes');
  return stack_ops.sm_bytes_to_small_nat(l(bs));
};

// Bend returns a unary Nat; on this runtime it is a JS number.
export const opcodes_to_nat = (bs) => {
  bytesOf(bs, 'opcodes');
  return opcodes.to_nat(l(bs));
};
export const control_empty_exec = () => control.machine_exec(control.empty_machine()).exec;

// --- bump / spv / tsc / stump / tree ---------------------------------------------
export const bump_validate_hash_pair = (a, b) => bl(bump_validate.hash_pair(l(a), l(b)));
export const bump_ops_hash_in_targets = (h, targets) => {
  bytesOf(h, 'hash');
  if (!Array.isArray(targets)) boundaryError('bump_ops_hash_in_targets: expected array of byte arrays', targets);
  return bump_ops.hash_in_targets(l(h), l2(targets.map((t) => l(bytesOf(t, 'target hash')))));
};
export const bump_wire_cursor = (bs) => {
  bytesOf(bs, 'bump bytes');
  return bump_wire.new_cursor_of(l(bs)).$ === 'Some';
};
export const stump_wire_cursor = (bs) => {
  bytesOf(bs, 'stump bytes');
  return stump_wire.new_cursor_of(l(bs)).$ === 'Some';
};
export const tsc_wire_cursor = (bs) => {
  bytesOf(bs, 'tsc bytes');
  return tsc_wire.new_cursor_of(l(bs)).$ === 'Some';
};
export const spv_u64_inc = (v) => {
  const r = spv.u64_inc(u64pair(v.lo, v.hi));
  return { lo: r.lo >>> 0, hi: r.hi >>> 0 };
};
export const tree_single_leaf_root = (hashBytes) => {
  bytesOf(hashBytes, 'leaf hash');
  const leaves = tree.leaves_of(l2([l(hashBytes)]));
  return bl(tree.root(tree.combine_trees(leaves)));
};

// --- common / messages_real / certificates_real / actions100 ---------------------
export const common_diagnostic_tag = (d) => common.diagnostic_tag(d);
export const messages_valid_compressed_g = () =>
  messages.valid_compressed(l([2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]));
export const certificates_contains = () => certificates.contains(l([l([99]), l([7])]), l([7]));
export const actions_find_draft_none = () => actions.find_draft({ $: 'Nil' }, l([1, 1, 1, 1])).$ === 'None';

// --- signature_ops / brc42 / brc43 -----------------------------------------------
export const signature_ops_script_num = (bs) => {
  bytesOf(bs, 'script number bytes');
  const r = signature_ops.script_num(l(bs));
  return r.$ === 'Done' ? ok('done', r.value) : ok('fail', r.error && r.error.$);
};
export const brc42_child_private = (priv, pub, invoice) => {
  bytesOf(priv, 'brc42 private key');
  bytesOf(pub, 'brc42 public key');
  bytesOf(invoice, 'brc42 invoice');
  const r = brc42_mod.brc42_child_private(l(priv), l(pub), l(invoice));
  return r.$ === 'Done' ? ok('done', bl(r.value)) : ok('fail', r.error && r.error.$);
};
export const brc43_parse_security_level_code = (code) => {
  if (!isUintWithin(code, 255)) boundaryError('brc43_parse_security_level_code: expected an integer 0..255', code);
  const r = brc43_mod.parse_security_level_code(code);
  return r.$ === 'Done' ? ok('done', r.value && r.value.$) : ok('fail', r.error && r.error.$);
};

// --- v2 checked public exports (queries100, tx_bytes, amounts, interface100, spv_package, verify_core) ---
export const queries100_spendable_balance = (basketBytes, rows) => {
  bytesOf(basketBytes, 'basket bytes');
  if (!Array.isArray(rows)) boundaryError('queries100_spendable_balance: expected rows array', rows);
  const bRows = l2(rows.map((r) => {
    if (!r || typeof r !== 'object' || typeof r.spendable !== 'boolean') boundaryError('queries100_spendable_balance: invalid row', r);
    return {
      $: 'OutputRow',
      outpoint_txid: l(r.outpoint_txid),
      out_index: u32Of(r.out_index, 'out_index'),
      basket: l(r.basket),
      tags: { $: 'Nil' },
      satoshis: u64pair(r.satoshis.lo, r.satoshis.hi),
      spendable: r.spendable,
      created_at_s: u64pair(r.created_at_s.lo, r.created_at_s.hi),
    };
  }));
  const query = {
    $: 'Query100',
    filter: {
      $: 'OutFilter',
      basket: { $: 'Some', value: l(basketBytes) },
      tags: { $: 'None' },
      mode: { $: 'TagAny' },
      min_time: { $: 'None' },
      max_time: { $: 'None' },
    },
    limit: 10,
    offset: 0,
    perm: { $: 'PermitAuthorized', reason: 'ok' },
  };
  const r = queries100.query_100_outputs(query, bRows);
  return r.$ === 'BalanceOk'
    ? ok('done', { lo: r.satoshis.lo >>> 0, hi: r.satoshis.hi >>> 0 })
    : ok('fail', r.$);
};
export const tx_deserialize_checked = (wire) => {
  const r = tx_bytes.deserialize_checked(l(wire));
  return r.$ === 'Done' ? ok('done', true) : ok('fail', r.error && r.error.$);
};
export const amounts_normalize_brc46 = (name) => {
  if (typeof name !== 'string') boundaryError('amounts_normalize_brc46: expected a string', name);
  return amounts.normalize_brc46_name(name);
};
export const amounts_wide_balance = (baskets) => {
  if (!Array.isArray(baskets)) boundaryError('amounts_wide_balance: expected array of baskets', baskets);
  const wb = l2(baskets.map((b) => {
    if (!b || typeof b.name !== 'string' || !Array.isArray(b.outputs)) boundaryError('amounts_wide_balance: invalid basket', b);
    const outs = l2(b.outputs.map((o) => {
      if (!o || typeof o !== 'object') boundaryError('amounts_wide_balance: invalid output', o);
      return {
        $: 'WideCandidate',
        txid: l(o.txid),
        vout: u32Of(o.vout, 'vout'),
        satoshis: u64pair(o.satoshis.lo, o.satoshis.hi),
        script_pubkey: l(o.script_pubkey),
      };
    }));
    return { $: 'WideBasket', name: b.name, outputs: outs };
  }));
  const r = amounts.wide_balance({ $: 'WideWallet', baskets: wb });
  return r.$ === 'Done'
    ? ok('done', { lo: r.value.lo >>> 0, hi: r.value.hi >>> 0 })
    : ok('fail', r.error && r.error.$);
};
export const interface100_https_url_ok = (url) => {
  if (typeof url !== 'string') boundaryError('interface100_https_url_ok: expected a string', url);
  return Boolean(interface100.https_url_ok(url));
};
export const verify_core_tx = (wire) => {
  const r = verify_core.verify_tx(l(wire));
  return { outcome: r.outcome, scope: r.scope, detail: r.detail };
};
export const asm_encode = (scriptBytes) => {
  const r = asm_mod.asm_encode(l(scriptBytes));
  return r.$ === 'Done' ? ok('done', r.value) : ok('fail', r.error && r.error.$);
};
export const asm_decode = (asmText) => {
  if (typeof asmText !== 'string') boundaryError('asm_decode: expected a string', asmText);
  const r = asm_mod.asm_decode(asmText);
  return r.$ === 'Done' ? ok('done', bl(r.value)) : ok('fail', r.error && r.error.$);
};

// --- corpus printing ---------------------------------------------------------------
const line = (id, value) => process.stdout.write('case=' + id + ' out=' + value + '\n');

export async function main(argv) {
  const raw = (argv || process.argv).slice(2);
  const args = [];
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === '--build-root') { i++; continue; }
    args.push(raw[i]);
  }
  if (args[0] !== 'corpus') {
    process.stderr.write('usage: node examples/esm.mjs --build-root <outdir> corpus\n');
    process.exit(2);
  }

  line('u64.le.hiword', bhex(bl(u64.to_le_bytes(u64pair(0xFEDCBA98, 0x89ABCDEF)))));
  line('u64.be.hiword', bhex(bl(u64.to_be_bytes(u64pair(0xFEDCBA98, 0x89ABCDEF)))));
  line('u64.le.roundtrip', bhex(bl(u64.to_le_bytes(u64.from_le_bytes(l([152, 186, 220, 254, 239, 205, 171, 137])).value))));
  line('compactsize.encode.252', bhex(bl(compactsize.encode(u64pair(252, 0)))));
  line('compactsize.encode.253', bhex(bl(compactsize.encode(u64pair(253, 0)))));
  line('compactsize.encode.65536', bhex(bl(compactsize.encode(u64pair(65536, 0)))));
  line('compactsize.encode.4294967295', bhex(bl(compactsize.encode(u64pair(4294967295, 0)))));
  line('compactsize.encode.4294967296', bhex(bl(compactsize.encode(u64pair(0, 1)))));
  line('bytes.reverse', bhex(bl(bytes.reverse(l([1, 2, 3, 4, 5, 6, 7, 8])))));
  line('validated.count_at_least.2', validated.count_at_least(2, l([1, 2, 3])) ? 'true' : 'false');
  line('hash.sha256.abc', bhex(bl(hash.sha256(l([97, 98, 99])))));
  line('hash.hash160.abc', bhex(bl(hash.hash160(l([97, 98, 99])))));
  line('hash.sha512.abc', bhex(bl(kdf.sha512(l([97, 98, 99])))));
  line('hash.rife160.abc', bhex(bl(hash.ripemd160(l([97, 98, 99])))));
  line('hash.hash256.abc', bhex(bl(hash.hash256(l([97, 98, 99])))));
  line('hmac.sha256.quickbrownfox', bhex(bl(hmac.hmac_sha256(l([107, 101, 121]), l([116, 104, 101, 32, 113, 117, 105, 99, 107, 32, 98, 114, 111, 119, 110, 32, 102, 111, 120, 32, 106, 117, 109, 112, 115, 32, 111, 118, 101, 114, 32, 116, 104, 101, 32, 108, 97, 122, 121, 32, 100, 111, 103])))));
  {
    const r = kdf.pbkdf2_sha512(l([112, 97, 115, 115, 119, 111, 114, 100]), l([115, 97, 108, 116]), 1, 64);
    line('pbkdf2.sha512.password.salt.1.64', r.$ === 'Done' ? bhex(bl(r.value)) : 'fail');
  }
  {
    const r = kdf.pbkdf2_sha512(l([107]), l([115, 115]), 2, 32);
    line('pbkdf2.sha512.iter2.32', r.$ === 'Done' ? bhex(bl(r.value)) : 'fail');
  }
  {
    const iv = l([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 7, 8, 9, 10]);
    const key = l([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]);
    line('aes_gcm.encrypt.roundtrip', aes_gcm.aes_gcm_encrypt(l([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]), iv, key, l([])).$ === 'Done' ? 'ok' : 'fail');
    const enc = aes_gcm.aes_gcm_encrypt(l([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]), iv, key, l([]));
    const dec = aes_gcm.aes_gcm_decrypt(enc.value.ciphertext, l([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), iv, key, l([]));
    line('aes_gcm.decrypt.roundtrip', dec.$ === 'Fail' ? 'tamper-rejected' : 'tamper-accepted');
  }
  {
    const p = fe256.p256();
    line('fe256.p256.limb0', bhex(limbsLE([p.l0, p.l1, p.l2, p.l3, p.l4, p.l5, p.l6, p.l7])));
    const s = scalar256.n256();
    line('scalar256.n256.limb0', bhex(limbsBE([s.d0, s.d1, s.d2, s.d3, s.d4, s.d5, s.d6, s.d7, s.d8, s.d9, s.d10, s.d11, s.d12, s.d13, s.d14, s.d15])));
    const small7 = scalar256.small256s(7);
    line('scalar256.small7', bhex(limbsBE([small7.d0, small7.d1, small7.d2, small7.d3, small7.d4, small7.d5, small7.d6, small7.d7, small7.d8, small7.d9, small7.d10, small7.d11, small7.d12, small7.d13, small7.d14, small7.d15])));
  }
  line('secp256k1.doubleG.eq', secp256k1.JacobianEq(secp256k1.CheckedDouble(secp256k1.generator()), secp256k1.twoG()) ? 'true' : 'false');
  {
    const r = rfc6979.rfc6979_nonce(l([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), hash.hash256(l([97, 98, 99])), 1000);
    if (r.$ === 'Done') {
      const s = r.value;
      line('rfc6979.det', bhex(limbsBE([s.d0, s.d1, s.d2, s.d3, s.d4, s.d5, s.d6, s.d7, s.d8, s.d9, s.d10, s.d11, s.d12, s.d13, s.d14, s.d15])));
    } else {
      line('rfc6979.det', 'fail');
    }
  }
  line('public_key.G.format', public_key.exactly_33(l([2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152])) ? 'true' : 'false');
  {
    const r = der.der_encode({ $: 'DerSig', r: scalar256.small256s(3), s: scalar256.small256s(4) });
    line('der.roundtrip', r.$ === 'Done' ? bhex(bl(r.value)) : 'fail');
  }
  {
    const r = signature_ops.script_num(l([5]));
    line('signature_ops.script_num', r.$ === 'Done' ? bhex([r.value]) : 'fail');
  }
  {
    const r = brc42_mod.brc42_child_private(
      l([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
      l([2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]),
      l([105, 110, 97, 32, 105, 110, 97, 32]));
    line('brc42.child.priv', r.$ === 'Done' ? bhex(bl(r.value)) : 'fail');
  }
  {
    const r = brc43_mod.parse_security_level_code(50);
    line('brc43.security_level_2', r.$ === 'Done' ? bhex([brc43_mod.level_byte(r.value)]) : 'fail');
  }
  {
    const bytesHash = hash.hash160(l([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    const r = templates.make_hash160(bytesHash);
    line('templates.make_hash160', r.$ === 'Done' ? 'ok' : 'fail');
    const lock = { $: 'P2pkhLock', hash: { $: 'Hash160', bytes: bytesHash } };
    line('templates.p2pkh.lock', bhex(bl(templates.p2pkh_lock_bytes(lock))));
  }
  line('byte_ops.op_equal', byte_ops.op_equal(l([1, 2, 3]), l([1, 2, 3])) ? 'true' : 'false');
  line('arithmetic.op_add', bhex(bl(arithmetic.op_add(l([3]), l([4])))));
  line('control.empty', control_empty_exec() ? 'true' : 'false');
  line('sighash.sighash_all', bhex([sighash.sighash_all()]));
  line('sighash_legacy.is_chronicle', sighash_leg.is_chronicle(0) ? 'true' : 'false');
  line('bump_validate.hash_pair', bhex(bl(bump_validate.hash_pair(hash.hash256(l([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), hash.hash256(l([1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]))))));
  line('bump_ops.hash_in_targets', bump_ops.hash_in_targets(l([1]), l2([l([2]), l([1])])) ? 'true' : 'false');
  line('bump_wire.cursor', bump_wire.new_cursor_of(l([0])).$ === 'Some' ? 'some' : 'none');
  line('stump_wire.cursor', stump_wire.new_cursor_of(l([0])).$ === 'Some' ? 'some' : 'none');
  line('tsc_wire.cursor', tsc_wire.new_cursor_of(l([0])).$ === 'Some' ? 'some' : 'none');
  line('spv.u64_inc', bhex(bytes8LE(4294967296n * BigInt(spv.u64_inc(u64pair(3, 0)).hi >>> 0) + BigInt(spv.u64_inc(u64pair(3, 0)).lo >>> 0))));
  {
    const leaf = hash.hash256(l([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    const leaves = tree.leaves_of(l2([leaf]));
    line('tree.single_leaf', leaves.$ === 'Nil' ? 'fail' : bhex(bl(tree.root(tree.combine_trees(leaves)))));
  }
  line('common.diagnostic_tag', bhex([common.diagnostic_tag({ $: 'ResourceLimit', why: 'limit' })]));
  line('messages.valid_compressed_G', messages.valid_compressed(l([2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152])) ? 'true' : 'false');
  line('certificates.contains', certificates.contains(l2([l([99]), l([7])]), l([7])) ? 'true' : 'false');
  line('actions.find_draft_none', actions.find_draft({ $: 'Nil' }, l([1, 1, 1, 1])).$ === 'None' ? 'none' : 'some');
  line('number.bool_from_bytes', scriptnum.bool_from_bytes(l([1])) ? 'true' : 'false');
  line('interpreter.op_add', interpreter_op_add() ? 'ok' : 'fail');

  // --- v2 stack parity cases (matched byte-for-byte against examples/native.bend) ---
  const txWithTrailing = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  {
    const r = queries100_spendable_balance([98, 97, 108, 97, 110, 99, 101, 32, 98], [
      { outpoint_txid: [1, 2, 3, 4], out_index: 0, basket: [98], satoshis: { lo: 500, hi: 1 }, spendable: true, created_at_s: { lo: 10, hi: 0 } },
      { outpoint_txid: [5, 6, 7, 8], out_index: 1, basket: [98], satoshis: { lo: 999, hi: 9 }, spendable: false, created_at_s: { lo: 10, hi: 0 } },
    ]);
    line('v2.queries100.spendable_balance', r.tag === 'done' ? bhex(u64_le_bytes(r.value)) : 'fail:' + r.value);
  }
  {
    const r = u64_add({ lo: 0xFFFFFFFF, hi: 0xFFFFFFFF }, { lo: 1, hi: 0 });
    line('v2.u64.overflow_invalid', r.tag === 'done' ? bhex(u64_le_bytes(r.value)) : 'fail:' + r.value);
  }
  line('v2.bytes.reverse_empty', bhex(bytes_reverse([])));
  {
    const r = tx_deserialize_checked([]);
    line('v2.tx.checked_empty_invalid', r.tag === 'done' ? 'ok' : 'fail:' + r.value);
  }
  {
    const r = tx_deserialize_checked(txWithTrailing);
    line('v2.tx.checked_trailing_invalid', r.tag === 'done' ? 'ok' : 'fail:' + r.value);
  }
  {
    const r = amounts_wide_balance([{
      name: 'savings',
      outputs: [
        { txid: [1, 2, 3, 4], vout: 0, satoshis: { lo: 2147483648, hi: 1 }, script_pubkey: [118, 172] },
        { txid: [5, 6, 7, 8], vout: 1, satoshis: { lo: 2147483648, hi: 2 }, script_pubkey: [118, 172] },
      ],
    }]);
    line('v2.amounts.wide_hiword_sum', r.tag === 'done' ? bhex(u64_le_bytes(r.value)) : 'fail:' + r.value);
  }
  {
    const r = amounts_wide_balance([]);
    line('v2.amounts.empty_wallet_zero', r.tag === 'done' ? bhex(u64_le_bytes(r.value)) : 'fail:' + r.value);
  }
  line('v2.amounts.normalize_brc46', amounts_normalize_brc46('  Savings  '));
  line('v2.interface100.https_short_ok', interface100_https_url_ok('https://a.io') ? 'true' : 'false');
  line('v2.interface100.https_bad_hyphen', interface100_https_url_ok('https://-a.io') ? 'true' : 'false');
  {
    const spvView = { $: 'ChainView', anchor: { $: 'NoAnchor' }, base_height: u64pair(0, 0), headers: { $: 'Nil' } };
    const spvPol = {
      $: 'PackagePolicy',
      script: { $: 'Policy', chronicle: false, nullfail: true, require_low_s: true, null_dummy: true },
      budget_per_script: 100,
      finality: { $: 'UnspecifiedFinality' },
      minimum_tx_fee: u64pair(0, 0),
      fork_id_enabled: true,
      ignore_chronicle: false,
    };
    const r = spv_package.verify_beef_spv(l([]), spvView, spvPol);
    const tag = r.$ === 'Done' ? 'ok' : (r.error && (r.error.$ === 'WireFailure' || r.error.$ === 'UntrustedAnchor') ? 'fail:' + r.error.$ : 'fail:Other');
    line('v2.spv_package.unanchored_reject', tag);
  }
  {
    const o = verify_core_tx(txWithTrailing);
    line('v2.verify_core.tx_trailing_invalid', `${o.outcome}:${o.scope}:${o.detail}`);
  }
  {
    const r = asm_encode([0]);
    line('v2.asm.encode_false', r.tag === 'done' ? r.value : 'fail:AsmError');
  }
  {
    const r = asm_encode([81]);
    line('v2.asm.encode_true', r.tag === 'done' ? r.value : 'fail:AsmError');
  }
  {
    const r = asm_decode('OP_0 OP_1');
    line('v2.asm.decode_alias_zero_one', r.tag === 'done' ? bhex(r.value) : 'fail:AsmError');
  }
}

// Run the corpus entrypoint only when this module is the command; importing
// the facade from another script must not launch the corpus.
const invokedDirectly = (() => {
  const target = process.argv[1] ? resolve(process.argv[1]) : '';
  try { return import.meta.url === pathToFileURL(target).href; } catch { return false; }
})();
if (invokedDirectly) {
  main(process.argv).catch((e) => { process.stderr.write('error: ' + (e && e.stack ? e.stack : e) + '\n'); process.exit(1); });
}
