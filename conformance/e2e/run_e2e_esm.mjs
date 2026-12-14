#!/usr/bin/env node
// conformance/e2e/run_e2e_esm.mjs
//
// Node 22 ESM batch driver for End-to-End verification (bsv-plan-e2e-fixtures).
// Executes the EXACT SAME Core.run_line() function as the Native C binary
// (conformance/e2e/e2e_native.bend) over the same pipe-delimited batch file,
// emitting byte-for-byte identical stdout lines ("PASS <id>" / "FAIL <id> ..."
// + "RESULT ok|fail") and identical exit codes (0 = all pass, 1 = >=1 fail).
//
// When --library <library.mjs> is supplied, also executes standalone public
// library.bend v2 downstream-caller checks and logs them to stderr.

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

function parseArgs(argv) {
  const out = { core: null, batch: null, library: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--core') { out.core = argv[++i]; continue; }
    if (a === '--batch') { out.batch = argv[++i]; continue; }
    if (a === '--library') { out.library = argv[++i]; continue; }
    throw new Error(`unknown argument: ${a}`);
  }
  if (!out.core || !out.batch) {
    throw new Error('usage: node run_e2e_esm.mjs --core <e2e_core.mjs> --batch <batch.txt> [--library <library.mjs>]');
  }
  return out;
}

function bytesToList(bytes) {
  let acc = { $: 'Nil' };
  for (let i = bytes.length - 1; i >= 0; i--) {
    acc = { $: 'Con', head: bytes[i], tail: acc };
  }
  return acc;
}

function listToArr(xs) {
  const out = [];
  let cur = xs;
  while (cur && cur.$ === 'Con') {
    out.push(cur.head);
    cur = cur.tail;
  }
  if (!cur || cur.$ !== 'Nil') throw new Error(`malformed Bend List: ${JSON.stringify(cur)}`);
  return out;
}

async function runLibrarySmoke(libPath) {
  const lib = (await import(pathToFileURL(libPath).href)).default;
  const ver = lib.library_version();
  if (ver !== 2) throw new Error(`library.mjs library_version() expected 2, got ${ver}`);
  const cap1001 = lib.capability(1001);
  if (!cap1001 || cap1001.$ !== 'Some' || cap1001.value?.brc !== 12) {
    throw new Error(`library.mjs capability(1001) unexpected: ${JSON.stringify(cap1001)}`);
  }
  for (const [code, expectedBrc] of [[31, 103], [32, 104], [33, 161], [34, 176], [35, 32], [36, 75]]) {
    const cap = lib.capability(code);
    if (!cap || cap.$ !== 'Some' || cap.value?.brc !== expectedBrc) {
      throw new Error(`library.mjs capability(${code}) expected BRC-${expectedBrc}, got ${JSON.stringify(cap)}`);
    }
  }
  const authState = (lib.example_auth_real_state || lib['pkgs/protocols/auth_real:empty_state'])();
  if (!authState || authState.$ !== 'AuthState') {
    throw new Error(`library.mjs AuthReal.empty_state() unexpected: ${JSON.stringify(authState)}`);
  }
  const idxRej = lib.example_bsv21_indexer_rejected();
  if (!idxRej || idxRej.$ !== 'Fail' || idxRej.error?.$ !== 'UnverifiedClaimRejected') {
    throw new Error(`library.mjs example_bsv21_indexer_rejected() unexpected: ${JSON.stringify(idxRej)}`);
  }
  // BIP-39 / BRC-75 vector 1 ("abandon ... about", passphrase "TREZOR") via shipped library.mjs
  const vec1Words = [...Array(11).fill('abandon'), 'about'];
  const trezorBytes = Array.from(Buffer.from('TREZOR', 'utf8'));
  const hdSeedFromMnemonic = lib.hd_seed_from_mnemonic_nfkd || lib['pkgs/crypto/hd:seed_from_mnemonic_nfkd'];
  const hdMaster = lib.hd_master || lib['pkgs/crypto/hd:master'];
  const hdDerivePath = lib.hd_derive_path || lib['pkgs/crypto/hd:derive_path'];
  const hdEncodeBase58 = lib.hd_encode_base58check || lib['pkgs/crypto/hd:encode_base58check'];
  const hdNeuter = lib.hd_neuter || lib['pkgs/crypto/hd:neuter'];
  const hdDeriveChild = lib.hd_derive_child || lib['pkgs/crypto/hd:derive_child'];
  const txDeserialize = lib.tx_deserialize_checked || lib['pkgs/transactions/tx_bytes:deserialize_checked'];
  const seedRes = hdSeedFromMnemonic(bytesToList(vec1Words), bytesToList(trezorBytes));
  if (!seedRes || seedRes.$ !== 'Done') {
    throw new Error(`library.mjs HD.seed_from_mnemonic_nfkd failed: ${JSON.stringify(seedRes)}`);
  }
  const seedHex = Buffer.from(listToArr(seedRes.value)).toString('hex');
  const expectedSeed = 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04';
  if (seedHex !== expectedSeed) {
    throw new Error(`library.mjs BIP-39 seed mismatch: ${seedHex} !== ${expectedSeed}`);
  }
  // BIP-39 bad-checksum negative control
  const badMnemonic = hdSeedFromMnemonic(bytesToList(Array(12).fill('abandon')), bytesToList([]));
  if (!badMnemonic || badMnemonic.$ !== 'Fail' || badMnemonic.error?.$ !== 'ProfileError' || badMnemonic.error?.error?.$ !== 'BadChecksum') {
    throw new Error(`library.mjs BIP-39 bad-checksum negative control failed: ${JSON.stringify(badMnemonic)}`);
  }
  // BIP-32 / BRC-32 test vector 1 (m/0') + hardened-from-public negative control via shipped library.mjs
  const bip32Seed = Array.from(Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex'));
  const mKey = hdMaster(bytesToList(bip32Seed));
  if (!mKey || mKey.$ !== 'Done') throw new Error(`library.mjs HD.master failed: ${JSON.stringify(mKey)}`);
  const p0h = lib.example_hd_parse_path();
  if (!p0h || p0h.$ !== 'Done') throw new Error(`library.mjs example_hd_parse_path failed: ${JSON.stringify(p0h)}`);
  const c0h = hdDerivePath(mKey.value, p0h.value);
  if (!c0h || c0h.$ !== 'Done') throw new Error(`library.mjs HD.derive_path(m/0') failed: ${JSON.stringify(c0h)}`);
  const xprv0h = hdEncodeBase58(c0h.value);
  const expectedXprv0h = 'xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7';
  if (!xprv0h || xprv0h.$ !== 'Done' || xprv0h.value !== expectedXprv0h) {
    throw new Error(`library.mjs BIP-32 m/0' xprv mismatch: ${JSON.stringify(xprv0h)}`);
  }
  const mPub = hdNeuter(mKey.value);
  if (!mPub || mPub.$ !== 'Done') throw new Error(`library.mjs HD.neuter failed: ${JSON.stringify(mPub)}`);
  const badHardened = hdDeriveChild(mPub.value, 0x80000000);
  if (!badHardened || badHardened.$ !== 'Fail' || badHardened.error?.$ !== 'ProfileError' || badHardened.error?.error?.$ !== 'HardenedFromPublic') {
    throw new Error(`library.mjs BIP-32 hardened-from-public control failed: ${JSON.stringify(badHardened)}`);
  }
  const capMissing = lib.capability(999999);
  if (!capMissing || capMissing.$ !== 'None') {
    throw new Error(`library.mjs capability(999999) expected None, got ${JSON.stringify(capMissing)}`);
  }
  const unsup = lib.unsupported('e2e-check');
  if (!unsup || unsup.$ !== 'Unsupported' || unsup.why !== 'e2e-check') {
    throw new Error(`library.mjs unsupported() unexpected: ${JSON.stringify(unsup)}`);
  }
  const trunc = txDeserialize(bytesToList([0, 0, 0, 0]));
  if (!trunc || trunc.$ !== 'Fail' || trunc.error?.$ !== 'Truncated') {
    throw new Error(`library.mjs TxBytes.deserialize_checked([0,0,0,0]) expected Fail{Truncated}, got ${JSON.stringify(trunc)}`);
  }
  const methodCount = (lib.example_interface_method_count || lib['pkgs/wallet/interface100:method_count'])();
  const exportCount = Object.keys(lib).length;
  process.stderr.write(
    `LIBRARY_ESM_SMOKE ok exports=${exportCount} version=${ver} cap1001=BRC12 caps_ext=BRC103,104,161,176,32,75 auth_empty_state=ok bsv21_indexer_rejected=ok bip39_seed=ok bip32_m0h=ok hd_neg_controls=ok missing_cap=None unsupported=ok tx_truncated=Fail{Truncated} brc100_methods=${JSON.stringify(methodCount)}\n`
  );
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.library) {
    await runLibrarySmoke(args.library);
  }
  const core = (await import(pathToFileURL(args.core).href)).default;
  if (typeof core.run_line !== 'function') {
    throw new Error('e2e_core.mjs does not export default.run_line');
  }
  const rawText = readFileSync(args.batch, 'utf8');
  const lines = rawText.split(/\r?\n/).filter((l) => l.length > 0);
  let fails = 0;
  for (const line of lines) {
    const res = core.run_line(line);
    if (!res || res.$ !== 'Tuple' || typeof res.fst !== 'string' || typeof res.snd !== 'boolean') {
      throw new Error(`unexpected run_line return shape: ${JSON.stringify(res)}`);
    }
    process.stdout.write(`${res.fst}\n`);
    if (!res.snd) fails++;
  }
  process.stdout.write(fails === 0 ? 'RESULT ok\n' : 'RESULT fail\n');
  process.exit(fails === 0 ? 0 : 1);
}

main().catch((err) => {
  process.stderr.write(`error: ${err && err.stack ? err.stack : err}\n`);
  process.exit(2);
});
