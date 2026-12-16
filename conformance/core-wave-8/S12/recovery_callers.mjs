#!/usr/bin/env node
// Sweep 8 S12 independent JS caller: OP_HD subops 7-11 through the BUILT
// consumer.mjs. Expected bytes are pinned independently of Bend output:
// BRC-140 published shares / dealer tape (conformance/fixtures/recovery/
// threshold.mjs oracle + brc-fortification.jsonl) and the BRC-157 vectors
// (recovery_vectors.json). Deterministic public test inputs only.
// Usage: node recovery_callers.mjs <built-esm-dir>
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir] = process.argv.slice(2);
if (!esmDir) { console.error('usage: node recovery_callers.mjs <built-esm-dir>'); process.exit(2); }
const consumer = await import(pathToFileURL(join(esmDir, 'consumer.mjs')).href);
const vectors = JSON.parse(readFileSync(new URL('../../fixtures/recovery/recovery_vectors.json', import.meta.url), 'utf8'));
const fort = readFileSync(new URL('../../fixtures/brc-fortification.jsonl', import.meta.url), 'utf8')
  .split('\n').filter(Boolean).map((l) => JSON.parse(l));
const dealerShares = fort.find((r) => r.id === 'threshold-dealer').expected;
const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const eq = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

let failures = 0;
const check = (id, cond, detail = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'} ${id} ${detail}`);
  if (!cond) failures++;
};

// Deterministic test tape (threshold.mjs oracle): sha256('brc140-i'),
// block 1 replaced by 0xff*32 to exercise mod-p reduction.
const tapeBlocks = Array.from({ length: 9 }, (_, i) => createHash('sha256').update('brc140-' + i).digest());
tapeBlocks[1] = Buffer.alloc(32, 255);
const tape = Uint8Array.from(Buffer.concat(tapeBlocks));
const seed64 = Uint8Array.from({ length: 64 }, (_, i) => i);
const pubKey = hex(vectors.publishedShares.key);

// s12-01 split (n=threshold=3, m=shares=5) matches independent dealer oracle
const split = consumer.splitRecoveryShares({ key: pubKey, n: 3, m: 5, seed: seed64, tape });
check('s12-01-split-dealer', split.status === 'ok' && JSON.stringify(split.shares) === JSON.stringify(dealerShares),
  split.status === 'ok' ? `n=${split.shares.length}` : split.status);

// s12-02 reconstruct published shares (permutation [2,0,1]) -> published key
const pub = vectors.publishedShares.shares;
const rec = consumer.reconstructRecoveryShares([pub[2], pub[0], pub[1]]);
check('s12-02-reconstruct-permuted', rec.status === 'ok' && toHex(rec.key) === vectors.publishedShares.key);

// s12-03 one fewer than threshold (2 of 3) -> typed failure, no key material
const few = consumer.reconstructRecoveryShares([pub[0], pub[1]]);
check('s12-03-too-few-shares', few.status === 'invalid-format' && few.key === undefined, few.status);

// s12-04 corrupted share (last y char flipped) -> typed failure, no key material
const z = pub[2].split('.');
const tampered = [z[0], z[1].slice(0, -1) + (z[1].endsWith('2') ? '3' : '2'), z[2], z[3]].join('.');
const corr = consumer.reconstructRecoveryShares([pub[0], pub[1], tampered]);
check('s12-04-corrupted-share', corr.status === 'invalid-format' && corr.key === undefined, corr.status);

// s12-05 wrong integrity tag on all shares -> typed failure, no key material
const badTag = pub.map((s) => s.slice(0, -8) + '12345678');
const wt = consumer.reconstructRecoveryShares(badTag);
check('s12-05-wrong-tag', wt.status === 'invalid-format' && wt.key === undefined, wt.status);

// s12-06 recover_entropy with recorded width 16 -> pinned 16-byte entropy;
//      fallback (width null) agrees for this vector
const entKey = hex(vectors.mnemonic.key);
const ent = consumer.recoverEntropy(vectors.mnemonic.tag, entKey, 16);
check('s12-06-recover-entropy', ent.status === 'ok' && toHex(ent.entropy) === vectors.mnemonic.entropy,
  ent.status === 'ok' ? toHex(ent.entropy) : ent.status);
const entFb = consumer.recoverEntropy(vectors.mnemonic.tag, entKey, null);
check('s12-06b-recover-entropy-fallback', entFb.status === 'ok' && eq(entFb.entropy, ent.entropy));

// s12-07 recover_mnemonic -> pinned 12 words (recorded width and fallback)
const mn = consumer.recoverMnemonic(vectors.mnemonic.tag, entKey, 16);
check('s12-07-recover-mnemonic', mn.status === 'ok' && mn.mnemonic === vectors.mnemonic.words.join(' '), mn.status);
const mnFb = consumer.recoverMnemonic(vectors.mnemonic.tag, entKey, null);
check('s12-07b-recover-mnemonic-fallback', mnFb.status === 'ok' && mnFb.mnemonic === mn.mnemonic);

// s12-08 incorrect tag -> typed failure, no entropy material
const badEnt = consumer.recoverEntropy('00000000', entKey, 16);
check('s12-08-wrong-tag-entropy', badEnt.status === 'invalid-format' && badEnt.entropy === undefined, badEnt.status);

// s12-09 seedFromRecoveryShares: split mnemonic key 2-of-3 (tape[0..5]),
// reconstruct from shares [2,0], derive seed; must equal the direct
// subop-6 seed for the pinned words with empty passphrase.
const entSplit = consumer.splitRecoveryShares({
  key: entKey, n: 2, m: 3, seed: seed64, tape: Uint8Array.from(Buffer.concat(tapeBlocks.slice(0, 5))),
});
check('s12-09-split-mnemonic-key', entSplit.status === 'ok' && entSplit.shares.length === 3, entSplit.status);
if (entSplit.status === 'ok') {
  const viaShares = consumer.seedFromRecoveryShares({ shares: [entSplit.shares[2], entSplit.shares[0]], width: 16 });
  const direct = consumer.brc157SeedFromMnemonic(vectors.mnemonic.words.join(' '));
  check('s12-09b-seed-from-shares',
    viaShares.status === 'ok' && direct.status === 'ok' && eq(viaShares.seed, direct.seed),
    `via=${viaShares.status} direct=${direct.status}`);
  if (viaShares.status === 'ok') console.log(`seed=${toHex(viaShares.seed)}`);
  // wrong passphrase must NOT reproduce the pinned seed
  const wrongPass = consumer.seedFromRecoveryShares({ shares: entSplit.shares, width: 16, passphrase: 'wrong-passphrase' });
  check('s12-09c-wrong-passphrase-differs', wrongPass.status === 'ok' && !eq(wrongPass.seed, viaShares.seed));
}

console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail');
process.exit(failures === 0 ? 0 : 1);
