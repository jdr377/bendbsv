import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const jsDir = process.argv[2];
const consumer = await import(pathToFileURL(resolve(jsDir, 'consumer.mjs')).href);

const raw = JSON.parse(readFileSync(0, 'utf8'));
const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const req = (cond, msg) => { if (!cond) { console.error('FAIL:', msg); process.exit(1); } };

const v = Object.fromEntries(Object.entries(raw).map(([k, val]) => [k, hex(val)]));
const headers = [v.hdr_1000, v.hdr_1001];
const baseOpts = (mode) => ({
  mode,
  flags: consumer.scriptFlags.forkId | consumer.scriptFlags.nullfail | consumer.scriptFlags.lowS | consumer.scriptFlags.nullDummy,
  scriptWork: 200,
  baseHeight: 1000n,
  anchor: { height: 1000n, id: v.id_1000 },
  minimumFee: 1n,
  headers,
});

const out = [];

// 1. BRC-62 V1, BRC-96 V2 (table order), Atomic V1/V2
const rV1 = consumer.verifySpv(v.v1_ok, baseOpts('beef'));
req(rV1.status === 'ok' && eq(rV1.txid, v.txid_c), 'v1_ok');
out.push(`v1_ok=${rV1.status}`);

const rV2 = consumer.verifySpv(v.v2_ok, baseOpts('beef'));
req(rV2.status === 'ok' && eq(rV2.txid, v.txid_c), 'v2_ok');
out.push(`v2_ok=${rV2.status}`);

const rAv1 = consumer.verifySpv(v.atomic_v1_ok, baseOpts('atomic'));
req(rAv1.status === 'ok' && eq(rAv1.txid, v.txid_c), 'atomic_v1_ok');
out.push(`atomic_v1_ok=${rAv1.status}`);

const rAv2 = consumer.verifySpv(v.atomic_v2_ok, baseOpts('atomic'));
req(rAv2.status === 'ok' && eq(rAv2.txid, v.txid_c), 'atomic_v2_ok');
out.push(`atomic_v2_ok=${rAv2.status}`);

// Required heights agree across V1, V2, Atomic
const hV1 = consumer.beefRequiredHeights(v.v1_ok);
const hV2 = consumer.beefRequiredHeights(v.v2_ok);
const hAv2 = consumer.beefRequiredHeights(v.atomic_v2_ok);
req(hV1.status === 'ok' && hV1.heights.length === 1 && hV1.heights[0] === 1000n, 'heights_v1');
req(hV2.status === 'ok' && hV2.heights.length === 1 && hV2.heights[0] === 1000n, 'heights_v2');
req(hAv2.status === 'ok' && hAv2.heights.length === 1 && hAv2.heights[0] === 1000n, 'heights_av2');
out.push('heights_ok=1000');

// 2. BRC-96 format-01 prose reading (01 || rawTx || bumpIndex) rejected everywhere
const rProseBeef = consumer.verifySpv(v.v2_prose_fmt01, baseOpts('beef'));
const rProseAtomic = consumer.verifySpv(v.atomic_prose_fmt01, baseOpts('atomic'));
const rProseHeights = consumer.beefRequiredHeights(v.v2_prose_fmt01);
req(rProseBeef.status === 'invalid-receipt', 'prose_fmt01_beef');
req(rProseAtomic.status === 'invalid-receipt', 'prose_fmt01_atomic');
req(rProseHeights.status === 'invalid-receipt', 'prose_fmt01_heights');
out.push(`prose_fmt01_beef=${rProseBeef.status}`);
out.push(`prose_fmt01_atomic=${rProseAtomic.status}`);

// 3. Missing parent -> missing-dependency (16)
const rMissBeef = consumer.verifySpv(v.v2_missing_parent, baseOpts('beef'));
const rMissAtomic = consumer.verifySpv(v.atomic_missing_parent, baseOpts('atomic'));
req(rMissBeef.status === 'missing-dependency' && rMissAtomic.status === 'missing-dependency', 'missing_parent');
out.push(`missing_parent_beef=${rMissBeef.status}`);
out.push(`missing_parent_atomic=${rMissAtomic.status}`);

// 4. Out-of-order / forward reference -> missing-dependency (16)
const rFwdBeef = consumer.verifySpv(v.v2_forward_ref, baseOpts('beef'));
const rFwdAtomic = consumer.verifySpv(v.atomic_forward_ref, baseOpts('atomic'));
req(rFwdBeef.status === 'missing-dependency' && rFwdAtomic.status === 'missing-dependency', 'forward_ref');
out.push(`forward_ref_beef=${rFwdBeef.status}`);
out.push(`forward_ref_atomic=${rFwdAtomic.status}`);

// 5. Duplicate txid and duplicate spends (same-tx and cross-tx)
const rDupTxid = consumer.verifySpv(v.v2_dup_txid, baseOpts('beef'));
const rDupSame = consumer.verifySpv(v.v2_dup_spend_same, baseOpts('beef'));
const rDupCross = consumer.verifySpv(v.v2_dup_spend_cross, baseOpts('beef'));
req(rDupTxid.status === 'invalid-receipt', 'dup_txid');
req(rDupSame.status === 'invalid-receipt', 'dup_spend_same');
req(rDupCross.status === 'invalid-receipt', 'dup_spend_cross');
out.push(`dup_txid=${rDupTxid.status}`);
out.push(`dup_spend_same=${rDupSame.status}`);
out.push(`dup_spend_cross=${rDupCross.status}`);

// 6. Multi-root bare BEEF accepted vs Atomic unrelated rejected
const rMultiBeef = consumer.verifySpv(v.v2_multi_root, baseOpts('beef'));
const rUnrelAtomic = consumer.verifySpv(v.atomic_unrelated, baseOpts('atomic'));
req(rMultiBeef.status === 'ok' && eq(rMultiBeef.txid, v.txid_c), 'multi_root_beef');
req(rUnrelAtomic.status === 'invalid-receipt', 'atomic_unrelated');
out.push(`multi_root_beef=${rMultiBeef.status}`);
out.push(`atomic_unrelated=${rUnrelAtomic.status}`);

// 7. Wrong subject and missing subject in Atomic (plus syntax-only decode/encode observation)
const rWrongSubj = consumer.verifySpv(v.atomic_wrong_subject, baseOpts('atomic'));
const rMissSubj = consumer.verifySpv(v.atomic_missing_subject, baseOpts('atomic'));
req(rWrongSubj.status === 'invalid-receipt' && rMissSubj.status === 'invalid-receipt', 'wrong_or_missing_subject');
out.push(`atomic_wrong_subject=${rWrongSubj.status}`);
out.push(`atomic_missing_subject=${rMissSubj.status}`);

const decWrong = consumer.decodeAtomicBeef(v.atomic_wrong_subject);
req(decWrong.status === 'ok' && eq(decWrong.subjectTxid, v.txid_a), 'decode_syntax_only');
const encMiss = consumer.encodeAtomicBeef(v.missing_subj, v.v2_ok);
req(encMiss.status === 'ok' && eq(encMiss.atomicBeef, v.atomic_missing_subject), 'encode_syntax_only');
out.push('atomic_decode_syntax_only=ok');
out.push('atomic_encode_syntax_only=ok');

// 8. Txid-only absent agreement rejected in SPV -> missing-dependency (16); merge upgrades txid-only -> raw+BUMP and then verifies
const rTxidBeef = consumer.verifySpv(v.v2_txid_only, baseOpts('beef'));
const rTxidAtomic = consumer.verifySpv(v.atomic_txid_only, baseOpts('atomic'));
req(rTxidBeef.status === 'missing-dependency' && rTxidAtomic.status === 'missing-dependency', 'txid_only_rejected');
out.push(`txid_only_beef=${rTxidBeef.status}`);
out.push(`txid_only_atomic=${rTxidAtomic.status}`);

const merged = consumer.mergeBeef(v.v2_txid_only, v.v2_parent_only);
req(merged.status === 'ok', 'merge_upgrade_ok');
const rMergedSpv = consumer.verifySpv(merged.beef, baseOpts('beef'));
req(rMergedSpv.status === 'ok' && eq(rMergedSpv.txid, v.txid_c), 'merged_spv_ok');
out.push(`merge_upgrade_spv=${rMergedSpv.status}`);

process.stdout.write(out.join('\n') + '\n');
