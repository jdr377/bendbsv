"""Offline C and JS consumer verification for BRC-36 portable records (bsv-av1e.28).

Usage (Linux / WSL):
    python3 -B planning/brc-reviews/foundations/brc36_consumer_check.py /path/to/core-build [node]
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def compact_size(value: int) -> bytes:
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFFFFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def encode_brc36_binary(txid: bytes, vout: int, satoshis: int, script, tx: bytes) -> bytes:
    disp = txid[::-1]
    script_part = b"\xff" * 9 if script is None else compact_size(len(script)) + script
    return disp + compact_size(vout) + compact_size(satoshis) + script_part + compact_size(len(tx)) + tx


def build_synthetic_fixtures(node: str):
    script = r"""
import { paymentFixture } from './conformance/fixtures/private-overlays/verified_funding.mjs';
function output(amount, sc) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(amount));
  return Buffer.concat([b, Buffer.of(sc.length), sc]);
}
const outputs = [output(1000, Buffer.of(0x51)), output(1000, Buffer.of(0x52)), output(0, Buffer.alloc(0))];
const ordinary = paymentFixture(outputs);
const badSpend = paymentFixture(outputs, Buffer.of(0, 0x69));
process.stdout.write(JSON.stringify({
  ord_id: ordinary.id.toString('hex'),
  ord_parent: ordinary.parent.toString('hex'),
  ord_v2: ordinary.v2.toString('hex'),
  ord_header: ordinary.header.toString('hex'),
  ord_anchor: ordinary.anchor.toString('hex'),
  bad_id: badSpend.id.toString('hex'),
  bad_v2: badSpend.v2.toString('hex'),
  bad_header: badSpend.header.toString('hex'),
  bad_anchor: badSpend.anchor.toString('hex'),
}));
"""
    raw = subprocess.check_output([node, "--input-type=module", "-e", script], cwd=ROOT, text=True)
    return {k: bytes.fromhex(v) for k, v in json.loads(raw).items()}


JS_CHECK = r"""
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const consumer = await import(pathToFileURL(join(process.argv[2], 'consumer.mjs')));
const raw = JSON.parse(readFileSync(0, 'utf8'));
const hex = (k) => Uint8Array.from(Buffer.from(raw[k], 'hex'));
const ordId = hex('ord_id');
const ordParent = hex('ord_parent');
const ordV2 = hex('ord_v2');
const ordHeader = hex('ord_header');
const ordAnchor = hex('ord_anchor');
const badId = hex('bad_id');
const badV2 = hex('bad_v2');
const badHeader = hex('bad_header');
const badAnchor = hex('bad_anchor');
const binPresentExp = hex('bin_present');
const binAbsentExp = hex('bin_absent');
const binEmptyExp = hex('bin_empty');
const jsonPresentExp = raw.json_present;
const jsonAbsentExp = raw.json_absent;
const jsonEmptyExp = raw.json_empty;
const sc52 = Uint8Array.of(0x52);
const scEmpty = new Uint8Array(0);
const tinyTx = Uint8Array.of(1, 1, 1, 1);

const baseOpts = (header, anchor) => ({
  mode: 'atomic',
  baseHeight: 100n,
  anchor: anchor ? { height: 100n, id: anchor } : null,
  headers: [header],
  flags: 1,
  scriptWork: 256,
  minimumFee: 0n,
});

// 1. Binary & JSON codec roundtrips (present, absent -1, empty 00/"")
const ebP = consumer.brc36EncodeBinary({ txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: ordV2 });
assert.equal(ebP.status, 'ok');
assert.deepEqual(ebP.bytes, binPresentExp);
const dbP = consumer.brc36DecodeBinary(ebP.bytes);
assert.equal(dbP.status, 'ok');
assert.deepEqual(dbP.record, { txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: ordV2 });

const ebA = consumer.brc36EncodeBinary({ txid: ordId, vout: 1, satoshis: 1000n, lockingScript: null, tx: ordV2 });
assert.equal(ebA.status, 'ok');
assert.deepEqual(ebA.bytes, binAbsentExp);
const dbA = consumer.brc36DecodeBinary(ebA.bytes);
assert.equal(dbA.status, 'ok');
assert.equal(dbA.record.lockingScript, null);

const ebE = consumer.brc36EncodeBinary({ txid: ordId, vout: 2, satoshis: 0n, lockingScript: scEmpty, tx: ordV2 });
assert.equal(ebE.status, 'ok');
assert.deepEqual(ebE.bytes, binEmptyExp);
const dbE = consumer.brc36DecodeBinary(ebE.bytes);
assert.equal(dbE.status, 'ok');
assert.deepEqual(dbE.record.lockingScript, scEmpty);

const ejP = consumer.brc36EncodeJson({ txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: ordV2 });
assert.equal(ejP.status, 'ok');
assert.equal(ejP.json, jsonPresentExp);
assert.deepEqual(consumer.brc36DecodeJson(ejP.json).record, { txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: ordV2 });

const ejA = consumer.brc36EncodeJson({ txid: ordId, vout: 1, satoshis: 1000n, lockingScript: null, tx: ordV2 });
assert.equal(ejA.status, 'ok');
assert.equal(ejA.json, jsonAbsentExp);
assert.equal(consumer.brc36DecodeJson(ejA.json).record.lockingScript, null);

const ejE = consumer.brc36EncodeJson({ txid: ordId, vout: 2, satoshis: 0n, lockingScript: scEmpty, tx: ordV2 });
assert.equal(ejE.status, 'ok');
assert.equal(ejE.json, jsonEmptyExp);
assert.deepEqual(consumer.brc36DecodeJson(ejE.json).record.lockingScript, scEmpty);

// 2. VarInt boundaries
for (const vout of [0, 1, 252, 253, 65535, 65536, 0xffffffff]) {
  const e = consumer.brc36EncodeBinary({ txid: ordId, vout, satoshis: 1n, lockingScript: null, tx: tinyTx });
  assert.equal(e.status, 'ok');
  assert.equal(consumer.brc36DecodeBinary(e.bytes).record.vout, vout);
}
for (const satoshis of [0n, 252n, 253n, 65535n, 65536n, 4294967296n, 2100000000000000n]) {
  const e = consumer.brc36EncodeBinary({ txid: ordId, vout: 0, satoshis, lockingScript: null, tx: tinyTx });
  assert.equal(e.status, 'ok');
  assert.equal(consumer.brc36DecodeBinary(e.bytes).record.satoshis, satoshis);
}

// 3. Format negative controls
assert.equal(consumer.brc36DecodeBinary(Uint8Array.of(...ebP.bytes, 0)).status, 'invalid-format');
assert.equal(consumer.brc36EncodeBinary({ txid: ordId, vout: 0, satoshis: 1n, lockingScript: null, tx: scEmpty }).status, 'invalid-format');
assert.equal(consumer.brc36DecodeJson(jsonAbsentExp.replace('"tx":', '"basket":"default","tx":')).status, 'invalid-format');

// 4. Verified output binding (binary & JSON)
for (const [fn, p, a, e] of [
  [consumer.brc36VerifyBinary, ebP.bytes, ebA.bytes, ebE.bytes],
  [consumer.brc36VerifyJson, ejP.json, ejA.json, ejE.json],
]) {
  const vp = fn(p, baseOpts(ordHeader, ordAnchor));
  assert.equal(vp.status, 'ok');
  assert.deepEqual(vp.outpoint, { txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52 });
  const va = fn(a, baseOpts(ordHeader, ordAnchor));
  assert.equal(va.status, 'ok');
  assert.deepEqual(va.outpoint, { txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52 });
  const ve = fn(e, baseOpts(ordHeader, ordAnchor));
  assert.equal(ve.status, 'ok');
  assert.deepEqual(ve.outpoint, { txid: ordId, vout: 2, satoshis: 0n, lockingScript: scEmpty });
}

// 5. All 7 mutation controls through BOTH binary and JSON
const encBoth = (rec) => [
  consumer.brc36EncodeBinary(rec).bytes,
  consumer.brc36EncodeJson(rec).json,
];
const mutCases = [
  ['subject', { txid: ordParent, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: ordV2 }, ordHeader, ordAnchor, 'invalid-receipt'],
  ['vout', { txid: ordId, vout: 3, satoshis: 1000n, lockingScript: sc52, tx: ordV2 }, ordHeader, ordAnchor, 'no-output'],
  ['amount', { txid: ordId, vout: 1, satoshis: 999n, lockingScript: sc52, tx: ordV2 }, ordHeader, ordAnchor, 'payment-amount-short'],
  ['script', { txid: ordId, vout: 0, satoshis: 1000n, lockingScript: sc52, tx: ordV2 }, ordHeader, ordAnchor, 'payment-script-mismatch'],
  ['anchor', { txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: ordV2 }, ordHeader, null, 'untrusted-anchor'],
  ['ancestry', { txid: badId, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: badV2 }, badHeader, badAnchor, 'script-invalid'],
  ['non-atomic', { txid: ordId, vout: 1, satoshis: 1000n, lockingScript: sc52, tx: ordV2.slice(36) }, ordHeader, ordAnchor, 'invalid-receipt'],
];
for (const [label, rec, hdr, anc, want] of mutCases) {
  const [b, j] = encBoth(rec);
  assert.equal(consumer.brc36VerifyBinary(b, baseOpts(hdr, anc)).status, want, `binary mutation ${label}`);
  assert.equal(consumer.brc36VerifyJson(j, baseOpts(hdr, anc)).status, want, `json mutation ${label}`);
}

console.log('JS BRC-36 consumer OK');
"""

C_CHECK = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "bendbsv.h"
#include "brc36_vectors.h"

static bendbsv_spv_options make_spv(const uint8_t hdr[80], const uint8_t *anchor) {
    bendbsv_spv_options o;
    memset(&o, 0, sizeof o);
    o.mode = BENDBSV_ATOMIC_BEEF;
    o.script_flags = BENDBSV_FORK_ID;
    o.has_anchor = anchor ? 1u : 0u;
    o.script_work = 256u;
    o.base_height = 100u;
    o.anchor_height = 100u;
    if (anchor) memcpy(o.anchor_id, anchor, 32);
    o.headers = (const uint8_t (*)[80])hdr;
    o.header_count = 1u;
    return o;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *worker = argv[1];
    bendbsv_session *sess = NULL;
    assert(bendbsv_session_open(worker, NULL, 15000, &sess) == BENDBSV_OK);

    uint8_t out[8192], sc_buf[256], tx_buf[8192];
    size_t out_len = 0;
    const uint8_t sc52[1] = {0x52};
    const uint8_t tiny_tx[4] = {1, 1, 1, 1};

    /* 1. One-shot binary & JSON encode/decode exact match (present, absent -1, empty 00) */
    bendbsv_brc36_record rec = {0};
    memcpy(rec.txid, ord_id, 32);
    rec.vout = 1u;
    rec.satoshis = 1000u;
    rec.has_locking_script = 1u;
    rec.locking_script = sc52;
    rec.locking_script_len = 1u;
    rec.tx = ord_v2;
    rec.tx_len = sizeof ord_v2;

    assert(bendbsv_brc36_encode(worker, BENDBSV_BRC36_BINARY, &rec, out, sizeof out, &out_len) == BENDBSV_OK);
    assert(out_len == sizeof bin_present && memcmp(out, bin_present, out_len) == 0);

    bendbsv_brc36_decoded dec = {0};
    assert(bendbsv_brc36_decode(worker, BENDBSV_BRC36_BINARY, out, out_len, &dec, sc_buf, 0, tx_buf, 0) == BENDBSV_BUFFER_TOO_SMALL);
    assert(dec.locking_script_len == 1u && dec.tx_len == sizeof ord_v2);
    assert(bendbsv_brc36_decode(worker, BENDBSV_BRC36_BINARY, out, out_len, &dec, sc_buf, sizeof sc_buf, tx_buf, sizeof tx_buf) == BENDBSV_OK);
    assert(memcmp(dec.txid, ord_id, 32) == 0 && dec.vout == 1u && dec.satoshis == 1000u);
    assert(dec.has_locking_script == 1u && dec.locking_script_len == 1u && sc_buf[0] == 0x52);
    assert(dec.tx_len == sizeof ord_v2 && memcmp(tx_buf, ord_v2, sizeof ord_v2) == 0);

    /* Absent script (-1 sentinel) & empty script (0x00) via session */
    bendbsv_brc36_record rec_abs = rec;
    rec_abs.has_locking_script = 0u;
    rec_abs.locking_script = NULL;
    rec_abs.locking_script_len = 0u;
    assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_BINARY, &rec_abs, out, sizeof out, &out_len) == BENDBSV_OK);
    assert(out_len == sizeof bin_absent && memcmp(out, bin_absent, out_len) == 0);
    assert(bendbsv_session_brc36_decode(sess, BENDBSV_BRC36_BINARY, out, out_len, &dec, sc_buf, sizeof sc_buf, tx_buf, sizeof tx_buf) == BENDBSV_OK);
    assert(dec.has_locking_script == 0u && dec.locking_script_len == 0u);

    bendbsv_brc36_record rec_empty = rec;
    rec_empty.vout = 2u;
    rec_empty.satoshis = 0u;
    rec_empty.has_locking_script = 1u;
    rec_empty.locking_script = NULL;
    rec_empty.locking_script_len = 0u;
    assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_BINARY, &rec_empty, out, sizeof out, &out_len) == BENDBSV_OK);
    assert(out_len == sizeof bin_empty && memcmp(out, bin_empty, out_len) == 0);
    assert(bendbsv_session_brc36_decode(sess, BENDBSV_BRC36_BINARY, out, out_len, &dec, sc_buf, sizeof sc_buf, tx_buf, sizeof tx_buf) == BENDBSV_OK);
    assert(dec.has_locking_script == 1u && dec.locking_script_len == 0u && dec.vout == 2u && dec.satoshis == 0u);

    /* JSON exact match */
    assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_JSON, &rec, out, sizeof out, &out_len) == BENDBSV_OK);
    assert(out_len == sizeof json_present && memcmp(out, json_present, out_len) == 0);
    assert(bendbsv_session_brc36_decode(sess, BENDBSV_BRC36_JSON, out, out_len, &dec, sc_buf, sizeof sc_buf, tx_buf, sizeof tx_buf) == BENDBSV_OK);
    assert(dec.has_locking_script == 1u && dec.locking_script_len == 1u && sc_buf[0] == 0x52);

    assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_JSON, &rec_abs, out, sizeof out, &out_len) == BENDBSV_OK);
    assert(out_len == sizeof json_absent && memcmp(out, json_absent, out_len) == 0);
    assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_JSON, &rec_empty, out, sizeof out, &out_len) == BENDBSV_OK);
    assert(out_len == sizeof json_empty && memcmp(out, json_empty, out_len) == 0);

    /* 2. VarInt boundaries */
    const uint32_t vouts[] = {0u, 1u, 252u, 253u, 65535u, 65536u, 0xffffffffu};
    for (size_t i = 0; i < sizeof vouts / sizeof vouts[0]; ++i) {
        bendbsv_brc36_record r = rec_abs;
        r.vout = vouts[i];
        r.satoshis = 1u;
        r.tx = tiny_tx;
        r.tx_len = sizeof tiny_tx;
        assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_BINARY, &r, out, sizeof out, &out_len) == BENDBSV_OK);
        assert(bendbsv_session_brc36_decode(sess, BENDBSV_BRC36_BINARY, out, out_len, &dec, sc_buf, sizeof sc_buf, tx_buf, sizeof tx_buf) == BENDBSV_OK);
        assert(dec.vout == vouts[i]);
    }
    const uint64_t sats[] = {0u, 252u, 253u, 65535u, 65536u, 4294967296ULL, 2100000000000000ULL};
    for (size_t i = 0; i < sizeof sats / sizeof sats[0]; ++i) {
        bendbsv_brc36_record r = rec_abs;
        r.vout = 0u;
        r.satoshis = sats[i];
        r.tx = tiny_tx;
        r.tx_len = sizeof tiny_tx;
        assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_BINARY, &r, out, sizeof out, &out_len) == BENDBSV_OK);
        assert(bendbsv_session_brc36_decode(sess, BENDBSV_BRC36_BINARY, out, out_len, &dec, sc_buf, sizeof sc_buf, tx_buf, sizeof tx_buf) == BENDBSV_OK);
        assert(dec.satoshis == sats[i]);
    }

    /* Format negative: trailing byte, empty tx */
    memcpy(out, bin_present, sizeof bin_present);
    out[sizeof bin_present] = 0;
    assert(bendbsv_session_brc36_decode(sess, BENDBSV_BRC36_BINARY, out, sizeof bin_present + 1, &dec, sc_buf, sizeof sc_buf, tx_buf, sizeof tx_buf) == BENDBSV_INVALID_FORMAT);
    bendbsv_brc36_record rec_notx = rec_abs;
    rec_notx.tx = NULL;
    rec_notx.tx_len = 0u;
    assert(bendbsv_session_brc36_encode(sess, BENDBSV_BRC36_BINARY, &rec_notx, out, sizeof out, &out_len) == BENDBSV_INVALID_FORMAT);

    /* 3. Verified output binding (binary & JSON: present, absent -1, empty) */
    bendbsv_spv_options spv_ok = make_spv(ord_header, ord_anchor);
    bendbsv_spv_options spv_untrusted = make_spv(ord_header, NULL);
    bendbsv_spv_options spv_bad = make_spv(bad_header, bad_anchor);
    bendbsv_verified_outpoint vo = {0};

    assert(bendbsv_brc36_verify(worker, BENDBSV_BRC36_BINARY, bin_present, sizeof bin_present, &spv_ok, &vo, sc_buf, 0) == BENDBSV_BUFFER_TOO_SMALL);
    assert(vo.locking_script_len == 1u);
    assert(bendbsv_session_brc36_verify(sess, BENDBSV_BRC36_BINARY, bin_present, sizeof bin_present, &spv_ok, &vo, sc_buf, sizeof sc_buf) == BENDBSV_OK);
    assert(memcmp(vo.txid, ord_id, 32) == 0 && vo.vout == 1u && vo.satoshis == 1000u && vo.locking_script_len == 1u && sc_buf[0] == 0x52);

    assert(bendbsv_session_brc36_verify(sess, BENDBSV_BRC36_BINARY, bin_absent, sizeof bin_absent, &spv_ok, &vo, sc_buf, sizeof sc_buf) == BENDBSV_OK);
    assert(vo.vout == 1u && vo.satoshis == 1000u && vo.locking_script_len == 1u && sc_buf[0] == 0x52);

    assert(bendbsv_session_brc36_verify(sess, BENDBSV_BRC36_BINARY, bin_empty, sizeof bin_empty, &spv_ok, &vo, sc_buf, sizeof sc_buf) == BENDBSV_OK);
    assert(vo.vout == 2u && vo.satoshis == 0u && vo.locking_script_len == 0u);

    assert(bendbsv_session_brc36_verify(sess, BENDBSV_BRC36_JSON, json_present, sizeof json_present, &spv_ok, &vo, sc_buf, sizeof sc_buf) == BENDBSV_OK);
    assert(vo.vout == 1u && vo.satoshis == 1000u && vo.locking_script_len == 1u && sc_buf[0] == 0x52);

    assert(bendbsv_session_brc36_verify(sess, BENDBSV_BRC36_JSON, json_absent, sizeof json_absent, &spv_ok, &vo, sc_buf, sizeof sc_buf) == BENDBSV_OK);
    assert(vo.vout == 1u && vo.satoshis == 1000u && vo.locking_script_len == 1u && sc_buf[0] == 0x52);

    assert(bendbsv_session_brc36_verify(sess, BENDBSV_BRC36_JSON, json_empty, sizeof json_empty, &spv_ok, &vo, sc_buf, sizeof sc_buf) == BENDBSV_OK);
    assert(vo.vout == 2u && vo.satoshis == 0u && vo.locking_script_len == 0u);

    /* 4. All 7 mutation controls through BOTH binary and JSON */
    struct {
        bendbsv_brc36_record rec;
        bendbsv_spv_options opts;
        bendbsv_status want;
    } muts[7];
    for (int i = 0; i < 7; ++i) { muts[i].rec = rec; muts[i].opts = spv_ok; }
    memcpy(muts[0].rec.txid, ord_parent, 32); muts[0].want = BENDBSV_INVALID_RECEIPT;
    muts[1].rec.vout = 3u; muts[1].want = BENDBSV_NO_OUTPUT;
    muts[2].rec.satoshis = 999u; muts[2].want = BENDBSV_PAYMENT_AMOUNT_SHORT;
    muts[3].rec.vout = 0u; muts[3].want = BENDBSV_PAYMENT_SCRIPT_MISMATCH;
    muts[4].opts = spv_untrusted; muts[4].want = BENDBSV_UNTRUSTED_ANCHOR;
    memcpy(muts[5].rec.txid, bad_id, 32); muts[5].rec.tx = bad_v2; muts[5].rec.tx_len = sizeof bad_v2; muts[5].opts = spv_bad; muts[5].want = BENDBSV_SCRIPT_INVALID;
    muts[6].rec.tx = ord_v2 + 36; muts[6].rec.tx_len = sizeof ord_v2 - 36; muts[6].want = BENDBSV_INVALID_RECEIPT;

    for (int i = 0; i < 7; ++i) {
        for (uint8_t fmt = 0; fmt <= 1; ++fmt) {
            assert(bendbsv_session_brc36_encode(sess, fmt, &muts[i].rec, out, sizeof out, &out_len) == BENDBSV_OK);
            bendbsv_status got = bendbsv_session_brc36_verify(sess, fmt, out, out_len, &muts[i].opts, &vo, sc_buf, sizeof sc_buf);
            assert(got == muts[i].want);
        }
    }

    bendbsv_session_close(sess);
    puts("C BRC-36 consumer OK");
    return 0;
}
"""


def main():
    prefix = Path(sys.argv[1]).resolve()
    node = sys.argv[2] if len(sys.argv) > 2 else "node"
    js = prefix / "js/esm"
    c = prefix / "c"
    fx = build_synthetic_fixtures(node)

    disp = fx["ord_id"][::-1].hex()
    v2_hex = fx["ord_v2"].hex()
    bin_present = encode_brc36_binary(fx["ord_id"], 1, 1000, b"\x52", fx["ord_v2"])
    bin_absent = encode_brc36_binary(fx["ord_id"], 1, 1000, None, fx["ord_v2"])
    bin_empty = encode_brc36_binary(fx["ord_id"], 2, 0, b"", fx["ord_v2"])
    json_present = f'{{"outpoint":"{disp}.1","satoshis":1000,"lockingScript":"52","tx":"{v2_hex}"}}'
    json_absent = f'{{"outpoint":"{disp}.1","satoshis":1000,"tx":"{v2_hex}"}}'
    json_empty = f'{{"outpoint":"{disp}.2","satoshis":0,"lockingScript":"","tx":"{v2_hex}"}}'

    payload = {k: v.hex() for k, v in fx.items()}
    payload.update({
        "bin_present": bin_present.hex(),
        "bin_absent": bin_absent.hex(),
        "bin_empty": bin_empty.hex(),
        "json_present": json_present,
        "json_absent": json_absent,
        "json_empty": json_empty,
    })

    def native(path: Path) -> str:
        if node.endswith(".exe"):
            return subprocess.check_output(["wslpath", "-w", str(path)], text=True).strip()
        return str(path)

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        js_file = td_path / "brc36_js_check.mjs"
        js_file.write_text(JS_CHECK, encoding="utf-8", newline="\n")
        subprocess.run([node, native(js_file), native(js)], input=json.dumps(payload), text=True, check=True)

        vec_arrays = {
            **fx,
            "bin_present": bin_present,
            "bin_absent": bin_absent,
            "bin_empty": bin_empty,
            "json_present": json_present.encode("ascii"),
            "json_absent": json_absent.encode("ascii"),
            "json_empty": json_empty.encode("ascii"),
        }
        (td_path / "brc36_vectors.h").write_text(
            "".join(
                f"static const unsigned char {k}[] = {{" + ",".join(map(str, v)) + "};\n"
                for k, v in vec_arrays.items()
            ),
            encoding="utf-8",
            newline="\n",
        )
        c_file = td_path / "brc36_c_check.c"
        c_file.write_text(C_CHECK, encoding="utf-8", newline="\n")
        exe = td_path / "brc36_c_check"
        subprocess.run(
            ["clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-I", str(td_path),
             "-I", str(c / "include"), str(c_file), str(c / "lib/libbendbsv.a"), "-pthread", "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe), str(c / "libexec/bendbsv-worker")], check=True)


if __name__ == "__main__":
    main()
