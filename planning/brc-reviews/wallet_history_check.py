#!/usr/bin/env python3
"""C and JS consumer parity verifier for BRC-46/65/111/112/114/153/164 wallet queries (bsv-av1e.19 / bsv-h1wa.8)."""
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def u16(n: int) -> bytes:
    return struct.pack("<H", n)


def u32(n: int) -> bytes:
    return struct.pack("<I", n)


def u64(n: int) -> bytes:
    return struct.pack("<Q", n)


def blob(b: bytes) -> bytes:
    return u16(len(b)) + b


def opt_blob(b: bytes | None) -> bytes:
    return b"\x00" if b is None else b"\x01" + blob(b)


def blobs(items: list[bytes]) -> bytes:
    return u16(len(items)) + b"".join(blob(x) for x in items)


def encode_list_outputs(basket: bytes | None, tags: list[bytes], rows: list[dict],
                        tag_mode: str = "any", limit: int = 10, offset: int = 0) -> bytes:
    mode = (1 if tag_mode == "all" else 0) | (2 if offset < 0 else 0)
    enc_off = (-offset - 1) if offset < 0 else offset
    out = bytearray([0, mode])
    out += u32(limit) + u32(enc_off)
    out += opt_blob(basket)
    out += blobs(tags)
    out += u16(len(rows))
    for r in rows:
        out += r["txid"] + u32(r["vout"]) + blob(r["basket"]) + blobs(r["tags"])
        out += u64(r["satoshis"]) + bytes([1 if r["spendable"] else 0]) + u64(r.get("created_at", 0))
    return bytes(out)


def encode_list_actions(labels: list[bytes], rows: list[dict],
                        mode_str: str = "any", limit: int = 10, offset: int = 0,
                        with_time: bool = False) -> bytes:
    mode = (1 if mode_str == "all" else 0) | (2 if with_time else 0)
    out = bytearray([0, mode])
    out += u32(limit) + u32(offset)
    out += blobs(labels)
    out += u16(len(rows))
    for r in rows:
        out += r["txid"] + u64(r["satoshis"]) + blobs(r["labels"])
        if with_time:
            ms = r.get("created_at_ms")
            if ms is None:
                out.append(0)
            else:
                out.append(1)
                out += u64(ms)
    return bytes(out)


TX1 = bytes([0x11] * 32)
TX2 = bytes([0x22] * 32)
TX3 = bytes([0x33] * 32)
TX4 = bytes([0x44] * 32)

OUT_ROWS = [
    {"txid": TX1, "vout": 0, "basket": b"savings", "tags": [b"id:AbC123", b"Open"], "satoshis": 500, "spendable": True},
    {"txid": TX2, "vout": 1, "basket": b"savings", "tags": [b"id:other", b"Closed"], "satoshis": 700, "spendable": True},
    {"txid": TX3, "vout": 2, "basket": b"savings", "tags": [b"id:abc123", b"Open"], "satoshis": 999, "spendable": False},
]

ACT_ROWS = [
    {"txid": TX1, "satoshis": 100, "labels": [b"pay"], "created_at_ms": 1000},
    {"txid": TX2, "satoshis": 200, "labels": [b"pay", b"vip"], "created_at_ms": 2000},
    {"txid": TX3, "satoshis": 300, "labels": [b"pay"], "created_at_ms": 3000},
    {"txid": TX4, "satoshis": 400, "labels": [b"pay"], "created_at_ms": None},
]

NEAR_MISS_ROWS = [
    {"txid": TX1, "satoshis": 100, "labels": [b"action time foo"], "created_at_ms": 1000},
]

CASES = [
    # BRC-164 & BRC-112 outputs
    ("brc164-id-ci-all", "outputs", {"basket": "savings", "tags": ["ID:abc123"], "tagMode": "all"},
     encode_list_outputs(b"savings", [b"ID:abc123"], OUT_ROWS, "all"), {"ok": True, "total": 1, "satoshis": 500, "count": 1}),
    ("brc164-id-and-ordinary-all", "outputs", {"basket": "savings", "tags": ["id:abc123", "Open"], "tagMode": "all"},
     encode_list_outputs(b"savings", [b"id:abc123", b"Open"], OUT_ROWS, "all"), {"ok": True, "total": 1, "satoshis": 500, "count": 1}),
    ("brc164-ordinary-case-sensitive", "outputs", {"basket": "savings", "tags": ["open"], "tagMode": "all"},
     encode_list_outputs(b"savings", [b"open"], OUT_ROWS, "all"), {"ok": True, "total": 0, "satoshis": 0, "count": 0}),
    ("brc164-balance-id-ci", "outputs", {"basket": "balance savings", "tags": ["id:abc123"], "tagMode": "all"},
     encode_list_outputs(b"balance savings", [b"id:abc123"], OUT_ROWS, "all"), {"ok": True, "total": 0, "satoshis": 500, "count": 0}),
    ("brc112-balance-spendable-only", "outputs", {"basket": "balance savings", "tags": [], "tagMode": "any"},
     encode_list_outputs(b"balance savings", [], OUT_ROWS, "any"), {"ok": True, "total": 0, "satoshis": 1200, "count": 0}),
    ("brc112-balance-empty-reject", "outputs", {"basket": "balance ", "tags": [], "tagMode": "any"},
     encode_list_outputs(b"balance ", [], OUT_ROWS, "any"), {"ok": False}),
    ("brc112-balance-double-space-reject", "outputs", {"basket": "balance  savings", "tags": [], "tagMode": "any"},
     encode_list_outputs(b"balance  savings", [], OUT_ROWS, "any"), {"ok": False}),
    ("brc112-balance-lower-p-reject", "outputs", {"basket": "balance p mod x", "tags": [], "tagMode": "any"},
     encode_list_outputs(b"balance p mod x", [], OUT_ROWS, "any"), {"ok": False}),
    ("brc112-balance-upper-p-reject", "outputs", {"basket": "balance P mod x", "tags": [], "tagMode": "any"},
     encode_list_outputs(b"balance P mod x", [], OUT_ROWS, "any"), {"ok": False}),
    # BRC-111 & BRC-114 actions
    ("brc111-lower-p-reject", "actions", {"labels": ["p custom"], "labelQueryMode": "any", "withTime": True},
     encode_list_actions([b"p custom"], ACT_ROWS, "any", 10, 0, True), {"ok": False}),
    ("brc111-upper-p-reject", "actions", {"labels": ["P custom"], "labelQueryMode": "any", "withTime": True},
     encode_list_actions([b"P custom"], ACT_ROWS, "any", 10, 0, True), {"ok": False}),
    ("brc114-range-before-pagination", "actions", {"labels": ["action time from 1000", "action time to 3000"], "labelQueryMode": "any", "limit": 1, "offset": 1, "withTime": True},
     encode_list_actions([b"action time from 1000", b"action time to 3000"], ACT_ROWS, "any", 1, 1, True), {"ok": True, "total": 2, "txids": [TX2.hex()]}),
    ("brc114-range-plus-ordinary-all", "actions", {"labels": ["action time from 1000", "action time to 3000", "vip"], "labelQueryMode": "all", "limit": 10, "offset": 0, "withTime": True},
     encode_list_actions([b"action time from 1000", b"action time to 3000", b"vip"], ACT_ROWS, "all", 10, 0, True), {"ok": True, "total": 1, "txids": [TX2.hex()]}),
    ("brc114-from-ge-to-reject", "actions", {"labels": ["action time from 2000", "action time to 2000"], "labelQueryMode": "any", "withTime": True},
     encode_list_actions([b"action time from 2000", b"action time to 2000"], ACT_ROWS, "any", 10, 0, True), {"ok": False}),
    ("brc114-dup-from-reject", "actions", {"labels": ["action time from 1000", "action time from 1500"], "labelQueryMode": "any", "withTime": True},
     encode_list_actions([b"action time from 1000", b"action time from 1500"], ACT_ROWS, "any", 10, 0, True), {"ok": False}),
    ("brc114-bad-ts-reject", "actions", {"labels": ["action time from abc"], "labelQueryMode": "any", "withTime": True},
     encode_list_actions([b"action time from abc"], ACT_ROWS, "any", 10, 0, True), {"ok": False}),
    ("brc114-near-miss-ordinary", "actions", {"labels": ["action time foo"], "labelQueryMode": "any", "withTime": True, "nearMiss": True},
     encode_list_actions([b"action time foo"], NEAR_MISS_ROWS, "any", 10, 0, True), {"ok": True, "total": 1, "txids": [TX1.hex()]}),
    ("legacy-mode-no-time-compat", "actions", {"labels": ["pay", "vip"], "labelQueryMode": "all", "withTime": False},
     encode_list_actions([b"pay", b"vip"], ACT_ROWS, "all", 10, 0, False), {"ok": True, "total": 1, "txids": [TX2.hex()]}),
]


C_HARNESS = r"""
#include "bendbsv.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int hex_decode(const char *hex, uint8_t *out, size_t cap, size_t *out_len) {
    size_t n = strlen(hex);
    if (n % 2 != 0 || n / 2 > cap) return 0;
    for (size_t i = 0; i < n / 2; ++i) {
        unsigned v = 0;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    *out_len = n / 2;
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *worker = argv[1];
    const char *kind = argv[2];
    static uint8_t inbuf[65536];
    static uint8_t outbuf[65536];
    size_t in_len = 0, out_len = 0;
    if (!hex_decode(argv[3], inbuf, sizeof(inbuf), &in_len)) return 3;
    bendbsv_status st;
    if (strcmp(kind, "outputs") == 0) {
        st = bendbsv_wallet_list_outputs(worker, inbuf, in_len, outbuf, sizeof(outbuf), &out_len);
        if (st != BENDBSV_OK) {
            printf("{\"ok\":false,\"code\":%d}\n", (int)st);
            return 0;
        }
        if (out_len < 14) return 4;
        uint32_t total = rd32(outbuf);
        uint64_t sats = rd64(outbuf + 4);
        uint16_t count = rd16(outbuf + 12);
        printf("{\"ok\":true,\"total\":%u,\"satoshis\":%llu,\"count\":%u}\n",
               total, (unsigned long long)sats, (unsigned)count);
        return 0;
    } else if (strcmp(kind, "actions") == 0) {
        st = bendbsv_wallet_list_actions(worker, inbuf, in_len, outbuf, sizeof(outbuf), &out_len);
        if (st != BENDBSV_OK) {
            printf("{\"ok\":false,\"code\":%d}\n", (int)st);
            return 0;
        }
        if (out_len < 6) return 4;
        uint32_t total = rd32(outbuf);
        uint16_t count = rd16(outbuf + 4);
        printf("{\"ok\":true,\"total\":%u,\"txids\":[", total);
        for (uint16_t i = 0; i < count; ++i) {
            if (i) printf(",");
            printf("\"");
            for (int b = 0; b < 32; ++b) printf("%02x", outbuf[6 + i * 32 + b]);
            printf("\"");
        }
        printf("]}\n");
        return 0;
    }
    return 5;
}
"""


JS_HARNESS = r"""
import { pathToFileURL } from 'node:url';
const [,, walletPath, casesJson] = process.argv;
const w = await import(pathToFileURL(walletPath).href);
const enc = new TextEncoder();
const tx = (b) => new Uint8Array(32).fill(b);
const outRows = [
  { txid: tx(0x11), vout: 0, basket: enc.encode('savings'), tags: [enc.encode('id:AbC123'), enc.encode('Open')], satoshis: 500n, spendable: true, createdAt: 0n },
  { txid: tx(0x22), vout: 1, basket: enc.encode('savings'), tags: [enc.encode('id:other'), enc.encode('Closed')], satoshis: 700n, spendable: true, createdAt: 0n },
  { txid: tx(0x33), vout: 2, basket: enc.encode('savings'), tags: [enc.encode('id:abc123'), enc.encode('Open')], satoshis: 999n, spendable: false, createdAt: 0n },
];
const actRowsWithTime = [
  { txid: tx(0x11), satoshis: 100n, labels: ['pay'], createdAtMs: 1000n },
  { txid: tx(0x22), satoshis: 200n, labels: ['pay', 'vip'], createdAtMs: 2000n },
  { txid: tx(0x33), satoshis: 300n, labels: ['pay'], createdAtMs: 3000n },
  { txid: tx(0x44), satoshis: 400n, labels: ['pay'], createdAtMs: null },
];
const actRowsLegacy = actRowsWithTime.map(({ txid, satoshis, labels }) => ({ txid, satoshis, labels }));
const nearMissRows = [{ txid: tx(0x11), satoshis: 100n, labels: ['action time foo'], createdAtMs: 1000n }];

const specs = JSON.parse(casesJson);
const results = {};
for (const [name, kind, cfg] of specs) {
  if (kind === 'outputs') {
    const res = w.listOutputs({
      permission: 'authorized',
      basket: cfg.basket,
      tags: cfg.tags,
      tagMode: cfg.tagMode,
      limit: 10,
      offset: 0,
      rows: outRows,
    });
    results[name] = res.status === 'ok'
      ? { ok: true, total: res.total, satoshis: Number(res.satoshis), count: res.rows.length }
      : { ok: false, status: res.status };
  } else {
    const rows = cfg.nearMiss ? nearMissRows : (cfg.withTime ? actRowsWithTime : actRowsLegacy);
    const res = w.listActions({
      permission: 'authorized',
      labels: cfg.labels,
      labelQueryMode: cfg.labelQueryMode,
      limit: cfg.limit ?? 10,
      offset: cfg.offset ?? 0,
      rows,
    });
    results[name] = res.status === 'ok'
      ? { ok: true, total: res.total, txids: res.rows.map(r => Buffer.from(r.txid).toString('hex')) }
      : { ok: false, status: res.status };
  }
}
console.log(JSON.stringify(results));
"""


def _win_path(p: Path) -> str:
    return subprocess.check_output(["wslpath", "-w", str(p)], text=True).strip()


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    staged = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else (root / ".scratch/av1e-19-consumer")
    node_bin = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("NODE_BIN", "node")
    c_root = staged / "c"
    js_wallet = staged / "js/esm/wallet.mjs"
    worker = c_root / "libexec/bendbsv-wallet-worker"
    assert worker.exists(), f"missing C worker: {worker}"
    assert js_wallet.exists(), f"missing JS wallet: {js_wallet}"

    with tempfile.TemporaryDirectory(prefix="wallet-hist-check-") as td:
        tdir = Path(td)
        c_src = tdir / "check.c"
        c_bin = tdir / "check"
        c_src.write_text(C_HARNESS, encoding="utf-8", newline="\n")
        subprocess.run([
            "clang", "-std=c99", "-O2", "-I", str(c_root / "include"),
            str(c_src), str(c_root / "lib/libbendbsv.a"), "-pthread", "-o", str(c_bin),
        ], check=True)

        js_src = staged / "_wallet_hist_check.mjs"
        js_src.write_text(JS_HARNESS, encoding="utf-8", newline="\n")
        try:
            js_specs = [[name, kind, cfg] for name, kind, cfg, _, _ in CASES]
            if node_bin.endswith(".exe"):
                js_cmd = [node_bin, _win_path(js_src), _win_path(js_wallet), json.dumps(js_specs)]
            else:
                js_cmd = [node_bin, str(js_src), str(js_wallet), json.dumps(js_specs)]
            js_out = subprocess.check_output(js_cmd, text=True)
        finally:
            js_src.unlink(missing_ok=True)
        js_results = json.loads(js_out)

        for name, kind, cfg, payload, want in CASES:
            c_out = subprocess.check_output([str(c_bin), str(worker), kind, payload.hex()], text=True)
            c_res = json.loads(c_out)
            j_res = js_results[name]
            if want["ok"]:
                assert c_res.get("ok") is True, f"C {name} failed: {c_res}"
                assert j_res.get("ok") is True, f"JS {name} failed: {j_res}"
                for k, v in want.items():
                    assert c_res[k] == v, f"C {name} {k}: got {c_res[k]!r} want {v!r}"
                    assert j_res[k] == v, f"JS {name} {k}: got {j_res[k]!r} want {v!r}"
            else:
                assert c_res.get("ok") is False, f"C {name} unexpectedly succeeded: {c_res}"
                assert j_res.get("ok") is False, f"JS {name} unexpectedly succeeded: {j_res}"
            print(f"PASS {name} (C+JS parity)")

    print(f"WALLET_HISTORY_CHECK_OK cases={len(CASES)} c_js_parity=ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
