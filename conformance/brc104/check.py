#!/usr/bin/env python3
"""End-to-end BRC-104 HTTP Transport for BRC-103 Mutual Authentication check
across compiled Bend (auth-real native C), public C (libbendbsv), public JS
(@bendbsv/core), real offline HTTP/1.1 loopback server+client, and Bend-bypass
controls.
"""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import git, require  # noqa: E402

BRC104_PIN_PATH = ROOT / "ReferenceRepos/BRCs/peer-to-peer/0104.md"
BRC104_PIN_SHA256 = "0a90375e0bc394fe850c7b991f115c2d91541c642bb92b647065fd97287e196f"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

SHARED_IDS = [
    "brc104-get-empty-path-default-slash-ok",
    "brc104-post-query-json-body-and-resp-ok",
    "brc104-402-payment-required-response-ok",
    "brc104-unsigned-header-mutation-ignored-and-excluded",
    "brc104-altered-method-rejected",
    "brc104-altered-path-rejected",
    "brc104-altered-query-rejected",
    "brc104-altered-signed-header-rejected",
    "brc104-altered-body-rejected",
    "brc104-altered-response-status-rejected",
    "brc104-mismatched-response-reqid-rejected",
    "brc104-replayed-http-request-rejected",
]

JS_EXTRA_IDS = [
    "brc104-js-duplicate-auth-header-rejected",
    "brc104-js-empty-json-body-braces-framed",
]

LOOPBACK_IDS = [
    "loopback-well-known-auth-handshake-ok",
    "loopback-get-root-200-middleware-ct-ok",
    "loopback-post-402-payment-required-ok",
    "loopback-tampered-body-401-and-no-dispatch",
    "loopback-duplicate-auth-header-400",
    "loopback-replayed-request-401",
]


# --- Independent pure-Python secp256k1 + BRC-104 preimage oracle ---

def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def scalar_mul(k: int, pt):
    k %= SECP_N
    acc, addend = None, pt
    while k:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def sec_compressed(pt) -> bytes:
    x, y = pt
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def compact_size(n: int) -> bytes:
    if n < 0:
        return b"\xff" * 9  # BRC-104 -1 sentinel (uint64 max varint)
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return bytes([253, n & 0xFF, (n >> 8) & 0xFF])
    if n <= 0xFFFFFFFF:
        return bytes([254]) + struct.pack("<I", n)
    return bytes([255]) + struct.pack("<Q", n)


def len_prefixed(b: bytes) -> bytes:
    return compact_size(len(b)) + b


def opt_bytes(b: bytes | None) -> bytes:
    if not b:
        return compact_size(-1)
    return len_prefixed(b)


def brc104_included_headers(headers: list[tuple[str, str]], serving: bool) -> list[tuple[str, str]]:
    out = []
    for k, val in headers:
        lk = k.lower()
        inc = (
            lk == "authorization"
            or (lk == "content-type" and not serving)
            or (lk.startswith("x-bsv-") and not lk.startswith("x-bsv-auth-"))
        )
        if inc:
            out.append((lk, val))
    out.sort(key=lambda kv: kv[0].encode("utf-8"))
    return out


def enc_headers_wire(headers: list[tuple[str, str]]) -> bytes:
    out = bytearray(compact_size(len(headers)))
    for k, val in headers:
        out += len_prefixed(k.encode("utf-8")) + len_prefixed(val.encode("utf-8"))
    return bytes(out)


def brc104_req_preimage_oracle(req_id: bytes, method: str, path: str, query: str | None,
                               headers: list[tuple[str, str]], body: bytes | None) -> tuple[bytes, bytes]:
    signing_path = path if path else "/"
    inc = brc104_included_headers(headers, serving=False)
    pre = bytearray(req_id)
    pre += len_prefixed(method.encode("utf-8"))
    pre += len_prefixed(signing_path.encode("utf-8"))
    pre += opt_bytes(query.encode("utf-8") if query else None)
    pre += enc_headers_wire(inc)
    pre += opt_bytes(body)
    return bytes(pre), enc_headers_wire(inc)


def brc104_resp_preimage_oracle(req_id: bytes, status: int,
                                headers: list[tuple[str, str]], body: bytes | None) -> tuple[bytes, bytes]:
    inc = brc104_included_headers(headers, serving=True)
    pre = bytearray(req_id)
    pre += compact_size(status)
    pre += enc_headers_wire(inc)
    pre += opt_bytes(body)
    return bytes(pre), enc_headers_wire(inc)


def generate_vectors() -> dict:
    alice_priv = 0x11
    bob_priv = 0x1D
    alice_pub = sec_compressed(scalar_mul(alice_priv, SECP_G))
    bob_pub = sec_compressed(scalar_mul(bob_priv, SECP_G))

    n_a = bytes([0xA1] * 32)
    n_b = bytes([0xB1] * 32)
    n_m1 = bytes([0x11] * 32)
    n_m2 = bytes([0x22] * 32)
    n_m3 = bytes([0x33] * 32)
    n_m4 = bytes([0x44] * 32)
    n_m5 = bytes([0x55] * 32)
    req_id_1 = bytes([0xD1] * 32)
    req_id_2 = bytes([0xD2] * 32)

    req1_hdrs = [
        ("X-BSV-Payment", "pay-1"),
        ("Authorization", "Bearer tok"),
        ("Cookie", "sid=1"),
        ("Accept", "*/*"),
        ("X-BSV-Auth-Fake", "bad"),
    ]
    req1_hdrs_mut_unsigned = [
        ("X-BSV-Payment", "pay-1"),
        ("Authorization", "Bearer tok"),
        ("Cookie", "sid=hijacked"),
        ("User-Agent", "evil"),
    ]
    req1_hdrs_mut_signed = [
        ("X-BSV-Payment", "pay-9"),
        ("Authorization", "Bearer tok"),
    ]
    req2_hdrs = [
        ("X-BSV-Payment", "sat-9"),
        ("Content-Type", "application/json"),
        ("User-Agent", "test"),
    ]
    resp2_hdrs = [
        ("Content-Type", "application/json"),
        ("X-BSV-Receipt", "ok-1"),
        ("X-BSV-Auth-Fake", "drop"),
    ]
    resp2_hdrs_mut_ct = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("X-BSV-Receipt", "ok-1"),
    ]
    resp402_hdrs = [
        ("X-BSV-Payment-Satoshis-Required", "500"),
        ("Content-Type", "application/json"),
    ]

    pre_req1, sh_req1 = brc104_req_preimage_oracle(req_id_1, "GET", "", None, req1_hdrs, None)
    pre_req2, _ = brc104_req_preimage_oracle(req_id_2, "POST", "/api/items", "?limit=5", req2_hdrs, b'{"a":1}')
    pre_resp2, sh_resp2 = brc104_resp_preimage_oracle(req_id_2, 200, resp2_hdrs, b'{"ok":true}')
    pre_resp402, _ = brc104_resp_preimage_oracle(req_id_1, 402, resp402_hdrs, b'{"error":"payment required"}')
    pre_empty_json, _ = brc104_req_preimage_oracle(
        req_id_1, "POST", "/empty", None, [("Content-Type", "application/json")], b"{}",
    )

    return {
        "alice_priv_hex": alice_priv.to_bytes(32, "big").hex(),
        "alice_pub_hex": alice_pub.hex(),
        "bob_priv_hex": bob_priv.to_bytes(32, "big").hex(),
        "bob_pub_hex": bob_pub.hex(),
        "nonce_a_hex": n_a.hex(),
        "nonce_b_hex": n_b.hex(),
        "nonce_m1_hex": n_m1.hex(),
        "nonce_m2_hex": n_m2.hex(),
        "nonce_m3_hex": n_m3.hex(),
        "nonce_m4_hex": n_m4.hex(),
        "nonce_m5_hex": n_m5.hex(),
        "req_id_1_hex": req_id_1.hex(),
        "req_id_2_hex": req_id_2.hex(),
        "time_t0_hex": struct.pack("<QQQ", 1000, 600, 30).hex(),
        "req1_headers_hex": enc_headers_wire(req1_hdrs).hex(),
        "req1_headers_mutated_unsigned_hex": enc_headers_wire(req1_hdrs_mut_unsigned).hex(),
        "req1_headers_mutated_signed_hex": enc_headers_wire(req1_hdrs_mut_signed).hex(),
        "req2_headers_hex": enc_headers_wire(req2_hdrs).hex(),
        "resp2_headers_hex": enc_headers_wire(resp2_hdrs).hex(),
        "resp2_headers_mutated_ct_hex": enc_headers_wire(resp2_hdrs_mut_ct).hex(),
        "resp402_headers_hex": enc_headers_wire(resp402_hdrs).hex(),
        "expected_req1_preimage_hex": pre_req1.hex(),
        "expected_req1_signed_hdrs_hex": sh_req1.hex(),
        "expected_req2_preimage_hex": pre_req2.hex(),
        "expected_resp2_preimage_hex": pre_resp2.hex(),
        "expected_resp2_signed_hdrs_hex": sh_resp2.hex(),
        "expected_resp402_preimage_hex": pre_resp402.hex(),
        "expected_empty_json_preimage_hex": pre_empty_json.hex(),
    }


def write_c_vectors_header(vec: dict, path: Path) -> None:
    def arr(name: str, hex_str: str) -> str:
        bs = bytes.fromhex(hex_str)
        body = ", ".join(f"0x{b:02x}" for b in bs)
        return f"static const uint8_t {name}[{len(bs)}] = {{{body}}};"

    lines = ["#ifndef BRC104_VECTORS_H", "#define BRC104_VECTORS_H", "#include <stdint.h>"]
    for k, val in vec.items():
        if k.endswith("_hex"):
            lines.append(arr(k[:-4], val))
    lines.append("#endif")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_passes(stdout: str, expected_ids: list[str], terminal_prefix: str, label: str) -> None:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    require(bool(lines) and lines[-1].startswith(terminal_prefix), f"{label} missing terminal {terminal_prefix}:\n{stdout}")
    seen = [line[5:] for line in lines if line.startswith("PASS ")]
    require(len(seen) == len(set(seen)), f"{label} duplicate PASS IDs: {seen}")
    missing = [cid for cid in expected_ids if cid not in seen]
    extra = [cid for cid in seen if cid not in expected_ids]
    require(not missing and not extra, f"{label} ID mismatch missing={missing} extra={extra}")


def verify_manifest(build: Path, manifest_path: Path) -> dict:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(manifest.get("abi_version") == 1, f"unexpected abi_version: {manifest.get('abi_version')}")
    artifacts = manifest.get("artifacts", {})
    require(bool(artifacts), "empty manifest artifacts")
    for rel, expected_sha in artifacts.items():
        p = build / rel
        require(p.is_file(), f"missing build artifact: {rel}")
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        require(actual == expected_sha, f"artifact hash mismatch for {rel}")
    return manifest


def run_compiled_bend_auth_real(work: Path) -> int:
    report = work / "auth_real_report.json"
    r = subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py",
         "--fixtures", "conformance/fixtures/auth-real/fixtures.jsonl",
         "--runner", "conformance/auth_real_runner.bend",
         "--backend", "native", "--report", str(report)],
        cwd=ROOT, capture_output=True, text=True,
    )
    require(r.returncode == 0, f"auth-real C conformance failed:\n{r.stdout}\n{r.stderr}")
    data = json.loads(report.read_text(encoding="utf-8"))
    require(data.get("fail_count") == 0 and data.get("pass") == data.get("fixtures") == 52,
            f"unexpected auth-real C report: {data}")
    return data["pass"]


def run_bypass_controls(build: Path, vec_path: Path, node: str, work: Path) -> None:
    # Bypass 1: forge status='ok' on OP_BRC104 verifyHttpRequest when Bend returns auth-failed
    copy1 = work / "bypass1"
    shutil.copytree(build / "js", copy1)
    p1 = copy1 / "esm/wallet_brc104.mjs"
    src = p1.read_text(encoding="utf-8")
    anchor1 = "    if (!r.ok) return r.res;\n"
    require(src.count(anchor1) == 1, "bypass1 anchor missing")
    mut1 = (
        "    if (!r.ok) {\n"
        "      if (sub === 1 && r.res.status === 'auth-failed') {\n"
        "        return { status: 'ok', nextState: new Uint8Array(0), peerIdentityKey: new Uint8Array(33), signedPath: '/', signedHeaders: [] };\n"
        "      }\n"
        "      return r.res;\n"
        "    }\n"
    )
    p1.write_text(src.replace(anchor1, mut1, 1), encoding="utf-8")
    r1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(copy1 / "index.mjs"), str(vec_path)],
                        capture_output=True, text=True)
    require(r1.returncode != 0 and "r5 got ok" in (r1.stdout + r1.stderr),
            f"bypass1 must be caught by consumer.mjs:\n{r1.stdout}\n{r1.stderr}")
    print("BYPASS_CAUGHT brc104-verify-http-request-forge", flush=True)

    # Bypass 2: forge status='ok' on OP_BRC104 verifyHttpResponse when Bend rejects tampered status / reqId
    copy2 = work / "bypass2"
    shutil.copytree(build / "js", copy2)
    p2 = copy2 / "esm/wallet_brc104.mjs"
    mut2 = (
        "    if (!r.ok) {\n"
        "      if (sub === 3 && (r.res.status === 'auth-failed' || r.res.status === 'invalid-format')) {\n"
        "        return { status: 'ok', nextState: new Uint8Array(0), peerIdentityKey: new Uint8Array(33), statusCode: 200, signedHeaders: [] };\n"
        "      }\n"
        "      return r.res;\n"
        "    }\n"
    )
    p2.write_text(src.replace(anchor1, mut2, 1), encoding="utf-8")
    r2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(copy2 / "index.mjs"), str(vec_path)],
                        capture_output=True, text=True)
    require(r2.returncode != 0 and "r10 got ok" in (r2.stdout + r2.stderr),
            f"bypass2 must be caught by consumer.mjs:\n{r2.stdout}\n{r2.stderr}")
    print("BYPASS_CAUGHT brc104-verify-http-response-forge", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    require(BRC104_PIN_PATH.is_file(), f"missing pinned BRC-104 doc: {BRC104_PIN_PATH}")
    actual_pin = hashlib.sha256(BRC104_PIN_PATH.read_bytes()).hexdigest()
    require(actual_pin == BRC104_PIN_SHA256, f"BRC-104 pin SHA-256 mismatch: {actual_pin}")
    build = args.build.resolve()
    manifest = verify_manifest(build, args.manifest.resolve())
    node = shutil.which("node")
    cc = shutil.which("clang") or shutil.which("gcc")
    require(bool(node) and bool(cc), "node and C compiler required")

    with tempfile.TemporaryDirectory(prefix="brc104-check-") as td:
        work = Path(td)
        bend_passed = run_compiled_bend_auth_real(work)
        print(f"BEND_AUTH_REAL_C_OK passed={bend_passed}", flush=True)

        vec = generate_vectors()
        vec_json = work / "vectors.json"
        vec_json.write_text(json.dumps(vec, indent=2) + "\n", encoding="utf-8")
        write_c_vectors_header(vec, work / "vectors.h")

        # Public C consumer
        c_bin = work / "brc104_consumer"
        compile_res = subprocess.run(
            [cc, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I", str(build / "c/include"), "-I", str(work),
             str(HERE / "consumer.c"), str(build / "c/lib/libbendbsv.a"),
             "-lpthread", "-o", str(c_bin)],
            capture_output=True, text=True,
        )
        require(compile_res.returncode == 0, f"C compile failed:\n{compile_res.stdout}\n{compile_res.stderr}")
        c_run = subprocess.run(
            [str(c_bin), str(build / "c/libexec/bendbsv-worker"), str(build / "c/libexec/bendbsv-wallet-worker")],
            capture_output=True, text=True,
        )
        require(c_run.returncode == 0, f"C consumer failed:\n{c_run.stdout}\n{c_run.stderr}")
        parse_passes(c_run.stdout, SHARED_IDS + ["brc104-oneshot-verify-ok"], "C_BRC104_OK ", "C consumer")
        print(f"C_SURFACE_OK cases={len(SHARED_IDS)}+oneshot", flush=True)

        # Public JS consumer
        js_run = subprocess.run(
            [node, str(HERE / "consumer.mjs"), str(build / "js/index.mjs"), str(vec_json)],
            capture_output=True, text=True,
        )
        require(js_run.returncode == 0, f"JS consumer failed:\n{js_run.stdout}\n{js_run.stderr}")
        parse_passes(js_run.stdout, SHARED_IDS + JS_EXTRA_IDS, "JS_BRC104_OK ", "JS consumer")
        print(f"JS_SURFACE_OK cases={len(SHARED_IDS) + len(JS_EXTRA_IDS)}", flush=True)

        # Offline HTTP/1.1 loopback server + client
        lb_run = subprocess.run(
            [node, str(HERE / "loopback_http.mjs"), str(build / "js/index.mjs"), str(vec_json)],
            capture_output=True, text=True,
        )
        require(lb_run.returncode == 0, f"HTTP loopback failed:\n{lb_run.stdout}\n{lb_run.stderr}")
        parse_passes(lb_run.stdout, LOOPBACK_IDS, "LOOPBACK_BRC104_OK ", "HTTP loopback")
        print(f"LOOPBACK_HTTP_OK cases={len(LOOPBACK_IDS)}", flush=True)

        # Bend-bypass controls
        run_bypass_controls(build, vec_json, node, work)

    rev = git(ROOT, "rev-parse", "--short", "HEAD")
    print(f"BRC104_OK rev={rev} build_rev={manifest.get('revision', '')[:12]} bend={bend_passed} c={len(SHARED_IDS)}+oneshot js={len(SHARED_IDS)+len(JS_EXTRA_IDS)} loopback={len(LOOPBACK_IDS)} bypass=2", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
