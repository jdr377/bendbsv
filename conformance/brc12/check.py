#!/usr/bin/env python3
"""End-to-end BRC-12 verification across compiled Bend, CLI, C, JS and bendbsv-wallet.

Verifies the pinned BRC-12 document hash, runs compiled Bend raw-transaction
and 44-byte frame suites (including Wave-6 Track C 74-case frozen oracle),
exercises the offline CLI verifier (`cli/verify.mjs` on `tx`, `txid`, and
`tx-frame` exact/stream), drives one shared independent Python BRC-12 oracle
corpus through public C (`libbendbsv`) and JS (`@bendbsv/core`), exercises
unmodified `bendbsv-wallet` local and companion custody signers building,
inspecting, framing, and stream-decoding signed transactions, and proves that
bypassing Bend's BRC-12 frame checks breaks named consumer assertions.
"""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import copy_package, git, require  # noqa: E402

BRC12_PIN_PATH = ROOT / "ReferenceRepos/BRCs/transactions/0012.md"
BRC12_PIN_SHA256 = "51d6ee22bd9781a3599b4100fe2b667e38cbfaad96f836efac82b7decdabe079"
MAGIC = bytes.fromhex("e3e1f3e8")


def hash256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def build_raw_tx(version, inputs, outputs, locktime):
    out = [struct.pack("<I", version), varint(len(inputs))]
    for prev_hash, vout, script_sig, seq in inputs:
        out.extend([prev_hash, struct.pack("<I", vout), varint(len(script_sig)), script_sig, struct.pack("<I", seq)])
    out.append(varint(len(outputs)))
    for sats, script_pub in outputs:
        out.extend([struct.pack("<Q", sats), varint(len(script_pub)), script_pub])
    out.append(struct.pack("<I", locktime))
    return b"".join(out)


def build_frame(payload: bytes, magic=MAGIC, proto_be=0x02BF, frame_ver=0x01, reserved=0x00,
                txid=None, declared_len=None) -> bytes:
    tid = hash256(payload) if txid is None else txid
    dlen = len(payload) if declared_len is None else declared_len
    return magic + struct.pack(">HBB", proto_be, frame_ver, reserved) + tid + struct.pack(">I", dlen) + payload


def build_corpus():
    prev1 = bytes(range(0x10, 0x30))
    prev2 = bytes(range(0x40, 0x60))
    # Asymmetric multi-field raw tx (non-palindromic version/txid/vout/seq/wide-sats/locktime)
    tx_asym = build_raw_tx(
        0x80b1c2d3,
        [
            (prev1, 0x04030201, b"\x51\x52", 0xfedcba98),
            (prev2, 0x00000002, b"\x00", 0xffffffff),
        ],
        [
            (0x0000000100000005, bytes.fromhex("76a914" + "11" * 20 + "88ac")),
            (42, b"\x6a\x04test"),
        ],
        0x11223344,
    )
    tx_asym_id = hash256(tx_asym)
    tx_asym_amt0 = struct.pack("<Q", 0x0000000100000005)
    tx_asym_outpoints = prev1 + struct.pack("<I", 0x04030201) + prev2 + struct.pack("<I", 0x00000002)

    # 253-byte script exercising 0xfd CompactSize tier
    script_253 = b"\x51" * 253
    tx_fd = build_raw_tx(
        2,
        [(prev1, 0, script_253, 0xffffffff)],
        [(1000, b"\x51")],
        0,
    )
    tx_fd_id = hash256(tx_fd)
    tx_fd_amt0 = struct.pack("<Q", 1000)

    # Wide 8-byte satoshi wire tx (all-0xFF amount is syntactically valid at BRC-12 wire layer)
    tx_wide = build_raw_tx(
        1,
        [(prev1, 0, b"", 0xffffffff)],
        [(0xffffffffffffffff, b"\x51")],
        0,
    )
    tx_wide_id = hash256(tx_wide)
    tx_wide_amt0 = b"\xff" * 8

    # Zero-output syntactic raw tx (inspectRawTx returns NO_OUTPUT=8, while frame codec accepts syntax)
    tx_zero_out = build_raw_tx(1, [(prev1, 0, b"", 0xffffffff)], [], 0)
    tx_zero_out_id = hash256(tx_zero_out)

    # Nonminimal CompactSize input count (FD 01 00 instead of 01)
    tx_nonminimal = (
        struct.pack("<I", 1) + b"\xfd\x01\x00"
        + prev1 + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xffffffff)
        + b"\x01" + struct.pack("<Q", 1000) + b"\x01\x51" + struct.pack("<I", 0)
    )
    # 0xFF high-word count (2^32) -> TooLong (6)
    tx_count_hi = struct.pack("<I", 1) + b"\xff" + struct.pack("<Q", 1 << 32) + b"\x00" + struct.pack("<I", 0)

    frame_asym = build_frame(tx_asym)
    frame_fd = build_frame(tx_fd)
    frame_zero_out = build_frame(tx_zero_out)
    frame_proto_zero = build_frame(tx_asym, proto_be=0x0000)
    frame_proto_max = build_frame(tx_asym, proto_be=0xFFFF)
    flipped_id = bytes([tx_asym_id[0] ^ 0x01]) + tx_asym_id[1:]

    rows = []

    def add(cid, kind, raw_in, want_txid=b"", want_extra=b"", want_left=b"", status=0):
        rows.append(dict(
            id=cid,
            kind=kind,
            in_hex=raw_in.hex(),
            want_txid=want_txid.hex(),
            want_extra=want_extra.hex(),
            want_left=want_left.hex(),
            status=status,
        ))

    # --- Raw transaction inspection & outpoints (R001-R019) ---
    add("raw-asym-ok", "raw", tx_asym, tx_asym_id, tx_asym_amt0, status=0)
    add("raw-asym-outpoints", "outpoints", tx_asym, want_extra=tx_asym_outpoints, status=0)
    add("raw-fd-253-script-ok", "raw", tx_fd, tx_fd_id, tx_fd_amt0, status=0)
    add("raw-wide-sat-ff-ok", "raw", tx_wide, tx_wide_id, tx_wide_amt0, status=0)
    add("raw-zero-outputs-no-output", "raw", tx_zero_out, status=8)
    add("raw-truncated-locktime", "raw", tx_asym[:-1], status=3)
    add("raw-trailing-byte", "raw", tx_asym + b"\x00", status=4)
    add("raw-nonminimal-fd-count", "raw", tx_nonminimal, status=5)
    add("raw-count-hi-toolong", "raw", tx_count_hi, status=6)
    add("raw-frame-as-raw-rejected", "raw", frame_asym, status=6)

    # --- Frame encode (R020-R027) ---
    add("frame-encode-asym-ok", "frame_encode", tx_asym, want_extra=frame_asym, status=0)
    add("frame-encode-fd-ok", "frame_encode", tx_fd, want_extra=frame_fd, status=0)
    add("frame-encode-zero-out-ok", "frame_encode", tx_zero_out, want_extra=frame_zero_out, status=0)
    add("frame-encode-truncated-reject", "frame_encode", tx_asym[:-1], status=29)
    add("frame-encode-nonminimal-reject", "frame_encode", tx_nonminimal, status=29)

    # --- Frame exact decode (R020-R027) ---
    add("frame-exact-asym-ok", "frame_exact", frame_asym, tx_asym_id, tx_asym, status=0)
    add("frame-exact-fd-ok", "frame_exact", frame_fd, tx_fd_id, tx_fd, status=0)
    add("frame-exact-proto-0000-ok", "frame_exact", frame_proto_zero, tx_asym_id, tx_asym, status=0)
    add("frame-exact-proto-ffff-ok", "frame_exact", frame_proto_max, tx_asym_id, tx_asym, status=0)
    add("frame-bad-magic", "frame_exact", build_frame(tx_asym, magic=bytes.fromhex("00e1f3e8")), status=46)
    add("frame-bad-version-00", "frame_exact", build_frame(tx_asym, frame_ver=0x00), status=47)
    add("frame-bad-version-02", "frame_exact", build_frame(tx_asym, frame_ver=0x02), status=47)
    add("frame-bad-reserved-01", "frame_exact", build_frame(tx_asym, reserved=0x01), status=48)
    add("frame-txid-mismatch", "frame_exact", build_frame(tx_asym, txid=flipped_id), status=49)
    add("frame-truncated-hdr-3", "frame_exact", frame_asym[:3], status=50)
    add("frame-truncated-hdr-43", "frame_exact", frame_asym[:43], status=50)
    add("frame-truncated-payload", "frame_exact", frame_asym[:-1], status=51)
    add("frame-declared-max-limit", "frame_exact", build_frame(tx_asym, declared_len=0xffffffff), status=17)
    add("frame-exact-trailing-reject", "frame_exact", frame_asym + b"\xaa", status=29)
    add("frame-bad-payload-nonminimal", "frame_exact", build_frame(tx_nonminimal), status=29)
    add("frame-bad-payload-trailing", "frame_exact", build_frame(tx_asym + b"\x00"), status=29)

    # --- Frame stream decode (R026-R027) ---
    add("frame-stream-concat-ok", "frame_stream", frame_asym + frame_fd, tx_asym_id, tx_asym, frame_fd, status=0)
    add("frame-stream-tail-bytes-ok", "frame_stream", frame_fd + b"\xde\xad\xbe\xef", tx_fd_id, tx_fd, b"\xde\xad\xbe\xef", status=0)

    require(len(rows) == len({r["id"] for r in rows}), "unique case IDs")
    cli_vectors = dict(
        tx_asym=tx_asym,
        tx_asym_id=tx_asym_id.hex(),
        tx_fd=tx_fd,
        tx_fd_id=tx_fd_id.hex(),
        tx_nonminimal=tx_nonminimal,
        frame_asym=frame_asym,
        frame_proto_max=frame_proto_max,
        frame_bad_magic=build_frame(tx_asym, magic=bytes.fromhex("00e1f3e8")),
        frame_bad_ver=build_frame(tx_asym, frame_ver=0x02),
        frame_bad_res=build_frame(tx_asym, reserved=0x01),
        frame_txid_bad=build_frame(tx_asym, txid=flipped_id),
        frame_trunc_hdr=frame_asym[:43],
        frame_trunc_pay=frame_asym[:-1],
        frame_res_lim=build_frame(tx_asym, declared_len=0xffffffff),
        frame_trailing=frame_asym + b"\xaa",
    )
    return rows, cli_vectors


def run_compiled_bend_and_cli(work, cli_v):
    # 1. Compiled Bend raw-decoder fixtures (conformance/fixtures/raw-decoder/fixtures.jsonl + driver control)
    prep_raw = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "conformance/raw_decoder_runner.bend"],
        cwd=ROOT, text=True,
    )
    raw_art = json.loads(prep_raw)["artifact"]
    r_raw = subprocess.run(
        ["node", "conformance/raw_decoder_driver.mjs", raw_art],
        cwd=ROOT, text=True, capture_output=True,
    )
    raw_lines = r_raw.stdout.splitlines()
    raw_passes = [l for l in raw_lines if l.startswith("PASS ")]
    require(r_raw.returncode == 0 and raw_lines and raw_lines[-1] == "RESULT ok" and len(raw_passes) == 14,
            "raw_decoder_driver failed:\n" + r_raw.stdout[-1000:] + r_raw.stderr[-600:])
    r_raw_mut = subprocess.run(
        ["node", "conformance/raw_decoder_driver.mjs", raw_art, "--mutate-expectation"],
        cwd=ROOT, text=True, capture_output=True,
    )
    require(r_raw_mut.returncode == 1 and "RESULT fail" in r_raw_mut.stdout,
            "raw_decoder_driver mutate control failed")
    print(f"BEND_RAW_DECODER_OK count={len(raw_passes)} control=mutate-expectation", flush=True)

    # 2. Compiled Bend Wave-6 Track C 74-case BRC-12 frame suite (ESM line driver)
    frame_report = work / "frame_report.json"
    r_fr = subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py",
         "--runner", "conformance/core-wave-6/C/frame_contract_runner.bend",
         "--fixtures", "conformance/core-wave-6/C/fixtures.jsonl",
         "--backend", "esm", "--esm-line-driver", "--report", str(frame_report)],
        cwd=ROOT, text=True, capture_output=True,
    )
    fr_data = json.loads(frame_report.read_text(encoding="utf8")) if frame_report.exists() else {}
    require(r_fr.returncode == 0 and fr_data.get("exit_code") == 0 and fr_data.get("pass") == 74,
            "frame_contract_runner failed:\n" + r_fr.stdout[-1000:] + r_fr.stderr[-600:])
    print(f"BEND_TX_FRAME_OK count={fr_data['pass']}", flush=True)

    # 3. Offline CLI verifier (cli/verify.mjs) on tx, txid, and tx-frame (exact & stream)
    prep_cli = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "cli/verify_core.bend"],
        cwd=ROOT, text=True,
    )
    cli_core = json.loads(prep_cli)["artifact"]
    cli_reqs = [
        ({"id": "cli-tx-asym", "op": "tx", "tx_hex": cli_v["tx_asym"].hex()}, ("parsed", "syntax", "")),
        ({"id": "cli-tx-fd", "op": "tx", "tx_hex": cli_v["tx_fd"].hex()}, ("parsed", "syntax", "")),
        ({"id": "cli-tx-trunc", "op": "tx", "tx_hex": cli_v["tx_asym"][:-1].hex()}, ("invalid", "syntax", "tx-parse")),
        ({"id": "cli-tx-trailing", "op": "tx", "tx_hex": (cli_v["tx_asym"] + b"\x00").hex()}, ("invalid", "syntax", "tx-parse")),
        ({"id": "cli-tx-nonminimal", "op": "tx", "tx_hex": cli_v["tx_nonminimal"].hex()}, ("invalid", "syntax", "tx-parse")),
        ({"id": "cli-txid-asym", "op": "txid", "tx_hex": cli_v["tx_asym"].hex()}, ("valid", "txid", cli_v["tx_asym_id"])),
        ({"id": "cli-txid-fd", "op": "txid", "tx_hex": cli_v["tx_fd"].hex()}, ("valid", "txid", cli_v["tx_fd_id"])),
        ({"id": "cli-frame-exact-ok", "op": "tx-frame", "frame_hex": cli_v["frame_asym"].hex()}, ("valid", "tx-frame", cli_v["tx_asym_id"])),
        ({"id": "cli-frame-proto-ffff", "op": "tx-frame", "frame_hex": cli_v["frame_proto_max"].hex()}, ("valid", "tx-frame", cli_v["tx_asym_id"])),
        ({"id": "cli-frame-bad-magic", "op": "tx-frame", "frame_hex": cli_v["frame_bad_magic"].hex()}, ("invalid", "tx-frame", "rejected:magic")),
        ({"id": "cli-frame-bad-ver", "op": "tx-frame", "frame_hex": cli_v["frame_bad_ver"].hex()}, ("invalid", "tx-frame", "rejected:frame-version")),
        ({"id": "cli-frame-bad-res", "op": "tx-frame", "frame_hex": cli_v["frame_bad_res"].hex()}, ("invalid", "tx-frame", "rejected:reserved")),
        ({"id": "cli-frame-txid-bad", "op": "tx-frame", "frame_hex": cli_v["frame_txid_bad"].hex()}, ("invalid", "tx-frame", "rejected:txid-mismatch")),
        ({"id": "cli-frame-trunc-hdr", "op": "tx-frame", "frame_hex": cli_v["frame_trunc_hdr"].hex()}, ("invalid", "tx-frame", "rejected:truncated-header")),
        ({"id": "cli-frame-trunc-pay", "op": "tx-frame", "frame_hex": cli_v["frame_trunc_pay"].hex()}, ("invalid", "tx-frame", "rejected:truncated-payload")),
        ({"id": "cli-frame-res-lim", "op": "tx-frame", "frame_hex": cli_v["frame_res_lim"].hex()}, ("resource-limit", "tx-frame", "rejected:resource-limit")),
        ({"id": "cli-frame-exact-trail", "op": "tx-frame", "frame_hex": cli_v["frame_trailing"].hex()}, ("invalid", "tx-frame", "rejected:trailing")),
        ({"id": "cli-frame-stream-trail", "op": "tx-frame", "mode": "stream", "frame_hex": cli_v["frame_trailing"].hex()}, ("valid", "tx-frame", cli_v["tx_asym_id"])),
    ]
    ndjson = "\n".join(json.dumps(r) for r, _ in cli_reqs) + "\n"
    r_cli = subprocess.run(
        ["node", "cli/verify.mjs", "--core", cli_core, "--stdin"],
        cwd=ROOT, input=ndjson, text=True, capture_output=True,
    )
    require(r_cli.returncode == 0, "cli/verify.mjs failed:\n" + r_cli.stderr + r_cli.stdout[-800:])
    got_lines = [json.loads(l) for l in r_cli.stdout.splitlines() if l.strip()]
    require(len(got_lines) == len(cli_reqs), f"CLI count mismatch {len(got_lines)} != {len(cli_reqs)}")
    for (req, want), got in zip(cli_reqs, got_lines):
        actual = (got["outcome"], got["scope"], got["detail"])
        require(got["id"] == req["id"] and actual == want, f"CLI {req['id']}: got {actual} want {want}")
    # Negative CLI control: forbidden 'want' key must exit 1
    r_bad = subprocess.run(
        ["node", "cli/verify.mjs", "--core", cli_core, "--stdin"],
        cwd=ROOT, input=json.dumps({"id": "bad", "op": "tx", "tx_hex": "00", "want": "valid"}) + "\n",
        text=True, capture_output=True,
    )
    require(r_bad.returncode == 1, f"CLI forbidden-key control expected exit 1, got {r_bad.returncode}")
    print(f"CLI_BRC12_OK count={len(cli_reqs)} modes=tx,txid,tx-frame", flush=True)


def c_line(r):
    return " ".join(str(x) for x in (
        r["id"], r["kind"], r["in_hex"] or "-",
        r["want_txid"] or "-", r["want_extra"] or "-", r["want_left"] or "-", r["status"],
    )) + "\n"


def replay(build, manifest, wallet_dir, work):
    raw_pin = BRC12_PIN_PATH.read_bytes()
    lf_pin = raw_pin.replace(b"\r\n", b"\n")
    pin_hashes = {hashlib.sha256(b).hexdigest() for b in (raw_pin, lf_pin, lf_pin.replace(b"\n", b"\r\n"))}
    require(BRC12_PIN_SHA256 in pin_hashes, f"BRC-12 pin mismatch: {pin_hashes}")
    print("PASS pin-0012", BRC12_PIN_SHA256, flush=True)

    rows, cli_v = build_corpus()
    run_compiled_bend_and_cli(work, cli_v)

    wallet_rev = git(wallet_dir, "rev-parse", "HEAD")
    require(not git(wallet_dir, "status", "--porcelain"), "sibling wallet is dirty")
    print("Unmodified wallet source", wallet_rev, flush=True)

    archive = work / "wallet.tar"
    subprocess.run(["git", "archive", "--format=tar", "-o", archive, wallet_rev,
                    "src", "test", "native-c", "extension", "package.json", "index.mjs", "browser.mjs"],
                   cwd=wallet_dir, check=True)
    with tarfile.open(archive) as tf:
        require(all(m.isfile() or m.isdir() for m in tf), "unexpected archive links")
        tf.extractall(work, filter="data")
    copy_package(build, manifest, work / "node_modules/@bendbsv/core")

    native = build / "c"
    exe = work / "caller"
    workers = [native / "libexec" / name for name in ("bendbsv-worker", "bendbsv-wallet-worker")]
    lib = native / "lib/libbendbsv.a"
    for f in [lib, *workers, native / "include/bendbsv.h"]:
        require(hashlib.sha256(f.read_bytes()).hexdigest() == manifest["artifacts"][str(f.relative_to(build))], str(f))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", native / "include",
                    HERE / "caller.c", lib, "-pthread", "-o", exe], check=True)
    shutil.copyfile(HERE / "client.mjs", work / "client.mjs")

    expected_c_ids = [
        *("PASS " + r["id"] for r in rows),
        "PASS c-raw-resource-limit",
        "PASS c-frame-resource-limit",
    ]
    # 1. Clean C pass
    c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
    got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
    require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
    print(f"C_BRC12_OK cases={len(got_c)}", flush=True)

    # 2. Clean JS + unmodified bendbsv-wallet pass
    data_file = work / "cases.json"
    data_file.write_text(json.dumps(dict(cases=rows)), encoding="utf8")
    js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
    require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC12_OK"),
            "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
    print(js_proc.stdout.splitlines()[-1], flush=True)

    # 3. Distinguishing C negative control (fix bad-magic input to valid magic -> must fail on frame-bad-magic)
    mut_rows = [dict(r) for r in rows]
    target = next(r for r in mut_rows if r["id"] == "frame-bad-magic")
    target["in_hex"] = cli_v["frame_asym"].hex()
    c_ctrl = subprocess.run([exe, *workers], input="".join(map(c_line, mut_rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_ctrl.returncode == 1 and c_ctrl.stderr.startswith("FAIL frame-bad-magic line="),
            "C negative control failed: " + c_ctrl.stderr)
    print("PASS control-c-frame-bad-magic", flush=True)

    # 4. Distinguishing Bend-decision bypass controls on disposable consumer_core.mjs
    core_mjs = work / "node_modules/@bendbsv/core/esm/consumer_core.mjs"
    orig_core = core_mjs.read_text(encoding="utf8")
    try:
        # 4a. Bypass Bend's network magic check -> client.mjs fails on frame-bad-magic
        needle_magic = "return $______pkgs_transactions_tx_frame_magic_go(_ok_0, _rest_0);"
        require(orig_core.count(needle_magic) == 1, "missing magic anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core.replace(needle_magic, "return $______pkgs_transactions_tx_frame_magic_go(true, _rest_0);", 1),
            encoding="utf8",
        )
        js_ctrl_magic = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_magic.returncode == 1 and "frame-bad-magic" in js_ctrl_magic.stderr,
                "Bend bypass magic control failed: " + js_ctrl_magic.stderr[-600:])
        print("PASS control-bend-bypass-magic", flush=True)

        # 4b. Bypass Bend's TXID binding check -> client.mjs fails on frame-txid-mismatch
        needle_txid = "$______pkgs_transactions_tx_frame_txid_stage2($$______pkgs_transactions_tx_frame_bytes_eq($$______pkgs_primitives_hash_hash256(_payload_0), _want_0),"
        require(orig_core.count(needle_txid) == 1, "missing txid anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core.replace(needle_txid, "$______pkgs_transactions_tx_frame_txid_stage2(true,", 1),
            encoding="utf8",
        )
        js_ctrl_txid = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_txid.returncode == 1 and "frame-txid-mismatch" in js_ctrl_txid.stderr,
                "Bend bypass txid control failed: " + js_ctrl_txid.stderr[-600:])
        print("PASS control-bend-bypass-txid", flush=True)
    finally:
        core_mjs.write_text(orig_core, encoding="utf8")

    print(f"BRC12_OK cases={len(rows)} lanes=Bend,CLI,C,JS wallet=local,companion controls=c-magic,bend-bypass-magic,bend-bypass-txid")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc12-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
