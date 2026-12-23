#!/usr/bin/env python3
"""End-to-end BRC-74 verification across compiled Bend, CLI, C, JS and bendbsv-wallet.

Verifies the pinned BRC-74 document hash, runs the compiled Bend Wave-6 Track E
121-case BUMP suite (+ altered-expectation control), exercises offline CLI
`cli/verify.mjs` (`op="bump"` PoW, height binding, root mismatch, untrusted
anchor, and parse failures), drives one shared independent Python BRC-74 oracle
corpus (published block 813706, full-U64 heights, offset-0 odd-tail trees, JSON
roundtrips, compound combine, trim, and malformed/semantic rejections) through
public C (`libbendbsv` OP_BUMP) and public JS (`@bendbsv/core` OP_BUMP), exercises
unmodified `bendbsv-wallet` wrapping a BUMP into mined BEEF and verifying SPV,
and proves that bypassing Bend's BUMP validation/combine decisions breaks named
consumer checks.
"""
import argparse
import hashlib
import json
import re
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

BRC74_PIN_PATH = ROOT / "ReferenceRepos/BRCs/transactions/0074.md"
BRC74_PIN_SHA256 = "27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c"

# Published BRC-74 block 813706 example hex and claimed display Merkle root (lines 77 & 350)
PUB_813706_HEX = (
    "fe8a6a0c000c04fde80b0011774f01d26412f0d16ea3f0447be0b5ebec67b0782e321a7a01cbdf7f734e30"
    "fde90b02004e53753e3fe4667073063a17987292cfdea278824e9888e52180581d7188d8"
    "fdea0b025e441996fc53f0191d649e68a200e752fb5f39e0d5617083408fa179ddc5c998"
    "fdeb0b0102fdf405000671394f72237d08a4277f4435e5b6edf7adc272f25effef27cdfe805ce71a81"
    "fdf50500262bccabec6c4af3ed00cc7a7414edea9c5efa92fb8623dd6160a001450a5282"
    "01fdfb020101fd7c010093b3efca9b77ddec914f8effac691ecb54e2c81d0ab81cbc4c4b93befe418e85"
    "01bf01015e005881826eb6973c54003a02118fe270f03d46d02681c8bc71cd44c613e86302f8"
    "012e00e07a2bb8bb75e5accff266022e1e5e6e7b4d6d943a04faadcf2ab4a22f796ff3"
    "0116008120cafa17309c0bb0e0ffce835286b3a2dcae48e4497ae2d2b7ced4f051507d"
    "010a00502e59ac92f46543c23006bff855d96f5e648043f0fb87a7a5949e6a9bebae43"
    "0104001ccd9f8f64f4d0489b30cc815351cf425e0e78ad79a589350e4341ac165dbe45"
    "010301010000af8764ce7e1cc132ab5ed2229a005c87201c9a5ee15c0f91dd53eff31ab30cd4"
)
PUB_813706_ROOT_DISPLAY = "57aab6e6fb1b697174ffb64e062c4728f2ffd33ddcfa02a43b64d8cd29b483b4"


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


def encode_bump_py(block_height: int, levels: list) -> bytes:
    out = [varint(block_height), bytes([len(levels)])]
    for lvl in levels:
        out.append(varint(len(lvl)))
        for off, flag, h in lvl:
            out.append(varint(off))
            out.append(bytes([flag]))
            if flag != 1:
                assert len(h) == 32
                out.append(h)
    return b"".join(out)


def bump_to_json_py(block_height: int, levels: list) -> str:
    path = []
    for lvl in levels:
        arr = []
        for off, flag, h in lvl:
            if flag == 1:
                arr.append(f'{{"offset":{off},"duplicate":true}}')
            elif flag == 2:
                arr.append(f'{{"offset":{off},"txid":true,"hash":"{h[::-1].hex()}"}}')
            else:
                arr.append(f'{{"offset":{off},"hash":"{h[::-1].hex()}"}}')
        path.append("[" + ",".join(arr) + "]")
    return f'{{"blockHeight":{block_height},"path":[' + ",".join(path) + "]}"


def compute_root_py(levels: list) -> bytes:
    """Independent Python BRC-74 Merkle root calculator (internal wire order)."""
    cur = {}
    for off, flag, h in levels[0]:
        if flag in (0, 2):
            cur[off] = h
    for h_idx, lvl in enumerate(levels):
        given = {off: (flag, h) for off, flag, h in lvl}
        for off, (flag, h) in given.items():
            if flag in (0, 2):
                cur.setdefault(off, h)
        nxt = {}
        parents = sorted({off // 2 for off in cur})
        for p in parents:
            left_off, right_off = 2 * p, 2 * p + 1
            left = cur.get(left_off)
            if right_off in given and given[right_off][0] == 1:
                right = left
            else:
                right = cur.get(right_off)
            assert left is not None and right is not None, f"missing pair at level {h_idx} parent {p}"
            nxt[p] = hash256(left + right)
        cur = nxt
    assert list(cur.keys()) == [0]
    return cur[0]


def compact_target(bits: int) -> int:
    exp = (bits >> 24) & 0xff
    mant = bits & 0x7fffff
    return mant << (8 * (exp - 3)) if exp >= 3 else mant >> (8 * (3 - exp))


def mine_header(prev_hash: bytes, merkle_root: bytes, bits: int = 0x207fffff, timestamp: int = 1700000000) -> bytes:
    target = compact_target(bits)
    prefix = struct.pack("<I", 1) + prev_hash + merkle_root + struct.pack("<II", timestamp, bits)
    for nonce in range(1000000):
        hdr = prefix + struct.pack("<I", nonce)
        if int.from_bytes(hash256(hdr), "little") <= target:
            return hdr
    raise RuntimeError("failed to mine test header")


def build_raw_tx(version: int, prev_hash: bytes, vout: int, sats: int) -> bytes:
    script = bytes.fromhex("76a914" + "22" * 20 + "88ac")
    return (
        struct.pack("<I", version)
        + b"\x01" + prev_hash + struct.pack("<I", vout) + b"\x00" + struct.pack("<I", 0xffffffff)
        + b"\x01" + struct.pack("<Q", sats) + varint(len(script)) + script
        + struct.pack("<I", 0)
    )


def build_corpus():
    # 1. Verify published BRC-74 block 813706 example bytes match pinned spec
    pin_text = BRC74_PIN_PATH.read_text(encoding="utf8")
    require(PUB_813706_HEX in pin_text, "published 813706 hex not in pinned 0074.md")
    pub_813706 = bytes.fromhex(PUB_813706_HEX)
    pub_813706_root = bytes.fromhex(PUB_813706_ROOT_DISPLAY)[::-1]
    # Extract the exact JSON example from pinned 0074.md
    m_json = re.search(r"### JSON Example\s*```json\s*(\{.*?\})\s*```", pin_text, re.S)
    require(m_json is not None, "missing JSON Example in 0074.md")
    pub_813706_spec_json = m_json.group(1).encode("utf8")

    # 2. Synthetic 3-tx odd-tail block (height 1000, treeHeight 2)
    tx0_raw = build_raw_tx(1, bytes([0x10] * 32), 0, 5000)
    tx1_raw = build_raw_tx(1, bytes([0x20] * 32), 1, 6000)
    tx2_raw = build_raw_tx(1, bytes([0x30] * 32), 2, 7000)
    t0, t1, t2 = hash256(tx0_raw), hash256(tx1_raw), hash256(tx2_raw)
    h01 = hash256(t0 + t1)
    h22 = hash256(t2 + t2)
    root_1000 = hash256(h01 + h22)

    # BUMP A: tx0 marked (offset 0! tests BRC-74 offset-0 truthiness edge), tx1 sibling, level 1 offset 1 = h22
    lv_a = [[(0, 2, t0), (1, 0, t1)], [(1, 0, h22)]]
    bump_a = encode_bump_py(1000, lv_a)
    require(compute_root_py(lv_a) == root_1000, "oracle root_1000 A")
    json_a_canon = bump_to_json_py(1000, lv_a).encode("utf8")

    # BUMP B: tx0 sibling, tx1 marked (offset 1), level 1 offset 1 = h22
    lv_b = [[(0, 0, t0), (1, 2, t1)], [(1, 0, h22)]]
    bump_b = encode_bump_py(1000, lv_b)
    require(compute_root_py(lv_b) == root_1000, "oracle root_1000 B")

    # Combined AB: BOTH tx0 and tx1 marked (proves flag 00 + flag 02 -> flag 02 upgrade!)
    lv_ab = [[(0, 2, t0), (1, 2, t1)], [(1, 0, h22)]]
    bump_ab = encode_bump_py(1000, lv_ab)

    # Odd-tail BUMP C: tx2 marked at offset 2, duplicate at offset 3 (flag 01), level 1 offset 0 = h01
    lv_c = [[(2, 2, t2), (3, 1, b"")], [(0, 0, h01)]]
    bump_c = encode_bump_py(1000, lv_c)
    require(compute_root_py(lv_c) == root_1000, "oracle root_1000 C odd-tail")
    json_c_canon = bump_to_json_py(1000, lv_c).encode("utf8")

    # Extra redundant interior node at level 1 offset 0 = h01 alongside BUMP A -> bumpTrim removes it
    lv_a_extra = [[(0, 2, t0), (1, 0, t1)], [(0, 0, h01), (1, 0, h22)]]
    bump_a_extra = encode_bump_py(1000, lv_a_extra)

    # Full-U64 block height (> 2^32): 0x1_0000_0005 = 4294967301
    bh_wide = 0x100000005
    lv_wide = [[(0, 2, t0), (1, 0, t1)]]
    bump_wide = encode_bump_py(bh_wide, lv_wide)
    root_wide = h01
    json_wide_canon = bump_to_json_py(bh_wide, lv_wide).encode("utf8")

    # Incompatible BUMPs for combine negative tests
    bump_other_bh = encode_bump_py(1001, lv_b)
    t9 = hash256(b"other-block-tx")
    lv_other_root = [[(0, 2, t9), (1, 0, t1)], [(1, 0, h22)]]
    bump_other_root = encode_bump_py(1000, lv_other_root)
    # Corrupted sibling at offset 1
    bad_t1 = bytes([t1[0] ^ 0x01]) + t1[1:]
    bump_conflict_slot = encode_bump_py(1000, [[(0, 2, t0), (1, 0, bad_t1)], [(1, 0, h22)]])

    # Malformed binary & semantic negative BUMPs
    bump_h0 = varint(1000) + b"\x00"
    bump_h65 = varint(1000) + bytes([65])
    bump_bad_flag = varint(1000) + b"\x01\x01\x00\x03" + t0
    bump_nonminimal_bh = b"\xfd\x01\x00\x01\x01\x00\x02" + t0
    bump_unmarked = encode_bump_py(1000, [[(0, 0, t0), (1, 0, t1)], [(1, 0, h22)]])
    bump_missing_sib = encode_bump_py(1000, [[(0, 2, t0)], [(1, 0, h22)]])
    bump_left_dup = encode_bump_py(1000, [[(0, 1, b""), (1, 2, t1)], [(1, 0, h22)]])

    # Mined PoW headers for CLI + wallet SPV tests
    hdr_1000 = mine_header(b"\x00" * 32, root_1000, bits=0x207fffff, timestamp=1700000100)
    hdr_1000_id = hash256(hdr_1000)
    other_root = hash256(t9 + t9)
    hdr_1001 = mine_header(hdr_1000_id, other_root, bits=0x207fffff, timestamp=1700000200)
    # Forged non-PoW header claiming mainnet difficulty 0x1d00ffff (will fail PoW check)
    hdr_1000_nopow = struct.pack("<I", 1) + b"\x00" * 32 + root_1000 + struct.pack("<III", 1700000100, 0x1d00ffff, 0)

    rows = []

    def add(cid, kind, in1=b"", in2=b"", want_bh=0, want_th=0, want=b"", status=0):
        rows.append(dict(
            id=cid, kind=kind,
            in1_hex=in1.hex(), in2_hex=in2.hex(),
            want_bh=want_bh, want_th=want_th,
            want_hex=want.hex(), status=status,
        ))

    # --- Positive binary validate (R001, R003-R012, R017-R019) ---
    add("bump-validate-813706", "validate", pub_813706, want_bh=813706, want_th=12, want=pub_813706_root, status=0)
    add("bump-validate-offset0-a", "validate", bump_a, want_bh=1000, want_th=2, want=root_1000, status=0)
    add("bump-validate-oddtail-c", "validate", bump_c, want_bh=1000, want_th=2, want=root_1000, status=0)
    add("bump-validate-wide-u64", "validate", bump_wide, want_bh=bh_wide, want_th=1, want=root_wide, status=0)

    # --- JSON roundtrip & full-U64 decimal (R013-R016) ---
    add("bump-to-json-a", "to_json", bump_a, want=json_a_canon, status=0)
    add("bump-to-json-oddtail-c", "to_json", bump_c, want=json_c_canon, status=0)
    add("bump-to-json-wide-u64", "to_json", bump_wide, want=json_wide_canon, status=0)
    add("bump-from-json-813706-spec", "from_json", pub_813706_spec_json, want=pub_813706, status=0)
    add("bump-from-json-a", "from_json", json_a_canon, want=bump_a, status=0)
    add("bump-from-json-wide-u64", "from_json", json_wide_canon, want=bump_wide, status=0)

    # --- Compound combine & trim (R002, R020-R023) ---
    add("bump-combine-ab-mark-upgrade", "combine", bump_a, bump_b, want=bump_ab, status=0)
    add("bump-combine-height-mismatch", "combine", bump_a, bump_other_bh, status=9)
    add("bump-combine-root-mismatch", "combine", bump_a, bump_other_root, status=9)
    add("bump-combine-conflict-slot", "combine", bump_a, bump_conflict_slot, status=9)
    add("bump-trim-redundant-node", "trim", bump_a_extra, want=bump_a, status=0)

    # --- Negative binary / semantic / JSON controls (R005, R008-R011, R024-R025) ---
    add("bump-bad-height-0", "validate", bump_h0, status=29)
    add("bump-bad-height-65", "validate", bump_h65, status=29)
    add("bump-bad-flag-03", "validate", bump_bad_flag, status=29)
    add("bump-truncated", "validate", bump_a[:-1], status=3)
    add("bump-trailing-byte", "validate", bump_a + b"\x00", status=4)
    add("bump-nonminimal-varint", "validate", bump_nonminimal_bh, status=5)
    add("bump-unmarked-reject", "validate", bump_unmarked, status=9)
    add("bump-missing-sibling-reject", "validate", bump_missing_sib, status=9)
    add("bump-left-dup-reject", "validate", bump_left_dup, status=9)
    add("bump-json-unknown-key", "from_json", b'{"blockHeight":1,"extra":1,"path":[[]]}', status=29)
    add("bump-json-u64-overflow", "from_json", b'{"blockHeight":18446744073709551616,"path":[[]]}', status=29)
    add("bump-json-bad-hex-len", "from_json", b'{"blockHeight":1,"path":[[{"offset":0,"hash":"abcd","txid":true}]]}', status=29)
    add("bump-json-trailing-junk", "from_json", json_a_canon + b" trailing", status=29)

    require(len(rows) == len({r["id"] for r in rows}), "unique case IDs")
    cli_v = dict(
        bump_a=bump_a,
        bump_c=bump_c,
        bump_1001=encode_bump_py(1001, lv_a),
        bump_1002=encode_bump_py(1002, lv_a),
        hdr_1000=hdr_1000,
        hdr_1000_id=hdr_1000_id,
        hdr_1001=hdr_1001,
        hdr_1001_id=hash256(hdr_1001),
        hdr_1000_nopow=hdr_1000_nopow,
        hdr_1000_nopow_id=hash256(hdr_1000_nopow),
    )
    wallet_fixture = dict(
        raw_tx_hex=tx0_raw.hex(),
        txid_hex=t0.hex(),
        bump_a_hex=bump_a.hex(),
        bump_b_hex=bump_b.hex(),
        block_height=1000,
        merkle_root_hex=root_1000.hex(),
        header_1000_hex=hdr_1000.hex(),
        header_1001_hex=hdr_1001.hex(),
    )
    return rows, cli_v, wallet_fixture


def run_compiled_bend_and_cli(cli_v):
    # 1. Compiled Bend Wave-6 Track E 121-case BUMP suite (+ built-in altered-expectation control)
    r_w6e = subprocess.run(
        [sys.executable, "-B", "conformance/core-wave-6/E/check.py"],
        cwd=ROOT, text=True, capture_output=True,
    )
    require(r_w6e.returncode == 0 and "RESULT ok" in r_w6e.stdout,
            "Wave-6 Track E check.py failed:\n" + r_w6e.stdout[-1200:] + r_w6e.stderr[-600:])
    print("BEND_W6E_BUMP_OK cases=121 control=altered-expectation", flush=True)

    # 2. Offline CLI verifier (cli/verify.mjs op="bump")
    prep_cli = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "cli/verify_core.bend"],
        cwd=ROOT, text=True,
    )
    cli_core = json.loads(prep_cli)["artifact"]
    h1000_le = struct.pack("<Q", 1000).hex()
    h1001_le = struct.pack("<Q", 1001).hex()
    view_ok = {
        "anchor": {"height_le_hex": h1000_le, "id_hex": cli_v["hdr_1000_id"].hex()},
        "base_le_hex": h1000_le,
        "headers_hex": [cli_v["hdr_1000"].hex(), cli_v["hdr_1001"].hex()],
    }
    view_nopow = {
        "anchor": {"height_le_hex": h1000_le, "id_hex": cli_v["hdr_1000_nopow_id"].hex()},
        "base_le_hex": h1000_le,
        "headers_hex": [cli_v["hdr_1000_nopow"].hex()],
    }
    view_untrusted = {
        "anchor": None,
        "base_le_hex": h1000_le,
        "headers_hex": [cli_v["hdr_1000"].hex()],
    }
    cli_reqs = [
        ({"id": "cli-bump-ok", "op": "bump", "bump_hex": cli_v["bump_a"].hex(), "view": view_ok}, ("valid", "spv", "")),
        ({"id": "cli-bump-oddtail-ok", "op": "bump", "bump_hex": cli_v["bump_c"].hex(), "view": view_ok}, ("valid", "spv", "")),
        ({"id": "cli-bump-nopow-reject", "op": "bump", "bump_hex": cli_v["bump_a"].hex(), "view": view_nopow}, ("invalid", "spv", "InsufficientWork")),
        ({"id": "cli-bump-wrong-height-absent", "op": "bump", "bump_hex": cli_v["bump_1002"].hex(), "view": view_ok}, ("invalid", "spv", "UnknownHeight")),
        ({"id": "cli-bump-wrong-block-root", "op": "bump", "bump_hex": cli_v["bump_1001"].hex(), "view": view_ok}, ("invalid", "spv", "RootMismatch")),
        ({"id": "cli-bump-untrusted-anchor", "op": "bump", "bump_hex": cli_v["bump_a"].hex(), "view": view_untrusted}, ("missing-context", "spv", "untrusted-anchor")),
        ({"id": "cli-bump-truncated-parse", "op": "bump", "bump_hex": cli_v["bump_a"][:-1].hex(), "view": view_ok}, ("invalid", "spv", "bump-parse")),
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
    r_bad = subprocess.run(
        ["node", "cli/verify.mjs", "--core", cli_core, "--stdin"],
        cwd=ROOT, input=json.dumps({"id": "bad", "op": "bump", "bump_hex": "00", "view": view_ok, "want": "valid"}) + "\n",
        text=True, capture_output=True,
    )
    require(r_bad.returncode == 1, f"CLI forbidden-key control expected exit 1, got {r_bad.returncode}")
    print(f"CLI_BRC74_OK count={len(cli_reqs)} op=bump", flush=True)


def c_line(r):
    return " ".join(str(x) for x in (
        r["id"], r["kind"], r["in1_hex"] or "-", r["in2_hex"] or "-",
        r["want_bh"], r["want_th"], r["want_hex"] or "-", r["status"],
    )) + "\n"


def replay(build, manifest, wallet_dir, work):
    raw_pin = BRC74_PIN_PATH.read_bytes()
    lf_pin = raw_pin.replace(b"\r\n", b"\n")
    pin_hashes = {hashlib.sha256(b).hexdigest() for b in (raw_pin, lf_pin, lf_pin.replace(b"\n", b"\r\n"))}
    require(BRC74_PIN_SHA256 in pin_hashes, f"BRC-74 pin mismatch: {pin_hashes}")
    print("PASS pin-0074", BRC74_PIN_SHA256, flush=True)

    rows, cli_v, wallet_fixture = build_corpus()
    run_compiled_bend_and_cli(cli_v)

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
        "PASS c-bump-validate-limit",
        "PASS c-bump-from-json-limit",
    ]
    # 1. Clean C pass
    c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
    got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
    require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
    print(f"C_BRC74_OK cases={len(got_c)}", flush=True)

    # 2. Clean JS + unmodified bendbsv-wallet pass
    data_file = work / "cases.json"
    data_file.write_text(json.dumps(dict(cases=rows, walletFixture=wallet_fixture)), encoding="utf8")
    js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
    require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC74_OK"),
            "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
    print(js_proc.stdout.splitlines()[-1], flush=True)

    # 3. Distinguishing C negative control (fix bad-flag input -> must fail at bump-bad-flag-03)
    mut_rows = [dict(r) for r in rows]
    target = next(r for r in mut_rows if r["id"] == "bump-bad-flag-03")
    target["in1_hex"] = cli_v["bump_a"].hex()
    c_ctrl = subprocess.run([exe, *workers], input="".join(map(c_line, mut_rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_ctrl.returncode == 1 and c_ctrl.stderr.startswith("FAIL bump-bad-flag-03 line="),
            "C negative control failed: " + c_ctrl.stderr)
    print("PASS control-c-bump-bad-flag", flush=True)

    # 4. Distinguishing Bend-decision bypass controls on disposable consumer_core.mjs
    core_mjs = work / "node_modules/@bendbsv/core/esm/consumer_core.mjs"
    orig_core = core_mjs.read_text(encoding="utf8")
    try:
        # 4a. Bypass Bend's bump validate_bump failure branch -> client.mjs fails on bump-unmarked-reject
        m_val = re.search(
            r'(function \$op_bump_validate_go\([^)]*\)\s*\{.*?\} else \{\s*return )(\{\$: "Con", "head": 9, "tail": \{\$: "Nil"\}\};)',
            orig_core, re.S,
        )
        require(m_val is not None, "missing op_bump_validate_go anchor in consumer_core.mjs")
        fake_ok_42 = 'Array(42).fill(0).reduceRight((tail, head) => ({$: "Con", "head": head, "tail": tail}), {$: "Nil"});'
        core_mjs.write_text(
            orig_core[:m_val.start(2)] + fake_ok_42 + orig_core[m_val.end(2):],
            encoding="utf8",
        )
        js_ctrl_val = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_val.returncode == 1 and "bump-unmarked-reject" in js_ctrl_val.stderr,
                "Bend bypass validate control failed: " + js_ctrl_val.stderr[-600:])
        print("PASS control-bend-bypass-bump-validate", flush=True)

        # 4b. Bypass Bend's bump combine/trim failure branch -> client.mjs fails on bump-combine-height-mismatch
        m_comb = re.search(
            r'(function \$op_bump_ops_res\([^)]*\)\s*\{.*?\} else \{\s*return )(\{\$: "Con", "head": 9, "tail": \{\$: "Nil"\}\};)',
            orig_core, re.S,
        )
        require(m_comb is not None, "missing op_bump_ops_res anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_comb.start(2)] + '{$: "Con", "head": 0, "tail": {$: "Nil"}};' + orig_core[m_comb.end(2):],
            encoding="utf8",
        )
        js_ctrl_comb = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_comb.returncode == 1 and "bump-combine-height-mismatch" in js_ctrl_comb.stderr,
                "Bend bypass combine control failed: " + js_ctrl_comb.stderr[-600:])
        print("PASS control-bend-bypass-bump-combine", flush=True)
    finally:
        core_mjs.write_text(orig_core, encoding="utf8")

    print(f"BRC74_OK cases={len(rows)} lanes=Bend,CLI,C,JS wallet=buildMinedBeef,verifySpv controls=c-flag,bend-bypass-validate,bend-bypass-combine")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc74-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
