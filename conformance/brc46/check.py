#!/usr/bin/env python3
"""End-to-end BRC-46 Output Baskets check across compiled Bend (actions100,
baskets, wallet-queries, interface100), public C (libbendbsv), public JS
(@bendbsv/core), unmodified bendbsv-wallet, and Bend-bypass controls.
"""
import argparse
import hashlib
import hmac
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

BRC46_PIN_PATH = ROOT / "ReferenceRepos/BRCs/wallet/0046.md"
BRC46_PIN_SHA256 = "57dfdf61e81e738daa8052023e824914ef36b8014585fd484f677d05ce17f133"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

SHARED_IDS = [
    "brc46-internalize-basket-insertion-ok",
    "brc46-internalize-reject-p-prefix",
    "brc46-internalize-reject-admin-prefix",
    "brc46-internalize-reject-default-basket",
    "brc46-internalize-reject-untrimmed-basket",
    "brc46-internalize-reject-oversized-ci",
    "brc46-list-outputs-any-all-and-pagination-ok",
    "brc46-list-outputs-balance-prefix-ok",
    "brc46-relinquish-output-clears-basket-preserves-unspent",
    "brc46-relinquish-wrong-basket-and-replay-rejected",
    "brc46-create-and-sign-basketed-output-then-spend-removes-from-basket",
    "brc46-list-outputs-permission-denied",
]


# --- Independent pure-Python secp256k1 / BIP-143 / Atomic BEEF oracle ---

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256(b: bytes) -> bytes:
    return sha256(sha256(b))


def hash160(b: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(sha256(b))
    return h.digest()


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


def rfc6979_k(priv: int, z_bytes: bytes) -> int:
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(z_bytes, "big") % SECP_N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < SECP_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def der_int(n: int) -> bytes:
    raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return bytes([0x02, len(raw)]) + raw


def ecdsa_sign_low_s(priv: int, z_bytes: bytes) -> bytes:
    z = int.from_bytes(z_bytes, "big")
    k = rfc6979_k(priv, z_bytes)
    r = scalar_mul(k, SECP_G)[0] % SECP_N
    s = (pow(k, SECP_N - 2, SECP_N) * (z + r * priv)) % SECP_N
    if s > SECP_N // 2:
        s = SECP_N - s
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def varint(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return bytes([253, n & 0xFF, (n >> 8) & 0xFF])
    raise ValueError("varint")


def p2pkh_lock(pub: bytes) -> bytes:
    return b"\x76\xa9\x14" + hash160(pub) + b"\x88\xac"


def build_tx(version: int, inputs: list[tuple[bytes, int, bytes, int]],
             outputs: list[tuple[int, bytes]], locktime: int = 0) -> bytes:
    out = bytearray(struct.pack("<I", version))
    out += varint(len(inputs))
    for txid, vout, script, seq in inputs:
        out += txid + struct.pack("<I", vout) + varint(len(script)) + script + struct.pack("<I", seq)
    out += varint(len(outputs))
    for sats, script in outputs:
        out += struct.pack("<Q", sats) + varint(len(script)) + script
    out += struct.pack("<I", locktime)
    return bytes(out)


def bip143_p2pkh_unlock(priv: int, pub: bytes, version: int, prev_txid: bytes, prev_vout: int,
                        prev_sats: int, prev_lock: bytes, outputs: list[tuple[int, bytes]],
                        locktime: int = 0, seq: int = 0xFFFFFFFF) -> bytes:
    h_prev = hash256(prev_txid + struct.pack("<I", prev_vout))
    h_seq = hash256(struct.pack("<I", seq))
    outs_bytes = b"".join(struct.pack("<Q", s) + varint(len(sc)) + sc for s, sc in outputs)
    h_outs = hash256(outs_bytes)
    pre = (
        struct.pack("<I", version)
        + h_prev
        + h_seq
        + prev_txid + struct.pack("<I", prev_vout)
        + varint(len(prev_lock)) + prev_lock
        + struct.pack("<Q", prev_sats)
        + struct.pack("<I", seq)
        + h_outs
        + struct.pack("<I", locktime)
        + struct.pack("<I", 0x41)  # SIGHASH_ALL | FORKID
    )
    sig = ecdsa_sign_low_s(priv, hash256(pre)) + b"\x41"
    return bytes([len(sig)]) + sig + bytes([len(pub)]) + pub


def mine_header(merkle_root: bytes) -> tuple[bytes, bytes]:
    bits = 0x207FFFFF
    target = (bits & 0x7FFFFF) * (1 << (8 * ((bits >> 24) - 3)))
    prefix = struct.pack("<I", 1) + b"\x00" * 32 + merkle_root + struct.pack("<II", 0x6553F100, bits)
    for nonce in range(100000):
        hdr = prefix + struct.pack("<I", nonce)
        hid = hash256(hdr)
        if int.from_bytes(hid, "little") <= target:
            return hdr, hid
    raise RuntimeError("failed to mine synthetic header")


def generate_vectors() -> dict:
    parent_priv = 0x17
    vault_priv = 0x33
    wallet_priv = 0x2A
    parent_pub = sec_compressed(scalar_mul(parent_priv, SECP_G))
    vault_pub = sec_compressed(scalar_mul(vault_priv, SECP_G))
    parent_lock = p2pkh_lock(parent_pub)
    vault_lock = p2pkh_lock(vault_pub)

    # Mined parent tx (5000 sat locked to parent_pub)
    parent_tx = build_tx(2, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF)], [(5000, parent_lock)])
    parent_txid = hash256(parent_tx)
    sibling = sha256(b"brc46-sibling")
    merkle_root = hash256(parent_txid + sibling)
    hdr, anchor_id = mine_header(merkle_root)

    # BUMP for blockHeight=1000, treeHeight=1, path: [(offset=0, flag=2 txid, parent_txid), (offset=1, flag=0, sibling)]
    bump = (
        varint(1000) + bytes([1])
        + varint(2)
        + varint(0) + bytes([2]) + parent_txid
        + varint(1) + bytes([0]) + sibling
    )
    # BEEF V2 (0x0200beef) containing 1 BUMP + 1 mined parent tx
    input_beef = bytes([2, 0, 0xBE, 0xEF]) + varint(1) + bump + varint(1) + bytes([1, 0]) + parent_tx

    # Child tx for internalizeAction (output 0 = 3000 sat OP_TRUE, output 1 = 1500 sat OP_TRUE -> BRC-46 basket)
    intern_outs = [(3000, b"\x51"), (1500, b"\x51")]
    intern_unlock = bip143_p2pkh_unlock(parent_priv, parent_pub, 2, parent_txid, 0, 5000, parent_lock, intern_outs)
    intern_tx = build_tx(2, [(parent_txid, 0, intern_unlock, 0xFFFFFFFF)], intern_outs)
    intern_txid = hash256(intern_tx)
    intern_beef = (
        bytes([2, 0, 0xBE, 0xEF]) + varint(1) + bump
        + varint(2)
        + bytes([1, 0]) + parent_tx
        + bytes([0]) + intern_tx
    )
    atomic_beef = bytes([1, 1, 1, 1]) + intern_txid + intern_beef

    # createAction + signAction tx1 (spending parent:0 -> 4500 sat to vault_pub in basket "vault")
    create_outs = [(4500, vault_lock)]
    create_draft_tx = build_tx(2, [(parent_txid, 0, b"", 0xFFFFFFFF)], create_outs)
    create_unlock_sig = bip143_p2pkh_unlock(parent_priv, parent_pub, 2, parent_txid, 0, 5000, parent_lock, create_outs)
    create_signed_tx = build_tx(2, [(parent_txid, 0, create_unlock_sig, 0xFFFFFFFF)], create_outs)
    create_txid = hash256(create_signed_tx)

    # Spend tx2 (spending tx1:0 -> 4000 sat OP_TRUE)
    spend_outs = [(4000, b"\x51")]
    spend_draft_tx = build_tx(2, [(create_txid, 0, b"", 0xFFFFFFFF)], spend_outs)
    spend_unlock_sig = bip143_p2pkh_unlock(vault_priv, vault_pub, 2, create_txid, 0, 4500, vault_lock, spend_outs)

    return {
        "wallet_priv_hex": wallet_priv.to_bytes(32, "big").hex(),
        "anchor_id_hex": anchor_id.hex(),
        "block_header_hex": hdr.hex(),
        "parent_txid_hex": parent_txid.hex(),
        "parent_lock_script_hex": parent_lock.hex(),
        "vault_lock_script_hex": vault_lock.hex(),
        "input_beef_hex": input_beef.hex(),
        "atomic_beef_hex": atomic_beef.hex(),
        "expected_intern_txid_hex": intern_txid.hex(),
        "create_draft_tx_hex": create_draft_tx.hex(),
        "create_unlock_sig_hex": create_unlock_sig.hex(),
        "expected_create_txid_hex": create_txid.hex(),
        "spend_draft_tx_hex": spend_draft_tx.hex(),
        "spend_unlock_sig_hex": spend_unlock_sig.hex(),
    }


def write_c_vectors_header(vec: dict, path: Path) -> None:
    lines = ["#ifndef BRC46_VECTORS_H", "#define BRC46_VECTORS_H", "#include <stdint.h>"]
    for k, val in vec.items():
        if k.endswith("_hex"):
            bs = bytes.fromhex(val)
            body = ", ".join(f"0x{b:02x}" for b in bs)
            lines.append(f"static const uint8_t {k[:-4]}[{len(bs)}] = {{{body}}};")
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


def run_compiled_bend_suites(work: Path, node: str) -> dict:
    counts = {}
    for name, fx, runner in [
        ("actions100", "conformance/fixtures/actions100/fixtures.jsonl", "conformance/actions100_runner.bend"),
        ("baskets", "conformance/fixtures/baskets/contract_fixtures.jsonl", "conformance/baskets_contract_runner.bend"),
        ("wallet_queries", "conformance/fixtures/wallet-queries/contract_fixtures.jsonl", "conformance/wallet_queries_contract_runner.bend"),
    ]:
        rep = work / f"{name}.json"
        r = subprocess.run(
            [sys.executable, "-B", "scripts/conformance.py",
             "--fixtures", fx, "--runner", runner, "--backend", "native", "--report", str(rep)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r.returncode == 0, f"{name} failed:\n{r.stdout}\n{r.stderr}")
        d = json.loads(rep.read_text(encoding="utf-8"))
        require(d.get("fail_count") == 0 and d.get("pass") == d.get("fixtures"), f"{name} partial pass: {d}")
        counts[name] = d["pass"]

    # interface100 ESM driver (includes our 3 new draft-spec binding negative controls!)
    i100_esm = work / "interface100_core.mjs"
    bend = shutil.which("bend")
    require(bool(bend), "bend not found")
    r_emit = subprocess.run([bend, "pkgs/wallet/interface100.bend", "-o", str(i100_esm)],
                            cwd=ROOT, capture_output=True, text=True)
    require(r_emit.returncode == 0, f"interface100 emit failed:\n{r_emit.stdout}\n{r_emit.stderr}")
    r_i100 = subprocess.run(
        [node, str(ROOT / "conformance/interface100_driver.mjs"),
         str(i100_esm), str(ROOT / "conformance/fixtures/interface100/fixtures.jsonl")],
        cwd=ROOT, capture_output=True, text=True,
    )
    require(r_i100.returncode == 0, f"interface100 driver failed:\n{r_i100.stdout}\n{r_i100.stderr}")
    require("engine-brc46-create-draft-basket-mismatch-rejected" in r_i100.stdout
            and "engine-brc46-create-draft-tags-mismatch-rejected" in r_i100.stdout
            and "engine-brc46-create-draft-ci-mismatch-rejected" in r_i100.stdout,
            "new BRC-46 draft-mismatch fixtures not confirmed in interface100 stdout")
    counts["interface100"] = sum(1 for ln in r_i100.stdout.splitlines() if ln.startswith("PASS "))
    return counts


def run_wallet_acceptance(build: Path, node: str, work: Path) -> str:
    wallet_src = ROOT.parent / "bendbsv-wallet"
    require(wallet_src.is_dir(), f"sibling bendbsv-wallet not found at {wallet_src}")
    wallet_rev = git(wallet_src, "rev-parse", "--short", "HEAD")
    wallet_copy = work / "wallet-copy"
    tar_path = work / "wallet.tar"
    subprocess.run(["git", "archive", "-o", str(tar_path), "HEAD"], cwd=wallet_src, check=True)
    wallet_copy.mkdir()
    subprocess.run(["tar", "-xf", str(tar_path), "-C", str(wallet_copy)], check=True)
    shutil.copytree(build / "js", wallet_copy / "node_modules/@bendbsv/core")

    r = subprocess.run([node, "test/test_brc100_outputs.mjs"], cwd=wallet_copy, capture_output=True, text=True)
    require(r.returncode == 0, f"unmodified bendbsv-wallet test_brc100_outputs.mjs failed:\n{r.stdout}\n{r.stderr}")
    print(f"WALLET_BRC46_OK rev={wallet_rev}", flush=True)
    return wallet_rev


def run_bypass_controls(build: Path, vec_path: Path, node: str, work: Path) -> None:
    # Bypass 1: forge status='ok' on OP_WALLET_RELINQUISH_OUTPUT when Bend rejects invalid-transition
    copy1 = work / "bypass1"
    shutil.copytree(build / "js", copy1)
    p1 = copy1 / "esm/wallet.mjs"
    src = p1.read_text(encoding="utf-8")
    anchor1 = "  return stateTransition(callWallet(OP_WALLET_RELINQUISH_OUTPUT, [stateBytes, name, point.finish()]));"
    require(src.count(anchor1) == 1, "bypass1 anchor missing")
    mut1 = (
        "  const _res = stateTransition(callWallet(OP_WALLET_RELINQUISH_OUTPUT, [stateBytes, name, point.finish()]));\n"
        "  if (_res.status === 'invalid-transition') return { status: 'ok', nextStateBytes: stateBytes, nextState: decodeWalletState(stateBytes) };\n"
        "  return _res;"
    )
    p1.write_text(src.replace(anchor1, mut1, 1), encoding="utf-8")
    r1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(copy1 / "index.mjs"), str(vec_path)],
                        capture_output=True, text=True)
    require(r1.returncode != 0 and "r10 got ok" in (r1.stdout + r1.stderr),
            f"bypass1 must be caught by consumer.mjs:\n{r1.stdout}\n{r1.stderr}")
    print("BYPASS_CAUGHT brc46-relinquish-invalid-transition-forge", flush=True)

    # Bypass 2: forge status='ok' on OP_WALLET_INTERNALIZE when Bend rejects invalid-format ("p " basket)
    copy2 = work / "bypass2"
    shutil.copytree(build / "js", copy2)
    p2 = copy2 / "esm/wallet.mjs"
    anchor2 = "  if (!r.ok) return r.res;\n  try {\n    const rd = new Reader(r.payload);\n    const txid = rd.exact(32);\n    const nextStateBytes = rd.blob();"
    require(src.count(anchor2) == 1, "bypass2 anchor missing")
    mut2 = (
        "  if (!r.ok) {\n"
        "    if (r.res.status === 'invalid-format') return { status: 'ok', txid: new Uint8Array(32), nextStateBytes: stateBytes, nextState: decodeWalletState(stateBytes), events: [] };\n"
        "    return r.res;\n"
        "  }\n"
        "  try {\n"
        "    const rd = new Reader(r.payload);\n"
        "    const txid = rd.exact(32);\n"
        "    const nextStateBytes = rd.blob();"
    )
    p2.write_text(src.replace(anchor2, mut2, 1), encoding="utf-8")
    r2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(copy2 / "index.mjs"), str(vec_path)],
                        capture_output=True, text=True)
    require(r2.returncode != 0 and "r2 p-prefix got ok" in (r2.stdout + r2.stderr),
            f"bypass2 must be caught by consumer.mjs:\n{r2.stdout}\n{r2.stderr}")
    print("BYPASS_CAUGHT brc46-internalize-p-prefix-forge", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    require(BRC46_PIN_PATH.is_file(), f"missing pinned BRC-46 doc: {BRC46_PIN_PATH}")
    actual_pin = hashlib.sha256(BRC46_PIN_PATH.read_bytes()).hexdigest()
    require(actual_pin == BRC46_PIN_SHA256, f"BRC-46 pin SHA-256 mismatch: {actual_pin}")
    build = args.build.resolve()
    manifest = verify_manifest(build, args.manifest.resolve())
    node = shutil.which("node")
    cc = shutil.which("clang") or shutil.which("gcc")
    require(bool(node) and bool(cc), "node and C compiler required")

    with tempfile.TemporaryDirectory(prefix="brc46-check-") as td:
        work = Path(td)
        bend_counts = run_compiled_bend_suites(work, node)
        print(f"BEND_SUITES_OK actions100={bend_counts['actions100']} baskets={bend_counts['baskets']} "
              f"queries={bend_counts['wallet_queries']} interface100={bend_counts['interface100']}", flush=True)

        vec = generate_vectors()
        vec_json = work / "vectors.json"
        vec_json.write_text(json.dumps(vec, indent=2) + "\n", encoding="utf-8")
        write_c_vectors_header(vec, work / "vectors.h")

        # Public C consumer
        c_bin = work / "brc46_consumer"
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
        parse_passes(c_run.stdout, SHARED_IDS + ["brc46-oneshot-relinquish-ok"], "C_BRC46_OK ", "C consumer")
        print(f"C_SURFACE_OK cases={len(SHARED_IDS)}+oneshot", flush=True)

        # Public JS consumer
        js_run = subprocess.run(
            [node, str(HERE / "consumer.mjs"), str(build / "js/index.mjs"), str(vec_json)],
            capture_output=True, text=True,
        )
        require(js_run.returncode == 0, f"JS consumer failed:\n{js_run.stdout}\n{js_run.stderr}")
        parse_passes(js_run.stdout, SHARED_IDS, "JS_BRC46_OK ", "JS consumer")
        print(f"JS_SURFACE_OK cases={len(SHARED_IDS)}", flush=True)

        # Unmodified bendbsv-wallet acceptance
        wallet_rev = run_wallet_acceptance(build, node, work)

        # Bend-bypass controls
        run_bypass_controls(build, vec_json, node, work)

    rev = git(ROOT, "rev-parse", "--short", "HEAD")
    print(f"BRC46_OK rev={rev} build_rev={manifest.get('revision', '')[:12]} "
          f"actions100={bend_counts['actions100']} baskets={bend_counts['baskets']} "
          f"queries={bend_counts['wallet_queries']} interface100={bend_counts['interface100']} "
          f"c={len(SHARED_IDS)}+oneshot js={len(SHARED_IDS)} wallet={wallet_rev} bypass=2", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
