#!/usr/bin/env python3
"""End-to-end BRC-44 verification across compiled Bend, C, JS and bendbsv-wallet.

Verifies the pinned BRC-44 document hash, runs the compiled Bend key_protocols
matrix and interface100 BRC-44 policy fixtures (all 3 levels, privileged grants,
symmetric ops, signing, specific/root linkage, public/verify carve-outs), drives
one shared independent Python BRC-42/ECDSA oracle corpus through public C
(libbendbsv) and JS (@bendbsv/core), exercises unmodified bendbsv-wallet local
and companion custody signers (including authorized internal BRC-29 payment
spend, script-binding containment, separate domains, and rename invariance),
and proves that bypassing Bend's BRC-44 gates breaks named consumer checks.
"""
import argparse
import hashlib
import hmac
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_brc42_vectors as oracle  # noqa: E402
from check_wallet_snapshot import copy_package, git, require  # noqa: E402

BRC44_PIN_PATH = ROOT / "ReferenceRepos/BRCs/key-derivation/0044.md"
BRC44_PIN_SHA256 = "eb3fca69f910d4cdb8bb819a05a40c99a71a2eccd1ce04a7b8c8b49ba013d99e"


def der_int(n):
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def sign_low_s_der(priv_int, digest32):
    """Independent pure-Python deterministic low-S ECDSA signature (RFC 6979)."""
    n = oracle.SECP_N
    x = priv_int.to_bytes(32, "big")
    h1 = int.from_bytes(digest32, "big") % n
    h1_bytes = h1.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.digest(k, v + b"\x00" + x + h1_bytes, "sha256")
    v = hmac.digest(k, v, "sha256")
    k = hmac.digest(k, v + b"\x01" + x + h1_bytes, "sha256")
    v = hmac.digest(k, v, "sha256")
    while True:
        v = hmac.digest(k, v, "sha256")
        cand = int.from_bytes(v, "big")
        if 1 <= cand < n:
            rx, _ = oracle.pt_mul(cand)
            r = rx % n
            if r:
                s = (pow(cand, -1, n) * (h1 + r * priv_int)) % n
                if s:
                    if s > n // 2:
                        s = n - s
                    body = der_int(r) + der_int(s)
                    return bytes([0x30, len(body)]) + body
        k = hmac.digest(k, v + b"\x00", "sha256")
        v = hmac.digest(k, v, "sha256")


def derive_expected(sk_bytes, cp_mode, cp_pub_bytes, invoice_bytes, for_self, want_priv):
    if cp_mode == 0:
        peer_sec = oracle.priv_to_pub(sk_bytes)
    elif cp_mode == 1:
        peer_sec = oracle.priv_to_pub(oracle.word(1))
    else:
        peer_sec = cp_pub_bytes
    if want_priv:
        return oracle.brc42_derive_priv(sk_bytes, peer_sec, invoice_bytes.decode("utf8")).hex()
    if for_self:
        child = oracle.brc42_derive_priv(sk_bytes, peer_sec, invoice_bytes.decode("utf8"))
        return oracle.priv_to_pub(child).hex()
    return oracle.brc42_derive_pub(sk_bytes, peer_sec, invoice_bytes.decode("utf8"), False).hex()


def build_corpus():
    alice_s, bob_s = 2, 3
    alice_sk, bob_sk = oracle.word(alice_s), oracle.word(bob_s)
    alice_pub = oracle.priv_to_pub(alice_sk)
    bob_pub = oracle.priv_to_pub(bob_sk)

    rows = []

    def add(case_id, level, proto_raw, kid_raw, cp_mode, cp_pub=b"", for_self=0, want_priv=0,
            sk=alice_sk, norm_proto=None, status=0, verify_msg=None, sign_sk=None, js_skip=False):
        proto_b = proto_raw if isinstance(proto_raw, bytes) else proto_raw.encode("utf8")
        kid_b = kid_raw if isinstance(kid_raw, bytes) else kid_raw.encode("utf8")
        want = ""
        dig_hex = ""
        sig_hex = ""
        if status == 0:
            np = norm_proto if norm_proto is not None else proto_raw.strip().lower()
            inv = f"{level}-{np}-".encode("utf8") + kid_b
            want = derive_expected(sk, cp_mode, cp_pub, inv, for_self, want_priv)
            if verify_msg is not None:
                dig = hashlib.sha256(verify_msg.encode("utf8")).digest()
                dig_hex = dig.hex()
                peer_of_signer = oracle.priv_to_pub(sk)
                child_priv_bytes = oracle.brc42_derive_priv(sign_sk, peer_of_signer, inv.decode("utf8"))
                child_pub = oracle.priv_to_pub(child_priv_bytes).hex()
                require(child_pub == want, f"oracle pub mismatch for {case_id}")
                sig_hex = sign_low_s_der(int.from_bytes(child_priv_bytes, "big"), dig).hex()
        rows.append(dict(
            id=case_id,
            level=level,
            proto_hex=proto_b.hex(),
            proto_str=None if js_skip else proto_b.decode("utf8"),
            kid_hex=kid_b.hex(),
            kid_str=None if js_skip else kid_b.decode("utf8"),
            cp_mode=cp_mode,
            cp_pub=cp_pub.hex(),
            for_self=for_self,
            want_priv=want_priv,
            sk=sk.hex(),
            want=want,
            digest=dig_hex,
            sig_hex=sig_hex,
            msg_str=verify_msg or "",
            verify_flag=1 if verify_msg is not None else 0,
            status=status,
            js_skip=js_skip,
        ))

    # --- R001: Admin-prefixed protocols rejected across all levels, public & private ---
    for lvl in (0, 1, 2):
        add(f"admin-l{lvl}-canon-pub-reject", lvl, "admin", "1", 0, for_self=0, want_priv=0, status=29)
        add(f"admin-l{lvl}-canon-priv-reject", lvl, "admin tools", "1", 0, for_self=1, want_priv=1, status=29)
        add(f"admin-l{lvl}-alias-pub-reject", lvl, "  AdMiNtest ", "1", 2, cp_pub=bob_pub, for_self=0, want_priv=0, status=29)
        add(f"admin-l{lvl}-alias-priv-reject", lvl, "\u00a0ADMIN\u3000", "1", 1, for_self=1, want_priv=1, status=29)
    add("admin-word-administer-reject", 2, "administer", "k1", 0, for_self=0, want_priv=0, status=29)
    add("admin-suffix-protocol-reject", 2, "admin protocol", "k1", 0, for_self=0, want_priv=0, status=29)

    # Distinguishing non-admin near-misses (must succeed!)
    add("nonadmin-my-admin-priv-ok", 2, "my admin", "1", 0, for_self=1, want_priv=1, norm_proto="my admin")
    add("nonadmin-admix-priv-ok", 1, "  AdMiX ", "1", 1, for_self=1, want_priv=1, norm_proto="admix")
    add("nonadmin-admi-n-pub-ok", 0, "admi n", "1", 0, for_self=0, want_priv=0, norm_proto="admi n")

    # --- R002-R006: Exact payment namespace 3241645161d8 across all 3 levels ---
    for lvl in (0, 1, 2):
        add(f"brc29-l{lvl}-canon-priv-denied", lvl, "3241645161d8", "pref suff", 0, for_self=1, want_priv=1, status=37)
        add(f"brc29-l{lvl}-canon-priv-fs0-denied", lvl, "3241645161d8", "pref suff", 1, for_self=0, want_priv=1, status=37)
        add(f"brc29-l{lvl}-alias-priv-denied", lvl, "  3241645161D8 ", "pref suff", 2, cp_pub=bob_pub, for_self=1, want_priv=1, status=37)
        add(f"brc29-l{lvl}-unicode-ws-priv-denied", lvl, "\u00a03241645161D8\ufeff", "pref suff", 2, cp_pub=bob_pub, for_self=1, want_priv=1, status=37)
        # Public derivation carve-out (remote target + signature verification R005/R006)
        add(f"brc29-l{lvl}-alias-pub-verify-ok", lvl, "  3241645161D8 ", "pref suff", 2, cp_pub=bob_pub,
            for_self=0, want_priv=0, sk=alice_sk, norm_proto="3241645161d8",
            verify_msg=f"brc44-verify-carveout-level-{lvl}", sign_sk=bob_sk)
        # Local public target carve-out (for_self=1, want_priv=0 -> returns SEC pubkey only)
        add(f"brc29-l{lvl}-local-pub-ok", lvl, "\u00a03241645161D8\ufeff", "pref suff", 2, cp_pub=alice_pub,
            for_self=1, want_priv=0, sk=bob_sk, norm_proto="3241645161d8")

    # --- Distinguishing near-misses for exact payment namespace (R002, R010) ---
    add("brc29-near-suffix-space-priv-ok", 2, "  3241645161D8 EXTRA ", "doc-1", 2, cp_pub=bob_pub,
        for_self=1, want_priv=1, norm_proto="3241645161d8 extra")
    add("brc29-near-suffix-char-priv-ok", 2, "3241645161d8x", "doc-1", 0,
        for_self=1, want_priv=1, norm_proto="3241645161d8x")
    add("brc29-near-prefix-char-priv-ok", 1, "x3241645161d8", "doc-1", 1,
        for_self=1, want_priv=1, norm_proto="x3241645161d8")
    add("brc29-near-last-digit-priv-ok", 0, "3241645161d9", "doc-1", 0,
        for_self=1, want_priv=1, norm_proto="3241645161d9")

    # Embedded NUL in key ID on payment namespace (C byte-length API vs JS string)
    add("brc29-nul-kid-pub-ok", 2, "3241645161d8", "a\x00b", 0, for_self=0, want_priv=0, norm_proto="3241645161d8")
    add("brc29-nul-kid-priv-denied", 2, "3241645161d8", "a\x00b", 0, for_self=1, want_priv=1, status=37)

    by_id = {r["id"]: r for r in rows}
    require(len(rows) == len(by_id), "unique case IDs")
    for lvl in (0, 1, 2):
        require(by_id[f"brc29-l{lvl}-alias-pub-verify-ok"]["want"] == by_id[f"brc29-l{lvl}-local-pub-ok"]["want"],
                f"bilateral payment agreement level {lvl}")

    wallet_checks = dict(
        alicePriv=alice_sk.hex(),
        bobPriv=bob_sk.hex(),
        payPubByLevel={
            str(lvl): by_id[f"brc29-l{lvl}-alias-pub-verify-ok"]["want"] for lvl in (0, 1, 2)
        },
        suffixPub=derive_expected(alice_sk, 2, bob_pub, b"2-3241645161d8 extra-doc-1", 0, 0),
    )
    return rows, wallet_checks


def run_compiled_bend(work):
    # 1. Exhaustive compiled Bend key_protocols.bend matrix (8 namespaces x 8 methods + root_linkage_ok = 65)
    prep_kp = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "pkgs/protocols/key_protocols.bend"],
        cwd=ROOT, text=True,
    )
    art_kp = json.loads(prep_kp)["artifact"]
    kp_script = r"""
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const kp = (await import(pathToFileURL(process.argv[1]).href)).default;
const tag = (r) => r.$ === 'Done' ? 'ok' : (r.error ?? r.err ?? r.value).$;
const METHODS = ['PublicDerivation', 'SignatureVerify', 'Sign', 'Encrypt', 'Decrypt', 'Hmac', 'Linkage', 'RootLinkage'];
const CASES = [
  ['admin', 'admin'],
  ['admin tools', 'admin'],
  ['  AdMiNtest ', 'admin'],
  ['\u00a0ADMIN\u3000', 'admin'],
  ['3241645161d8', 'brc29'],
  ['  3241645161D8 ', 'brc29'],
  ['3241645161d8 extra', 'regular'],
  ['my admin', 'regular'],
];
let count = 0;
assert.equal(tag(kp.root_linkage_ok()), 'Brc29Payment', 'root_linkage_ok');
count += 1;
for (const [proto, kind] of CASES) {
  for (const m of METHODS) {
    const got = tag(kp.protocol_ok(proto, { $: m }));
    let want = 'ok';
    if (m === 'RootLinkage') want = 'Brc29Payment';
    else if (kind === 'admin') want = 'AdminReserved';
    else if (kind === 'brc29' && m !== 'PublicDerivation' && m !== 'SignatureVerify') want = 'Brc29Payment';
    assert.equal(got, want, `${JSON.stringify(proto)} x ${m}: got ${got}, want ${want}`);
    count += 1;
  }
}
console.log('BEND_KEY_PROTOCOLS_OK count=' + count);
"""
    r_kp = subprocess.run(["node", "--input-type=module", "-e", kp_script, art_kp],
                          cwd=ROOT, text=True, capture_output=True)
    require(r_kp.returncode == 0 and "BEND_KEY_PROTOCOLS_OK count=65" in r_kp.stdout,
            "key_protocols matrix failed:\n" + r_kp.stdout + r_kp.stderr)
    print(r_kp.stdout.strip(), flush=True)

    # 2. Compiled interface100 BRC-44 suite (all 36 BRC-44 fixtures in fixtures.jsonl)
    prep100 = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "pkgs/wallet/interface100.bend"],
        cwd=ROOT, text=True,
    )
    art_100 = json.loads(prep100)["artifact"]
    all_lines = (ROOT / "conformance/fixtures/interface100/fixtures.jsonl").read_text(encoding="utf8").split("\n")
    selected = []
    for line in all_lines:
        if not line.strip():
            continue
        fid = json.loads(line)["id"]
        if fid.startswith("engine-policy-brc44-") or fid == "engine-brc43-admin-prefix-reject":
            selected.append(line)
    require(len(selected) == 35, f"expected 35 interface100 BRC-44 fixtures, got {len(selected)}")
    subset = work / "brc44_interface100.jsonl"
    subset.write_text("\n".join(selected) + "\n", encoding="utf8")
    r100 = subprocess.run(
        ["node", "conformance/interface100_driver.mjs", art_100, str(subset)],
        cwd=ROOT, text=True, capture_output=True,
    )
    require(r100.returncode == 0 and r100.stdout.splitlines()[-1] == "RESULT ok",
            "interface100_driver BRC-44 failed:\n" + r100.stdout[-1200:] + r100.stderr[-600:])
    passed_100 = [l for l in r100.stdout.splitlines() if l.startswith("PASS ")]
    require(len(passed_100) == len(selected), f"interface100 count mismatch {len(passed_100)} != {len(selected)}")
    print(f"BEND_INTERFACE100_BRC44_OK count={len(passed_100)}", flush=True)


def c_line(r):
    return " ".join(str(x) for x in (
        r["id"], r["level"], r["proto_hex"] or "-", r["kid_hex"] or "-",
        r["cp_mode"], r["cp_pub"] or "-", r["for_self"], r["want_priv"],
        r["sk"], r["want"] or "-", r["digest"] or "-", r["sig_hex"] or "-",
        r["verify_flag"], r["status"],
    )) + "\n"


def replay(build, manifest, wallet_dir, work):
    raw_pin = BRC44_PIN_PATH.read_bytes()
    lf_pin = raw_pin.replace(b"\r\n", b"\n")
    pin_hashes = {hashlib.sha256(b).hexdigest() for b in (raw_pin, lf_pin, lf_pin.replace(b"\n", b"\r\n"))}
    require(BRC44_PIN_SHA256 in pin_hashes, f"BRC-44 pin mismatch: {pin_hashes}")
    print("PASS pin-0044", BRC44_PIN_SHA256, flush=True)

    rows, wallet_checks = build_corpus()
    run_compiled_bend(work)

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
        "PASS c-oneshot-admin-reject",
        "PASS c-oneshot-pay-priv-denied",
        "PASS c-oneshot-pay-pub-ok",
    ]

    # 1. Clean C pass
    c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
    got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
    require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
    print(f"C_BRC44_OK cases={len(got_c)} verify_carveouts=3", flush=True)

    # 2. Clean JS + unmodified bendbsv-wallet pass
    data_file = work / "cases.json"
    data_file.write_text(json.dumps(dict(cases=rows, walletChecks=wallet_checks)), encoding="utf8")
    js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
    require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC44_OK"),
            "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
    print(js_proc.stdout.splitlines()[-1], flush=True)

    # 3. Distinguishing C negative control (mutated payment-private case must fail on exact ID)
    mut_rows = [dict(r) for r in rows]
    target = next(r for r in mut_rows if r["id"] == "brc29-l2-alias-priv-denied")
    target["proto_str"] = "3241645161d8x"
    target["proto_hex"] = b"3241645161d8x".hex()
    c_ctrl = subprocess.run([exe, *workers], input="".join(map(c_line, mut_rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_ctrl.returncode == 1 and c_ctrl.stderr.startswith("FAIL brc29-l2-alias-priv-denied line="),
            "C negative control failed: " + c_ctrl.stderr)
    print("PASS control-c-brc29-l2-alias-priv", flush=True)

    # 4. Distinguishing Bend-decision bypass controls on disposable wallet_core.mjs
    core_mjs = work / "node_modules/@bendbsv/core/esm/wallet_core.mjs"
    orig_core = core_mjs.read_text(encoding="utf8")
    try:
        # 4a. Bypass Bend's is_brc29_payment_protocol_name gate -> client.mjs fails on payment private denial
        needle_pay = "$$______pkgs_crypto_brc43_contract_is_brc29_payment_protocol_name(_name_0)"
        require(orig_core.count(needle_pay) == 1, "missing payment gate anchor in wallet_core.mjs")
        core_mjs.write_text(orig_core.replace(needle_pay, "false", 1), encoding="utf8")
        js_ctrl_pay = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_pay.returncode == 1 and "brc29-l0-canon-priv-denied" in js_ctrl_pay.stderr,
                "Bend bypass payment control failed: " + js_ctrl_pay.stderr[-600:])
        print("PASS control-bend-bypass-brc29", flush=True)

        # 4b. Bypass Bend's is_admin_reserved_namespace gate -> client.mjs fails on admin rejection
        needle_admin = "$$______pkgs_crypto_brc43_contract_is_admin_reserved_namespace(_normalized_0)"
        require(orig_core.count(needle_admin) == 1, "missing admin gate anchor in wallet_core.mjs")
        core_mjs.write_text(orig_core.replace(needle_admin, "false", 1), encoding="utf8")
        js_ctrl_admin = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_admin.returncode == 1 and "admin-l0-canon-pub-reject" in js_ctrl_admin.stderr,
                "Bend bypass admin control failed: " + js_ctrl_admin.stderr[-600:])
        print("PASS control-bend-bypass-admin", flush=True)
    finally:
        core_mjs.write_text(orig_core, encoding="utf8")

    print(f"BRC44_OK cases={len(rows)} lanes=Bend,C,JS wallet=local,companion controls=c-pay-priv,bend-bypass-brc29,bend-bypass-admin")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc44-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
