#!/usr/bin/env python3
"""End-to-end BRC-43 verification across compiled Bend, C, JS and bendbsv-wallet.

Independently computes expected child keys using Python affine secp256k1
arithmetic, exercises the compiled Bend BRC-43 & interface100 policy engines,
checks direct wallet_core.mjs op_brc43 bridge strictness, drives one shared
corpus through public C (libbendbsv) and JS (@bendbsv/core) callers, runs all
3 worked examples with OpenSSL verification, and exercises both local and
companion signers in a disposable copy of the unmodified sibling wallet.
"""
import argparse
import hashlib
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

BRC43_PIN_PATH = ROOT / "ReferenceRepos/BRCs/key-derivation/0043.md"
BRC43_PIN_SHA256 = "dc28137735f01ddc59f7ec431aa44b909419d5cbbc2b5bee110e8d7ecbd538d9"


def uncompressed_sec(scalar):
    x, y = oracle.pt_mul(scalar)
    return b"\x04" + oracle.word(x) + oracle.word(y)


def derive_expected(sk_bytes, cp_mode, cp_pub_bytes, invoice_bytes, for_self, want_priv):
    if cp_mode == 0:
        peer_sec = oracle.priv_to_pub(sk_bytes)
    elif cp_mode == 1:
        peer_sec = oracle.priv_to_pub(oracle.word(1))
    elif len(cp_pub_bytes) == 65 and cp_pub_bytes[0] == 4:
        peer_sec = bytes([2 + (cp_pub_bytes[64] & 1)]) + cp_pub_bytes[1:33]
    else:
        peer_sec = cp_pub_bytes
    if want_priv:
        return oracle.brc42_derive_priv(sk_bytes, peer_sec, invoice_bytes.decode("utf8")).hex()
    if for_self:
        child = oracle.brc42_derive_priv(sk_bytes, peer_sec, invoice_bytes.decode("utf8"))
        return oracle.priv_to_pub(child).hex()
    return oracle.brc42_derive_pub(sk_bytes, peer_sec, invoice_bytes.decode("utf8"), False).hex()


def build_corpus():
    alice_s, bob_s, charlie_s = 2, 3, 5
    alice_sk, bob_sk, charlie_sk = oracle.word(alice_s), oracle.word(bob_s), oracle.word(charlie_s)
    alice_pub = oracle.priv_to_pub(alice_sk)
    bob_pub = oracle.priv_to_pub(bob_sk)
    bob_uncomp = uncompressed_sec(bob_s)
    one_sk = oracle.word(1)

    rows = []

    def add(case_id, level, proto_raw, kid_raw, cp_mode, cp_pub=b"", for_self=0, want_priv=0,
            sk=alice_sk, norm_proto=None, status=0, sign_msg=None, js_skip=False):
        proto_b = proto_raw if isinstance(proto_raw, bytes) else proto_raw.encode("utf8")
        kid_b = kid_raw if isinstance(kid_raw, bytes) else kid_raw.encode("utf8")
        want = ""
        if status == 0:
            np = norm_proto if norm_proto is not None else proto_raw.strip().lower()
            inv = f"{level}-{np}-".encode("utf8") + kid_b
            want = derive_expected(sk, cp_mode, cp_pub, inv, for_self, want_priv)
        dig = hashlib.sha256(sign_msg.encode("utf8")).hexdigest() if sign_msg else ""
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
            digest=dig,
            sign_flag=1 if sign_msg else 0,
            status=status,
            js_skip=js_skip,
        ))

    # --- Worked Examples (BRC-43 lines 69-93) ---
    add("ex1-self-pub", 0, "Hello World", "1", 0, for_self=0, want_priv=0, sk=alice_sk, norm_proto="hello world")
    add("ex1-self-local", 0, "  HELLO WORLD  ", "1", 0, for_self=1, want_priv=0, sk=alice_sk, norm_proto="hello world")
    add("ex1-self-priv", 0, "Hello World", "1", 0, for_self=1, want_priv=1, sk=alice_sk, norm_proto="hello world")
    ex2_msg = "brc43-example-2-document-signing"
    add("ex2-anyone-priv", 1, "Document Signing", "1", 1, for_self=1, want_priv=1,
        sk=alice_sk, norm_proto="document signing", sign_msg=ex2_msg)
    add("ex2-anyone-verify-pub", 1, "  document signing ", "1", 2, cp_pub=alice_pub, for_self=0, want_priv=0,
        sk=one_sk, norm_proto="document signing")
    ex3_msg = "brc43-example-3-private-document-signing"
    add("ex3-explicit-priv", 2, "Private Document Signing", "1337", 2, cp_pub=bob_pub, for_self=1, want_priv=1,
        sk=alice_sk, norm_proto="private document signing", sign_msg=ex3_msg)
    add("ex3-explicit-verify-pub", 2, "PRIVATE DOCUMENT SIGNING", "1337", 2, cp_pub=alice_pub, for_self=0, want_priv=0,
        sk=bob_sk, norm_proto="private document signing")
    add("ex3-explicit-uncompressed", 2, "Private Document Signing", "1337", 2, cp_pub=bob_uncomp, for_self=1, want_priv=1,
        sk=alice_sk, norm_proto="private document signing")

    # --- Normalization & equivalence (R009, R015) ---
    add("norm-kelvin-self", 2, "\u00a0\u212aEYRING\u3000", "A-a", 0, sk=bob_sk, norm_proto="keyring")
    add("norm-bom-tab", 1, "\ufeff\tSecure Chat\r\n", "k-1", 0, sk=bob_sk, norm_proto="secure chat")
    add("norm-bare-protocol-ok", 0, "protocol", "1", 0, sk=alice_sk, norm_proto="protocol")

    # --- Protocol ID length & exception boundaries (R012, R013) ---
    add("proto-len-4-reject", 2, "abcd", "1", 0, status=29)
    add("proto-len-5-ok", 2, "abcde", "1", 0, norm_proto="abcde")
    add("proto-len-400-ok", 2, "a" * 400, "1", 0, norm_proto="a" * 400)
    add("proto-len-401-reject", 2, "a" * 401, "1", 0, status=29)
    slr_430 = "specific linkage revelation " + ("b" * 402)
    slr_431 = "specific linkage revelation " + ("b" * 403)
    slr_near_401 = "xpecific linkage revelation " + ("a" * 373)
    add("proto-slr-430-ok", 2, slr_430, "1", 0, norm_proto=slr_430)
    add("proto-slr-431-reject", 2, slr_431, "1", 0, status=29)
    add("proto-slr-near-401-reject", 2, slr_near_401, "1", 0, status=29)

    # --- Protocol ID alphabet, spacing, suffix, reserved namespaces (R010, R011, R014, R020, R021) ---
    add("proto-bad-bang", 2, "hello world!", "1", 0, status=29)
    add("proto-bad-hyphen", 2, "hello-world", "1", 0, status=29)
    add("proto-bad-double-space", 2, "hello  world", "1", 0, status=29)
    add("proto-bad-interior-nbsp", 2, "hello\u00a0world", "1", 0, status=29)
    add("proto-bad-zwsp", 2, "\u200bhello world", "1", 0, status=29)
    add("proto-bad-interior-tab", 2, "hello\tworld", "1", 0, status=29)
    add("proto-bad-suffix", 2, "  My Document Protocol  ", "1", 0, status=29)
    add("proto-bad-reserved-p", 2, "\u3000P scheme", "1", 0, status=29)
    add("proto-bad-reserved-admin", 2, "\u00a0AdMiNtest", "1", 0, status=29)

    # --- BRC-29 payment namespace (R021 / BRC-44) ---
    add("brc29-public-remote-ok", 2, "  3241645161D8 ", "pref suff", 2, cp_pub=bob_pub,
        for_self=0, want_priv=0, sk=alice_sk, norm_proto="3241645161d8")
    add("brc29-public-local-ok", 2, "  3241645161D8 ", "pref suff", 2, cp_pub=alice_pub,
        for_self=1, want_priv=0, sk=bob_sk, norm_proto="3241645161d8")
    add("brc29-private-denied", 2, "  3241645161D8 ", "pref suff", 2, cp_pub=alice_pub,
        for_self=1, want_priv=1, sk=bob_sk, status=37)
    add("brc29-suffixed-private-ok", 2, "3241645161d8 extra", "1", 2, cp_pub=alice_pub,
        for_self=1, want_priv=1, sk=bob_sk, norm_proto="3241645161d8 extra")

    # --- Key ID rules: 1..800 UTF-8 bytes, unmodified, hyphens, NUL, UTF-8 errors (R016-R019) ---
    add("kid-empty-reject", 2, "payments", "", 0, status=29)
    add("kid-hyphenated-ok", 2, "payments", "a-b-c-1337", 0, norm_proto="payments")
    add("kid-untrimmed-space", 2, "payments", "  Key ", 0, norm_proto="payments")
    add("kid-lowercase-diff", 2, "payments", "key", 0, norm_proto="payments")
    add("kid-composed-e", 2, "  Payments ", "\u00e9", 0, sk=bob_sk, norm_proto="payments")
    add("kid-decomposed-e", 2, "payments", "e\u0301", 0, sk=bob_sk, norm_proto="payments")
    add("kid-embedded-nul", 2, "payments", "a\x00b", 0, sk=bob_sk, norm_proto="payments")
    add("kid-nul-prefix-control", 2, "payments", "a", 0, sk=bob_sk, norm_proto="payments")
    add("kid-799-ok", 2, "payments", "k" * 799, 0, norm_proto="payments")
    add("kid-800-ok", 2, "payments", "k" * 800, 0, norm_proto="payments")
    add("kid-801-reject", 2, "payments", "k" * 801, 0, status=29)
    add("kid-utf8-emoji-800-ok", 2, "payments", "\U0001f600" * 200, 0, norm_proto="payments")
    add("kid-utf8-emoji-801-reject", 2, "payments", ("\U0001f600" * 200) + "a", 0, status=29)
    # Raw invalid UTF-8 bytes in keyId (C/Bend byte boundary)
    add("kid-bad-utf8-overlong", 2, b"payments", b"\xc0\x80", 0, status=29, js_skip=True)
    add("kid-bad-utf8-surrogate", 2, b"payments", b"\xed\xa0\x80", 0, status=29, js_skip=True)
    add("proto-bad-utf8-overlong", 2, b"pay\xc0\x80ments", b"1", 0, status=29, js_skip=True)

    # --- Bad keys / off-curve explicit counterparty ---
    add("bad-zero-priv", 2, "payments", "1", 0, sk=bytes(32), status=24)
    add("bad-order-priv", 2, "payments", "1", 0, sk=oracle.word(oracle.SECP_N), status=24)
    add("bad-offcurve-cp", 2, "payments", "1", 2, cp_pub=b"\x02" + bytes(32), status=24)

    # Sanity-check distinguishing inequalities on independent oracle answers
    by_id = {r["id"]: r for r in rows}
    require(by_id["kid-composed-e"]["want"] != by_id["kid-decomposed-e"]["want"], "composed != decomposed")
    require(by_id["kid-embedded-nul"]["want"] != by_id["kid-nul-prefix-control"]["want"], "nul != prefix")
    require(by_id["kid-untrimmed-space"]["want"] != by_id["kid-lowercase-diff"]["want"], "keyId not normalized")
    require(by_id["brc29-public-remote-ok"]["want"] == by_id["brc29-public-local-ok"]["want"], "brc29 bilateral")
    require(by_id["ex3-explicit-priv"]["want"] == by_id["ex3-explicit-uncompressed"]["want"], "compressed == uncompressed")
    require(len(rows) == len(by_id), "unique case IDs")

    examples = dict(
        alicePriv=alice_sk.hex(),
        alicePub=alice_pub.hex(),
        bobPriv=bob_sk.hex(),
        bobPub=bob_pub.hex(),
        charliePriv=charlie_sk.hex(),
        ex1Pub=by_id["ex1-self-pub"]["want"],
        ex1Priv=by_id["ex1-self-priv"]["want"],
        ex2Pub=by_id["ex2-anyone-verify-pub"]["want"],
        ex2Message=ex2_msg,
        ex3Pub=by_id["ex3-explicit-verify-pub"]["want"],
        ex3Message=ex3_msg,
    )
    wallet_checks = dict(
        kelvinPub=by_id["norm-kelvin-self"]["want"],
        composedPub=by_id["kid-composed-e"]["want"],
        decomposedPub=by_id["kid-decomposed-e"]["want"],
        spendPub=derive_expected(alice_sk, 2, bob_pub, b"2-secure chat-k-1", 0, 0),
        brc29Pub=by_id["brc29-public-local-ok"]["want"],
    )
    return rows, examples, wallet_checks


def run_compiled_bend(work):
    # 1. Compiled BRC-43 derive fixtures (27/27)
    prep = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "pkgs/crypto/brc43_contract.bend"],
        cwd=ROOT, text=True,
    )
    art_brc43 = json.loads(prep)["artifact"]
    r = subprocess.run(
        ["node", "conformance/brc43_derive_driver.mjs", art_brc43, "conformance/fixtures/brc43-derive/fixtures.jsonl"],
        cwd=ROOT, text=True, capture_output=True,
    )
    require(r.returncode == 0 and r.stdout.splitlines()[-1] == "RESULT ok",
            "brc43_derive_driver failed:\n" + r.stdout[-1200:] + r.stderr[-600:])
    passed_brc43 = [l for l in r.stdout.splitlines() if l.startswith("PASS ")]
    require(len(passed_brc43) == 27, f"expected 27 brc43-derive cases, got {len(passed_brc43)}")
    print(f"BEND_BRC43_DERIVE_OK count={len(passed_brc43)}", flush=True)

    # 2. Compiled interface100 BRC-43 policy & BRC-2/BRC-3 worked-example fixtures
    prep100 = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "pkgs/wallet/interface100.bend"],
        cwd=ROOT, text=True,
    )
    art_100 = json.loads(prep100)["artifact"]
    all_lines = (ROOT / "conformance/fixtures/interface100/fixtures.jsonl").read_text(encoding="utf8").split("\n")
    selected = []
    wanted_prefixes = (
        "engine-policy-level0", "engine-policy-level1", "engine-policy-level2",
        "engine-policy-missing-default", "engine-policy-no-seek",
        "engine-policy-wrong-origin", "engine-policy-wrong-peer",
        "engine-policy-explicit-refusal", "engine-policy-partial-pact",
        "engine-policy-revoked-pact", "engine-policy-complete-pact",
        "engine-policy-unicode-", "engine-denied-before-crypto",
        "engine-brc2-", "engine-brc3-",
    )
    for line in all_lines:
        if not line.strip():
            continue
        fid = json.loads(line)["id"]
        if fid.startswith(wanted_prefixes):
            selected.append(line)
    require(len(selected) >= 35, f"too few interface100 BRC-43 fixtures: {len(selected)}")
    subset = work / "brc43_interface100.jsonl"
    subset.write_text("\n".join(selected) + "\n", encoding="utf8")
    r100 = subprocess.run(
        ["node", "conformance/interface100_driver.mjs", art_100, str(subset)],
        cwd=ROOT, text=True, capture_output=True,
    )
    require(r100.returncode == 0 and r100.stdout.splitlines()[-1] == "RESULT ok",
            "interface100_driver failed:\n" + r100.stdout[-1200:] + r100.stderr[-600:])
    passed_100 = [l for l in r100.stdout.splitlines() if l.startswith("PASS ")]
    require(len(passed_100) == len(selected), f"interface100 count mismatch {len(passed_100)} != {len(selected)}")
    print(f"BEND_INTERFACE100_POLICY_OK count={len(passed_100)}", flush=True)


def run_direct_bridge_strictness(build):
    # Bypass wallet.mjs and call compiled wallet_core.mjs op 32 directly to prove
    # Bend rejects bad meta flags and non-empty counterparty_pub on Self/Anyone.
    script = r"""
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const core = (await import(pathToFileURL(process.argv[1]).href)).default;
const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; --i) l = { $: 'Con', head: xs[i], tail: l }; return l; };
const uncons = (l) => { const a = []; while (l && l.$ === 'Con') { a.push(l.head); l = l.tail; } return a; };
function encodeReq(op, fields) {
  const out = [0x52, 0x53, 0x56, op, fields.length & 0xff, (fields.length >> 8) & 0xff];
  for (const f of fields) {
    out.push(f.length & 0xff, (f.length >> 8) & 0xff, ...f);
  }
  return out;
}
const sk = new Uint8Array(32); sk[31] = 2;
const proto = Array.from(Buffer.from('hello world'));
const kid = Array.from(Buffer.from('1'));
const fakePub = new Uint8Array(33); fakePub[0] = 2; fakePub[32] = 1;
const cases = [
  ['bridge-self-extra-pub', [0, 0, 0, 0], fakePub],
  ['bridge-anyone-extra-pub', [1, 1, 0, 0], fakePub],
  ['bridge-bad-forself-2', [0, 0, 2, 0], new Uint8Array(0)],
  ['bridge-bad-wantpriv-2', [0, 0, 0, 2], new Uint8Array(0)],
  ['bridge-bad-level-3', [3, 0, 0, 0], new Uint8Array(0)],
  ['bridge-bad-cpm-3', [0, 3, 0, 0], new Uint8Array(0)],
];
for (const [id, meta, cp] of cases) {
  const reply = uncons(core.wallet_eval(cons(encodeReq(32, [meta, Array.from(sk), proto, kid, Array.from(cp)]))));
  assert.deepEqual(reply, [1], `${id}: expected [1] bad-argument, got ${JSON.stringify(reply)}`);
  console.log('PASS', id);
}
console.log('BRIDGE_STRICT_OK count=' + cases.length);
"""
    r = subprocess.run(["node", "--input-type=module", "-e", script, str(build / "js/esm/wallet_core.mjs")],
                       cwd=ROOT, text=True, capture_output=True)
    require(r.returncode == 0 and "BRIDGE_STRICT_OK count=6" in r.stdout,
            "bridge strictness failed:\n" + r.stdout + r.stderr)
    print("BRIDGE_STRICT_OK count=6", flush=True)


def c_line(r):
    return " ".join(str(x) for x in (
        r["id"], r["level"], r["proto_hex"] or "-", r["kid_hex"] or "-",
        r["cp_mode"], r["cp_pub"] or "-", r["for_self"], r["want_priv"],
        r["sk"], r["want"] or "-", r["digest"] or "-", r["sign_flag"], r["status"],
    )) + "\n"


def replay(build, manifest, wallet_dir, work):
    pin_sha = hashlib.sha256(BRC43_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC43_PIN_SHA256, f"BRC-43 pin mismatch: {pin_sha}")
    print("PASS pin-0043", pin_sha, flush=True)

    rows, examples, wallet_checks = build_corpus()
    run_compiled_bend(work)
    run_direct_bridge_strictness(build)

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
        "PASS c-self-extra-pub", "PASS c-anyone-extra-pub", "PASS c-explicit-short-pub",
        "PASS c-bad-level-3", "PASS c-bad-forself-2", "PASS c-bad-wantpriv-2",
    ]
    data_file = work / "cases.json"
    signatures = {}
    for mutated in (False, True):
        batch = [dict(r) for r in rows]
        if mutated:
            target = next(r for r in batch if r["id"] == "norm-kelvin-self")
            target["proto_str"] = "keyringx"
            target["proto_hex"] = b"keyringx".hex()
        c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, batch)),
                                cwd=work, text=True, capture_output=True)
        if not mutated:
            require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
            got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
            require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
            signatures = dict(l.split()[1:] for l in c_proc.stdout.splitlines() if l.startswith("DER "))
            require(set(signatures) == {"ex2-anyone-priv", "ex3-explicit-priv"}, f"unexpected DER set {signatures}")
            print(f"C_BRC43_OK cases={len(got_c)} signatures={len(signatures)}", flush=True)
        else:
            require(c_proc.returncode == 1 and c_proc.stderr.startswith("FAIL norm-kelvin-self line="),
                    "C negative control failed: " + c_proc.stderr)
            print("PASS control-c-norm-kelvin-self", flush=True)

        data_file.write_text(json.dumps(dict(
            cases=batch, signatures=signatures, examples=examples, walletChecks=wallet_checks,
        )), encoding="utf8")
        js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        if not mutated:
            require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC43_OK"),
                    "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
            print(js_proc.stdout.splitlines()[-1], flush=True)
        else:
            require(js_proc.returncode == 1 and "norm-kelvin-self" in js_proc.stderr,
                    "JS negative control failed: " + js_proc.stderr[-600:])
            print("PASS control-js-norm-kelvin-self", flush=True)

    print(f"BRC43_OK cases={len(rows)} examples=3 lanes=Bend,C,JS wallet=local,companion controls=norm-kelvin-self,bridge-strict")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc43-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
