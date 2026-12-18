#!/usr/bin/env python3
"""Two independent callers, an affine oracle, and an actual offline wallet signer."""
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
import check_brc42_vectors as oracle
from check_wallet_snapshot import copy_package, git, require


# Synthetic public test keys only. Frozen with Node/OpenSSL secp256k1 using
# ((a*b) mod n)G and HMAC-SHA256. Recheck via independent affine arithmetic
# on peer points, including the sender's B + tG path. Never regenerate at test time.
def bilateral(add):
    rows = [json.loads(s) for s in (HERE / "bilateral.jsonl").read_text().splitlines()]
    lengths = {"dense": 55, "negated": 55, "reversed": 55, "max-recipient": 56,
               "max-sender": 63, "padded-x": 64, "padded-child": 65, "limb-carry": 129}
    require(len(rows) == len(lengths) and {r["id"] for r in rows} == lengths.keys(), "golden IDs")
    values = {}
    for row in rows:
        name = row["id"]
        a, b = (int(row[k], 16) for k in ("sender", "recipient"))
        text = row["invoice"]
        raw = text.encode("utf8")
        require(0 < a < oracle.SECP_N and 0 < b < oracle.SECP_N and len(raw) == lengths[name], name)
        A, B = oracle.pt_mul(a), oracle.pt_mul(b)
        shared = oracle.pt_mul(a, B)
        require(shared == oracle.pt_mul(b, A) and oracle.sec_encode(shared).hex() == row["shared"],
                name + " shared")
        point = bytes.fromhex(row["point"])
        child = bytes.fromhex(row["child"])
        sender, recipient = oracle.word(a), oracle.word(b)
        pub_a, pub_b = oracle.sec_encode(A), oracle.sec_encode(B)
        require(oracle.brc42_derive_priv(recipient, pub_a, text) == child, name + " private")
        require(oracle.brc42_derive_pub(sender, pub_b, text, False) == point, name + " public")
        require(oracle.priv_to_pub(child) == point, name + " projection")
        values[name] = (a, b, text)
        add(name + "-sender", 1, sender.hex(), pub_b.hex(), raw.hex(), row["point"])
        add(name + "-recipient", 2, recipient.hex(), pub_a.hex(), raw.hex(), row["point"])
        add(name + "-private", 0, recipient.hex(), pub_a.hex(), raw.hex(), row["child"])

    # Protect distinguishing properties if a future edit replaces a vector.
    a, b, text = values["dense"]
    require(values["negated"] == (oracle.SECP_N - a, b, text), "opposite SEC parity")
    require(values["reversed"] == (b, a, text), "swapped roles")
    require(values["max-recipient"][1] == values["max-sender"][0] == oracle.SECP_N - 1, "max key")
    require(values["limb-carry"][1] == (1 << 192) - 1, "carry across six words")
    require(next(r for r in rows if r["id"] == "padded-x")["shared"][2:4] == "00", "padded x")
    require(next(r for r in rows if r["id"] == "padded-child")["child"][:2] == "00", "padded child")


def corpus():
    rows = []
    def add(name, mode, sk, peer, invoice, want="", status=0):
        rows.append(dict(id=name, mode=mode, sk=sk, peer=peer, invoice=invoice,
                         want=want, status=status, master=oracle.priv_to_pub(bytes.fromhex(sk)).hex()
                         if not status and mode == 2 else None))

    for name, cap, args, expected in oracle.published():
        private = cap.endswith("private")
        add(name, 0 if private else 1, *args, expected["value"])
        if private:
            add(name + "-recipient", 2, *args, oracle.priv_to_pub(bytes.fromhex(expected["value"])).hex())

    bilateral(add)

    # The pinned sets each have just one secret. Use known matching pairs here.
    keys = set()
    for name, a, b, invoice in (
        ("empty", 2, 3, ""), ("nul", 2, 3, "\0"), ("composed", 2, 3, "\xe9"),
        ("decomposed", 2, 3, "e\u0301"), ("astral", 2, 3, "\U0001f600"),
        ("leading-zero", 2, 3, "case-179"), ("byte-change", 2, 3, "case-178"),
        ("rotate-sender", 4, 3, "case-179"), ("rotate-recipient", 2, 4, "case-179"),
        ("public", 1, 3, "case-179"), ("self", 3, 3, "2-wallet funding-1"),
        ("uncompressed", 5, 6, "plain"), ("payment", 2, 3, "2-wallet test-1"),
    ):
        x, y = oracle.word(a), oracle.word(b)
        A, B = oracle.priv_to_pub(x), oracle.priv_to_pub(y)
        child = oracle.brc42_derive_priv(y, A, invoice)
        want = oracle.brc42_derive_pub(x, B, invoice, False)
        require(oracle.priv_to_pub(child) == want and want not in keys, name)
        keys.add(want)
        if name == "uncompressed":
            def full(s):
                u, v = oracle.pt_mul(s)
                return b"\x04" + oracle.word(u) + oracle.word(v)
            A, B = full(a), full(b)
        inv = invoice.encode().hex()
        add(name + "-sender", 1, x.hex(), B.hex(), inv, want.hex())
        add(name + "-recipient", 2, y.hex(), A.hex(), inv, want.hex())
        add(name + "-private", 0, y.hex(), A.hex(), inv, child.hex())
        if name == "self":
            funding = want.hex()
        if name == "payment":
            payment = dict(a=x.hex(), b=y.hex(), child=child.hex(), expected=want.hex())

    payment["funding"] = funding
    # Use the named payment pair even if the row order changes.
    x, y = bytes.fromhex(payment["a"]), bytes.fromhex(payment["b"])
    A, B = oracle.priv_to_pub(x), oracle.priv_to_pub(y)
    # Public-counterparty receive path. The tweak is computable from Bob's
    # public identity and invoice alone. Keep all private material inside tests.
    # Precisely the public byte budget. The invoice is generated in each
    # caller to keep the shared corpus independent of request framing.
    payment["limit"] = oracle.brc42_derive_pub(y, A, "x" * 64512, False).hex()
    payment["receive"] = []
    for i in (0, 1):
        label = f"2-3241645161d8-recv {i}"
        pub = oracle.brc42_derive_pub(oracle.word(1), B, label, False)
        tweak = int.from_bytes(hmac.digest(B, label.encode(), "sha256"), "big")
        child = oracle.brc42_derive_priv(y, oracle.priv_to_pub(oracle.word(1)), label)
        require((int.from_bytes(child, "big") - tweak) % oracle.SECP_N == int.from_bytes(y, "big"), "public tweak")
        require(oracle.priv_to_pub(child) == pub and pub != B, "indexed child")
        payment["receive"].append(pub.hex())
    for mode in range(3):
        for name, inv in (("overlong", "c080"), ("truncated", "e282"),
                          ("surrogate", "eda080"), ("overflow", "f4908080"), ("continuation", "80")):
            add(f"{name}-{mode}", mode, x.hex(), B.hex(), inv, status=1)
        for name, sk, pk in (("zero", 0, B.hex()), ("order", oracle.SECP_N, B.hex()),
                             ("offcurve", 2, "02" + "00" * 32), ("hybrid", 2, "06" + "01" * 64)):
            add(f"{name}-{mode}", mode, oracle.word(sk).hex(), pk, "41", status=24)
    require(len(rows) == len({r["id"] for r in rows}) == 105, "case set")
    return rows, payment


def line(r):
    digest = hashlib.sha256(r["id"].encode()).hexdigest()
    return " ".join(str(x) for x in (r["id"], r["mode"], r["sk"], r["peer"], r["invoice"] or "-",
                                     r["want"] or "-", digest, r["status"])) + "\n"


def compiled(rows, work):
    # The fixture runner has separate sender and private-scalar lanes. Mode 2
    # exercises the recipient projection in the two compiled consumer bridges.
    records = []
    for r in rows:
        if r["mode"] == 2:
            continue
        error = ("BadInvoice" if r["status"] == 1 else
                 "PrivateKeyInvalid" if r["id"].startswith(("zero-", "order-")) else "PublicKeyInvalid")
        records.append(dict(id="bkds-" + r["id"],
                            capability="brc42-child-" + ("private", "public")[r["mode"]],
                            args=[r["sk"], r["peer"], r["invoice"]],
                            expected=dict(kind="error", value=error) if r["status"] else
                            dict(kind="hex", value=r["want"]),
                            source=dict(name="BRC-42", revision="0042.md L21-65,81-151",
                                        oracle="published, fixed OpenSSL or independent Python affine arithmetic")))
    fixtures = work / "cases.jsonl"
    report = work / "bend.json"
    fixtures.write_text("".join(json.dumps(r) + "\n" for r in records))
    proc = subprocess.run([sys.executable, "-B", "scripts/conformance.py",
                           "--runner", "conformance/crypto_runner.bend", "--backend", "native",
                           "--fixtures", fixtures, "--report", report], cwd=ROOT, capture_output=True, text=True)
    require(proc.returncode == 0, proc.stderr[-500:] + proc.stdout[-1200:])
    result = json.loads(report.read_bytes())
    require(result["fixture_ids"] == [r["id"] for r in records] and
            result["pass"] == len(records) and result["fail_count"] == 0, "compiled Bend")
    print("BEND_BKDS_OK", len(records), flush=True)


def replay(build, manifest, wallet, work):
    oracle.main()
    rows, payment = corpus()
    compiled(rows, work)
    revision = git(wallet, "rev-parse", "HEAD")
    print("Unmodified wallet source", revision, flush=True)
    archive = work / "wallet.tar"
    subprocess.run(["git", "archive", "--format=tar", "-o", archive, revision, "src", "test", "native-c", "extension",
                    "package.json", "index.mjs", "browser.mjs"], cwd=wallet, check=True)
    with tarfile.open(archive) as tf:
        require(all(m.isfile() or m.isdir() for m in tf), "unexpected archive links")
        tf.extractall(work, filter="data")
    copy_package(build, manifest, work / "node_modules/@bendbsv/core")
    native = build / "c"
    exe = work / "caller"
    workers = [native / "libexec" / name for name in ("bendbsv-worker", "bendbsv-wallet-worker")]
    lib = native / "lib/libbendbsv.a"
    for file in [lib, *workers, native / "include/bendbsv.h"]:
        require(hashlib.sha256(file.read_bytes()).hexdigest() ==
                manifest["artifacts"][str(file.relative_to(build))], str(file))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", native / "include",
                    HERE / "caller.c", lib, "-pthread", "-o", exe], check=True)
    shutil.copyfile(HERE / "client.mjs", work / "client.mjs")
    data = work / "cases.json"
    ids = ["PASS " + row["id"] for row in rows]
    for changed in (False, True):
        cases = [dict(r) for r in rows]
        if changed:
            target = next(r for r in cases if r["id"] == "payment-sender")
            target["invoice"] = "2-wallet test-2".encode().hex()
        c = subprocess.run([exe, *workers, payment["limit"]], input="".join(map(line, cases)), cwd=work,
                           text=True, capture_output=True)
        if not changed:
            require(c.returncode == 0 and [s for s in c.stdout.splitlines() if s.startswith("PASS ")] == ids,
                    "native " + c.stderr)
            signatures = dict(s.split()[1:] for s in c.stdout.splitlines() if s.startswith("DER "))
            require(set(signatures) == {r["id"] for r in rows if r["mode"] == 2 and not r["status"]},
                    "signature coverage")
        else:
            require(c.returncode == 1 and c.stderr.startswith("FAIL payment-sender line="), "C control")
        data.write_text(json.dumps(dict(cases=cases, signatures=signatures, payment=payment)))
        js = subprocess.run(["node", "client.mjs", data], cwd=work, text=True, capture_output=True)
        if changed:
            require(js.returncode == 1 and "AssertionError [ERR_ASSERTION]: payment-sender" in js.stderr,
                    "JS control " + js.stderr[-700:])
        else:
            require(js.returncode == 0 and js.stdout.splitlines()[:-1] == ids and
                    js.stdout.splitlines()[-1].startswith("WALLET_BKDS_OK"), "JS " + js.stderr[-1200:])
            print(js.stdout.splitlines()[-1], flush=True)
    subprocess.run(["make", "CC=clang", f"BENDBSV_PREFIX={native}", "test_signer"],
                   cwd=work / "native-c", check=True)
    result = subprocess.check_output([work / "native-c/test_signer", *workers], cwd=work, text=True)
    require(result.strip() == "BRC42_NATIVE_SIGNER_OK", "native wallet signer")
    print(result.strip())
    subprocess.run(["node", "test/test_wave6_approval.mjs"], cwd=work, check=True)
    output = subprocess.check_output(["node", "test/test_brc100_outputs.mjs"], cwd=work, text=True)
    require(output.splitlines()[-1].startswith("BRC100_OUTPUTS_OK "), "application refusals")
    print("WALLET_APPLICATION_OK")
    print(f"BRC42_OK cases={len(ids)} lanes=C,JS signatures={len(signatures)} controls=payment-sender")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc42-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
