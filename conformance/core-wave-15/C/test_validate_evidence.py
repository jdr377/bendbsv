#!/usr/bin/env python3
"""Tests for validate_evidence.py (Sweep 15 lane C).

Each case runs the validator as a subprocess against either a disposable copy
of the Sweep 14 evidence directory or a small synthetic repository, and
requires the exact intended verdict. Every case appends a JSONL receipt
(conformance/core-wave-15/CONTRACT.md schema) to --receipts-out.

    python -B conformance/core-wave-15/C/test_validate_evidence.py \
        --manifest <build manifest.json>
    python -B conformance/core-wave-15/C/test_validate_evidence.py \
        --manifest <build manifest.json> --receipts-out <fresh-run-dir>/receipts.jsonl

The manifest is an explicit input: this driver has no .scratch default.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W14 = ROOT / "conformance/core-wave-14"
MANIFEST = None  # explicit --manifest input; never a hardcoded .scratch path
SOURCE_HASHES = HERE / "source-hashes-w14.json"
VALIDATOR = HERE / "validate_evidence.py"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_validator(args):
    r = subprocess.run([sys.executable, "-B", str(VALIDATOR), *map(str, args)],
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.returncode, r.stdout


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True,
                          text=True, stdout=subprocess.PIPE).stdout.strip()


def w14_copy(tmp):
    dest = Path(tmp) / "w14"
    shutil.copytree(W14, dest)
    return dest


def load(path):
    return json.loads(Path(path).read_text(encoding="utf8"))


def dump(path, data):
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf8")


def synthetic(tmp):
    """A small self-consistent environment: repo, delta, corpus, receipts."""
    base = Path(tmp) / "syn"
    root = base / "root"
    delta_dir = base / "delta"
    delta_dir.mkdir(parents=True)
    (root / "ReferenceRepos/BRCs/wallet").mkdir(parents=True)
    (root / "planning/brc-formalization").mkdir(parents=True)
    (root / "pkgs/protocols").mkdir(parents=True)
    pin_text = "BRC-155 synthetic pin text\n"
    (root / "ReferenceRepos/BRCs/wallet/0155.md").write_text(pin_text, encoding="utf8")
    pin_sha = sha256(root / "ReferenceRepos/BRCs/wallet/0155.md")
    (root / "planning/brc-coverage.json").write_text(
        json.dumps([{"path": "ReferenceRepos/BRCs/wallet/0155.md", "sha256": pin_sha}]),
        encoding="utf8")
    (root / "planning/brc-formalization/REQUIREMENTS.jsonl").write_text(
        "\n".join(json.dumps({"requirement_id": f"BRC-0155-R00{i}"}) for i in (9, 10, 12)) + "\n",
        encoding="utf8")
    src = root / "pkgs/protocols/receive_discovery.bend"
    src.write_text("def synthetic() -> U32:\n  1\n", encoding="utf8")
    git("init", "-q", cwd=root)
    git("add", "-A", cwd=root)
    git("-c", "user.email=a@b", "-c", "user.name=t", "commit", "-qm", "init", cwd=root)
    core = git("rev-parse", "HEAD", cwd=root)
    build = "b" * 40
    wallet = "0c2ba702319e7bc243fb93a7f182d04ce8af745b"
    (delta_dir / "manifest.json").write_text(json.dumps({"revision": build}), encoding="utf8")
    (base / "source-hashes.json").write_text(
        json.dumps({"pkgs/protocols/receive_discovery.bend": sha256(src)}), encoding="utf8")
    corpus = {
        "pin": {"path": "ReferenceRepos/BRCs/wallet/0155.md", "sha256": pin_sha},
        "cases": [{"id": "x14-prune-a", "requirement_id": "BRC-0155-R009",
                   "expected": {"next_index": 1}}],
    }
    delta = {
        "pin": {"path": "ReferenceRepos/BRCs/wallet/0155.md", "sha256": pin_sha},
        "tested_source_revision": {"core": core, "wallet": wallet, "build": build},
        "input_hashes": {},
        "cohort_counts": {
            "reviewed": 1, "eligible": 1,
            "per_surface": {"bend": {"passing": 1, "tested": 1},
                            "js": {"passing": 0, "tested": 0},
                            "c": {"passing": 0, "tested": 0},
                            "wallet": {"passing": 0, "tested": 0}},
        },
        "entries": [{
            "requirement_id": "BRC-0155-R009",
            "corpus_cases": ["x14-prune-a"],
            "test_ids": ["x14-bend-x14-prune-a"],
            "outcome": "pass: synthetic",
            "host_assumptions": [],
            "missing_surfaces": [],
        }],
    }
    receipts = [{
        "lane": "bend", "case": "x14-prune-a", "requirement": "BRC-0155-R009",
        "surface": "bend", "expected": {"next_index": 1}, "actual": {"next_index": 1},
        "exit": 0,
        "tested_revision": {"core": core, "wallet": wallet, "build": build},
        "input_hashes": {},
    }]
    dump(delta_dir / "export-delta.json", delta)
    dump(delta_dir / "export-corpus.json", corpus)
    (delta_dir / "receipts.jsonl").write_text(
        "\n".join(json.dumps(r) for r in receipts) + "\n", encoding="utf8")
    return {
        "root": root, "delta": delta_dir / "export-delta.json",
        "corpus": delta_dir / "export-corpus.json",
        "manifest": delta_dir / "manifest.json",
        "source_hashes": base / "source-hashes.json",
        "receipts": delta_dir / "receipts.jsonl", "core": core,
    }


def synthetic_args(env, receipts=True):
    args = ["--delta", env["delta"], "--corpus", env["corpus"],
            "--manifest", env["manifest"], "--source-hashes", env["source_hashes"],
            "--root", env["root"], "--wallet", Path(env["root"]).parent / "no-wallet",
            "--inventory", Path(env["root"]) / "planning/brc-formalization/REQUIREMENTS.jsonl"]
    if receipts:
        args += ["--receipts", env["receipts"]]
    return args


def w14_args(delta, corpus):
    return ["--delta", delta, "--corpus", corpus, "--manifest", MANIFEST,
            "--source-hashes", SOURCE_HASHES]


CASES = []


def case(case_id, requirement, expected, make, must=()):
    CASES.append({"id": case_id, "requirement": requirement,
                  "expected": expected, "make": make, "must": list(must)})


def expect_reject(label):
    return ("reject", label)


# ---- W14-based cases -------------------------------------------------------
def w14_mutated(tmp, mutate):
    d = w14_copy(tmp)
    delta = load(d / "export-delta.json")
    mutate(delta, d)
    dump(d / "export-delta.json", delta)
    return w14_args(d / "export-delta.json", d / "export-corpus.json")


def m_build_zeroes(delta, d):
    delta["tested_source_revision"]["build"] = "0" * 40


def m_invented_case(delta, d):
    delta["entries"][0]["test_ids"].append("invented-missing-case")


def m_core_first_root(delta, d):
    root_commit = git("rev-list", "--max-parents=0", "HEAD", cwd=ROOT).splitlines()[0]
    delta["tested_source_revision"]["core"] = root_commit


def m_stale_patch(delta, d):
    key = next(k for k in delta["input_hashes"] if k.endswith(".patch"))
    delta["input_hashes"][key] = "0" * 64


def m_inflated_counts(delta, d):
    delta["cohort_counts"]["per_surface"]["bend"]["passing"] += 1


case("w15-c-build-zeroes", "BRC-0155-R009", expect_reject("build-revision-correspondence"),
     lambda tmp: w14_mutated(tmp, m_build_zeroes))
case("w15-c-invented-case", "BRC-0155-R009", expect_reject("test-id-unsupported-invented-missing-case"),
     lambda tmp: w14_mutated(tmp, m_invented_case))
case("w15-c-core-first-root", "BRC-0155-R009", expect_reject("source-hash-"),
     lambda tmp: w14_mutated(tmp, m_core_first_root))
case("w15-c-stale-patch", "BRC-0155-R009", expect_reject("input-hash-patches/"),
     lambda tmp: w14_mutated(tmp, m_stale_patch))
case("w15-c-inflated-counts", "BRC-0155-R009", expect_reject("counts-surface-bend"),
     lambda tmp: w14_mutated(tmp, m_inflated_counts))


# ---- synthetic-receipt cases ----------------------------------------------
def syn_ok(tmp):
    return synthetic_args(synthetic(tmp))


def syn_mutated(tmp, mutate):
    env = synthetic(tmp)
    mutate(env)
    return synthetic_args(env)


def s_dirty(env):
    path = Path(env["root"]) / "pkgs/protocols/receive_discovery.bend"
    path.write_text(path.read_text(encoding="utf8") + "\n# uncommitted\n", encoding="utf8")


def s_missing_case(env):
    corpus = load(env["corpus"])
    corpus["cases"] = []
    dump(env["corpus"], corpus)


def s_wrong_requirement(env):
    corpus = load(env["corpus"])
    corpus["cases"][0]["requirement_id"] = "BRC-0155-R010"
    dump(env["corpus"], corpus)


def s_cross_lane(env):
    receipts = [json.loads(l) for l in Path(env["receipts"]).read_text().splitlines() if l.strip()]
    receipts[0]["lane"] = receipts[0]["surface"] = "js"
    Path(env["receipts"]).write_text("\n".join(json.dumps(r) for r in receipts) + "\n")


def s_duplicate(env):
    receipt = json.loads(Path(env["receipts"]).read_text().splitlines()[0])
    dup = dict(receipt, exit=1)
    Path(env["receipts"]).write_text(json.dumps(receipt) + "\n" + json.dumps(dup) + "\n")


def s_mismatch(env):
    receipts = [json.loads(l) for l in Path(env["receipts"]).read_text().splitlines() if l.strip()]
    receipts[0]["actual"] = {"next_index": 2}
    Path(env["receipts"]).write_text("\n".join(json.dumps(r) for r in receipts) + "\n")


def s_failed(env):
    receipts = [json.loads(l) for l in Path(env["receipts"]).read_text().splitlines() if l.strip()]
    receipts[0]["exit"] = 1
    Path(env["receipts"]).write_text("\n".join(json.dumps(r) for r in receipts) + "\n")


case("w15-c-receipts-ok", "BRC-0155-R009", ("ok", "EVIDENCE_OK entries=1 receipts=1"), syn_ok)
case("w15-c-dirty-source", "BRC-0155-R009", expect_reject("dirty-source-pkgs/protocols/receive_discovery.bend"),
     lambda tmp: syn_mutated(tmp, s_dirty))
case("w15-c-missing-case", "BRC-0155-R009", expect_reject("corpus-case-missing-BRC-0155-R009"),
     lambda tmp: syn_mutated(tmp, s_missing_case))
case("w15-c-wrong-requirement", "BRC-0155-R009", expect_reject("corpus-requirement-BRC-0155-R009-x14-prune-a"),
     lambda tmp: syn_mutated(tmp, s_wrong_requirement))
case("w15-c-cross-lane-swap", "BRC-0155-R009", expect_reject("cross-lane-swap-x14-bend-x14-prune-a"),
     lambda tmp: syn_mutated(tmp, s_cross_lane))
case("w15-c-duplicate-receipt", "BRC-0155-R009", expect_reject("receipt-duplicate-bend-x14-prune-a"),
     lambda tmp: syn_mutated(tmp, s_duplicate))
case("w15-c-expected-actual-mismatch", "BRC-0155-R009", expect_reject("receipt-actual-x14-bend-x14-prune-a"),
     lambda tmp: syn_mutated(tmp, s_mismatch))
case("w15-c-failed-subprocess", "BRC-0155-R009", expect_reject("receipt-exit-x14-bend-x14-prune-a"),
     lambda tmp: syn_mutated(tmp, s_failed))


def w14_migration(tmp):
    return w14_args(W14 / "export-delta.json", W14 / "export-corpus.json")


def w14_original_baseline(tmp):
    return "baseline"


case("w15-c-baseline-ok", "LOCAL-EVIDENCE-INTEGRITY", ("ok", "DELTA_OK"), w14_original_baseline)
case("w15-c-w14-migration", "BRC-0155-R009", ("ok", "UNKNOWN receipts"), w14_migration,
     must=["suite-level-only BRC-0155-R009",
           "EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN"])


def main():
    global MANIFEST
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", type=Path, required=True,
                    help="verified build manifest.json for the W14-based cases")
    ap.add_argument("--receipts-out", type=Path)
    args = ap.parse_args()
    MANIFEST = args.manifest.resolve()
    tested = {"core": git("rev-parse", "HEAD", cwd=ROOT),
              "wallet": git("rev-parse", "HEAD", cwd=ROOT.parent / "bendbsv-wallet"),
              "build": "1824326cef3686a911e21376dddf5515ebee06b8"}
    receipts = []
    failures = 0
    for c in CASES:
        with tempfile.TemporaryDirectory(prefix="w15c-") as tmp:
            cmd_args = c["make"](tmp)
            if cmd_args == "baseline":
                cmd = [sys.executable, "-B", str(W14 / "validate_delta.py")]
                r = subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
                code, out = r.returncode, r.stdout
                inputs = {str(W14 / "export-delta.json"): sha256(W14 / "export-delta.json"),
                          str(W14 / "export-corpus.json"): sha256(W14 / "export-corpus.json")}
                cmd_text = "python -B conformance/core-wave-14/validate_delta.py"
            else:
                code, out = run_validator(cmd_args)
                delta = Path(cmd_args[cmd_args.index("--delta") + 1])
                corpus = Path(cmd_args[cmd_args.index("--corpus") + 1])
                inputs = {str(delta): sha256(delta), str(corpus): sha256(corpus)}
                cmd_text = "python -B " + " ".join(map(str, cmd_args))
            kind, label = c["expected"]
            if kind == "ok":
                ok = code == 0 and label in out and "FAIL" not in out
                ok = ok and all(m in out for m in c["must"])
            else:
                ok = code == 1 and f"FAIL {label}" in out
            verdict = "ok" if ok else "mismatch"
            print(f"{'PASS' if ok else 'FAIL'} {c['id']} {verdict}", flush=True)
            if not ok:
                failures += 1
                print(out, flush=True)
            receipts.append({
                "lane": "C", "case": c["id"], "requirement": c["requirement"],
                "surface": "validator",
                "expected": f"{kind}:{label}", "actual": verdict,
                "exit": code, "command": cmd_text,
                "tested_revision": tested, "input_hashes": inputs,
            })
    if args.receipts_out:
        args.receipts_out.write_text(
            "\n".join(json.dumps(r) for r in receipts) + "\n", encoding="utf8")
        print(f"RECEIPTS {args.receipts_out} {len(receipts)}", flush=True)
    if failures:
        print(f"VALIDATOR_TESTS_FAIL {failures}")
        return 1
    print(f"VALIDATOR_TESTS_OK {len(CASES)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
