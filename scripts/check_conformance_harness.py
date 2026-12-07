#!/usr/bin/env python3
"""
Integrity self-checks for the conformance harness (bsv-plan-conformance-integrity).

Every check prints PASS/FAIL/SKIP. Exit code 0 iff no check failed.
This is bead evidence, not part of the batch gate: it exercises deliberately
failing paths (mutated fixtures, uncompilable sources, missing artifacts).

Covered obligations:
  * FAIL-then-PASS and repeated-PASS verdict transcripts are rejected;
  * a dependency-only edit invalidates the compiled-artifact cache key;
  * a same-count alternative fixture file is actually executed;
  * empty / duplicate / malformed fixture sets fail;
  * compile and run failure paths produce HarnessError / nonzero exits;
  * the freshness of the last recorded source fingerprint.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import conformance as C  # noqa: E402

FAILURES: list[str] = []


def run_check(name, fn):
    try:
        fn()
    except AssertionError as exc:
        FAILURES.append(f"{name}: {exc}")
        print(f"FAIL {name}: {exc}")
    except C.HarnessError as exc:
        FAILURES.append(f"{name}: unexpected HarnessError: {exc}")
        print(f"FAIL {name}: unexpected HarnessError: {exc}")
    except Exception as exc:  # noqa: BLE001 - harness evidence must be honest
        FAILURES.append(f"{name}: {type(exc).__name__}: {exc}")
        print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    else:
        print(f"PASS {name}")


def fix(ids):
    return [{"id": i, "capability": "sha256", "input_hex": "", "expected": {"kind": "hex", "value": "00"}}
            for i in ids]


def check_fail_then_pass():
    fixtures = fix(["sample"])
    out = "FAIL sample mismatch\nPASS sample\nRESULT fail\n"
    verdicts, errors, _ = C.parse_verdicts(out)
    assert verdicts.get("sample") == "FAIL", f"first verdict must stand, got {verdicts.get('sample')}"
    assert any("duplicate" in e for e in errors), "duplicate verdict must be an error"
    failures = C.evaluate_verdicts(fixtures, out, 1)
    assert failures, "FAIL-then-PASS transcript must not pass"


def check_repeated_pass():
    fixtures = fix(["sample"])
    out = "PASS sample\nPASS sample\nRESULT ok\n"
    verdicts, errors, _ = C.parse_verdicts(out)
    assert verdicts.get("sample") == "PASS"
    assert any("duplicate" in e for e in errors), "repeated PASS must be rejected"
    failures = C.evaluate_verdicts(fixtures, out, 0)
    assert failures, "repeated PASS verdict must not pass"


def check_missing_verdict():
    fixtures = fix(["a", "b"])
    out = "PASS a\nRESULT ok\n"
    failures = C.evaluate_verdicts(fixtures, out, 0)
    assert any("b: no verdict reported" in f for f in failures), failures


def check_unknown_verdict():
    fixtures = fix(["a"])
    out = "PASS a\nPASS stranger\nRESULT ok\n"
    failures = C.evaluate_verdicts(fixtures, out, 0)
    assert any("unknown fixtures" in f for f in failures), failures


def check_unparseable_line():
    fixtures = fix(["a"])
    out = "PASS a\nTOTALLY UNEXPECTED LINE\nRESULT ok\n"
    failures = C.evaluate_verdicts(fixtures, out, 0)
    assert any("unparseable" in f for f in failures), failures


def check_result_frame_consistency():
    fixtures = fix(["a"])
    # exit 0 but no RESULT ok
    failures = C.evaluate_verdicts(fixtures, "PASS a\n", 0)
    assert failures, "exit 0 without RESULT ok must fail"
    # RESULT ok but nonzero exit
    failures = C.evaluate_verdicts(fixtures, "PASS a\nRESULT ok\n", 1)
    assert failures, "nonzero exit must fail even with RESULT ok"
    # runner error line
    failures = C.evaluate_verdicts(fixtures, "error: fixture budget exhausted\n", 2)
    assert failures, "runner error line must fail"


def check_to_batch_rejects_delimiters():
    fixtures = fix(["a"])
    fixtures[0]["input_hex"] = "aa|bb"
    try:
        C.to_batch(fixtures)
        raise AssertionError("pipe in input_hex must be rejected")
    except C.HarnessError:
        pass
    fixtures = fix(["a"])
    fixtures[0]["expected"]["value"] = "dead\nbeef"
    try:
        C.to_batch(fixtures)
        raise AssertionError("newline in expected.value must be rejected")
    except C.HarnessError:
        pass


def check_load_fixtures_rejects_bad_sets():
    with tempfile.TemporaryDirectory(prefix="bsv-harness-") as tmp:
        base = Path(tmp)

        def write(name, text):
            p = base / name
            p.write_text(text, encoding="utf-8", newline="\n")
            return p

        empty = write("empty.jsonl", "")
        try:
            C.load_fixtures(empty)
            raise AssertionError("empty fixture set must be rejected")
        except C.HarnessError:
            pass
        dupes = write("dupes.jsonl",
                      '{"id":"a","capability":"sha256","input_hex":"","expected":{"kind":"hex","value":"00"}}\n'
                      '{"id":"a","capability":"sha256","input_hex":"","expected":{"kind":"hex","value":"00"}}\n')
        try:
            C.load_fixtures(dupes)
            raise AssertionError("duplicate ids must be rejected")
        except C.HarnessError:
            pass
        bad_json = write("bad.jsonl", "{not json}\n")
        try:
            C.load_fixtures(bad_json)
            raise AssertionError("invalid JSON must be rejected")
        except C.HarnessError:
            pass
        bad_id = write("badid.jsonl",
                       '{"id":"has space","capability":"sha256","input_hex":"","expected":{"kind":"hex","value":"00"}}\n')
        try:
            C.load_fixtures(bad_id)
            raise AssertionError("unsafe fixture id must be rejected")
        except C.HarnessError:
            pass
        missing = write("missing.jsonl", '{"id":"a","capability":"sha256"}\n')
        try:
            C.load_fixtures(missing)
            raise AssertionError("missing fields must be rejected")
        except C.HarnessError:
            pass


def check_dependency_edit_invalidates_cache():
    with tempfile.TemporaryDirectory(prefix="bsv-harness-") as tmp:
        base = Path(tmp)
        root = base / "root.bend"
        dep = base / "dep.bend"
        root.write_text("import dep.bend as D\n\ndef main() -> U32:\n  0\n", encoding="utf-8", newline="\n")
        dep.write_text("def helper() -> U32:\n  1\n", encoding="utf-8", newline="\n")
        fp1 = C.source_fingerprint(root)
        key1 = C.build_cache_key(fp1, "bend 2.0.40", "native")
        dep.write_text("def helper() -> U32:\n  2\n", encoding="utf-8", newline="\n")  # dependency-only edit
        fp2 = C.source_fingerprint(root)
        key2 = C.build_cache_key(fp2, "bend 2.0.40", "native")
        assert fp1 != fp2, "dependency-only edit must change the source fingerprint"
        assert key1 != key2, "dependency-only edit must invalidate the cache key"


def check_missing_import_is_hard_failure():
    with tempfile.TemporaryDirectory(prefix="bsv-harness-") as tmp:
        base = Path(tmp)
        root = base / "root.bend"
        root.write_text("import does-not-exist-anywhere.bend as X\n\ndef main() -> U32:\n  0\n",
                        encoding="utf-8", newline="\n")
        try:
            C.source_fingerprint(root)
            raise AssertionError("unresolvable import must be a hard failure, not a skipped file")
        except C.HarnessError:
            pass


def check_compile_failure_is_nonzero():
    with tempfile.TemporaryDirectory(prefix="bsv-harness-") as tmp:
        broken = Path(tmp) / "broken.bend"
        broken.write_text("def ][\n", encoding="utf-8", newline="\n")
        try:
            C.prepare_backend("native", broken)
            raise AssertionError("uncompilable source must raise HarnessError (nonzero outcome)")
        except C.HarnessError:
            pass


def check_run_failure_is_nonzero():
    batch = C.BATCH
    batch.parent.mkdir(exist_ok=True)
    batch.write_text(C.to_batch(C.load_fixtures(C.FIXTURES)), encoding="utf-8", newline="\n")
    plan = {"backend": "esm", "artifact": C.SCRATCH / "definitely-missing-artifact.mjs",
            "root": str(C.RUN_BEND)}
    rc, _, _, _ = C.run_batch(batch, plan)
    assert rc != 0, "missing/failing ESM artifact must return nonzero"


def check_samecount_alternative_is_executed():
    alt = C.SCRATCH / "harness_alt_samecount.jsonl"
    lines = C.FIXTURES.read_text(encoding="utf-8").splitlines()
    out_lines = []
    for line in lines:
        obj = json.loads(line)
        if obj["id"] == "sha256-abc":
            obj["expected"]["value"] = "deadbeef" + obj["expected"]["value"][8:]
        out_lines.append(json.dumps(obj, separators=(",", ":")))
    alt.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")
    proc = subprocess.run([sys.executable, str(REPO / "scripts" / "conformance.py"),
                           "--fixtures", str(alt)],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode != 0, "same-count alternative with a wrong digest must exit nonzero"
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise AssertionError(f"runner did not emit a JSON report; stdout={proc.stdout!r} stderr={proc.stderr!r}")
    default_ids = [json.loads(l)["id"] for l in lines]
    assert report.get("fixture_ids") == default_ids, (
        f"the alternative file was not actually executed; report fixture_ids={report.get('fixture_ids')!r}")
    assert any("sha256-abc" in f for f in report.get("failures", [])), (
        f"sha256-abc must be reported as failed; failures={report.get('failures')!r}")
    # Leave a fresh, valid default report behind.
    proc = subprocess.run([sys.executable, str(REPO / "scripts" / "conformance.py")],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, f"default fixture set must pass again; rc={proc.returncode} out={proc.stdout!r}"


def check_reported_fingerprint_is_fresh():
    if not C.REPORT.exists():
        print("SKIP reported-fingerprint-freshness (no report yet)")
        return
    report = json.loads(C.REPORT.read_text(encoding="utf-8"))
    fp = C.source_fingerprint(C.RUN_BEND)
    assert report.get("source_sha256") == fp, (
        f"report fingerprint {report.get('source_sha256')} != current closure {fp}; the report is stale")
    assert report.get("backend") in ("native", "interpreter", "esm"), report.get("backend")
    assert report.get("fixture_ids"), "report must record fixture ids"
    assert report.get("toolchain"), "report must record toolchain identity"


def main() -> int:
    os.chdir(REPO)
    C.SCRATCH.mkdir(exist_ok=True)
    checks = [
        ("fail-then-pass-rejected", check_fail_then_pass),
        ("repeated-pass-rejected", check_repeated_pass),
        ("missing-verdict-fails", check_missing_verdict),
        ("unknown-verdict-fails", check_unknown_verdict),
        ("unparseable-line-fails", check_unparseable_line),
        ("result-frame-consistency", check_result_frame_consistency),
        ("batch-framing-delimiters-rejected", check_to_batch_rejects_delimiters),
        ("bad-fixture-sets-rejected", check_load_fixtures_rejects_bad_sets),
        ("dependency-edit-invalidates-cache", check_dependency_edit_invalidates_cache),
        ("missing-import-hard-failure", check_missing_import_is_hard_failure),
        ("compile-failure-nonzero", check_compile_failure_is_nonzero),
        ("run-failure-nonzero", check_run_failure_is_nonzero),
        ("samecount-alternative-executed", check_samecount_alternative_is_executed),
        ("reported-fingerprint-freshness", check_reported_fingerprint_is_fresh),
    ]
    for name, fn in checks:
        run_check(name, fn)
    print()
    if FAILURES:
        print(f"{len(FAILURES)} check(s) failed")
        return 1
    print("all harness integrity checks pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
