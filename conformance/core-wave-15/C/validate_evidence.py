#!/usr/bin/env python3
"""Reusable executable-evidence validator (Sweep 15, lane C).

Validates a machine-readable evidence delta against independently recorded
facts instead of trusting the delta's own claims:

  * the pinned BRC text (file hash and planning/brc-coverage.json pin),
  * the independently recorded build manifest (build revision correspondence),
  * applicable tracked source hashes at the claimed tested-source revision
    (an existing commit alone proves no correspondence),
  * actual run receipts (JSONL per conformance/core-wave-15/CONTRACT.md).

It distinguishes three revisions: the build revision (what produced the
artifacts), the tested-source revision (what the code claim is about) and the
report revision (later commits that add only evidence are permitted).

Usage:
  python -B validate_evidence.py --delta D.json --corpus C.json \
      --manifest manifest.json --source-hashes hashes.json \
      [--receipts receipts.jsonl]... [--root REPO] [--wallet WALLET] \
      [--inventory REQUIREMENTS.jsonl]

  python -B validate_evidence.py --strict --cohort COHORT.json ... \
      --receipts receipts.jsonl [--bind FILE]...

Exit 0 when the structure is consistent (execution may be UNKNOWN without
receipts); exit 1 on any FAIL. Suite-level markers are never promoted to
per-case results. Historic inventory files are read-only inputs.

--strict is a separate execution check: the cohort fixes the expected
(case, surface) set before receipts are read; every expected pair must have
exactly one receipt whose actual equals the independently specified
expectation, with no extra rows, and every receipt is bound to the tested
source revisions, the requested manifest and the listed runner files. The
per-surface denominator never shrinks when a receipt fails. Strict success is
printed as the exact line `EVIDENCE_OK entries=N receipts=M`; the historical
structure-only verdict `EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN` is never
accepted as strict success.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

GENERIC_MARKERS = {"UNKNOWN", "OK", "PASS", "FAIL", "TODO", "N/A"}

LANE_PREFIX = {"bend": "x14-bend-", "js": "x14-js-", "c": "x14-c-"}
ZERO = "0" * 40
status = {"fail": [], "unknown": []}


def emit(kind, label, detail=""):
    print(f"{kind} {label}{' ' + detail if detail else ''}")
    if kind == "FAIL":
        status["fail"].append(label)
    elif kind == "UNKNOWN":
        status["unknown"].append(label)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


def git_bytes(root, *args):
    return subprocess.run(["git", "-C", str(root), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def git_show_sha(root, rev, path):
    r = git_bytes(root, "show", f"{rev}:{path}")
    return sha256_bytes(r.stdout) if r.returncode == 0 else None


def rev_kind(root, rev):
    """Distinguish tested-source from report revision (never a pass by itself)."""
    head = git_bytes(root, "rev-parse", "HEAD").stdout.decode().strip()
    if rev == head:
        return "equal-to-head"
    anc = git_bytes(root, "merge-base", "--is-ancestor", rev, head).returncode == 0
    return "ancestor-of-head" if anc else "unrelated-to-head"


def deep_eq(a, b):
    return a == b


def read_jsonl(path):
    out = []
    for i, line in enumerate(Path(path).read_text(encoding="utf8").splitlines(), 1):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as exc:
                emit("FAIL", f"jsonl-parse-{Path(path).name}-{i}", str(exc))
    return out


def retained_artifact_text(delta_dir, delta_path, patch_paths):
    """Text of retained artifacts a suite-level test ID may be justified by.

    Excludes the delta itself (a claim cannot justify its own IDs) and this
    lane's own directory. Patch files named by the delta count as artifacts.
    """
    texts = []
    for path in sorted(delta_dir.rglob("*")):
        if not path.is_file() or path.resolve() == delta_path.resolve():
            continue
        if "core-wave-15" in path.parts:
            continue
        try:
            texts.append(path.read_text(encoding="utf8", errors="ignore"))
        except OSError:
            continue
    for path in patch_paths:
        try:
            texts.append(path.read_text(encoding="utf8", errors="ignore"))
        except OSError:
            continue
    return "\n".join(texts)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--delta", type=Path, required=True)
    ap.add_argument("--corpus", type=Path, required=True)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--source-hashes", type=Path)
    ap.add_argument("--receipts", type=Path, action="append", default=[])
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    ap.add_argument("--wallet", type=Path)
    ap.add_argument("--inventory", type=Path)
    ap.add_argument("--strict", action="store_true",
                    help="require the exact cohort and one matching receipt per expected pair")
    ap.add_argument("--cohort", type=Path,
                    help="explicit [{case,surface,requirement_id,expected}] list for strict mode")
    ap.add_argument("--bind", type=Path, action="append", default=[],
                    help="file every strict receipt must hash-bind to (manifest, runner)")
    args = ap.parse_args()

    root = args.root.resolve()
    delta_dir = args.delta.resolve().parent
    delta = json.loads(args.delta.read_text(encoding="utf8"))
    corpus = json.loads(args.corpus.read_text(encoding="utf8"))
    rev = delta["tested_source_revision"]

    # ---- inventory and ID uniqueness -------------------------------------
    entries = delta["entries"]
    ids = [e["requirement_id"] for e in entries]
    emit("PASS" if len(ids) == len(set(ids)) else "FAIL", "delta-ids-unique", str(ids))
    if args.inventory:
        inventory = {row["requirement_id"] for row in read_jsonl(args.inventory)}
    else:
        reviews = root / "planning/brc-formalization/reviews"
        inventory = {row["requirement_id"] for path in reviews.glob("*.json")
                     for row in json.loads(path.read_bytes())}
    bad = [i for i in ids if i not in inventory]
    emit("PASS" if inventory and not bad else "FAIL", "delta-ids-in-inventory", str(bad))

    # ---- pin --------------------------------------------------------------
    pin = delta["pin"]
    pin_file = root / pin["path"]
    emit("PASS" if pin_file.exists() and sha256_file(pin_file) == pin["sha256"] else "FAIL",
         "pin-hash-file", pin["path"])
    coverage_path = root / "planning/brc-coverage.json"
    if coverage_path.exists():
        pinned = []
        def walk(node):
            if isinstance(node, dict):
                if node.get("path") == pin["path"]:
                    pinned.append(node.get("sha256"))
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
        walk(json.loads(coverage_path.read_text(encoding="utf8")))
        emit("PASS" if pinned == [pin["sha256"]] else "FAIL", "pin-hash-coverage", str(pinned))
    emit("PASS" if corpus.get("pin") == pin else "FAIL", "corpus-pin-matches-delta")

    # ---- input hashes (stale patch/corpus/runner detection) ----------------
    patch_paths = []
    for name, expected in sorted(delta.get("input_hashes", {}).items()):
        target = delta_dir / name
        ok = target.exists() and sha256_file(target) == expected
        emit("PASS" if ok else "FAIL", f"input-hash-{name}")
        if ok and name.endswith(".patch"):
            patch_paths.append(target)

    # ---- build revision correspondence ------------------------------------
    build = rev.get("build", "")
    if args.manifest:
        manifest = json.loads(args.manifest.read_text(encoding="utf8"))
        recorded = manifest.get("revision", "")
        if build == ZERO:
            emit("FAIL", "build-revision-correspondence",
                 "delta records an all-zero build revision")
        else:
            emit("PASS" if build == recorded else "FAIL",
                 "build-revision-correspondence", f"delta={build} manifest={recorded}")
    else:
        shape = len(build) == 40 and all(c in "0123456789abcdef" for c in build) and build != ZERO
        emit("PASS" if shape else "FAIL", "build-revision-shape", build)
        emit("UNKNOWN", "build-revision-correspondence", "no manifest supplied")

    # ---- tested-source revision correspondence ----------------------------
    core = rev["core"]
    exists = git_bytes(root, "cat-file", "-e", f"{core}^{{commit}}").returncode == 0
    emit("PASS" if exists else "FAIL", "core-revision-exists", core)
    if exists:
        # Existence alone is not correspondence; report the relationship too.
        print(f"REPORT core-revision-relation {rev_kind(root, core)}")
    if args.source_hashes and exists:
        hashes = json.loads(args.source_hashes.read_text(encoding="utf8"))
        for path, expected in sorted(hashes.items()):
            got = git_show_sha(root, core, path)
            emit("PASS" if got == expected else "FAIL", f"source-hash-{path}",
                 f"at {core}: {got} recorded: {expected}")
            if root_is_dirty(root, path):
                emit("FAIL", f"dirty-source-{path}", "uncommitted working-tree change")
    else:
        emit("UNKNOWN", "source-hash-correspondence", "no source-hashes manifest")

    wallet = args.wallet or root.parent / "bendbsv-wallet"
    if wallet.exists() and rev.get("wallet"):
        ok = git_bytes(wallet, "cat-file", "-e", f"{rev['wallet']}^{{commit}}").returncode == 0
        emit("PASS" if ok else "FAIL", "wallet-revision-exists", rev["wallet"])

    # ---- corpus and test-ID resolution ------------------------------------
    cases = {c["id"]: c for c in corpus["cases"]}
    emit("PASS" if len(cases) == len(corpus["cases"]) else "FAIL", "corpus-case-ids-unique")
    artifacts = None
    seen_test_ids = {}
    for entry in entries:
        rid = entry["requirement_id"]
        for case_id in entry.get("corpus_cases", []):
            if case_id not in cases:
                emit("FAIL", f"corpus-case-missing-{rid}", case_id)
            elif cases[case_id]["requirement_id"] != rid:
                emit("FAIL", f"corpus-requirement-{rid}-{case_id}",
                     cases[case_id]["requirement_id"])
        for test_id in entry.get("test_ids", []):
            if test_id in seen_test_ids:
                emit("FAIL", f"test-id-duplicate-{test_id}",
                     f"{seen_test_ids[test_id]} and {rid}")
            seen_test_ids[test_id] = rid
            lane = next((l for l, p in LANE_PREFIX.items() if test_id.startswith(p)), None)
            if lane:
                case_id = test_id[len(LANE_PREFIX[lane]):]
                if case_id not in cases:
                    emit("FAIL", f"test-id-missing-case-{test_id}", case_id)
                elif cases[case_id]["requirement_id"] != rid:
                    emit("FAIL", f"test-id-requirement-{test_id}",
                         cases[case_id]["requirement_id"])
            else:
                # Suite-level/legacy ID: must be justified by a retained
                # artifact (or the wallet test source it names), and is never
                # a per-case result on its own.
                if artifacts is None:
                    artifacts = retained_artifact_text(delta_dir, args.delta, patch_paths)
                if not suite_id_supported(test_id, artifacts, args.wallet or root.parent / "bendbsv-wallet"):
                    emit("FAIL", f"test-id-unsupported-{test_id}",
                         "not a corpus-derived ID and absent from every retained artifact")
        for key in ("host_assumptions", "missing_surfaces"):
            if key not in entry:
                emit("FAIL", f"entry-{rid}-field-{key}", "host duty/missing surface must stay visible")
        print(f"VISIBLE {rid} missing_surfaces={len(entry.get('missing_surfaces', []))} "
              f"host_assumptions={len(entry.get('host_assumptions', []))} "
              f"unresolved_conflicts={len(entry.get('unresolved_conflicts', []))}")

    if args.strict:
        return strict_execution(args, delta, corpus, rev, entries, root)

    # ---- receipts ---------------------------------------------------------
    receipts = []
    for path in args.receipts:
        receipts.extend(read_jsonl(path))
    if receipts:
        seen = {}
        for r in receipts:
            key = (r.get("lane"), r.get("case"))
            if key in seen:
                emit("FAIL", f"receipt-duplicate-{key[0]}-{key[1]}",
                     f"exit {seen[key].get('exit')} vs {r.get('exit')}")
            seen[key] = r
        by_case = {}
        for r in receipts:
            by_case.setdefault(r.get("case"), []).append(r)
        for entry in entries:
            rid = entry["requirement_id"]
            claimed_pass = entry.get("outcome", "").startswith("pass")
            for test_id in entry.get("test_ids", []):
                lane = next((l for l, p in LANE_PREFIX.items() if test_id.startswith(p)), None)
                if not lane:
                    continue
                case_id = test_id[len(LANE_PREFIX[lane]):]
                matches = by_case.get(case_id, [])
                same = [r for r in matches if r.get("lane") == lane or r.get("surface") == lane]
                if matches and not same:
                    emit("FAIL", f"cross-lane-swap-{test_id}",
                         "receipt exists only for " + ",".join(sorted({str(r.get('surface')) for r in matches})))
                    continue
                if not same:
                    emit("UNKNOWN", f"receipt-{test_id}", "no receipt for this case")
                    continue
                r = same[0]
                for field in ("lane", "case", "requirement", "surface", "expected",
                              "actual", "exit", "tested_revision"):
                    if field not in r:
                        emit("FAIL", f"receipt-field-{test_id}-{field}", "missing")
                trev = r.get("tested_revision", {})
                if trev and (trev.get("core") != core or trev.get("build") != build):
                    emit("FAIL", f"receipt-revision-{test_id}",
                         f"{trev} vs delta core={core} build={build}")
                if r.get("requirement") not in (None, rid):
                    emit("FAIL", f"receipt-requirement-{test_id}", str(r.get("requirement")))
                expected = r.get("expected")
                if case_id in cases and expected is not None and not deep_eq(expected, cases[case_id].get("expected")):
                    emit("FAIL", f"receipt-expected-{test_id}", "expected != corpus expectation")
                if not deep_eq(r.get("actual"), expected):
                    emit("FAIL", f"receipt-actual-{test_id}", f"{r.get('actual')} != {expected}")
                if claimed_pass and r.get("exit") != 0:
                    emit("FAIL", f"receipt-exit-{test_id}", f"exit {r.get('exit')} claimed as pass")
                for name, h in (r.get("input_hashes") or {}).items():
                    target = Path(name)
                    if not target.is_absolute():
                        target = root / name if (root / name).exists() else args.receipts[0].parent / name
                    ok = target.exists() and sha256_file(target) == h
                    emit("PASS" if ok else "FAIL", f"receipt-input-hash-{test_id}-{name}")
        # A receipt for a case nobody references is untracked evidence.
        referenced = {t[len(p):] for t in seen_test_ids for l, p in LANE_PREFIX.items()
                      if t.startswith(p)}
        for case_id in sorted(by_case):
            if case_id not in referenced and case_id not in cases:
                emit("FAIL", f"receipt-orphan-{case_id}", "receipt names no corpus case")
    else:
        emit("UNKNOWN", "receipts", "no run receipts supplied; execution not claimed")
        for entry in entries:
            if any(not any(t.startswith(p) for p in LANE_PREFIX.values())
                   for t in entry.get("test_ids", [])):
                print(f"UNKNOWN suite-level-only {entry['requirement_id']} "
                      "(wallet surface is suite-level, not per-case)")

    # ---- recomputed counts ------------------------------------------------
    def surface_of(test_id):
        for lane, prefix in LANE_PREFIX.items():
            if test_id.startswith(prefix):
                return lane
        return "wallet"

    recomputed = {"reviewed": len(entries),
                  "eligible": len([e for e in entries if not e.get("outcome", "").startswith("not-tested")]),
                  "per_surface": {}}
    for surface in ("bend", "js", "c", "wallet"):
        tested = [e for e in entries if any(surface_of(t) == surface for t in e.get("test_ids", []))]
        passing = [e for e in tested if e.get("outcome", "").startswith("pass")]
        recomputed["per_surface"][surface] = {"passing": len(passing), "tested": len(tested)}
    claimed = delta.get("cohort_counts", {})
    for key in ("reviewed", "eligible"):
        emit("PASS" if claimed.get(key) == recomputed[key] else "FAIL",
             f"counts-{key}", f"claimed={claimed.get(key)} recomputed={recomputed[key]}")
    for surface, counts in recomputed["per_surface"].items():
        c = claimed.get("per_surface", {}).get(surface, {})
        ok = c.get("passing") == counts["passing"] and c.get("tested") == counts["tested"]
        emit("PASS" if ok else "FAIL", f"counts-surface-{surface}",
             f"claimed={c} recomputed={counts}")

    # ---- verdict ----------------------------------------------------------
    if status["fail"]:
        print(f"EVIDENCE_FAIL failures={len(status['fail'])}")
        return 1
    if receipts:
        print(f"EVIDENCE_OK entries={len(entries)} receipts={len(receipts)}")
    else:
        print(f"EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN entries={len(entries)}")
    return 0


def root_is_dirty(root, path):
    r = git_bytes(root, "status", "--porcelain", "--", path)
    return bool(r.stdout.strip())


def marker_token_present(marker, text):
    """Exact token occurrence: `UNKNOWN`/`OK` style generic words never count."""
    if not marker or marker in GENERIC_MARKERS:
        return False
    return re.search(r"(?<![A-Za-z0-9_])" + re.escape(marker) + r"(?![A-Za-z0-9_])",
                     text) is not None


def suite_id_supported(test_id, artifacts, wallet):
    """A suite ID `file:marker` needs a real file and a marker it contains."""
    if ":" in test_id:
        fname, marker = test_id.split(":", 1)
        source = wallet / "test" / fname
        text = source.read_text(encoding="utf8", errors="ignore") if source.exists() else ""
        if not text and fname in artifacts:
            text = artifacts
        return bool(text) and (marker_token_present(marker, text)
                               or marker_token_present(marker, artifacts))
    return marker_token_present(test_id, artifacts)


def cohort_from_corpus(corpus):
    rows = []
    for case in corpus["cases"]:
        for surface in case.get("lanes", ["bend", "js", "c"]):
            rows.append({"case": case["id"], "surface": surface,
                         "requirement_id": case["requirement_id"],
                         "expected": case["expected"]})
    return rows


def load_cohort(path, corpus):
    if path is None:
        return cohort_from_corpus(corpus)
    data = json.loads(path.read_text(encoding="utf8"))
    return data["rows"] if isinstance(data, dict) else data


def resolve_input(name, root, receipts_dir):
    target = Path(name)
    if target.is_absolute():
        return target
    candidate = root / name
    if candidate.exists():
        return candidate
    return receipts_dir / name


def strict_execution(args, delta, corpus, rev, entries, root):
    """Exact execution check: fixed cohort, one matching receipt per pair."""
    surfaces = ("bend", "js", "c", "wallet")
    cohort = load_cohort(args.cohort, corpus)
    cases = {c["id"]: c for c in corpus["cases"]}
    expected_by_pair = {}
    for row in cohort:
        key = (row["surface"], row["case"])
        if key in expected_by_pair:
            emit("FAIL", f"cohort-duplicate-{key[0]}-{key[1]}")
        expected_by_pair[key] = row
        case = cases.get(row["case"])
        if case is None:
            emit("FAIL", f"cohort-case-missing-{row['case']}")
            continue
        if case["requirement_id"] != row["requirement_id"]:
            emit("FAIL", f"cohort-requirement-{key[0]}-{key[1]}",
                 f"{row['requirement_id']} != {case['requirement_id']}")
        if row["surface"] not in case.get("lanes", ["bend", "js", "c"]):
            emit("FAIL", f"cohort-surface-inapplicable-{key[0]}-{key[1]}")
    for case in corpus["cases"]:
        for surface in case.get("lanes", ["bend", "js", "c"]):
            if (surface, case["id"]) not in expected_by_pair:
                emit("FAIL", f"cohort-incomplete-{surface}-{case['id']}")
    if not expected_by_pair:
        emit("FAIL", "cohort-empty", "a strict check needs at least one expected pair")

    receipts = []
    for path in args.receipts:
        receipts.extend(read_jsonl(path))
    receipts_dir = args.receipts[0].parent if args.receipts else Path(".")
    by_pair = {}
    for r in receipts:
        key = (r.get("surface"), r.get("case"))
        if key in by_pair:
            emit("FAIL", f"receipt-duplicate-{key[0]}-{key[1]}",
                 f"exit {by_pair[key].get('exit')} vs {r.get('exit')}")
        by_pair[key] = r
    if not receipts:
        emit("FAIL", "strict-receipts-required", "no receipts supplied; execution cannot be claimed")
    for key in sorted(set(by_pair) - set(expected_by_pair)):
        emit("FAIL", f"receipt-unexpected-{key[0]}-{key[1]}", "not in the fixed cohort")

    req_counts = {}
    surf_counts = {s: {"expected": 0, "executed": 0, "passed": 0, "failed": 0}
                   for s in surfaces}
    for surface, case_id in expected_by_pair:
        surf_counts[surface]["expected"] += 1
        row = expected_by_pair[(surface, case_id)]
        req = req_counts.setdefault(row["requirement_id"],
                                    {"expected": 0, "executed": 0, "passed": 0, "failed": 0})
        req["expected"] += 1

    executed = passed = failed = 0
    binds = [Path(b).resolve() for b in args.bind]
    for key in sorted(expected_by_pair):
        surface, case_id = key
        row = expected_by_pair[key]
        test_id = f"x14-{surface}-{case_id}"
        r = by_pair.get(key)
        if r is None:
            emit("FAIL", f"receipt-missing-{test_id}", "fixed cohort row has no receipt")
            continue
        executed += 1
        surf_counts[surface]["executed"] += 1
        req_counts[row["requirement_id"]]["executed"] += 1
        before = len(status["fail"])
        for field in ("lane", "case", "requirement", "surface", "expected",
                      "actual", "exit", "tested_revision"):
            if field not in r:
                emit("FAIL", f"receipt-field-{test_id}-{field}", "missing")
        if r.get("requirement") != row["requirement_id"]:
            emit("FAIL", f"receipt-requirement-{test_id}", str(r.get("requirement")))
        if not deep_eq(r.get("expected"), row["expected"]):
            emit("FAIL", f"receipt-expected-{test_id}",
                 f"{r.get('expected')} != cohort {row['expected']}")
        if not deep_eq(r.get("actual"), row["expected"]):
            emit("FAIL", f"receipt-actual-{test_id}",
                 f"{r.get('actual')} != cohort {row['expected']}")
        if r.get("exit") != 0:
            emit("FAIL", f"receipt-exit-{test_id}", f"exit {r.get('exit')} for an expected success")
        trev = r.get("tested_revision") or {}
        if trev.get("core") != rev.get("core"):
            emit("FAIL", f"receipt-revision-core-{test_id}",
                 f"{trev.get('core')} != delta {rev.get('core')}")
        if trev.get("build") != rev.get("build"):
            emit("FAIL", f"receipt-revision-build-{test_id}",
                 f"{trev.get('build')} != delta {rev.get('build')}")
        if rev.get("wallet") and trev.get("wallet") != rev.get("wallet"):
            emit("FAIL", f"receipt-revision-wallet-{test_id}",
                 f"{trev.get('wallet')} != delta {rev.get('wallet')}")
        hashes = r.get("input_hashes") or {}
        if not hashes:
            emit("FAIL", f"receipt-input-hashes-empty-{test_id}", "no bound inputs")
        resolved = {}
        for name, h in sorted(hashes.items()):
            target = resolve_input(name, root, receipts_dir)
            resolved[target.resolve()] = h
            if not target.exists() or sha256_file(target) != h:
                emit("FAIL", f"receipt-input-hash-{test_id}-{name}",
                     "stale hash or missing input")
        for bind in binds:
            if bind not in resolved:
                emit("FAIL", f"receipt-bind-{test_id}-{bind.name}", "not hash-bound")
            elif sha256_file(bind) != resolved[bind]:
                emit("FAIL", f"receipt-bind-{test_id}-{bind.name}", "hash differs from bound file")
        if len(status["fail"]) == before:
            passed += 1
            surf_counts[surface]["passed"] += 1
            req_counts[row["requirement_id"]]["passed"] += 1
        else:
            failed += 1
            surf_counts[surface]["failed"] += 1
            req_counts[row["requirement_id"]]["failed"] += 1

    inapplicable = 0
    inapplicable_surface = {}
    for surface in ("bend", "js", "c"):
        n = sum(1 for case in corpus["cases"]
                if surface not in case.get("lanes", ["bend", "js", "c"]))
        inapplicable_surface[surface] = n
        inapplicable += n
    inapplicable_surface["wallet"] = 0
    expected = len(expected_by_pair)
    unknown = expected - executed

    # Counts are printed before any verdict, also on errors.
    print(f"COUNTS expected={expected} executed={executed} passed={passed} "
          f"failed={failed} unknown={unknown} inapplicable={inapplicable}")
    for surface in surfaces:
        c = surf_counts[surface]
        print(f"COUNTS surface {surface} expected={c['expected']} executed={c['executed']} "
              f"passed={c['passed']} failed={c['failed']} "
              f"unknown={c['expected'] - c['executed']} inapplicable={inapplicable_surface[surface]}")
    for req in sorted(req_counts):
        c = req_counts[req]
        print(f"COUNTS requirement {req} expected={c['expected']} executed={c['executed']} "
              f"passed={c['passed']} failed={c['failed']} "
              f"unknown={c['expected'] - c['executed']}")

    claimed = delta.get("cohort_counts", {})
    for key in ("reviewed", "eligible"):
        recomputed = len(entries)
        if claimed.get(key) != recomputed:
            emit("FAIL", f"counts-{key}", f"claimed={claimed.get(key)} recomputed={recomputed}")
    for surface in surfaces:
        c = claimed.get("per_surface", {}).get(surface, {})
        actual = surf_counts[surface]
        if c.get("tested") != actual["expected"] or c.get("passing") != actual["passed"]:
            emit("FAIL", f"counts-surface-{surface}",
                 f"claimed={c} expected={actual['expected']} passed={actual['passed']}")

    if status["fail"] or unknown or failed:
        print(f"EVIDENCE_FAIL failures={len(status['fail'])} expected={expected} "
              f"executed={executed} passed={passed} failed={failed} unknown={unknown}")
        return 1
    print(f"EVIDENCE_OK entries={len(entries)} receipts={len(receipts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
