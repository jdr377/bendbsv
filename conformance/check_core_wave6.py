#!/usr/bin/env python3
"""Wave-6 retained runner (EMBER-SWEEP-7 P04; S02/S03 scope separation).

Registers all 48 packages A01-H06 explicitly and delegates execution to the
track-local checkers (A/check_wave6_a.py ... H/driver.mjs). Modes:

  --validate                 structural validation only (no execution)
  --self-test                in-memory negative controls (no execution)
  --track X                  run one track checker (bounded, one child job)
  --package A03              run the checker owning one package
  --aggregate-only           validate a complete receipt set without rerunning
  (no selector)              validate, then run every track sequentially

Execution must run inside Linux/WSL under scripts/agent_deadline.py (`job`,
600 s per child invocation); the track checkers use the repository's stock
bounded harness for Bend work. On non-Linux hosts execution is BLOCKED
rather than unsupervised.

S02 (track H, bsv-h1wa.10): H is never run as ``python driver.mjs``. The
artifact for ``http402_wave6_runner.bend`` is prepared exactly once via
``scripts/conformance.py --prepare-artifact`` (dependency-fingerprinted by
that harness), then Linux Node runs ``H/driver.mjs <artifact> <fixture>``
once per actual fixture file W6-H01..W6-H06.jsonl. Every expected case ID
from every file is accounted for exactly once (line-anchored PASS lines,
one exact ``RESULT ok`` line, exit 0), plus an altered-expectation control
run through Node on the same artifact that must FAIL on the mutated ID.

S03 (receipt scopes): structural validation, self-test, compiled Bend
execution and consumer parity are separate credited scopes; see
``scope``/``scope_kind`` on every receipt and TRACKS below. B/E are
validate-only as invoked here, F is self-test-only, C is invoked
``--no-cjs`` (no JS/C consumer parity) and D is ``--lane bend`` only.
Each track writes one authoritative lane receipt (``<track>.json``) plus
per-package accounting records referencing it by file hash; A-G checkers
execute a whole lane in one invocation, so their package records honestly
declare ``track-lane`` basis (``individually_executed=False``) instead of
inventing six executions. H is the exception: each package record is a
real per-fixture execution. Receipt validation requires a clean matching
revision, checker+fixture content digests, explicit scope, an exact
line-anchored success marker (never substring "ok"/"PASS" inside failure
text), complete ID coverage, and the correct exit code; it collects and
shows ALL independent failures with a nonzero aggregate exit.

Strict J03 conflict semantics mirror conformance/check_core_wave3.py:
exactly one pinned W3-J03 SPEC_CONFLICT exception is permitted and a
failing driver is never suppressed by its disposition.
"""
import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "conformance" / "core-wave-6"
RECEIPTS = ROOT / ".scratch" / "core-wave6-receipts"

H_RUNNER = HERE / "H/http402_wave6_runner.bend"
H_DRIVER = HERE / "H/driver.mjs"
H_RUNNER_REL = "conformance/core-wave-6/H/http402_wave6_runner.bend"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX6192 = re.compile(r"^[0-9a-f]{40,64}$")

# scope: the ONLY evidence this runner's invocation of the track may credit.
# scope_kind: "track-lane" = the checker ran its whole lane in one invocation
#   (package records share one declared lane basis); "per-package" = each
#   package record is its own execution (track H only).
TRACKS = {
    "A": {"bead": "bsv-j64p.265", "checker": HERE / "A/check_wave6_a.py",
          "argv": ["check_wave6_a.py"],
          "scope": "compiled-bend-execution via node drivers (spend/iface/caller lanes, altered controls in spend/iface); no built-consumer parity",
          "scope_kind": "track-lane",
          "brc": [(116, "R038"), (181, "R019/R025/R030"), (213, "R018/R055"), (214, "R014/R018")]},
    "B": {"bead": "bsv-j64p.268", "checker": HERE / "B/check_wave6_b.py",
          "argv": ["check_wave6_b.py", "--validate"],
          "scope": "structural-validation-only (--validate: pin-hash + Python oracle regeneration; no Bend execution)",
          "scope_kind": "track-lane",
          "brc": [(125, "R007"), (202, "R007"), (370, "R014"), (167, "R003"), (117, "R004"), (56, "R009")]},
    "C": {"bead": "bsv-av1e.29", "checker": HERE / "C/check.py",
          "argv": ["check.py", "--no-cjs"],
          "scope": "structural-validation+compiled-bend-execution without consumer parity (--no-cjs skips JS/C drivers)",
          "scope_kind": "track-lane",
          "brc": [(12, "frame")]},
    "D": {"bead": "bsv-av1e.30", "checker": HERE / "D/check.py",
          "argv": ["check.py", "--lane", "bend"],
          "scope": "compiled-bend-execution-only (--lane bend; no altered-expectation lane, no JS/C consumer parity)",
          "scope_kind": "track-lane",
          "brc": [(16, "address")]},
    "E": {"bead": "bsv-av1e.33", "checker": HERE / "E/check.py",
          "argv": ["check.py", "--validate"],
          "scope": "structural-validation-only (--validate: fixture fields/IDs for checker items E01,E02,E03,E04,E06; no Bend execution, no E05 fixture exists in checker)",
          "scope_kind": "track-lane",
          "brc": [(74, "BUMP")]},
    "F": {"bead": "bsv-av1e.34", "checker": HERE / "F/check_f.py",
          "argv": ["check_f.py", "--self-test"],
          "scope": "self-test-only (--self-test: altered-expectation controls on core+CLI drivers; unmutated full suites and retained lane not run)",
          "scope_kind": "track-lane",
          "brc": [(62, "V1"), (95, "Atomic"), (96, "V2")]},
    "G": {"bead": "bsv-av1e.35", "checker": HERE / "G/check.py",
          "argv": ["check.py"],
          "scope": "compiled-bend-execution via node drivers + altered-expectation self-test; no consumer parity (--consumer not passed)",
          "scope_kind": "track-lane",
          "brc": [(29, "derive"), (155, "receipts")]},
    "H": {"bead": "bsv-h1wa.10", "checker": HERE / "H/driver.mjs",
          "argv": ["driver.mjs"],
          "scope": "compiled-bend-execution per-fixture (node driver.mjs over one prepared artifact, W6-H01..H06); no consumer parity",
          "scope_kind": "per-package",
          "brc": [(121, "time"), (166, "base")]},
}

# Content inputs whose digests bind receipts (where a track has enumerable
# frozen inputs). E has no E05 fixture file in ALL_ITEMS; that gap is
# recorded in NOTES.md, not credited here.
TRACK_INPUTS = {
    "A": [ROOT / "conformance/core-wave-6/A/cases.json",
          ROOT / "conformance/fixtures/interface100/fixtures.jsonl"],
    "B": [HERE / "B/fixtures.jsonl"],
    "C": [HERE / "C/vectors.json", HERE / "C/fixtures.jsonl"],
    "D": [HERE / "D/fixtures.jsonl"],
    "E": [HERE / f"E/W6-E0{i}.jsonl" for i in (1, 2, 3, 4, 6)],
    "F": [HERE / "F/fixtures.jsonl", HERE / "F/cli_fixtures.jsonl"],
    "G": [HERE / "G/G01.jsonl", HERE / "G/G02.jsonl", HERE / "G/G03.jsonl",
          HERE / "G/G03-rcv.jsonl", HERE / "G/G04.jsonl"],
    "H": [HERE / f"H/W6-H0{i}.jsonl" for i in range(1, 7)],
}
H_FIXTURE_FILES = {f"H0{i}": HERE / f"H/W6-H0{i}.jsonl" for i in range(1, 7)}


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _rel(p: Path) -> str:
    try:
        return p.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(p)


def track_packages(track: str) -> list:
    return [f"{track}0{i}" for i in range(1, 7)]


def registry() -> dict:
    reg = {}
    for track in TRACKS:
        for i in range(1, 7):
            reg[f"{track}0{i}"] = {"track": track, "bead": TRACKS[track]["bead"],
                                   "checker": str(TRACKS[track]["checker"].relative_to(ROOT))}
    return reg


def pinned_hashes() -> dict:
    cov = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    return {s["number"]: s["sha256"] for s in cov["standards"]}


def _fixture_digests(track: str, pkg: str = None, scope_kind: str = None):
    """(digests, missing) for a track, or one H fixture file for a per-package H record."""
    if track == "H" and pkg in H_FIXTURE_FILES and scope_kind == "per-package":
        paths = [H_FIXTURE_FILES[pkg]]
    else:
        paths = TRACK_INPUTS.get(track, [])
    digests, missing = {}, []
    for p in paths:
        if p.is_file():
            digests[_rel(p)] = sha256_file(p)
        else:
            missing.append(_rel(p))
    return digests, missing


def _h_fixture_ids(pkg: str) -> list:
    p = H_FIXTURE_FILES.get(pkg)
    if p is None or not p.is_file():
        return []
    ids = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                ids.append(json.loads(line).get("id"))
            except ValueError:
                ids.append(None)
    return ids


# --------------------------------------------------------------------------
# Structural validation (no execution)
# --------------------------------------------------------------------------

def load_h_fixtures(base: Path = None):
    """Enumerate W6-H01..H06 under base (default the real H dir).

    Returns ({pkg: {"path", "ids", "rows"}}, problems). Every problem is
    collected: missing file (omitted package), unparsable row, missing
    expected.value, and duplicate IDs within or across files.
    """
    base = base or (HERE / "H")
    out, problems, seen = {}, [], {}
    for i in range(1, 7):
        pkg = f"H0{i}"
        path = base / f"W6-H0{i}.jsonl"
        if not path.is_file():
            problems.append(f"H: omitted fixture file {_rel(path)} for package {pkg}")
            continue
        rows, ids = [], []
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as e:
                problems.append(f"{pkg}: {_rel(path)}:{n} invalid JSON ({e})")
                continue
            rows.append(row)
            rid = row.get("id")
            if not isinstance(rid, str) or not rid:
                problems.append(f"{pkg}: {_rel(path)}:{n} row without string id")
                continue
            if rid in seen:
                problems.append(f"H: duplicate case ID {rid} in {pkg} (first in {seen[rid]})")
            else:
                seen[rid] = pkg
            ids.append(rid)
            exp = row.get("expected")
            if not isinstance(exp, dict) or exp.get("kind") != "value" or not isinstance(exp.get("value"), str):
                problems.append(f"{pkg}: {rid} missing expected {{kind:value,value:str}}")
            if not isinstance(row.get("capability"), str) or not isinstance(row.get("args"), list):
                problems.append(f"{pkg}: {rid} missing capability/args")
        if not ids:
            problems.append(f"{pkg}: fixture file {_rel(path)} holds no case IDs")
        out[pkg] = {"path": path, "ids": ids, "rows": rows}
    return out, problems


def validate(reg=None) -> list:
    reg = reg or registry()
    problems = []
    expected = {f"{t}0{i}" for t in TRACKS for i in range(1, 7)}
    if set(reg) != expected:
        problems.append(f"registry IDs differ: missing={sorted(expected-set(reg))} extra={sorted(set(reg)-expected)}")
    if len(reg) != len(set(reg)) or len(reg) != 48:
        problems.append(f"registry must hold exactly 48 unique packages, holds {len(reg)}")
    cov = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))["standards"]
    pins = {s["number"]: s["sha256"] for s in cov}
    for track, meta in TRACKS.items():
        if not meta.get("scope") or meta.get("scope_kind") not in ("track-lane", "per-package"):
            problems.append(f"track {track}: missing explicit receipt scope/scope_kind")
        if not meta["checker"].is_file():
            problems.append(f"track {track}: checker missing {meta['checker']}")
        for p in TRACK_INPUTS.get(track, []):
            if track == "H":
                continue  # reported in detail by load_h_fixtures below
            if not p.is_file():
                problems.append(f"track {track}: declared input missing {_rel(p)}")
        for num, _clause in meta["brc"]:
            entry = next((s for s in cov if s["number"] == num), None)
            if entry is None:
                problems.append(f"track {track}: BRC-{num} absent from coverage pins")
                continue
            f = ROOT / entry["path"]
            if not f.is_file() or sha256_file(f) != entry["sha256"]:
                problems.append(f"track {track}: BRC-{num} pin mismatch at {entry['path']}")
            if pins.get(num) != entry["sha256"]:
                problems.append(f"track {track}: BRC-{num} coverage hash inconsistent")
    if not H_RUNNER.is_file():
        problems.append(f"track H: runner missing {_rel(H_RUNNER)}")
    if not H_DRIVER.is_file():
        problems.append(f"track H: driver missing {_rel(H_DRIVER)}")
    _, h_problems = load_h_fixtures()
    problems.extend("track " + p if not p.startswith("track ") else p for p in h_problems)
    return problems


def eval_j03(cards: dict) -> list:
    """Strict J03 semantics: non-GREEN set may be exactly {W3-J03: SPEC_CONFLICT};
    a failing J03 driver is never suppressed."""
    failures = []
    non_green = {k: v.get("status") for k, v in cards.items() if v.get("status") != "GREEN"}
    if non_green and set(non_green) != {"W3-J03"}:
        failures.append(f"unexpected non-GREEN set {sorted(non_green)}")
    if cards.get("W3-J03", {}).get("status") == "SPEC_CONFLICT" and cards["W3-J03"].get("driver") == "fail":
        failures.append("W3-J03-driver failure suppressed by SPEC_CONFLICT disposition")
    if cards.get("W3-J03", {}).get("status") == "GREEN" and non_green:
        failures.append("pinned W3-J03 SPEC_CONFLICT exception absent while failures exist")
    return failures


# --------------------------------------------------------------------------
# Success markers (exact, line-anchored; never substrings)
# --------------------------------------------------------------------------

def success_marker_line(output: str, track: str = None):
    """The exact line that earns credit, or None.

    ``RESULT ok`` as a whole line (and no ``RESULT fail`` line) earns
    credit; track E ``--validate`` prints no RESULT line, so its exact
    ``fixtures valid:`` line earns credit for E only. As a fallback for
    synthetic/simple outputs, a line-anchored ``PASS``/``PASS <id>`` with
    no RESULT/FAIL verdict line earns credit. Substring "ok"/"PASS"
    inside failure text (e.g. "FAIL ... book PASS ok") earns nothing.
    Internal altered-expectation controls in whole-lane checkers (track
    A) legitimately print FAIL lines before their final RESULT ok; that
    final line plus exit 0 is the checker's own verdict for lane scope.
    """
    if not output or not output.strip():
        return None
    lines = [l.rstrip() for l in output.splitlines()]
    if any(l == "RESULT fail" or l.startswith("RESULT fail") for l in lines):
        return None
    for l in lines:
        if l == "RESULT ok":
            return l
    if track == "E":
        for l in lines:
            if l.startswith("fixtures valid:"):
                return l
    if any(l.startswith("RESULT ") for l in lines):
        return None
    if any(l == "FAIL" or l.startswith("FAIL ") for l in lines):
        return None
    for l in lines:
        if l == "PASS" or l.startswith("PASS "):
            return l
    return None


def exact_success_marker(output: str, track: str = None) -> bool:
    return success_marker_line(output, track) is not None


def _status_for(exit_code: int, marker: bool) -> str:
    if exit_code == 0 and marker:
        return "PASS"
    if exit_code == 124:
        return "TIMEBOXED"
    return "FAIL"


# --------------------------------------------------------------------------
# Receipts
# --------------------------------------------------------------------------

_git_cache = {}


def _git_head() -> str:
    if "head" not in _git_cache:
        r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
        _git_cache["head"] = r.stdout.strip() if r.returncode == 0 else ""
    return _git_cache["head"]


def _git_clean() -> bool:
    if "clean" not in _git_cache:
        r = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True)
        _git_cache["clean"] = r.returncode == 0 and not r.stdout.strip()
    return _git_cache["clean"]


def _lane_identity(track: str, command, output_sha256: str, revision: str) -> str:
    canon = json.dumps([track, TRACKS[track]["scope"], command, output_sha256, revision], sort_keys=True)
    return hashlib.sha256(canon.encode()).hexdigest()


def make_receipt(pkg: str, command: list, exit_code: int, output: str, reg=None, *,
                 scope_kind: str = None, lane_run_id: str = None,
                 lane_receipt_sha256: str = None, case_ids: list = None,
                 individually_executed: bool = None, packages_covered: list = None,
                 artifact: dict = None, revision: str = None, clean: bool = None) -> dict:
    """One per-package accounting record.

    For track-lane scope the command/output/exit are the single whole-lane
    invocation shared by all six packages of the track (declared via
    scope_kind/lane_run_id/packages_covered, individually_executed=False).
    For per-package scope (H) they are that package's own execution.
    revision/clean overrides exist for in-memory self-test construction.
    """
    reg = reg or registry()
    track = reg[pkg]["track"]
    meta = TRACKS[track]
    scope_kind = scope_kind or meta["scope_kind"]
    checker = ROOT / reg[pkg]["checker"]
    rev = _git_head() if revision is None else revision
    is_clean = _git_clean() if clean is None else clean
    out_sha = sha256_text(output)
    marker_line = success_marker_line(output, track)
    if scope_kind == "track-lane":
        lane_run_id = lane_run_id or _lane_identity(track, command, out_sha, rev)
        lane_receipt_sha256 = lane_receipt_sha256 or hashlib.sha256(
            f"lane-receipt:{lane_run_id}".encode()).hexdigest()
        packages_covered = packages_covered or track_packages(track)
        individually_executed = False if individually_executed is None else individually_executed
    else:
        packages_covered = packages_covered or [pkg]
        individually_executed = True if individually_executed is None else individually_executed
    if case_ids is None and track == "H" and scope_kind == "per-package":
        case_ids = _h_fixture_ids(pkg)
    digests, missing = _fixture_digests(track, pkg, scope_kind)
    return {
        "package": pkg, "track": track, "bead": reg[pkg]["bead"],
        "checker": reg[pkg]["checker"],
        "checker_sha256": sha256_file(checker) if checker.is_file() else None,
        "scope": meta["scope"], "scope_kind": scope_kind,
        "accounting_unit": "track-lane" if scope_kind == "track-lane" else "per-package",
        "individually_executed": individually_executed,
        "packages_covered": packages_covered,
        "case_ids": case_ids,
        "fixture_sha256": digests, "fixture_missing": missing,
        "lane_run_id": lane_run_id, "lane_receipt_sha256": lane_receipt_sha256,
        "artifact": artifact,
        "command": command, "exit_code": exit_code,
        "marker": marker_line is not None, "marker_line": marker_line,
        "output_sha256": out_sha,
        "output_lines": len([l for l in output.splitlines() if l.strip()]),
        "revision": rev, "clean": bool(is_clean),
        "ts": int(time.time()),
        "status": _status_for(exit_code, marker_line is not None),
    }


def make_lane_receipt(track: str, command: list, exit_code: int, output: str, *,
                      commands: list = None, subreceipts: list = None,
                      artifact: dict = None, control: dict = None,
                      marker: bool = None, marker_line: str = None,
                      prepare_calls: int = None, revision: str = None,
                      clean: bool = None) -> dict:
    """Authoritative per-track receipt. For H, marker/marker_line are
    derived from the six per-fixture parses (combined output also contains
    the control's RESULT fail line, so it is not re-scanned for a marker)."""
    meta = TRACKS[track]
    checker_rel = str(meta["checker"].relative_to(ROOT))
    checker = ROOT / checker_rel
    rev = _git_head() if revision is None else revision
    is_clean = _git_clean() if clean is None else clean
    out_sha = sha256_text(output)
    if marker is None:
        marker_line = success_marker_line(output, track)
        marker = marker_line is not None
    digests, missing = _fixture_digests(track)
    return {
        "track": track, "bead": meta["bead"], "checker": checker_rel,
        "checker_sha256": sha256_file(checker) if checker.is_file() else None,
        "scope": meta["scope"], "scope_kind": meta["scope_kind"],
        "accounting_unit": "per-fixture" if track == "H" else "track-lane",
        "per_package_verdicts": track == "H",
        "packages_covered": track_packages(track),
        "fixture_sha256": digests, "fixture_missing": missing,
        "lane_run_id": _lane_identity(track, commands or command, out_sha, rev),
        "command": command, "commands": commands,
        "exit_code": exit_code,
        "marker": bool(marker), "marker_line": marker_line,
        "output_sha256": out_sha,
        "output_lines": len([l for l in output.splitlines() if l.strip()]),
        "revision": rev, "clean": bool(is_clean),
        "ts": int(time.time()),
        "status": _status_for(exit_code, bool(marker)),
        "artifact": artifact, "control": control,
        "prepare_calls": prepare_calls,
        "subreceipts": subreceipts,
    }


def _marker_line_form_ok(line, track: str) -> bool:
    if line is None:
        return True
    if line == "RESULT ok" or line == "PASS" or line.startswith("PASS "):
        return True
    if track == "E" and line.startswith("fixtures valid:"):
        return True
    return False


def _common_receipt_problems(r: dict, label: str, track: str, reg: dict, head: str) -> list:
    problems = []
    meta = TRACKS.get(track)
    if meta is None:
        return [f"{label}: unknown track {track}"]
    checker = ROOT / reg.get(f"{track}01", {}).get("checker", str(meta["checker"].relative_to(ROOT))) \
        if f"{track}01" in reg else meta["checker"]
    if not checker.is_file():
        problems.append(f"{label}: checker missing {checker}")
    elif r.get("checker_sha256") != sha256_file(checker):
        problems.append(f"{label}: stale receipt (checker changed)")
    if r.get("scope") != meta["scope"]:
        problems.append(f"{label}: scope mismatch (receipt scope={r.get('scope')!r}, "
                        f"track {track} credited scope={meta['scope']!r})")
    if r.get("scope_kind") not in ("track-lane", "per-package"):
        problems.append(f"{label}: missing explicit scope_kind (scope_kind={r.get('scope_kind')!r})")
    rev = r.get("revision") or ""
    if head and rev != head:
        problems.append(f"{label}: stale receipt (revision {rev!r} != HEAD {head!r})")
    elif not rev or not _HEX6192.match(rev):
        problems.append(f"{label}: receipt revision missing/not a revision hash")
    if r.get("clean") is not True:
        problems.append(f"{label}: receipt from dirty revision (clean={r.get('clean')!r})")
    # fixture content identity
    declared = r.get("fixture_sha256") or {}
    if not isinstance(declared, dict) or not declared:
        problems.append(f"{label}: missing fixture digests (no content identity)")
    else:
        for rel, want in sorted(declared.items()):
            p = ROOT / rel
            if not p.is_file():
                problems.append(f"{label}: stale receipt (declared fixture missing {rel})")
            elif sha256_file(p) != want:
                problems.append(f"{label}: stale receipt (fixture {rel} changed)")
    if r.get("fixture_missing"):
        problems.append(f"{label}: receipt recorded missing inputs {r.get('fixture_missing')}")
    # output binding / empty output / partial execution signals
    out_sha = r.get("output_sha256") or ""
    if not _HEX64.match(out_sha):
        problems.append(f"{label}: missing output_sha256 binding")
    elif out_sha == EMPTY_SHA256 or r.get("output_lines") == 0:
        problems.append(f"{label}: empty output (partial/no execution)")
    if not _marker_line_form_ok(r.get("marker_line"), track):
        problems.append(f"{label}: success marker is not an exact line (marker_line={r.get('marker_line')!r})")
    want_status = _status_for(r.get("exit_code"), bool(r.get("marker")))
    if r.get("status") != "PASS" or r.get("exit_code") != 0:
        problems.append(f"{label}: receipt is not PASS (status={r.get('status')} exit={r.get('exit_code')})")
    elif r.get("status") != want_status or not r.get("marker"):
        problems.append(f"{label}: receipt PASS inconsistent with exit/marker "
                        f"(status={r.get('status')} exit={r.get('exit_code')} marker={r.get('marker')})")
    return problems


def check_receipts(receipts: dict, reg=None) -> list:
    """Validate the per-package accounting records. Collects ALL problems."""
    reg = reg or registry()
    head = _git_head()
    problems = []
    if isinstance(receipts, list):
        names = [r.get("package") for r in receipts]
        dups = sorted({n for n in names if names.count(n) > 1})
        if dups:
            problems.append(f"duplicate receipt ID in list: {dups}")
        receipts = {r.get("package"): r for r in receipts}
    if not isinstance(receipts, dict):
        return problems + [f"receipts must be a dict/list, got {type(receipts).__name__}"]
    for pkg in reg:
        r = receipts.get(pkg)
        if r is None:
            problems.append(f"{pkg}: missing receipt")
            continue
        track = reg[pkg]["track"]
        problems.extend(_common_receipt_problems(r, pkg, track, reg, head))
        if r.get("track") != track:
            problems.append(f"{pkg}: receipt track {r.get('track')!r} != registry track {track}")
        covered = r.get("packages_covered")
        if r.get("scope_kind") == "track-lane":
            if sorted(covered or []) != sorted(track_packages(track)) or len(set(covered or [])) != 6:
                problems.append(f"{pkg}: lane receipt coverage incomplete/partial "
                                f"(packages_covered={covered!r}, track {track} needs {track_packages(track)})")
            if r.get("individually_executed"):
                problems.append(f"{pkg}: track-lane record falsely claims individual execution")
            if not r.get("lane_run_id") or not r.get("lane_receipt_sha256"):
                problems.append(f"{pkg}: track-lane record lacks lane_run_id/lane_receipt_sha256 binding")
        elif r.get("scope_kind") == "per-package":
            if covered not in ([pkg], None):
                problems.append(f"{pkg}: per-package record covers {covered!r}, expected [{pkg}]")
            if r.get("individually_executed") is not True:
                problems.append(f"{pkg}: per-package record does not declare individual execution")
            if track == "H":
                want_ids = _h_fixture_ids(pkg)
                got_ids = r.get("case_ids")
                if not isinstance(got_ids, list) or len(set(got_ids)) != len(got_ids):
                    problems.append(f"{pkg}: duplicate/missing case IDs in receipt (case_ids={got_ids!r})")
                elif sorted(got_ids) != sorted(want_ids):
                    problems.append(f"{pkg}: partial execution (case_ids differ from {pkg} fixture: "
                                    f"missing={sorted(set(want_ids)-set(got_ids))} extra={sorted(set(got_ids)-set(want_ids))})")
        case_ids = r.get("case_ids")
        if isinstance(case_ids, list) and len(set(case_ids)) != len(case_ids):
            if not (track == "H" and r.get("scope_kind") == "per-package"):
                problems.append(f"{pkg}: duplicate case ID in receipt case_ids")
    extra = set(receipts) - set(reg)
    if extra:
        problems.append(f"unknown receipt IDs {sorted(str(e) for e in extra)}")
    # Lane-basis consistency: within a track, track-lane records must share
    # one lane identity; mixed identities mean a copied/foreign record.
    for track in TRACKS:
        lane_pkgs = [p for p in track_packages(track)
                     if isinstance(receipts.get(p), dict) and receipts[p].get("scope_kind") == "track-lane"]
        ids = {(receipts[p].get("lane_run_id"), receipts[p].get("lane_receipt_sha256")) for p in lane_pkgs}
        if len(ids) > 1:
            problems.append(f"track {track}: track-lane package records disagree on lane basis "
                            f"(mixed/copied lane receipts: {sorted(str(i) for i in ids)})")
        bases = {(json.dumps(receipts[p].get("command"), sort_keys=True), receipts[p].get("output_sha256"))
                 for p in lane_pkgs}
        if len(bases) > 1:
            problems.append(f"track {track}: track-lane package records disagree on lane command/output")
    # Copied-across-six: identical command+output claimed as distinct
    # per-package executions within a track is a copy, not six runs.
    for track in TRACKS:
        groups = {}
        for p in track_packages(track):
            r = receipts.get(p)
            if isinstance(r, dict) and r.get("scope_kind") == "per-package":
                key = (json.dumps(r.get("command"), sort_keys=True), r.get("output_sha256"))
                groups.setdefault(key, []).append(p)
        for _key, pkgs in sorted(groups.items(), key=lambda kv: kv[1]):
            if len(pkgs) > 1:
                problems.append(f"track {track}: copied receipt across packages {pkgs} "
                                f"(same command+output_sha claimed as per-package executions)")
    return problems


def check_lane_receipts(lanes: dict, reg=None) -> list:
    """Validate authoritative per-track lane receipts. Collects ALL problems."""
    reg = reg or registry()
    head = _git_head()
    problems = []
    if isinstance(lanes, list):
        names = [r.get("track") for r in lanes]
        dups = sorted({n for n in names if names.count(n) > 1})
        if dups:
            problems.append(f"duplicate lane receipt ID in list: {dups}")
        lanes = {r.get("track"): r for r in lanes}
    if not isinstance(lanes, dict):
        return problems + [f"lane receipts must be a dict/list, got {type(lanes).__name__}"]
    for track in TRACKS:
        r = lanes.get(track)
        if r is None:
            problems.append(f"lane {track}: missing lane receipt")
            continue
        problems.extend(_common_receipt_problems(r, f"lane {track}", track, reg, head))
        covered = r.get("packages_covered")
        if not isinstance(covered, list) or sorted(covered) != sorted(track_packages(track)) \
                or len(set(covered)) != 6:
            problems.append(f"lane {track}: partial execution (packages_covered={covered!r}, "
                            f"need exactly {track_packages(track)})")
        if track == "H":
            problems.extend(_check_h_lane(r))
        else:
            if r.get("per_package_verdicts"):
                problems.append(f"lane {track}: falsely claims per-package verdicts for a whole-lane checker")
            if r.get("subreceipts"):
                problems.append(f"lane {track}: whole-lane checker must not invent per-package subreceipts")
    extra = set(lanes) - set(TRACKS)
    if extra:
        problems.append(f"unknown lane receipt IDs {sorted(str(e) for e in extra)}")
    groups = {}
    for track, r in lanes.items():
        if isinstance(r, dict):
            groups.setdefault((json.dumps(r.get("command"), sort_keys=True), r.get("output_sha256")), []).append(track)
    for _key, tracks in sorted(groups.items(), key=lambda kv: kv[1]):
        if len(tracks) > 1:
            problems.append(f"copied lane receipt across tracks {sorted(tracks)} (same command+output_sha)")
    return problems


def _check_h_lane(r: dict) -> list:
    problems = []
    art = r.get("artifact") or {}
    if not isinstance(art, dict) or not art:
        problems.append("lane H: missing artifact binding (prepared artifact not recorded)")
    else:
        if r.get("prepare_calls") != 1:
            problems.append(f"lane H: artifact must be prepared exactly once per lane (prepare_calls={r.get('prepare_calls')!r})")
        if not _HEX64.match(art.get("source_sha256") or ""):
            problems.append("lane H: artifact source_sha256 missing/not a hash (stale/unfingerprinted artifact)")
        if not _HEX64.match(art.get("artifact_sha256") or ""):
            problems.append("lane H: artifact_sha256 missing/not a hash")
        if H_RUNNER.is_file() and art.get("runner_sha256") != sha256_file(H_RUNNER):
            problems.append("lane H: stale receipt (runner changed since artifact preparation)")
        apath = Path(art["path"]) if art.get("path") else None
        if apath is not None and not apath.is_absolute():
            apath = ROOT / apath
        if apath is None or not apath.is_file():
            problems.append(f"lane H: prepared artifact missing at aggregate time ({art.get('path')!r})")
        elif sha256_file(apath) != art.get("artifact_sha256"):
            problems.append("lane H: stale receipt (artifact bytes changed)")
    subs = r.get("subreceipts")
    if not isinstance(subs, list) or len(subs) != 6:
        problems.append(f"lane H: partial execution (subreceipts={len(subs) if isinstance(subs, list) else type(subs).__name__}, need 6, one per fixture file)")
        return problems
    seen_pkgs, seen_bases = [], []
    for s in subs:
        if not isinstance(s, dict):
            problems.append("lane H: subreceipt is not an object")
            continue
        pkg = s.get("package")
        seen_pkgs.append(pkg)
        seen_bases.append((json.dumps(s.get("command"), sort_keys=True), s.get("output_sha256")))
        if pkg not in H_FIXTURE_FILES:
            problems.append(f"lane H: subreceipt for unknown package {pkg!r}")
            continue
        want_ids = _h_fixture_ids(pkg)
        got_ids = s.get("case_ids")
        if not isinstance(got_ids, list) or len(set(got_ids)) != len(got_ids):
            problems.append(f"lane H/{pkg}: duplicate/missing case IDs")
        elif sorted(got_ids) != sorted(want_ids):
            problems.append(f"lane H/{pkg}: partial execution (case set differs from fixture)")
        want_fx = _rel(H_FIXTURE_FILES[pkg])
        if (s.get("fixture_sha256") or {}).get(want_fx) != (sha256_file(H_FIXTURE_FILES[pkg]) if H_FIXTURE_FILES[pkg].is_file() else None):
            problems.append(f"lane H/{pkg}: stale receipt (fixture digest mismatch)")
        cmd = s.get("command") or []
        if not cmd or "python" in Path(str(cmd[0])).name.lower() or not str(cmd[0]).endswith("node"):
            problems.append(f"lane H/{pkg}: fixture run was not invoked via node (command={cmd!r})")
    if sorted(str(p) for p in seen_pkgs) != sorted(H_FIXTURE_FILES):
        problems.append(f"lane H: subreceipt packages {seen_pkgs} != {sorted(H_FIXTURE_FILES)} (omitted/duplicated fixture file)")
    if len(set(seen_bases)) != len(seen_bases):
        problems.append("lane H: copied subreceipt (same command+output claimed for distinct fixture files)")
    ctrl = r.get("control") or {}
    if not isinstance(ctrl, dict) or ctrl.get("rejected") is not True:
        problems.append("lane H: altered-expectation control not recorded as rejected")
    return problems


def check_receipt_sets(lanes: dict, pkgs: dict, lane_file_sha256: dict = None, reg=None) -> list:
    """Package records + lane receipts + cross-binding between them."""
    problems = check_lane_receipts(lanes, reg=reg) + check_receipts(pkgs, reg=reg)
    if not isinstance(lanes, dict) or not isinstance(pkgs, dict):
        return problems
    for track in TRACKS:
        lane = lanes.get(track)
        if not isinstance(lane, dict):
            continue
        for pkg in track_packages(track):
            r = pkgs.get(pkg)
            if not isinstance(r, dict):
                continue
            if r.get("lane_run_id") != lane.get("lane_run_id"):
                problems.append(f"{pkg}: lane_run_id does not match lane {track} receipt (copied/foreign package record)")
            if lane_file_sha256 and track in lane_file_sha256 \
                    and r.get("lane_receipt_sha256") != lane_file_sha256[track]:
                problems.append(f"{pkg}: lane_receipt_sha256 does not match lane {track} file (copied package receipt)")
            if track == "H":
                if r.get("scope_kind") != "per-package" or r.get("individually_executed") is not True:
                    problems.append(f"{pkg}: H package record must declare per-package individual execution")
            elif r.get("scope_kind") == "per-package":
                problems.append(f"{pkg}: whole-lane track {track} package record falsely claims per-package execution")
    return problems


def load_receipt_sets(receipts_dir: Path = RECEIPTS):
    lanes, pkgs, lane_file_sha, problems = {}, {}, {}, []
    if not receipts_dir.is_dir():
        return lanes, pkgs, lane_file_sha, [f"receipt directory missing: {receipts_dir}"]
    reg = registry()
    for f in sorted(receipts_dir.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (ValueError, OSError) as e:
            problems.append(f"{f.name}: malformed receipt ({e})")
            continue
        if f.stem in TRACKS and len(f.stem) == 1:
            lanes[f.stem] = data
            lane_file_sha[f.stem] = sha256_file(f)
        elif f.stem in reg:
            pkgs[f.stem] = data
        else:
            problems.append(f"{f.name}: unknown receipt file stem {f.stem!r}")
    return lanes, pkgs, lane_file_sha, problems


def _write_lane_and_packages(track: str, lane: dict, pkg_receipts: dict) -> None:
    RECEIPTS.mkdir(parents=True, exist_ok=True)
    lane_path = RECEIPTS / f"{track}.json"
    lane_path.write_text(json.dumps(lane, indent=1, sort_keys=True), encoding="utf-8")
    file_sha = sha256_file(lane_path)
    for pkg in track_packages(track):
        r = pkg_receipts.get(pkg)
        if r is None:
            continue
        r["lane_receipt_sha256"] = file_sha
        (RECEIPTS / f"{pkg}.json").write_text(json.dumps(r, indent=1, sort_keys=True), encoding="utf-8")


# --------------------------------------------------------------------------
# Track H execution (S02): prepare once, node per fixture file
# --------------------------------------------------------------------------

def _fenced(argv: list) -> list:
    return [sys.executable, "-B", str(ROOT / "scripts/agent_deadline.py"), "job", "--"] + argv


def _run_capture(argv: list):
    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def h_node_command(node: str, artifact, fixture) -> list:
    """The ONLY way H fixtures are run: Linux Node + driver.mjs. Never Python."""
    return [str(node), str(H_DRIVER), str(artifact), str(fixture)]


def parse_h_output(output: str, expected_ids: list, exit_code: int) -> dict:
    """Strict per-fixture parse: each expected ID exactly once as a
    line-anchored PASS, no FAIL line, exactly one RESULT line == RESULT ok."""
    problems = []
    if "Traceback (most recent call last)" in output:
        problems.append("python harness error in output (Python traceback; a Python parse of JS is never a result or a control)")
    pass_ids, fail_ids, result_lines = [], [], []
    for raw in output.splitlines():
        line = raw.rstrip()
        if line.startswith("PASS "):
            pass_ids.append(line[5:].strip().split(" ")[0])
        elif line.startswith("FAIL "):
            fail_ids.append(line[5:].strip().split(" ")[0])
        elif line.startswith("RESULT "):
            result_lines.append(line.strip())
    for fid in fail_ids:
        problems.append(f"FAIL {fid} (altered/unexpected expectation on {fid})")
    dup = sorted({i for i in pass_ids if pass_ids.count(i) > 1})
    if dup:
        problems.append(f"duplicate PASS IDs {dup}")
    missing = [i for i in expected_ids if i not in pass_ids]
    if missing:
        problems.append(f"missing PASS for expected IDs {missing} (partial execution)")
    extra = [i for i in pass_ids if i not in expected_ids]
    if extra:
        problems.append(f"unexpected PASS IDs {extra}")
    if result_lines != ["RESULT ok"]:
        problems.append(f"expected exactly one 'RESULT ok' line, got {result_lines!r}")
    if exit_code != 0:
        problems.append(f"driver exit {exit_code} != 0")
    return {"problems": problems, "pass_ids": pass_ids, "fail_ids": fail_ids,
            "result_lines": result_lines, "ok": not problems}


def h_control_ok(output: str, exit_code: int, target_id: str):
    """Altered-expectation control verdict: the mutated ID, and only it,
    must FAIL under Node with a nonzero exit. A Python traceback on the
    JS driver is a harness error, never a rejected control."""
    problems = []
    if "Traceback (most recent call last)" in output:
        return False, ["python harness error (traceback in output); not a negative control"]
    pass_ids, fail_ids, result_lines = [], [], []
    for raw in output.splitlines():
        line = raw.rstrip()
        if line.startswith("PASS "):
            pass_ids.append(line[5:].strip().split(" ")[0])
        elif line.startswith("FAIL "):
            fail_ids.append(line[5:].strip().split(" ")[0])
        elif line.startswith("RESULT "):
            result_lines.append(line.strip())
    if exit_code == 0:
        problems.append("control run exited 0 (altered expectation was accepted)")
    if fail_ids != [target_id]:
        problems.append(f"control must FAIL exactly {target_id}, got FAIL ids {fail_ids}")
    if target_id in pass_ids:
        problems.append(f"control PASSed altered ID {target_id}")
    if not any(l.startswith("RESULT fail") for l in result_lines):
        problems.append(f"control lacks RESULT fail line (got {result_lines!r})")
    return (not problems), problems


def validate_h_artifact_plan(plan, runner: Path = None):
    """Validate a --prepare-artifact plan dict. Returns (problems, artifact_path, artifact_sha256)."""
    runner = runner or H_RUNNER
    problems = []
    if not isinstance(plan, dict):
        return ["artifact plan is not a JSON object"], None, None
    art = plan.get("artifact")
    if not art:
        return ["artifact plan lacks artifact path (missing artifact)"], None, None
    apath = Path(art)
    if not apath.is_absolute():
        apath = ROOT / apath
    if not apath.is_file():
        problems.append(f"prepared artifact missing: {apath}")
        return problems, apath, None
    if apath.stat().st_size == 0:
        problems.append(f"prepared artifact empty: {apath}")
    if not _HEX64.match(plan.get("source_sha256") or ""):
        problems.append("artifact plan source_sha256 missing/not a hash (cannot bind input hash)")
    if runner is not None and not runner.is_file():
        problems.append(f"runner missing: {runner}")
    return problems, apath, sha256_file(apath)


def _resolve_node():
    node = shutil.which("node")
    return node


def run_track_h() -> int:
    if sys.platform != "linux":
        print(f"BLOCKED: track H execution requires Linux/WSL under agent_deadline.py (host={sys.platform})")
        return 2
    track = "H"
    fixtures, fx_problems = load_h_fixtures()
    outputs = []          # combined lane output, in execution order
    problems = list(fx_problems)
    pkg_receipts, subreceipts, commands = {}, [], []
    artifact_info, control_info = None, None
    prepare_calls = 0
    aggregate_exit = 0

    node = _resolve_node()
    if not node:
        problems.append("node not found on PATH (Linux Node required; reported once, not a test failure pass)")
        outputs.append("FAIL H node-not-found")
        aggregate_exit = 127
    runner_sha = sha256_file(H_RUNNER) if H_RUNNER.is_file() else None
    if runner_sha is None:
        problems.append(f"runner missing {_rel(H_RUNNER)}")

    # --- prepare the artifact exactly once for this input hash ----------
    plan, artifact_path, artifact_sha = None, None, None
    prepare_output = ""
    if node and runner_sha is not None and not fx_problems:
        prepare_calls += 1
        prep_argv = [sys.executable, "-B", "scripts/conformance.py",
                     "--prepare-artifact", H_RUNNER_REL]
        commands.append(prep_argv)
        fence = _fenced(prep_argv)
        print("RUN", " ".join(fence))
        code, out, err = _run_capture(fence)
        prepare_output = out + err
        outputs.append(prepare_output)
        print(prepare_output[-4000:])
        if code != 0:
            problems.append(f"prepare-artifact failed exit={code}")
            aggregate_exit = code or 1
        else:
            plan = None
            try:
                plan = json.loads(out)
            except ValueError:
                for line in reversed(out.splitlines()):
                    try:
                        plan = json.loads(line)
                        break
                    except ValueError:
                        continue
            pp, artifact_path, artifact_sha = validate_h_artifact_plan(plan, H_RUNNER)
            problems.extend(pp)
            if pp:
                aggregate_exit = aggregate_exit or 1
            else:
                artifact_info = {
                    "path": str(artifact_path), "artifact_sha256": artifact_sha,
                    "source_sha256": plan_signed_sha(plan), "runner_sha256": runner_sha,
                    "cache_hit": plan.get("cache_hit") if isinstance(plan, dict) else None,
                    "runner": H_RUNNER_REL,
                }
    elif fx_problems:
        aggregate_exit = aggregate_exit or 1

    # --- one Node run per actual fixture file ---------------------------
    if artifact_path is not None and artifact_sha is not None and node:
        for i in range(1, 7):
            pkg = f"H0{i}"
            entry = fixtures.get(pkg)
            cmd = h_node_command(node, artifact_path, H_FIXTURE_FILES[pkg])
            commands.append(cmd)
            # Staleness guard before every use: same artifact bytes, same runner.
            now_art = sha256_file(artifact_path) if artifact_path.is_file() else None
            now_runner = sha256_file(H_RUNNER) if H_RUNNER.is_file() else None
            if now_art != artifact_sha or now_runner != runner_sha:
                problems.append(f"{pkg}: artifact/runner changed during H lane (stale artifact refused)")
                outputs.append(f"FAIL {pkg} stale-artifact")
                code, out, err = 1, "", ""
                parsed = {"problems": [f"{pkg}: stale artifact"], "ok": False, "pass_ids": []}
            else:
                fence = _fenced(cmd)
                print("RUN", " ".join(cmd))
                code, out, err = _run_capture(fence)
                combined = out + err
                outputs.append(combined)
                sys.stdout.write(out)
                if err.strip():
                    sys.stderr.write(err)
                parsed = parse_h_output(combined, entry["ids"] if entry else [], code)
                for p in parsed["problems"]:
                    problems.append(f"{pkg}: {p}")
                if code != 0:
                    aggregate_exit = aggregate_exit or code
            fx_path = H_FIXTURE_FILES[pkg]
            r = make_receipt(pkg, cmd, code if not (now_art != artifact_sha or now_runner != runner_sha) else 1,
                             outputs[-1] if outputs else "", scope_kind="per-package",
                             case_ids=entry["ids"] if entry else [],
                             artifact=artifact_info)
            # Receipt marker/exit must reflect the strict per-fixture parse,
            # not a lenient scan (control FAIL lines are not in this output).
            r["marker"] = bool(parsed["ok"])
            r["marker_line"] = "RESULT ok" if parsed["ok"] else None
            r["status"] = _status_for(code, bool(parsed["ok"]))
            pkg_receipts[pkg] = r
            subreceipts.append({
                "package": pkg, "command": cmd, "exit_code": code,
                "output_sha256": r["output_sha256"],
                "case_ids": entry["ids"] if entry else [],
                "fixture_sha256": {_rel(fx_path): sha256_file(fx_path)} if fx_path.is_file() else {},
                "marker": bool(parsed["ok"]),
            })
            print(f"{pkg}: {'PASS' if parsed['ok'] else 'FAIL'} "
                  f"({len(parsed.get('pass_ids', []))}/{len(entry['ids']) if entry else 0} case IDs)")
    else:
        # No usable artifact/node: every package still gets an honest FAIL
        # accounting record; no fixture is silently skipped.
        for i in range(1, 7):
            pkg = f"H0{i}"
            entry = fixtures.get(pkg)
            cmd = h_node_command(node or "node", artifact_path or "<missing-artifact>", H_FIXTURE_FILES[pkg])
            out = prepare_output + "\n".join(problems)
            r = make_receipt(pkg, cmd, aggregate_exit or 1, out, scope_kind="per-package",
                             case_ids=entry["ids"] if entry else [], artifact=artifact_info)
            r["marker"], r["marker_line"] = False, None
            r["status"] = "FAIL"
            pkg_receipts[pkg] = r
            subreceipts.append({
                "package": pkg, "command": cmd, "exit_code": aggregate_exit or 1,
                "output_sha256": r["output_sha256"],
                "case_ids": entry["ids"] if entry else [],
                "fixture_sha256": {_rel(H_FIXTURE_FILES[pkg]): sha256_file(H_FIXTURE_FILES[pkg])}
                                  if H_FIXTURE_FILES[pkg].is_file() else {},
                "marker": False,
            })
        if aggregate_exit == 0:
            aggregate_exit = 1

    # --- altered-expectation control through Node on the same artifact --
    if artifact_path is not None and artifact_sha is not None and node and fixtures.get("H01"):
        target = fixtures["H01"]["rows"][0]
        mutated = copy.deepcopy(target)
        ev = mutated.get("expected", {})
        if isinstance(ev.get("value"), str):
            ev["value"] = ev["value"] + "-ALTERED"
        else:
            ev = {"kind": "value", "value": str(ev.get("value")) + "-ALTERED"}
            mutated["expected"] = ev
        scratch = ROOT / ".scratch" / "core-wave6-h-control"
        scratch.mkdir(parents=True, exist_ok=True)
        mut_path = scratch / "mutated-h01.jsonl"
        mut_path.write_text(json.dumps(mutated) + "\n", encoding="utf-8")
        cmd = h_node_command(node, artifact_path, mut_path)
        commands.append(cmd)
        print("RUN", " ".join(cmd))
        code, out, err = _run_capture(_fenced(cmd))
        combined = out + err
        outputs.append(combined)
        sys.stdout.write(out)
        ok_ctrl, ctrl_problems = h_control_ok(combined, code, target["id"])
        for p in ctrl_problems:
            problems.append(f"H control ({target['id']}): {p}")
        control_info = {"target_id": target["id"], "exit_code": code,
                        "output_sha256": sha256_text(combined), "rejected": bool(ok_ctrl),
                        "problems": ctrl_problems}
        if not ok_ctrl:
            aggregate_exit = aggregate_exit or 1
    else:
        control_info = {"target_id": None, "rejected": False,
                        "problems": ["control not run (artifact/node/fixtures unavailable)"]}
        if aggregate_exit == 0:
            aggregate_exit = 1

    ok_all = not problems and aggregate_exit == 0
    if not ok_all and aggregate_exit == 0:
        aggregate_exit = 1
    for p in problems:
        print("FAIL", p)
    lane = make_lane_receipt(
        track, commands[0] if commands else [], aggregate_exit, "\n".join(outputs),
        commands=commands, subreceipts=subreceipts, artifact=artifact_info,
        control=control_info, marker=ok_all,
        marker_line="RESULT ok" if ok_all else None,
        prepare_calls=prepare_calls)
    # Bind every per-package record to this lane run (same basis as run_track).
    for pkg, r in pkg_receipts.items():
        r["lane_run_id"] = lane["lane_run_id"]
    _write_lane_and_packages(track, lane, pkg_receipts)
    print(f"track H: exit={aggregate_exit} ({'400s fence' if aggregate_exit == 124 else 'see receipts H.json + H01..H06.json'})")
    return aggregate_exit


def plan_signed_sha(plan) -> str:
    return plan.get("source_sha256") if isinstance(plan, dict) else None


def run_track(track: str) -> int:
    if track == "H":
        return run_track_h()
    if sys.platform != "linux":
        print(f"BLOCKED: track {track} execution requires Linux/WSL under agent_deadline.py (host={sys.platform})")
        return 2
    meta = TRACKS[track]
    argv = [sys.executable, "-B"] + [str(meta["checker"])] + meta["argv"][1:]
    fence = _fenced(argv)
    print("RUN", " ".join(argv))
    code, out, err = _run_capture(fence)
    combined = out + err
    sys.stdout.write(combined[-4000:])
    lane = make_lane_receipt(track, argv, code, combined)
    pkg_receipts = {}
    for pkg in track_packages(track):
        # Whole-lane basis, declared as such; no per-package execution invented.
        pkg_receipts[pkg] = make_receipt(pkg, argv, code, combined,
                                         lane_run_id=lane["lane_run_id"])
    _write_lane_and_packages(track, lane, pkg_receipts)
    result = 0 if lane["status"] == "PASS" else (code if code != 0 else 1)
    print(f"track {track}: exit={result} scope={meta['scope']!r} "
          f"({'400s fence' if code == 124 else 'see receipts ' + track + '.json'})")
    return result


# --------------------------------------------------------------------------
# Self-test (in-memory only; no Bender/Node execution)
# --------------------------------------------------------------------------

def self_test() -> int:
    fails = []

    def expect(cond, label):
        print(("PASS " if cond else "FAIL ") + label)
        if not cond:
            fails.append(label)

    reg = registry()
    head = _git_head()

    def mk(pkg, output=None, command=None, **kw):
        kw.setdefault("clean", True)
        kw.setdefault("revision", head)
        if output is None:
            output = f"PASS {pkg}-case\nRESULT ok\n"
        if command is None:
            command = [f"checker-{pkg}"]
        return make_receipt(pkg, command, kw.pop("exit_code", 0), output, reg=reg, **kw)

    def lane_pkg(tp):
        out = "fixtures valid: synthetic rows\n" if tp == "E" else "PASS lane\nRESULT ok\n"
        return {p: mk(p, output=out, command=[f"checker-{tp}"], scope_kind="track-lane")
                for p in track_packages(tp)}

    def full_lane_set():
        full = {}
        for tp in TRACKS:
            full.update(lane_pkg(tp))
        return full

    def h_perpkg_set(same=False):
        fx, _ = load_h_fixtures()
        d = {}
        for pkg in track_packages("H"):
            out = "RESULT ok\n" if same else f"PASS {pkg}\nRESULT ok\n"
            cmd = ["node", "driver.mjs", "artifact.mjs", f"W6-{pkg}.jsonl"] if not same \
                else ["node", "driver.mjs", "artifact.mjs", "W6-H01.jsonl"]
            d[pkg] = mk(pkg, output=out, command=cmd, scope_kind="per-package", case_ids=fx[pkg]["ids"])
        return d

    def full_mixed_set():
        full = {}
        for tp in TRACKS:
            if tp == "H":
                full.update(h_perpkg_set())
            else:
                full.update(lane_pkg(tp))
        return full

    # -- original controls ------------------------------------------------
    expect(validate(reg) == [], "clean registry validates")
    dup_list = [lane_pkg("A")[p] for p in track_packages("A")] + \
               [mk(p) for p in reg if p[0] != "A"] + [mk("A01")]
    expect(any("duplicate" in p for p in check_receipts(dup_list)), "duplicate-ID receipt set rejected")
    missing = copy.deepcopy(reg); del missing["B03"]; del missing["C04"]
    probs = validate(missing)
    expect(probs != [] and any("B03" in p for p in probs) and any("C04" in p for p in probs),
           "missing packages rejected (all shown, not early-exit)")
    full = full_lane_set()
    rec = copy.deepcopy(full["A01"]); rec["checker_sha256"] = "0" * 64
    stale = copy.deepcopy(full); stale["A01"] = rec
    expect(any("stale" in p for p in check_receipts(stale)), "stale receipt rejected")
    flipped = make_receipt("B01", ["x"], 0, "PASS-WRONG-BYTES", reg=reg, clean=True, revision=head)
    expect(flipped["output_sha256"] != full["B01"]["output_sha256"], "changed output bytes change receipt digest")
    expect(check_receipts({p: full[p] for p in list(full)[:47]}) != [], "incomplete receipt set rejected")
    bad_exit = copy.deepcopy(full); bad_exit["C01"] = mk("C01", output="RESULT ok\n", exit_code=1)
    expect(check_receipts(bad_exit) != [], "wrong exit rejected despite marker text")
    no_marker = copy.deepcopy(full); no_marker["D01"] = mk("D01", output="no marker here")
    expect(check_receipts(no_marker) != [], "missing marker rejected")
    timed = make_receipt("E01", ["x"], 124, "", reg=reg, clean=True, revision=head)
    expect(timed["status"] == "TIMEBOXED", "exit 124 recorded TIMEBOXED not PASS")
    expect(eval_j03({"W3-J03": {"status": "SPEC_CONFLICT", "driver": "ok"}}) == [], "sole pinned J03 SPEC_CONFLICT allowed")
    expect(eval_j03({"W3-J03": {"status": "SPEC_CONFLICT", "driver": "fail"}}) != [], "failing J03 driver never suppressed")
    expect(eval_j03({"W3-A01": {"status": "SPEC_CONFLICT"}}) != [], "non-J03 SPEC_CONFLICT rejected")

    # -- S03 marker strictness --------------------------------------------
    expect(not exact_success_marker("FAIL b01 book PASS ok got err\n"), "substring ok/PASS in failure text rejected")
    expect(not exact_success_marker("FAIL b01 PASS ok\nRESULT fail\n", "B"), "PASS inside RESULT fail text rejected")
    expect(exact_success_marker("PASS b01\nRESULT ok\n", "B"), "exact RESULT ok line earns marker")
    expect(exact_success_marker("fixtures valid: 3 rows\n", "E")
           and not exact_success_marker("fixtures valid: 3 rows\n", "B"),
           "E validate marker is scope-specific (fixtures valid: line)")
    sub = copy.deepcopy(full); sub["B01"] = mk("B01", output="FAIL book PASS ok\n", exit_code=0)
    expect(any("not PASS" in p for p in check_receipts(sub)), "receipt with substring-ok failure text rejected at exit 0")

    # -- S03 empty / dirty / stale-revision / scope / marker-line ---------
    empty = copy.deepcopy(full); empty["A01"] = mk("A01", output="")
    expect(any("empty output" in p for p in check_receipts(empty)), "empty output rejected")
    dirty = copy.deepcopy(full); dirty["A01"] = mk("A01", clean=False)
    expect(any("dirty" in p for p in check_receipts(dirty)), "dirty receipt rejected")
    oldrev = copy.deepcopy(full); oldrev["A01"] = mk("A01", revision="0" * 40)
    expect(any("stale" in p and "revision" in p for p in check_receipts(oldrev)), "stale revision rejected")
    wrongscope = copy.deepcopy(full); r = mk("B01"); r["scope"] = "compiled-bend-execution"; wrongscope["B01"] = r
    expect(any("scope" in p for p in check_receipts(wrongscope)), "wrong-scope receipt rejected (validate track not credited execution)")
    noscope = copy.deepcopy(full); r = mk("B01"); del r["scope"]; noscope["B01"] = r
    expect(any("scope" in p for p in check_receipts(noscope)), "missing explicit scope rejected")
    badline = copy.deepcopy(full); r = mk("B01"); r["marker_line"] = "FAIL book ok"; badline["B01"] = r
    expect(any("marker" in p for p in check_receipts(badline)), "tampered marker_line rejected")

    # -- S03 honest lane vs copied-per-package accounting ------------------
    expect(check_receipts(full_lane_set()) == [], "honest track-lane set accepted (declared shared basis)")
    expect(check_receipts(full_mixed_set()) == [], "honest H per-package + lane set accepted")
    copied = copy.deepcopy(full_mixed_set()); copied.update(h_perpkg_set(same=True))
    expect(any("copied" in p for p in check_receipts(copied)), "one receipt copied across six per-package records rejected")
    mixed = copy.deepcopy(full_lane_set()); r = mk("A02", output="PASS lane\nRESULT ok\n", command=["checker-A"])
    r["lane_run_id"] = "f" * 64; mixed["A02"] = r
    expect(any("lane basis" in p or "lane_run_id" in p for p in check_receipts(mixed)), "foreign/copied lane record (mixed lane_run_id) rejected")

    # -- S03 duplicate / partial -------------------------------------------
    fx, _ = load_h_fixtures()
    dupcase = copy.deepcopy(full_mixed_set())
    r = copy.deepcopy(dupcase["H01"]); r["case_ids"] = r["case_ids"] + [r["case_ids"][0]]; dupcase["H01"] = r
    expect(any("duplicate" in p for p in check_receipts(dupcase)), "duplicate case ID rejected")
    partial = copy.deepcopy(full_mixed_set())
    r = copy.deepcopy(partial["H01"]); r["case_ids"] = r["case_ids"][:-1]; partial["H01"] = r
    expect(any("partial" in p for p in check_receipts(partial)), "partial H execution (missing case ID) rejected")

    # lane receipts: honest set, partial coverage, invented per-package
    with tempfile.TemporaryDirectory() as td:
        art = Path(td) / "artifact.mjs"; art.write_text("// synthetic artifact\n", encoding="utf-8")
        art_info = {"path": str(art), "artifact_sha256": sha256_file(art),
                    "source_sha256": "a" * 64, "runner_sha256": sha256_file(H_RUNNER),
                    "cache_hit": True, "runner": H_RUNNER_REL}
        subs = [{"package": p, "command": h_node_command("node", art, H_FIXTURE_FILES[p]),
                 "exit_code": 0, "output_sha256": h_perpkg_set()[p]["output_sha256"],
                 "case_ids": fx[p]["ids"],
                 "fixture_sha256": {_rel(H_FIXTURE_FILES[p]): sha256_file(H_FIXTURE_FILES[p])},
                 "marker": True} for p in track_packages("H")]
        lanes = {}
        for tp in TRACKS:
            out = "fixtures valid: synthetic rows\n" if tp == "E" else "PASS lane\nRESULT ok\n"
            kw = {}
            if tp == "H":
                kw = dict(subreceipts=subs, artifact=art_info,
                          control={"target_id": fx["H01"]["ids"][0], "exit_code": 1, "rejected": True},
                          marker=True, marker_line="RESULT ok", prepare_calls=1)
            lanes[tp] = make_lane_receipt(tp, [f"checker-{tp}"], 0, out, revision=head, clean=True, **kw)
            lanes[tp]["_test_artifact"] = art_info if tp == "H" else None
        lane_problems = check_lane_receipts({k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")}
                                             for k, v in lanes.items()})
        expect(lane_problems == [], f"honest lane receipt set accepted {lane_problems[:2]}")
        part_lane = copy.deepcopy({k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")}
                                     for k, v in lanes.items()})
        part_lane["B"]["packages_covered"] = part_lane["B"]["packages_covered"][:5]
        expect(any("partial" in p for p in check_lane_receipts(part_lane)), "partial lane coverage rejected")
        cross = check_receipt_sets({k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")}
                                    for k, v in lanes.items()},
                                   full_lane_set(), lane_file_sha256={t: "f" * 64 for t in TRACKS})
        expect(any("lane_receipt_sha256" in p for p in cross), "package record not bound to lane file rejected (copied across six)")

        # -- S02 H artifact plan -------------------------------------------
        good_plan = {"artifact": str(art), "source_sha256": "b" * 64, "cache_hit": True}
        pp, apath, asha = validate_h_artifact_plan(good_plan)
        expect(pp == [] and apath == art and asha == sha256_file(art), "good H artifact plan accepted")
        expect(validate_h_artifact_plan({})[0] != [], "missing artifact in plan rejected")
        expect(any("missing" in p for p in validate_h_artifact_plan(
            {"artifact": str(Path(td) / "nope.mjs"), "source_sha256": "b" * 64})[0]),
            "nonexistent artifact rejected")
        expect(any("source_sha256" in p for p in validate_h_artifact_plan(
            {"artifact": str(art), "source_sha256": "short"})[0]),
            "unfingerprinted artifact (bad source hash) rejected")

    # -- S02 H fixture enumeration ------------------------------------------
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        (base / "W6-H01.jsonl").write_text(H_FIXTURE_FILES["H01"].read_text(encoding="utf-8"), encoding="utf-8")
        _, probs = load_h_fixtures(base)
        expect(any("omitted" in p and "H02" in p for p in probs), "omitted H fixture file rejected")
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        for i in range(1, 7):
            (base / f"W6-H0{i}.jsonl").write_text(
                H_FIXTURE_FILES[f"H0{i}"].read_text(encoding="utf-8"), encoding="utf-8")
        rows = (base / "W6-H02.jsonl").read_text(encoding="utf-8").splitlines()
        rows.append(rows[0]); (base / "W6-H02.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
        _, probs = load_h_fixtures(base)
        expect(any("duplicate" in p for p in probs), "duplicate H fixture ID rejected")

    # -- S02 H output parsing / altered control / python guard -------------
    ids = fx["H01"]["ids"]
    good_out = "".join(f"PASS {i}\n" for i in ids) + "RESULT ok\n"
    expect(parse_h_output(good_out, ids, 0)["ok"], "H perfect per-fixture output accepted")
    miss_out = "".join(f"PASS {i}\n" for i in ids[:-1]) + "RESULT ok\n"
    expect(parse_h_output(miss_out, ids, 0)["problems"], "H missing PASS ID rejected (partial)")
    expect(parse_h_output(good_out + f"PASS {ids[0]}\n", ids, 0)["problems"], "H duplicate PASS ID rejected")
    expect(parse_h_output(good_out + "PASS bogus-extra\n", ids, 0)["problems"], "H extra PASS ID rejected")
    alt_out = f"FAIL {ids[0]} expected altered, got ok:0000\n" + \
              "".join(f"PASS {i}\n" for i in ids[1:]) + "RESULT fail (1)\n"
    parsed_alt = parse_h_output(alt_out, ids, 1)
    expect(not parsed_alt["ok"] and any(ids[0] in p for p in parsed_alt["problems"]),
           "changed expected field rejected on the right ID")
    ok_ctrl, _ = h_control_ok(f"FAIL {ids[0]} expected x, got y\nRESULT fail (1)\n", 1, ids[0])
    expect(ok_ctrl, "altered-expectation control accepted only when mutated ID FAILs")
    bad_ctrl, _ = h_control_ok(f"PASS {ids[0]}\nRESULT ok\n", 0, ids[0])
    expect(not bad_ctrl, "altered-expectation control that PASSes rejected")
    py_err = ('Traceback (most recent call last):\n  File "driver.mjs", line 1, in <module>\n'
              'SyntaxError: invalid syntax\nRESULT fail\n')
    bad_ctrl2, probs2 = h_control_ok(py_err, 1, ids[0])
    expect(not bad_ctrl2 and any("python" in p.lower() for p in probs2),
           "Python parse error on driver.mjs never counts as negative control")
    expect(any("python" in p.lower() for p in parse_h_output(py_err, ids, 1)["problems"]),
           "Python traceback in H fixture output flagged as harness error")
    cmd = h_node_command("node", "artifact.mjs", "W6-H01.jsonl")
    expect(cmd[0] == "node" and cmd[1].endswith("driver.mjs") and "python" not in cmd[0].lower(),
           "H fixtures invoked via node driver.mjs, never sys.executable")
    expect(TRACKS["H"]["checker"] == H_DRIVER and TRACKS["H"]["scope_kind"] == "per-package",
           "track H registered as node-driver per-package scope")

    print("RESULT " + ("ok" if not fails else f"FAIL {len(fails)}"))
    return 1 if fails else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--track", choices=sorted(TRACKS))
    ap.add_argument("--package")
    ap.add_argument("--aggregate-only", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.aggregate_only:
        lanes, pkgs, lane_file_sha, problems = load_receipt_sets()
        problems = problems + check_receipt_sets(lanes, pkgs, lane_file_sha)
        for p in problems:
            print("FAIL", p)
        print("RESULT " + ("ok" if not problems else "FAIL"))
        return 1 if problems else 0
    problems = validate()
    if problems:
        for p in problems:
            print("FAIL", p)
        print("RESULT FAIL")
        return 1
    print("validate: 48 packages A01-H06, pins ok")
    if args.validate:
        print("RESULT ok")
        return 0
    if args.package:
        if args.package not in registry():
            print(f"FAIL unknown package {args.package}")
            return 1
        return run_track(args.package[0])
    if args.track:
        return run_track(args.track)
    failures = []
    for t in sorted(TRACKS):
        rc = run_track(t)
        if rc != 0:
            failures.append((t, rc))
            print(f"FAIL track {t} exit={rc} (continuing: all tracks attempted)")
    print("RESULT " + ("ok" if not failures else "FAIL"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
