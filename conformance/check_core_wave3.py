#!/usr/bin/env python3
"""Wave-3 retained runner (I2/I3 integration).

Usage:
    python -B conformance/check_core_wave3.py --validate
    python -B conformance/check_core_wave3.py --example
    python -B conformance/check_core_wave3.py --self-test
    python -B conformance/check_core_wave3.py --execution-only [--summary-out PATH]
    python -B conformance/check_core_wave3.py [--track A]

--validate is a dry structural check (no Bend runs): the explicit
144-card list, per-track registers, schema fields, pin hashes, fixture
row counts, unique row ids, and distinct-input bounds.

--example prepares the derivation artifact once and runs the I1 example
fixture.

--self-test runs deterministic failure-path tests on temporary copies
only (registers/fixtures under .scratch, never the accepted files).

The default run executes, serially and from a fresh state:
  (a) the retained baselines once (check_core_sweeps.py and
      check_coin_reservations.py), then
  (b) the frozen-ledger checks `node conformance/check_spend_freeze.mjs`
      and `node conformance/check_spend_freeze_trace.mjs`, then
  (c) every registered wave-three track A-L,
and fails closed (nonzero exit) on any incomplete, RED, BLOCKED,
HOST_ONLY or SPEC_CONFLICT card or baseline/freeze failure.  A missing
freeze file in a full run is a recorded FAIL (fail closed, never a
skip).  RED/BLOCKED cards still run their fixtures; their driver FAIL
lines are recorded, never skipped silently.  A --track run executes
only that track (plus validation), prints its limited scope, and does
not run the freeze checks or write an execution summary.

--execution-only runs exactly the same full executions as the default
run (validation, baselines, freeze checks, tracks A-L) and additionally
writes the machine-readable execution summary described below.  It
exits 0 iff validation passes, the tested revision captured fresh at
run start is clean (`dirty` is False), both baselines and both freeze
checks pass, every executed wave-three card passes its driver and
negative control with executed ids exactly equal to expected ids, all
144 expected cards are present exactly once, and the non-GREEN set is
exactly {W3-J03: SPEC_CONFLICT} (the pinned BRC-96 conflict; see
planning/brc-reviews/0096.md).  A failing W3-J03 driver or negative
control is never suppressed by that disposition.  Any other RED,
BLOCKED, HOST_ONLY, extra SPEC_CONFLICT, missing/incomplete card or
fixture, changed-count drift, dirty/unknown revision, or baseline or
freeze failure exits nonzero.  The default strict mode is unchanged:
it still exits nonzero on SPEC_CONFLICT, including W3-J03, and still
writes the receipt.  --execution-only cannot be combined with
--validate, --example, --self-test or --track; --summary-out is only
valid with --execution-only.

Execution summary schema (schema_version 1, deterministic
sorted-key JSON, written fresh at the end of an --execution-only run
to .scratch/check_core_wave3/execution-summary.json unless
--summary-out PATH overrides it; a relative PATH is resolved against
the repository root):
  {
    "schema_version": 1,
    "mode": "execution-only",
    "tested_commit": <HEAD captured fresh at run start>,
    "dirty": <bool captured fresh at run start>,
    "strict_statuses": {<register status>: <wave-card count>, ...},
    "execution": {"passed": <bool>, "failures": [<string>, ...]},
    "exceptions": [{"card": "W3-J03", "disposition": "SPEC_CONFLICT",
                    "pinned": true}],   # present iff W3-J03 has that status
    "cards": [ ... ],
    "totals": {"scenarios": <int>, "distinct_inputs": <int>,
               "cards": 144, "cards_green": <int>,
               "cards_non_green": <int>,
               "freeze_pseudo_cards": 2,
               "freeze_pseudo_cards_green": <int>,
               "expected_ids_total": <int>, "executed_ids_total": <int>},
    "commands": [<every command recorded by this run>, ...]
  }
Each wave entry in "cards" (execution order) carries: "id", "status",
"scenarios", "distinct_inputs", "fixture_sha256" (fresh SHA-256 of
each fixture file executed, keyed by repository-relative path;
null if unreadable), "controls" ({"driver": "pass"|"fail",
"negative_control": "pass"|"fail"}), "expected_ids_total" (count),
"expected_ids" (ordered fixture ids), "executed_ids" (ordered ids the
driver reported PASS for, in fixture order), and
"executed_ids_sha256".  The two freeze pseudo-cards
SPEND-FREEZE-PROBE / SPEND-FREEZE-TRACE follow the wave cards with
"kind": "freeze-pseudo-card", "exit" (null if missing),
"missing" (bool), "output_tail" (last output lines), a status of
GREEN/RED mirroring their exit, zero scenarios/ids, and
"fixture_sha256" holding the fresh hash of the .mjs file itself.
"strict_statuses" and wave totals count wave cards only.

Per-card execution resolution: entry/driver come from the register
top level, overridden by card entry_override/driver_override.  Native
cards (driver_override starting with "native:") run through
scripts/conformance.py --backend native with a JSON report; all other
cards run node <driver> <artifact> <fixture> with the artifact prepared
once per distinct entry.  Special cases forced by the registers'
routes (documented in resolve_route): W3-B03 uses the interface100
artifact/driver, W3-H07..H12 use the receive_discovery artifact (the H
driver is dual-mode by artifact exports), and W3-A12's additional
zero fixture uses the native crypto_runner lane.

Every executed run (default or --track) overwrites the machine receipt
at .scratch/check_core_wave3/receipt.json (outside the tracked tree).
"""

import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "conformance/core-sweep-3"
SCRATCH = ROOT / ".scratch/check_core_wave3"
STATUSES = {"GREEN", "RED", "BLOCKED", "HOST_ONLY", "SPEC_CONFLICT",
            "PENDING", "EXAMPLE"}
TRACKS = "ABCDEFGHIJKL"
DRIVER_TIMEOUT_S = 900          # per ESM driver invocation (sweeps precedent)
NATIVE_TIMEOUT_S = 7200         # deadlock guard only; conformance.py governs
CANON_EXCLUDE = {"id", "expected", "card", "scenario", "seed", "source"}
# H-driver rcv-mode capabilities (artifact without execute_engine).
RCV_CAPS = {"decide", "finish", "discover", "unsee", "commit",
            "can_discover", "port"}
RCV_ENTRY = "pkgs/protocols/receive_discovery.bend"
# W3-B03 route (registers/B.json): interface100 validate_request lane,
# deliberately not the B invoice adapter (see B/driver.mjs header).
B03_ENTRY = "pkgs/wallet/interface100.bend"
B03_DRIVER = "conformance/interface100_driver.mjs"
# W3-A12 additional zero fixture route (registers/A.json card route):
# native tweak-sum lane, no additional entry fields in the register.
A12_ZERO_ENTRY = "conformance/crypto_runner.bend"
A12_ZERO_DRIVER = "native:conformance.py --runner"
# The single pinned disposition --execution-only may except (W5-07).
# BRC-96 line 58 vs rows 59-60 conflict; register stays SPEC_CONFLICT.
EXECUTION_EXCEPTION_CARD = "W3-J03"
EXECUTION_EXCEPTION_DISPOSITION = "SPEC_CONFLICT"
# Frozen-ledger checks wired into every full (default/execution-only,
# non-selective) run as pseudo-cards.  Both files are REQUIRED in a
# full run: an absent file is a recorded missing-check FAIL, fail closed.
FREEZE_CHECKS = (
    ("SPEND-FREEZE-PROBE", "conformance/check_spend_freeze.mjs"),
    ("SPEND-FREEZE-TRACE", "conformance/check_spend_freeze_trace.mjs"),
)
SUMMARY_SCHEMA_VERSION = 1
EXECUTION_SUMMARY_NAME = "execution-summary.json"

FAILURES = []
RECEIPT = {}


def fresh_receipt():
    return {
        "tested_commit": None,
        "dirty": None,
        "pins": {},
        "artifacts": {},          # entry -> {source_sha256, toolchain, artifact}
        "toolchain": {"bend": None, "node": None, "python": None},
        "commands": [],
        "baselines": {},
        "freeze_checks": {},      # pseudo-id -> {path, ok, exit, missing, sha256, output_tail}
        "cards": [],              # per-card entries, in execution order
        "failures": [],
        "resource_stops": [],
        "tracks_run": [],
        "distinct_inputs_total": 0,
        "scenarios_total": 0,
    }


RECEIPT.update(fresh_receipt())


def record(ok, label, detail=""):
    print(("PASS " if ok else "FAIL ") + label + (f" {detail}" if detail else ""))
    if not ok:
        FAILURES.append(label + (f" {detail}" if detail else ""))
    return ok


# ---------------------------------------------------------------- commands

def _txt(x):
    if x is None:
        return ""
    if isinstance(x, bytes):
        return x.decode("utf-8", "replace")
    return x


def exec_cmd(argv, timeout=None):
    """Run argv (cwd=ROOT), record the command, return (exit, stdout+stderr).

    Timeouts are recorded as resource stops in the receipt and surface as
    exit 124, never as a pass.
    """
    argv = [str(a) for a in argv]
    RECEIPT["commands"].append(" ".join(argv))
    try:
        cp = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=timeout)
        return cp.returncode, cp.stdout + cp.stderr
    except subprocess.TimeoutExpired as exc:
        RECEIPT["resource_stops"].append(
            {"command": " ".join(argv), "timeout_s": timeout, "kind": "timeout"})
        return 124, _txt(exc.stdout) + _txt(exc.stderr)
    except FileNotFoundError as exc:
        return 127, f"{type(exc).__name__}: {exc}"


def git_head():
    code, out = exec_cmd(["git", "rev-parse", "HEAD"])
    return out.strip().splitlines()[0] if code == 0 and out.strip() else "unknown"


def git_dirty():
    code, out = exec_cmd(["git", "status", "--porcelain"])
    return bool(out.strip()) if code == 0 else None


_NODE_VERSION = None


def node_version():
    global _NODE_VERSION
    if _NODE_VERSION is None:
        node = shutil.which("node")
        if node:
            code, out = exec_cmd([node, "--version"])
            _NODE_VERSION = out.strip().splitlines()[0] if code == 0 else None
        else:
            _NODE_VERSION = None
    return _NODE_VERSION


# ---------------------------------------------------------------- loading

def load_json(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def load_jsonl(path):
    rows = []
    for line in (ROOT / path).read_text(encoding="utf-8").split("\n"):
        if line.strip():
            rows.append(json.loads(line))
    return rows


def dump_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def canonical_input(row):
    case = {k: v for k, v in row.items() if k not in CANON_EXCLUDE}
    return json.dumps(case, sort_keys=True, ensure_ascii=False)


def expected_card_ids():
    return [f"W3-{t}{n:02d}" for t in TRACKS for n in range(1, 13)]


# ---------------------------------------------------------------- validation

def validate_registers(registers_root=BASE / "registers", quiet=False):
    """Structural validation. Returns list of error strings."""
    errs = []
    try:
        cards_doc = load_json("conformance/core-sweep-3/cards.json")
    except Exception as exc:
        return [f"cards.json unreadable: {exc}"]
    cards = cards_doc.get("cards", [])
    ids = [c.get("id") for c in cards]
    if ids != expected_card_ids() or cards_doc.get("expected_cards") != 144:
        errs.append("cards.json is not the explicit 144-card list W3-A01..W3-L12")
    manifest = {}
    try:
        m = load_json("planning/brc-coverage.json")
        manifest = {s["number"]: s for s in m["standards"]}
    except Exception as exc:
        errs.append(f"brc-coverage.json unreadable: {exc}")
    pin_cache = {}
    seen = []
    for t in TRACKS:
        reg_path = registers_root / f"{t}.json"
        if not reg_path.exists():
            errs.append(f"register {t}: missing {reg_path}")
            continue
        try:
            reg = json.loads(reg_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errs.append(f"register {t}: unreadable {exc}")
            continue
        if reg.get("track") != t:
            errs.append(f"register {t}: track field mismatch")
        reg_cards = reg.get("cards", [])
        want = [f"W3-{t}{n:02d}" for n in range(1, 13)]
        got = [c.get("id") for c in reg_cards]
        if got != want:
            errs.append(f"register {t}: card IDs {got} != {want}")
        seen.extend(got)
        for card in reg_cards:
            cid = card.get("id", "?")
            status = card.get("status")
            if status not in STATUSES:
                errs.append(f"{cid}: bad status {status!r}")
            if status == "PENDING":
                continue
            # completed/example cards need full traceability fields
            for f in ("symbol", "route", "fixture", "expectation_source",
                      "bounds", "observed", "control"):
                if not card.get(f):
                    errs.append(f"{cid}: missing {f} for status {status}")
            if not card.get("pins"):
                errs.append(f"{cid}: missing pins for status {status}")
            for pin in card.get("pins", []):
                rel = pin.get("path", "")
                if rel not in pin_cache:
                    p = ROOT / rel
                    pin_cache[rel] = (hashlib.sha256(p.read_bytes()).hexdigest()
                                      if p.exists() else None)
                # pin sha must match coverage entry for that path, if listed
                num = next((n for n, e in manifest.items() if e.get("path") == rel), None)
                if num is None:
                    errs.append(f"{cid}: pin path {rel} not in brc-coverage.json")
                elif pin.get("sha256") != manifest[num].get("sha256"):
                    errs.append(f"{cid}: pin sha mismatch for {rel}")
                elif pin.get("sha256") != pin_cache[rel]:
                    errs.append(f"{cid}: pin sha does not match file {rel}")
                if not pin.get("lines") or not pin.get("requirements"):
                    errs.append(f"{cid}: pin {rel} missing lines/requirements")
            fx = card.get("fixture")
            scenarios = card.get("scenarios")
            if isinstance(card.get("distinct_inputs"), int) \
                    and isinstance(scenarios, int) \
                    and card["distinct_inputs"] > scenarios:
                errs.append(f"{cid}: distinct_inputs {card['distinct_inputs']} "
                            f"> scenarios {scenarios}")
            if fx:
                all_fx = [fx] + list(card.get("additional_fixtures", []))
                total_rows = 0
                card_ids = []
                card_canon = []
                for one_fx in all_fx:
                    if not (ROOT / one_fx).exists():
                        errs.append(f"{cid}: fixture missing {one_fx}")
                        continue
                    try:
                        rows = load_jsonl(one_fx)
                    except Exception as exc:
                        errs.append(f"{cid}: fixture unreadable {exc}")
                        rows = []
                    total_rows += len(rows)
                    file_ids = [r.get("id") for r in rows if isinstance(r, dict)]
                    if len(set(file_ids)) != len(file_ids):
                        errs.append(f"{cid}: duplicate row ids in {one_fx}")
                    card_ids.extend(file_ids)
                    for r in rows:
                        if not isinstance(r, dict):
                            errs.append(f"{cid}: fixture row not an object in {one_fx}")
                            continue
                        for f in ("id", "card", "scenario", "source"):
                            if f not in r:
                                errs.append(f"{cid}: fixture row missing {f}")
                                break
                        card_canon.append(canonical_input(r))
                if len(set(card_ids)) != len(card_ids):
                    errs.append(f"{cid}: duplicate row ids across fixtures")
                if isinstance(scenarios, int) and len(set(card_canon)) > scenarios:
                    errs.append(f"{cid}: computed distinct inputs "
                                f"{len(set(card_canon))} > scenarios {scenarios}")
                if total_rows != scenarios:
                    errs.append(f"{cid}: scenarios {scenarios} "
                                f"!= fixture rows {total_rows}")
            if (reg.get("entry") is None or reg.get("driver") is None) \
                    and not card.get("entry_override") \
                    and cid != "W3-B03":
                errs.append(f"{cid}: track entry/driver not set in register {t}")
    if sorted(seen) != sorted(expected_card_ids()) or len(seen) != 144:
        errs.append(f"registers cover {len(seen)} cards, expected 144 unique")
    return errs


# ---------------------------------------------------------------- artifacts

def prepare_artifact(entry, cache):
    """Prepare the ESM artifact for entry once (cache in dict, serial).

    Returns the plan dict {artifact(abs), source_sha256, toolchain,
    cache_hit}.  Raises RuntimeError on failure.
    """
    if entry in cache:
        return cache[entry]
    code, out = exec_cmd([sys.executable, "-B", "scripts/conformance.py",
                          "--prepare-artifact", entry])
    if code != 0:
        raise RuntimeError(f"prepare-artifact failed for {entry}: {out[:300]}")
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
    if plan is None or not plan.get("artifact"):
        raise RuntimeError(f"prepare-artifact returned no artifact for {entry}")
    path = Path(plan["artifact"])
    if not path.is_absolute():
        path = (ROOT / path).resolve()
    plan = dict(plan)
    plan["artifact"] = str(path)
    cache[entry] = plan
    RECEIPT["artifacts"][entry] = {
        "source_sha256": plan.get("source_sha256"),
        "toolchain": plan.get("toolchain"),
        "artifact": str(path),
    }
    if plan.get("toolchain"):
        RECEIPT["toolchain"]["bend"] = plan["toolchain"]
    return plan


def fingerprints_match(plan_a, plan_b):
    """True iff two prepare plans (or receipt artifact entries) share the
    exact source_sha256 fingerprint.  Used to detect stale artifacts:
    a receipt fingerprint that differs from a fresh prepare plan must
    invalidate reuse and force a rerun."""
    sha_a = (plan_a or {}).get("source_sha256")
    sha_b = (plan_b or {}).get("source_sha256")
    return bool(sha_a) and sha_a == sha_b


# ---------------------------------------------------------------- output parsing

def parse_out(text):
    passes, fails, result = [], [], None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("PASS "):
            passes.append(line[5:].strip())
        elif line.startswith("FAIL "):
            fails.append(line)
        elif line.startswith("RESULT "):
            result = line[7:].strip()
    return passes, fails, result


def esm_positive_ok(code, text, want_ids):
    """Exact-id positive check: exit 0, PASS ids == fixture ids in order,
    no FAIL lines, RESULT ok.  A truncated PASS list with RESULT ok, an
    unexpected skip, or a runner that crashed yet exited 0 all fail."""
    passes, fails, result = parse_out(text)
    return code == 0 and passes == list(want_ids) and not fails and result == "ok"


def esm_negative_ok(code, text, want_id):
    """Negative-control check for ESM drivers: nonzero exit, no PASS,
    RESULT fail, and exactly one FAIL line naming want_id.  A harness
    crash reported as FAIL (field=harness / threw:) never counts as a
    denial verdict."""
    passes, fails, result = parse_out(text)
    if code == 0 or passes or result != "fail" or len(fails) != 1:
        return False
    line = fails[0]
    if line != f"FAIL {want_id}" and not line.startswith(f"FAIL {want_id} "):
        return False
    if "field=harness" in line or "threw:" in line:
        return False
    return True


def native_positive_ok(report, code, want_ids):
    rep = report or {}
    fids = rep.get("fixture_ids") or []
    return (code == 0 and rep.get("pass") == len(want_ids)
            and rep.get("fail_count") == 0 and rep.get("exit_code") == 0
            and not rep.get("failures")
            and fids == list(want_ids))


def native_negative_ok(report, code, want_id):
    """Native negative control: nonzero exit, pass==0, exactly one
    failure entry naming want_id.  Generic runner aggregates that name
    no fixture id (e.g. 'runner exited with code 1') are allowed beside
    it, per the W3-A12 precedent; an entry naming any other id-like
    token is not."""
    rep = report or {}
    if code == 0 or rep.get("exit_code") == 0 or rep.get("pass") != 0:
        return False
    failures = rep.get("failures") or []
    named = [f for f in failures
             if f == want_id or f.startswith(want_id + ":") or f.startswith(want_id + " ")]
    if len(named) != 1:
        return False
    for f in failures:
        if f in named:
            continue
        if re.match(r"^[\w.-]+:", f):
            return False
    return True


# ---------------------------------------------------------------- mutation

def flip_str(s):
    if not s:
        return "X"
    return ("X" if s[0] != "X" else "Y") + s[1:]


def mutate_first_string(obj):
    """Deep copy of obj with its first string leaf's first char flipped
    (bools/ints flipped by negation/+1 so non-string leaves still change)."""
    if isinstance(obj, str):
        return flip_str(obj)
    if isinstance(obj, bool):
        return not obj
    if isinstance(obj, int):
        return obj + 1
    if isinstance(obj, list):
        if not obj:
            return ["X"]
        return [mutate_first_string(obj[0])] + copy.deepcopy(obj[1:])
    if isinstance(obj, dict):
        out = copy.deepcopy(obj)
        for k in out:
            out[k] = mutate_first_string(out[k])
            break
        return out
    return "X"


def mutate_expected(row, native):
    """Scratch copy of row with its expectation corrupted exactly once.

    ESM rows (dict with string value): expected.value -> CONTROL_WRONG.
    Native rows: first char of expected.value flipped.  Rows without a
    usable expected.value (K/L fee dicts, error dicts, E trace steps):
    flip the first string leaf of the expected object the driver FAIL
    line would name; E trace expectations live in steps[].expect, so
    the first step's expect.response.kind (else its first string leaf)
    is flipped.
    """
    m = copy.deepcopy(row)
    if "expected" in m:
        exp = m["expected"]
        if isinstance(exp, dict) and isinstance(exp.get("value"), str):
            exp = dict(exp)
            if native:
                exp["value"] = flip_str(exp["value"])
            else:
                exp["value"] = ("CONTROL_WRONG" if exp["value"] != "CONTROL_WRONG"
                                else "CONTROL_WRONGX")
            m["expected"] = exp
        else:
            m["expected"] = mutate_first_string(exp)
        return m
    steps = m.get("steps") or []
    for st in steps:
        ex = st.get("expect") if isinstance(st, dict) else None
        if isinstance(ex, dict) and ex:
            resp = ex.get("response")
            if isinstance(resp, dict) and isinstance(resp.get("kind"), str):
                ex = dict(ex)
                resp = dict(resp)
                resp["kind"] = flip_str(resp["kind"])
                ex["response"] = resp
            else:
                ex = mutate_first_string(ex)
            st["expect"] = ex
            return m
    if "ctx" in m:  # no expectation anywhere: corrupt an input leaf instead
        m["ctx"] = mutate_first_string(m["ctx"])
    return m


# ---------------------------------------------------------------- hashes

def file_sha256(path):
    """Fresh SHA-256 of a file at call time; None if missing/unreadable."""
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def ids_sha256(ids):
    payload = json.dumps(list(ids), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _is_sha256(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


# ------------------------------------------------------- execution-only mode

def _baseline_failures(baselines):
    if baselines is True:
        return []
    if baselines is False or baselines is None:
        return ["baselines: not passed"]
    if isinstance(baselines, dict):
        if not baselines:
            return ["baselines: missing (no baseline results)"]
        failures = []
        for name in sorted(baselines):
            entry = baselines[name]
            ok = entry.get("ok") if isinstance(entry, dict) else bool(entry)
            if not ok:
                failures.append(f"baseline {name}: failed")
        return failures
    return [] if baselines else ["baselines: unrecognized result"]


def _freeze_entries(freeze_checks):
    """Normalize receipt form ({id: entry}) or pseudo-card list to a dict."""
    out = {}
    if isinstance(freeze_checks, dict):
        out.update(freeze_checks)
    elif isinstance(freeze_checks, (list, tuple)):
        for entry in freeze_checks:
            if isinstance(entry, dict) and entry.get("id"):
                out[entry["id"]] = entry
    return out


def _freeze_entry_ok(entry):
    if entry is None or not isinstance(entry, dict):
        return bool(entry)
    if entry.get("missing"):
        return False
    if "ok" in entry:
        return bool(entry["ok"])
    if entry.get("status") is not None:
        return entry["status"] == "GREEN"
    controls = entry.get("controls") or {}
    return controls.get("driver") == "pass"


def _freeze_failures(freeze_checks):
    entries = _freeze_entries(freeze_checks)
    failures = []
    for pseudo, rel in FREEZE_CHECKS:
        entry = entries.get(pseudo)
        if entry is None or (isinstance(entry, dict) and entry.get("missing")):
            failures.append(f"{pseudo}: missing freeze check {rel}")
        elif not _freeze_entry_ok(entry):
            failures.append(f"{pseudo}: failed ({rel})")
    for pseudo in sorted(entries):
        if pseudo not in dict(FREEZE_CHECKS) and not _freeze_entry_ok(entries[pseudo]):
            failures.append(f"{pseudo}: unexpected freeze check failed")
    return failures


def evaluate_execution_only(*, cards, baselines, freeze_checks, dirty,
                            tested_commit, validation_ok=True,
                            extra_failures=()):
    """Pure --execution-only verdict over summary-shaped wave cards.

    Each card needs: id, status, scenarios, distinct_inputs,
    fixture_sha256, controls {driver, negative_control}, expected_ids
    and executed_ids.  Passes iff validation passed, `dirty` is False,
    tested_commit is known, baselines and both freeze checks pass,
    all 144 expected cards are present exactly once with executed ids
    exactly equal to expected ids and valid fresh fixture hashes, and
    the non-GREEN set is exactly {W3-J03: SPEC_CONFLICT}.  Returns
    {"passed", "failures", "exceptions", "strict_statuses"} with
    failures deduplicated in deterministic first-seen order.
    """
    failures = []
    strict_statuses = {}
    exceptions = []
    wave_ids = []
    for card in list(cards or []):
        cid = card.get("id", "?") if isinstance(card, dict) else "?"
        status = card.get("status") if isinstance(card, dict) else None
        key = status if isinstance(status, str) else "UNKNOWN"
        strict_statuses[key] = strict_statuses.get(key, 0) + 1
        wave_ids.append(cid)
        if cid == EXECUTION_EXCEPTION_CARD \
                and status == EXECUTION_EXCEPTION_DISPOSITION:
            exceptions.append({"card": EXECUTION_EXCEPTION_CARD,
                               "disposition": EXECUTION_EXCEPTION_DISPOSITION,
                               "pinned": True})
        elif status != "GREEN":
            failures.append(
                f"{cid}: status {status!r} is not GREEN and is not the "
                f"pinned W3-J03 SPEC_CONFLICT exception")
        expected = card.get("expected_ids") if isinstance(card, dict) else None
        executed = card.get("executed_ids") if isinstance(card, dict) else None
        if not isinstance(expected, list):
            failures.append(f"{cid}: missing expected_ids")
            expected = []
        if not isinstance(executed, list):
            failures.append(f"{cid}-driver: missing executed_ids")
        elif executed != list(expected):
            failures.append(
                f"{cid}-driver: executed_ids ({len(executed)}) != "
                f"expected_ids ({len(expected)})")
        scenarios = card.get("scenarios") if isinstance(card, dict) else None
        if not _is_int(scenarios) or scenarios != len(expected):
            failures.append(
                f"{cid}: scenarios {scenarios!r} != expected ids {len(expected)}")
        total = card.get("expected_ids_total") if isinstance(card, dict) else None
        if total is not None and total != len(expected):
            failures.append(
                f"{cid}: expected_ids_total {total!r} != expected ids {len(expected)}")
        distinct = card.get("distinct_inputs") if isinstance(card, dict) else None
        if not _is_int(distinct):
            failures.append(f"{cid}: distinct_inputs {distinct!r} is not an int")
        elif _is_int(scenarios) and distinct > scenarios:
            failures.append(
                f"{cid}: distinct_inputs {distinct} > scenarios {scenarios}")
        controls = (card.get("controls") or {}) if isinstance(card, dict) else {}
        if controls.get("driver") != "pass":
            failures.append(
                f"{cid}-driver: control={controls.get('driver')!r} != 'pass'")
        if controls.get("negative_control") != "pass":
            failures.append(
                f"{cid}-negative-control: control="
                f"{controls.get('negative_control')!r} != 'pass'")
        hashes = card.get("fixture_sha256") if isinstance(card, dict) else None
        if not isinstance(hashes, dict) or not hashes:
            failures.append(f"{cid}: missing fixture_sha256")
        else:
            for rel in sorted(hashes):
                if not _is_sha256(hashes[rel]):
                    failures.append(
                        f"{cid}: fixture {rel} hash missing/invalid "
                        f"(fresh hash required)")
    seen = set()
    duplicates = []
    for cid in wave_ids:
        if cid in seen and cid not in duplicates:
            duplicates.append(cid)
        seen.add(cid)
    if duplicates:
        failures.append("duplicate cards: " + ", ".join(sorted(duplicates)))
    expected_all = expected_card_ids()
    missing = [cid for cid in expected_all if cid not in seen]
    extra = []
    for cid in wave_ids:
        if cid not in expected_all and cid not in extra:
            extra.append(cid)
    if missing:
        failures.append("missing cards: " + ", ".join(missing))
    if extra:
        failures.append("unexpected cards: " + ", ".join(extra))
    if not exceptions:
        failures.append(
            "pinned exception W3-J03 SPEC_CONFLICT not present "
            "(exactly one required)")
    elif len(exceptions) > 1:
        failures.append("pinned exception W3-J03 SPEC_CONFLICT duplicated")
    if not validation_ok:
        failures.append("validation: failed")
    if dirty is not False:
        failures.append(
            f"tested revision dirty={dirty!r} is not False "
            "(execution-only requires a clean revision)")
    if not tested_commit or tested_commit == "unknown":
        failures.append("tested_commit missing/unknown")
    failures.extend(_baseline_failures(baselines))
    failures.extend(_freeze_failures(freeze_checks))
    for failure in extra_failures or ():
        failures.append(str(failure))
    deduped = []
    for failure in failures:
        if failure not in deduped:
            deduped.append(failure)
    return {"passed": not deduped, "failures": deduped,
            "exceptions": exceptions,
            "strict_statuses": {k: strict_statuses[k]
                                 for k in sorted(strict_statuses)}}


def _control_word(ok):
    return "pass" if ok else "fail"


def summary_card_from_receipt(card):
    neg_values = list((card.get("negative_controls") or {}).values())
    driver_ok = bool((card.get("driver_result") or {}).get("ok"))
    neg_ok = bool(neg_values) and all(
        isinstance(v, dict) and v.get("ok") for v in neg_values)
    executed = list(card.get("executed_ids") or [])
    expected = list(card.get("expected_ids") or [])
    return {
        "id": card.get("id"),
        "status": card.get("status"),
        "scenarios": card.get("scenarios"),
        "distinct_inputs": card.get("distinct_inputs"),
        "fixture_sha256": dict(card.get("fixture_sha256") or {}),
        "controls": {"driver": _control_word(driver_ok),
                     "negative_control": _control_word(neg_ok)},
        "expected_ids_total": len(expected),
        "expected_ids": expected,
        "executed_ids": executed,
        "executed_ids_sha256": ids_sha256(executed),
    }


def freeze_pseudo_card(pseudo_id, rel_path, entry):
    entry = entry if isinstance(entry, dict) else {}
    ok = _freeze_entry_ok(entry) if entry else False
    missing = bool(entry.get("missing")) if entry else True
    sha = entry.get("sha256")
    if sha is None and isinstance(entry.get("fixture_sha256"), dict):
        sha = entry["fixture_sha256"].get(rel_path)
    if sha is None and entry:
        sha = file_sha256(ROOT / rel_path)
    return {
        "id": pseudo_id,
        "kind": "freeze-pseudo-card",
        "path": rel_path,
        "status": "GREEN" if ok else "RED",
        "scenarios": 0,
        "distinct_inputs": 0,
        "fixture_sha256": {rel_path: sha},
        "controls": {"driver": _control_word(ok), "negative_control": "n/a"},
        "expected_ids_total": 0,
        "expected_ids": [],
        "executed_ids": [],
        "executed_ids_sha256": ids_sha256([]),
        "exit": entry.get("exit") if entry else None,
        "missing": missing,
        "output_tail": list(entry.get("output_tail") or []),
    }


def build_execution_summary(*, tested_commit, dirty, cards, baselines,
                            freeze_checks, commands, validation_ok=True,
                            extra_failures=(), distinct_inputs_total=None,
                            scenarios_total=None):
    """Build the schema_version-1 execution summary (pure; no file reuse).

    `tested_commit`/`dirty` are the caller's fresh run-start snapshot:
    this never reads an existing receipt or summary, so a stale receipt
    can never be reused.  `cards` are summary-shaped wave cards.
    """
    evaluation = evaluate_execution_only(
        cards=cards, baselines=baselines, freeze_checks=freeze_checks,
        dirty=dirty, tested_commit=tested_commit,
        validation_ok=validation_ok, extra_failures=extra_failures)
    freeze_map = _freeze_entries(freeze_checks)
    pseudo_cards = [freeze_pseudo_card(pseudo, rel, freeze_map.get(pseudo))
                    for pseudo, rel in FREEZE_CHECKS]
    wave = list(cards or [])
    green = sum(1 for c in wave if c.get("status") == "GREEN")
    pseudo_green = sum(1 for c in pseudo_cards if c.get("status") == "GREEN")
    scenarios_val = scenarios_total if _is_int(scenarios_total) else sum(
        c["scenarios"] for c in wave if _is_int(c.get("scenarios")))
    distinct_val = distinct_inputs_total if _is_int(distinct_inputs_total) else sum(
        c["distinct_inputs"] for c in wave if _is_int(c.get("distinct_inputs")))
    return {
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "mode": "execution-only",
        "tested_commit": tested_commit,
        "dirty": dirty,
        "strict_statuses": evaluation["strict_statuses"],
        "execution": {"passed": evaluation["passed"],
                      "failures": evaluation["failures"]},
        "exceptions": evaluation["exceptions"],
        "cards": wave + pseudo_cards,
        "totals": {
            "scenarios": scenarios_val,
            "distinct_inputs": distinct_val,
            "cards": len(wave),
            "cards_green": green,
            "cards_non_green": len(wave) - green,
            "freeze_pseudo_cards": len(pseudo_cards),
            "freeze_pseudo_cards_green": pseudo_green,
            "expected_ids_total": sum(
                len(c.get("expected_ids") or []) for c in wave),
            "executed_ids_total": sum(
                len(c.get("executed_ids") or []) for c in wave),
        },
        "commands": list(commands or []),
    }


def write_execution_summary(summary, out_path):
    path = Path(out_path)
    if not path.is_absolute():
        path = ROOT / path
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    return path


def run_freeze_checks():
    """Run both required frozen-ledger pseudo-cards (full runs only).

    Executes `node <script>` for each present file and records a FAIL
    `missing <path>` (fail closed, no execution) for an absent file.
    Returns True iff both pseudo-cards pass.
    """
    ok_all = True
    for pseudo, rel in FREEZE_CHECKS:
        path = ROOT / rel
        if not path.exists():
            RECEIPT["freeze_checks"][pseudo] = {
                "path": rel, "ok": False, "exit": None, "missing": True,
                "sha256": None, "output_tail": [f"missing {rel}"],
            }
            ok_all = record(False, pseudo, f"missing {rel}") and ok_all
            continue
        code, out = exec_cmd(["node", rel], timeout=DRIVER_TIMEOUT_S)
        ok = code == 0
        RECEIPT["freeze_checks"][pseudo] = {
            "path": rel, "ok": ok, "exit": code, "missing": False,
            "sha256": file_sha256(path),
            "output_tail": out.splitlines()[-20:],
        }
        ok_all = record(ok, pseudo, f"exit={code} {rel}") and ok_all
    return ok_all


# ---------------------------------------------------------------- execution

def resolve_route(reg, card, fixture_rel, rows):
    """(entry, driver) for one fixture lane of one card.

    Base resolution: register top level, overridden by card
    entry_override/driver_override.  Special cases required by the
    routes recorded in the registers:
      * additional fixtures use additional_entry/additional_driver
        fields when the card provides them (none do yet);
      * W3-A12's zero fixture: native crypto_runner lane (route text;
        no additional entry fields in the register);
      * W3-B03: interface100 artifact+driver (route text; the B adapter
        deliberately does not handle validate_request rows);
      * H rcv cards (capabilities decide/finish/...): the
        receive_discovery artifact with the same dual-mode H driver.
    """
    cid = card["id"]
    entry = driver = None
    if fixture_rel != card.get("fixture"):
        for k in ("additional_entry_override", "additional_entry"):
            if card.get(k):
                entry = card[k]
                break
        for k in ("additional_driver_override", "additional_driver"):
            if card.get(k):
                driver = card[k]
                break
        if cid == "W3-A12" and fixture_rel.endswith("-zero.jsonl"):
            entry, driver = A12_ZERO_ENTRY, A12_ZERO_DRIVER
    if cid == "W3-B03":
        entry, driver = B03_ENTRY, B03_DRIVER
    if entry is None:
        entry = card.get("entry_override")
    if entry is None and reg.get("track") == "H" and rows \
            and all(r.get("capability") in RCV_CAPS for r in rows):
        entry = RCV_ENTRY
    if entry is None:
        entry = reg.get("entry")
    if driver is None:
        driver = card.get("driver_override") or reg.get("driver")
    return entry, driver


def run_esm(driver, artifact, fixture_path):
    node = shutil.which("node")
    if not node:
        return 127, "node not found on PATH"
    return exec_cmd([node, driver, artifact, str(fixture_path)],
                    timeout=DRIVER_TIMEOUT_S)


def run_native(entry, fixture_path, report_path):
    report_path.parent.mkdir(parents=True, exist_ok=True)
    code, out = exec_cmd(
        [sys.executable, "-B", "scripts/conformance.py", "--runner", entry,
         "--backend", "native", "--fixtures", str(fixture_path),
         "--report", str(report_path)],
        timeout=NATIVE_TIMEOUT_S)
    report = None
    if report_path.exists():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception:
            report = None
    return code, report, out


def run_lane(entry, driver, fixture_path, rows, cache, cid, stem):
    """Execute one fixture lane positively.  Returns a result dict."""
    want = [r["id"] for r in rows]
    native = bool(driver) and driver.startswith("native:")
    res = {"fixture": str(fixture_path), "entry": entry, "driver": driver,
           "kind": "native" if native else "esm", "want": want}
    try:
        if native:
            report_path = SCRATCH / "reports" / f"{cid}-{stem}.json"
            code, report, _out = run_native(entry, fixture_path, report_path)
            ok = native_positive_ok(report, code, want)
            named = set()
            for f in (report or {}).get("failures") or []:
                tok = f.split(":")[0].strip()
                if tok in want:
                    named.add(tok)
            res.update(ok=ok, exit=code,
                       pass_count=(report or {}).get("pass", 0),
                       fail_count=(report or {}).get("fail_count"),
                       failures=(report or {}).get("failures") or [],
                       passing_ids=[i for i in want if i not in named],
                       report=str(report_path))
            if report and report.get("source_sha256"):
                RECEIPT["artifacts"][entry] = {
                    "source_sha256": report.get("source_sha256"),
                    "toolchain": report.get("toolchain"),
                    "artifact": None,
                }
                if report.get("toolchain"):
                    RECEIPT["toolchain"]["bend"] = report["toolchain"]
            res["detail"] = (f"exit={code} pass={res['pass_count']}/{len(want)} "
                             f"fail_count={res['fail_count']}")
        else:
            plan = prepare_artifact(entry, cache)
            code, text = run_esm(driver, plan["artifact"], fixture_path)
            passes, fails, result = parse_out(text)
            ok = esm_positive_ok(code, text, want)
            res.update(ok=ok, exit=code, passes=passes, fails=fails,
                       result=result, pass_count=len(passes),
                       passing_ids=[i for i in want if i in set(passes)])
            res["detail"] = (f"exit={code} pass={len(passes)}/{len(want)} "
                             f"result={result} "
                             + ("; ".join(fails[:3]) if fails else ""))
    except Exception as exc:
        res.update(ok=False, exit=None, pass_count=0, passing_ids=[],
                   detail=f"{type(exc).__name__}: {exc}"[:300])
    return res


def run_negative_control(cid, stem, entry, driver, row, cache, label_suffix):
    """Mutated-expectation control on a single scratch row."""
    native = bool(driver) and driver.startswith("native:")
    mutated = mutate_expected(row, native)
    tmp = SCRATCH / f"neg-{cid}-{stem}.jsonl"
    dump_jsonl(tmp, [mutated])
    label = f"{cid}-negative-control{label_suffix}"
    try:
        if native:
            report_path = SCRATCH / "reports" / f"neg-{cid}-{stem}.json"
            code, report, _out = run_native(entry, tmp, report_path)
            ok = native_negative_ok(report, code, row["id"])
            detail = (f"exit={code} report_failures={(report or {}).get('failures')} "
                      f"(exactly one id-naming failure + generic runner aggregate allowed)")
        else:
            plan = prepare_artifact(entry, cache)
            code, text = run_esm(driver, plan["artifact"], tmp)
            ok = esm_negative_ok(code, text, row["id"])
            _p, fails, result = parse_out(text)
            detail = f"exit={code} result={result} line={fails[0] if fails else '(none)'}"
    except Exception as exc:
        ok, detail = False, f"{type(exc).__name__}: {exc}"[:300]
    return record(ok, label, detail), ok


def run_card(reg, card, cache, global_distinct):
    cid = card["id"]
    status = card.get("status")
    fixtures = [card["fixture"]] + list(card.get("additional_fixtures", []))
    card_result = {"id": cid, "status": status, "scenarios": card.get("scenarios"),
                   "distinct_inputs": 0, "driver_result": {"ok": False, "lanes": []},
                   "negative_controls": {}, "fixture_sha256": {},
                   "expected_ids": [], "executed_ids": []}
    RECEIPT["cards"].append(card_result)
    all_rows = []
    lane_results = []
    for fx_rel in fixtures:
        stem = Path(fx_rel).stem
        card_result["fixture_sha256"][fx_rel] = file_sha256(ROOT / fx_rel)
        rows = load_jsonl(fx_rel)
        card_result["expected_ids"].extend(
            r["id"] for r in rows if isinstance(r, dict) and "id" in r)
        all_rows.extend(rows)
        entry, driver = resolve_route(reg, card, fx_rel, rows)
        label_suffix = "" if len(fixtures) == 1 else f"-{stem}"
        if not entry or not driver:
            record(False, f"{cid}-driver{label_suffix}",
                   f"unresolved entry/driver entry={entry!r} driver={driver!r}")
            lane_results.append({"fixture": fx_rel, "ok": False, "exit": None,
                                 "pass_count": 0, "passing_ids": []})
            continue
        res = run_lane(entry, driver, ROOT / fx_rel, rows, cache, cid, stem)
        card_result["executed_ids"].extend(res.get("passing_ids") or [])
        lane_results.append(res)
        card_result["driver_result"]["lanes"].append(
            {k: res.get(k) for k in ("fixture", "entry", "driver", "kind",
                                     "ok", "exit", "pass_count", "detail")})
        record(bool(res["ok"]), f"{cid}-driver{label_suffix}", res.get("detail", ""))
        # negative control: first row for GREEN lanes whose first row
        # passed; otherwise the first passing row (RED/BLOCKED cards
        # whose first row is the failing one still get a control).
        passing = [r for r in rows if r["id"] in set(res.get("passing_ids") or [])]
        if passing and (status != "GREEN" or rows and rows[0]["id"] == passing[0]["id"]):
            target = passing[0]
        elif passing:
            target = rows[0] if rows and rows[0]["id"] in set(res.get("passing_ids") or []) else passing[0]
        elif rows:
            target = rows[0]
        else:
            target = None
        if target is None or not passing:
            ok_neg = record(False, f"{cid}-negative-control{label_suffix}",
                            "no passing row to mutate (positive lane produced no PASS)")
            card_result["negative_controls"][stem] = {"ok": False, "row": None}
        else:
            _rec, ok_neg = run_negative_control(
                cid, stem, entry, driver, target, cache, label_suffix)
            card_result["negative_controls"][stem] = {"ok": ok_neg, "row": target["id"]}
    distinct = {canonical_input(r) for r in all_rows}
    global_distinct.update(distinct)
    card_result["distinct_inputs"] = len(distinct)
    card_result["driver_result"]["ok"] = bool(lane_results) and all(
        r.get("ok") for r in lane_results)
    if status != "GREEN":
        record(False, f"{cid}-status", f"register status={status}")
    return card_result


def run_track(track, cache, global_distinct):
    reg = load_json(f"conformance/core-sweep-3/registers/{track}.json")
    for card in reg.get("cards", []):
        for pin in card.get("pins", []):
            RECEIPT["pins"].setdefault(pin.get("path"), pin.get("sha256"))
    ok = True
    for card in reg.get("cards", []):
        res = run_card(reg, card, cache, global_distinct)
        ok = ok and res["driver_result"]["ok"] and card.get("status") == "GREEN"
    return ok


def run_baselines():
    code, out = exec_cmd([sys.executable, "-B", "conformance/check_core_sweeps.py"])
    ok1 = code == 0 and "RESULT ok (42 pilot + 240 sweep cases)" in out
    record(ok1, "baseline-sweeps", f"exit={code}")
    code2, out2 = exec_cmd([sys.executable, "-B", "conformance/check_coin_reservations.py"])
    ok2 = code2 == 0 and re.search(r"(?m)^PASS 91 ", out2) is not None
    record(ok2, "baseline-coin-reservations", f"exit={code2}")
    RECEIPT["baselines"] = {
        "check_core_sweeps.py": {"ok": ok1, "exit": code},
        "check_coin_reservations.py": {"ok": ok2, "exit": code2},
    }
    return ok1 and ok2


def print_summary(tracks_run, global_distinct, scenarios_total):
    counts = {}
    non_green = []
    for c in RECEIPT["cards"]:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
        if c["status"] != "GREEN":
            non_green.append(f"{c['id']}({c['status']})")
    print(f"INFO tested-revision {RECEIPT['tested_commit']} dirty={RECEIPT['dirty']}")
    print(f"INFO distinct-inputs {len(global_distinct)} scenarios {scenarios_total} "
          f"(wave3 fixtures executed by tracks {''.join(tracks_run)})")
    print("INFO card-status " + " ".join(f"{k}={counts[k]}" for k in sorted(counts)))
    if non_green:
        print("INFO non-green cards (listed separately, exit nonzero): "
              + ", ".join(non_green))


def write_receipt():
    RECEIPT["tested_commit"] = RECEIPT["tested_commit"] or git_head()
    if RECEIPT["dirty"] is None:
        RECEIPT["dirty"] = git_dirty()
    RECEIPT["toolchain"]["node"] = node_version()
    RECEIPT["toolchain"]["python"] = sys.version.split()[0]
    RECEIPT["failures"] = list(FAILURES)
    RECEIPT["distinct_inputs_total"] = RECEIPT["distinct_inputs_total"] or 0
    SCRATCH.mkdir(parents=True, exist_ok=True)
    path = SCRATCH / "receipt.json"
    path.write_text(json.dumps(RECEIPT, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return path


# ---------------------------------------------------------------- example

def run_example():
    cache = {}
    try:
        plan = prepare_artifact("pkgs/crypto/brc43_contract.bend", cache)
        code, text = run_esm("conformance/brc43_derive_driver.mjs", plan["artifact"],
                             BASE / "example/W3-A01-example.jsonl")
    except Exception as exc:
        record(False, "example", f"{type(exc).__name__}: {exc}"[:300])
        print("RESULT fail")
        return 1
    want = [f"example-a01-{i:02d}" for i in range(1, 6)]
    ok = esm_positive_ok(code, text, want)
    _p, _f, result = parse_out(text)
    record(ok, "example", f"exit={code} pass={len(_p)}/5 result={result}")
    print("RESULT " + ("ok" if ok else "fail"))
    return 0 if ok else 1


# ---------------------------------------------------------------- self-test

def self_test():
    """Deterministic failure-path tests on temporary copies only."""
    SCRATCH.mkdir(parents=True, exist_ok=True)
    ok_all = True
    cache = {}
    try:
        derive_plan = prepare_artifact("pkgs/crypto/brc43_contract.bend", cache)
    except Exception as exc:
        record(False, "self-test-prepare-derivation", str(exc)[:300])
        print("RESULT fail")
        return 1
    record(True, "self-test-prepare-derivation", "artifact prepared once, reused below")
    derive_art = derive_plan["artifact"]
    derive_driver = "conformance/brc43_derive_driver.mjs"
    example_rows = load_jsonl("conformance/core-sweep-3/example/W3-A01-example.jsonl")
    want_ids = [r["id"] for r in example_rows]

    def run_example_copy(rows):
        tmp = Path(td) / "case.jsonl"
        dump_jsonl(tmp, rows)
        return run_esm(derive_driver, derive_art, tmp)

    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        root = Path(td)
        for t in TRACKS:
            (root / f"{t}.json").write_text(
                (BASE / "registers" / f"{t}.json").read_text(encoding="utf-8"),
                encoding="utf-8")
        # removed card (register copy)
        reg = json.loads((root / "A.json").read_text(encoding="utf-8"))
        reg["cards"] = reg["cards"][:-1]
        (root / "A.json").write_text(json.dumps(reg), encoding="utf-8")
        errs = validate_registers(registers_root=root)
        ok_all = record(any("card IDs" in e for e in errs),
                        "self-test-removed-card",
                        errs[0] if errs else "not rejected") and ok_all
        # repeated ID (register copy)
        reg = json.loads((BASE / "registers/A.json").read_text(encoding="utf-8"))
        reg["cards"][1]["id"] = reg["cards"][0]["id"]
        (root / "A.json").write_text(json.dumps(reg), encoding="utf-8")
        errs = validate_registers(registers_root=root)
        ok_all = record(bool(errs), "self-test-duplicate-id",
                        errs[0] if errs else "not rejected") and ok_all
        # changed clause pin (register copy pin sha tamper)
        reg = json.loads((BASE / "registers/A.json").read_text(encoding="utf-8"))
        sha = reg["cards"][0]["pins"][0]["sha256"]
        reg["cards"][0]["pins"][0]["sha256"] = ("0" if sha[0] != "0" else "1") + sha[1:]
        (root / "A.json").write_text(json.dumps(reg), encoding="utf-8")
        errs = validate_registers(registers_root=root)
        ok_all = record(any("pin sha" in e for e in errs),
                        "self-test-changed-clause-pin",
                        errs[0] if errs else "not rejected") and ok_all

        # missing row (example fixture copy): driver output must not validate
        code, text = run_example_copy(example_rows[:-1])
        ok_all = record(not esm_positive_ok(code, text, want_ids),
                        "self-test-missing-row",
                        f"exit={code} correctly rejected") and ok_all
        # repeated ID (fixture copy)
        code, text = run_example_copy(example_rows + [copy.deepcopy(example_rows[0])])
        ok_all = record(not esm_positive_ok(code, text, want_ids),
                        "self-test-repeated-row-id",
                        f"exit={code} correctly rejected") and ok_all
        # changed expected bytes: flip sec hex -> FAIL exactly that id
        mut = copy.deepcopy(example_rows[0])
        sec = mut["expected"]["sec"]
        mut["expected"] = {**mut["expected"],
                           "sec": ("0" if sec[0] != "0" else "1") + sec[1:]}
        code, text = run_example_copy([mut])
        ok_all = record(esm_negative_ok(code, text, mut["id"]),
                        "self-test-changed-expected-bytes",
                        f"exit={code}") and ok_all
        # altered state/input: flip a priv byte -> FAIL exactly that id
        mut = copy.deepcopy(example_rows[0])
        priv = list(mut["input"]["priv"])
        priv[0] = (priv[0] + 1) % 256
        mut["input"] = {**mut["input"], "priv": priv}
        code, text = run_example_copy([mut])
        ok_all = record(esm_negative_ok(code, text, mut["id"]),
                        "self-test-altered-state",
                        f"exit={code}") and ok_all
        # swapped method: capability derive_child -> agree -> driver rejects
        mut = copy.deepcopy(example_rows[0])
        mut["capability"] = "agree"
        code, text = run_example_copy([mut])
        ok_all = record(code != 0 and not esm_positive_ok(code, text, [mut["id"]]),
                        "self-test-swapped-method",
                        f"exit={code} correctly rejected") and ok_all
        # stale artifact: artifact of a DIFFERENT entry must fail the example,
        # and the fingerprint check must flag the mismatch.
        try:
            iface_plan = prepare_artifact("pkgs/wallet/interface100.bend", cache)
            tmp = root / "case.jsonl"
            dump_jsonl(tmp, example_rows)
            code, text = run_esm(derive_driver, iface_plan["artifact"], tmp)
            stale_ok = (not esm_positive_ok(code, text, want_ids)
                        and fingerprints_match(derive_plan, derive_plan)
                        and not fingerprints_match(derive_plan, iface_plan)
                        and not fingerprints_match(
                            {"source_sha256": iface_plan["source_sha256"]}, derive_plan))
            detail = f"exit={code} derive_sha={derive_plan['source_sha256'][:8]} iface_sha={iface_plan['source_sha256'][:8] if iface_plan.get('source_sha256') else '?'}"
        except Exception as exc:
            stale_ok, detail = False, f"{type(exc).__name__}: {exc}"[:200]
        ok_all = record(stale_ok, "self-test-stale-artifact", detail) and ok_all

    # parser unit tests (synthetic strings, no Bend runs)
    unit = [
        # premature zero exit: truncated PASS list but RESULT ok + exit 0
        ("premature-zero-exit", not esm_positive_ok(
            0, "PASS a\nRESULT ok\n", ["a", "b"])),
        # truncated output: no RESULT marker at all
        ("truncated-output", not esm_positive_ok(
            0, "PASS a\nPASS b\n", ["a", "b"])),
        # unexpected skip: a middle id skipped, RESULT ok, exit 0
        ("unexpected-skip", not esm_positive_ok(
            0, "PASS a\nPASS c\nRESULT ok\n", ["a", "b", "c"])),
        # FAIL line present despite RESULT ok / exit 0
        ("fail-with-result-ok", not esm_positive_ok(
            0, "PASS a\nFAIL b want=x got=y\nRESULT ok\n", ["a", "b"])),
        # crash masquerading as denial must count as neither pass nor control
        ("crash-as-denial", not esm_positive_ok(
            1, "FAIL a field=harness got=threw: boom\nRESULT fail\n", ["a"])
         and not esm_negative_ok(
            1, "FAIL a field=harness got=threw: boom\nRESULT fail\n", "a")
         and not esm_negative_ok(
            1, "FAIL a want=X got=threw: boom\nRESULT fail\n", "a")),
        # positive controls for the parsers themselves
        ("parser-positive-controls", esm_positive_ok(
            0, "PASS a\nPASS b\nRESULT ok\n", ["a", "b"])
         and esm_negative_ok(1, "FAIL a want=CONTROL_WRONG got=ok\nRESULT fail\n", "a")
         and native_negative_ok(
            {"pass": 0, "fail_count": 2, "exit_code": 1,
             "failures": ["x: reported FAIL", "runner exited with code 1"]}, 1, "x")
         and not native_negative_ok(
            {"pass": 0, "fail_count": 2, "exit_code": 1,
             "failures": ["y: reported FAIL", "x: reported FAIL"]}, 1, "x")),
    ]
    for name, ok in unit:
        ok_all = record(bool(ok), f"self-test-{name}") and ok_all

    # execution-only logic tests (pure, on temp/synthetic metadata; no
    # additional Bend runs beyond the existing self-test executions)
    def synth_card(cid, status="GREEN", driver="pass", neg="pass",
                   executed=None, expected=None, fixture_sha256=None):
        exp = list(expected) if expected is not None else [f"{cid}-01", f"{cid}-02"]
        return {
            "id": cid, "status": status, "scenarios": len(exp),
            "distinct_inputs": len(exp),
            "fixture_sha256": fixture_sha256 if fixture_sha256 is not None else
                {f"conformance/core-sweep-3/X/{cid}.jsonl": "a" * 64},
            "controls": {"driver": driver, "negative_control": neg},
            "expected_ids_total": len(exp), "expected_ids": exp,
            "executed_ids": list(exp) if executed is None else list(executed),
        }

    def synth_cards(overrides=None):
        overrides = overrides or {}
        cards = []
        for cid in expected_card_ids():
            kwargs = dict(overrides.get(cid, {}))
            kwargs.setdefault(
                "status",
                EXECUTION_EXCEPTION_DISPOSITION
                if cid == EXECUTION_EXCEPTION_CARD else "GREEN")
            cards.append(synth_card(cid, **kwargs))
        return cards

    def synth_freeze(probe_ok=True, trace_ok=True, trace_missing=False):
        return {
            "SPEND-FREEZE-PROBE": {"ok": probe_ok, "missing": False,
                                   "sha256": "d" * 64},
            "SPEND-FREEZE-TRACE": {"ok": trace_ok, "missing": trace_missing,
                                   "sha256": None if trace_missing else "e" * 64},
        }

    def eval_exec(cards, **kw):
        args = {"baselines": True, "freeze_checks": synth_freeze(),
                "dirty": False, "tested_commit": "b" * 40, "validation_ok": True}
        args.update(kw)
        return evaluate_execution_only(cards=cards, **args)

    pinned = [{"card": "W3-J03", "disposition": "SPEC_CONFLICT", "pinned": True}]
    # (a) synthetic complete pass, sole non-GREEN is pinned J03
    res = eval_exec(synth_cards())
    ok_all = record(res["passed"] and res["exceptions"] == pinned
                    and res["strict_statuses"] == {"GREEN": 143, "SPEC_CONFLICT": 1},
                    "self-test-exec-only-j03-exception-passes",
                    f"strict={res['strict_statuses']}") and ok_all
    # exactly-one rule: J03 GREEN leaves no pinned exception -> fail closed
    res = eval_exec(synth_cards({"W3-J03": {"status": "GREEN"}}))
    ok_all = record(not res["passed"] and not res["exceptions"],
                    "self-test-exec-only-j03-green-not-exact-exception") and ok_all
    # (b) extra RED card
    res = eval_exec(synth_cards({"W3-A01": {"status": "RED"}}))
    ok_all = record(not res["passed"]
                    and any("W3-A01" in f and "RED" in f for f in res["failures"]),
                    "self-test-exec-only-extra-red-fails") and ok_all
    # (c) extra SPEC_CONFLICT card (not J03)
    res = eval_exec(synth_cards({"W3-B02": {"status": "SPEC_CONFLICT"}}))
    ok_all = record(not res["passed"]
                    and any("W3-B02" in f for f in res["failures"])
                    and res["exceptions"] == pinned,
                    "self-test-exec-only-extra-spec-conflict-fails") and ok_all
    # (d) failing J03 driver row is never suppressed by its disposition
    res = eval_exec(synth_cards(
        {"W3-J03": {"driver": "fail", "executed": ["W3-J03-01"]}}))
    ok_all = record(not res["passed"]
                    and any("W3-J03-driver" in f for f in res["failures"]),
                    "self-test-exec-only-j03-driver-failure-fails") and ok_all
    # (e) dirty (or unknown) tested revision
    res_dirty = eval_exec(synth_cards(), dirty=True)
    res_unknown = eval_exec(synth_cards(), dirty=None)
    ok_all = record(not res_dirty["passed"] and not res_unknown["passed"],
                    "self-test-exec-only-dirty-fails") and ok_all
    # missing card / baseline failure / missing freeze trace: incomplete fails
    res = eval_exec(synth_cards()[:-1])
    ok_all = record(not res["passed"]
                    and any("missing cards" in f for f in res["failures"]),
                    "self-test-exec-only-missing-card-fails") and ok_all
    res = eval_exec(synth_cards(), baselines=False)
    ok_all = record(not res["passed"]
                    and any("baselines" in f for f in res["failures"]),
                    "self-test-exec-only-baseline-failure-fails") and ok_all
    res = eval_exec(synth_cards(),
                    freeze_checks=synth_freeze(trace_ok=False, trace_missing=True))
    ok_all = record(not res["passed"]
                    and any("SPEND-FREEZE-TRACE" in f and "missing" in f
                            for f in res["failures"]),
                    "self-test-exec-only-missing-freeze-trace-fails") and ok_all
    # (f) changed/missing fixture: fresh hash changes, count drift is
    # caught by validate_registers on a temp register copy, and a null
    # fresh hash fails execution-only evaluation.  Temp copies only.
    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        root = Path(td)
        a_rows = load_jsonl("conformance/core-sweep-3/A/W3-A01.jsonl")
        fx = root / "W3-A01-copy.jsonl"
        dump_jsonl(fx, a_rows)
        hash_before = file_sha256(fx)
        mutated = copy.deepcopy(a_rows)
        mutated[0] = mutate_expected(mutated[0], False)
        dump_jsonl(fx, mutated)
        hash_after = file_sha256(fx)
        changed_hash = (_is_sha256(hash_before) and _is_sha256(hash_after)
                        and hash_before != hash_after)
        dump_jsonl(fx, a_rows[:-1])  # dropped row: count drift
        reg_root = root / "registers"
        reg_root.mkdir()
        for t in TRACKS:
            (reg_root / f"{t}.json").write_text(
                (BASE / "registers" / f"{t}.json").read_text(encoding="utf-8"),
                encoding="utf-8")
        reg = json.loads((reg_root / "A.json").read_text(encoding="utf-8"))
        reg["cards"][0]["fixture"] = str(fx)
        (reg_root / "A.json").write_text(json.dumps(reg), encoding="utf-8")
        errs = validate_registers(registers_root=reg_root)
        count_drift = any("W3-A01" in e and "scenarios" in e for e in errs)
        missing_hash = file_sha256(root / "does-not-exist.jsonl") is None
        res = eval_exec(synth_cards({"W3-J03": {"fixture_sha256": {
            "conformance/core-sweep-3/J/W3-J03.jsonl": None}}}))
        eval_rejects_null = not res["passed"]
    ok_all = record(changed_hash and count_drift and missing_hash and eval_rejects_null,
                    "self-test-exec-only-changed-or-missing-fixture",
                    f"hash_changed={changed_hash} count_drift={count_drift} "
                    f"missing_hash={missing_hash} eval_rejects={eval_rejects_null}") and ok_all
    # (g) stale receipt: summary always carries the caller's fresh
    # tested_commit/dirty snapshot (here: current HEAD), never a stale
    # receipt's values; building is deterministic.
    current_head = git_head()
    stale_receipt = {"tested_commit": "0" * 40, "dirty": True}
    summary = build_execution_summary(
        tested_commit=current_head, dirty=False, cards=synth_cards(),
        baselines=True, freeze_checks=synth_freeze(),
        commands=["node conformance/check_spend_freeze.mjs"],
        validation_ok=True)
    summary_again = build_execution_summary(
        tested_commit=current_head, dirty=False, cards=synth_cards(),
        baselines=True, freeze_checks=synth_freeze(),
        commands=["node conformance/check_spend_freeze.mjs"],
        validation_ok=True)
    pseudo_ids = [c["id"] for c in summary["cards"]
                  if c.get("kind") == "freeze-pseudo-card"]
    ok_all = record(summary["tested_commit"] == current_head
                    and summary["tested_commit"] != stale_receipt["tested_commit"]
                    and summary["dirty"] is False
                    and summary["execution"]["passed"]
                    and summary["exceptions"] == pinned
                    and pseudo_ids == ["SPEND-FREEZE-PROBE", "SPEND-FREEZE-TRACE"]
                    and summary == summary_again,
                    "self-test-exec-only-stale-receipt-not-reused",
                    f"tested_commit={str(summary['tested_commit'])[:12]}") and ok_all
    print("RESULT " + ("ok" if ok_all else "fail"))
    return 0 if ok_all else 1


# ---------------------------------------------------------------- main

def parse_summary_args(argv):
    """(execution_only, summary_out_path, error_or_None)."""
    execution_only = "--execution-only" in argv
    summary_out = SCRATCH / EXECUTION_SUMMARY_NAME
    if argv.count("--execution-only") > 1:
        return execution_only, summary_out, "--execution-only given more than once"
    if execution_only and any(f in argv for f in
                              ("--validate", "--example", "--self-test", "--track")):
        return (execution_only, summary_out,
                "--execution-only cannot combine with --validate/--example/"
                "--self-test/--track")
    if "--summary-out" in argv:
        if not execution_only:
            return execution_only, summary_out, "--summary-out requires --execution-only"
        if argv.count("--summary-out") > 1:
            return execution_only, summary_out, "--summary-out given more than once"
        i = argv.index("--summary-out")
        if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
            return execution_only, summary_out, "--summary-out needs a PATH"
        summary_out = Path(argv[i + 1])
        if not summary_out.is_absolute():
            summary_out = ROOT / summary_out
    return execution_only, summary_out, None


def main(argv):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    execution_only, summary_out, summary_err = parse_summary_args(argv)
    if summary_err:
        print(f"FAIL usage: {summary_err}", file=sys.stderr)
        return 2
    if "--validate" in argv:
        errs = validate_registers()
        for e in errs:
            print("FAIL " + e)
        print("RESULT " + ("ok" if not errs else f"fail ({len(errs)} errors)"))
        return 1 if errs else 0
    if "--example" in argv:
        return run_example()
    if "--self-test" in argv:
        return self_test()
    tracks = TRACKS
    selective = False
    if "--track" in argv:
        i = argv.index("--track")
        tracks = argv[i + 1] if i + 1 < len(argv) else ""
        if tracks not in TRACKS or len(tracks) != 1:
            print("FAIL usage: --track needs one of A-L", file=sys.stderr)
            return 2
        selective = True
        print(f"INFO selective run: track {tracks} only (limited scope)")
    RECEIPT.update(fresh_receipt())
    RECEIPT["tracks_run"] = list(tracks)
    RECEIPT["tested_commit"] = git_head()
    RECEIPT["dirty"] = git_dirty()
    errs = validate_registers()
    if errs:
        for e in errs:
            print("FAIL " + e)
        FAILURES.extend(errs)
        write_receipt()
        if execution_only:
            summary = build_execution_summary(
                tested_commit=RECEIPT.get("tested_commit"), dirty=RECEIPT.get("dirty"),
                cards=[], baselines=RECEIPT.get("baselines") or {},
                freeze_checks=RECEIPT.get("freeze_checks") or {},
                commands=RECEIPT["commands"], validation_ok=False,
                extra_failures=list(errs), distinct_inputs_total=0,
                scenarios_total=0)
            written = write_execution_summary(summary, summary_out)
            print(f"INFO execution-only summary {written} passed=False")
        print("RESULT fail (validation)")
        return 1
    if not selective:
        run_baselines()
        run_freeze_checks()
    cache = {}
    global_distinct = set()
    scenarios_total = 0
    for t in tracks:
        run_track(t, cache, global_distinct)
    for c in RECEIPT["cards"]:
        if isinstance(c.get("scenarios"), int):
            scenarios_total += c["scenarios"]
    RECEIPT["distinct_inputs_total"] = len(global_distinct)
    RECEIPT["scenarios_total"] = scenarios_total
    print_summary(list(tracks), global_distinct, scenarios_total)
    write_receipt()
    if execution_only:
        j03_status_failure = (
            f"{EXECUTION_EXCEPTION_CARD}-status register "
            f"status={EXECUTION_EXCEPTION_DISPOSITION}")
        extra_failures = [f for f in FAILURES if f != j03_status_failure]
        summary = build_execution_summary(
            tested_commit=RECEIPT.get("tested_commit"), dirty=RECEIPT.get("dirty"),
            cards=[summary_card_from_receipt(c) for c in RECEIPT["cards"]],
            baselines=RECEIPT.get("baselines") or {},
            freeze_checks=RECEIPT.get("freeze_checks") or {},
            commands=RECEIPT["commands"], validation_ok=True,
            extra_failures=extra_failures,
            distinct_inputs_total=RECEIPT.get("distinct_inputs_total"),
            scenarios_total=RECEIPT.get("scenarios_total"))
        written = write_execution_summary(summary, summary_out)
        passed = summary["execution"]["passed"]
        print(f"INFO execution-only summary {written} passed={passed}")
        if passed:
            print("RESULT ok")
            return 0
        print(f"RESULT fail ({len(summary['execution']['failures'])} failures)")
        return 1
    if not FAILURES:
        print("RESULT ok")
        return 0
    print(f"RESULT fail ({len(FAILURES)} failures)")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
