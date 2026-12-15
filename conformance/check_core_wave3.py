#!/usr/bin/env python3
"""Wave-3 retained runner (I2/I3 integration).

Usage:
    python -B conformance/check_core_wave3.py --validate
    python -B conformance/check_core_wave3.py --example
    python -B conformance/check_core_wave3.py --self-test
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
  (b) every registered wave-three track A-L,
and fails closed (nonzero exit) on any incomplete, RED, BLOCKED,
HOST_ONLY or SPEC_CONFLICT card or baseline failure.  RED/BLOCKED cards
still run their fixtures; their driver FAIL lines are recorded, never
skipped silently.  A --track run executes only that track (plus
validation) and prints its limited scope.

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
                   "negative_controls": {}}
    RECEIPT["cards"].append(card_result)
    all_rows = []
    lane_results = []
    for fx_rel in fixtures:
        stem = Path(fx_rel).stem
        rows = load_jsonl(fx_rel)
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
    print("RESULT " + ("ok" if ok_all else "fail"))
    return 0 if ok_all else 1


# ---------------------------------------------------------------- main

def main(argv):
    SCRATCH.mkdir(parents=True, exist_ok=True)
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
        print("RESULT fail (validation)")
        return 1
    if not selective:
        run_baselines()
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
    if not FAILURES:
        print("RESULT ok")
        return 0
    print(f"RESULT fail ({len(FAILURES)} failures)")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
