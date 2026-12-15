#!/usr/bin/env python3
"""Wave-3 retained runner (I1 skeleton; completed by I2/I3 integration).

Usage:
    python -B conformance/check_core_wave3.py --validate
    python -B conformance/check_core_wave3.py --example
    python -B conformance/check_core_wave3.py [--track A]
    python -B conformance/check_core_wave3.py --self-test

--validate is a dry structural check (no Bend runs): the explicit
144-card list, per-track registers, schema fields, pin hashes, and
fixture row counts.  --example prepares the derivation artifact once
and runs the I1 example fixture.  The default/track runs execute every
registered fixture through its track driver (artifact prepared once
per entry, serially), plus a CONTROL_WRONG mutation control per card,
and fail closed on any incomplete/red/blocked card.
"""

import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "conformance/core-sweep-3"
SCRATCH = ROOT / ".scratch/check_core_wave3"
STATUSES = {"GREEN", "RED", "BLOCKED", "HOST_ONLY", "SPEC_CONFLICT",
            "PENDING", "EXAMPLE"}
FAILures = []


def record(ok, label, detail=""):
    print(("PASS " if ok else "FAIL ") + label + (f" {detail}" if detail else ""))
    if not ok:
        FAILures.append(label)
    return ok


def load_json(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def load_jsonl(path):
    rows = []
    for line in (ROOT / path).read_text(encoding="utf-8").split("\n"):
        if line.strip():
            rows.append(json.loads(line))
    return rows


def expected_card_ids():
    return [f"W3-{t}{n:02d}" for t in "ABCDEFGHIJKL" for n in range(1, 13)]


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
    for t in "ABCDEFGHIJKL":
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
            if fx:
                if not (ROOT / fx).exists():
                    errs.append(f"{cid}: fixture missing {fx}")
                else:
                    try:
                        rows = load_jsonl(fx)
                    except Exception as exc:
                        errs.append(f"{cid}: fixture unreadable {exc}")
                        rows = []
                    if len(rows) != card.get("scenarios"):
                        errs.append(f"{cid}: scenarios {card.get('scenarios')} "
                                    f"!= fixture rows {len(rows)}")
                    for r in rows:
                        for f in ("id", "card", "scenario", "source"):
                            if f not in r:
                                errs.append(f"{cid}: fixture row missing {f}")
                                break
            if reg.get("entry") is None or reg.get("driver") is None:
                errs.append(f"{cid}: track entry/driver not set in register {t}")
    if sorted(seen) != sorted(expected_card_ids()) or len(seen) != 144:
        errs.append(f"registers cover {len(seen)} cards, expected 144 unique")
    return errs


def prepare_artifact(entry):
    cp = subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", entry],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if cp.returncode != 0:
        raise RuntimeError(f"prepare-artifact failed for {entry}")
    try:
        plan = json.loads(cp.stdout)
    except ValueError:
        plan = json.loads(cp.stdout.strip().splitlines()[-1])
    path = Path(plan["artifact"])
    return str(path if path.is_absolute() else (ROOT / path).resolve())


def run_driver(driver, artifact, fixture_path):
    node = shutil.which("node")
    cp = subprocess.run([node, driver, artifact, str(fixture_path)], cwd=ROOT,
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=900)
    return cp.returncode, cp.stdout + cp.stderr


def parse_out(text):
    passes, fails, result = [], [], None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("PASS "):
            passes.append(line[5:])
        elif line.startswith("FAIL "):
            fails.append(line)
        elif line.startswith("RESULT "):
            result = line[7:]
    return passes, fails, result


def run_example():
    artifact = prepare_artifact("pkgs/crypto/brc43_contract.bend")
    code, text = run_driver("conformance/brc43_derive_driver.mjs", artifact,
                            BASE / "example/W3-A01-example.jsonl")
    passes, fails, result = parse_out(text)
    want = [f"example-a01-{i:02d}" for i in range(1, 6)]
    ok = code == 0 and passes == want and not fails and result == "ok"
    record(ok, "example", f"exit={code} pass={len(passes)}/5 result={result}")
    print("RESULT " + ("ok" if ok else "fail"))
    return 0 if ok else 1


def run_track(track, artifacts):
    reg = load_json(f"conformance/core-sweep-3/registers/{track}.json")
    entry, driver = reg.get("entry"), reg.get("driver")
    if not entry or not driver:
        return record(False, f"track-{track}", "entry/driver not set")
    if entry not in artifacts:
        artifacts[entry] = prepare_artifact(entry)
    artifact = artifacts[entry]
    all_ok = True
    for card in reg["cards"]:
        cid = card["id"]
        if card["status"] != "GREEN":
            all_ok = record(False, cid, f"status={card['status']}") and all_ok
            continue
        fx = ROOT / card["fixture"]
        rows = load_jsonl(card["fixture"])
        want = [r["id"] for r in rows]
        code, text = run_driver(driver, artifact, fx)
        passes, fails, result = parse_out(text)
        ok = code == 0 and passes == want and not fails and result == "ok"
        all_ok = record(ok, cid + "-driver",
                        f"exit={code} pass={len(passes)}/{len(want)} result={result} "
                        + ("; ".join(fails[:3]) if fails else "")) and all_ok
        # mutation control: first row expected -> CONTROL_WRONG
        if rows and isinstance(rows[0].get("expected"), dict) and "value" in rows[0]["expected"]:
            mut = copy.deepcopy(rows[0])
            orig = mut["expected"]["value"]
            mut["expected"] = {**mut["expected"], "value": "CONTROL_WRONG"}
            tmp = SCRATCH / f"neg-{cid}.jsonl"
            tmp.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(mut, ensure_ascii=False) + "\n", encoding="utf-8")
            code2, text2 = run_driver(driver, artifact, tmp)
            _, fails2, result2 = parse_out(text2)
            want_line = f"FAIL {want[0]} want=CONTROL_WRONG got={orig}"
            ok2 = code2 == 1 and fails2 == [want_line] and result2 == "fail"
            all_ok = record(ok2, cid + "-negative-control",
                            f"line={fails2[0] if fails2 else '(none)'}") and all_ok
    return all_ok


def self_test():
    # Removed-card style tests on temporary copies of register data.
    import tempfile
    ok_all = True
    with tempfile.TemporaryDirectory(dir=SCRATCH if SCRATCH.exists() else None) as td:
        SCRATCH.mkdir(parents=True, exist_ok=True)
        root = Path(td)
        # copy registers
        for t in "ABCDEFGHIJKL":
            (root / f"{t}.json").write_text(
                (BASE / "registers" / f"{t}.json").read_text(encoding="utf-8"),
                encoding="utf-8")
        # removed card
        reg = json.loads((root / "A.json").read_text(encoding="utf-8"))
        reg["cards"] = reg["cards"][:-1]
        (root / "A.json").write_text(json.dumps(reg), encoding="utf-8")
        errs = validate_registers(registers_root=root)
        ok_all = record(any("card IDs" in e for e in errs),
                        "self-test-removed-card", errs[0] if errs else "not rejected") and ok_all
        # duplicate id
        reg = json.loads((BASE / "registers/A.json").read_text(encoding="utf-8"))
        reg["cards"][1]["id"] = reg["cards"][0]["id"]
        (root / "A.json").write_text(json.dumps(reg), encoding="utf-8")
        errs = validate_registers(registers_root=root)
        ok_all = record(bool(errs), "self-test-duplicate-id",
                        errs[0] if errs else "not rejected") and ok_all
    print("RESULT " + ("ok" if ok_all else "fail"))
    return 0 if ok_all else 1


def main(argv):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    if "--validate" in argv:
        errs = validate_registers()
        for e in errs:
            print("FAIL " + e)
        print("RESULT " + ("ok" if not errs else f"fail ({len(errs)} errors)"))
        if errs:
            print(f"INFO pending cards are allowed in --validate only if marked PENDING")
        return 1 if errs else 0
    if "--example" in argv:
        return run_example()
    if "--self-test" in argv:
        return self_test()
    tracks = "ABCDEFGHIJKL"
    if "--track" in argv:
        i = argv.index("--track")
        tracks = argv[i + 1] if i + 1 < len(argv) else ""
        if tracks not in "ABCDEFGHIJKL" or len(tracks) != 1:
            print("FAIL usage: --track needs one of A-L", file=sys.stderr)
            return 2
        print(f"INFO selective run: track {tracks} only (limited scope)")
    errs = validate_registers()
    if errs:
        for e in errs:
            print("FAIL " + e)
        print("RESULT fail (validation)")
        return 1
    artifacts = {}
    ok = True
    for t in tracks:
        ok = run_track(t, artifacts) and ok
    if not FAILures:
        print("RESULT ok")
        return 0
    print(f"RESULT fail ({len(FAILures)} failures)")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
