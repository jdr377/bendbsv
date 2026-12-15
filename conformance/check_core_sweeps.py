#!/usr/bin/env python3
"""Retained runner for the Bend core pilot + sweep 2 (EMBER-SWEEP-2 I1).

Single reproducible command, from the repository root:

    python -B conformance/check_core_sweeps.py

Works without pre-existing scratch files (creates .scratch/check_core_sweeps/).
Reuses the repository compiler cache via scripts/conformance.py
--prepare-artifact, preparing each Bend entry once, serially.

The runner fails closed: it exits nonzero on stale pins, missing/extra/
duplicate rows, seed-field drift, frozen-matrix mismatches, driver
FAILs, missing seed/negative controls, or partial output.  No red case
is hidden behind an allowlist.

Failure-path self-tests (temporary copies only; accepted files untouched):

    python -B conformance/check_core_sweeps.py --self-test-failure-paths
"""

import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = ROOT / ".scratch" / "check_core_sweeps"
INTERFACE_SEEDS = "conformance/fixtures/interface100/fixtures.jsonl"
DERIVE_SEEDS = "conformance/fixtures/brc43-derive/fixtures.jsonl"
INTERFACE_DRIVER = "conformance/interface100_driver.mjs"
DERIVE_DRIVER = "conformance/brc43_derive_driver.mjs"
INTERFACE_ENTRY = "pkgs/wallet/interface100.bend"
DERIVE_ENTRY = "pkgs/crypto/brc43_contract.bend"

ALLOW = ("PermitAuthorized/pubkey:"
         "029f3c8da8c78e3eae001ab664680d0f0aff2da3320eac3eefd58aba293995d899")
DENY = "PermitDenied/error:ERR_PERMISSION_DENIED"

P_ACCEPT = ["abcde", "  ABCDE  ", "abc 1", "a1 b2"]
P_REJECT = ["abcd", "abc  def", "abc-d", "hello protocol"]
K_ACCEPT = ["a", "a" * 800, "\u00e9" * 400, "\U0001F600" * 200, "test-key-9"]
K_REJECT = ["", "a" * 801, "\u00e9" * 400 + "a"]
L_VALUES = [0, 1, 2, 3, 4, 255, 256, 4294967295]
DESC_LENGTHS = [5, 6, 1999, 2000, 0, 1, 4, 2001]
KEY_IDS_27 = ["a", "A", " a", "a ", "x-y", "\u00e9", "e\u0301", "\U0001F600"]
SUFFIXES_29 = ["a", "A", " ", "-", "0", "\u00e9", "e\u0301", "\U0001F600"]
NAMES_23 = ["SECURE CHAT", "Secure Chat", " secure chat", "secure chat ",
            "  SECURE CHAT  ", "sEcUrE cHaT", " SECURE chat ", "secure CHAT"]
NAMES_24 = ["secure chats", "secure chat 1", "secure chat2", "secure cat",
            "securechat", "insecure chat", "secure chat extra", "other chat"]
ORIGINS_25 = [f"app{i}.example" for i in range(1, 9)]
HMAC_ACCEPT = [[0] * 32, [255] * 32, list(range(32))]
HMAC_REJECT = [[7] * n for n in (0, 1, 31, 33, 64)]

PILOT_FILES = {
    "E2": ("conformance/core-pilot/e2-protocol.jsonl", [
        "e2-protocol-801-accept-abcde",
        "e2-protocol-802-accept-padded-uppercase-abcde",
        "e2-protocol-803-accept-abc-space-1",
        "e2-protocol-804-accept-a400",
        "e2-protocol-805-accept-specific-linkage-revelation-430",
        "e2-protocol-806-reject-abcd-too-short",
        "e2-protocol-807-reject-abc-double-space-def",
        "e2-protocol-808-reject-abc-hyphen-d",
        "e2-protocol-809-reject-hello-protocol-suffix",
        "e2-protocol-810-reject-a401",
        "e2-protocol-811-reject-specific-linkage-revelation-431",
    ]),
    "E3": ("conformance/core-pilot/e3-key-id.jsonl", [
        "e3-key-id-1byte-ascii-accept",
        "e3-key-id-800bytes-ascii-accept",
        "e3-key-id-800bytes-utf8-e-x400-accept",
        "e3-key-id-800bytes-utf8-e-x399-ab-accept",
        "e3-key-id-0bytes-empty-reject",
        "e3-key-id-801bytes-ascii-reject",
        "e3-key-id-801bytes-utf8-e-x400-a-reject",
    ]),
    "E4": ("conformance/core-pilot/e4-description.jsonl", [
        "e4-description-801-len5",
        "e4-description-801-len2000",
        "e4-description-801-len4",
        "e4-description-801-len2001",
    ]),
    "E5": ("conformance/core-pilot/e5-limits.jsonl", [
        "e5-limits-listactions-n1",
        "e5-limits-listactions-n10",
        "e5-limits-listactions-n10000",
        "e5-limits-listactions-n0",
        "e5-limits-listactions-n10001",
        "e5-limits-listoutputs-n1",
        "e5-limits-listoutputs-n10",
        "e5-limits-listoutputs-n10000",
        "e5-limits-listoutputs-n0",
        "e5-limits-listoutputs-n10001",
    ]),
}
E1_IDS = ([f"published-private-{i}" for i in range(5)]
          + [f"published-public-{i}" for i in range(5)])

FAILURES = []


def record(ok, label, detail=""):
    print(("PASS " if ok else "FAIL ") + label + (f" {detail}" if detail else ""))
    if not ok:
        FAILURES.append(label + (f" {detail}" if detail else ""))
    return ok


def load_jsonl(path):
    raw = (ROOT / path).read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{path}: BOM present")
    if b"\r" in raw:
        raise ValueError(f"{path}: CR present (LF required)")
    rows = []
    for line in raw.decode("utf-8").split("\n"):
        if line.strip() == "":
            continue
        rows.append(json.loads(line))
    return rows


def dump_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(
        json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows
    )
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def get_path(obj, path):
    cur = obj
    for part in path:
        cur = cur[part]
    return cur


def set_path(obj, path, value):
    cur = obj
    for part in path[:-1]:
        cur = cur[part]
    cur[path[-1]] = value


# ---------------------------------------------------------------- frozen matrix

def bts(s):
    return list(s.encode("utf-8"))


def card_specs(derive_by_id, iface_by_id):
    """Independent frozen matrix. Returns {card_no: spec}."""
    specs = {}

    def add(no, seed, capability, kind, path, values, expected, fragments,
            extra=None):
        specs[no] = {
            "file": f"conformance/core-sweep-2/s{no:02d}.jsonl",
            "seed": seed, "capability": capability, "kind": kind,
            "path": path, "values": values, "expected": expected,
            "fragments": fragments, "extra": extra or {},
        }

    groups = [
        (1, "crypto-encrypt-valid", "BRC-0100-R031", "1073", "1098"),
        (4, "crypto-createhmac-valid", "BRC-0100-R033", "1127", "1152"),
        (7, "crypto-verifyhmac-valid", "BRC-0100-R034", "1154", "1181"),
        (10, "crypto-createsignature-valid-data", "BRC-0100-R035", "1183", "1210"),
        (13, "crypto-verifysignature-valid", "BRC-0100-R036", "1212", "1243"),
        (16, "crypto-reveal-specific-valid", "BRC-0100-R030", "1039", "1071"),
    ]
    p_frag = ["BRC-0043-R009", "ReferenceRepos/BRCs/key-derivation/0043.md", "45", "52"]
    k_frag = ["BRC-0043-R017", "ReferenceRepos/BRCs/key-derivation/0043.md", "54", "57",
              "BRC-0100-R020", "ReferenceRepos/BRCs/wallet/0100.md", "357", "360"]
    for base, seed, req, lo, hi in groups:
        meth = [req, "ReferenceRepos/BRCs/wallet/0100.md", lo, hi]
        add(base, seed, "validate_request", "P",
            ("input", "args", "protocolID", "name"),
            [bts(s) for s in P_ACCEPT + P_REJECT],
            ["ok"] * 4 + ["fail:Invalid"] * 4, meth + p_frag)
        add(base + 1, seed, "validate_request", "K",
            ("input", "args", "keyID"),
            K_ACCEPT + K_REJECT,
            ["ok"] * 5 + ["fail:Invalid"] * 3, meth + k_frag)
        add(base + 2, seed, "validate_request", "L",
            ("input", "args", "protocolID", "security"),
            L_VALUES,
            ["ok"] * 3 + ["fail:Invalid"] * 5, meth)

    desc_exp = ["ok"] * 4 + ["fail:Invalid"] * 4
    add(19, "actions-create-valid", "validate_request", "DESC19",
        ("input", "args", "inputs", "value", 0, "inputDescription"),
        ["a" * n for n in DESC_LENGTHS], desc_exp,
        ["BRC-0100-R021", "ReferenceRepos/BRCs/wallet/0100.md", "701"])
    add(20, "actions-create-valid", "validate_request", "DESC20",
        ("input", "args", "outputs", "value", 0, "outputDescription"),
        ["a" * n for n in DESC_LENGTHS], desc_exp,
        ["BRC-0100-R021", "ReferenceRepos/BRCs/wallet/0100.md", "707"])
    add(21, "actions-internalize-valid-payment", "validate_request", "DESC21",
        ("input", "args", "description"),
        ["a" * n for n in DESC_LENGTHS], desc_exp,
        ["BRC-0100-R025", "ReferenceRepos/BRCs/wallet/0100.md", "912"])
    add(22, "crypto-verifyhmac-valid", "validate_request", "HMAC",
        ("input", "args", "hmac"),
        HMAC_ACCEPT + HMAC_REJECT,
        ["ok"] * 3 + ["fail:Invalid"] * 5,
        ["BRC-0100-R034", "ReferenceRepos/BRCs/wallet/0100.md", "1154", "1181",
         "BRC-0056-R007", "ReferenceRepos/BRCs/wallet/0056.md", "57"])

    pol_frag = ["BRC-0043-R004", "BRC-0043-R005",
                "ReferenceRepos/BRCs/key-derivation/0043.md", "37", "39",
                "BRC-0043-R009", "BRC-0043-R015", "45", "52",
                "BRC-0100-R019", "ReferenceRepos/BRCs/wallet/0100.md", "333", "339",
                "BRC-0100-R028", "982", "1009"]
    add(23, "engine-policy-level2", "engine_policy", "POL23",
        ("input", "args", "protocolID", "value", "name"),
        [bts(s) for s in NAMES_23], [ALLOW] * 8, pol_frag)
    add(24, "engine-policy-level2", "engine_policy", "POL24",
        ("input", "args", "protocolID", "value", "name"),
        [bts(s) for s in NAMES_24], [DENY] * 8, pol_frag)
    add(25, "engine-policy-level2", "engine_policy", "POL25",
        ("policy", "originator"),
        [bts(s) for s in ORIGINS_25], [DENY] * 8, pol_frag)

    # Card 26 peers: public 0-4 then private 0-4, first 8 unique != request peer.
    seed26 = iface_by_id["engine-policy-level2"]
    request_peer = get_path(seed26, ("input", "args", "counterparty", "value", "sec"))
    peers = []
    peer_src = []
    for idx in list(range(5)):
        cid = f"published-public-{idx}"
        sec = derive_by_id[cid]["input"]["counterparty"]["sec"]
        if sec != request_peer and sec not in peers:
            peers.append(sec); peer_src.append(cid)
    for idx in range(5):
        if len(peers) == 8:
            break
        cid = f"published-private-{idx}"
        sec = derive_by_id[cid]["input"]["counterparty"]["sec"]
        if sec != request_peer and sec not in peers:
            peers.append(sec); peer_src.append(cid)
    add(26, "engine-policy-level2", "engine_policy", "POL26",
        ("policy", "grants", 0, "token", "scope", "counterparty", "key"),
        peers, [DENY] * 8,
        pol_frag + ["BRC-0042-R020", "BRC-0042-R019",
                    "ReferenceRepos/BRCs/key-derivation/0042.md", "116", "81"],
        extra={"peer_sources": peer_src})

    key_frag = ["BRC-0043-R017", "ReferenceRepos/BRCs/key-derivation/0043.md", "54", "57"]
    add(27, "agree-explicit", "agree", "KEYID27",
        ("input", "keyId"), KEY_IDS_27, ["agree"] * 8, key_frag)
    add(28, "agree-self", "agree_self", "KEYID28",
        ("input", "keyId"), KEY_IDS_27, ["agree"] * 8, key_frag)
    for no, seed_id in ((29, "published-public-0"), (30, "published-public-1")):
        seed = derive_by_id[seed_id]
        values = []
        for suf in SUFFIXES_29:
            values.append(list(seed["input"]["rawInvoice"]) + bts(suf))
        add(no, seed_id, "mutates", "MUT29",
            ("input", "rawInvoice"), values, ["differs"] * 8,
            ["BRC-0042-R020", "ReferenceRepos/BRCs/key-derivation/0042.md", "116", "151"],
            extra={"baselineSec": seed["expected"]["sec"]})
    return specs


# ---------------------------------------------------------------- validation

def validate_rows(rows, spec, seed_row):
    """Return list of error strings (empty == structurally valid)."""
    no = int(spec["file"][-8:-6])
    tag = f"s{no:02d}"
    errs = []
    want_ids = [f"{tag}-{i:02d}" for i in range(1, 9)]
    if len(rows) != 8:
        errs.append(f"{tag}: expected 8 rows, found {len(rows)}")
    got_ids = [r.get("id") for r in rows if isinstance(r, dict)]
    if got_ids != want_ids:
        errs.append(f"{tag}: IDs {got_ids} != sequential {want_ids}")
    if len(set(got_ids)) != len(got_ids):
        errs.append(f"{tag}: duplicate fixture IDs")
    # repeated identical test cases within card (whole case, e.g. input+policy;
    # cards 25/26 vary policy.originator/grant while input stays identical)
    canon = []
    for r in rows:
        if isinstance(r, dict):
            case = {k: v for k, v in r.items()
                    if k not in ("id", "expected", "seed", "source")}
            canon.append(json.dumps(case, sort_keys=True, ensure_ascii=False))
    if len(set(canon)) != len(canon):
        errs.append(f"{tag}: repeated identical inputs within card")

    allowed_top = set(seed_row.keys()) | {"seed", "source"}
    for idx, row in enumerate(rows):
        rid = row.get("id", f"{tag} row{idx+1}") if isinstance(row, dict) else f"{tag} row{idx+1}"
        if not isinstance(row, dict):
            errs.append(f"{rid}: row is not an object")
            continue
        if row.get("seed") != spec["seed"]:
            errs.append(f"{rid}: seed field {row.get('seed')!r} != {spec['seed']!r}")
        src = row.get("source")
        if not isinstance(src, str) or not src:
            errs.append(f"{rid}: missing source")
        else:
            for frag in spec["fragments"]:
                if frag not in src:
                    errs.append(f"{rid}: source missing {frag!r}")
        extra_top = set(row.keys()) - allowed_top
        if extra_top:
            errs.append(f"{rid}: unexpected top-level keys {sorted(extra_top)}")
        if row.get("capability") != spec["capability"]:
            errs.append(f"{rid}: capability {row.get('capability')!r} != {spec['capability']!r}")
        exp = row.get("expected")
        if idx < 8:
            want_exp = spec["expected"][idx]
            if exp != {"value": want_exp}:
                errs.append(f"{rid}: expected {exp!r} != frozen {{'value': {want_exp!r}}}")
        # target field shape/value
        try:
            got_target = get_path(row, spec["path"])
        except Exception:
            errs.append(f"{rid}: target field {spec['path']} missing")
            got_target = None
        if idx < 8 and got_target != spec["values"][idx]:
            errs.append(f"{rid}: target value mismatch at {spec['path']}")
        # seed deep-compare: restore allowed changes, must reproduce seed exactly
        try:
            restored = copy.deepcopy(row)
            restored.pop("seed", None)
            restored.pop("source", None)
            restored["id"] = seed_row["id"]
            restored["capability"] = seed_row["capability"]
            restored["expected"] = copy.deepcopy(seed_row["expected"])
            if spec["kind"] == "MUT29":
                restored["input"].pop("baselineSec", None)
                if row.get("input", {}).get("baselineSec") != spec["extra"]["baselineSec"]:
                    errs.append(f"{rid}: baselineSec mismatch")
                op = row.get("input", {}).get("operation")
                if op != {"$": "Public"}:
                    errs.append(f"{rid}: operation mismatch {op!r}")
            set_path(restored, spec["path"],
                     copy.deepcopy(get_path(seed_row, spec["path"])))
            if restored != seed_row:
                errs.append(f"{rid}: unchanged-field drift vs seed {spec['seed']}")
        except Exception as exc:  # shape problems are failures, not crashes
            errs.append(f"{rid}: seed-compare failed ({type(exc).__name__})")
    return errs


def load_seed_maps():
    iface = {}
    for path in (INTERFACE_SEEDS,):
        for row in load_jsonl(path):
            iface[row["id"]] = row
    derive = {}
    for row in load_jsonl(DERIVE_SEEDS):
        derive[row["id"]] = row
    return iface, derive


# ---------------------------------------------------------------- drivers

def prepare_artifact(entry):
    cp = subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", entry],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if cp.returncode != 0:
        raise RuntimeError(f"prepare-artifact failed for {entry}: {cp.stdout} {cp.stderr}")
    try:
        plan = json.loads(cp.stdout)
    except ValueError:
        plan = json.loads(cp.stdout.strip().splitlines()[-1])
    artifact = plan.get("artifact")
    if not artifact:
        raise RuntimeError(f"prepare-artifact returned no artifact for {entry}")
    path = Path(artifact)
    if not path.is_absolute():
        path = (ROOT / path).resolve()
    return str(path)


def run_driver(driver, artifact, fixture_path):
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node not found on PATH")
    cp = subprocess.run(
        [node, driver, artifact, str(fixture_path)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=900)
    return cp.returncode, cp.stdout + cp.stderr


def parse_driver_output(text):
    passes, fails = [], []
    result = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("PASS "):
            passes.append(line[5:])
        elif line.startswith("FAIL "):
            fails.append(line)
        elif line.startswith("RESULT "):
            result = line[7:]
    return passes, fails, result


def expect_driver_pass(label, driver, artifact, fixture_path, want_ids):
    code, text = run_driver(driver, artifact, fixture_path)
    passes, fails, result = parse_driver_output(text)
    ok = (code == 0 and passes == want_ids and not fails and result == "ok")
    detail = f"exit={code} pass={len(passes)}/{len(want_ids)} result={result}"
    if not ok:
        detail += " | " + "; ".join(fails[:4])
    return record(ok, label, detail)


def expect_negative(label, driver, artifact, rows, want_ids):
    """First row only, expected.value -> CONTROL_WRONG."""
    if not rows:
        return record(False, label, "no rows for negative control")
    mutated = copy.deepcopy(rows[0])
    original = mutated.get("expected", {}).get("value")
    mutated["expected"] = {**mutated.get("expected", {}), "value": "CONTROL_WRONG"}
    tmp = SCRATCH / f"neg-{label.replace(' ', '-')}.jsonl"
    dump_jsonl(tmp, [mutated])
    code, text = run_driver(driver, artifact, tmp)
    passes, fails, result = parse_driver_output(text)
    want_line = f"FAIL {want_ids[0]} want=CONTROL_WRONG got={original}"
    ok = (code == 1 and not passes and fails == [want_line] and result == "fail")
    detail = f"exit={code} result={result} line={fails[0] if fails else '(none)'}"
    return record(ok, label + " negative-control", detail)


# ---------------------------------------------------------------- checks

def check_pins():
    manifest = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    by_num = {s["number"]: s for s in manifest["standards"]}
    want = {
        42: "ReferenceRepos/BRCs/key-derivation/0042.md",
        43: "ReferenceRepos/BRCs/key-derivation/0043.md",
        56: "ReferenceRepos/BRCs/wallet/0056.md",
        100: "ReferenceRepos/BRCs/wallet/0100.md",
    }
    for num, rel in sorted(want.items()):
        entry = by_num.get(num)
        if entry is None:
            record(False, f"pin-{num}", "missing brc-coverage entry")
            continue
        digest = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        record(entry.get("path") == rel and entry.get("sha256") == digest,
               f"pin-{num}", rel)


def tested_revision():
    cp = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                        capture_output=True, text=True, encoding="utf-8", errors="replace")
    rev = cp.stdout.strip() if cp.returncode == 0 else "unknown"
    print(f"INFO tested-revision {rev}")
    return rev


def run_pilot(artifacts):
    iface_art, derive_art = artifacts
    # E1 python checker
    cp = subprocess.run([sys.executable, "-B", "conformance/core-pilot/check_42.py"],
                        cwd=ROOT, capture_output=True, text=True,
                        encoding="utf-8", errors="replace")
    out = cp.stdout + cp.stderr
    passes = [l[5:] for l in out.splitlines() if l.strip().startswith("PASS ")]
    ok = (cp.returncode == 0 and set(E1_IDS) <= set(passes)
          and "PASS self-test published-private-0 expected.priv rejected" in out
          and "RESULT ok" in out)
    record(ok, "pilot-E1-checker", f"exit={cp.returncode}")
    scratch = ROOT / ".scratch/E1/published.jsonl"
    if not scratch.exists():
        record(False, "pilot-E1-scratch", "missing .scratch/E1/published.jsonl")
        return
    rows = [json.loads(l) for l in scratch.read_text(encoding="utf-8").split("\n") if l.strip()]
    ids = [r["id"] for r in rows]
    record(sorted(ids) == sorted(E1_IDS) and len(set(ids)) == 10,
           "pilot-E1-scratch", f"ids={ids}")
    expect_driver_pass("pilot-E1-driver", DERIVE_DRIVER, derive_art, scratch, ids)

    iface_seeds, _ = load_seed_maps()
    for tag, (rel, want_ids) in PILOT_FILES.items():
        path = ROOT / rel
        if not path.exists():
            record(False, f"pilot-{tag}", f"missing {rel}")
            continue
        rows = load_jsonl(rel)
        got_ids = [r.get("id") for r in rows]
        structural_ok = got_ids == want_ids and all(
            r.get("capability") == "validate_request" for r in rows)
        record(structural_ok, f"pilot-{tag}-structure", f"rows={len(rows)}")
        if not structural_ok:
            continue
        expect_driver_pass(f"pilot-{tag}-driver", INTERFACE_DRIVER, iface_art,
                           path, want_ids)
        expect_negative(f"pilot-{tag}", INTERFACE_DRIVER, iface_art, rows, want_ids)


def seed_for_spec(spec, iface_by_id, derive_by_id):
    if spec["seed"] in iface_by_id:
        return iface_by_id[spec["seed"]]
    return derive_by_id[spec["seed"]]


def run_sweep(artifacts, specs, iface_by_id, derive_by_id):
    iface_art, derive_art = artifacts
    sweep_dir = ROOT / "conformance/core-sweep-2"
    present = sorted(p.name for p in sweep_dir.glob("s*.jsonl")) if sweep_dir.exists() else []
    want_names = [f"s{i:02d}.jsonl" for i in range(1, 31)]
    record(present == want_names, "sweep-file-set",
           f"present={present if present != want_names else 'exact 30'}")

    seed_sanity_cache = {}
    for no in range(1, 31):
        spec = specs[no]
        label = f"s{no:02d}"
        path = ROOT / spec["file"]
        if not path.exists():
            record(False, label, f"missing {spec['file']}")
            continue
        try:
            rows = load_jsonl(spec["file"])
        except Exception as exc:
            record(False, label, f"unreadable: {exc}")
            continue
        seed_row = seed_for_spec(spec, iface_by_id, derive_by_id)
        errs = validate_rows(rows, spec, seed_row)
        if errs:
            record(False, label + "-structure", "; ".join(errs[:6]))
            continue
        record(True, label + "-structure", "8 rows seed/source/matrix ok")
        want_ids = [f"s{no:02d}-{i:02d}" for i in range(1, 9)]
        driver = DERIVE_DRIVER if no >= 27 else INTERFACE_DRIVER
        artifact = derive_art if no >= 27 else iface_art
        expect_driver_pass(label + "-driver", driver, artifact, path, want_ids)
        # unchanged-seed sanity (once per distinct seed row content)
        seed_key = (spec["seed"], driver)
        if seed_key not in seed_sanity_cache:
            tmp = SCRATCH / f"seed-{spec['seed']}.jsonl"
            dump_jsonl(tmp, [seed_row])
            seed_sanity_cache[seed_key] = expect_driver_pass(
                f"seed-sanity-{spec['seed']}", driver, artifact, tmp, [seed_row["id"]])
        else:
            print(f"PASS seed-sanity-{spec['seed']} (cached, same seed row)")
        expect_negative(label, driver, artifact, rows, want_ids)


def self_test_failure_paths():
    iface_by_id, derive_by_id = load_seed_maps()
    specs = card_specs(derive_by_id, iface_by_id)
    spec = specs[1]
    rows = load_jsonl(spec["file"])
    seed_row = iface_by_id[spec["seed"]]
    cases = []

    removed = copy.deepcopy(rows)[:-1]
    cases.append(("removed-row", removed, "8 rows"))

    dup = copy.deepcopy(rows)
    dup[1]["id"] = dup[0]["id"]
    cases.append(("duplicate-id", dup, "duplicate"))

    changed = copy.deepcopy(rows)
    changed[0]["expected"] = {"value": "CONTROL_WRONG"}
    cases.append(("changed-expectation", changed, "expected"))

    ok_all = True
    for name, mutated, needle in cases:
        errs = validate_rows(mutated, spec, seed_row)
        rejected = any(needle in e for e in errs)
        ok_all = record(rejected, f"self-test-{name}",
                        ("rejected: " + errs[0]) if errs else "NOT rejected") and ok_all
    print("RESULT " + ("ok" if ok_all else "fail"))
    return 0 if ok_all else 1


def main(argv):
    if "--self-test-failure-paths" in argv:
        return self_test_failure_paths()
    if argv:
        print(f"FAIL usage: unexpected arguments {argv}", file=sys.stderr)
        return 2
    SCRATCH.mkdir(parents=True, exist_ok=True)
    tested_revision()
    check_pins()
    try:
        iface_art = prepare_artifact(INTERFACE_ENTRY)
        derive_art = prepare_artifact(DERIVE_ENTRY)
        record(True, "prepare-artifacts", "interface+derivation prepared once")
    except Exception as exc:
        record(False, "prepare-artifacts", str(exc)[:300])
        print("RESULT fail")
        return 1
    artifacts = (iface_art, derive_art)
    try:
        iface_by_id, derive_by_id = load_seed_maps()
        specs = card_specs(derive_by_id, iface_by_id)
    except Exception as exc:
        record(False, "load-seeds-or-matrix", str(exc)[:300])
        print("RESULT fail")
        return 1
    # card 26 needs 8 distinct peers by construction
    record(len(specs[26]["values"]) == 8, "s26-peer-count",
           f"sources={specs[26]['extra'].get('peer_sources')}")
    try:
        run_pilot(artifacts)
    except Exception as exc:
        record(False, "pilot-runner-exception", f"{type(exc).__name__}: {exc}"[:300])
    try:
        run_sweep(artifacts, specs, iface_by_id, derive_by_id)
    except Exception as exc:
        record(False, "sweep-runner-exception", f"{type(exc).__name__}: {exc}"[:300])

    if FAILURES:
        print(f"RESULT fail ({len(FAILURES)} failures)")
        for f in FAILURES:
            print(f"  FAILED: {f}")
        return 1
    print("RESULT ok (42 pilot + 240 sweep cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
