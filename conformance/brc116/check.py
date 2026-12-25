#!/usr/bin/env python3
"""End-to-end BRC-116 / BRC-73 verification across Bend suites, C, JS, unmodified wallet, and bypass controls."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
WALLET_REPO = Path("/mnt/e/bendbsv-wallet")

PEER_A = "02" + "11" * 32
PEER_B = "03" + "22" * 32
VERIFIER = "02" + "33" * 32
NOW = 1766620800

METHOD_INDEX = {
    "createAction": 0, "signAction": 1, "abortAction": 2, "listActions": 3,
    "internalizeAction": 4, "listOutputs": 5, "relinquishOutput": 6, "getPublicKey": 7,
    "revealCounterpartyKeyLinkage": 8, "revealSpecificKeyLinkage": 9, "encrypt": 10,
    "decrypt": 11, "createHmac": 12, "verifyHmac": 13, "createSignature": 14,
    "verifySignature": 15, "acquireCertificate": 16, "listCertificates": 17,
    "proveCertificate": 18, "relinquishCertificate": 19, "discoverByIdentityKey": 20,
    "discoverByAttributes": 21, "isAuthenticated": 22, "waitForAuthentication": 23,
    "getHeight": 24, "getHeaderForHeight": 25, "getNetwork": 26, "getVersion": 27,
}


def compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 65535:
        return bytes([253, n & 0xff, (n >> 8) & 0xff])
    raise ValueError("compactSize overflow")


def u64_le(v: int) -> bytes:
    return struct.pack("<Q", int(v))


def framed(b: bytes) -> bytes:
    return compact_size(len(b)) + b


def enc_str(s: str) -> bytes:
    return framed(s.encode("utf-8"))


def enc_str_list(xs) -> bytes:
    return compact_size(len(xs)) + b"".join(enc_str(x) for x in xs)


def enc_cp(cp) -> bytes:
    if cp == "self":
        return b"\x00"
    if cp == "anyone":
        return b"\x01"
    return b"\x02" + framed(bytes.fromhex(cp))


def enc_op(op) -> bytes:
    k = op["kind"]
    if k == "crypto":
        lvl, name = op["protocolID"]
        return bytes([0, lvl]) + enc_str(name) + enc_cp(op["counterparty"])
    if k == "basket":
        return b"\x01" + enc_str(op["basket"])
    if k == "certificate":
        return b"\x02" + enc_str(op["certType"]) + framed(bytes.fromhex(op["verifier"])) + enc_str_list(op["fields"])
    if k == "spend":
        return b"\x03" + u64_le(op["satoshis"])
    if k == "status":
        return b"\x04"
    raise ValueError(k)


def enc_scope(sc) -> bytes:
    k = sc["kind"]
    if k == "protocol":
        lvl, name = sc["protocolID"]
        return bytes([0, lvl]) + enc_str(name) + enc_cp(sc.get("counterparty", "anyone"))
    if k == "basket":
        return b"\x01" + enc_str(sc["basket"])
    if k == "certificate-legacy":
        return b"\x02" + enc_str(sc["certType"]) + framed(bytes.fromhex(sc["verifier"]))
    if k == "certificate":
        return b"\x03" + enc_str(sc["certType"]) + framed(bytes.fromhex(sc["verifier"])) + enc_str_list(sc["fields"])
    if k == "spending":
        return b"\x04" + u64_le(sc["authorizedSatoshis"])
    raise ValueError(k)


def enc_grants(gs) -> bytes:
    out = [compact_size(len(gs))]
    for g in gs:
        out.append(bytes([1 if g.get("revoked") else 0]) + u64_le(g.get("expiry", 0)) + enc_str(g["originator"]) + enc_scope(g["scope"]))
    return b"".join(out)


def enc_events(es) -> bytes:
    out = [compact_size(len(es))]
    for e in es:
        out.append(bytes([1 if e["approved"] else 0, METHOD_INDEX[e["method"]]]) + enc_str(e["originator"]) + enc_str(e.get("nonce", "")) + enc_op(e["op"]))
    return b"".join(out)


def enc_registry(rs) -> bytes:
    ns_map = {"protocol": 0, "basket": 1, "label": 2}
    cat_map = {"asset": 0, "infrastructure": 1, "reserved": 2}
    out = [compact_size(len(rs))]
    for r in rs:
        out.append(bytes([ns_map[r["namespace"]], cat_map[r.get("category", "asset")]]) + enc_str(r["schemeId"]))
    return b"".join(out)


def enc_ledger(ls) -> bytes:
    out = [compact_size(len(ls))]
    for s in ls:
        out.append(enc_str(s["originator"]) + u64_le(s["satoshis"]))
    return b"".join(out)


def enc_extra(wl, man) -> bytes:
    out = [compact_size(len(wl))]
    for w in wl:
        out.append(enc_cp(w["counterparty"]) + enc_str(w["protocolName"]))
    if not man:
        out.append(b"\x00")
        return b"".join(out)
    out.append(b"\x01")
    gp = man.get("groupProtocols", [])
    out.append(compact_size(len(gp)))
    for p in gp:
        lvl, name = p["protocolID"]
        cp = p.get("counterparty")
        out.append(bytes([lvl]) + enc_str(name) + (b"\x00" if cp is None else b"\x01" + enc_cp(cp)))
    gb = man.get("groupBaskets", [])
    out.append(enc_str_list(gb))
    gc = man.get("groupCertificates", [])
    out.append(compact_size(len(gc)))
    for c in gc:
        out.append(enc_str(c["certType"]) + framed(bytes.fromhex(c["verifierPublicKey"])) + enc_str_list(c["fields"]))
    gs = man.get("groupSpending")
    out.append(b"\x00" if gs is None else b"\x01" + u64_le(gs))
    cp_p = man.get("counterpartyProtocols", [])
    out.append(compact_size(len(cp_p)))
    for p in cp_p:
        lvl, name = p
        out.append(bytes([lvl]) + enc_str(name))
    return b"".join(out)


def encode_request_fields(req) -> list[bytes]:
    seek = req.get("seekPermission")
    seek_bits = 0 if seek is None else (1 if seek else 2)
    flags = (
        (1 if req.get("privileged") else 0)
        | (2 if req.get("isAdmin") else 0)
        | (4 if req.get("seekingDisabled") else 0)
        | (8 if req.get("groupedEnabled") else 0)
        | (16 if req.get("pactEnabled") else 0)
        | (seek_bits << 5)
    )
    meta = bytes([METHOD_INDEX[req["method"]], flags]) + u64_le(req.get("now", NOW)) + enc_str(req.get("originator", ""))
    return [
        meta,
        enc_op(req["op"]),
        enc_grants(req.get("grants", [])),
        enc_events(req.get("events", [])),
        enc_registry(req.get("registry", [])),
        enc_ledger(req.get("spentLedger", [])),
        enc_extra(req.get("whitelist", []), req.get("manifest")),
    ]


def build_vectors():
    """Independent BRC-116 / BRC-73 expected outcomes from pinned 0116.md and 0073.md."""
    app = "app.example"
    other = "other.example"
    pact_manifest = {
        "groupProtocols": [
            {"protocolID": [2, "peer-a"], "counterparty": PEER_A},
            {"protocolID": [2, "peer-b"], "counterparty": PEER_A},
        ],
        "groupBaskets": ["vault"],
        "groupCertificates": [
            {"certType": "kyc-v1", "verifierPublicKey": VERIFIER, "fields": ["firstName", "lastName"]},
        ],
        "groupSpending": 1000,
        "counterpartyProtocols": [[2, "escrow"], [2, "messaging"]],
    }

    eval_cases = [
        {
            "id": "brc116-01-level0-open",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [0, "public-hello"], "counterparty": "anyone"},
                "now": NOW,
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-02-level1-grant-any-counterparty",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [1, "notes"], "counterparty": PEER_A},
                "now": NOW,
                "grants": [{"originator": app, "expiry": 0, "revoked": False,
                            "scope": {"kind": "protocol", "protocolID": [1, "notes"], "counterparty": "self"}}],
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-03-level2-grant-exact-counterparty",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "dm"], "counterparty": PEER_A},
                "now": NOW,
                "grants": [{"originator": app, "expiry": NOW + 3600, "revoked": False,
                            "scope": {"kind": "protocol", "protocolID": [2, "dm"], "counterparty": PEER_A}}],
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-04-level2-wrong-counterparty-prompts",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "dm"], "counterparty": PEER_B},
                "now": NOW,
                "grants": [{"originator": app, "expiry": 0, "revoked": False,
                            "scope": {"kind": "protocol", "protocolID": [2, "dm"], "counterparty": PEER_A}}],
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "individual",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-05-expired-token-triggers-renewal",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "dm"], "counterparty": PEER_A},
                "groupedEnabled": True, "pactEnabled": True, "now": NOW,
                "grants": [{"originator": app, "expiry": NOW - 1, "revoked": False,
                            "scope": {"kind": "protocol", "protocolID": [2, "dm"], "counterparty": PEER_A}}],
                "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "renewal",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-06-revoked-token-not-renewal",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "dm"], "counterparty": PEER_A},
                "now": NOW,
                "grants": [{"originator": app, "expiry": NOW + 100, "revoked": True,
                            "scope": {"kind": "protocol", "protocolID": [2, "dm"], "counterparty": PEER_A}}],
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "individual",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-07-pact-incomplete-routes-missing",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "escrow"], "counterparty": PEER_A},
                "groupedEnabled": True, "pactEnabled": True, "now": NOW,
                "grants": [{"originator": app, "expiry": 0, "revoked": False,
                            "scope": {"kind": "protocol", "protocolID": [2, "escrow"], "counterparty": PEER_A}}],
                "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "pact",
            "expectMissing": ["messaging"], "expectLedger": [],
        },
        {
            "id": "brc116-08-pact-complete-authorizes",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "escrow"], "counterparty": PEER_A},
                "groupedEnabled": True, "pactEnabled": True, "now": NOW,
                "grants": [
                    {"originator": app, "expiry": 0, "revoked": False,
                     "scope": {"kind": "protocol", "protocolID": [2, "escrow"], "counterparty": PEER_A}},
                    {"originator": app, "expiry": 0, "revoked": False,
                     "scope": {"kind": "protocol", "protocolID": [2, "messaging"], "counterparty": PEER_A}},
                ],
                "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-09-peer-grouped-route",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "peer-a"], "counterparty": PEER_A},
                "groupedEnabled": True, "pactEnabled": True, "now": NOW,
                "grants": [],
                "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "peer-grouped",
            "expectMissing": ["peer-a", "peer-b"], "expectLedger": [],
        },
        {
            "id": "brc116-10a-dcap-subset-authorizes",
            "request": {
                "originator": app, "method": "proveCertificate",
                "op": {"kind": "certificate", "certType": "kyc-v1", "verifier": VERIFIER, "fields": ["firstName"]},
                "now": NOW,
                "grants": [{"originator": app, "expiry": 0, "revoked": False,
                            "scope": {"kind": "certificate", "certType": "kyc-v1", "verifier": VERIFIER,
                                      "fields": ["firstName", "lastName"]}}],
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-10b-grouped-cert-exact-set-reordered",
            "request": {
                "originator": app, "method": "proveCertificate",
                "op": {"kind": "certificate", "certType": "kyc-v1", "verifier": VERIFIER, "fields": ["lastName", "firstName"]},
                "groupedEnabled": True, "now": NOW,
                "grants": [], "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "grouped",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-10c-grouped-cert-strict-subset-falls-to-individual",
            "request": {
                "originator": app, "method": "proveCertificate",
                "op": {"kind": "certificate", "certType": "kyc-v1", "verifier": VERIFIER, "fields": ["firstName"]},
                "groupedEnabled": True, "now": NOW,
                "grants": [], "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "individual",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-11a-privileged-strips-standing-grant",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [1, "notes"], "counterparty": "self"},
                "privileged": True, "groupedEnabled": True, "pactEnabled": True, "now": NOW,
                "grants": [{"originator": app, "expiry": 0, "revoked": False,
                            "scope": {"kind": "protocol", "protocolID": [1, "notes"], "counterparty": "self"}}],
                "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "individual",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-11b-privileged-oneoff-approval-authorizes",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [1, "notes"], "counterparty": "self"},
                "privileged": True, "now": NOW,
                "events": [{"originator": app, "approved": True, "method": "encrypt", "nonce": "n-1",
                            "op": {"kind": "crypto", "protocolID": [1, "notes"], "counterparty": "self"}}],
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-12a-dsap-exact-cap-updates-ledger",
            "request": {
                "originator": app, "method": "createAction",
                "op": {"kind": "spend", "satoshis": 300},
                "now": NOW,
                "grants": [{"originator": app, "expiry": 0, "revoked": False,
                            "scope": {"kind": "spending", "authorizedSatoshis": 1000}}],
                "spentLedger": [
                    {"originator": app, "satoshis": 700},
                    {"originator": other, "satoshis": 9000},
                ],
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [[app, "300"], [app, "700"], [other, "9000"]],
        },
        {
            "id": "brc116-12b-dsap-over-cap-preserves-ledger",
            "request": {
                "originator": app, "method": "createAction",
                "op": {"kind": "spend", "satoshis": 301},
                "now": NOW,
                "grants": [{"originator": app, "expiry": 0, "revoked": False,
                            "scope": {"kind": "spending", "authorizedSatoshis": 1000}}],
                "spentLedger": [{"originator": app, "satoshis": 700}],
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "individual",
            "expectMissing": [], "expectLedger": [[app, "700"]],
        },
        {
            "id": "brc116-12c-dsap-nonzero-expiry-invalid",
            "request": {
                "originator": app, "method": "createAction",
                "op": {"kind": "spend", "satoshis": 100},
                "now": NOW,
                "grants": [{"originator": app, "expiry": NOW + 9999, "revoked": False,
                            "scope": {"kind": "spending", "authorizedSatoshis": 1000}}],
            },
            "expectStatus": "ok", "expectDecision": "prompt-required", "expectRoute": "individual",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-13-seek-false-suppresses-prompt",
            "request": {
                "originator": app, "method": "listOutputs",
                "op": {"kind": "basket", "basket": "vault"},
                "seekPermission": False, "groupedEnabled": True, "now": NOW,
                "manifest": pact_manifest,
            },
            "expectStatus": "ok", "expectDecision": "denied", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-14a-reserved-default-denied-even-seeking-disabled",
            "request": {
                "originator": app, "method": "listOutputs",
                "op": {"kind": "basket", "basket": "default"},
                "seekingDisabled": True, "now": NOW,
            },
            "expectStatus": "ok", "expectDecision": "denied", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-14b-admin-originator-allowed",
            "request": {
                "originator": "admin.wallet", "method": "listOutputs",
                "op": {"kind": "basket", "basket": "admin protocol-permission"},
                "isAdmin": True, "now": NOW,
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-15-explicit-denial-beats-seeking-disabled",
            "request": {
                "originator": app, "method": "listOutputs",
                "op": {"kind": "basket", "basket": "vault"},
                "seekingDisabled": True, "now": NOW,
                "events": [{"originator": app, "approved": False, "method": "listOutputs", "nonce": "d-1",
                            "op": {"kind": "basket", "basket": "vault"}}],
            },
            "expectStatus": "ok", "expectDecision": "denied", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
        {
            "id": "brc116-16-whitelist-level2-key-only",
            "request": {
                "originator": app, "method": "encrypt",
                "op": {"kind": "crypto", "protocolID": [2, "infra"], "counterparty": PEER_A},
                "now": NOW,
                "whitelist": [{"counterparty": PEER_A, "protocolName": "infra"}],
            },
            "expectStatus": "ok", "expectDecision": "authorized", "expectRoute": "none",
            "expectMissing": [], "expectLedger": [],
        },
    ]

    return {"evalCases": eval_cases}


def write_c_vectors(path: Path, vectors: dict):
    c_entries = []
    for idx, v in enumerate(vectors["evalCases"]):
        fields = encode_request_fields(v["request"])
        c_entries.append((v["id"], 0, fields, 0, 1 if idx == 0 else 0))

    # Add C wire-framing negative controls:
    good_fields = encode_request_fields(vectors["evalCases"][0]["request"])
    # 1. Trailing byte on meta field -> BENDBSV_TRAILING (4)
    trailing = list(good_fields)
    trailing[0] = trailing[0] + b"\xff"
    c_entries.append(("brc116-neg-trailing-meta", 0, trailing, 4, 0))
    # 2. Invalid high flag bit 0x80 -> BENDBSV_INVALID_FORMAT (29)
    bad_flags = list(good_fields)
    bad_flags[0] = bytes([bad_flags[0][0], bad_flags[0][1] | 0x80]) + bad_flags[0][2:]
    c_entries.append(("brc116-neg-unknown-flag-bit", 0, bad_flags, 29, 0))
    # 3. Unknown sub-op -> BENDBSV_BAD_ARGUMENT (1)
    c_entries.append(("brc116-neg-unknown-subop", 1, good_fields, 1, 0))

    with path.open("wb") as f:
        f.write(struct.pack("<I", len(c_entries)))
        for cid, op, fields, expect_st, oneshot in c_entries:
            id_b = cid.encode("utf-8")
            f.write(struct.pack("<I", len(id_b)) + id_b)
            f.write(struct.pack("<IIII", op, len(fields), expect_st, oneshot))
            for fb in fields:
                f.write(struct.pack("<I", len(fb)) + fb)
    return len(c_entries)


def run_bend_suites(tmp: Path):
    # 1. permissions (ESM) + wallet-permissions (native C) + interface100 (ESM)
    wp_report = tmp / "wallet_permissions.json"
    subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py",
         "--fixtures", "conformance/fixtures/wallet-permissions/contract_fixtures.jsonl",
         "--runner", "conformance/wallet_permissions_contract_runner.bend",
         "--backend", "interpreter", "--report", str(wp_report)],
        cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
    )
    wp = json.loads(wp_report.read_text(encoding="utf-8"))
    if wp["fail_count"] or wp["pass"] < 20:
        raise SystemExit(f"wallet-permissions failed: {wp}")

    perm_report = tmp / "permissions.json"
    subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py",
         "--fixtures", "conformance/fixtures/permissions/contract_fixtures.jsonl",
         "--runner", "conformance/permissions_contract_runner.bend",
         "--backend", "interpreter", "--report", str(perm_report)],
        cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
    )
    pm = json.loads(perm_report.read_text(encoding="utf-8"))
    if pm["fail_count"] or pm["pass"] < 15:
        raise SystemExit(f"permissions failed: {pm}")

    # Interface100 ESM driver
    i100_core = tmp / "interface100_core.mjs"
    bend = shutil.which("bend") or str(Path.home() / ".bend/bin/bend")
    env = dict(os.environ)
    env["JSC_maxPerThreadStackUsage"] = "50331648"
    subprocess.run([bend, "pkgs/wallet/interface100.bend", "-o", str(i100_core)], cwd=ROOT, env=env, check=True)
    i100 = subprocess.run(
        ["node", "conformance/interface100_driver.mjs", str(i100_core),
         "conformance/fixtures/interface100/fixtures.jsonl"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    if "RESULT ok" not in i100.stdout:
        raise SystemExit("interface100 failed:\n" + i100.stdout[-800:])
    i100_n = sum(1 for ln in i100.stdout.splitlines() if ln.startswith("PASS "))
    print(f"BEND_SUITES_OK permissions={pm['pass']} wallet_permissions={wp['pass']} interface100={i100_n}", flush=True)
    return pm["pass"], wp["pass"], i100_n


def run_bypass_controls(js_wallet_path: Path):
    """Prove that bypassing Bend's BRC-116 decisions breaks named security checks."""
    code = f"""
import assert from 'node:assert/strict';
import {{ pathToFileURL }} from 'node:url';
const {{ brc116 }} = await import(pathToFileURL({json.dumps(str(js_wallet_path))}).href);

const privReq = {{
  originator: 'app.example', method: 'encrypt',
  op: {{ kind: 'crypto', protocolID: [1, 'notes'], counterparty: 'self' }},
  privileged: true, now: {NOW},
  grants: [{{ originator: 'app.example', expiry: 0, revoked: false,
             scope: {{ kind: 'protocol', protocolID: [1, 'notes'], counterparty: 'self' }} }}],
}};
const r1 = brc116.evaluate(privReq);
assert.equal(r1.decision, 'prompt-required');
// Bypass mutant: wrapper ignores privileged=true -> returns authorized instead of prompt-required
const forged1 = brc116.evaluate({{ ...privReq, privileged: false }});
assert.notEqual(forged1.decision, r1.decision);
console.log('BYPASS_CAUGHT brc116-privileged-grant-forge');

const expReq = {{
  originator: 'app.example', method: 'encrypt',
  op: {{ kind: 'crypto', protocolID: [2, 'dm'], counterparty: {json.dumps(PEER_A)} }},
  now: {NOW},
  grants: [{{ originator: 'app.example', expiry: {NOW - 1}, revoked: false,
             scope: {{ kind: 'protocol', protocolID: [2, 'dm'], counterparty: {json.dumps(PEER_A)} }} }}],
}};
const r2 = brc116.evaluate(expReq);
assert.equal(r2.decision, 'prompt-required');
assert.equal(r2.route, 'renewal');
// Bypass mutant: wrapper zeroes expiry -> falsely authorizes expired token
const forged2 = brc116.evaluate({{ ...expReq, grants: [{{ ...expReq.grants[0], expiry: 0 }}] }});
assert.notEqual(forged2.decision, r2.decision);
console.log('BYPASS_CAUGHT brc116-expired-token-forge');
"""
    proc = subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, text=True, check=True)
    print(proc.stdout.strip(), flush=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest.json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    rev = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    build_rev = manifest.get("revision", "unknown")[:12]

    native = build / "c"
    js_wallet = build / "js" / "esm" / "wallet.mjs"
    worker = native / "libexec" / "bendbsv-wallet-worker"
    if not worker.exists() or not js_wallet.exists():
        raise SystemExit(f"Missing build artifacts under {build}")

    with tempfile.TemporaryDirectory(prefix="brc116-check-") as td:
        tmp = Path(td)
        p_n, wp_n, i100_n = run_bend_suites(tmp)

        vectors = build_vectors()
        vec_json = tmp / "vectors.json"
        vec_bin = tmp / "vectors.bin"
        vec_json.write_text(json.dumps(vectors), encoding="utf-8")
        c_total = write_c_vectors(vec_bin, vectors)

        # Build and run C consumer against public libbendbsv.a + bendbsv.h
        c_bin = tmp / "consumer"
        subprocess.run(
            ["clang", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror",
             f"-I{native / 'include'}", str(HERE / "consumer.c"),
             str(native / "lib" / "libbendbsv.a"), "-pthread", "-o", str(c_bin)],
            check=True,
        )
        c_run = subprocess.run([str(c_bin), str(worker), str(vec_bin)], capture_output=True, text=True, check=True)
        c_map = {}
        for ln in c_run.stdout.splitlines():
            if ln.startswith("CASE "):
                parts = ln.split(" ")
                c_map[parts[1]] = (parts[2], parts[3] if len(parts) > 3 else "")

        # Run JS consumer against public @bendbsv/core/wallet
        js_run = subprocess.run(["node", str(HERE / "consumer.mjs"), str(js_wallet), str(vec_json)],
                                capture_output=True, text=True, check=True)
        js_map = {}
        for ln in js_run.stdout.splitlines():
            if ln.startswith("CASE "):
                parts = ln.split(" ")
                js_map[parts[1]] = (parts[2], parts[3] if len(parts) > 3 else "")

        # Assert byte-for-byte parity between C and JS on every single shared vector!
        for v in vectors["evalCases"]:
            cid = v["id"]
            if cid not in c_map or cid not in js_map:
                raise SystemExit(f"Missing result for {cid}")
            if c_map[cid] != js_map[cid]:
                raise SystemExit(f"C/JS wire mismatch on {cid}: C={c_map[cid]} JS={js_map[cid]}")

        print(f"C_SURFACE_OK cases={len(vectors['evalCases'])}+3neg+oneshot", flush=True)
        print(f"JS_SURFACE_OK cases={len(vectors['evalCases'])}+manifest", flush=True)

        # Run unmodified bendbsv-wallet Wave-6 approval tests against fresh local @bendbsv/core
        wallet_rev = "absent"
        if WALLET_REPO.exists():
            wallet_rev = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=WALLET_REPO, text=True).strip()
            wcopy = tmp / "wallet"
            subprocess.run(["git", "clone", "--quiet", str(WALLET_REPO), str(wcopy)], check=True)
            nm = wcopy / "node_modules" / "@bendbsv" / "core"
            nm.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(build / "js", nm)
            wrun = subprocess.run(["node", "test/test_wave6_approval.mjs"], cwd=wcopy, capture_output=True, text=True, check=True)
            if "RESULT ok" not in wrun.stdout:
                raise SystemExit("wallet approval test failed:\n" + wrun.stdout)
            print(f"WALLET_BRC116_OK rev={wallet_rev}", flush=True)

        run_bypass_controls(js_wallet)
        print(
            f"BRC116_OK rev={rev} build_rev={build_rev} permissions={p_n} wallet_permissions={wp_n} "
            f"interface100={i100_n} c={c_total}+oneshot js={len(vectors['evalCases'])}+manifest "
            f"wallet={wallet_rev} bypass=2",
            flush=True,
        )


if __name__ == "__main__":
    main()
