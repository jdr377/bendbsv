"""Wave-6 Track A orchestrator (bsv-j64p.265, packages A01-A06).

Lanes:
  spend   - node check_wave6_a_spend.mjs (A03 dest_caps/altered, A04 signing)
  iface   - generated interface100 fixtures through the retained driver
            (A01 Bend absent/no-seek/public, A02 method/peer/origin/nonce
            binding + refusal, A05 coin guard with genuine approval)
  caller  - compiled autonomous_caller.bend (A06 independent offline caller)
Every lane runs an altered-expectation mutant and requires the harness to
reject it. Expectations are frozen in cases.json / generated below from
pinned BRC text and retained fixture templates, never from Bend output.
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
os.chdir(ROOT)


def run(cmd, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=e)
    return r.returncode, r.stdout


def lane_spend():
    ok = True
    code, out = run(["node", str(HERE / "check_wave6_a_spend.mjs")])
    print(out, end="")
    ok &= code == 0 and "RESULT ok" in out
    code2, out2 = run(["node", str(HERE / "check_wave6_a_spend.mjs")], {"W6A_MUTATE": "1"})
    for line in out2.splitlines():
        print("CONTROL " + line if line.startswith("RESULT") else line)
    mutant_ok = code2 != 0 and "FAIL a03-destcaps-b-500-permitted" in out2
    print(f"{'PASS' if mutant_ok else 'FAIL'} a03-altered-expectation-control")
    ok &= mutant_ok
    return ok


def templates():
    rows = Path("conformance/fixtures/interface100/fixtures.jsonl").read_text(encoding="utf8")
    return {json.loads(l)["id"]: json.loads(l) for l in rows.split("\n") if l.strip()}


ORIGIN = list(b"wallet.example")
SEC = [2, 196, 77, 18, 199, 6, 93, 129, 46, 138, 207, 40, 215, 203, 177,
       159, 144, 17, 236, 217, 233, 253, 242, 129, 176, 230, 163, 181, 232, 125, 34, 231, 219]


def event(method, proto_name, level=2, approved=True, originator=None, counterparty=None, nonce=(1,)):
    return {
        "$": "ApprovalEvent",
        "originator": list(originator if originator is not None else ORIGIN),
        "approved": approved,
        "op": {
            "$": "CryptoOp",
            "protocol_id": {"$": "ProtocolId", "level": level, "name": list(proto_name.encode())},
            "counterparty": counterparty if counterparty is not None else {"$": "CpKey", "key": SEC},
        },
        "nonce": list(nonce),
        "method": {"$": method},
    }


def iface_cases():
    t = templates()
    cases = []

    def base(tag, template_id):
        row = copy.deepcopy(t[template_id])
        row["id"] = tag
        return row

    def set_proto(row, name, level=2):
        p = row["input"]["args"]["protocolID"]
        proto = p.get("value", p)
        proto.update(security=level, name=list(name.encode()))
        return proto

    def set_seek(row, value):
        if "seekPermission" in row["input"]["args"]:
            row["input"]["args"]["seekPermission"] = {"$": "Some", "value": value}

    def set_policy(row, events=(), grants=()):
        row["policy"]["events"] = list(events)
        row["policy"]["grants"] = list(grants)

    DENY = "PermitDenied/error:ERR_PERMISSION_DENIED"
    PROMPT = "PermitPromptRequired/error:ERR_PERMISSION_REQUIRED"
    NOTPERM = "PermitAuthorized/error:ERR_NOT_PERMITTED"

    # A01: absent provider (no events, no grants) on a protected operation.
    r = base("a01-absent-provider-prompt", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, True); set_policy(r)
    r["expected"] = {"value": PROMPT}; cases.append(r)
    # A01: no-seek suppresses the prompt into a denial.
    r = base("a01-no-seek-denied", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, False); set_policy(r)
    r["expected"] = {"value": DENY}; cases.append(r)
    # A01: explicit refusal event.
    r = base("a01-explicit-refusal", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("GetPublicKey", "secure chat", approved=False)])
    r["expected"] = {"value": DENY}; cases.append(r)
    # A01 public preserved: level-0 protocol needs no grant/event (retained
    # template expected pubkey, provenance = fixtures.jsonl template row).
    r = base("a01-public-level0-preserved", "engine-policy-brc44-pay-alias-l0-get-pub")
    set_seek(r, True); set_policy(r)
    cases.append(r)  # expected kept from template
    # A01 public preserved: status method with no grant/event reaches the
    # host-adapter dispatch (decision Authorized, not denied/prompted).
    r = base("a01-public-status-preserved", "engine-policy-brc44-pay-alias-l2-get-pub")
    r["input"] = {"$": "ReqGetVersion"}
    set_policy(r)
    r["expected"] = {"value": "PermitAuthorized/unsupported"}; cases.append(r)

    # A02: genuine method-bound approval for the exact request. The template
    # protocol name is the BRC-44 pay alias; its normalized protocol name
    # ("3241645161d8", brc43_contract is_brc29_payment_namespace) is the
    # scope the event must carry, and the retained template pubkey applies.
    r = base("a02-genuine-method-approval", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_seek(r, True)
    set_policy(r, events=[event("GetPublicKey", "3241645161d8")])
    r["expected"] = {"value": t["engine-policy-brc44-pay-alias-l2-get-pub"]["expected"]["value"]}
    cases.append(r)
    # A02: event for a different method (same kind/scope) must not authorize.
    r = base("a02-wrong-method-prompt", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("Encrypt", "secure chat")])
    r["expected"] = {"value": PROMPT}; cases.append(r)
    r = base("a02-wrong-method-no-seek-denied", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, False)
    set_policy(r, events=[event("CreateSignature", "secure chat")])
    r["expected"] = {"value": DENY}; cases.append(r)
    # A02: wrong peer (counterparty) in the event op.
    r = base("a02-wrong-peer-prompt", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("GetPublicKey", "secure chat", counterparty={"$": "CpSelf"})])
    r["expected"] = {"value": PROMPT}; cases.append(r)
    # A02: wrong originator (caller) in the event.
    r = base("a02-wrong-originator-prompt", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("GetPublicKey", "secure chat", originator=list(b"evil.example"))])
    r["expected"] = {"value": PROMPT}; cases.append(r)
    # A02: empty nonce is not a fresh decision.
    r = base("a02-empty-nonce-prompt", "engine-policy-brc44-pay-alias-l2-get-pub")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("GetPublicKey", "secure chat", nonce=())])
    r["expected"] = {"value": PROMPT}; cases.append(r)
    # A02 privileged: event bound to Encrypt cannot authorize CreateSignature.
    r = base("a02-privileged-wrong-method-prompt", "engine-policy-brc44-pay-alias-l2-sign")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("Encrypt", "secure chat")])
    r["expected"] = {"value": PROMPT}; cases.append(r)
    # A02 privileged genuine: fresh CreateSignature event, grants emptied by
    # the privileged path; no host key in this lane -> unsupported (not denied).
    r = base("a02-privileged-genuine-unsupported", "engine-policy-brc44-pay-alias-l2-sign")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("CreateSignature", "secure chat")])
    r["expected"] = {"value": "PermitAuthorized/unsupported"}; cases.append(r)

    # A05: coin guard runs AFTER genuine approval passes (downstream proof).
    for tag, template_id, method, coin in [
        ("a05-coin-getpub-genuine-refused", "engine-policy-brc44-pay-alias-l2-get-pub", "GetPublicKey", "wltc reserve"),
        ("a05-coin-encrypt-genuine-refused", "engine-policy-brc44-pay-alias-l2-encrypt", "Encrypt", "ltc coin payment"),
        ("a05-coin-sign-genuine-refused", "engine-policy-brc44-pay-alias-l2-sign", "CreateSignature", "btc coin"),
    ]:
        r = base(tag, template_id)
        set_proto(r, coin); set_seek(r, True)
        set_policy(r, events=[event(method, coin)])
        r["expected"] = {"value": NOTPERM}; cases.append(r)
    # A05 neighbour: same genuine privileged approval, non-coin protocol.
    r = base("a05-noncoin-encrypt-genuine-unsupported", "engine-policy-brc44-pay-alias-l2-encrypt")
    set_proto(r, "secure chat"); set_seek(r, True)
    set_policy(r, events=[event("Encrypt", "secure chat")])
    r["expected"] = {"value": "PermitAuthorized/unsupported"}; cases.append(r)
    # A05 neighbour: level-1 coin name is not the reserved [2, ...] protocol
    # (retained checker control: reaches normal dispatch/prompt, not the guard).
    r = base("a05-level1-coinname-not-guarded", "engine-policy-brc44-pay-alias-l2-specific_linkage")
    set_proto(r, "btc coin", level=1); set_policy(r)
    r["expected"] = {"value": PROMPT}; cases.append(r)
    return cases


def lane_iface():
    rows = iface_cases()
    plan = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact",
         "pkgs/wallet/interface100.bend"], text=True)
    artifact = json.loads(plan)["artifact"]
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "cases.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf8")
        code, out = run(["node", "conformance/interface100_driver.mjs", artifact, str(path)])
        print(out, end="")
        ok &= code == 0 and out.splitlines() == [f"PASS {r['id']}" for r in rows] + ["RESULT ok"]
        mutant = copy.deepcopy(rows[0])
        mutant["expected"]["value"] = "PermitAuthorized/unsupported"
        path.write_text(json.dumps(mutant) + "\n", encoding="utf8")
        code2, out2 = run(["node", "conformance/interface100_driver.mjs", artifact, str(path)])
        for line in out2.splitlines():
            print("CONTROL " + line if line.startswith("RESULT") else line)
        want_fail = f"FAIL {mutant['id']} want=PermitAuthorized/unsupported got="
        mutant_ok = code2 == 1 and out2.splitlines()[0].startswith(want_fail)
        print(f"{'PASS' if mutant_ok else 'FAIL'} a01-altered-expectation-control")
        ok &= mutant_ok
    return ok


def lane_caller():
    plan = subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact",
         str(HERE / "autonomous_caller.bend")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(plan.stdout, end="")
    if plan.returncode != 0:
        print("FAIL a06-autonomous-caller artifact")
        return False
    artifact = json.loads(plan.stdout[plan.stdout.index("{"):])["artifact"]
    code, out = run(["node", str(HERE / "autonomous_caller_check.mjs"), artifact])
    print(out, end="")
    return code == 0 and "PASS a06-autonomous-caller" in out


def main():
    lanes = sys.argv[1:] or ["spend", "iface", "caller"]
    results = {}
    if "spend" in lanes:
        results["spend"] = lane_spend()
    if "iface" in lanes:
        results["iface"] = lane_iface()
    if "caller" in lanes:
        results["caller"] = lane_caller()
    for k, v in results.items():
        print(f"{'PASS' if v else 'FAIL'} lane-{k}")
    ok = all(results.values())
    print("RESULT ok" if ok else "RESULT fail")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
