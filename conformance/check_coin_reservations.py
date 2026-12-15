"""BRC-100 application boundary. Run from repository root with Python 3."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

# Independent oracle from pinned BRC-213 L71,81,92-93 and L213-215.
PIN = "04d57f9fd28574dd37706400c4bb67caf18013a6b9170ca367c285776d03bdec"
NAMES = {
    "BRC-0213-R018": ["wltc reserve", "bch coin", "btc coin", "doge coin"],
    "BRC-0213-R055": ["ltc coin payment", "bch coin payment", "btc coin payment", "doge coin payment"],
}
METHODS = {
    "get-pub": "GetPublicKey", "sign": "CreateSignature", "encrypt": "Encrypt",
    "decrypt": "Decrypt", "create_hmac": "CreateHmac", "verify_hmac": "VerifyHmac",
    "verify-sig": "VerifySignature", "specific_linkage": "RevealSpecificKeyLinkage",
}
DENY = "PermitAuthorized/error:ERR_NOT_PERMITTED"
# Privileged methods are never authorized by standing grants (BRC-0073 L57;
# BRC-0116 privileged inclusion rules): seek=false templates deny, and the
# specific-linkage template (no seek field) prompts for a one-off decision.
PRIV_DENY = "PermitDenied/error:ERR_PERMISSION_DENIED"
PASS_THROUGH = "PermitPromptRequired/error:ERR_PERMISSION_REQUIRED"
PRIVILEGED_METHODS = {"sign", "encrypt", "decrypt", "create_hmac", "verify_hmac"}


def cases():
    pins = json.loads(Path("planning/brc-coverage.json").read_bytes())["standards"]
    spec = next(p for p in pins if p["number"] == 213)
    if spec["sha256"] != PIN or hashlib.sha256(Path(spec["path"]).read_bytes()).hexdigest() != PIN:
        raise ValueError("BRC-213 changed. Review the oracle before accepting new results.")
    audit = Path("planning/brc-formalization/REQUIREMENTS.jsonl")
    with audit.open(encoding="utf8") as stream:
        sources = [(r["requirement_id"], r["source"]) for r in map(json.loads, stream) if r["requirement_id"] in NAMES]
    anchors = [(req, s["path"], s["sha256"], s["lines"]) for req, s in sources]
    if sorted(anchors) != [(req, spec["path"], PIN, [n, n]) for req, n in zip(NAMES, (92, 215), strict=True)]:
        raise ValueError("Review BRC-213 audit sources before running the gate")
    rows = Path("conformance/fixtures/interface100/fixtures.jsonl").read_text(encoding="utf8")
    templates = {}
    for line in rows.split("\n"):
        if line.strip():
            row = json.loads(line)
            templates[row["id"]] = row

    def build(tag, method, name, level=2, expected=None, privileged=False):
        if expected is None:
            if method == "specific_linkage":
                expected = PASS_THROUGH
            elif method in PRIVILEGED_METHODS:
                expected = PRIV_DENY
            else:
                expected = DENY
        key = ("engine-host-privileged-secondary-key-getpub" if privileged else
               "engine-policy-brc44-pay-alias-l2-" + method)
        row = copy.deepcopy(templates[key])
        if row["input"]["$"] != "Req" + METHODS[method]:
            raise ValueError("wrong method in " + key)
        protocol = row["input"]["args"]["protocolID"]
        protocol.get("value", protocol).update(security=level, name=list(name.encode()))
        scope = row["policy"]["grants"][0]["token"]["scope"]
        scope.update(level=level, name=list(name.strip().lower().encode()))
        row.update(id=tag + "-" + method, expected={"value": expected})
        return row

    for req, names in NAMES.items():
        for name in names:
            tag = req + "-" + name.replace(" ", "-")
            for method in METHODS:
                yield build(tag, method, name)
            # Exercise the actual §2 self/1 and §7 sender/16-byte recipes
            # with the primary key, in addition to arbitrary IDs and peers.
            for method in ("get-pub", "sign"):
                row = build(tag + "-recipe", method, name)
                args = row["input"]["args"]
                args.update(privileged={"$": "None"}, privilegedReason={"$": "None"})
                row["expected"] = {"value": DENY}  # privileged cleared: operation-layer refusal
                payment = req == "BRC-0213-R055"
                key = "0123456789abcdef0123456789abcdef" if payment else "1"
                args["keyID"] = {"$": "Some", "value": key} if method == "get-pub" else key
                if not payment:
                    args["counterparty"] = {"$": "Some", "value": {"$": "Self"}}
                    row["policy"]["grants"][0]["token"]["scope"]["counterparty"] = {"$": "CpSelf"}
                yield row
            yield build(tag + "-privileged", "get-pub", "  " + name.upper() + " ")
    # Near neighbours must reach normal dispatch. A universal denial fails.
    for level, name in [(1, "btc coin"), (2, "btc coin extra"), (2, "ltc coin")]:
        yield build(f"control-{level}-{name.replace(' ', '-')}", "specific_linkage",
                    name, level, PASS_THROUGH)


def main():
    rows = list(cases())
    plan = subprocess.check_output([sys.executable, "-B", "scripts/conformance.py",
                                    "--prepare-artifact", "pkgs/wallet/interface100.bend"])
    artifact = json.loads(plan)["artifact"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "cases.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf8")
        command = ["node", "conformance/interface100_driver.mjs", artifact, str(path)]
        result = subprocess.run(command, stdout=subprocess.PIPE, text=True)
        lines = result.stdout.splitlines()
        if result.returncode or lines != ["PASS " + row["id"] for row in rows] + ["RESULT ok"]:
            print(result.stdout)
            raise SystemExit("Incomplete or contradictory coin reservation results")
        mutant = copy.deepcopy(rows[0])
        mutant["expected"]["value"] = PASS_THROUGH
        path.write_text(json.dumps(mutant), encoding="utf8")
        bad = subprocess.run(command, stdout=subprocess.PIPE, text=True)
        failure = f"FAIL {mutant['id']} want={PASS_THROUGH} got={DENY}"
        if bad.returncode != 1 or bad.stdout.splitlines() != [failure, "RESULT fail"]:
            raise SystemExit("Driver did not reject the altered expectation as required")
    print("PASS altered expectation rejected")
    print(f"PASS {len(rows)} compiled BRC-100 application cases for {', '.join(NAMES)}")


if __name__ == "__main__":
    main()
