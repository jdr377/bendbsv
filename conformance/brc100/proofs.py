#!/usr/bin/env python3
"""Check BRC-100 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc100_",
    "bsv_av1e_wire100_",
    "bsv_av1e_brc100_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc100-control",
                             "--", "bend", name, "--check-only"], cwd=tree, capture_output=True, text=True)
    report = json.loads(result.stdout)
    output = "".join(report[stream][side] for stream in ("stdout", "stderr") for side in ("head", "tail"))
    if result.returncode not in (0, 1) or report["stdout"]["truncated"] or report["stderr"]["truncated"]:
        raise SystemExit("Inconclusive check " + name + "\n" + output[-600:])
    return result.returncode, output


def challenge(tree, rel_path, old, new, law, expect_location=None):
    path = tree / rel_path
    source = path.read_bytes()
    if source.count(old) != 1:
        raise SystemExit("Reassess mutation anchor for " + rel_path + f" (count={source.count(old)})")
    groups = [p for p in (tree / ".scratch/proof_groups").glob("group_*_proof.bend")
              if "def Laws." + law + "(" in p.read_text(encoding="utf8")]
    if not groups:
        raise SystemExit("Missing proof " + law)
    try:
        path.write_bytes(source.replace(old, new, 1))
        code, output = check(tree, rel_path)
        if code or "ALL PROOFS CHECK" not in output or "SOME PROOFS FAIL" in output:
            raise SystemExit("Mutant did not type-check\n" + output[-600:])
        _, output = check(tree, str(sorted(groups)[0].relative_to(tree)))
        failures = re.findall(r"Location: (?:Laws\.)?(\w+)", output)
        target = expect_location or law
        if "SOME PROOFS FAIL" not in output or target not in failures:
            raise SystemExit("Expected failure at " + target + f" got {failures}\n" + output[-900:])
        print("MUTATION_CAUGHT", law, flush=True)
    finally:
        path.write_bytes(source)


def main(tree):
    inputs = ["pkgs", "scripts", "cli", "adapters", "conformance/*.bend", "library.bend",
              "LAWS.bend", "PROOF.bend"]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain", "--", *inputs], cwd=ROOT):
        raise SystemExit("Commit proof inputs before replay")
    archive = tree / "proofs.tar"
    subprocess.run(["git", "archive", "-o", archive, revision, *inputs], cwd=ROOT, check=True)
    with tarfile.open(archive) as tf:
        tf.extractall(tree, filter="data")
    cmd = [sys.executable, "-B", "scripts/proof_groups.py"]
    for prefix in PREFIXES:
        cmd.extend(["--check-prefix", prefix])
    output = subprocess.run(cmd, cwd=tree, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if output.returncode or not re.search(r"PREFLIGHT PASSED \(\d+ groups\)\s*$", output.stdout):
        raise SystemExit(output.stdout[-1200:])
    print(revision, output.stdout.strip().splitlines()[-1], flush=True)

    # 1. Default omitted discovery seekPermission to True -> caught by bsv_brc100_discovery_seek_defaults_false.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def discovery_seek(seek: Maybe<&2, Bool>) -> Maybe<&2, Bool>:\n"
        b"  match seek:\n"
        b"    case Some{True{}}: Some{True{}}\n"
        b"    case _: Some{False{}}",
        b"def discovery_seek(seek: Maybe<&2, Bool>) -> Maybe<&2, Bool>:\n"
        b"  match seek:\n"
        b"    case Some{True{}}: Some{True{}}\n"
        b"    case _: Some{True{}}",
        "bsv_brc100_discovery_seek_defaults_false",
    )

    # 2. Ignore method match on host reply -> caught by bsv_brc100_host_reply_mismatch_rejected.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def host_reply_checked(valid: Result<&2, &2, Common.Diagnostic, Bool>, matched: Bool, +resp: Response, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match valid matched:\n"
        b"    case Done{True{}} True{}:\n"
        b"      engine_ok(st, resp, Nil{})\n"
        b"    case _ _:\n"
        b"      engine_err(st, \"ERR_HOST_RESPONSE\", \"wallet host returned invalid or mismatched response\")",
        b"def host_reply_checked(valid: Result<&2, &2, Common.Diagnostic, Bool>, matched: Bool, +resp: Response, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match valid matched:\n"
        b"    case Done{True{}} _:\n"
        b"      engine_ok(st, resp, Nil{})\n"
        b"    case _ _:\n"
        b"      engine_err(st, \"ERR_HOST_RESPONSE\", \"wallet host returned invalid or mismatched response\")",
        "bsv_brc100_host_reply_mismatch_rejected",
    )

    # 3. Allow denied decision to execute authorized branch -> caught by bsv_brc100_denied_decision_preserves_state_no_events.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"    case _ WalletEngineContext{_, _, st, _, _, _, _, _, _}:\n"
        b"      engine_err(st, \"ERR_PERMISSION_DENIED\", \"wallet permission denied by policy\")",
        b"    case _ WalletEngineContext{_, _, st, _, _, _, _, _, _}:\n"
        b"      engine_err(st, \"ERR_PERMISSION_REQUIRED\", \"wallet permission denied by policy\")",
        "bsv_brc100_denied_decision_preserves_state_no_events",
    )

    # 4. Accept call code 0 as CreateAction in Wire100 -> caught by bsv_brc100_wire100_unknown_call_code_zero_rejected.
    challenge(
        tree,
        "pkgs/wallet/wire100.bend",
        b"def rt_resp_method(mm: Maybe<&2, Methods.Method>, +ctx: WireRespContext, bytes: +List<U32>) -> Result<&2, &2, W.WireError, CanonicalResponseOut>:\n"
        b"  match mm:\n"
        b"    case None{}: Fail{W.WireUnknownCallCode{}}\n"
        b"    case Some{m}: rt_resp_dec(decode_response(m, ctx, bytes), ctx)",
        b"def rt_resp_method(mm: Maybe<&2, Methods.Method>, +ctx: WireRespContext, bytes: +List<U32>) -> Result<&2, &2, W.WireError, CanonicalResponseOut>:\n"
        b"  match mm:\n"
        b"    case None{}: Fail{W.WireBadFlag{}}\n"
        b"    case Some{m}: rt_resp_dec(decode_response(m, ctx, bytes), ctx)",
        "bsv_brc100_wire100_unknown_call_code_zero_rejected",
    )

    # 5. Bypass BRC-44 payment-namespace refusal in KeyLink.rev_spec.brc44 -> caught by bsv_brc100_linkage_specific_brc44_pay_denied.
    challenge(
        tree,
        "pkgs/crypto/key_linkage.bend",
        b"  match is_pay:\n"
        b"    case True{}:\n"
        b"      Fail{BadContext{}}\n"
        b"    case False{}:",
        b"  match is_pay:\n"
        b"    case True{}:\n"
        b"      Fail{SelfLinkage{}}\n"
        b"    case False{}:",
        "bsv_brc100_linkage_specific_brc44_pay_denied",
    )

    print("BRC100_PROOFS_OK mutations=5", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc100-proofs-") as d:
        main(Path(d))
