#!/usr/bin/env python3
"""Check BRC-116 / BRC-73 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc116_",
    "bsv_av1e_brc116_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc116-control",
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

    # 1. Treat zero U64 expiry as expired (1n) -> caught by bsv_brc116_u64_zero_expiry_projects_to_never.
    challenge(
        tree,
        "pkgs/wallet/permissions116.bend",
        b"def project_expiry_u64.nz(is_zero: Bool, +expiry: U64.U64, +now: U64.U64) -> Nat:\n"
        b"  match is_zero:\n"
        b"    case True{}: 0n\n"
        b"    case False{}: project_expiry_u64.cmp(U64.cmp_u64(expiry, now))",
        b"def project_expiry_u64.nz(is_zero: Bool, +expiry: U64.U64, +now: U64.U64) -> Nat:\n"
        b"  match is_zero:\n"
        b"    case True{}: 1n\n"
        b"    case False{}: project_expiry_u64.cmp(U64.cmp_u64(expiry, now))",
        "bsv_brc116_u64_zero_expiry_projects_to_never",
    )

    # 2. Leak standing grants into privileged requests -> caught by bsv_brc116_privileged_strips_standing_grants.
    challenge(
        tree,
        "pkgs/wallet/permissions116.bend",
        b"def evaluate_brc116.eff_grants(privileged: Bool, +grants: +List<WP.WalletGrant>) -> +List<WP.WalletGrant>:\n"
        b"  match privileged:\n"
        b"    case True{}: Nil{}\n"
        b"    case False{}: grants",
        b"def evaluate_brc116.eff_grants(privileged: Bool, +grants: +List<WP.WalletGrant>) -> +List<WP.WalletGrant>:\n"
        b"  match privileged:\n"
        b"    case True{}: grants\n"
        b"    case False{}: grants",
        "bsv_brc116_privileged_strips_standing_grants",
    )

    # 3. Drop renewal routing on expired tokens -> caught by bsv_brc116_expired_token_triggers_renewal.
    challenge(
        tree,
        "pkgs/wallet/permissions116.bend",
        b"def compute_prompt_route.exp(expired: Bool, grouped_enabled: Bool, pact_enabled: Bool, +origin: +List<U32>, +op: WP.OperationScope, +grants: +List<WP.WalletGrant>, +now: Nat, +manifest: Maybe<&2, ManifestPermissions>) -> PromptRoute:\n"
        b"  match expired:\n"
        b"    case True{}: RouteRenewal{}",
        b"def compute_prompt_route.exp(expired: Bool, grouped_enabled: Bool, pact_enabled: Bool, +origin: +List<U32>, +op: WP.OperationScope, +grants: +List<WP.WalletGrant>, +now: Nat, +manifest: Maybe<&2, ManifestPermissions>) -> PromptRoute:\n"
        b"  match expired:\n"
        b"    case True{}: RouteIndividual{}",
        "bsv_brc116_expired_token_triggers_renewal",
    )

    # 4. Let explicit user denial authorize -> caught by bsv_brc116_explicit_denial_overrides_seeking_disabled.
    challenge(
        tree,
        "pkgs/wallet/permissions116.bend",
        b"    case Some{False{}}: Brc116Outcome{WP.PermitDenied{\"approval-denied\"}, RouteNone{}, ledger}",
        b"    case Some{False{}}: Brc116Outcome{WP.PermitAuthorized{\"approval-denied\"}, RouteNone{}, ledger}",
        "bsv_brc116_explicit_denial_overrides_seeking_disabled",
    )

    print("BRC116_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc116-proofs-") as d:
        main(Path(d))
