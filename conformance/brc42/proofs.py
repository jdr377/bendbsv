"""Check the committed proof groups, then challenge them in an isolated tree."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = ("bsv_bkds_", "bsv_plan_brc42_", "bsv_av1e_brc42_", "bsv_plan_certificates_real_",
            "bsv_plan_auth_real_", "bsv_plan_cat_auth_", "bsv_plan_cat_legacy_auth_")


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "bkds-control",
                             "--", "bend", name, "--check-only"], cwd=tree, capture_output=True, text=True)
    report = json.loads(result.stdout)
    output = "".join(report[stream][side] for stream in ("stdout", "stderr") for side in ("head", "tail"))
    if result.returncode not in (0, 1) or report["stdout"]["truncated"] or report["stderr"]["truncated"]:
        raise SystemExit("Inconclusive check " + name + "\n" + output[-600:])
    return result.returncode, output


def challenge(tree, module, old, new, law):
    path = tree / "pkgs/crypto" / module
    source = path.read_bytes()
    if source.count(old) != 1:
        raise SystemExit("Reassess mutation for " + module)
    groups = [p for p in (tree / ".scratch/proof_groups").glob("group_*_proof.bend")
              if "def Laws." + law + "(" in p.read_text()]
    if not groups:
        raise SystemExit("Missing proof " + law)
    try:
        path.write_bytes(source.replace(old, new))
        code, output = check(tree, str(path.relative_to(tree)))
        if code or "ALL PROOFS CHECK" not in output or "SOME PROOFS FAIL" in output:
            raise SystemExit("Mutant did not type-check\n" + output[-600:])
        _, output = check(tree, str(sorted(groups)[0].relative_to(tree)))
        failures = re.findall(r"Location: Laws\.(\w+)", output)
        if "SOME PROOFS FAIL" not in output or not failures or failures[0] != law:
            raise SystemExit("Expected failure at " + law + "\n" + output[-900:])
        print("MUTATION_CAUGHT", law)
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
    challenge(tree, "brc42_limb.bend", b"Hmac.hmac_sha256(shared_sec, invoice)",
              b"Hmac.hmac_sha256(invoice, shared_sec)", "bsv_bkds_shared_encoding")
    challenge(tree, "brc42_contract.bend", b"sign.guard(Common.bytes_eq(master, child), child, digest)",
              b"sign.guard(Bool.and(False{}, Common.bytes_eq(master, child)), child, digest)",
              "bsv_bkds_identity_refused")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="bkds-proof-") as folder:
        main(Path(folder))
