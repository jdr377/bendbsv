#!/usr/bin/env python3
"""Check BRC-44 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = ("bsv_brc44_", "bsv_av1e_brc44_", "bsv_plan_cat_key_protocols_")


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc44-control",
                             "--", "bend", name, "--check-only"], cwd=tree, capture_output=True, text=True)
    report = json.loads(result.stdout)
    output = "".join(report[stream][side] for stream in ("stdout", "stderr") for side in ("head", "tail"))
    if result.returncode not in (0, 1) or report["stdout"]["truncated"] or report["stderr"]["truncated"]:
        raise SystemExit("Inconclusive check " + name + "\n" + output[-600:])
    return result.returncode, output


def challenge(tree, rel_path, old, new, law):
    path = tree / rel_path
    source = path.read_bytes()
    if source.count(old) != 1:
        raise SystemExit("Reassess mutation anchor for " + rel_path)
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
        failures = re.findall(r"Location: Laws\.(\w+)", output)
        if "SOME PROOFS FAIL" not in output or law not in failures:
            raise SystemExit("Expected failure at " + law + f" got {failures}\n" + output[-900:])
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

    # 1. Skip BRC-43 normalization in Kp.protocol_ok -> caught by quantified admin/payment normalization laws.
    challenge(
        tree,
        "pkgs/protocols/key_protocols.bend",
        b"def protocol_ok(+p: String, +m: ProtocolMethod) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:\n"
        b"  +norm = Brc43.normalize_protocol_name(p)",
        b"def protocol_ok(+p: String, +m: ProtocolMethod) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:\n"
        b"  +norm = p",
        "bsv_brc44_admin_gate_nonroot_denied",
    )
    # 2. Let privileged key override brc44_denied in exec_crypto_route -> caught by privileged-non-bypass law.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def exec_crypto_route(brc44_denied: Bool, is_priv: Bool, ppriv: Maybe<&2, +List<U32>>, +req: Request, +primary_priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match brc44_denied is_priv ppriv:\n"
        b"    case True{} _ _:\n"
        b'      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids private-key operations in the payment namespace")\n'
        b"    case False{} True{} None{}:\n"
        b'      engine_ok(st, RespUnsupported{"privileged key operation requires a wallet host privileged key manager"}, Nil{})\n'
        b"    case False{} True{} Some{sec_priv}:\n"
        b"      exec_crypto_with_key(req, sec_priv, iv, st)",
        b"def exec_crypto_route(brc44_denied: Bool, is_priv: Bool, ppriv: Maybe<&2, +List<U32>>, +req: Request, +primary_priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match brc44_denied is_priv ppriv:\n"
        b"    case _ True{} Some{sec_priv}:\n"
        b"      exec_crypto_with_key(req, sec_priv, iv, st)\n"
        b"    case True{} _ _:\n"
        b'      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids private-key operations in the payment namespace")\n'
        b"    case False{} True{} None{}:\n"
        b'      engine_ok(st, RespUnsupported{"privileged key operation requires a wallet host privileged key manager"}, Nil{})',
        "bsv_brc44_crypto_route_ignores_privileged",
    )
    # 3. Allow host adapter reply to bypass specific linkage denial -> caught by with_host denial law.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def exec_reveal_specific_key_linkage.check(is_brc29: Bool, req: Request, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match is_brc29:\n"
        b"    case True{}:\n"
        b'      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids specific key linkage revelation in the payment namespace")',
        b"def exec_reveal_specific_key_linkage.check(is_brc29: Bool, req: Request, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match is_brc29:\n"
        b"    case True{}:\n"
        b"      dispatch_host_reply(req, reply, st)",
        "bsv_brc44_specific_linkage_with_host_denied",
    )
    # 4. Drop admin-protocol guard in WP.resource_reserved -> caught by policy admin denial law.
    challenge(
        tree,
        "pkgs/wallet/permissions.bend",
        b"    case CryptoOp{id, _}:\n"
        b"      Perms.admin_reserved_protocol(id)",
        b"    case CryptoOp{id, _}:\n"
        b"      False{}",
        "bsv_brc44_policy_admin_protocol_denied",
    )
    print("BRC44_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc44-proof-") as folder:
        main(Path(folder))
