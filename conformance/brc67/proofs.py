#!/usr/bin/env python3
"""Check BRC-67 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc67_",
    "bsv_plan_spv_receipt_",
    "bsv_plan_spv_package_script_verified_terminal",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc67-control",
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

    # 1. Accept zero subject fee in receipt check -> caught by bsv_plan_spv_receipt_zero_subject_fee_rejected.
    challenge(
        tree,
        "pkgs/merkle/spv_package.bend",
        b"def check_receipt_subject.pos(pos: Bool, txid: +List<U32>, tx: Tx.TransactionBytes, subject_fee: U64.U64, total: U64.U64, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:\n"
        b"  match pos:\n"
        b"    case False{}:\n"
        b"      Fail{SubjectFeeNotPositive{}}\n"
        b"    case True{}:\n"
        b"      check_receipt_subject.terms_done(check_payment_terms(tx, terms), txid, subject_fee, total)",
        b"def check_receipt_subject.pos(pos: Bool, txid: +List<U32>, tx: Tx.TransactionBytes, subject_fee: U64.U64, total: U64.U64, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:\n"
        b"  match pos:\n"
        b"    case False{}:\n"
        b"      check_receipt_subject.terms_done(check_payment_terms(tx, terms), txid, subject_fee, total)\n"
        b"    case True{}:\n"
        b"      check_receipt_subject.terms_done(check_payment_terms(tx, terms), txid, subject_fee, total)",
        "bsv_plan_spv_receipt_zero_subject_fee_rejected",
    )
    # 2. Ignore locktime mismatch in PaymentTerms -> caught by bsv_plan_spv_receipt_terms_locktime_mismatch_rejected.
    challenge(
        tree,
        "pkgs/merkle/spv_package.bend",
        b"def terms.check_locktime(eq_lt: Bool, inputs: +List<Tx.TxInBytes>, expected: ExpectedSequences) -> Result<&2, &2, PackageError, Unit>:\n"
        b"  match eq_lt:\n"
        b"    case False{}:\n"
        b"      Fail{PaymentTermsLocktimeMismatch{}}\n"
        b"    case True{}:\n"
        b"      terms.check_sequences(inputs, expected)",
        b"def terms.check_locktime(eq_lt: Bool, inputs: +List<Tx.TxInBytes>, expected: ExpectedSequences) -> Result<&2, &2, PackageError, Unit>:\n"
        b"  match eq_lt:\n"
        b"    case False{}:\n"
        b"      terms.check_sequences(inputs, expected)\n"
        b"    case True{}:\n"
        b"      terms.check_sequences(inputs, expected)",
        "bsv_plan_spv_receipt_terms_locktime_mismatch_rejected",
    )
    # 3. Skip caller minimum_tx_fee check -> caught by bsv_brc67_unmined_fee_below_policy_rejected.
    challenge(
        tree,
        "pkgs/merkle/spv_package.bend",
        b"def verify_unmined.fee(fee_ok: Bool, +tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, policy: PackagePolicy, fee: U64.U64) -> Result<&2, &2, PackageError, U64.U64>:\n"
        b"  match fee_ok:\n"
        b"    case False{}:\n"
        b"      Fail{FeeBelowPolicy{}}\n"
        b"    case True{}:\n"
        b"      match tx:\n"
        b"        case Tx.TransactionBytes{_, inputs, _, _}:\n"
        b"          verify_unmined.finish(verify_spend_scripts.resolved(Value.resolve_inputs(inputs, sources), tx, policy), fee)",
        b"def verify_unmined.fee(fee_ok: Bool, +tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, policy: PackagePolicy, fee: U64.U64) -> Result<&2, &2, PackageError, U64.U64>:\n"
        b"  match fee_ok:\n"
        b"    case False{}:\n"
        b"      Done{fee}\n"
        b"    case True{}:\n"
        b"      match tx:\n"
        b"        case Tx.TransactionBytes{_, inputs, _, _}:\n"
        b"          verify_unmined.finish(verify_spend_scripts.resolved(Value.resolve_inputs(inputs, sources), tx, policy), fee)",
        "bsv_brc67_unmined_fee_below_policy_rejected",
    )
    # 4. Accept underpaid output in verifyPayment -> caught by bsv_brc67_payment_amount_short_rejected.
    challenge(
        tree,
        "pkgs/merkle/spv_package.bend",
        b"def verify_payment_one.res(found: MatchOutputState, index: U32) -> Result<&2, &2, PackageError, +List<Tx.TxOutBytes>>:\n"
        b"  match found:\n"
        b"    case MatchAbsent{}:\n"
        b"      Fail{PaymentScriptMismatch{index}}\n"
        b"    case MatchShort{}:\n"
        b"      Fail{PaymentAmountShort{index}}\n"
        b"    case MatchFound{remaining}:\n"
        b"      Done{remaining}",
        b"def verify_payment_one.res(found: MatchOutputState, index: U32) -> Result<&2, &2, PackageError, +List<Tx.TxOutBytes>>:\n"
        b"  match found:\n"
        b"    case MatchAbsent{}:\n"
        b"      Fail{PaymentScriptMismatch{index}}\n"
        b"    case MatchShort{}:\n"
        b"      Done{Nil{}}\n"
        b"    case MatchFound{remaining}:\n"
        b"      Done{remaining}",
        "bsv_brc67_payment_amount_short_rejected",
    )
    print("BRC67_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc67-proof-") as folder:
        main(Path(folder))
