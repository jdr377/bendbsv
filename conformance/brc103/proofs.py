#!/usr/bin/env python3
"""Check BRC-103 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc103_",
    "bsv_av1e_brc103_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc103-control",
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

    # 1. Bypass outbound certificate gate in send_general_message.cert_gate -> caught by bsv_brc103_send_general_cert_required_blocks.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"def send_general_message.cert_gate(creq: Bool, cval: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:\n"
        b"  match creq cval:\n"
        b"    case True{} False{}:\n"
        b"      Fail{CertificateRequired{}}\n"
        b"    case _ _:\n"
        b"      send_general_message.pub(local_identity_pub(local_priv), state, sess, time, local_priv, msg_nonce, peer_pub, peer_nonce, payload)",
        b"def send_general_message.cert_gate(creq: Bool, cval: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:\n"
        b"  match creq cval:\n"
        b"    case True{} False{}:\n"
        b"      send_general_message.pub(local_identity_pub(local_priv), state, sess, time, local_priv, msg_nonce, peer_pub, peer_nonce, payload)\n"
        b"    case _ _:\n"
        b"      send_general_message.pub(local_identity_pub(local_priv), state, sess, time, local_priv, msg_nonce, peer_pub, peer_nonce, payload)",
        "bsv_brc103_send_general_cert_required_blocks",
    )

    # 2. Treat UnknownRevocation as Trusted in verify_one_cert.trust -> caught by bsv_brc103_cert_resp_unknown_revocation_rejected.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"    case Cert.UnknownRevocation{}:\n"
        b"      Fail{UnknownCertificateRevocation{}}",
        b"    case Cert.UnknownRevocation{}:\n"
        b"      verify_one_cert.fields(non_empty_list(Cert.KeyringEntry, entries), find_requested_fields(certificate_policy_types(policy), type_id), cert, entries, peer_pub, local_priv)",
        "bsv_brc103_cert_resp_unknown_revocation_rejected",
    )

    # 3. Accept bad signature in receive_certificate_request.sig -> caught by bsv_brc103_cert_req_bad_sig_rejected.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"def receive_certificate_request.sig(sig_valid: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +requested: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:\n"
        b"  match sig_valid sess time:\n"
        b"    case False{} _ _:\n"
        b"      Fail{InvalidSignature{}}\n"
        b"    case True{} AuthSession{sn, pn, pk, _, creq, cval, pol, _, used} TimePolicy{now, _, _}:\n"
        b"      +next_sess : AuthSession = AuthSession{sn, pn, pk, True{}, creq, cval, pol, now, Con{msg_nonce, used}}\n"
        b"      Done{CertRequestRecvOut{put_session(state, next_sess), peer_pub, public_certificate_request(requested)}}",
        b"def receive_certificate_request.sig(sig_valid: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +requested: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:\n"
        b"  match sig_valid sess time:\n"
        b"    case False{} AuthSession{sn, pn, pk, _, creq, cval, pol, _, used} TimePolicy{now, _, _}:\n"
        b"      +next_sess : AuthSession = AuthSession{sn, pn, pk, True{}, creq, cval, pol, now, Con{msg_nonce, used}}\n"
        b"      Done{CertRequestRecvOut{put_session(state, next_sess), peer_pub, public_certificate_request(requested)}}\n"
        b"    case True{} AuthSession{sn, pn, pk, _, creq, cval, pol, _, used} TimePolicy{now, _, _}:\n"
        b"      +next_sess : AuthSession = AuthSession{sn, pn, pk, True{}, creq, cval, pol, now, Con{msg_nonce, used}}\n"
        b"      Done{CertRequestRecvOut{put_session(state, next_sess), peer_pub, public_certificate_request(requested)}}",
        "bsv_brc103_cert_req_bad_sig_rejected",
    )

    # 4. Leak local revocation view in public_certificate_request -> caught by bsv_av1e_brc103_request_keeps_revocation_local.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"def public_certificate_request(+policy: CertificatePolicy) -> CertificatePolicy:\n"
        b"  CertificatePolicy{certificate_policy_certifiers(policy), certificate_policy_types(policy), Nil{}}",
        b"def public_certificate_request(+policy: CertificatePolicy) -> CertificatePolicy:\n"
        b"  policy",
        "bsv_av1e_brc103_request_keeps_revocation_local",
    )

    print("BRC103_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc103-proof-") as folder:
        main(Path(folder))
