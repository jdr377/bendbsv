#!/usr/bin/env python3
"""Check BRC-104 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc104_",
    "bsv_plan_auth_real_http_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc104-control",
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

    # 1. Accept invalid HTTP request frame in encode_http_request_preimage.go -> caught by bsv_brc104_req_preimage_invalid_rejected.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"def encode_http_request_preimage.go(ok: Bool, +req: Auth.HttpRequestAuth) -> Result<&2, &2, AuthRealError, +List<U32>>:\n"
        b"  match ok req:\n"
        b"    case False{} _:\n"
        b"      Fail{InvalidHttpFrame{}}\n"
        b"    case True{} Auth.HttpRequestAuth{req_id, method, path, query, headers, body}:",
        b"def encode_http_request_preimage.go(ok: Bool, +req: Auth.HttpRequestAuth) -> Result<&2, &2, AuthRealError, +List<U32>>:\n"
        b"  match ok req:\n"
        b"    case False{} _:\n"
        b"      Done{Nil{}}\n"
        b"    case True{} Auth.HttpRequestAuth{req_id, method, path, query, headers, body}:",
        "bsv_brc104_req_preimage_invalid_rejected",
    )

    # 2. Ignore out-of-range HTTP status in parse_http_response_preimage.status_ok -> caught by bsv_brc104_parse_resp_bad_status_rejected.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"def parse_http_response_preimage.status_ok(ok: Bool, req_id: +List<U32>, status: U32, rest: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      Fail{InvalidHttpFrame{}}\n"
        b"    case True{}:\n"
        b"      parse_http_response_preimage.hdrs(read_headers(rest), req_id, status)",
        b"def parse_http_response_preimage.status_ok(ok: Bool, req_id: +List<U32>, status: U32, rest: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      parse_http_response_preimage.hdrs(read_headers(rest), req_id, status)\n"
        b"    case True{}:\n"
        b"      parse_http_response_preimage.hdrs(read_headers(rest), req_id, status)",
        "bsv_brc104_parse_resp_bad_status_rejected",
    )

    # 3. Accept trailing bytes in parse_http_request_preimage.finish -> caught by bsv_brc104_parse_req_trailing_rejected.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"def parse_http_request_preimage.finish(body_res: Result<&2, &2, AuthRealError, ParsedOptBytes>, req_id: +List<U32>, method: +List<U32>, path: +List<U32>, query: Maybe<&2, +List<U32>>, headers: +List<Auth.AuthHeader>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:\n"
        b"  match body_res:\n"
        b"    case Fail{e}:\n"
        b"      Fail{e}\n"
        b"    case Done{ParsedOptBytes{body, Cursor.Cursor{Nil{}}}}:\n"
        b"      Done{ParsedHttpRequest{req_id, method, path, query, headers, body}}\n"
        b"    case Done{_}:\n"
        b"      Fail{InvalidHttpFrame{}}",
        b"def parse_http_request_preimage.finish(body_res: Result<&2, &2, AuthRealError, ParsedOptBytes>, req_id: +List<U32>, method: +List<U32>, path: +List<U32>, query: Maybe<&2, +List<U32>>, headers: +List<Auth.AuthHeader>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:\n"
        b"  match body_res:\n"
        b"    case Fail{e}:\n"
        b"      Fail{e}\n"
        b"    case Done{ParsedOptBytes{body, _}}:\n"
        b"      Done{ParsedHttpRequest{req_id, method, path, query, headers, body}}",
        "bsv_brc104_parse_req_trailing_rejected",
    )

    # 4. Skip request-ID correlation in verify_http_response.req_id -> caught by bsv_plan_auth_real_http_response_req_id_mismatch_rejected.
    challenge(
        tree,
        "pkgs/protocols/auth_real.bend",
        b"def verify_http_response.req_id(matches: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +resp: Auth.HttpResponseAuth, +version: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthRealError, AuthenticatedHttpResponse>:\n"
        b"  match matches:\n"
        b"    case False{}:\n"
        b"      Fail{InvalidTranscript{}}\n"
        b"    case True{}:\n"
        b"      verify_http_response.pre(encode_http_response_preimage(resp), state, time, local_priv, resp, version, peer_pub, msg_nonce, your_nonce, signature)",
        b"def verify_http_response.req_id(matches: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +resp: Auth.HttpResponseAuth, +version: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthRealError, AuthenticatedHttpResponse>:\n"
        b"  match matches:\n"
        b"    case False{}:\n"
        b"      verify_http_response.pre(encode_http_response_preimage(resp), state, time, local_priv, resp, version, peer_pub, msg_nonce, your_nonce, signature)\n"
        b"    case True{}:\n"
        b"      verify_http_response.pre(encode_http_response_preimage(resp), state, time, local_priv, resp, version, peer_pub, msg_nonce, your_nonce, signature)",
        "bsv_plan_auth_real_http_response_req_id_mismatch_rejected",
    )

    print("BRC104_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc104-proof-") as folder:
        main(Path(folder))
