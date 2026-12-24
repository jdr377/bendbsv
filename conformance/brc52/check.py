#!/usr/bin/env python3
"""End-to-end BRC-52 Identity Certificates check across compiled Bend,
offline CLI (cli/verify.mjs), public C (libbendbsv), public JS (@bendbsv/core),
and unmodified bendbsv-wallet.
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import git, require  # noqa: E402

BRC52_PIN_PATH = ROOT / "ReferenceRepos/BRCs/peer-to-peer/0052.md"
BRC52_PIN_SHA256 = "31aeb7d62abf7efed7227f1b20ab24f21a068fd3bcb289f597a4861a09e8709f"
ORACLE_PATH = ROOT / "conformance/consumer-artifacts/certificate_oracle.mjs"
PARITY_PATH = ROOT / "conformance/consumer-artifacts/certificate_parity.mjs"
CALL_C_PATH = ROOT / "conformance/consumer-artifacts/certificate_call_c.c"


def build_cli_vectors(node: str) -> dict:
    script = f"""
import {{ fixture, issueCore, point, frame }} from {json.dumps(ORACLE_PATH.as_uri())};

// 1. BRC-52 §Compatibility and Serialization Checks: NFC é (2B) vs NFD é (3B) and AQ== (4B)
const nfcName = '\\u00e9';
const nfdName = 'e\\u0301';
const nfcBytes = Buffer.from(nfcName, 'utf8');
const nfdBytes = Buffer.from(nfdName, 'utf8');
if (nfcBytes.length !== 2 || nfdBytes.length !== 3) {{
  throw new Error('unexpected UTF-8 byte lengths for NFC/NFD');
}}
const entryHex = Buffer.concat([frame(nfcBytes), frame(Buffer.from('AQ==', 'utf8'))]).toString('hex');
if (entryHex !== '02c3a90441513d3d') {{
  throw new Error('BRC-52 compat check 2 mismatch: ' + entryHex);
}}

const f = fixture();
const issuerHex = point(f.issuer).toString('hex');
const otherCertHex = point(f.revealer).toString('hex');
const disabledTxid = Buffer.alloc(32, 0);
const disabledCert = issueCore({{
  type: f.type,
  serialNumber: Buffer.alloc(32, 0x22),
  subject: f.subject,
  issuer: f.issuer,
  txid: disabledTxid,
  vout: 0,
  fields: f.certificate.fields,
}});

// Certificate carrying both NFC é and NFD é in a specific signed order
const unicodeFields = {{ [nfcName]: 'AQ==', [nfdName]: 'Ag==' }};
const unicodeCert = issueCore({{
  type: f.type,
  serialNumber: Buffer.alloc(32, 0x33),
  subject: f.subject,
  issuer: f.issuer,
  txid: f.txid,
  vout: f.vout,
  fields: unicodeFields,
}});

const tampered = Buffer.from(f.binary);
tampered[tampered.length - 1] ^= 0x01;

console.log(JSON.stringify({{
  binary_hex: f.binary.toString('hex'),
  tampered_hex: tampered.toString('hex'),
  disabled_hex: disabledCert.binary.toString('hex'),
  type_hex: f.type.toString('hex'),
  issuer_hex: issuerHex,
  other_cert_hex: otherCertHex,
  txid_hex: f.txid.toString('hex'),
  vout: f.vout,
  unicode_serial_hex: Buffer.alloc(32, 0x33).toString('hex'),
  subject_hex: point(f.subject).toString('hex'),
  unicode_sig_hex: unicodeCert.certificate.signature,
  unicode_fields_orig: [
    {{ name_hex: nfcBytes.toString('hex'), value_hex: Buffer.from('AQ==', 'utf8').toString('hex') }},
    {{ name_hex: nfdBytes.toString('hex'), value_hex: Buffer.from('Ag==', 'utf8').toString('hex') }},
  ],
  unicode_fields_swapped: [
    {{ name_hex: nfdBytes.toString('hex'), value_hex: Buffer.from('Ag==', 'utf8').toString('hex') }},
    {{ name_hex: nfcBytes.toString('hex'), value_hex: Buffer.from('AQ==', 'utf8').toString('hex') }},
  ],
}}));
"""
    r = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True)
    require(r.returncode == 0, f"Oracle vector generation failed:\n{r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def run_cli_checks(node: str) -> int:
    v = build_cli_vectors(node)
    prep = subprocess.check_output(
        [sys.executable, "-B", str(ROOT / "scripts/conformance.py"), "--prepare-artifact", "cli/verify_core.bend"],
        cwd=ROOT, text=True,
    )
    cli_core = json.loads(prep)["artifact"]
    pol_unspent = {
        "trusted_certifiers_hex": [v["issuer_hex"]],
        "revocation_outpoints": [{"txid_hex": v["txid_hex"], "vout": v["vout"], "status": "unspent"}],
    }
    pol_spent = {
        "trusted_certifiers_hex": [v["issuer_hex"]],
        "revocation_outpoints": [{"txid_hex": v["txid_hex"], "vout": v["vout"], "status": "spent"}],
    }
    pol_untrusted = {
        "trusted_certifiers_hex": [v["other_cert_hex"]],
        "revocation_outpoints": [{"txid_hex": v["txid_hex"], "vout": v["vout"], "status": "unspent"}],
    }
    pol_wrong_vout = {
        "trusted_certifiers_hex": [v["issuer_hex"]],
        "revocation_outpoints": [{"txid_hex": v["txid_hex"], "vout": v["vout"] + 1, "status": "unspent"}],
    }
    pol_no_obs = {
        "trusted_certifiers_hex": [v["issuer_hex"]],
        "revocation_outpoints": [],
    }
    pol_disabled_allow = {
        "trusted_certifiers_hex": [v["issuer_hex"]],
        "revocation_outpoints": [],
        "allow_disabled_types_hex": [v["type_hex"]],
    }
    unicode_base = {
        "type_hex": v["type_hex"],
        "serial_hex": v["unicode_serial_hex"],
        "subject_hex": v["subject_hex"],
        "certifier_hex": v["issuer_hex"],
        "revocation_txid_hex": v["txid_hex"],
        "revocation_vout": v["vout"],
        "signature_hex": v["unicode_sig_hex"],
    }
    cli_reqs = [
        (
            {"id": "cli-brc52-wire-trusted", "op": "certificate", "certificate_hex": v["binary_hex"], "policy": pol_unspent},
            ("valid", "certificate", "trusted"),
        ),
        (
            {"id": "cli-brc52-wire-no-policy", "op": "certificate", "certificate_hex": v["binary_hex"]},
            ("missing-context", "certificate", "sig-valid-no-trust-policy"),
        ),
        (
            {"id": "cli-brc52-wire-revoked", "op": "certificate", "certificate_hex": v["binary_hex"], "policy": pol_spent},
            ("invalid", "certificate", "revoked"),
        ),
        (
            {"id": "cli-brc52-wire-untrusted-certifier", "op": "certificate", "certificate_hex": v["binary_hex"], "policy": pol_untrusted},
            ("invalid", "certificate", "untrusted-certifier"),
        ),
        (
            {"id": "cli-brc52-wire-wrong-vout", "op": "certificate", "certificate_hex": v["binary_hex"], "policy": pol_wrong_vout},
            ("missing-context", "certificate", "unknown-revocation-outpoint"),
        ),
        (
            {"id": "cli-brc52-wire-missing-obs", "op": "certificate", "certificate_hex": v["binary_hex"], "policy": pol_no_obs},
            ("missing-context", "certificate", "unknown-revocation-outpoint"),
        ),
        (
            {"id": "cli-brc52-disabled-sentinel-denied", "op": "certificate", "certificate_hex": v["disabled_hex"], "policy": pol_no_obs},
            ("missing-context", "certificate", "missing-disabled-revocation-policy"),
        ),
        (
            {"id": "cli-brc52-disabled-sentinel-allowed", "op": "certificate", "certificate_hex": v["disabled_hex"], "policy": pol_disabled_allow},
            ("valid", "certificate", "trusted"),
        ),
        (
            {"id": "cli-brc52-tampered-sig", "op": "certificate", "certificate_hex": v["tampered_hex"], "policy": pol_unspent},
            ("invalid", "certificate", "SigInvalid"),
        ),
        (
            {"id": "cli-brc52-unicode-orig-order-valid", "op": "certificate",
             "certificate": {**unicode_base, "fields": v["unicode_fields_orig"]}, "policy": pol_unspent},
            ("valid", "certificate", "trusted"),
        ),
        (
            {"id": "cli-brc52-unicode-swapped-order-invalid", "op": "certificate",
             "certificate": {**unicode_base, "fields": v["unicode_fields_swapped"]}, "policy": pol_unspent},
            ("invalid", "certificate", "SigInvalid"),
        ),
    ]
    ndjson = "\n".join(json.dumps(r) for r, _ in cli_reqs) + "\n"
    r_cli = subprocess.run([node, "cli/verify.mjs", "--core", cli_core, "--stdin"],
                           cwd=ROOT, input=ndjson, text=True, capture_output=True)
    require(r_cli.returncode == 0, f"cli/verify.mjs failed:\n{r_cli.stderr}\n{r_cli.stdout[-800:]}")
    got_lines = [json.loads(line) for line in r_cli.stdout.splitlines() if line.strip()]
    require(len(got_lines) == len(cli_reqs), f"CLI count mismatch {len(got_lines)} != {len(cli_reqs)}")
    for (req, want), got in zip(cli_reqs, got_lines):
        actual = (got["outcome"], got["scope"], got["detail"])
        require(got["id"] == req["id"] and actual == want, f"CLI {req['id']}: got {actual} want {want}")
    return len(cli_reqs)


def run_wallet_consumption(build_dir: Path, node: str, tmp: Path) -> str:
    wallet_src = ROOT.parent / "bendbsv-wallet"
    require(wallet_src.is_dir(), f"sibling bendbsv-wallet not found at {wallet_src}")
    wallet_rev = git(wallet_src, "rev-parse", "--short", "HEAD")
    wallet_copy = tmp / "wallet-copy"
    tar_path = tmp / "wallet.tar"
    subprocess.run(["git", "archive", "-o", str(tar_path), "HEAD"], cwd=wallet_src, check=True)
    wallet_copy.mkdir()
    subprocess.run(["tar", "-xf", str(tar_path), "-C", str(wallet_copy)], check=True)

    pkg_dst = wallet_copy / "node_modules" / "@bendbsv" / "core"
    shutil.copytree(build_dir / "js", pkg_dst)

    r = subprocess.run([node, "test/test_certificates.mjs", str(ORACLE_PATH)],
                       cwd=wallet_copy, capture_output=True, text=True)
    require(r.returncode == 0 and "WALLET_CERTIFICATES_OK" in r.stdout,
            f"wallet test_certificates.mjs failed:\n{r.stdout}\n{r.stderr}")
    return wallet_rev


def run_bypass_controls(build_dir: Path, c_bin: Path, wallet_worker: str, node: str, tmp: Path) -> None:
    # Bypass 1: suppress auth-failed in wallet_certificates.mjs -> breaks parity on direct/authenticatedRevealer or spent
    b1 = tmp / "bypass-auth"
    shutil.copytree(build_dir / "js", b1)
    wc1 = b1 / "esm" / "wallet_certificates.mjs"
    src = wc1.read_text(encoding="utf-8")
    anchor = "    if (!result.ok) return result.res;"
    require(src.count(anchor) == 1, "wallet_certificates bypass anchor not unique")
    wc1.write_text(
        src.replace(
            anchor,
            "    if (!result.ok && result.res.status === 'auth-failed') return { status: 'ok', envelope: new Uint8Array(0) };\n"
            "    if (!result.ok) return result.res;",
            1,
        ),
        encoding="utf-8",
        newline="\n",
    )
    r1 = subprocess.run([node, str(PARITY_PATH), str(b1 / "esm" / "wallet.mjs"), str(c_bin), wallet_worker],
                        capture_output=True, text=True)
    require(r1.returncode != 0 and "direct" in r1.stderr,
            f"Bypass 1 (auth-failed) did not fail as expected:\n{r1.stdout}\n{r1.stderr}")

    # Bypass 2: suppress permission-denied in wallet_certificates.mjs -> breaks parity on disclose
    b2 = tmp / "bypass-perm"
    shutil.copytree(build_dir / "js", b2)
    wc2 = b2 / "esm" / "wallet_certificates.mjs"
    wc2.write_text(
        src.replace(
            anchor,
            "    if (!result.ok && result.res.status === 'permission-denied') return { status: 'ok', keyringForVerifier: {} };\n"
            "    if (!result.ok) return result.res;",
            1,
        ),
        encoding="utf-8",
        newline="\n",
    )
    r2 = subprocess.run([node, str(PARITY_PATH), str(b2 / "esm" / "wallet.mjs"), str(c_bin), wallet_worker],
                        capture_output=True, text=True)
    require(r2.returncode != 0 and "disclose" in r2.stderr,
            f"Bypass 2 (permission-denied) did not fail as expected:\n{r2.stdout}\n{r2.stderr}")
    print("BYPASS_CONTROLS_OK count=2", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    # 1. Verify pinned BRC-52 SHA-256
    require(BRC52_PIN_PATH.is_file(), f"missing pinned BRC-52 doc: {BRC52_PIN_PATH}")
    pin_sha = hashlib.sha256(BRC52_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC52_PIN_SHA256, f"BRC-52 pin mismatch: {pin_sha}")

    # 2. Verify build directory & manifest hashes
    build_dir = args.build_dir.resolve()
    manifest_data = json.loads(args.manifest.read_text(encoding="utf-8"))
    for rel, expected_sha in manifest_data["artifacts"].items():
        p = build_dir / rel
        require(p.is_file(), f"missing build artifact: {rel}")
        actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        require(actual_sha == expected_sha, f"artifact hash mismatch for {rel}")
    manifest_sha = hashlib.sha256(args.manifest.read_bytes()).hexdigest()[:12]

    node = shutil.which("node") or shutil.which("node.exe")
    require(node is not None, "node not found")
    cc = shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
    require(cc is not None, "C compiler not found")

    with tempfile.TemporaryDirectory(prefix="brc52-check-") as td:
        tmp = Path(td)

        # 3. Compiled Bend certificates-interop + certificates-contract (native)
        interop_rep = tmp / "interop.json"
        r_inter = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--fixtures", "conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl",
             "--runner", "conformance/certificates_real_runner.bend",
             "--backend", "native", "--report", str(interop_rep)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_inter.returncode == 0, f"certificates-interop failed:\n{r_inter.stdout}\n{r_inter.stderr}")
        inter_data = json.loads(interop_rep.read_text(encoding="utf-8"))
        require(inter_data["fail_count"] == 0 and inter_data["pass"] == inter_data["fixtures"], "interop partial pass")

        contract_rep = tmp / "contract.json"
        r_con = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--fixtures", "conformance/fixtures/certificates/contract_fixtures.jsonl",
             "--runner", "conformance/certificates_contract_runner.bend",
             "--backend", "native", "--report", str(contract_rep)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_con.returncode == 0, f"certificates-contract failed:\n{r_con.stdout}\n{r_con.stderr}")
        con_data = json.loads(contract_rep.read_text(encoding="utf-8"))
        require(con_data["fail_count"] == 0 and con_data["pass"] == con_data["fixtures"], "contract partial pass")
        print(f"BEND_CERTS_OK interop={inter_data['pass']} contract={con_data['pass']}", flush=True)

        # 4. Offline CLI verifier (cli/verify.mjs op=certificate + NFC/NFD compatibility checks)
        cli_count = run_cli_checks(node)
        print(f"CLI_OK count={cli_count}", flush=True)

        # 5. Public C + JS parity (libbendbsv bendbsv_wallet_certificate == @bendbsv/core certificates)
        c_bin = tmp / "certificate_call_c"
        r_cc = subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror",
             f"-I{build_dir / 'c' / 'include'}",
             str(CALL_C_PATH), str(build_dir / "c" / "lib" / "libbendbsv.a"),
             "-o", str(c_bin)],
            capture_output=True, text=True,
        )
        require(r_cc.returncode == 0, f"C compile failed:\n{r_cc.stdout}\n{r_cc.stderr}")
        wallet_worker = str(build_dir / "c" / "libexec" / "bendbsv-wallet-worker")
        r_par = subprocess.run(
            [node, str(PARITY_PATH), str(build_dir / "js" / "esm" / "wallet.mjs"), str(c_bin), wallet_worker],
            capture_output=True, text=True,
        )
        require(r_par.returncode == 0 and "CERTIFICATE_PARITY_OK" in r_par.stdout,
                f"C/JS parity failed:\n{r_par.stdout}\n{r_par.stderr}")
        print("C_JS_PARITY_OK", flush=True)

        # 6. Unmodified bendbsv-wallet consumption with fresh local @bendbsv/core installed
        wallet_rev = run_wallet_consumption(build_dir, node, tmp)
        print(f"WALLET_OK rev={wallet_rev}", flush=True)

        # 7. Bend-bypass controls
        run_bypass_controls(build_dir, c_bin, wallet_worker, node, tmp)

    core_rev = git(ROOT, "rev-parse", "--short", "HEAD")
    print(
        f"BRC52_OK core={core_rev} build_manifest={manifest_sha} wallet={wallet_rev} "
        f"interop={inter_data['pass']} contract={con_data['pass']} cli={cli_count} bypass=2",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
