#!/usr/bin/env python3
"""End-to-end BRC-103 Peer-to-Peer Mutual Authentication & Certificate Exchange
check across compiled Bend (auth-real native C), public C (libbendbsv),
public JS (@bendbsv/core), unmodified bendbsv-wallet certificate composition,
and Bend-bypass controls.
"""
import argparse
import base64
import hashlib
import hmac
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import git, require  # noqa: E402

BRC103_PIN_PATH = ROOT / "ReferenceRepos/BRCs/peer-to-peer/0103.md"
BRC103_PIN_SHA256 = "014561dcae0a13ad232970a63be06b6ebc9535b131db453d0718f2336a2f8c18"
CERT_ORACLE_PATH = ROOT / "conformance/consumer-artifacts/certificate_oracle.mjs"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

SHARED_IDS = [
    "brc103-handshake-init-and-resp-ok",
    "brc103-general-roundtrip-a-to-b-and-b-to-a-ok",
    "brc103-general-replay-rejected",
    "brc103-general-tampered-payload-rejected",
    "brc103-general-wrong-identity-rejected",
    "brc103-initial-request-replay-rejected",
    "brc103-initial-response-reuse-rejected",
    "brc103-initial-response-wrong-pin-rejected",
    "brc103-expired-session-rejected",
    "brc103-clock-skew-rejected",
    "brc103-cert-required-blocks-general",
    "brc103-cert-req-and-resp-selective-disclosure-ok",
    "brc103-cert-spent-revocation-rejected",
    "brc103-cert-unknown-and-untrusted-rejected",
]


# --- Independent pure-Python BRC-42 / BRC-43 / RFC 6979 / DER oracle ---

def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def scalar_mul(k: int, pt):
    k %= SECP_N
    acc, addend = None, pt
    while k:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def sec_compressed(pt) -> bytes:
    x, y = pt
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def parse_sec(b: bytes):
    assert len(b) == 33 and b[0] in (2, 3)
    x = int.from_bytes(b[1:], "big")
    y2 = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y2, (SECP_P + 1) // 4, SECP_P)
    assert (y * y) % SECP_P == y2
    if (y & 1) != (b[0] & 1):
        y = SECP_P - y
    return (x, y)


def rfc6979_k(priv: int, z_bytes: bytes) -> int:
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(z_bytes, "big") % SECP_N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < SECP_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def der_int(n: int) -> bytes:
    raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return bytes([0x02, len(raw)]) + raw


def ecdsa_sign_low_s(priv: int, z_bytes: bytes) -> bytes:
    z = int.from_bytes(z_bytes, "big")
    k = rfc6979_k(priv, z_bytes)
    r = scalar_mul(k, SECP_G)[0] % SECP_N
    s = (pow(k, SECP_N - 2, SECP_N) * (z + r * priv)) % SECP_N
    if s > SECP_N // 2:
        s = SECP_N - s
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def brc103_sign_oracle(local_priv: int, peer_pub: bytes, nonce_a: bytes, nonce_b: bytes, data: bytes) -> bytes:
    inv = b"2-auth message signature-" + base64.b64encode(nonce_a) + b" " + base64.b64encode(nonce_b)
    shared = sec_compressed(scalar_mul(local_priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(shared, inv, hashlib.sha256).digest(), "big") % SECP_N
    child = (local_priv + tweak) % SECP_N
    return ecdsa_sign_low_s(child, hashlib.sha256(data).digest())


def compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return bytes([253, n & 0xFF, (n >> 8) & 0xFF])
    raise ValueError("compact_size overflow")


def framed(b: bytes) -> bytes:
    return compact_size(len(b)) + b


def enc_rev_view(obs: list[tuple[bytes, int, int]], allow: list[bytes]) -> bytes:
    out = bytearray(compact_size(len(obs)))
    for txid, vout, tag in obs:
        out += txid + struct.pack("<IB", vout, tag)
    out += compact_size(len(allow))
    for tid in allow:
        out += tid
    return bytes(out)


def enc_policy(certifiers: list[bytes], types: list[tuple[bytes, list[str]]], rev_view: bytes) -> bytes:
    out = bytearray(compact_size(len(certifiers)))
    for c in certifiers:
        out += c
    out += compact_size(len(types))
    for tid, fields in types:
        out += tid + compact_size(len(fields))
        for f in fields:
            out += framed(f.encode("utf-8"))
    out += rev_view
    return bytes(out)


def build_verifiable_cert_env(node: str, bob_priv_int: int, alice_priv_int: int, certifier_priv_int: int) -> dict:
    script = f"""
import {{ b64, base64, count, frame, issueCore, point, seal, sharedKey }} from {json.dumps(CERT_ORACLE_PATH.as_uri())};

const type = Buffer.alloc(32, 0x52);
const serialNumber = Buffer.alloc(32, 0x77);
const subject = {bob_priv_int}n;
const verifier = {alice_priv_int}n;
const issuer = {certifier_priv_int}n;
const txid = Buffer.from('12' + '34'.repeat(31), 'hex');
const vout = 3;

const kName = Buffer.alloc(32, 0x21);
const kEmail = Buffer.alloc(32, 0x22);
const fields = {{
  name: seal(kName, Buffer.alloc(32, 0x31), Buffer.from('Bob Builder', 'utf8')),
  email: seal(kEmail, Buffer.alloc(32, 0x32), Buffer.from('bob@example.test', 'utf8')),
}};
const issued = issueCore({{ type, serialNumber, subject, issuer, txid, vout, fields }});

// Verifier keyring reveals ONLY 'name' (selective disclosure)
const wrapKey = sharedKey(subject, verifier, '2-certificate field encryption-' + b64(serialNumber) + ' name');
const wrappedName = base64(seal(wrapKey, Buffer.alloc(32, 0x41), kName));
const keyringMap = Buffer.concat([count(1), frame(Buffer.from('name', 'utf8')), frame(wrappedName)]);
const env = Buffer.concat([frame(issued.binary), keyringMap]);

// Master keyring for wallet runtime test (subject <-> issuer)
const mKeyName = sharedKey(subject, issuer, '2-certificate field encryption-name');
const mKeyEmail = sharedKey(subject, issuer, '2-certificate field encryption-email');
const masterKeyring = {{
  name: seal(mKeyName, Buffer.alloc(32, 0x51), kName),
  email: seal(mKeyEmail, Buffer.alloc(32, 0x52), kEmail),
}};

console.log(JSON.stringify({{
  cert_type_hex: type.toString('hex'),
  certifier_pub_hex: point(issuer).toString('hex'),
  rev_txid_hex: txid.toString('hex'),
  rev_vout: vout,
  verifiable_cert_env_hex: env.toString('hex'),
  core_cert_json: issued.certificate,
  core_cert_binary_hex: issued.binary.toString('hex'),
  master_keyring: masterKeyring,
  revealed_field_name: 'name',
  revealed_field_value: 'Bob Builder',
}}));
"""
    r = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True)
    require(r.returncode == 0, f"cert oracle failed:\n{r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def generate_vectors(node: str) -> dict:
    alice_priv = 0x11
    bob_priv = 0x1D
    carol_priv = 0x29
    certifier_priv = 0x37
    alice_pub = sec_compressed(scalar_mul(alice_priv, SECP_G))
    bob_pub = sec_compressed(scalar_mul(bob_priv, SECP_G))
    carol_pub = sec_compressed(scalar_mul(carol_priv, SECP_G))

    n_a = bytes([0xA1] * 32)
    n_b = bytes([0xB1] * 32)
    n_m1 = bytes([0x11] * 32)
    n_m2 = bytes([0x22] * 32)
    n_a2 = bytes([0xA2] * 32)
    n_b2 = bytes([0xB2] * 32)
    n_c1 = bytes([0xC1] * 32)
    n_c2 = bytes([0xC2] * 32)
    n_c3 = bytes([0xC3] * 32)
    n_c4 = bytes([0xC4] * 32)

    # Independent oracle signature for Bob's initialResponse over (n_a || n_b)
    expected_init_resp_sig = brc103_sign_oracle(bob_priv, alice_pub, n_a, n_b, n_a + n_b)

    cert = build_verifiable_cert_env(node, bob_priv, alice_priv, certifier_priv)
    certifier_pub = bytes.fromhex(cert["certifier_pub_hex"])
    cert_type = bytes.fromhex(cert["cert_type_hex"])
    rev_txid = bytes.fromhex(cert["rev_txid_hex"])
    rev_vout = cert["rev_vout"]
    env_bytes = bytes.fromhex(cert["verifiable_cert_env_hex"])
    certs_bundle = compact_size(1) + framed(env_bytes)

    rev_unspent = enc_rev_view([(rev_txid, rev_vout, 1)], [])
    rev_spent = enc_rev_view([(rev_txid, rev_vout, 2)], [])
    pol_unspent = enc_policy([certifier_pub], [(cert_type, [cert["revealed_field_name"]])], rev_unspent)
    pol_untrusted = enc_policy([carol_pub], [(cert_type, [cert["revealed_field_name"]])], rev_unspent)

    return {
        "alice_priv_hex": alice_priv.to_bytes(32, "big").hex(),
        "alice_pub_hex": alice_pub.hex(),
        "bob_priv_hex": bob_priv.to_bytes(32, "big").hex(),
        "bob_pub_hex": bob_pub.hex(),
        "carol_priv_hex": carol_priv.to_bytes(32, "big").hex(),
        "carol_pub_hex": carol_pub.hex(),
        "certifier_pub_hex": certifier_pub.hex(),
        "cert_type_hex": cert_type.hex(),
        "rev_txid_hex": rev_txid.hex(),
        "rev_vout": rev_vout,
        "verifiable_cert_env_hex": env_bytes.hex(),
        "certs_bundle_hex": certs_bundle.hex(),
        "policy_unspent_hex": pol_unspent.hex(),
        "policy_untrusted_hex": pol_untrusted.hex(),
        "rev_view_spent_hex": rev_spent.hex(),
        "expected_init_resp_sig_hex": expected_init_resp_sig.hex(),
        "nonce_a_hex": n_a.hex(),
        "nonce_b_hex": n_b.hex(),
        "nonce_m1_hex": n_m1.hex(),
        "nonce_m2_hex": n_m2.hex(),
        "nonce_a2_hex": n_a2.hex(),
        "nonce_b2_hex": n_b2.hex(),
        "nonce_c1_hex": n_c1.hex(),
        "nonce_c2_hex": n_c2.hex(),
        "nonce_c3_hex": n_c3.hex(),
        "nonce_c4_hex": n_c4.hex(),
        "time_t0_hex": struct.pack("<QQQ", 1000, 600, 30).hex(),
        "time_expired_hex": struct.pack("<QQQ", 2000, 600, 30).hex(),
        "time_skew_hex": struct.pack("<QQQ", 900, 600, 30).hex(),
        "revealed_field_name": cert["revealed_field_name"],
        "revealed_field_value": cert["revealed_field_value"],
        "revealed_field_name_hex": cert["revealed_field_name"].encode("utf-8").hex(),
        "revealed_field_value_hex": cert["revealed_field_value"].encode("utf-8").hex(),
        "core_cert_json": cert["core_cert_json"],
        "core_cert_binary_hex": cert["core_cert_binary_hex"],
        "master_keyring": cert["master_keyring"],
    }


def c_array(name: str, hex_str: str) -> str:
    raw = bytes.fromhex(hex_str)
    elems = ", ".join(str(b) for b in raw)
    return f"static const uint8_t {name}[{len(raw)}] = {{{elems}}};\n"


def write_vectors_h(path: Path, v: dict) -> None:
    parts = ["#pragma once\n#include <stdint.h>\n\n"]
    for key, val in v.items():
        if key.endswith("_hex") and isinstance(val, str):
            parts.append(c_array(key[:-4], val))
    path.write_text("".join(parts), encoding="utf-8", newline="\n")


def parse_pass_ids(stdout: str) -> list[str]:
    return [line.split(" ", 1)[1].strip() for line in stdout.splitlines() if line.startswith("PASS ")]


def run_wallet_composition(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> str:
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

    probe = tmp / "wallet_brc103_probe.mjs"
    probe.write_text(
        f"""
import {{ readFileSync }} from 'node:fs';
import {{
  WalletRuntime,
  MemoryCasStore,
  MemoryHeaderStore,
  createLocalKeyProvider,
  deterministicEntropy,
}} from {json.dumps((wallet_copy / "index.mjs").as_uri())};
import {{ wallet as coreWallet }} from {json.dumps((pkg_dst / "index.mjs").as_uri())};

const v = JSON.parse(readFileSync({json.dumps(str(vectors_path))}, 'utf8'));
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'));
const compact = n => n < 253 ? Uint8Array.of(n) : Uint8Array.of(253, n & 255, n >>> 8);
const frame = b => Uint8Array.from([...compact(b.length), ...b]);

// Unmodified bendbsv-wallet for Bob acquires BRC-52 master certificate & selectively reveals 'name' to Alice
const bobRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: hex(v.bob_priv_hex) }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('44'.repeat(32)),
  approval: {{ authorize: async () => 'authorized' }},
  certificatePolicy: {{
    async authorize() {{ return 'authorized'; }},
    async authenticateRevealer() {{ return v.certifier_pub_hex; }},
    async revocation() {{
      return {{ issuer: hex(v.certifier_pub_hex), observation: {{ txid: hex(v.rev_txid_hex), vout: v.rev_vout, status: 'unspent' }} }};
    }},
  }},
}});

const direct = {{
  ...v.core_cert_json,
  certificateBinary: Array.from(hex(v.core_cert_binary_hex)),
  acquisitionProtocol: 'direct',
  keyringRevealer: v.certifier_pub_hex,
  keyringForSubject: v.master_keyring,
}};
const saved = await bobRt.acquireCertificate(direct, 'https://peer.example.test');
const disclosed = await bobRt.proveCertificate({{
  certificate: saved,
  verifier: v.alice_pub_hex,
  fieldsToReveal: [v.revealed_field_name],
}}, 'https://peer.example.test');

// Wrap wallet's selective-disclosure keyringForVerifier into CertificateWithKeyringBinary
const wrappedKey = Uint8Array.from(Buffer.from(disclosed.keyringForVerifier[v.revealed_field_name], 'base64'));
const nameBytes = new TextEncoder().encode(v.revealed_field_name);
const keyringMap = Uint8Array.from([1, ...frame(nameBytes), ...frame(wrappedKey)]);
const verifiableEnv = Uint8Array.from([...frame(Uint8Array.from(saved.certificateBinary)), ...keyringMap]);

// Now run a real BRC-103 handshake + certificate exchange using the wallet's disclosed certificate
const {{ brc103 }} = coreWallet;
const t0 = {{ now: 1000n, sessionTtl: 600n, maxClockSkew: 30n }};
const pol = {{
  certifiers: [hex(v.certifier_pub_hex)],
  types: [{{ typeId: hex(v.cert_type_hex), fields: [v.revealed_field_name] }}],
  revocation: {{ observations: [{{ txid: hex(v.rev_txid_hex), vout: v.rev_vout, status: 'unspent' }}], allowDisabledTypes: [] }},
}};
const init = brc103.initiateHandshake({{ time: t0, localPriv: hex(v.alice_priv_hex), sessionNonce: hex(v.nonce_a_hex), expectedPeer: hex(v.bob_pub_hex), certPolicy: pol }});
if (init.status !== 'ok') throw new Error('init failed: ' + init.status);
const resp = brc103.receiveInitialRequest({{ time: t0, localPriv: hex(v.bob_priv_hex), serverNonce: hex(v.nonce_b_hex), request: init.message, certsToSend: [verifiableEnv] }});
if (resp.status !== 'ok') throw new Error('resp failed: ' + resp.status);
const done = brc103.receiveInitialResponse({{ state: init.nextState, time: t0, localPriv: hex(v.alice_priv_hex), response: resp.message }});
if (done.status !== 'ok' || done.verifiedCertificates.length !== 1) throw new Error('done failed: ' + done.status);
if (done.verifiedCertificates[0].revealedFields[v.revealed_field_name] !== v.revealed_field_value) {{
  throw new Error('revealed plaintext mismatch');
}}
console.log('WALLET_BRC103_OK');
""",
        encoding="utf-8",
        newline="\n",
    )
    r = subprocess.run([node, str(probe)], cwd=wallet_copy, capture_output=True, text=True)
    require(r.returncode == 0 and "WALLET_BRC103_OK" in r.stdout,
            f"wallet_brc103_probe failed:\n{r.stdout}\n{r.stderr}")
    return wallet_rev


def run_bypass_controls(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> None:
    anchor = "    if (!r.ok) return r.res;"
    # Bypass 1: bypass Bend's invalid-transition in wallet_brc103.mjs -> breaks brc103-general-replay-rejected
    b1 = tmp / "bypass-replay"
    shutil.copytree(build_dir / "js", b1)
    wb1 = b1 / "esm" / "wallet_brc103.mjs"
    src = wb1.read_text(encoding="utf-8")
    require(src.count(anchor) == 1, "wallet_brc103 bypass anchor not unique")
    wb1.write_text(
        src.replace(
            anchor,
            "    if (!r.ok && r.res.status === 'invalid-transition') return { status: 'ok', nextState: new Uint8Array(0), peerIdentityKey: new Uint8Array(33), payload: new Uint8Array(0) };\n"
            "    if (!r.ok) return r.res;",
            1,
        ),
        encoding="utf-8",
        newline="\n",
    )
    r1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(b1 / "index.mjs"), str(vectors_path)],
                        capture_output=True, text=True)
    require(r1.returncode != 0 and "FAIL brc103-general-replay-rejected" in r1.stderr,
            f"Bypass 1 (invalid-transition) did not fail at expected case:\n{r1.stdout}\n{r1.stderr}")

    # Bypass 2: bypass Bend's permission-denied in wallet_brc103.mjs -> breaks brc103-cert-required-blocks-general
    b2 = tmp / "bypass-cert-gate"
    shutil.copytree(build_dir / "js", b2)
    wb2 = b2 / "esm" / "wallet_brc103.mjs"
    wb2.write_text(
        src.replace(
            anchor,
            "    if (!r.ok && r.res.status === 'permission-denied') return { status: 'ok', nextState: new Uint8Array(0), message: {} };\n"
            "    if (!r.ok) return r.res;",
            1,
        ),
        encoding="utf-8",
        newline="\n",
    )
    r2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(b2 / "index.mjs"), str(vectors_path)],
                        capture_output=True, text=True)
    require(r2.returncode != 0 and "FAIL brc103-cert-required-blocks-general" in r2.stderr,
            f"Bypass 2 (permission-denied) did not fail at expected case:\n{r2.stdout}\n{r2.stderr}")
    print("BYPASS_CONTROLS_OK count=2", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    # 1. Verify pinned BRC-103 SHA-256
    require(BRC103_PIN_PATH.is_file(), f"missing pinned BRC-103 doc: {BRC103_PIN_PATH}")
    pin_sha = hashlib.sha256(BRC103_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC103_PIN_SHA256, f"BRC-103 pin mismatch: {pin_sha}")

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

    vectors = generate_vectors(node)
    with tempfile.TemporaryDirectory(prefix="brc103-check-") as td:
        tmp = Path(td)
        vectors_path = tmp / "vectors.json"
        vectors_path.write_text(json.dumps(vectors, indent=2), encoding="utf-8", newline="\n")
        write_vectors_h(tmp / "vectors.h", vectors)

        # 3. Compiled Bend auth-real suite (52 fixtures, native C)
        ar_rep = tmp / "auth_real.json"
        r_ar = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--fixtures", "conformance/fixtures/auth-real/fixtures.jsonl",
             "--runner", "conformance/auth_real_runner.bend",
             "--backend", "native", "--report", str(ar_rep)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_ar.returncode == 0, f"auth-real failed:\n{r_ar.stdout}\n{r_ar.stderr}")
        ar_data = json.loads(ar_rep.read_text(encoding="utf-8"))
        require(ar_data["fail_count"] == 0 and ar_data["pass"] == ar_data["fixtures"], "auth-real partial pass")
        print(f"BEND_AUTH_REAL_OK fixtures={ar_data['pass']}", flush=True)

        # 4. Public C consumer (libbendbsv bendbsv_session_brc103 + bendbsv_brc103)
        c_bin = tmp / "consumer_c"
        r_cc = subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror",
             f"-I{build_dir / 'c' / 'include'}", f"-I{tmp}",
             str(HERE / "consumer.c"), str(build_dir / "c" / "lib" / "libbendbsv.a"),
             "-o", str(c_bin)],
            capture_output=True, text=True,
        )
        require(r_cc.returncode == 0, f"C compile failed:\n{r_cc.stdout}\n{r_cc.stderr}")
        worker = str(build_dir / "c" / "libexec" / "bendbsv-worker")
        wallet_worker = str(build_dir / "c" / "libexec" / "bendbsv-wallet-worker")
        r_c = subprocess.run([str(c_bin), worker, wallet_worker], capture_output=True, text=True)
        require(r_c.returncode == 0 and f"C_BRC103_OK count={len(SHARED_IDS)}" in r_c.stdout,
                f"C consumer failed:\n{r_c.stdout}\n{r_c.stderr}")
        c_ids = parse_pass_ids(r_c.stdout)
        require(c_ids == SHARED_IDS, f"C pass IDs mismatch: got {c_ids}")
        print(f"C_CONSUMER_OK count={len(c_ids)}", flush=True)

        # 5. Public JS consumer (@bendbsv/core brc103)
        r_js = subprocess.run(
            [node, str(HERE / "consumer.mjs"), str(build_dir / "js" / "index.mjs"), str(vectors_path)],
            capture_output=True, text=True,
        )
        require(r_js.returncode == 0 and f"JS_BRC103_OK count={len(SHARED_IDS)}" in r_js.stdout,
                f"JS consumer failed:\n{r_js.stdout}\n{r_js.stderr}")
        js_ids = parse_pass_ids(r_js.stdout)
        require(js_ids == SHARED_IDS, f"JS pass IDs mismatch: got {js_ids}")
        print(f"JS_CONSUMER_OK count={len(js_ids)}", flush=True)

        # 6. Unmodified bendbsv-wallet BRC-52 -> BRC-103 composition
        wallet_rev = run_wallet_composition(build_dir, vectors_path, node, tmp)
        print(f"WALLET_OK rev={wallet_rev}", flush=True)

        # 7. Bend-bypass controls
        run_bypass_controls(build_dir, vectors_path, node, tmp)

    core_rev = git(ROOT, "rev-parse", "--short", "HEAD")
    print(
        f"BRC103_OK core={core_rev} build_manifest={manifest_sha} wallet={wallet_rev} "
        f"auth_real={ar_data['pass']} c={len(c_ids)} js={len(js_ids)} bypass=2",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
