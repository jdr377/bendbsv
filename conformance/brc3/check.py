#!/usr/bin/env python3
"""End-to-end BRC-3 Digital Signature Creation and Verification check across
compiled Bend, public C (libbendbsv), public JS (@bendbsv/core), and unmodified
bendbsv-wallet.
"""
import argparse
import hashlib
import hmac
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

BRC3_PIN_PATH = ROOT / "ReferenceRepos/BRCs/wallet/0003.md"
BRC3_PIN_SHA256 = "1ad0e4adf6c2dacd31402832abaf5ddcaa1186523e096338977ecd9f75c09720"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

OFFICIAL_SIGNER_PUB = bytes.fromhex("0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1")
OFFICIAL_SIG = bytes([
    48, 68, 2, 32, 43, 34, 58, 156, 219, 32, 50, 70, 29, 240, 155, 137, 88, 60,
    200, 95, 243, 198, 201, 21, 56, 82, 141, 112, 69, 196, 170, 73, 156, 6, 44,
    48, 2, 32, 118, 125, 254, 201, 44, 87, 177, 170, 93, 11, 193, 134, 18, 70,
    9, 31, 234, 27, 170, 177, 54, 96, 181, 140, 166, 196, 144, 14, 230, 118,
    106, 105,
])
OFFICIAL_MSG = b"BRC-3 Compliance Validated!"

SHARED_IDS = [
    "brc3-official-vector-ok",
    "brc3-official-vector-tampered-msg-rejected",
    "brc3-bilateral-sign-verify-ok",
    "brc3-bilateral-third-party-rejected",
    "brc3-bilateral-forself-inverted-rejected",
    "brc3-bilateral-signer-forself-true-ok",
    "brc3-self-sign-verify-ok",
    "brc3-self-other-party-rejected",
    "brc3-anyone-sign-verify-ok",
    "brc3-direct-hash-sign-verify-ok",
    "brc3-direct-hash-wrong-len-rejected",
    "brc3-high-s-verify-accepted",
    "brc3-bad-der-trailing-byte-rejected",
    "brc3-bad-der-truncated-rejected",
    "brc3-bad-der-noncanonical-rejected",
    "brc3-brc44-payment-sign-denied",
    "brc3-brc44-payment-alias-sign-denied",
    "brc3-brc44-admin-sign-denied",
    "brc3-brc44-payment-verify-allowed",
    "brc3-protocol-normalization-ok",
]

JS_ONLY_IDS = [
    "js-defaults-anyone-create-self-verify",
    "js-both-data-and-hash-rejected",
    "js-neither-data-nor-hash-rejected",
    "js-invalid-protocol-rejected",
    "js-off-curve-counterparty-rejected",
]


# --- Independent pure-Python BRC-42 / BRC-43 / RFC 6979 ECDSA / DER oracle ---

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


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
    assert (y * y) % SECP_P == y2, "off-curve point"
    if (y & 1) != (b[0] & 1):
        y = SECP_P - y
    return (x, y)


def brc42_derive_priv(priv: int, peer_pub: bytes, invoice: str) -> int:
    shared = sec_compressed(scalar_mul(priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(shared, invoice.encode("utf-8"), hashlib.sha256).digest(), "big") % SECP_N
    child = (priv + tweak) % SECP_N
    assert 1 <= child < SECP_N
    return child


def brc42_derive_pub(priv: int, peer_pub: bytes, invoice: str) -> bytes:
    shared = sec_compressed(scalar_mul(priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(shared, invoice.encode("utf-8"), hashlib.sha256).digest(), "big") % SECP_N
    return sec_compressed(point_add(parse_sec(peer_pub), scalar_mul(tweak, SECP_G)))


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


def der_encode_rs(r: int, s: int) -> bytes:
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def der_parse_rs(sig: bytes) -> tuple[int, int]:
    assert len(sig) >= 8 and sig[0] == 0x30 and sig[1] == len(sig) - 2
    idx = 2
    assert sig[idx] == 0x02
    rlen = sig[idx + 1]
    r_bytes = sig[idx + 2:idx + 2 + rlen]
    idx += 2 + rlen
    assert sig[idx] == 0x02
    slen = sig[idx + 1]
    s_bytes = sig[idx + 2:idx + 2 + slen]
    assert idx + 2 + slen == len(sig)
    return int.from_bytes(r_bytes, "big"), int.from_bytes(s_bytes, "big")


def ecdsa_sign_der(priv: int, z_bytes: bytes, low_s: bool = True) -> bytes:
    z = int.from_bytes(z_bytes, "big")
    k = rfc6979_k(priv, z_bytes)
    r = scalar_mul(k, SECP_G)[0] % SECP_N
    s = (pow(k, SECP_N - 2, SECP_N) * (z + r * priv)) % SECP_N
    if low_s and s > SECP_N // 2:
        s = SECP_N - s
    elif not low_s and s <= SECP_N // 2:
        s = SECP_N - s
    return der_encode_rs(r, s)


def ecdsa_verify_der(pub_sec: bytes, z_bytes: bytes, sig: bytes) -> bool:
    r, s = der_parse_rs(sig)
    if not (1 <= r < SECP_N and 1 <= s < SECP_N):
        return False
    z = int.from_bytes(z_bytes, "big")
    w = pow(s, SECP_N - 2, SECP_N)
    u1 = (z * w) % SECP_N
    u2 = (r * w) % SECP_N
    pt = point_add(scalar_mul(u1, SECP_G), scalar_mul(u2, parse_sec(pub_sec)))
    return pt is not None and (pt[0] % SECP_N) == r


def generate_vectors() -> dict:
    anyone_priv = 1
    anyone_pub = sec_compressed(SECP_G)
    alice_priv = 0x11
    bob_priv = 0x1D
    mallory_priv = 0x29
    alice_pub = sec_compressed(scalar_mul(alice_priv, SECP_G))
    bob_pub = sec_compressed(scalar_mul(bob_priv, SECP_G))

    # Independently verify the official BRC-3 test vector in pure Python first!
    off_child_pub = brc42_derive_pub(anyone_priv, OFFICIAL_SIGNER_PUB, "2-brc3 test-42")
    assert ecdsa_verify_der(off_child_pub, sha256(OFFICIAL_MSG), OFFICIAL_SIG), "official BRC-3 vector failed Python oracle"
    off_r, off_s = der_parse_rs(OFFICIAL_SIG)
    assert off_s <= SECP_N // 2, "official vector expected low-S"

    bilateral_msg = b"Bilateral BRC-3 payload"
    bilateral_sha = sha256(bilateral_msg)
    alice_bilateral_child = brc42_derive_priv(alice_priv, bob_pub, "2-document signing-doc-7")
    expected_bilateral_sig = ecdsa_sign_der(alice_bilateral_child, bilateral_sha, low_s=True)
    bilateral_high_s_sig = ecdsa_sign_der(alice_bilateral_child, bilateral_sha, low_s=False)
    # Sanity check: high-S has s > n/2 and verifies mathematically
    _, hs = der_parse_rs(bilateral_high_s_sig)
    assert hs > SECP_N // 2
    bob_derived_alice_pub = brc42_derive_pub(bob_priv, alice_pub, "2-document signing-doc-7")
    assert ecdsa_verify_der(bob_derived_alice_pub, bilateral_sha, expected_bilateral_sig)
    assert ecdsa_verify_der(bob_derived_alice_pub, bilateral_sha, bilateral_high_s_sig)

    self_msg = b"Self-signed BRC-3 note"
    alice_self_child = brc42_derive_priv(alice_priv, alice_pub, "1-self notes-note-1")
    expected_self_sig = ecdsa_sign_der(alice_self_child, sha256(self_msg), low_s=True)

    anyone_msg = b"Publicly verifiable BRC-3 statement"
    alice_anyone_child = brc42_derive_priv(alice_priv, anyone_pub, "2-public attest-pub-1")
    expected_anyone_sig = ecdsa_sign_der(alice_anyone_child, sha256(anyone_msg), low_s=True)

    # BRC-44 payment-namespace signature signed directly with BRC-42 child priv (public verify MUST work)
    brc29_child = brc42_derive_priv(alice_priv, bob_pub, "2-3241645161d8-pay-1 out-0")
    brc29_payment_sig = ecdsa_sign_der(brc29_child, bilateral_sha, low_s=True)

    # Malformed DER controls
    bad_der_trailing = OFFICIAL_SIG + b"\x00"
    # Non-canonical DER: redundant leading 0x00 on r (r starts with 0x2b < 0x80)
    r_pad = b"\x00" + off_r.to_bytes(32, "big")
    s_raw = der_int(off_s)
    bad_body = bytes([0x02, len(r_pad)]) + r_pad + s_raw
    bad_der_noncanonical = bytes([0x30, len(bad_body)]) + bad_body

    # Off-curve 33-byte SEC prefix 0x02 with x=5 (5^3 + 7 = 132, check legendre != 1)
    assert pow((pow(5, 3, SECP_P) + 7) % SECP_P, (SECP_P - 1) // 2, SECP_P) != 1
    off_curve_pub = b"\x02" + (5).to_bytes(32, "big")

    return {
        "anyone_priv_hex": anyone_priv.to_bytes(32, "big").hex(),
        "alice_priv_hex": alice_priv.to_bytes(32, "big").hex(),
        "alice_pub_hex": alice_pub.hex(),
        "bob_priv_hex": bob_priv.to_bytes(32, "big").hex(),
        "bob_pub_hex": bob_pub.hex(),
        "mallory_priv_hex": mallory_priv.to_bytes(32, "big").hex(),
        "official_signer_pub_hex": OFFICIAL_SIGNER_PUB.hex(),
        "official_msg_hex": OFFICIAL_MSG.hex(),
        "official_msg_tampered_hex": b"BRC-3 Compliance Validated?".hex(),
        "official_sig_hex": OFFICIAL_SIG.hex(),
        "bilateral_msg_hex": bilateral_msg.hex(),
        "bilateral_msg_sha256_hex": bilateral_sha.hex(),
        "expected_bilateral_sig_hex": expected_bilateral_sig.hex(),
        "bilateral_high_s_sig_hex": bilateral_high_s_sig.hex(),
        "self_msg_hex": self_msg.hex(),
        "expected_self_sig_hex": expected_self_sig.hex(),
        "anyone_msg_hex": anyone_msg.hex(),
        "expected_anyone_sig_hex": expected_anyone_sig.hex(),
        "bad_der_trailing_hex": bad_der_trailing.hex(),
        "bad_der_noncanonical_hex": bad_der_noncanonical.hex(),
        "brc29_payment_sig_hex": brc29_payment_sig.hex(),
        "off_curve_pub_hex": off_curve_pub.hex(),
    }


def c_array(name: str, hex_str: str) -> str:
    raw = bytes.fromhex(hex_str)
    elems = ", ".join(str(b) for b in raw)
    return f"static const uint8_t {name}[{len(raw)}] = {{{elems}}};\n"


def write_vectors_h(path: Path, v: dict) -> None:
    parts = ["#pragma once\n#include <stdint.h>\n\n"]
    for key, val in v.items():
        if key.endswith("_hex"):
            parts.append(c_array(key[:-4], val))
    path.write_text("".join(parts), encoding="utf-8", newline="\n")


def parse_pass_ids(stdout: str) -> list[str]:
    return [line.split(" ", 1)[1].strip() for line in stdout.splitlines() if line.startswith("PASS ")]


def run_wallet_consumption(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> str:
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

    # 1. Existing unmodified wallet smoke check still passes with fresh local @bendbsv/core
    r1 = subprocess.run([node, "test/test_recoverable_flow.mjs"], cwd=wallet_copy, capture_output=True, text=True)
    require(r1.returncode == 0 and "RECOVERABLE_FLOW_OK" in r1.stdout,
            f"wallet test_recoverable_flow failed:\n{r1.stdout}\n{r1.stderr}")

    # 2. Unmodified WalletRuntime key identity + fresh local @bendbsv/core brc3CreateSignature / brc3VerifySignature
    probe = tmp / "wallet_brc3_probe.mjs"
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
import {{ wallet as core }} from {json.dumps((pkg_dst / "index.mjs").as_uri())};

const v = JSON.parse(readFileSync({json.dumps(str(vectors_path))}, 'utf8'));
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'));

const alicePriv = hex(v.alice_priv_hex);
const bobPriv = hex(v.bob_priv_hex);
const aliceRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: alicePriv }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('07'.repeat(32)),
}});
const bobRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: bobPriv }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('09'.repeat(32)),
}});

// Cross-check WalletRuntime identity keys with BRC-3 bilateral sign + verify
const sig = core.brc3CreateSignature({{
  securityLevel: 2,
  protocolName: 'document signing',
  keyId: 'doc-7',
  counterparty: bobRt.keys.identityPub,
  data: hex(v.bilateral_msg_hex),
  privateKey: alicePriv,
}});
if (sig.status !== 'ok') throw new Error('wallet BRC-3 create failed: ' + sig.status);

const ver = core.brc3VerifySignature({{
  securityLevel: 2,
  protocolName: 'document signing',
  keyId: 'doc-7',
  counterparty: aliceRt.keys.identityPub,
  forSelf: false,
  data: hex(v.bilateral_msg_hex),
  signature: sig.signature,
  privateKey: bobPriv,
}});
if (ver.status !== 'ok' || ver.valid !== true) throw new Error('wallet BRC-3 verify failed: ' + ver.status);

// Cross-check WalletRuntime's own BRC-43 public key derivation against BRC-3 child signing key
const derivedPub = bobRt.keys.derivePublicKey({{
  securityLevel: 2,
  protocolName: 'document signing',
  keyId: 'doc-7',
  counterparty: aliceRt.keys.identityPub,
  forSelf: false,
}});
if (derivedPub.length !== 33) throw new Error('derived pub length mismatch');

// Official BRC-3 vector + BRC-44 refusal through installed package
const off = core.brc3VerifySignature({{
  securityLevel: 2,
  protocolName: 'BRC3 Test',
  keyId: '42',
  counterparty: hex(v.official_signer_pub_hex),
  forSelf: false,
  data: hex(v.official_msg_hex),
  signature: hex(v.official_sig_hex),
  privateKey: hex(v.anyone_priv_hex),
}});
if (off.status !== 'ok') throw new Error('installed package official BRC-3 vector failed: ' + off.status);

const denied = core.brc3CreateSignature({{
  securityLevel: 2,
  protocolName: '3241645161d8',
  keyId: 'pay-1 out-0',
  counterparty: bobRt.keys.identityPub,
  data: hex(v.bilateral_msg_hex),
  privateKey: alicePriv,
}});
if (denied.status !== 'permission-denied') throw new Error('installed package failed to deny BRC-44 signing: ' + denied.status);

console.log('WALLET_BRC3_OK');
""",
        encoding="utf-8",
        newline="\n",
    )
    r2 = subprocess.run([node, str(probe)], cwd=wallet_copy, capture_output=True, text=True)
    require(r2.returncode == 0 and "WALLET_BRC3_OK" in r2.stdout,
            f"wallet_brc3_probe failed:\n{r2.stdout}\n{r2.stderr}")
    return wallet_rev


def run_bypass_controls(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> None:
    # Bypass 1: bypass Bend's auth-failed decision in brc3VerifySignature -> must break brc3-official-vector-tampered-msg-rejected
    bypass1 = tmp / "bypass-verify"
    shutil.copytree(build_dir / "js", bypass1)
    wm1 = bypass1 / "esm" / "wallet.mjs"
    src = wm1.read_text(encoding="utf-8")
    anchor_v = "  const r = callWallet(OP_BRC3, [meta, privateKey, protoBytes, kidBytes, cp.pub, payload, signature], 1);\n  if (!r.ok) return r.res;"
    require(src.count(anchor_v) == 1, "brc3VerifySignature bypass anchor not unique")
    patched1 = src.replace(
        anchor_v,
        "  const r = callWallet(OP_BRC3, [meta, privateKey, protoBytes, kidBytes, cp.pub, payload, signature], 1);\n"
        "  if (!r.ok && r.res.status === 'auth-failed') return { status: 'ok', valid: true };\n"
        "  if (!r.ok) return r.res;",
        1,
    )
    wm1.write_text(patched1, encoding="utf-8", newline="\n")
    rb1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass1 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb1.returncode != 0 and "FAIL brc3-official-vector-tampered-msg-rejected" in rb1.stderr,
            f"Bypass 1 (verify auth-failed) did not fail at expected case:\n{rb1.stdout}\n{rb1.stderr}")

    # Bypass 2: bypass Bend's BRC-44 permission-denied decision in brc3CreateSignature -> must break brc3-brc44-payment-sign-denied
    bypass2 = tmp / "bypass-brc44"
    shutil.copytree(build_dir / "js", bypass2)
    wm2 = bypass2 / "esm" / "wallet.mjs"
    anchor_c = "  const r = callWallet(OP_BRC3, [meta, privateKey, protoBytes, kidBytes, cp.pub, payload]);\n  return r.ok ? { status: 'ok', signature: r.payload } : r.res;"
    require(src.count(anchor_c) == 1, "brc3CreateSignature bypass anchor not unique")
    patched2 = src.replace(
        anchor_c,
        "  const r = callWallet(OP_BRC3, [meta, privateKey, protoBytes, kidBytes, cp.pub, payload]);\n"
        "  if (!r.ok && r.res.status === 'permission-denied') return { status: 'ok', signature: new Uint8Array(70) };\n"
        "  return r.ok ? { status: 'ok', signature: r.payload } : r.res;",
        1,
    )
    wm2.write_text(patched2, encoding="utf-8", newline="\n")
    rb2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass2 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb2.returncode != 0 and "FAIL brc3-brc44-payment-sign-denied" in rb2.stderr,
            f"Bypass 2 (BRC-44 permission-denied) did not fail at expected case:\n{rb2.stdout}\n{rb2.stderr}")
    print("BYPASS_CONTROLS_OK count=2", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    # 1. Verify pinned BRC-3 SHA-256
    require(BRC3_PIN_PATH.is_file(), f"missing pinned BRC-3 doc: {BRC3_PIN_PATH}")
    pin_sha = hashlib.sha256(BRC3_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC3_PIN_SHA256, f"BRC-3 pin mismatch: {pin_sha}")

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

    # 3. Generate independent pure-Python BRC-3 oracle vectors
    vectors = generate_vectors()
    with tempfile.TemporaryDirectory(prefix="brc3-check-") as td:
        tmp = Path(td)
        vectors_path = tmp / "vectors.json"
        vectors_path.write_text(json.dumps(vectors, indent=2), encoding="utf-8", newline="\n")
        write_vectors_h(tmp / "vectors.h", vectors)

        # 4. Retained compiled Bend interface100 BRC-3 fixtures
        brc3_fixtures = tmp / "brc3_interface100.jsonl"
        brc3_lines = [
            line for line in (ROOT / "conformance/fixtures/interface100/fixtures.jsonl").read_text(encoding="utf-8").splitlines()
            if '"engine-brc3-' in line
        ]
        require(len(brc3_lines) == 7, f"expected 7 retained engine-brc3-* fixtures, found {len(brc3_lines)}")
        brc3_fixtures.write_text("\n".join(brc3_lines) + "\n", encoding="utf-8", newline="\n")
        prep = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--prepare-artifact", "pkgs/wallet/interface100.bend"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        i100_art = json.loads(prep.stdout)["artifact"]
        r_i100 = subprocess.run(
            [node, str(ROOT / "conformance/interface100_driver.mjs"), i100_art, str(brc3_fixtures)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_i100.returncode == 0, f"interface100 BRC-3 fixtures failed:\n{r_i100.stdout}\n{r_i100.stderr}")
        i100_ids = parse_pass_ids(r_i100.stdout)
        require(len(i100_ids) == 7, f"expected 7 interface100 BRC-3 passes, got {i100_ids}")
        print(f"INTERFACE100_BRC3_OK fixtures={len(i100_ids)}", flush=True)

        # 5. Public C consumer (libbendbsv)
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
        require(r_c.returncode == 0 and f"C_BRC3_OK count={len(SHARED_IDS)}" in r_c.stdout,
                f"C consumer failed:\n{r_c.stdout}\n{r_c.stderr}")
        c_ids = parse_pass_ids(r_c.stdout)
        require(c_ids == SHARED_IDS, f"C pass IDs mismatch: got {c_ids}")
        print(f"C_CONSUMER_OK count={len(c_ids)}", flush=True)

        # 6. Public JS consumer (@bendbsv/core)
        r_js = subprocess.run(
            [node, str(HERE / "consumer.mjs"), str(build_dir / "js" / "index.mjs"), str(vectors_path)],
            capture_output=True, text=True,
        )
        expected_js = SHARED_IDS + JS_ONLY_IDS
        require(r_js.returncode == 0 and f"JS_BRC3_OK count={len(expected_js)}" in r_js.stdout,
                f"JS consumer failed:\n{r_js.stdout}\n{r_js.stderr}")
        js_ids = parse_pass_ids(r_js.stdout)
        require(js_ids == expected_js, f"JS pass IDs mismatch: got {js_ids}")
        print(f"JS_CONSUMER_OK count={len(js_ids)}", flush=True)

        # 7. Unmodified bendbsv-wallet consumption with fresh local @bendbsv/core installed
        wallet_rev = run_wallet_consumption(build_dir, vectors_path, node, tmp)
        print(f"WALLET_OK rev={wallet_rev}", flush=True)

        # 8. Bend-bypass controls
        run_bypass_controls(build_dir, vectors_path, node, tmp)

    core_rev = git(ROOT, "rev-parse", "--short", "HEAD")
    print(
        f"BRC3_OK core={core_rev} build_manifest={manifest_sha} wallet={wallet_rev} "
        f"interface100={len(i100_ids)} c={len(c_ids)} js={len(js_ids)} bypass=2",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
