#!/usr/bin/env python3
"""End-to-end BRC-2 Data Encryption, Decryption, and HMAC verification across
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

BRC2_PIN_PATH = ROOT / "ReferenceRepos/BRCs/wallet/0002.md"
BRC2_PIN_SHA256 = "b14dcf4463ac60175d947ca9c7e39042133d250ebe1847c11215fcccf633b81e"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

OFFICIAL_PRIV = int("6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8", 16)
OFFICIAL_PUB = bytes.fromhex("025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097")
OFFICIAL_PEER_PUB = bytes.fromhex("0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1")
OFFICIAL_CT = bytes([
    252, 203, 216, 184, 29, 161, 223, 212, 16, 193, 94, 99, 31, 140, 99, 43,
    61, 236, 184, 67, 54, 105, 199, 47, 11, 19, 184, 127, 2, 165, 125, 9,
    188, 195, 196, 39, 120, 130, 213, 95, 186, 89, 64, 28, 1, 80, 20, 213,
    159, 133, 98, 253, 128, 105, 113, 247, 197, 152, 236, 64, 166, 207, 113,
    134, 65, 38, 58, 24, 127, 145, 140, 206, 47, 70, 146, 84, 186, 72, 95,
    35, 154, 112, 178, 55, 72, 124,
])
OFFICIAL_PT = b"BRC-2 Encryption Compliance Validated!"
OFFICIAL_HMAC_MSG = b"BRC-2 HMAC Compliance Validated!"
OFFICIAL_HMAC = bytes([
    81, 240, 18, 153, 163, 45, 174, 85, 9, 246, 142, 125, 209, 133, 82, 76,
    254, 103, 46, 182, 86, 59, 219, 61, 126, 30, 176, 232, 233, 100, 234, 14,
])

SHARED_IDS = [
    "brc2-official-decrypt-vector-ok",
    "brc2-official-hmac-vector-ok",
    "brc2-official-hmac-tampered-rejected",
    "brc2-bilateral-encrypt-decrypt-ok",
    "brc2-bilateral-empty-plaintext-48b-ok",
    "brc2-decrypt-tampered-tag-rejected",
    "brc2-decrypt-tampered-iv-rejected",
    "brc2-decrypt-tampered-ct-rejected",
    "brc2-decrypt-wrong-party-rejected",
    "brc2-decrypt-wrong-keyid-rejected",
    "brc2-decrypt-short-47b-rejected",
    "brc2-encrypt-bad-iv-len-rejected",
    "brc2-self-encrypt-decrypt-ok",
    "brc2-anyone-public-decryptable-ok",
    "brc2-hmac-bilateral-roundtrip-ok",
    "brc2-hmac-wrong-len-rejected",
    "brc2-brc44-payment-encrypt-denied",
    "brc2-brc44-payment-decrypt-denied",
    "brc2-brc44-payment-hmac-denied",
    "brc2-brc44-admin-encrypt-denied",
    "brc2-protocol-normalization-ok",
    "brc2-two-distinct-ivs-same-key-ok",
]

JS_ONLY_IDS = [
    "js-defaults-self-counterparty-ok",
    "js-missing-iv-rejected",
    "js-invalid-protocol-and-level-rejected",
    "js-off-curve-counterparty-rejected",
    "js-legacy-hashed-xy-key-rejected",
]


# --- Independent pure-Python BRC-42/ECDH + OpenSSL (Node crypto) AES-256-GCM oracle ---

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


def brc2_shared_point(priv: int, peer_pub: bytes, invoice: str) -> tuple[int, int]:
    root_shared = sec_compressed(scalar_mul(priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(root_shared, invoice.encode("utf-8"), hashlib.sha256).digest(), "big") % SECP_N
    child_priv = (priv + tweak) % SECP_N
    child_pub = point_add(parse_sec(peer_pub), scalar_mul(tweak, SECP_G))
    return scalar_mul(child_priv, child_pub)


def brc2_sym_key_32(priv: int, peer_pub: bytes, invoice: str) -> bytes:
    x, _ = brc2_shared_point(priv, peer_pub, invoice)
    return x.to_bytes(32, "big")


def brc56_minimal_be(key32: bytes) -> bytes:
    stripped = key32.lstrip(b"\x00")
    return stripped if stripped else b"\x00"


def openssl_gcm_encrypt(node: str, key32: bytes, iv32: bytes, pt: bytes) -> bytes:
    script = (
        "const c = require('node:crypto');"
        "const [k, iv, pt] = process.argv.slice(1).map(s => Buffer.from(s, 'hex'));"
        "const ci = c.createCipheriv('aes-256-gcm', k, iv);"
        "const ct = Buffer.concat([ci.update(pt), ci.final()]);"
        "const tag = ci.getAuthTag();"
        "process.stdout.write(Buffer.concat([iv, ct, tag]).toString('hex'));"
    )
    out = subprocess.check_output([node, "-e", script, key32.hex(), iv32.hex(), pt.hex()], text=True)
    return bytes.fromhex(out.strip())


def openssl_gcm_decrypt(node: str, key32: bytes, packet: bytes) -> bytes:
    script = (
        "const c = require('node:crypto');"
        "const [k, pkt] = process.argv.slice(1).map(s => Buffer.from(s, 'hex'));"
        "const iv = pkt.subarray(0, 32);"
        "const ct = pkt.subarray(32, pkt.length - 16);"
        "const tag = pkt.subarray(pkt.length - 16);"
        "const dec = c.createDecipheriv('aes-256-gcm', k, iv);"
        "dec.setAuthTag(tag);"
        "const pt = Buffer.concat([dec.update(ct), dec.final()]);"
        "process.stdout.write(pt.toString('hex'));"
    )
    out = subprocess.check_output([node, "-e", script, key32.hex(), packet.hex()], text=True)
    return bytes.fromhex(out.strip())


def generate_vectors(node: str) -> dict:
    assert sec_compressed(scalar_mul(OFFICIAL_PRIV, SECP_G)) == OFFICIAL_PUB

    # 1. Independently verify BOTH official BRC-2 test vectors (decrypt + HMAC)
    off_key = brc2_sym_key_32(OFFICIAL_PRIV, OFFICIAL_PEER_PUB, "2-brc2 test-42")
    assert openssl_gcm_decrypt(node, off_key, OFFICIAL_CT) == OFFICIAL_PT, "official BRC-2 decrypt vector failed OpenSSL oracle"
    off_mac = hmac.new(brc56_minimal_be(off_key), OFFICIAL_HMAC_MSG, hashlib.sha256).digest()
    assert off_mac == OFFICIAL_HMAC, "official BRC-2 HMAC vector failed Python oracle"

    anyone_priv = 1
    anyone_pub = sec_compressed(SECP_G)
    alice_priv = 0x11
    bob_priv = 0x1D
    mallory_priv = 0x29
    alice_pub = sec_compressed(scalar_mul(alice_priv, SECP_G))
    bob_pub = sec_compressed(scalar_mul(bob_priv, SECP_G))

    iv1 = bytes.fromhex("ba83307b6e71300c365ed2fc8ef4e8cbb354386c89f817220a5e6a5d461edba2")
    iv2 = bytes.fromhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")

    bilateral_pt = b"hello brc2 end-to-end!"
    bilateral_pt_alice = brc2_shared_point(alice_priv, bob_pub, "2-secure chat-session-1")
    bilateral_pt_bob = brc2_shared_point(bob_priv, alice_pub, "2-secure chat-session-1")
    assert bilateral_pt_alice == bilateral_pt_bob, "ECDH symmetry violated"

    # R006 verification: BRC-69 Method 1 root shared point alone suffices to recompute child ECDH point:
    # (a + t)(B + tG) = aB + tA + tB + t^2 G
    root_ab = scalar_mul(alice_priv, parse_sec(bob_pub))
    tweak_ab = int.from_bytes(
        hmac.new(sec_compressed(root_ab), b"2-secure chat-session-1", hashlib.sha256).digest(), "big"
    ) % SECP_N
    recomputed_child = point_add(
        point_add(root_ab, scalar_mul(tweak_ab, parse_sec(alice_pub))),
        point_add(scalar_mul(tweak_ab, parse_sec(bob_pub)), scalar_mul((tweak_ab * tweak_ab) % SECP_N, SECP_G)),
    )
    assert recomputed_child == bilateral_pt_alice, "BRC-69 Method 1 disclosure equation mismatch"

    bilateral_key = bilateral_pt_alice[0].to_bytes(32, "big")
    expected_bilateral_ct = openssl_gcm_encrypt(node, bilateral_key, iv1, bilateral_pt)
    expected_empty_ct = openssl_gcm_encrypt(node, bilateral_key, iv1, b"")
    assert len(expected_empty_ct) == 48
    expected_bilateral_hmac = hmac.new(brc56_minimal_be(bilateral_key), bilateral_pt, hashlib.sha256).digest()

    # Legacy pre-clarification SHA-256(X || Y) key ciphertext (must fail under X-only key per R004)
    legacy_key = hashlib.sha256(
        bilateral_pt_alice[0].to_bytes(32, "big") + bilateral_pt_alice[1].to_bytes(32, "big")
    ).digest()
    legacy_hashed_xy_ct = openssl_gcm_encrypt(node, legacy_key, iv1, bilateral_pt)

    self_pt = b"private self-encrypted vault note"
    self_key = brc2_sym_key_32(alice_priv, alice_pub, "1-self vault-note-1")
    expected_self_ct = openssl_gcm_encrypt(node, self_key, iv2, self_pt)

    anyone_pt = b"not confidential when encrypted to anyone"
    anyone_key = brc2_sym_key_32(alice_priv, anyone_pub, "2-public blob-p-1")
    assert anyone_key == brc2_sym_key_32(anyone_priv, alice_pub, "2-public blob-p-1")
    expected_anyone_ct = openssl_gcm_encrypt(node, anyone_key, iv1, anyone_pt)

    assert pow((pow(5, 3, SECP_P) + 7) % SECP_P, (SECP_P - 1) // 2, SECP_P) != 1
    off_curve_pub = b"\x02" + (5).to_bytes(32, "big")

    return {
        "official_priv_hex": OFFICIAL_PRIV.to_bytes(32, "big").hex(),
        "official_peer_pub_hex": OFFICIAL_PEER_PUB.hex(),
        "official_ct_hex": OFFICIAL_CT.hex(),
        "official_pt_hex": OFFICIAL_PT.hex(),
        "official_hmac_msg_hex": OFFICIAL_HMAC_MSG.hex(),
        "official_hmac_hex": OFFICIAL_HMAC.hex(),
        "anyone_priv_hex": anyone_priv.to_bytes(32, "big").hex(),
        "alice_priv_hex": alice_priv.to_bytes(32, "big").hex(),
        "alice_pub_hex": alice_pub.hex(),
        "bob_priv_hex": bob_priv.to_bytes(32, "big").hex(),
        "bob_pub_hex": bob_pub.hex(),
        "mallory_priv_hex": mallory_priv.to_bytes(32, "big").hex(),
        "iv1_hex": iv1.hex(),
        "iv2_hex": iv2.hex(),
        "bilateral_pt_hex": bilateral_pt.hex(),
        "expected_bilateral_ct_hex": expected_bilateral_ct.hex(),
        "expected_empty_ct_hex": expected_empty_ct.hex(),
        "expected_bilateral_hmac_hex": expected_bilateral_hmac.hex(),
        "self_pt_hex": self_pt.hex(),
        "expected_self_ct_hex": expected_self_ct.hex(),
        "anyone_pt_hex": anyone_pt.hex(),
        "expected_anyone_ct_hex": expected_anyone_ct.hex(),
        "off_curve_pub_hex": off_curve_pub.hex(),
        "legacy_hashed_xy_ct_hex": legacy_hashed_xy_ct.hex(),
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

    r1 = subprocess.run([node, "test/test_recoverable_flow.mjs"], cwd=wallet_copy, capture_output=True, text=True)
    require(r1.returncode == 0 and "RECOVERABLE_FLOW_OK" in r1.stdout,
            f"wallet test_recoverable_flow failed:\n{r1.stdout}\n{r1.stderr}")

    probe = tmp / "wallet_brc2_probe.mjs"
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

// Fresh per-call 32-byte IVs from WalletRuntime entropy (R003)
const ivA = aliceRt.entropy.randomBytes(32);
const ivB = aliceRt.entropy.randomBytes(32);
if (ivA.length !== 32 || ivB.length !== 32 || Buffer.from(ivA).equals(Buffer.from(ivB))) {{
  throw new Error('WalletRuntime entropy failed to produce distinct 32-byte IVs');
}}

const enc1 = core.brc2Encrypt({{
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobRt.keys.identityPub, iv: ivA,
  plaintext: hex(v.bilateral_pt_hex), privateKey: alicePriv,
}});
const enc2 = core.brc2Encrypt({{
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: bobRt.keys.identityPub, iv: ivB,
  plaintext: hex(v.bilateral_pt_hex), privateKey: alicePriv,
}});
if (enc1.status !== 'ok' || enc2.status !== 'ok' || Buffer.from(enc1.ciphertext).equals(Buffer.from(enc2.ciphertext))) {{
  throw new Error('wallet BRC-2 distinct-IV encryption failed');
}}

const dec1 = core.brc2Decrypt({{
  securityLevel: 2, protocolName: 'secure chat', keyId: 'session-1',
  counterparty: aliceRt.keys.identityPub, ciphertext: enc1.ciphertext, privateKey: bobPriv,
}});
if (dec1.status !== 'ok' || !Buffer.from(dec1.plaintext).equals(Buffer.from(hex(v.bilateral_pt_hex)))) {{
  throw new Error('wallet BRC-2 decryption failed: ' + dec1.status);
}}

// Official BRC-2 vectors + BRC-44 denial through installed package
const offDec = core.brc2Decrypt({{
  securityLevel: 2, protocolName: 'BRC2 Test', keyId: '42',
  counterparty: hex(v.official_peer_pub_hex), ciphertext: hex(v.official_ct_hex),
  privateKey: hex(v.official_priv_hex),
}});
if (offDec.status !== 'ok' || !Buffer.from(offDec.plaintext).equals(Buffer.from(hex(v.official_pt_hex)))) {{
  throw new Error('installed package official BRC-2 decrypt failed');
}}
const offMac = core.brc2VerifyHmac({{
  securityLevel: 2, protocolName: 'BRC2 Test', keyId: '42',
  counterparty: hex(v.official_peer_pub_hex), data: hex(v.official_hmac_msg_hex),
  hmac: hex(v.official_hmac_hex), privateKey: hex(v.official_priv_hex),
}});
if (offMac.status !== 'ok' || offMac.valid !== true) {{
  throw new Error('installed package official BRC-2 HMAC failed');
}}
const denied = core.brc2Encrypt({{
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'pay-1 out-0',
  counterparty: bobRt.keys.identityPub, iv: ivA,
  plaintext: hex(v.bilateral_pt_hex), privateKey: alicePriv,
}});
if (denied.status !== 'permission-denied') {{
  throw new Error('installed package failed to deny BRC-44 encryption: ' + denied.status);
}}
console.log('WALLET_BRC2_OK');
""",
        encoding="utf-8",
        newline="\n",
    )
    r2 = subprocess.run([node, str(probe)], cwd=wallet_copy, capture_output=True, text=True)
    require(r2.returncode == 0 and "WALLET_BRC2_OK" in r2.stdout,
            f"wallet_brc2_probe failed:\n{r2.stdout}\n{r2.stderr}")
    return wallet_rev


def run_bypass_controls(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> None:
    # Bypass 1: bypass Bend's auth-failed in brc2Decrypt -> must break brc2-decrypt-tampered-tag-rejected
    bypass1 = tmp / "bypass-decrypt"
    shutil.copytree(build_dir / "js", bypass1)
    wm1 = bypass1 / "esm" / "wallet.mjs"
    src = wm1.read_text(encoding="utf-8")
    anchor_d = "  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, ciphertext]);\n  return r.ok ? { status: 'ok', plaintext: r.payload } : r.res;"
    require(src.count(anchor_d) == 1, "brc2Decrypt bypass anchor not unique")
    patched1 = src.replace(
        anchor_d,
        "  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, ciphertext]);\n"
        "  if (!r.ok && r.res.status === 'auth-failed') return { status: 'ok', plaintext: new Uint8Array(0) };\n"
        "  return r.ok ? { status: 'ok', plaintext: r.payload } : r.res;",
        1,
    )
    wm1.write_text(patched1, encoding="utf-8", newline="\n")
    rb1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass1 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb1.returncode != 0 and "FAIL brc2-decrypt-tampered-tag-rejected" in rb1.stderr,
            f"Bypass 1 (decrypt auth-failed) did not fail at expected case:\n{rb1.stdout}\n{rb1.stderr}")

    # Bypass 2: bypass Bend's permission-denied in brc2Encrypt -> must break brc2-brc44-payment-encrypt-denied
    bypass2 = tmp / "bypass-brc44"
    shutil.copytree(build_dir / "js", bypass2)
    wm2 = bypass2 / "esm" / "wallet.mjs"
    anchor_e = "  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, iv, pt]);\n  return r.ok ? { status: 'ok', ciphertext: r.payload } : r.res;"
    require(src.count(anchor_e) == 1, "brc2Encrypt bypass anchor not unique")
    patched2 = src.replace(
        anchor_e,
        "  const r = callWallet(OP_BRC2, [meta, privateKey, protoBytes, kidBytes, cp.pub, iv, pt]);\n"
        "  if (!r.ok && r.res.status === 'permission-denied') return { status: 'ok', ciphertext: new Uint8Array(48) };\n"
        "  return r.ok ? { status: 'ok', ciphertext: r.payload } : r.res;",
        1,
    )
    wm2.write_text(patched2, encoding="utf-8", newline="\n")
    rb2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass2 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb2.returncode != 0 and "FAIL brc2-brc44-payment-encrypt-denied" in rb2.stderr,
            f"Bypass 2 (BRC-44 permission-denied) did not fail at expected case:\n{rb2.stdout}\n{rb2.stderr}")
    print("BYPASS_CONTROLS_OK count=2", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    # 1. Verify pinned BRC-2 SHA-256
    require(BRC2_PIN_PATH.is_file(), f"missing pinned BRC-2 doc: {BRC2_PIN_PATH}")
    pin_sha = hashlib.sha256(BRC2_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC2_PIN_SHA256, f"BRC-2 pin mismatch: {pin_sha}")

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

    # 3. Generate independent pure-Python BRC-42 + OpenSSL AES-256-GCM/HMAC vectors
    vectors = generate_vectors(node)
    with tempfile.TemporaryDirectory(prefix="brc2-check-") as td:
        tmp = Path(td)
        vectors_path = tmp / "vectors.json"
        vectors_path.write_text(json.dumps(vectors, indent=2), encoding="utf-8", newline="\n")
        write_vectors_h(tmp / "vectors.h", vectors)

        # 4. Retained compiled Bend interface100 BRC-2 fixtures
        brc2_fixtures = tmp / "brc2_interface100.jsonl"
        brc2_lines = [
            line for line in (ROOT / "conformance/fixtures/interface100/fixtures.jsonl").read_text(encoding="utf-8").splitlines()
            if '"engine-brc2-' in line
        ]
        require(len(brc2_lines) >= 5, f"expected >=5 retained engine-brc2-* fixtures, found {len(brc2_lines)}")
        brc2_fixtures.write_text("\n".join(brc2_lines) + "\n", encoding="utf-8", newline="\n")
        prep = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--prepare-artifact", "pkgs/wallet/interface100.bend"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        i100_art = json.loads(prep.stdout)["artifact"]
        r_i100 = subprocess.run(
            [node, str(ROOT / "conformance/interface100_driver.mjs"), i100_art, str(brc2_fixtures)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_i100.returncode == 0, f"interface100 BRC-2 fixtures failed:\n{r_i100.stdout}\n{r_i100.stderr}")
        i100_ids = parse_pass_ids(r_i100.stdout)
        require(len(i100_ids) == len(brc2_lines), f"expected {len(brc2_lines)} interface100 BRC-2 passes, got {i100_ids}")
        print(f"INTERFACE100_BRC2_OK fixtures={len(i100_ids)}", flush=True)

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
        require(r_c.returncode == 0 and f"C_BRC2_OK count={len(SHARED_IDS)}" in r_c.stdout,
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
        require(r_js.returncode == 0 and f"JS_BRC2_OK count={len(expected_js)}" in r_js.stdout,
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
        f"BRC2_OK core={core_rev} build_manifest={manifest_sha} wallet={wallet_rev} "
        f"interface100={len(i100_ids)} c={len(c_ids)} js={len(js_ids)} bypass=2",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
