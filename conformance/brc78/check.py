#!/usr/bin/env python3
"""End-to-end BRC-78 Serialization Format for Portable Encrypted Messages check
across compiled Bend, offline CLI (cli/verify.mjs), public C (libbendbsv),
public JS (@bendbsv/core), and unmodified bendbsv-wallet.
"""
import argparse
import base64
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

BRC78_PIN_PATH = ROOT / "ReferenceRepos/BRCs/peer-to-peer/0078.md"
BRC78_PIN_SHA256 = "ddcba7efe4ea40223e6cc55bb5a758ab342391cf12a1697b440c0621e6e05e72"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

# Published BRC-78 hex example (0078.md lines 40-44; 358 bytes, version 10334242)
PUBLISHED_0078 = bytes.fromhex(
    "10334242"
    "032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a1"
    "02e5e1a150745253aff65cdbcef722873110d89c396223e3d8715f018e72f7d4f8"
    "46a897fa6c3b4e1269284f28fb46827dc3a6a88d424f7570aca296e587612c52"
    "7511245c12f83e8e5ad5bd2e536ce33e06cdb76bfb80022830e0976db7866a66"
    "07cede3f9b5c95011a0cb04b0816c9c3586f106be31effc73dd8e24d1eca818b"
    "c3cdf0f9d330e2696786d375ea8c8bc38ac7f67eb2436eb4daf5c7739047d9d3"
    "41cdd8eaa10d7f577122726b2ab08ffa8ca88fb2ad2c69f04edcf877a1712c29"
    "99f8a85cf94e5ae94a13862d00ec4ffd71782b7ab8b98f8844d0e011cf3843db"
    "b3f763087e3d94693d24d57a9d389aa466bd3779adbe862ba146bbec8ac59991"
    "d56a5f2fe282720b42ce058838f0fd577d39a2e2309b4ac765f3cd64b38ed829"
    "6bd044641b814000a840fa8c0577d89ff74578c75b4b7883180bf3f994fba623"
)

# Pinned @bsv/sdk@4.0.1 interop vector (from conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl:8)
SDK_S_PRIV = bytes([16] + [0] * 30 + [1])
SDK_R_PRIV = bytes([32] + [0] * 30 + [2])
SDK_PT = b"Bend-BSV Batch V worker: selective revelation interop vector"
SDK_ENC_ENV = bytes.fromhex(
    "4242103302347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746"
    "035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153"
    "56a303574313ae58d0132a92faaaeab0e3920f9ba077f19b004594a141bcea73"
    "08bfb7d1721b08c6abe1617e665eb37c08a1a0d305556daf84f2da8fc393c81e"
    "8399842255d0a74b77cd224d0db7cf771f6a9a0b708ef174c07d4504e7495ab9"
    "771f56715bfc5c0d093637cafb472335ac59ba8c882fabf60e148faa82200887"
    "c197cffdd2b2a22ad8681fa4"
)

SHARED_IDS = [
    "brc78-bilateral-encrypt-decrypt-ok",
    "brc78-brc-example-word-10334242-decrypt-ok",
    "brc78-sdk-vector-decrypt-ok",
    "brc78-empty-plaintext-150b-ok",
    "brc78-self-encrypt-decrypt-ok",
    "brc78-distinct-ivs-same-keyid-ok",
    "brc78-wrong-recipient-rejected",
    "brc78-tampered-iv-rejected",
    "brc78-tampered-ciphertext-rejected",
    "brc78-tampered-tag-rejected",
    "brc78-tampered-keyid-rejected",
    "brc78-tampered-sender-parity-rejected",
    "brc78-bad-version-33104242-rejected",
    "brc78-truncated-149b-rejected",
    "brc78-truncated-header-rejected",
    "brc78-anyone-sender-priv-encrypt-rejected",
    "brc78-anyone-recipient-pub-encrypt-rejected",
    "brc78-anyone-decryptor-priv-rejected",
    "brc78-off-curve-recipient-encrypt-rejected",
]

JS_ONLY_IDS = [
    "js-wrong-iv-len-rejected",
    "js-wrong-keyid-len-rejected",
    "js-uncompressed-65b-recipient-rejected",
    "js-published-example-layout-checked",
]


# --- Independent pure-Python BRC-42 / ECDH + Node OpenSSL AES-256-GCM oracle ---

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


def brc78_invoice(kid: bytes) -> bytes:
    assert len(kid) == 32
    return b"2-message encryption-" + base64.b64encode(kid)


def brc42_child_priv(priv: int, peer_pub: bytes, invoice: bytes) -> int:
    shared = sec_compressed(scalar_mul(priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(shared, invoice, hashlib.sha256).digest(), "big") % SECP_N
    child = (priv + tweak) % SECP_N
    assert 1 <= child < SECP_N
    return child


def brc42_child_pub(priv: int, peer_pub: bytes, invoice: bytes) -> bytes:
    shared = sec_compressed(scalar_mul(priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(shared, invoice, hashlib.sha256).digest(), "big") % SECP_N
    return sec_compressed(point_add(parse_sec(peer_pub), scalar_mul(tweak, SECP_G)))


def brc78_sym_key(priv: int, peer_pub: bytes, kid: bytes) -> bytes:
    inv = brc78_invoice(kid)
    cpriv = brc42_child_priv(priv, peer_pub, inv)
    cpub = brc42_child_pub(priv, peer_pub, inv)
    pt = scalar_mul(cpriv, parse_sec(cpub))
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def openssl_gcm_batch(node: str, ops: list[dict]) -> list[str]:
    script = """
const crypto = require('node:crypto');
const ops = JSON.parse(process.argv[1]);
const out = ops.map((op) => {
  const key = Buffer.from(op.key, 'hex');
  const iv = Buffer.from(op.iv, 'hex');
  if (op.mode === 'enc') {
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([c.update(Buffer.from(op.data, 'hex')), c.final()]);
    const tag = c.getAuthTag();
    return Buffer.concat([iv, ct, tag]).toString('hex');
  } else {
    const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
    d.setAuthTag(Buffer.from(op.tag, 'hex'));
    const pt = Buffer.concat([d.update(Buffer.from(op.data, 'hex')), d.final()]);
    return pt.toString('hex');
  }
});
console.log(JSON.stringify(out));
"""
    r = subprocess.run([node, "-e", script, json.dumps(ops)], capture_output=True, text=True)
    require(r.returncode == 0, f"OpenSSL GCM oracle failed:\n{r.stderr}")
    return json.loads(r.stdout)


def generate_vectors(node: str) -> dict:
    # 1. Verify published 0078.md hex example structurally (R012)
    assert len(PUBLISHED_0078) == 358
    assert PUBLISHED_0078[:4] == b"\x10\x33\x42\x42"
    parse_sec(PUBLISHED_0078[4:37])
    parse_sec(PUBLISHED_0078[37:70])
    assert len(PUBLISHED_0078[70:102]) == 32
    assert len(PUBLISHED_0078[102:]) == 256

    # 2. Compute symmetric keys for SDK vector + oracle cases
    sdk_s_priv_int = int.from_bytes(SDK_S_PRIV, "big")
    sdk_r_priv_int = int.from_bytes(SDK_R_PRIV, "big")
    sdk_s_pub = sec_compressed(scalar_mul(sdk_s_priv_int, SECP_G))
    sdk_r_pub = sec_compressed(scalar_mul(sdk_r_priv_int, SECP_G))
    assert SDK_ENC_ENV[:4] == b"\x42\x42\x10\x33"
    assert SDK_ENC_ENV[4:37] == sdk_s_pub
    assert SDK_ENC_ENV[37:70] == sdk_r_pub
    sdk_kid = SDK_ENC_ENV[70:102]
    sdk_key_s = brc78_sym_key(sdk_s_priv_int, sdk_r_pub, sdk_kid)
    sdk_key_r = brc78_sym_key(sdk_r_priv_int, sdk_s_pub, sdk_kid)
    assert sdk_key_s == sdk_key_r

    alice_priv = 0x11
    bob_priv = 0x1D
    carol_priv = 0x29
    alice_pub = sec_compressed(scalar_mul(alice_priv, SECP_G))
    bob_pub = sec_compressed(scalar_mul(bob_priv, SECP_G))
    anyone_priv = (1).to_bytes(32, "big")
    anyone_pub = sec_compressed(SECP_G)

    kid1 = bytes(range(1, 33))
    iv1 = bytes(range(0xA0, 0xA0 + 32))
    iv2 = bytes(range(0xC0, 0xC0 + 32))
    pt_std = b"BRC-78 end-to-end encrypted message"

    ab_key_s = brc78_sym_key(alice_priv, bob_pub, kid1)
    ab_key_r = brc78_sym_key(bob_priv, alice_pub, kid1)
    assert ab_key_s == ab_key_r
    aa_key = brc78_sym_key(alice_priv, alice_pub, kid1)

    gcm_results = openssl_gcm_batch(node, [
        # 0: decrypt pinned SDK vector independently
        {
            "mode": "dec",
            "key": sdk_key_r.hex(),
            "iv": SDK_ENC_ENV[102:134].hex(),
            "data": SDK_ENC_ENV[134:-16].hex(),
            "tag": SDK_ENC_ENV[-16:].hex(),
        },
        # 1: bilateral Alice -> Bob, pt_std, iv1
        {"mode": "enc", "key": ab_key_s.hex(), "iv": iv1.hex(), "data": pt_std.hex()},
        # 2: empty plaintext Alice -> Bob, iv1
        {"mode": "enc", "key": ab_key_s.hex(), "iv": iv1.hex(), "data": ""},
        # 3: self Alice -> Alice, pt_std, iv1
        {"mode": "enc", "key": aa_key.hex(), "iv": iv1.hex(), "data": pt_std.hex()},
        # 4: bilateral Alice -> Bob, pt_std, iv2
        {"mode": "enc", "key": ab_key_s.hex(), "iv": iv2.hex(), "data": pt_std.hex()},
    ])

    assert bytes.fromhex(gcm_results[0]) == SDK_PT, "independent OpenSSL SDK decrypt mismatch"
    sdk_word = b"\x42\x42\x10\x33"
    brc_word = b"\x10\x33\x42\x42"

    expected_bilateral_env = sdk_word + alice_pub + bob_pub + kid1 + bytes.fromhex(gcm_results[1])
    expected_brc_word_env = brc_word + alice_pub + bob_pub + kid1 + bytes.fromhex(gcm_results[1])
    expected_empty_env = sdk_word + alice_pub + bob_pub + kid1 + bytes.fromhex(gcm_results[2])
    expected_self_env = sdk_word + alice_pub + alice_pub + kid1 + bytes.fromhex(gcm_results[3])
    expected_iv2_env = sdk_word + alice_pub + bob_pub + kid1 + bytes.fromhex(gcm_results[4])
    assert len(expected_empty_env) == 150

    assert pow((pow(5, 3, SECP_P) + 7) % SECP_P, (SECP_P - 1) // 2, SECP_P) != 1
    off_curve_pub = b"\x02" + (5).to_bytes(32, "big")

    return {
        "alice_priv_hex": alice_priv.to_bytes(32, "big").hex(),
        "alice_pub_hex": alice_pub.hex(),
        "bob_priv_hex": bob_priv.to_bytes(32, "big").hex(),
        "bob_pub_hex": bob_pub.hex(),
        "carol_priv_hex": carol_priv.to_bytes(32, "big").hex(),
        "anyone_priv_hex": anyone_priv.hex(),
        "anyone_pub_hex": anyone_pub.hex(),
        "off_curve_pub_hex": off_curve_pub.hex(),
        "kid1_hex": kid1.hex(),
        "iv1_hex": iv1.hex(),
        "iv2_hex": iv2.hex(),
        "pt_std_hex": pt_std.hex(),
        "expected_bilateral_env_hex": expected_bilateral_env.hex(),
        "expected_brc_word_env_hex": expected_brc_word_env.hex(),
        "expected_empty_env_hex": expected_empty_env.hex(),
        "expected_self_env_hex": expected_self_env.hex(),
        "expected_iv2_env_hex": expected_iv2_env.hex(),
        "sdk_enc_env_hex": SDK_ENC_ENV.hex(),
        "sdk_r_priv_hex": SDK_R_PRIV.hex(),
        "sdk_s_pub_hex": sdk_s_pub.hex(),
        "sdk_pt_hex": SDK_PT.hex(),
        "published_0078_hex": PUBLISHED_0078.hex(),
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


def run_cli_checks(vectors: dict, node: str) -> int:
    prep = subprocess.check_output(
        [sys.executable, "-B", str(ROOT / "scripts/conformance.py"), "--prepare-artifact", "cli/verify_core.bend"],
        cwd=ROOT, text=True,
    )
    cli_core = json.loads(prep)["artifact"]
    tampered_tag = bytearray.fromhex(vectors["expected_bilateral_env_hex"])
    tampered_tag[-1] ^= 0x01
    cli_reqs = [
        (
            {"id": "cli-brc78-sdk-word-valid", "op": "message", "mode": "encrypted",
             "envelope_hex": vectors["expected_bilateral_env_hex"],
             "recipient_priv_hex": vectors["bob_priv_hex"]},
            ("valid", "message", vectors["pt_std_hex"]),
        ),
        (
            {"id": "cli-brc78-brc-word-valid", "op": "message", "mode": "encrypted",
             "envelope_hex": vectors["expected_brc_word_env_hex"],
             "recipient_priv_hex": vectors["bob_priv_hex"]},
            ("valid", "message", vectors["pt_std_hex"]),
        ),
        (
            {"id": "cli-brc78-missing-key", "op": "message", "mode": "encrypted",
             "envelope_hex": vectors["expected_bilateral_env_hex"]},
            ("missing-context", "message", "missing-recipient-key"),
        ),
        (
            {"id": "cli-brc78-wrong-recipient", "op": "message", "mode": "encrypted",
             "envelope_hex": vectors["expected_bilateral_env_hex"],
             "recipient_priv_hex": vectors["carol_priv_hex"]},
            ("invalid", "message", "WrongRecipient"),
        ),
        (
            {"id": "cli-brc78-tampered-tag", "op": "message", "mode": "encrypted",
             "envelope_hex": tampered_tag.hex(),
             "recipient_priv_hex": vectors["bob_priv_hex"]},
            ("invalid", "message", "BadCiphertext"),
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

    probe = tmp / "wallet_brc78_probe.mjs"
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

const v = JSON.parse(readFileSync({json.dumps(str(vectors_path))}, 'utf8'));
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'));

let allow = false;
const aliceRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: hex(v.alice_priv_hex) }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('11'.repeat(32)),
  approval: {{ authorize: async () => allow ? 'authorized' : 'denied' }},
}});
const bobRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: hex(v.bob_priv_hex) }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('22'.repeat(32)),
}});
const carolRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: hex(v.carol_priv_hex) }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('33'.repeat(32)),
}});

// 1. Approval gate denies encryptMessage when user declines
let denied = false;
try {{
  await aliceRt.encryptMessage({{ recipientPub: bobRt.keys.identityPub, plaintext: 'blocked' }});
}} catch {{
  denied = true;
}}
if (!denied) throw new Error('WalletRuntime.encryptMessage did not enforce approval gate');

// 2. Approved encryptMessage -> distinct fresh 32-byte keyIDs and 32-byte IVs across calls (R003/R006)
allow = true;
const env1 = await aliceRt.encryptMessage({{ recipientPub: bobRt.keys.identityPub, plaintext: 'wallet brc78 secret' }});
const env2 = await aliceRt.encryptMessage({{ recipientPub: bobRt.keys.identityPub, plaintext: 'wallet brc78 secret' }});
if (Buffer.from(env1.subarray(70, 102)).equals(Buffer.from(env2.subarray(70, 102)))) {{
  throw new Error('WalletRuntime.encryptMessage reused 32-byte keyID across calls');
}}
if (Buffer.from(env1.subarray(102, 134)).equals(Buffer.from(env2.subarray(102, 134)))) {{
  throw new Error('WalletRuntime.encryptMessage reused 32-byte IV across calls');
}}

// 3. Bob decrypts -> recovers senderPub=Alice and exact plaintext; Carol fails wrong-recipient
const dec1 = bobRt.decryptMessage(env1);
if (!Buffer.from(dec1.senderPub).equals(Buffer.from(aliceRt.keys.identityPub)) ||
    Buffer.from(dec1.plaintext).toString('utf8') !== 'wallet brc78 secret') {{
  throw new Error('WalletRuntime.decryptMessage mismatch');
}}
let wrongRecip = false;
try {{
  carolRt.decryptMessage(env1);
}} catch (e) {{
  wrongRecip = e && e.status === 'wrong-recipient';
}}
if (!wrongRecip) throw new Error('Carol did not fail with wrong-recipient on encrypted envelope');

// 4. Encrypting to anyone pubkey (G) fails closed with crypto-invalid (R008)
let anyoneRejected = false;
try {{
  await aliceRt.encryptMessage({{ recipientPub: hex(v.anyone_pub_hex), plaintext: 'forbidden' }});
}} catch (e) {{
  anyoneRejected = e && e.status === 'crypto-invalid';
}}
if (!anyoneRejected) throw new Error('WalletRuntime.encryptMessage accepted anyone pubkey');

console.log('WALLET_BRC78_OK');
""",
        encoding="utf-8",
        newline="\n",
    )
    r = subprocess.run([node, str(probe)], cwd=wallet_copy, capture_output=True, text=True)
    require(r.returncode == 0 and "WALLET_BRC78_OK" in r.stdout,
            f"wallet_brc78_probe failed:\n{r.stdout}\n{r.stderr}")
    return wallet_rev


def run_bypass_controls(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> None:
    # Bypass 1: bypass Bend's wrong-recipient in brc78Decrypt -> breaks brc78-self-encrypt-decrypt-ok / brc78-wrong-recipient-rejected
    bypass1 = tmp / "bypass-wrong-recip"
    shutil.copytree(build_dir / "js", bypass1)
    wm1 = bypass1 / "esm" / "wallet.mjs"
    src = wm1.read_text(encoding="utf-8")
    anchor = "  const r = callWallet(OP_BRC78_DEC, [envelope, recipientPriv]);\n  if (!r.ok) return r.res;"
    require(src.count(anchor) == 1, "brc78Decrypt bypass anchor not unique")
    patched1 = src.replace(
        anchor,
        "  const r = callWallet(OP_BRC78_DEC, [envelope, recipientPriv]);\n"
        "  if (!r.ok && r.res.status === 'wrong-recipient') return { status: 'ok', senderPub: new Uint8Array(33), plaintext: new Uint8Array(0) };\n"
        "  if (!r.ok) return r.res;",
        1,
    )
    wm1.write_text(patched1, encoding="utf-8", newline="\n")
    rb1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass1 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb1.returncode != 0 and ("FAIL brc78-self-bob" in rb1.stderr or "FAIL brc78-wrong-recipient-rejected" in rb1.stderr),
            f"Bypass 1 (wrong-recipient) did not fail at expected case:\n{rb1.stdout}\n{rb1.stderr}")

    # Bypass 2: bypass Bend's auth-failed in brc78Decrypt -> breaks brc78-tampered-iv-rejected
    bypass2 = tmp / "bypass-auth-failed"
    shutil.copytree(build_dir / "js", bypass2)
    wm2 = bypass2 / "esm" / "wallet.mjs"
    patched2 = src.replace(
        anchor,
        "  const r = callWallet(OP_BRC78_DEC, [envelope, recipientPriv]);\n"
        "  if (!r.ok && r.res.status === 'auth-failed') return { status: 'ok', senderPub: new Uint8Array(33), plaintext: new Uint8Array(0) };\n"
        "  if (!r.ok) return r.res;",
        1,
    )
    wm2.write_text(patched2, encoding="utf-8", newline="\n")
    rb2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass2 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb2.returncode != 0 and "FAIL brc78-tampered-iv-rejected" in rb2.stderr,
            f"Bypass 2 (auth-failed) did not fail at expected case:\n{rb2.stdout}\n{rb2.stderr}")
    print("BYPASS_CONTROLS_OK count=2", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    # 1. Verify pinned BRC-78 SHA-256
    require(BRC78_PIN_PATH.is_file(), f"missing pinned BRC-78 doc: {BRC78_PIN_PATH}")
    pin_sha = hashlib.sha256(BRC78_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC78_PIN_SHA256, f"BRC-78 pin mismatch: {pin_sha}")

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

    # 3. Generate independent pure-Python + OpenSSL AES-256-GCM BRC-78 oracle vectors
    vectors = generate_vectors(node)
    with tempfile.TemporaryDirectory(prefix="brc78-check-") as td:
        tmp = Path(td)
        vectors_path = tmp / "vectors.json"
        vectors_path.write_text(json.dumps(vectors, indent=2), encoding="utf-8", newline="\n")
        write_vectors_h(tmp / "vectors.h", vectors)

        # 4. Compiled Bend messages-interop + codec suites (native)
        interop_rep = tmp / "interop.json"
        r_inter = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--fixtures", "conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl",
             "--runner", "conformance/messages_runner.bend",
             "--backend", "native", "--report", str(interop_rep)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_inter.returncode == 0, f"messages-interop failed:\n{r_inter.stdout}\n{r_inter.stderr}")
        inter_data = json.loads(interop_rep.read_text(encoding="utf-8"))
        require(inter_data["fail_count"] == 0 and inter_data["pass"] == inter_data["fixtures"], "interop partial pass")

        codec_rep = tmp / "codec.json"
        r_cod = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--fixtures", "conformance/fixtures/batch-v-worker/messages-interop/codec_fixtures.jsonl",
             "--runner", "conformance/messages_codec_runner.bend",
             "--backend", "native", "--report", str(codec_rep)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_cod.returncode == 0, f"messages-codec failed:\n{r_cod.stdout}\n{r_cod.stderr}")
        cod_data = json.loads(codec_rep.read_text(encoding="utf-8"))
        require(cod_data["fail_count"] == 0 and cod_data["pass"] == cod_data["fixtures"], "codec partial pass")
        print(f"BEND_MESSAGES_OK interop={inter_data['pass']} codec={cod_data['pass']}", flush=True)

        # 5. Offline CLI verifier (cli/verify.mjs op=message mode=encrypted)
        cli_count = run_cli_checks(vectors, node)
        print(f"CLI_OK count={cli_count}", flush=True)

        # 6. Public C consumer (libbendbsv)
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
        require(r_c.returncode == 0 and f"C_BRC78_OK count={len(SHARED_IDS)}" in r_c.stdout,
                f"C consumer failed:\n{r_c.stdout}\n{r_c.stderr}")
        c_ids = parse_pass_ids(r_c.stdout)
        require(c_ids == SHARED_IDS, f"C pass IDs mismatch: got {c_ids}")
        print(f"C_CONSUMER_OK count={len(c_ids)}", flush=True)

        # 7. Public JS consumer (@bendbsv/core)
        r_js = subprocess.run(
            [node, str(HERE / "consumer.mjs"), str(build_dir / "js" / "index.mjs"), str(vectors_path)],
            capture_output=True, text=True,
        )
        expected_js = SHARED_IDS + JS_ONLY_IDS
        require(r_js.returncode == 0 and f"JS_BRC78_OK count={len(expected_js)}" in r_js.stdout,
                f"JS consumer failed:\n{r_js.stdout}\n{r_js.stderr}")
        js_ids = parse_pass_ids(r_js.stdout)
        require(js_ids == expected_js, f"JS pass IDs mismatch: got {js_ids}")
        print(f"JS_CONSUMER_OK count={len(js_ids)}", flush=True)

        # 8. Unmodified bendbsv-wallet consumption with fresh local @bendbsv/core installed
        wallet_rev = run_wallet_consumption(build_dir, vectors_path, node, tmp)
        print(f"WALLET_OK rev={wallet_rev}", flush=True)

        # 9. Bend-bypass controls
        run_bypass_controls(build_dir, vectors_path, node, tmp)

    core_rev = git(ROOT, "rev-parse", "--short", "HEAD")
    print(
        f"BRC78_OK core={core_rev} build_manifest={manifest_sha} wallet={wallet_rev} "
        f"interop={inter_data['pass']} codec={cod_data['pass']} cli={cli_count} "
        f"c={len(c_ids)} js={len(js_ids)} bypass=2",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
