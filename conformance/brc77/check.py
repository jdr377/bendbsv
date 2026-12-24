#!/usr/bin/env python3
"""End-to-end BRC-77 Message Signature Creation and Verification check across
compiled Bend, offline CLI (cli/verify.mjs), public C (libbendbsv), public JS
(@bendbsv/core), and unmodified bendbsv-wallet.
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

BRC77_PIN_PATH = ROOT / "ReferenceRepos/BRCs/peer-to-peer/0077.md"
BRC77_PIN_SHA256 = "070e5ef334182da376e170fb5f9f089e171a93116329d8f8e6bb789918f3e0b1"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

# Published BRC-77 hex examples (0077.md lines 42-56)
PUBLISHED_DESIG = bytes.fromhex(
    "42423301"
    "032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a1"
    "02e5e1a150745253aff65cdbcef722873110d89c396223e3d8715f018e72f7d4f8"
    "8166f775e9128dfea9ddb8fc92c655cfaae6795e18911d7d1b6d981ac8664e36"
    "30450221009fd5c15bb289bd3a26454131b269b4f550f32dca4c21fde29cef3ebaa913363c"
    "022052d421eae633c363b1dad674a1da4821c885425cc636147388b8b08b439721be"
)
PUBLISHED_ANYONE = bytes.fromhex(
    "42423301"
    "032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a1"
    "00"
    "e8ff1624ede8d6ca5303badb68dec8f226284385bed3bc7c19b578a905866587"
    "3045022100b304d38e25106c732f0247fab70b9cf47d5434c08d7a94ef4ad7069bae9a9a0e"
    "02202f4e3b4e5d7d698cfebe64f643dbcddc1631e6f09aece0850613f602ec4d50e6"
)

# Pinned @bsv/sdk@4.0.1 interop vectors (from conformance/fixtures/batch-v-worker/messages-interop)
SDK_S_PRIV = bytes([16] + [0] * 30 + [1])
SDK_R_PRIV = bytes([32] + [0] * 30 + [2])
SDK_MSG = b"Bend-BSV Batch V worker: BRC-77/78 SDK interop vector"
SDK_DESIG_ENV = bytes.fromhex(
    "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746"
    "035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153"
    "b2153481b241890eda06c6833cb2aca815c3782e2aa0a110c7eff8ce05f2e170"
    "3045022100fa32f39b525a6b966e6e09adfaa500d73dd4128a14e26dc7669db66d6c00d62d"
    "02202eaab6f466c16add43f0d594a72805f023aef123720e18f5a81b0f7b48f6333f"
)
SDK_ANYONE_ENV = bytes.fromhex(
    "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746"
    "00"
    "67f044466bcfd8ddf09a0ff98d69671692a85e83974490e38458221459cbf395"
    "30440220564999309ed01531075346c20bca1efc3063278e22519ac6c10e1db10347a1c3"
    "0220084085b120dd5287bb30744dd985200c6023ac11f8a1f5fdfb169035b0a05f10"
)

SHARED_IDS = [
    "brc77-designated-sign-verify-ok",
    "brc77-designated-wrong-recipient-rejected",
    "brc77-designated-missing-recipient-rejected",
    "brc77-designated-wrong-message-rejected",
    "brc77-designated-tampered-sig-rejected",
    "brc77-designated-tampered-keyid-rejected",
    "brc77-designated-tampered-signer-parity-rejected",
    "brc77-anyone-sign-verify-no-priv-ok",
    "brc77-anyone-verify-with-arbitrary-priv-ok",
    "brc77-anyone-wrong-message-rejected",
    "brc77-empty-message-roundtrip-ok",
    "brc77-high-s-verify-accepted",
    "brc77-sdk-designated-vector-ok",
    "brc77-sdk-anyone-vector-ok",
    "brc77-bad-version-rejected",
    "brc77-trailing-byte-rejected",
    "brc77-truncated-envelope-rejected",
    "brc77-off-curve-verifier-sign-rejected",
    "brc77-off-curve-keys-verify-rejected",
]

JS_ONLY_IDS = [
    "js-uncompressed-65b-verifier-rejected",
    "js-wrong-keyid-len-rejected",
    "js-wrong-priv-len-rejected",
    "js-published-examples-layout-checked",
]


# --- Independent pure-Python BRC-42 / BRC-43 / BRC-77 / RFC 6979 / DER oracle ---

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


def brc77_invoice(kid: bytes) -> bytes:
    assert len(kid) == 32
    return b"2-message signing-" + base64.b64encode(kid)


def brc42_child_priv(priv: int, peer_pub: bytes, invoice: bytes) -> int:
    shared = sec_compressed(scalar_mul(priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(shared, invoice, hashlib.sha256).digest(), "big") % SECP_N
    child = (priv + tweak) % SECP_N
    assert 1 <= child < SECP_N and child != priv
    return child


def brc42_child_pub(priv: int, peer_pub: bytes, invoice: bytes) -> bytes:
    shared = sec_compressed(scalar_mul(priv, parse_sec(peer_pub)))
    tweak = int.from_bytes(hmac.new(shared, invoice, hashlib.sha256).digest(), "big") % SECP_N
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
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def ecdsa_verify_der(pub_sec: bytes, z_bytes: bytes, sig: bytes) -> bool:
    r, s = der_parse_rs(sig)
    if not (1 <= r < SECP_N and 1 <= s < SECP_N):
        return False
    z = int.from_bytes(z_bytes, "big")
    w = pow(s, SECP_N - 2, SECP_N)
    pt = point_add(scalar_mul((z * w) % SECP_N, SECP_G), scalar_mul((r * w) % SECP_N, parse_sec(pub_sec)))
    return pt is not None and (pt[0] % SECP_N) == r


def brc77_sign_oracle(signer_priv: int, verifier_pub: bytes | None, kid: bytes, msg: bytes, low_s: bool = True) -> bytes:
    signer_pub = sec_compressed(scalar_mul(signer_priv, SECP_G))
    cp = verifier_pub if verifier_pub is not None else sec_compressed(SECP_G)
    child = brc42_child_priv(signer_priv, cp, brc77_invoice(kid))
    der = ecdsa_sign_der(child, sha256(msg), low_s=low_s)
    vfield = verifier_pub if verifier_pub is not None else b"\x00"
    return b"\x42\x42\x33\x01" + signer_pub + vfield + kid + der


def generate_vectors() -> dict:
    # 1. Verify published 0077.md hex examples structurally (R013)
    assert PUBLISHED_DESIG[:4] == b"\x42\x42\x33\x01"
    parse_sec(PUBLISHED_DESIG[4:37])
    parse_sec(PUBLISHED_DESIG[37:70])
    pr, ps = der_parse_rs(PUBLISHED_DESIG[102:])
    assert 1 <= pr < SECP_N and 1 <= ps <= SECP_N // 2

    assert PUBLISHED_ANYONE[:4] == b"\x42\x42\x33\x01"
    parse_sec(PUBLISHED_ANYONE[4:37])
    assert PUBLISHED_ANYONE[37:38] == b"\x00"
    ar, as_ = der_parse_rs(PUBLISHED_ANYONE[70:])
    assert 1 <= ar < SECP_N and 1 <= as_ <= SECP_N // 2

    # 2. Independently verify both pinned @bsv/sdk@4.0.1 BRC-77 vectors
    sdk_s_pub = sec_compressed(scalar_mul(int.from_bytes(SDK_S_PRIV, "big"), SECP_G))
    sdk_r_priv_int = int.from_bytes(SDK_R_PRIV, "big")
    assert SDK_DESIG_ENV[4:37] == sdk_s_pub
    sdk_desig_child = brc42_child_pub(sdk_r_priv_int, sdk_s_pub, brc77_invoice(SDK_DESIG_ENV[70:102]))
    assert ecdsa_verify_der(sdk_desig_child, sha256(SDK_MSG), SDK_DESIG_ENV[102:])
    sdk_any_child = brc42_child_pub(1, sdk_s_pub, brc77_invoice(SDK_ANYONE_ENV[38:70]))
    assert ecdsa_verify_der(sdk_any_child, sha256(SDK_MSG), SDK_ANYONE_ENV[70:])

    # 3. Build independent oracle envelopes
    alice_priv = 0x11
    bob_priv = 0x1D
    carol_priv = 0x29
    alice_pub = sec_compressed(scalar_mul(alice_priv, SECP_G))
    bob_pub = sec_compressed(scalar_mul(bob_priv, SECP_G))
    kid1 = bytes(range(1, 33))
    kid2 = bytes(range(33, 65))
    msg_std = b"BRC-77 end-to-end signed message"
    msg_tampered = b"BRC-77 end-to-end signed messagE"

    expected_desig_env = brc77_sign_oracle(alice_priv, bob_pub, kid1, msg_std, low_s=True)
    expected_anyone_env = brc77_sign_oracle(alice_priv, None, kid2, msg_std, low_s=True)
    expected_empty_desig_env = brc77_sign_oracle(alice_priv, bob_pub, kid1, b"", low_s=True)
    high_s_desig_env = brc77_sign_oracle(alice_priv, bob_pub, kid1, msg_std, low_s=False)
    _, hs = der_parse_rs(high_s_desig_env[102:])
    assert hs > SECP_N // 2

    assert pow((pow(5, 3, SECP_P) + 7) % SECP_P, (SECP_P - 1) // 2, SECP_P) != 1
    off_curve_pub = b"\x02" + (5).to_bytes(32, "big")

    return {
        "alice_priv_hex": alice_priv.to_bytes(32, "big").hex(),
        "alice_pub_hex": alice_pub.hex(),
        "bob_priv_hex": bob_priv.to_bytes(32, "big").hex(),
        "bob_pub_hex": bob_pub.hex(),
        "carol_priv_hex": carol_priv.to_bytes(32, "big").hex(),
        "kid1_hex": kid1.hex(),
        "kid2_hex": kid2.hex(),
        "msg_std_hex": msg_std.hex(),
        "msg_tampered_hex": msg_tampered.hex(),
        "expected_desig_env_hex": expected_desig_env.hex(),
        "expected_anyone_env_hex": expected_anyone_env.hex(),
        "expected_empty_desig_env_hex": expected_empty_desig_env.hex(),
        "high_s_desig_env_hex": high_s_desig_env.hex(),
        "sdk_msg_hex": SDK_MSG.hex(),
        "sdk_r_priv_hex": SDK_R_PRIV.hex(),
        "sdk_s_pub_hex": sdk_s_pub.hex(),
        "sdk_desig_env_hex": SDK_DESIG_ENV.hex(),
        "sdk_anyone_env_hex": SDK_ANYONE_ENV.hex(),
        "off_curve_pub_hex": off_curve_pub.hex(),
        "published_desig_hex": PUBLISHED_DESIG.hex(),
        "published_anyone_hex": PUBLISHED_ANYONE.hex(),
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
    cli_reqs = [
        (
            {"id": "cli-brc77-designated-valid", "op": "message", "mode": "signed",
             "envelope_hex": vectors["expected_desig_env_hex"], "message_hex": vectors["msg_std_hex"],
             "recipient_priv_hex": vectors["bob_priv_hex"]},
            ("valid", "message", "brc77-authenticated"),
        ),
        (
            {"id": "cli-brc77-designated-missing-key", "op": "message", "mode": "signed",
             "envelope_hex": vectors["expected_desig_env_hex"], "message_hex": vectors["msg_std_hex"]},
            ("missing-context", "message", "missing-recipient-key"),
        ),
        (
            {"id": "cli-brc77-designated-wrong-recipient", "op": "message", "mode": "signed",
             "envelope_hex": vectors["expected_desig_env_hex"], "message_hex": vectors["msg_std_hex"],
             "recipient_priv_hex": vectors["carol_priv_hex"]},
            ("invalid", "message", "WrongRecipient"),
        ),
        (
            {"id": "cli-brc77-anyone-valid", "op": "message", "mode": "signed",
             "envelope_hex": vectors["expected_anyone_env_hex"], "message_hex": vectors["msg_std_hex"]},
            ("valid", "message", "brc77-authenticated"),
        ),
        (
            {"id": "cli-brc77-tampered-message", "op": "message", "mode": "signed",
             "envelope_hex": vectors["expected_desig_env_hex"], "message_hex": vectors["msg_tampered_hex"],
             "recipient_priv_hex": vectors["bob_priv_hex"]},
            ("invalid", "message", "BadSignature"),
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

    probe = tmp / "wallet_brc77_probe.mjs"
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

// 1. Approval gate denies signMessage when user declines
let denied = false;
try {{
  await aliceRt.signMessage({{ message: 'blocked', verifierPub: bobRt.keys.identityPub }});
}} catch {{
  denied = true;
}}
if (!denied) throw new Error('WalletRuntime.signMessage did not enforce approval gate');

// 2. Approved designated signMessage -> distinct fresh 32-byte keyIDs (R005)
allow = true;
const env1 = await aliceRt.signMessage({{ message: 'wallet brc77 msg', verifierPub: bobRt.keys.identityPub }});
const env2 = await aliceRt.signMessage({{ message: 'wallet brc77 msg', verifierPub: bobRt.keys.identityPub }});
if (Buffer.from(env1.subarray(70, 102)).equals(Buffer.from(env2.subarray(70, 102)))) {{
  throw new Error('WalletRuntime.signMessage reused 32-byte keyID across calls');
}}

// 3. Bob verifies -> returns Alice identityPub; Carol fails wrong-recipient
const signer1 = bobRt.verifyMessage({{ envelope: env1, message: 'wallet brc77 msg' }});
if (!Buffer.from(signer1).equals(Buffer.from(aliceRt.keys.identityPub))) {{
  throw new Error('WalletRuntime.verifyMessage signer mismatch');
}}
let wrongRecip = false;
try {{
  carolRt.verifyMessage({{ envelope: env1, message: 'wallet brc77 msg' }});
}} catch (e) {{
  wrongRecip = e && e.status === 'wrong-recipient';
}}
if (!wrongRecip) throw new Error('Carol did not fail with wrong-recipient on designated envelope');

// 4. Anyone signMessage -> Bob & Carol both verify returning Alice identityPub
const anyEnv = await aliceRt.signMessage({{ message: 'public wallet statement' }});
if (anyEnv[37] !== 0) throw new Error('anyone envelope verifier byte != 0x00');
const sBob = bobRt.verifyMessage({{ envelope: anyEnv, message: 'public wallet statement' }});
const sCarol = carolRt.verifyMessage({{ envelope: anyEnv, message: 'public wallet statement' }});
if (!Buffer.from(sBob).equals(Buffer.from(aliceRt.keys.identityPub)) ||
    !Buffer.from(sCarol).equals(Buffer.from(aliceRt.keys.identityPub))) {{
  throw new Error('anyone WalletRuntime.verifyMessage failed');
}}
console.log('WALLET_BRC77_OK');
""",
        encoding="utf-8",
        newline="\n",
    )
    r = subprocess.run([node, str(probe)], cwd=wallet_copy, capture_output=True, text=True)
    require(r.returncode == 0 and "WALLET_BRC77_OK" in r.stdout,
            f"wallet_brc77_probe failed:\n{r.stdout}\n{r.stderr}")
    return wallet_rev


def run_bypass_controls(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> None:
    # Bypass 1: bypass Bend's wrong-recipient in brc77Verify -> breaks brc77-designated-wrong-recipient-rejected
    bypass1 = tmp / "bypass-wrong-recip"
    shutil.copytree(build_dir / "js", bypass1)
    wm1 = bypass1 / "esm" / "wallet.mjs"
    src = wm1.read_text(encoding="utf-8")
    anchor = "  const r = callWallet(OP_BRC77_VERIFY, [envelope, msg, recipientPriv ?? new Uint8Array(0)], 33);\n  return r.ok ? { status: 'ok', signerPub: r.payload } : r.res;"
    require(src.count(anchor) == 1, "brc77Verify bypass anchor not unique")
    patched1 = src.replace(
        anchor,
        "  const r = callWallet(OP_BRC77_VERIFY, [envelope, msg, recipientPriv ?? new Uint8Array(0)], 33);\n"
        "  if (!r.ok && r.res.status === 'wrong-recipient') return { status: 'ok', signerPub: new Uint8Array(33) };\n"
        "  return r.ok ? { status: 'ok', signerPub: r.payload } : r.res;",
        1,
    )
    wm1.write_text(patched1, encoding="utf-8", newline="\n")
    rb1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass1 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb1.returncode != 0 and "FAIL brc77-designated-wrong-recipient-rejected" in rb1.stderr,
            f"Bypass 1 (wrong-recipient) did not fail at expected case:\n{rb1.stdout}\n{rb1.stderr}")

    # Bypass 2: bypass Bend's crypto-invalid in brc77Verify -> breaks brc77-designated-wrong-message-rejected
    bypass2 = tmp / "bypass-bad-sig"
    shutil.copytree(build_dir / "js", bypass2)
    wm2 = bypass2 / "esm" / "wallet.mjs"
    patched2 = src.replace(
        anchor,
        "  const r = callWallet(OP_BRC77_VERIFY, [envelope, msg, recipientPriv ?? new Uint8Array(0)], 33);\n"
        "  if (!r.ok && r.res.status === 'crypto-invalid') return { status: 'ok', signerPub: new Uint8Array(33) };\n"
        "  return r.ok ? { status: 'ok', signerPub: r.payload } : r.res;",
        1,
    )
    wm2.write_text(patched2, encoding="utf-8", newline="\n")
    rb2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass2 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb2.returncode != 0 and "FAIL brc77-designated-wrong-message-rejected" in rb2.stderr,
            f"Bypass 2 (crypto-invalid) did not fail at expected case:\n{rb2.stdout}\n{rb2.stderr}")
    print("BYPASS_CONTROLS_OK count=2", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    # 1. Verify pinned BRC-77 SHA-256
    require(BRC77_PIN_PATH.is_file(), f"missing pinned BRC-77 doc: {BRC77_PIN_PATH}")
    pin_sha = hashlib.sha256(BRC77_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC77_PIN_SHA256, f"BRC-77 pin mismatch: {pin_sha}")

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

    # 3. Generate independent pure-Python BRC-77 oracle vectors
    vectors = generate_vectors()
    with tempfile.TemporaryDirectory(prefix="brc77-check-") as td:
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

        # 5. Offline CLI verifier (cli/verify.mjs op=message mode=signed)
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
        require(r_c.returncode == 0 and f"C_BRC77_OK count={len(SHARED_IDS)}" in r_c.stdout,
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
        require(r_js.returncode == 0 and f"JS_BRC77_OK count={len(expected_js)}" in r_js.stdout,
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
        f"BRC77_OK core={core_rev} build_manifest={manifest_sha} wallet={wallet_rev} "
        f"interop={inter_data['pass']} codec={cod_data['pass']} cli={cli_count} "
        f"c={len(c_ids)} js={len(js_ids)} bypass=2",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
