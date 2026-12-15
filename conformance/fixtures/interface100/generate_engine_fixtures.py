#!/usr/bin/env python3
"""Append bsv-plan-wallet-brc100-engine validation and real engine fixtures to
conformance/fixtures/interface100/fixtures.jsonl (idempotent; preserves the
106 baseline schema fixtures verbatim).

Oracle:
  - Published BRC-2 decrypt & HMAC vectors (ReferenceRepos/BRCs/wallet/0002.md)
  - Published BRC-3 verifySignature vector (ReferenceRepos/BRCs/wallet/0003.md)
  - Independent Python stdlib secp256k1 / RFC 6979 / BIP-143 / BRC-42 / BRC-29 /
    BEEF / Atomic BEEF / SPV reference arithmetic.
"""

from pathlib import Path
import base64
import hashlib
import hmac
import json
import struct

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def pt_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    s = (3 * x1 * x1 * pow(2 * y1, -1, P) if x1 == x2 else (y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    x3 = (s * s - x1 - x2) % P
    return x3, (s * (x1 - x3) - y1) % P


def pt_mul(k: int, pt):
    acc = None
    while k:
        if k & 1:
            acc = pt_add(acc, pt)
        k >>= 1
        pt = pt_add(pt, pt)
    return acc


def be32(v: int) -> bytes:
    return v.to_bytes(32, "big")


def sec(priv: int) -> bytes:
    x, y = pt_mul(priv, G)
    return bytes([2 | (y & 1)]) + be32(x)


def enc_pt(pt) -> bytes:
    x, y = pt
    return bytes([2 | (y & 1)]) + be32(x)


def sign_rfc6979(priv: int, digest: bytes):
    z = int.from_bytes(digest, "big") % N
    seed = be32(priv) + be32(z)
    key, val = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        key = hmac.digest(key, val + tag + seed, "sha256")
        val = hmac.digest(key, val, "sha256")
    while True:
        val = hmac.digest(key, val, "sha256")
        k = int.from_bytes(val, "big")
        if 0 < k < N:
            r = pt_mul(k, G)[0] % N
            s = ((z + r * priv) * pow(k, -1, N)) % N
            if r and s:
                return r, min(s, N - s)
        key = hmac.digest(key, val + b"\x00", "sha256")
        val = hmac.digest(key, val, "sha256")


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def der_sig(priv: int, digest: bytes) -> bytes:
    r, s = sign_rfc6979(priv, digest)
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def u32(v: int) -> bytes:
    return struct.pack("<I", v)


def u64(v: int) -> bytes:
    return struct.pack("<Q", v)


def compact(v: int) -> bytes:
    return bytes([v]) if v < 253 else b"\xfd" + struct.pack("<H", v)


def varbytes(b: bytes) -> bytes:
    return compact(len(b)) + b


def push(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def p2pkh_lock(pub: bytes) -> bytes:
    return bytes.fromhex("76a914") + hash160(pub) + bytes.fromhex("88ac")


def raw_out(o) -> bytes:
    return u64(o[0]) + varbytes(o[1])


def raw_tx(inputs, outputs, locktime=0) -> bytes:
    return (
        u32(2)
        + compact(len(inputs))
        + b"".join(t + u32(v) + varbytes(sc) + u32(sq) for t, v, sc, sq in inputs)
        + compact(len(outputs))
        + b"".join(map(raw_out, outputs))
        + u32(locktime)
    )


def bip143_sighash(inputs, outputs, idx, source, scope=0x41) -> bytes:
    sats, lock = source
    txid, vout, _, seq = inputs[idx]
    return dsha(
        u32(2)
        + dsha(b"".join(t + u32(v) for t, v, _, _ in inputs))
        + dsha(b"".join(u32(s) for _, _, _, s in inputs))
        + txid
        + u32(vout)
        + varbytes(lock)
        + u64(sats)
        + u32(seq)
        + dsha(b"".join(map(raw_out, outputs)))
        + u32(0)
        + u32(scope)
    )


def p2pkh_unlock(priv, inputs, outputs, idx, source) -> bytes:
    sig = der_sig(priv, bip143_sighash(inputs, outputs, idx, source, 0x41)) + b"\x41"
    return push(sig) + push(sec(priv))


def bump_single(mined_tx: bytes, sibling: bytes, height=1000) -> bytes:
    return compact(height) + bytes([1, 2, 0, 2]) + dsha(mined_tx) + bytes([1, 0]) + sibling


def mine_header(root: bytes, valid_pow: bool) -> bytes:
    bits = 0x207FFFFF
    target = 0x7FFFFF << (8 * (0x20 - 3))
    prefix = u32(1) + bytes(32) + root + u32(1700000000) + u32(bits)
    for nonce in range(512):
        cand = prefix + u32(nonce)
        if (int.from_bytes(dsha(cand), "little") <= target) == valid_pow:
            return cand
    raise AssertionError("header search failed")


def beef_v2(mined_tx: bytes, unmined, sibling: bytes, height=1000) -> bytes:
    recs = [b"\x01\x00" + mined_tx] + [b"\x00" + tx for tx in unmined]
    return bytes([2, 0, 190, 239, 1]) + bump_single(mined_tx, sibling, height) + compact(len(recs)) + b"".join(recs)


def atomic_beef(beef_bytes: bytes, subject_tx: bytes) -> bytes:
    return b"\x01\x01\x01\x01" + dsha(subject_tx) + beef_bytes


def brc42_child_pub(priv: int, cp_priv: int, invoice: bytes, for_self: bool) -> bytes:
    shared = enc_pt(pt_mul(priv, pt_mul(cp_priv, G)))
    tweak = int.from_bytes(hmac.digest(shared, invoice, "sha256"), "big") % N
    if for_self:
        return sec((priv + tweak) % N)
    cp_pub = pt_mul(cp_priv, G)
    return enc_pt(pt_add(cp_pub, pt_mul(tweak, G)))


def wp(sec_lvl: int, name: str):
    return {"$": "WalletProtocol", "security": sec_lvl, "name": list(name.encode("utf-8"))}


def issuance_req(url: str):
    return {
        "$": "ReqAcquireCertificate",
        "args": {
            "$": "AcquireCertificateArgs",
            "certType": "Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
            "certifier": "029460537fce31add16b4056f8af054c2018df4ae118f00ccf7c519714bf0f5fb7",
            "acquisitionProtocol": {"$": "Issuance"},
            "fields": [],
            "serialNumber": {"$": "None"},
            "revocationOutpoint": {"$": "None"},
            "signature": {"$": "None"},
            "certifierUrl": {"$": "Some", "value": url},
            "keyringRevealer": {"$": "None"},
            "keyringForSubject": {"$": "None"},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
        },
    }


def list_out_req(basket: str, tags=None):
    return {
        "$": "ReqListOutputs",
        "args": {
            "$": "ListOutputsArgs",
            "basket": basket,
            "tags": {"$": "None"} if tags is None else {"$": "Some", "value": tags},
            "tagQueryMode": {"$": "None"},
            "include": {"$": "None"},
            "includeEntireTransactions": {"$": "None"},
            "includeCustomInstructions": {"$": "None"},
            "includeTags": {"$": "None"},
            "includeLabels": {"$": "None"},
            "limit": {"$": "None"},
            "offset": {"$": "None"},
            "seekPermission": {"$": "None"},
        },
    }


def main():
    fx_path = Path(__file__).resolve().parent / "fixtures.jsonl"
    existing = [json.loads(l) for l in fx_path.read_text(encoding="utf-8").split("\n") if l.strip()]
    base = [o for o in existing if not o["id"].startswith("engine-")]

    added = []

    def add(fid, group, cap, inp, expected_val, **extra):
        row = {
            "id": fid,
            "group": group,
            "capability": cap,
            "input": inp,
            "expected": {"value": expected_val},
        }
        row.update(extra)
        added.append(row)

    # 1. HTTPS authority & host-label validation (catches the old skip=9n off-by-one bug)
    add("engine-https-short-host-valid", "certificates", "validate_request", issuance_req("https://a.co/cb"), "ok")
    add("engine-https-leading-hyphen-reject", "certificates", "validate_request", issuance_req("https://-a.com/cb"), "fail:Invalid")
    add("engine-https-trailing-hyphen-reject", "certificates", "validate_request", issuance_req("https://a-.com/cb"), "fail:Invalid")
    add("engine-https-double-dot-reject", "certificates", "validate_request", issuance_req("https://a..com/cb"), "fail:Invalid")
    add("engine-https-port-reject", "certificates", "validate_request", issuance_req("https://a.com:443/cb"), "fail:Invalid")
    add("engine-https-query-reject", "certificates", "validate_request", issuance_req("https://a.com/cb?x=1"), "fail:Invalid")

    # 2. BRC-43 protocolID validation reuse (including 430-byte specific linkage revelation)
    spec_415 = "specific linkage revelation " + ("a" * 387)  # 28 + 387 = 415 bytes (<= 430!)
    ord_401 = "a" * 401
    mk_enc_val = lambda proto, pt=[1, 2, 3]: {
        "$": "ReqEncrypt",
        "args": {
            "$": "WalletEncryptArgs",
            "protocolID": proto,
            "keyID": "key-1",
            "counterparty": {"$": "None"},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "plaintext": pt,
        },
    }
    add("engine-brc43-specific-linkage-415-valid", "crypto", "validate_request", mk_enc_val(wp(2, spec_415)), "ok")
    add("engine-brc43-ordinary-401-reject", "crypto", "validate_request", mk_enc_val(wp(2, ord_401)), "fail:Invalid")
    add("engine-brc43-p-prefix-reject", "crypto", "validate_request", mk_enc_val(wp(2, "p foo")), "fail:Invalid")
    add("engine-brc43-admin-prefix-reject", "crypto", "validate_request", mk_enc_val(wp(2, "admin panel")), "fail:Invalid")
    add("engine-brc43-trailing-protocol-reject", "crypto", "validate_request", mk_enc_val(wp(2, "my protocol")), "fail:Invalid")
    add("engine-brc43-double-space-reject", "crypto", "validate_request", mk_enc_val(wp(2, "bad  name")), "fail:Invalid")

    # 3. Trimmed multibyte UTF-8 tags vs strict BRC-100 ASCII application basket
    add("engine-utf8-multibyte-basket-valid", "outputs", "validate_request", list_out_req("valid savings", ["タグ-🚀"]), "ok")
    add("engine-utf8-untrimmed-leading-reject", "outputs", "validate_request", list_out_req(" savings"), "fail:Invalid")
    add("engine-utf8-untrimmed-trailing-reject", "outputs", "validate_request", list_out_req("savings "), "fail:Invalid")
    add("engine-utf8-control-c0-reject", "outputs", "validate_request", list_out_req("bad\nname"), "fail:Invalid")
    add("engine-utf8-control-c1-reject", "outputs", "validate_request", list_out_req("bad\u0085name"), "fail:Invalid")

    # 4. Abort response & byte payload shape checks
    add("engine-abort-response-true-valid", "actions", "validate_response", {"$": "RespAbortAction", "result": {"$": "AbortActionResult", "aborted": True}}, "ok")
    add("engine-abort-response-false-reject", "actions", "validate_response", {"$": "RespAbortAction", "result": {"$": "AbortActionResult", "aborted": False}}, "fail:Invalid")
    add("engine-encrypt-bad-byte-256-reject", "crypto", "validate_request", mk_enc_val(wp(2, "hello world"), [1, 256, 3]), "fail:Invalid")
    add("engine-decrypt-short-ct-reject", "crypto", "validate_request", {
        "$": "ReqDecrypt",
        "args": {
            "$": "WalletDecryptArgs",
            "protocolID": wp(2, "hello world"),
            "keyID": "key-1",
            "counterparty": {"$": "None"},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "ciphertext": [1] * 47,
        },
    }, "fail:Invalid")
    add("engine-encrypt-resp-short-reject", "crypto", "validate_response", {"$": "RespEncrypt", "result": {"$": "WalletEncryptResult", "ciphertext": [1] * 16}}, "fail:Invalid")
    add("engine-decrypt-resp-bad-byte-reject", "crypto", "validate_response", {"$": "RespDecrypt", "result": {"$": "WalletDecryptResult", "plaintext": [0, 300]}}, "fail:Invalid")

    # 5. Official BRC-2 published test vectors through execute_engine
    brc2_priv_hex = "6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8"
    brc2_pub_hex = "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097"
    brc2_cp_hex = "0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1"
    brc2_ct = [252, 203, 216, 184, 29, 161, 223, 212, 16, 193, 94, 99, 31, 140, 99, 43, 61, 236, 184, 67, 54, 105, 199, 47, 11, 19, 184, 127, 2, 165, 125, 9, 188, 195, 196, 39, 120, 130, 213, 95, 186, 89, 64, 28, 1, 80, 20, 213, 159, 133, 98, 253, 128, 105, 113, 247, 197, 152, 236, 64, 166, 207, 113, 134, 65, 38, 58, 24, 127, 145, 140, 206, 47, 70, 146, 84, 186, 72, 95, 35, 154, 112, 178, 55, 72, 124]
    brc2_mac = [81, 240, 18, 153, 163, 45, 174, 85, 9, 246, 142, 125, 209, 133, 82, 76, 254, 103, 46, 182, 86, 59, 219, 61, 126, 30, 176, 232, 233, 100, 234, 14]

    add("engine-brc2-official-decrypt-vector", "crypto", "engine_call", {
        "$": "ReqDecrypt",
        "args": {
            "$": "WalletDecryptArgs",
            "protocolID": wp(2, "BRC2 Test"),
            "keyID": "42",
            "counterparty": {"$": "Some", "value": {"$": "Explicit", "sec": list(bytes.fromhex(brc2_cp_hex))}},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "ciphertext": brc2_ct,
        },
    }, "plaintext:BRC-2 Encryption Compliance Validated!", ctx={"identity_priv_hex": brc2_priv_hex}, check_response_valid=True)

    add("engine-brc2-official-verify-hmac-vector", "crypto", "engine_call", {
        "$": "ReqVerifyHmac",
        "args": {
            "$": "VerifyHmacArgs",
            "protocolID": wp(2, "BRC2 Test"),
            "keyID": "42",
            "counterparty": {"$": "Some", "value": {"$": "Explicit", "sec": list(bytes.fromhex(brc2_cp_hex))}},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "data": list(b"BRC-2 HMAC Compliance Validated!"),
            "hmac": brc2_mac,
        },
    }, "valid:true", ctx={"identity_priv_hex": brc2_priv_hex}, check_response_valid=True)

    bad_mac = list(brc2_mac)
    bad_mac[0] ^= 1
    add("engine-brc2-tampered-hmac-reject", "crypto", "engine_call", {
        "$": "ReqVerifyHmac",
        "args": {
            "$": "VerifyHmacArgs",
            "protocolID": wp(2, "BRC2 Test"),
            "keyID": "42",
            "counterparty": {"$": "Some", "value": {"$": "Explicit", "sec": list(bytes.fromhex(brc2_cp_hex))}},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "data": list(b"BRC-2 HMAC Compliance Validated!"),
            "hmac": bad_mac,
        },
    }, "error:ERR_INVALID_HMAC", ctx={"identity_priv_hex": brc2_priv_hex})

    # 6. Real BRC-2 two-party encrypt -> decrypt roundtrip + tamper rejection
    alice_priv = 17
    bob_priv = 29
    alice_priv_hex = be32(alice_priv).hex()
    bob_priv_hex = be32(bob_priv).hex()
    alice_pub_hex = sec(alice_priv).hex()
    bob_pub_hex = sec(bob_priv).hex()
    iv_hex = hashlib.sha256(b"engine-brc2-iv").hexdigest()

    add("engine-brc2-encrypt-decrypt-roundtrip", "crypto", "engine_brc2_roundtrip", {
        "alice_priv_hex": alice_priv_hex,
        "bob_priv_hex": bob_priv_hex,
        "alice_pub_hex": alice_pub_hex,
        "bob_pub_hex": bob_pub_hex,
        "iv_hex": iv_hex,
        "protocolID": wp(2, "secure chat"),
        "keyID": "session-1",
        "plaintext": "hello brc2 roundtrip!",
        "tamper": False,
    }, "plaintext:hello brc2 roundtrip!")

    add("engine-brc2-decrypt-tampered-reject", "crypto", "engine_brc2_roundtrip", {
        "alice_priv_hex": alice_priv_hex,
        "bob_priv_hex": bob_priv_hex,
        "alice_pub_hex": alice_pub_hex,
        "bob_pub_hex": bob_pub_hex,
        "iv_hex": iv_hex,
        "protocolID": wp(2, "secure chat"),
        "keyID": "session-1",
        "plaintext": "hello brc2 roundtrip!",
        "tamper": True,
    }, "error:ERR_DECRYPTION_FAILED")

    # 7. Official BRC-3 published test vector + real sign/verify roundtrip & forSelf semantics
    brc3_sig = [48, 68, 2, 32, 43, 34, 58, 156, 219, 32, 50, 70, 29, 240, 155, 137, 88, 60, 200, 95, 243, 198, 201, 21, 56, 82, 141, 112, 69, 196, 170, 73, 156, 6, 44, 48, 2, 32, 118, 125, 254, 201, 44, 87, 177, 170, 93, 11, 193, 134, 18, 70, 9, 31, 234, 27, 170, 177, 54, 96, 181, 140, 166, 196, 144, 14, 230, 118, 106, 105]
    add("engine-brc3-official-verify-vector", "crypto", "engine_call", {
        "$": "ReqVerifySignature",
        "args": {
            "$": "VerifySignatureArgs",
            "protocolID": wp(2, "BRC3 Test"),
            "keyID": "42",
            "counterparty": {"$": "Some", "value": {"$": "Explicit", "sec": list(bytes.fromhex(brc2_cp_hex))}},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "data": {"$": "Some", "value": list(b"BRC-3 Compliance Validated!")},
            "hashToDirectlyVerify": {"$": "None"},
            "signature": brc3_sig,
            "forSelf": {"$": "Some", "value": False},
        },
    }, "valid:true", ctx={"identity_priv_hex": be32(1).hex()}, check_response_valid=True)

    add("engine-brc3-sign-verify-counterparty-ok", "crypto", "engine_brc3_roundtrip", {
        "alice_priv_hex": alice_priv_hex,
        "bob_priv_hex": bob_priv_hex,
        "alice_pub_hex": alice_pub_hex,
        "bob_pub_hex": bob_pub_hex,
        "protocolID": wp(2, "document signing"),
        "keyID": "doc-7",
        "data_utf8": "authenticated brc3 payload",
        "direct_hash_hex": None,
        "mode": "bob",
    }, "valid:true")

    add("engine-brc3-verify-forself-true-ok", "crypto", "engine_brc3_roundtrip", {
        "alice_priv_hex": alice_priv_hex,
        "bob_priv_hex": bob_priv_hex,
        "alice_pub_hex": alice_pub_hex,
        "bob_pub_hex": bob_pub_hex,
        "protocolID": wp(2, "document signing"),
        "keyID": "doc-7",
        "data_utf8": "authenticated brc3 payload",
        "direct_hash_hex": None,
        "mode": "alice-forself-true",
    }, "valid:true")

    add("engine-brc3-verify-forself-false-reject", "crypto", "engine_brc3_roundtrip", {
        "alice_priv_hex": alice_priv_hex,
        "bob_priv_hex": bob_priv_hex,
        "alice_pub_hex": alice_pub_hex,
        "bob_pub_hex": bob_pub_hex,
        "protocolID": wp(2, "document signing"),
        "keyID": "doc-7",
        "data_utf8": "authenticated brc3 payload",
        "direct_hash_hex": None,
        "mode": "alice-forself-false",
    }, "error:ERR_INVALID_SIGNATURE")

    add("engine-brc3-verify-tampered-msg-reject", "crypto", "engine_brc3_roundtrip", {
        "alice_priv_hex": alice_priv_hex,
        "bob_priv_hex": bob_priv_hex,
        "alice_pub_hex": alice_pub_hex,
        "bob_pub_hex": bob_pub_hex,
        "protocolID": wp(2, "document signing"),
        "keyID": "doc-7",
        "data_utf8": "authenticated brc3 payload",
        "direct_hash_hex": None,
        "mode": "bob-tamper",
    }, "error:ERR_INVALID_SIGNATURE")

    add("engine-brc3-direct-hash-roundtrip", "crypto", "engine_brc3_roundtrip", {
        "alice_priv_hex": alice_priv_hex,
        "bob_priv_hex": bob_priv_hex,
        "alice_pub_hex": alice_pub_hex,
        "bob_pub_hex": bob_pub_hex,
        "protocolID": wp(2, "document signing"),
        "keyID": "doc-hash-9",
        "data_utf8": None,
        "direct_hash_hex": hashlib.sha256(b"direct-hash-input").hexdigest(),
        "mode": "bob",
    }, "valid:true")

    # 8. getPublicKey (identityKey, forSelf=false, forSelf=true)
    add("engine-getpublickey-identity", "crypto", "engine_call", {
        "$": "ReqGetPublicKey",
        "args": {
            "$": "GetPublicKeyArgs",
            "protocolID": {"$": "None"},
            "keyID": {"$": "None"},
            "counterparty": {"$": "None"},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "identityKey": {"$": "Some", "value": True},
            "forSelf": {"$": "None"},
        },
    }, f"pubkey:{brc2_pub_hex}", ctx={"identity_priv_hex": brc2_priv_hex}, check_response_valid=True)

    inv_gpk = b"2-secure chat-k1"
    want_cp_pub = brc42_child_pub(alice_priv, bob_priv, inv_gpk, False).hex()
    want_self_pub = brc42_child_pub(alice_priv, bob_priv, inv_gpk, True).hex()
    assert want_cp_pub != want_self_pub

    mk_gpk_req = lambda fs: {
        "$": "ReqGetPublicKey",
        "args": {
            "$": "GetPublicKeyArgs",
            "protocolID": {"$": "Some", "value": wp(2, "secure chat")},
            "keyID": {"$": "Some", "value": "k1"},
            "counterparty": {"$": "Some", "value": {"$": "Explicit", "sec": list(bytes.fromhex(bob_pub_hex))}},
            "privileged": {"$": "None"},
            "privilegedReason": {"$": "None"},
            "seekPermission": {"$": "None"},
            "identityKey": {"$": "None"},
            "forSelf": {"$": "Some", "value": fs},
        },
    }
    add("engine-getpublickey-forself-false", "crypto", "engine_call", mk_gpk_req(False), f"pubkey:{want_cp_pub}", ctx={"identity_priv_hex": alice_priv_hex}, check_response_valid=True)
    add("engine-getpublickey-forself-true", "crypto", "engine_call", mk_gpk_req(True), f"pubkey:{want_self_pub}", ctx={"identity_priv_hex": alice_priv_hex}, check_response_valid=True)

    # 9. Real Action Lifecycle & InternalizeAction through interface100 -> actions100
    k_spend = 7
    sibling = hashlib.sha256(b"interface100 engine right sibling").digest()
    fund_out0 = (5000, p2pkh_lock(sec(k_spend)))
    fund_tx = raw_tx([(bytes(32), 0xFFFFFFFF, bytes.fromhex("0101"), 0xFFFFFFFF)], [fund_out0])
    fund_txid = dsha(fund_tx)
    fund_root = dsha(fund_txid + sibling)
    good_hdr = mine_header(fund_root, True)
    good_anchor = dsha(good_hdr)
    fund_beef = beef_v2(fund_tx, [], sibling)

    tx1_in = [(fund_txid, 0, b"", 0xFFFFFFFF)]
    tx1_out = [(4500, p2pkh_lock(sec(bob_priv)))]
    draft_tx = raw_tx(tx1_in, tx1_out)
    unlock_ok = p2pkh_unlock(k_spend, tx1_in, tx1_out, 0, fund_out0)
    unlock_bad = unlock_ok[:10] + bytes([unlock_ok[10] ^ 1]) + unlock_ok[11:]
    signed_tx = raw_tx([(fund_txid, 0, unlock_ok, 0xFFFFFFFF)], tx1_out)
    signed_txid = dsha(signed_tx)

    ref1 = b"eng-ref-1"
    ref2 = b"eng-ref-2"
    chain_view = {"height": 1000, "anchor_hex": good_anchor.hex(), "headers_hex": [good_hdr.hex()]}
    d1 = {
        "reference_hex": ref1.hex(),
        "draft_tx_hex": draft_tx.hex(),
        "source_txs_hex": [{"txid_hex": fund_txid.hex(), "tx_hex": fund_tx.hex()}],
        "reserved": [{"txid_hex": fund_txid.hex(), "vout": 0}],
        "new_outputs": [{"index": 0, "basket": "default", "tags": ["ch"]}],
    }
    d2 = dict(d1, reference_hex=ref2.hex())

    add("engine-actions-conflict-rejected", "actions", "engine_action_lifecycle", {
        "chain_view": chain_view,
        "draft1": d1,
        "draft2": d2,
        "input_beef_bytes": list(fund_beef),
        "unlock_hex": unlock_ok.hex(),
        "mode": "conflict",
    }, "error:ERR_CREATE_ACTION")

    add("engine-actions-abort-resign-verified", "actions", "engine_action_lifecycle", {
        "chain_view": chain_view,
        "draft1": d1,
        "draft2": d2,
        # First proof and second record do not belong to this page.
        "listing_beef": list(bytes([2, 0, 190, 239, 2]) + bump_single(draft_tx, sibling, 1001)
                             + bump_single(fund_tx, sibling, 1000) + bytes([2, 1, 1])
                             + fund_tx + bytes([0]) + draft_tx),
        "input_beef_bytes": list(fund_beef),
        "unlock_hex": unlock_ok.hex(),
        "mode": "abort-and-sign",
    }, f"signed:{signed_txid[::-1].hex()}")

    add("engine-actions-sign-tampered-rejected", "actions", "engine_action_lifecycle", {
        "chain_view": chain_view,
        "draft1": d1,
        "draft2": d2,
        "input_beef_bytes": list(fund_beef),
        "unlock_hex": unlock_bad.hex(),
        "mode": "abort-and-sign",
    }, "error:ERR_SIGN_ACTION")

    # InternalizeAction real BRC-95 Atomic BEEF + BRC-29 WalletPayment
    pref_b64 = base64.b64encode(b"pref01").decode("ascii")
    suff_b64 = base64.b64encode(b"suff02").decode("ascii")
    brc29_inv = f"2-3241645161d8-{pref_b64} {suff_b64}".encode("utf-8")
    brc29_child = brc42_child_pub(alice_priv, bob_priv, brc29_inv, True)
    pay_outs = [(3200, p2pkh_lock(brc29_child))]
    pay_unlock = p2pkh_unlock(k_spend, tx1_in, pay_outs, 0, fund_out0)
    pay_tx = raw_tx([(fund_txid, 0, pay_unlock, 0xFFFFFFFF)], pay_outs)
    pay_atomic = atomic_beef(beef_v2(fund_tx, [pay_tx], sibling), pay_tx)

    mk_int_req = lambda suff: {
        "$": "ReqInternalizeAction",
        "args": {
            "$": "InternalizeActionArgs",
            "tx": list(pay_atomic),
            "outputs": [{
                "$": "InternalizeOutput",
                "outputIndex": 0,
                "protocol": {"$": "WalletPaymentTag"},
                "paymentRemittance": {
                    "$": "Some",
                    "value": {
                        "$": "WalletPayment",
                        "derivationPrefix": pref_b64,
                        "derivationSuffix": suff,
                        "senderIdentityKey": bob_pub_hex,
                    },
                },
                "insertionRemittance": {"$": "None"},
            }],
            "description": "real BRC-29 atomic beef payment",
            "labels": {"$": "None"},
            "seekPermission": {"$": "None"},
        },
    }
    add("engine-internalize-brc29-atomic-ok", "actions", "engine_call", mk_int_req(suff_b64), "accepted:true",
        ctx={"identity_priv_hex": alice_priv_hex, "chain_view": chain_view}, check_response_valid=True)
    add("engine-internalize-brc29-bad-suffix-reject", "actions", "engine_call", mk_int_req(base64.b64encode(b"wrong").decode("ascii")), "error:ERR_INTERNALIZE",
        ctx={"identity_priv_hex": alice_priv_hex, "chain_view": chain_view})
    add("engine-internalize-untrusted-anchor-reject", "actions", "engine_call", mk_int_req(suff_b64), "error:ERR_INTERNALIZE",
        ctx={"identity_priv_hex": alice_priv_hex, "chain_view": {"height": 1000, "anchor_hex": "", "headers_hex": [good_hdr.hex()]}})

    # 10. Real Queries through interface100 -> queries100 + permissions
    txa = "aa" * 32
    txb = "bb" * 32
    mixed_rows = [
        {"txid_hex": txa, "vout": 0, "basket": "savings", "tags": ["t1"], "satoshis": 1200, "spendable": True},
        {"txid_hex": txb, "vout": 1, "basket": "savings", "tags": ["t1"], "satoshis": 9000, "spendable": False},
    ]
    add("engine-queries-list-outputs-spendable-only", "outputs", "engine_call", list_out_req("savings"),
        f"outputs:1:[{txa}.0:1200:true]",
        ctx={"output_rows": mixed_rows, "perm": "authorized"}, check_response_valid=True)
    add("engine-queries-brc112-balance-spendable-only", "outputs", "engine_call", list_out_req("balance savings"),
        "outputs:1200:[]",
        ctx={"output_rows": mixed_rows, "perm": "authorized"}, check_response_valid=True)
    add("engine-queries-list-outputs-denied", "outputs", "engine_call", list_out_req("savings"),
        "error:ERR_PERMISSION_DENIED",
        ctx={"output_rows": mixed_rows, "perm": "denied"})

    act_rows = [
        {"txid_hex": txa, "labels": ["pay"], "satoshis": 4500, "status": "ActionCompleted", "outgoing": True, "description": "Payment to merchant", "version": 2, "lock_time": 37},
        {"txid_hex": txb, "labels": ["other"], "satoshis": 800, "status": "ActionUnproven", "outgoing": False, "description": "Received payment", "version": 1, "lock_time": 0},
    ]
    add("engine-queries-list-actions-filtered", "actions", "engine_call", {
        "$": "ReqListActions",
        "args": {
            "$": "ListActionsArgs",
            "labels": ["pay"],
            "labelQueryMode": {"$": "None"},
            "includeLabels": {"$": "None"},
            "includeInputs": {"$": "None"},
            "includeInputSourceLockingScripts": {"$": "None"},
            "includeInputUnlockingScripts": {"$": "None"},
            "includeOutputs": {"$": "None"},
            "includeOutputLockingScripts": {"$": "None"},
            "limit": {"$": "None"},
            "offset": {"$": "None"},
            "seekPermission": {"$": "None"},
        },
    }, f"actions:1:[{txa}:4500]", ctx={"action_rows": act_rows, "perm": "authorized"}, check_response_valid=True)

    # 11. Host-only method through execute_engine remains RespUnsupported
    add("engine-host-only-getheight-unsupported", "status", "engine_call", {"$": "ReqGetHeight"}, "unsupported", ctx={})

    # Pinned BRC-100 seekPermission and BRC-116 §§3–5. Policy records
    # are host inputs. Derivation and all decisions run in the Bend engine.
    origin = list(b"wallet.example")
    peer = {"$": "CpKey", "key": list(bytes.fromhex(bob_pub_hex))}
    def protocol(level, name):
        return {"$": "ProtocolId", "level": level, "name": list(name.encode())}
    def grant(scope, who=origin, revoked=False):
        return {"$": "WalletGrant", "revoked": revoked,
                "token": {"$": "Token", "originator": who, "expiry": 0, "scope": scope}}
    def token(level=2, cp=peer, name="secure chat"):
        return {"$": "ProtocolToken", "level": level, "name": list(name.encode()), "counterparty": cp}
    def policy(grants, pact=None, events=None):
        return {"$": "RequestPolicy", "originator": origin, "grants": grants,
                "events": events or [], "now": 10, "registry": [], "spent_ledger": [], "pact_set": pact or []}
    def lane(name, group, req, auth, want, ctx):
        add("engine-policy-" + name, group, "engine_policy", req, want, ctx=ctx, policy=auth)
    denied = "PermitDenied/error:ERR_PERMISSION_DENIED"
    prompt = "PermitPromptRequired/error:ERR_PERMISSION_REQUIRED"
    ctx = {"identity_priv_hex": alice_priv_hex}
    pub = mk_gpk_req(False)
    lane("missing-default", "crypto", pub, policy([]), prompt, ctx)
    pub = mk_gpk_req(False)
    pub["args"]["seekPermission"] = {"$": "Some", "value": False}
    lane("no-seek", "crypto", pub, policy([]), denied, ctx)
    lane("wrong-origin", "crypto", pub, policy([grant(token(), list(b"other.example"))]), denied, ctx)
    lane("wrong-peer", "crypto", pub, policy([grant(token(cp={"$": "CpSelf"}))]), denied, ctx)
    lane("level2", "crypto", pub, policy([grant(token())]), "PermitAuthorized/pubkey:" + want_cp_pub, ctx)
    op = {"$": "CryptoOp", "protocol_id": protocol(2, "secure chat"), "counterparty": peer}
    refusal = {"$": "ApprovalEvent", "originator": origin, "approved": False, "op": op, "nonce": [1], "method": {"$": "GetPublicKey"}}
    lane("explicit-refusal", "crypto", pub, policy([grant(token())], events=[refusal]), denied, ctx)
    add("engine-denied-before-crypto", "crypto", "engine_call", pub,
        "error:ERR_PERMISSION_DENIED", ctx=dict(ctx, perm="denied"))
    pact = [protocol(2, "secure chat"), protocol(2, "escrow")]
    lane("partial-pact", "crypto", pub, policy([grant(token())], pact), denied, ctx)
    escrow = token(name="escrow")
    lane("revoked-pact", "crypto", pub, policy([grant(token()), grant(escrow, revoked=True)], pact), denied, ctx)
    lane("complete-pact", "crypto", pub, policy([grant(token()), grant(escrow)], pact),
         "PermitAuthorized/pubkey:" + want_cp_pub, ctx)
    one = mk_gpk_req(False)
    one["args"]["protocolID"]["value"] = wp(1, "secure chat")
    want_one = brc42_child_pub(alice_priv, bob_priv, b"1-secure chat-k1", False).hex()
    lane("level1", "crypto", one, policy([grant(token(1, {"$": "CpSelf"}))], pact),
         "PermitAuthorized/pubkey:" + want_one, ctx)
    query = list_out_req("savings")
    query["args"]["seekPermission"] = {"$": "Some", "value": False}
    lane("basket-denied", "outputs", query, policy([]), denied, {"output_rows": mixed_rows})
    lane("basket-authorized", "outputs", query, policy([grant({"$": "BasketToken", "basket": list(b"savings")})]),
         f"PermitAuthorized/outputs:1:[{txa}.0:1200:true]", {"output_rows": mixed_rows})
    proof = next(f["input"] for f in base if f["id"] == "certificates-prove-valid")
    args = proof["args"]
    cert = {"$": "CertificateFieldsToken", "cert_type": list(base64.b64decode(args["certificate"]["certType"]["value"])),
            "verifier": list(bytes.fromhex(args["verifier"])), "granted_fields": [list(b"fieldOne")]}
    lane("cert-wrong-field", "certificates", proof, policy([grant(dict(cert, granted_fields=[]))]), prompt, {})
    lane("cert-scoped-host", "certificates", proof, policy([grant(cert)]), "PermitAuthorized/unsupported", {})
    internalize = mk_int_req(suff_b64)
    internalize["args"]["seekPermission"] = {"$": "Some", "value": False}
    add("engine-internalize-refused", "actions", "engine_call", internalize,
        "error:ERR_PERMISSION_DENIED", ctx={"perm": "prompt"})
    # Two independent 5000-satoshi funded drafts in one month. Verify
    # exact-limit success, one-satoshi overflow, and failure rollback.
    second_tx = raw_tx([(bytes(32), 0xFFFFFFFF, bytes.fromhex("0102"), 0xFFFFFFFF)], [fund_out0])
    second_id = dsha(second_tx)
    second_hdr = mine_header(dsha(second_id + sibling), True)
    second_in = [(second_id, 0, b"", 0xFFFFFFFF)]
    second = dict(d2, draft_tx_hex=raw_tx(second_in, tx1_out).hex(),
                  source_txs_hex=[{"txid_hex": second_id.hex(), "tx_hex": second_tx.hex()}],
                  reserved=[{"txid_hex": second_id.hex(), "vout": 0}])
    payment1 = dict(chain_view=chain_view, draft=d1, beef=list(fund_beef), unlock=unlock_ok.hex())
    payment2 = dict(chain_view=dict(height=1001, anchor_hex=dsha(second_hdr).hex(), headers_hex=[second_hdr.hex()]),
                    draft=second, beef=list(beef_v2(second_tx, [], sibling, height=1001)),
                    unlock=p2pkh_unlock(k_spend, second_in, tx1_out, 0, fund_out0).hex())
    for label, cap, payments, expected in [
        ("cap-exact", 10000, [payment1, payment2], "signed,signed/5000,5000"),
        ("cap-over", 9999, [payment1, payment2], "signed,ERR_PERMISSION_REQUIRED/5000"),
        ("failed-sign", 5000, [dict(payment1, unlock=unlock_bad.hex())], "ERR_SIGN_ACTION/"),
    ]:
        auth = policy([grant({"$": "SpendingToken", "authorized_satoshis": {"$": "U64", "lo": cap, "hi": 0}})])
        add("engine-policy-" + label, "actions", "engine_allowance", payments, expected, policy=auth)

    history = next(f for f in added if f["id"] == "engine-queries-list-actions-filtered")
    for access, expected in [("admin label apply pay", prompt), ("admin label list pay", "PermitAuthorized/" + history["expected"]["value"]),
                             ("action label pay", "PermitAuthorized/" + history["expected"]["value"])]:
        lane("history-" + access.replace(" ", "-"), "actions", history["input"],
             policy([grant(token(1, {"$": "CpSelf"}, access))]), expected, history["ctx"])
    for fid in ["engine-brc2-official-decrypt-vector", "engine-brc2-official-verify-hmac-vector", "engine-brc3-official-verify-vector"]:
        original = next(f for f in added if f["id"] == fid)
        add(fid + "-denied", "crypto", "engine_call", original["input"],
            "error:ERR_PERMISSION_DENIED", ctx=dict(original["ctx"], perm="denied"))
    # BRC-43 security levels. Level zero needs no protocol grant. A
    # mismatched or revoked token alone cannot authorize level one or two.
    zero = json.loads(json.dumps(pub))
    zero["args"]["protocolID"]["value"] = wp(0, "secure chat")
    want_zero = brc42_child_pub(alice_priv, bob_priv, b"0-secure chat-k1", False).hex()
    lane("level0", "crypto", zero, policy([]), "PermitAuthorized/pubkey:" + want_zero, ctx)
    lane("level0-unrelated", "crypto", zero, policy([grant(token(), list(b"other.example"), True)]),
         "PermitAuthorized/pubkey:" + want_zero, ctx)
    low = json.loads(json.dumps(one))
    low["args"]["seekPermission"] = {"$": "Some", "value": False}
    lane("level1-wrong-origin", "crypto", low, policy([grant(token(1), list(b"other.example"))]), denied, ctx)
    lane("level1-revoked", "crypto", low, policy([grant(token(1), revoked=True)]), denied, ctx)
    lane("level2-revoked", "crypto", pub, policy([grant(token(), revoked=True)]), denied, ctx)

    # Vary only the spelling on the request. Keep canonical grants and
    # independent public-key expectations unchanged.
    for suffix in ("level0", "level0-unrelated", "level1", "level1-wrong-origin", "level1-revoked", "level2", "level2-revoked", "wrong-origin", "wrong-peer", "partial-pact", "complete-pact", "revoked-pact", "explicit-refusal"):
        row = next(r for r in added if r["id"] == "engine-policy-" + suffix)
        variant = json.loads(json.dumps(row))
        variant["id"] += "-normalized"
        name = variant["input"]["args"]["protocolID"]["value"]["name"]
        name[:] = list(b"  " + bytes(name).upper() + b" ")
        added.append(variant)
    # BRC-43 trim profile must agree at authorization and derivation.
    # Hold a canonical stored level-2 grant and key ID fixed.
    unicode_name = json.loads(json.dumps(pub))
    unicode_name["args"]["protocolID"]["value"] = wp(2, "\u00a0SECURE CHAT\u3000")
    lane("unicode-boundary", "crypto", unicode_name, policy([grant(token())]),
         "PermitAuthorized/pubkey:" + want_cp_pub, ctx)
    lane("unicode-wrong-peer", "crypto", unicode_name, policy([grant(token(cp={"$": "CpSelf"}))]), denied, ctx)
    # BRC-100 lines 686-688 and 753-754. Exercise presence separately
    # from emptiness. Nonempty sendWith + noSend is local wallet policy.
    for kind in ("create", "sign"):
        template = next(row["input"] for row in base if row["id"] == f"actions-{kind}-valid")
        for held in (None, False, True):
            for batch in (None, [], ["ab" * 32]):
                for change in ((None, [], ["ab" * 32 + ".0"]) if kind == "create" else (None,)):
                    opts = {"$": "CreateActionOptions" if kind == "create" else "SignActionOptions",
                            "acceptDelayedBroadcast": None, "returnTXIDOnly": None,
                            "noSend": held, "sendWith": batch}
                    if kind == "create":
                        opts.update(signAndProcess=None, trustSelf=None, knownTxids=None,
                                    noSendChange=change, randomizeOutputs=None)
                    def optional(value):
                        return {"$": "None"} if value is None else {"$": "Some", "value": value}
                    req = json.loads(json.dumps(template))
                    req["args"]["options"] = optional({key: (value if key == "$" else optional(value))
                                                       for key, value in opts.items()})
                    invalid = (change is not None and held is not True) or (held is True and bool(batch))
                    def mode(items):
                        return "absent" if items is None else "one" if items else "empty"
                    fid = f"engine-{kind}-hold-{str(held).lower()}-batch-{mode(batch)}-change-{mode(change)}"
                    add(fid, "actions", "validate_request", req, "fail:Invalid" if invalid else "ok")
    # BRC-100 lines 669 and 700. A declared length excludes zero.
    for size in (0, 1, 4294967295):
        req = json.loads(json.dumps(next(row["input"] for row in base if row["id"] == "actions-create-valid")))
        item = req["args"]["inputs"]["value"][0]
        item["unlockingScript"] = {"$": "None"}
        item["unlockingScriptLength"] = {"$": "Some", "value": size}
        add(f"engine-create-unlock-length-{size}", "actions", "validate_request", req,
            "ok" if size else "fail:Invalid")
    # BRC-98/99/116 dispatched resource checks: createAction output baskets,
    # reserved default/admin baskets, and registered vs unregistered `p ` protocols.
    def policy_reg(grants, registry):
        p = policy(grants)
        p["registry"] = registry
        return p
    create_with_basket = lambda basket: {
        "$": "ReqCreateAction",
        "args": {
            "$": "CreateActionArgs",
            "description": "create action with basketed output",
            "inputBEEF": {"$": "Some", "value": list(fund_beef)},
            "inputs": {"$": "None"},
            "outputs": {"$": "Some", "value": [{
                "$": "CreateActionOutput",
                "lockingScript": p2pkh_lock(sec(bob_priv)).hex(),
                "satoshis": {"$": "U64", "lo": 4500, "hi": 0},
                "outputDescription": "basketed payment output",
                "basket": {"$": "Some", "value": basket},
                "customInstructions": {"$": "None"},
                "tags": {"$": "None"},
            }]},
            "lockTime": {"$": "None"},
            "version": {"$": "Some", "value": 2},
            "labels": {"$": "None"},
            "options": {"$": "None"},
        },
    }
    spend_grant = grant({"$": "SpendingToken", "authorized_satoshis": {"$": "U64", "lo": 10000, "hi": 0}})
    vault_grant = grant({"$": "BasketToken", "basket": list(b"vault")})
    create_ctx = {"chain_view": chain_view, "pending_draft": d1}
    lane("create-output-ungranted-basket", "actions", create_with_basket("vault"), policy([spend_grant]), prompt, create_ctx)
    lane("create-output-admin-basket-denied", "actions", create_with_basket("admin protocol-permission"),
         policy([spend_grant, grant({"$": "BasketToken", "basket": list(b"admin protocol-permission")})]),
         "PermitDenied/error:ERR_INVALID_ARGS", create_ctx)
    lane("create-output-default-basket-denied", "actions", create_with_basket("default"),
         policy([spend_grant, grant({"$": "BasketToken", "basket": list(b"default")})]),
         "PermitDenied/error:ERR_INVALID_ARGS", create_ctx)
    lane("create-output-granted-basket", "actions", create_with_basket("vault"),
         policy([spend_grant, vault_grant]), "PermitAuthorized/create-ok", create_ctx)
    lane("list-outputs-default-denied", "outputs", list_out_req("default"),
         policy([grant({"$": "BasketToken", "basket": list(b"default")})]),
         "PermitDenied/error:ERR_INVALID_ARGS", {"output_rows": mixed_rows})
    p_proto_req = json.loads(json.dumps(zero))
    p_proto_req["args"]["protocolID"]["value"] = wp(0, "p demo bar")
    lane("p-protocol-rejected-before-dispatch", "crypto", p_proto_req,
         policy_reg([], [{"$": "RegistryEntry", "namespace": {"$": "ProtocolScheme"},
                          "scheme_id": list(b"demo"), "category": {"$": "AssetScheme"}}]),
         "PermitDenied/error:ERR_INVALID_ARGS", ctx)
    lane("p-basket-rejected-before-dispatch", "outputs", list_out_req("p color asset"),
         policy_reg([grant({"$": "BasketToken", "basket": list(b"p color asset")})],
                    [{"$": "RegistryEntry", "namespace": {"$": "BasketScheme"},
                      "scheme_id": list(b"color"), "category": {"$": "AssetScheme"}}]),
         "PermitDenied/error:ERR_INVALID_ARGS", {"output_rows": mixed_rows})

    # BRC-44 normalized namespace gate matrix (bsv-av1e.27): levels 0-2, admin
    # aliases, exact payment aliases vs suffix controls, privileged grants,
    # symmetric ops, linkage, public derivation, and signature verification.
    brc44_ctx = {"identity_priv_hex": be32(alice_priv).hex(), "encrypt_iv_hex": "11" * 32}
    brc44_peer = {"$": "Some", "value": {"$": "Explicit", "sec": list(sec(bob_priv))}}
    brc44_priv_flags = {"privileged": {"$": "Some", "value": True},
                        "privilegedReason": {"$": "Some", "value": "audit brc44 privileged test"}}
    brc44_no_priv = {"privileged": {"$": "None"}, "privilegedReason": {"$": "None"}}
    brc44_msg = list(b"brc44-test-payload")
    brc44_ct = [0] * 48  # syntactically valid >= 48-byte BRC-2 ciphertext envelope
    brc44_mac = [0] * 32
    brc44_ver_hex = sec(bob_priv).hex()

    def brc44_grants(lvl, canon_name):
        if lvl == 0:
            return []
        cp = {"$": "CpSelf"} if lvl == 1 else peer
        return [grant(token(lvl, cp, canon_name))]

    def brc44_req(kind, lvl, raw_name, priv_opts):
        w = wp(lvl, raw_name)
        base_fields = {"protocolID": w, "keyID": "k1", "counterparty": brc44_peer,
                       "seekPermission": {"$": "Some", "value": False}, **priv_opts}
        if kind == "sign":
            return {"$": "ReqCreateSignature", "args": {"$": "CreateSignatureArgs", **base_fields,
                    "data": {"$": "Some", "value": brc44_msg}, "hashToDirectlySign": {"$": "None"}}}
        if kind == "encrypt":
            return {"$": "ReqEncrypt", "args": {"$": "WalletEncryptArgs", **base_fields, "plaintext": brc44_msg}}
        if kind == "decrypt":
            return {"$": "ReqDecrypt", "args": {"$": "WalletDecryptArgs", **base_fields, "ciphertext": brc44_ct}}
        if kind == "create_hmac":
            return {"$": "ReqCreateHmac", "args": {"$": "CreateHmacArgs", **base_fields, "data": brc44_msg}}
        if kind == "verify_hmac":
            return {"$": "ReqVerifyHmac", "args": {"$": "VerifyHmacArgs", **base_fields, "data": brc44_msg, "hmac": brc44_mac}}
        if kind == "specific_linkage":
            return {"$": "ReqRevealSpecificKeyLinkage", "args": {"$": "RevealSpecificKeyLinkageArgs",
                    "counterparty": {"$": "Explicit", "sec": list(sec(bob_priv))},
                    "verifier": brc44_ver_hex, "protocolID": w, "keyID": "k1", **priv_opts}}
        if kind == "get_pub":
            return {"$": "ReqGetPublicKey", "args": {"$": "GetPublicKeyArgs",
                    "protocolID": {"$": "Some", "value": w}, "keyID": {"$": "Some", "value": "k1"},
                    "counterparty": brc44_peer, "seekPermission": {"$": "Some", "value": False},
                    "identityKey": {"$": "None"}, "forSelf": {"$": "Some", "value": False}, **priv_opts}}
        raise ValueError(kind)

    # 1. Exact payment alias ("  3241645161D8 ") across levels 0, 1, 2 with grant + privileged=true
    for lvl in (0, 1, 2):
        pol_pay = policy(brc44_grants(lvl, "3241645161d8"))
        for kind in ("sign", "encrypt", "decrypt", "create_hmac", "verify_hmac", "specific_linkage"):
            lane(f"brc44-pay-alias-l{lvl}-{kind}", "crypto",
                 brc44_req(kind, lvl, "  3241645161D8 ", brc44_priv_flags),
                 pol_pay, "PermitAuthorized/error:ERR_NOT_PERMITTED", brc44_ctx)
        # Public derivation carve-out remains permitted at all levels 0, 1, 2
        want_pay_pub = brc42_child_pub(alice_priv, bob_priv, f"{lvl}-3241645161d8-k1".encode(), False).hex()
        lane(f"brc44-pay-alias-l{lvl}-get-pub", "crypto",
             brc44_req("get_pub", lvl, "  3241645161D8 ", brc44_no_priv),
             pol_pay, "PermitAuthorized/pubkey:" + want_pay_pub, brc44_ctx)

    # 2. Signature verification carve-out on mixed-case padded payment alias ("  3241645161D8 ")
    pay_inv = b"2-3241645161d8-k1"
    # Sign with Bob's BRC-42 child private key for Alice (who verifies with Bob as counterparty)
    bob_child_priv = (bob_priv + int.from_bytes(hmac.digest(enc_pt(pt_mul(bob_priv, pt_mul(alice_priv, G))), pay_inv, "sha256"), "big")) % N
    pay_sig = list(der_sig(bob_child_priv, hashlib.sha256(bytes(brc44_msg)).digest()))
    pay_verify_req = {"$": "ReqVerifySignature", "args": {"$": "VerifySignatureArgs",
        "protocolID": wp(2, "  3241645161D8 "), "keyID": "k1", "counterparty": brc44_peer,
        "seekPermission": {"$": "Some", "value": False}, **brc44_no_priv,
        "data": {"$": "Some", "value": brc44_msg}, "hashToDirectlyVerify": {"$": "None"},
        "signature": pay_sig, "forSelf": {"$": "Some", "value": False}}}
    lane("brc44-pay-alias-l2-verify-sig", "crypto", pay_verify_req,
         policy(brc44_grants(2, "3241645161d8")), "PermitAuthorized/valid:true", brc44_ctx)

    # 3. Admin alias ("  AdMiNtest ") rejected before dispatch across levels 0-2 (even public/verify/privileged)
    for lvl in (0, 1, 2):
        for kind in ("get_pub", "sign", "specific_linkage"):
            lane(f"brc44-admin-alias-l{lvl}-{kind}", "crypto",
                 brc44_req(kind, lvl, "  AdMiNtest ", brc44_priv_flags),
                 policy(brc44_grants(lvl, "admintest")), "PermitDenied/error:ERR_INVALID_ARGS", brc44_ctx)

    # 4. Root counterparty linkage rejected even when authorized and privileged=true
    root_link_req = {"$": "ReqRevealCounterpartyKeyLinkage", "args": {"$": "RevealCounterpartyKeyLinkageArgs",
        "counterparty": brc44_ver_hex, "verifier": brc44_ver_hex, **brc44_priv_flags}}
    lane("brc44-root-linkage-denied", "crypto", root_link_req,
         policy([]), "PermitAuthorized/error:ERR_NOT_PERMITTED", brc44_ctx)

    # 5. Suffix control ("3241645161d8 extra") is NOT blocked as payment namespace;
    #    signing succeeds, and specific linkage remains explicitly unsupported (not ERR_NOT_PERMITTED).
    suf_inv = b"2-3241645161d8 extra-k1"
    alice_suf_priv = (alice_priv + int.from_bytes(hmac.digest(enc_pt(pt_mul(alice_priv, pt_mul(bob_priv, G))), suf_inv, "sha256"), "big")) % N
    want_suf_sig = der_sig(alice_suf_priv, hashlib.sha256(bytes(brc44_msg)).digest()).hex()
    pol_suf = policy(brc44_grants(2, "3241645161d8 extra"))
    lane("brc44-suffix-l2-sign-ok", "crypto",
         brc44_req("sign", 2, "  3241645161D8 EXTRA ", brc44_no_priv),
         pol_suf, "PermitAuthorized/sig:" + want_suf_sig, brc44_ctx)
    lane("brc44-suffix-l2-specific-linkage-unsupported", "crypto",
         brc44_req("specific_linkage", 2, "  3241645161D8 EXTRA ", brc44_no_priv),
         pol_suf, "PermitAuthorized/unsupported", brc44_ctx)

    # BRC-100 discovery seekPermission default (BooleanDefaultFalse) + host dispatch
    # + privileged-key routing + unsupported/invalid response mapping (bsv-av1e.25).
    def host_lane(name, group, req, pol, host_spec, expected, context):
        added.append({
            "id": "engine-host-" + name, "group": group, "capability": "engine_host",
            "input": req, "expected": {"value": expected},
            "ctx": context, "policy": pol, "host": host_spec,
        })

    def disc_id_req(seek):
        return {"$": "ReqDiscoverByIdentityKey", "args": {"$": "DiscoverByIdentityKeyArgs",
            "identityKey": sec(bob_priv).hex(), "limit": {"$": "Some", "value": 10},
            "offset": {"$": "Some", "value": 0}, "seekPermission": seek}}

    def disc_attr_req(seek):
        return {"$": "ReqDiscoverByAttributes", "args": {"$": "DiscoverByAttributesArgs",
            "attributes": [{"$": "CertificateField", "name": "name", "value": "Alice"}],
            "limit": {"$": "Some", "value": 10}, "offset": {"$": "Some", "value": 0},
            "seekPermission": seek}}

    disc_id_ok_resp = {"$": "RespDiscoverByIdentityKey", "result": {"$": "DiscoverCertificatesResult",
        "totalCertificates": 0, "certificates": []}}
    disc_attr_ok_resp = {"$": "RespDiscoverByAttributes", "result": {"$": "DiscoverCertificatesResult",
        "totalCertificates": 0, "certificates": []}}
    disc_bad_resp = {"$": "RespGetHeight", "result": {"$": "GetHeightResult", "height": 100}}
    disc_invalid_resp = {"$": "RespGetHeight", "result": {"$": "GetHeightResult", "height": 0}}
    disc_unsup_resp = {"$": "RespUnsupported", "why": "discovery service disabled on this host"}

    for tag, mk_req, ok_resp in [
        ("discover-id", disc_id_req, disc_id_ok_resp),
        ("discover-attr", disc_attr_req, disc_attr_ok_resp),
    ]:
        # Omitted (None) and explicit False NEVER cause a prompt (even when host reply exists)
        host_lane(f"{tag}-omitted-no-prompt", "certificates", mk_req({"$": "None"}), policy([]),
                  {"host_reply": ok_resp}, "PermitDenied/error:ERR_PERMISSION_DENIED", {"perm": "prompt"})
        host_lane(f"{tag}-false-no-prompt", "certificates", mk_req({"$": "Some", "value": False}), policy([]),
                  {"host_reply": ok_resp}, "PermitDenied/error:ERR_PERMISSION_DENIED", {"perm": "prompt"})
        # Explicit True permits prompting WITHOUT granting access
        host_lane(f"{tag}-true-prompts-no-grant", "certificates", mk_req({"$": "Some", "value": True}), policy([]),
                  {"host_reply": ok_resp}, "PermitPromptRequired/error:ERR_PERMISSION_REQUIRED", {"perm": "prompt"})
        host_lane(f"{tag}-true-respects-denial", "certificates", mk_req({"$": "Some", "value": True}), policy([]),
                  {"host_reply": ok_resp}, "PermitDenied/error:ERR_PERMISSION_DENIED", {"perm": "denied"})
        # Preauthorized caller: no host -> Unsupported (host fallback is NOT a certificate service)
        host_lane(f"{tag}-preauth-no-host-unsupported", "certificates", mk_req({"$": "None"}), policy([]),
                  {}, "PermitAuthorized/unsupported", {"perm": "authorized"})
        # Preauthorized caller: valid host reply -> succeeds with zero state mutation/effects
        host_lane(f"{tag}-preauth-with-host-ok", "certificates", mk_req({"$": "None"}), policy([]),
                  {"host_reply": ok_resp}, "PermitAuthorized/discover:0", {"perm": "authorized"})
        # Host returning RespUnsupported -> mapped cleanly as unsupported
        host_lane(f"{tag}-host-unsupported-mapped", "certificates", mk_req({"$": "None"}), policy([]),
                  {"host_reply": disc_unsup_resp}, "PermitAuthorized/unsupported", {"perm": "authorized"})
        # Host returning wrong response variant -> fails closed with ERR_HOST_RESPONSE
        host_lane(f"{tag}-host-mismatched-reply-rejected", "certificates", mk_req({"$": "None"}), policy([]),
                  {"host_reply": disc_bad_resp}, "PermitAuthorized/error:ERR_HOST_RESPONSE", {"perm": "authorized"})

    # Host returning invalid response for matching method -> ERR_HOST_RESPONSE
    host_lane("getheight-host-invalid-resp-rejected", "status", {"$": "ReqGetHeight"}, policy([]),
              {"host_reply": disc_invalid_resp}, "PermitAuthorized/error:ERR_HOST_RESPONSE", {"perm": "authorized"})

    # Privileged-key routing: distinct secondary key vs missing privileged key vs origin denial
    sec_priv = 0x33
    assert sec_priv != alice_priv
    priv_chat_req = brc44_req("get_pub", 2, "secure chat", brc44_priv_flags)
    want_primary_chat = brc42_child_pub(alice_priv, bob_priv, b"2-secure chat-k1", False).hex()
    want_priv_chat = brc42_child_pub(sec_priv, bob_priv, b"2-secure chat-k1", False).hex()
    assert want_priv_chat != want_primary_chat
    pol_chat = policy(brc44_grants(2, "secure chat"))
    # Without privileged_priv, engine MUST NOT substitute primary identity_priv
    host_lane("privileged-no-key-unsupported", "crypto", priv_chat_req, pol_chat,
              {}, "PermitAuthorized/unsupported", brc44_ctx)
    # With secondary privileged_priv, engine routes to secondary key (distinct from primary)
    host_lane("privileged-secondary-key-getpub", "crypto", priv_chat_req, pol_chat,
              {"privileged_priv_hex": be32(sec_priv).hex()}, "PermitAuthorized/pubkey:" + want_priv_chat, brc44_ctx)
    # Secondary privileged signing routes to secondary key
    priv_sig_req = brc44_req("sign", 2, "secure chat", brc44_priv_flags)
    sec_child_priv = (sec_priv + int.from_bytes(hmac.digest(enc_pt(pt_mul(sec_priv, pt_mul(bob_priv, G))), b"2-secure chat-k1", "sha256"), "big")) % N
    want_priv_sig = der_sig(sec_child_priv, hashlib.sha256(bytes(brc44_msg)).digest()).hex()
    host_lane("privileged-secondary-key-sign", "crypto", priv_sig_req, pol_chat,
              {"privileged_priv_hex": be32(sec_priv).hex()}, "PermitAuthorized/sig:" + want_priv_sig, brc44_ctx)
    # Wrong-origin grant denies privileged request even when secondary key is available
    host_lane("privileged-wrong-origin-denied", "crypto", priv_chat_req,
              policy([grant(token(2, peer, "secure chat"), list(b"other.example"))]),
              {"privileged_priv_hex": be32(sec_priv).hex()}, "PermitDenied/error:ERR_PERMISSION_DENIED", brc44_ctx)

    # ------------------------------------------------------------------
    # BRC-100 basket, amount, error, and version boundary matrix (bsv-av1e.24)
    # ------------------------------------------------------------------
    # 1. Application basket rules: reserved names, prefixes, suffix, adjacent
    #    spaces, charset, and 4/5/300/301/400/401 unit boundaries.
    for tag, bname, want in [
        ("default-reject", "default", "fail:Invalid"),
        ("default-upper-reject", "DEFAULT", "fail:Invalid"),
        ("admin-exact-reject", "admin", "fail:Invalid"),
        ("admin-prefix-reject", "admin tools", "fail:Invalid"),
        ("p-prefix-reject", "p color asset", "fail:Invalid"),
        ("suffix-basket-reject", "valid basket", "fail:Invalid"),
        ("adjacent-spaces-reject", "my  savings", "fail:Invalid"),
        ("uppercase-reject", "MySavings", "fail:Invalid"),
        ("punct-reject", "my-savings", "fail:Invalid"),
        ("utf8-nonascii-reject", "café-日本語", "fail:Invalid"),
        ("len-4-reject", "abcd", "fail:Invalid"),
        ("len-5-ok", "abcde", "ok"),
        ("len-300-ok", "a" * 300, "ok"),
        ("len-301-reject", "a" * 301, "fail:Invalid"),
        ("len-400-reject", "a" * 400, "fail:Invalid"),
        ("len-401-reject", "a" * 401, "fail:Invalid"),
    ]:
        add(f"engine-brc100-basket-{tag}", "outputs", "validate_request", list_out_req(bname), want)

    # Explicit scope separation: prose 5..400, BRC-46 1..300 UTF-8, BRC-99 p-scheme,
    # and host-internal stored baskets (default / change / admin).
    for tag, fn, bname, want in [
        ("prose-4", "brc100_prose_basket_in", "abcd", "false"),
        ("prose-5", "brc100_prose_basket_in", "abcde", "true"),
        ("prose-300", "brc100_prose_basket_in", "a" * 300, "true"),
        ("prose-301", "brc100_prose_basket_in", "a" * 301, "true"),
        ("prose-400", "brc100_prose_basket_in", "a" * 400, "true"),
        ("prose-401", "brc100_prose_basket_in", "a" * 401, "false"),
        ("brc46-short-ok", "brc46_basket_in", "x", "true"),
        ("brc46-utf8-ok", "brc46_basket_in", "café-日本語", "true"),
        ("brc46-default-reject", "brc46_basket_in", "default", "false"),
        ("brc46-admin-reject", "brc46_basket_in", "admin tools", "false"),
        ("brc46-p-reject", "brc46_basket_in", "p color asset", "false"),
        ("brc46-300-ok", "brc46_basket_in", "a" * 300, "true"),
        ("brc46-301-reject", "brc46_basket_in", "a" * 301, "false"),
        ("brc99-scheme-ok", "brc99_scheme_basket_in", "p color asset", "true"),
        ("brc99-missing-rest", "brc99_scheme_basket_in", "p color", "false"),
        ("brc99-empty-scheme", "brc99_scheme_basket_in", "p  asset", "false"),
        ("brc99-plain-reject", "brc99_scheme_basket_in", "savings", "false"),
        ("host-default-ok", "host_basket_in", "default", "true"),
        ("host-change-ok", "host_basket_in", "change", "true"),
        ("host-admin-ok", "host_basket_in", "admin protocol-permission", "true"),
    ]:
        add(f"engine-brc100-scope-{tag}", "outputs", "basket_scope", {"fn": fn, "basket": bname}, want)

    # Host-internal basket names remain valid in WalletActionOutput responses
    host_action_resp = {
        "$": "RespListActions",
        "result": {
            "$": "ListActionsResult",
            "totalActions": 1,
            "actions": [{
                "$": "WalletAction",
                "txid": "ab" * 32,
                "satoshis": {"$": "U64", "lo": 1000, "hi": 0},
                "status": {"$": "ActionCompleted"},
                "isOutgoing": True,
                "description": "host internal basket action",
                "labels": {"$": "None"},
                "version": 1,
                "lockTime": 0,
                "inputs": {"$": "None"},
                "outputs": {"$": "Some", "value": [{
                    "$": "WalletActionOutput",
                    "satoshis": {"$": "U64", "lo": 500, "hi": 0},
                    "lockingScript": {"$": "None"},
                    "spendable": True,
                    "customInstructions": {"$": "None"},
                    "tags": [],
                    "outputIndex": 0,
                    "outputDescription": "internal wallet change",
                    "basket": "default",
                }]},
            }],
        },
    }
    add("engine-brc100-host-default-response-ok", "actions", "validate_response", host_action_resp, "ok")

    # 2. Satoshi boundaries: 0 vs 1 vs max (2.1e15) vs max+1 across BRC-100
    #    SatoshiValue and permissive tx_output_satoshis_in.
    u64_zero = {"$": "U64", "lo": 0, "hi": 0}
    u64_one = {"$": "U64", "lo": 1, "hi": 0}
    u64_max = {"$": "U64", "lo": 1510424576, "hi": 488944}
    u64_max_plus1 = {"$": "U64", "lo": 1510424577, "hi": 488944}
    for tag, fn, val, want in [
        ("sats-zero-reject", "satoshis_in", u64_zero, "false"),
        ("sats-one-ok", "satoshis_in", u64_one, "true"),
        ("sats-max-ok", "satoshis_in", u64_max, "true"),
        ("sats-max-plus1-reject", "satoshis_in", u64_max_plus1, "false"),
        ("txout-zero-ok", "tx_output_satoshis_in", u64_zero, "true"),
        ("txout-max-ok", "tx_output_satoshis_in", u64_max, "true"),
        ("txout-max-plus1-reject", "tx_output_satoshis_in", u64_max_plus1, "false"),
    ]:
        add(f"engine-brc100-{tag}", "outputs", "satoshi_scope", {"fn": fn, "value": val}, want)

    def create_with_sats(val, ver=1):
        return {
            "$": "ReqCreateAction",
            "args": {
                "$": "CreateActionArgs",
                "description": "create action amount boundary test",
                "inputBEEF": {"$": "None"},
                "inputs": {"$": "None"},
                "outputs": {"$": "Some", "value": [{
                    "$": "CreateActionOutput",
                    "lockingScript": p2pkh_lock(sec(bob_priv)).hex(),
                    "satoshis": val,
                    "outputDescription": "boundary satoshis output",
                    "basket": {"$": "None"},
                    "customInstructions": {"$": "None"},
                    "tags": {"$": "None"},
                }]},
                "lockTime": {"$": "None"},
                "version": {"$": "Some", "value": ver},
                "labels": {"$": "None"},
                "options": {"$": "None"},
            },
        }

    add("engine-brc100-create-satoshis-zero-reject", "actions", "validate_request", create_with_sats(u64_zero), "fail:Invalid")
    add("engine-brc100-create-satoshis-one-ok", "actions", "validate_request", create_with_sats(u64_one), "ok")
    add("engine-brc100-create-satoshis-max-ok", "actions", "validate_request", create_with_sats(u64_max), "ok")
    add("engine-brc100-create-satoshis-max-plus1-reject", "actions", "validate_request", create_with_sats(u64_max_plus1), "fail:Invalid")
    add("engine-brc100-create-version-zero-ok", "actions", "validate_request", create_with_sats(u64_one, 0), "ok")
    add("engine-brc100-create-version-u32max-ok", "actions", "validate_request", create_with_sats(u64_one, 4294967295), "ok")
    # Zero-sat output rejected with zero state/ledger mutation and zero events
    lane("create-satoshis-zero-no-state-change", "actions", create_with_sats(u64_zero),
         policy([spend_grant]), "PermitDenied/error:ERR_INVALID_ARGS", create_ctx)
    # 301-char basket rejected with zero state/ledger mutation and zero events
    lane("list-outputs-301-no-state-change", "outputs", list_out_req("a" * 301),
         policy([grant({"$": "BasketToken", "basket": list(b"a" * 301)})]),
         "PermitDenied/error:ERR_INVALID_ARGS", {"output_rows": mixed_rows})

    # 3. WalletError response boundaries (status, code 10..40, desc 20..200)
    def resp_err(status, code, desc):
        return {"$": "RespError", "error": {"$": "WalletError", "status": status, "code": code, "description": desc, "context": {"$": "None"}}}

    for tag, err_resp, want in [
        ("bad-status-reject", resp_err("failed", "ERR_VALID_CODE", "description with twenty chars"), "fail:Invalid"),
        ("code-9-reject", resp_err("error", "ERR_SHORT", "description with twenty chars"), "fail:Invalid"),
        ("code-10-ok", resp_err("error", "ERR_TEN_CH", "description with twenty chars"), "ok"),
        ("code-40-ok", resp_err("error", "E" * 40, "description with twenty chars"), "ok"),
        ("code-41-reject", resp_err("error", "E" * 41, "description with twenty chars"), "fail:Invalid"),
        ("desc-18-reject", resp_err("error", "ERR_PERMISSION_DENIED", "permission refused"), "fail:Invalid"),
        ("desc-19-reject", resp_err("error", "ERR_PERMISSION_DENIED", "d" * 19), "fail:Invalid"),
        ("desc-20-ok", resp_err("error", "ERR_PERMISSION_DENIED", "d" * 20), "ok"),
        ("desc-200-ok", resp_err("error", "ERR_PERMISSION_DENIED", "d" * 200), "ok"),
        ("desc-201-reject", resp_err("error", "ERR_PERMISSION_DENIED", "d" * 201), "fail:Invalid"),
    ]:
        add(f"engine-brc100-error-{tag}", "status", "validate_response", err_resp, want)

    # Host returning an invalid 18-byte RespError is rejected as ERR_HOST_RESPONSE (valid >= 20 bytes)
    host_lane("host-short-error-rejected", "status", {"$": "ReqGetHeight"}, policy([]),
              {"host_reply": resp_err("error", "ERR_PERMISSION_DENIED", "permission refused")},
              "PermitAuthorized/error:ERR_HOST_RESPONSE", {"perm": "authorized"})

    # 4. VersionString7To30Characters boundaries (6/7/30/31, empty vendor, multi-hyphen, space)
    for tag, ver, want in [
        ("len-6-reject", "a-1.2.", "fail:Invalid"),
        ("len-7-ok", "a-1.2.3", "ok"),
        ("empty-vendor-reject", "-10.2.3", "fail:Invalid"),
        ("double-dash-reject", "a--1.2.3", "fail:Invalid"),
        ("space-reject", "BendBSV-Native 0.1.0", "fail:Invalid"),
        ("bendbsv-ext-ok", "bendbsv-0.1.0", "ok"),
        ("bendbsv-native-ok", "bendbsv-native-0.1.0", "ok"),
        ("len-30-ok", ("a" * 24) + "-1.2.3", "ok"),
        ("len-31-reject", ("a" * 25) + "-1.2.3", "fail:Invalid"),
    ]:
        add(f"engine-brc100-version-{tag}", "status", "validate_response",
            {"$": "RespGetVersion", "result": {"$": "GetVersionResult", "version": ver}}, want)

    merged = base + added
    fx_path.write_text("\n".join(json.dumps(o, ensure_ascii=False, separators=(",", ":")) for o in merged) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(merged)} fixtures ({len(base)} baseline + {len(added)} engine) to {fx_path}")


if __name__ == "__main__":
    main()
