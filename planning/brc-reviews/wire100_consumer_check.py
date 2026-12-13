"""Offline C and JS consumer verification for BRC-100 Wallet Wire (bsv-av1e.23).

Verifies byte-exact hand-encoded requests and responses for all 28 BRC-100 call codes
plus negative, boundary, and ambiguous-encoding controls across BOTH the generated JS
wallet adapter (`wallet.mjs`) and the C99 library (`libbendbsv.a` + `bendbsv-wallet-worker`,
both one-shot and persistent session APIs).

Usage (Linux / WSL):
    python3 -B planning/brc-reviews/wire100_consumer_check.py /path/to/core-build [node]
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

MINUS1 = b"\xff" * 9


def varint(n: int) -> bytes:
    if n < 0:
        n = (1 << 64) + n
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def vbytes(b: bytes) -> bytes:
    return varint(len(b)) + b


def opt_vbytes(b) -> bytes:
    return MINUS1 if b is None else vbytes(b)


def vstr(s: str) -> bytes:
    return vbytes(s.encode("utf-8"))


def opt_vstr(s) -> bytes:
    return MINUS1 if s is None else vstr(s)


def opt_bool(b) -> bytes:
    if b is None:
        return b"\xff"
    return b"\x01" if b else b"\x00"


def opt_u32(v) -> bytes:
    return MINUS1 if v is None else varint(v)


def str_list(xs) -> bytes:
    return varint(len(xs)) + b"".join(vstr(x) for x in xs)


def opt_str_list(xs) -> bytes:
    return MINUS1 if xs is None else str_list(xs)


def fixed32_list(xs) -> bytes:
    return varint(len(xs)) + b"".join(xs)


def opt_fixed32_list(xs) -> bytes:
    return MINUS1 if xs is None else fixed32_list(xs)


def outpoint(txid: bytes, vout: int) -> bytes:
    assert len(txid) == 32
    return txid + varint(vout)


def opt_outpoint_list(xs) -> bytes:
    if xs is None:
        return MINUS1
    return varint(len(xs)) + b"".join(outpoint(t, v) for t, v in xs)


def kv_map(items, val_utf8=True) -> bytes:
    parts = [varint(len(items))]
    for k, v in items:
        parts.append(vstr(k))
        parts.append(vstr(v) if val_utf8 else vbytes(v))
    return b"".join(parts)


def priv_params(privileged, reason) -> bytes:
    if reason is None:
        rbytes = b"\xff"
    else:
        rb = reason.encode("utf-8")
        assert len(rb) <= 127
        rbytes = bytes([len(rb)]) + rb
    return opt_bool(privileged) + rbytes


def proto_id(level: int, name: str) -> bytes:
    return bytes([level]) + vstr(name)


def key_params(level: int, name: str, key_id: str, cp: bytes, privileged=None, reason=None) -> bytes:
    return proto_id(level, name) + vstr(key_id) + cp + priv_params(privileged, reason)


def req_frame(code: int, originator: str, body: bytes) -> bytes:
    ob = originator.encode("utf-8")
    return bytes([code, len(ob)]) + ob + body


def ok_resp(body: bytes) -> bytes:
    return b"\x00" + body


def err_resp(code: int, message: str, stack) -> bytes:
    return bytes([code]) + vstr(message) + opt_vstr(stack)


def wire_cert(cert_type, serial, subject, certifier, rev_op, fields, sig, prefixed_sig=False) -> bytes:
    return (
        cert_type
        + serial
        + subject
        + certifier
        + outpoint(*rev_op)
        + kv_map(fields, val_utf8=True)
        + (vbytes(sig) if prefixed_sig else sig)
    )


def build_vectors():
    txid1 = bytes(range(1, 33))
    txid2 = bytes(range(33, 65))
    pub1 = b"\x02" + bytes(range(10, 42))
    pub2 = b"\x03" + bytes(range(50, 82))
    pub3 = b"\x02" + bytes(range(90, 122))
    ct1 = bytes([0xAA] * 32)
    sn1 = bytes([0xBB] * 32)
    hmac32 = bytes([0xCC] * 32)
    hash32 = bytes([0xDD] * 32)
    hdr80 = bytes([0x11] * 80)
    sig_der = b"\x30\x06\x02\x01\x01\x02\x01\x02"
    kp_pub = key_params(2, "test proto", "kid-1", pub1, True, "audit")
    kp_self = key_params(0, "p", "k", b"\x0b", None, None)
    kp_any = key_params(1, "p", "k", b"\x0c", False, "")

    cert_fields = [("name", "Alice"), ("role", "tester")]
    cert_blob = wire_cert(ct1, sn1, pub1, pub2, (txid1, 0), cert_fields, sig_der, prefixed_sig=False)
    cert_prefixed = wire_cert(ct1, sn1, pub1, pub2, (txid1, 0), cert_fields, sig_der, prefixed_sig=True)

    # Positive request vectors covering ALL 28 call codes (+ variants)
    pos_reqs = [
        # 1. createAction (with inline + deferred inputs, outputs, options)
        (
            "req_01_createAction",
            1,
            "app.example",
            req_frame(
                1,
                "app.example",
                vstr("create payment")
                + opt_vbytes(b"\x01\x00\xbe\xef")
                + varint(2)
                + outpoint(txid1, 0) + vbytes(b"\x51") + vstr("in0") + opt_u32(0xFFFFFFFF)
                + outpoint(txid2, 1) + MINUS1 + varint(107) + vstr("in1") + opt_u32(None)
                + varint(1)
                + vbytes(b"\x76\xa9") + varint(1234) + vstr("out0") + opt_vstr("payments") + opt_vstr("") + opt_str_list(["t1"])
                + opt_u32(0)
                + opt_u32(1)
                + opt_str_list(["lbl1"])
                + b"\x01" + opt_bool(True) + opt_bool(False) + b"\x01" + opt_fixed32_list([txid1])
                + opt_bool(False) + opt_bool(None) + opt_outpoint_list([(txid2, 2)]) + opt_fixed32_list([]) + opt_bool(True),
            ),
        ),
        # 2. signAction (2 unique inputIndex spends + options)
        (
            "req_02_signAction",
            2,
            "café.example",
            req_frame(
                2,
                "café.example",
                varint(2)
                + varint(0) + vbytes(b"\x51\x52") + opt_u32(0)
                + varint(1) + vbytes(b"") + opt_u32(None)
                + vbytes(b"ref-123")
                + b"\x01" + opt_bool(True) + opt_bool(False) + opt_bool(False) + opt_fixed32_list(None),
            ),
        ),
        # 3. abortAction (pinned 0100.md:1804 VarInt Length + Byte Array)
        ("req_03_abortAction", 3, "localhost:3000", req_frame(3, "localhost:3000", vbytes(b"ref-abort"))),
        # 4. listActions
        (
            "req_04_listActions",
            4,
            "",
            req_frame(
                4,
                "",
                str_list(["pay", "tag"])
                + b"\x02"  # all
                + opt_bool(True) + opt_bool(True) + opt_bool(False) + opt_bool(None) + opt_bool(True) + opt_bool(False)
                + opt_u32(10) + opt_u32(0) + opt_bool(True),
            ),
        ),
        # 5. internalizeAction (protocol 1 payment + protocol 2 basket insertion)
        (
            "req_05_internalizeAction",
            5,
            "app.example",
            req_frame(
                5,
                "app.example",
                vbytes(b"\x01\x01\x01\x01")
                + varint(2)
                + varint(0) + b"\x01" + pub1 + vbytes(b"pref") + vbytes(b"suf")
                + varint(1) + b"\x02" + vstr("bkt") + opt_vstr(None) + opt_str_list([])
                + opt_str_list(["in"])
                + vstr("internalize")
                + opt_bool(False),
            ),
        ),
        # 6a. listOutputs legacy (offset 0)
        (
            "req_06a_listOutputs_legacy",
            6,
            "app.example",
            req_frame(
                6,
                "app.example",
                vstr("default")
                + opt_str_list(["t1"])
                + b"\x02"  # any (listOutputs: 1=all, 2=any)
                + b"\x01"  # locking scripts
                + opt_bool(True) + opt_bool(False) + opt_bool(None)
                + opt_u32(25)
                + varint(0)
                + opt_bool(True),
            ),
        ),
        # 6b. listOutputs ext-1 with signed negative offset (-2 = skip newest)
        (
            "req_06b_listOutputs_ext1_neg_offset",
            6,
            "app.example",
            req_frame(
                6,
                "app.example",
                vstr("default")
                + opt_str_list(None)
                + b"\xff"
                + b"\xff"
                + opt_bool(None) + opt_bool(None) + opt_bool(None)
                + opt_u32(None)
                + varint(-2)
                + opt_bool(None)
                + b"\x01",
            ),
        ),
        # 7. relinquishOutput
        ("req_07_relinquishOutput", 7, "app.example", req_frame(7, "app.example", vstr("bkt") + outpoint(txid1, 3))),
        # 8a. getPublicKey identityKey=true
        ("req_08a_getPublicKey_id", 8, "app.example", req_frame(8, "app.example", b"\x01" + priv_params(None, None) + opt_bool(True))),
        # 8b. getPublicKey derived
        ("req_08b_getPublicKey_derived", 8, "app.example", req_frame(8, "app.example", b"\x00" + kp_pub + opt_bool(True) + opt_bool(False))),
        # 9. revealCounterpartyKeyLinkage
        ("req_09_revealCounterparty", 9, "app.example", req_frame(9, "app.example", priv_params(True, "audit") + pub1 + pub2)),
        # 10. revealSpecificKeyLinkage
        ("req_10_revealSpecific", 10, "app.example", req_frame(10, "app.example", kp_self + pub2)),
        # 11. encrypt
        ("req_11_encrypt", 11, "app.example", req_frame(11, "app.example", kp_pub + vbytes(b"hello") + opt_bool(None))),
        # 12. decrypt
        ("req_12_decrypt", 12, "app.example", req_frame(12, "app.example", kp_self + vbytes(b"cipher") + opt_bool(True))),
        # 13. createHmac
        ("req_13_createHmac", 13, "app.example", req_frame(13, "app.example", kp_any + vbytes(b"msg") + opt_bool(False))),
        # 14. verifyHmac
        ("req_14_verifyHmac", 14, "app.example", req_frame(14, "app.example", kp_pub + hmac32 + vbytes(b"msg") + opt_bool(None))),
        # 15a. createSignature (data mode 1)
        ("req_15a_createSig_data", 15, "app.example", req_frame(15, "app.example", kp_any + b"\x01" + vbytes(b"payload") + opt_bool(True))),
        # 15b. createSignature (hash mode 2)
        ("req_15b_createSig_hash", 15, "app.example", req_frame(15, "app.example", kp_any + b"\x02" + hash32 + opt_bool(None))),
        # 16. verifySignature
        ("req_16_verifySig", 16, "app.example", req_frame(16, "app.example", kp_pub + opt_bool(False) + vbytes(sig_der) + b"\x02" + hash32 + opt_bool(True))),
        # 17a. acquireCertificate (direct, revealer=certifier 11)
        (
            "req_17a_acquireCert_direct",
            17,
            "app.example",
            req_frame(
                17,
                "app.example",
                ct1 + pub2 + kv_map(cert_fields, val_utf8=True) + priv_params(False, None)
                + b"\x01" + sn1 + outpoint(txid1, 0) + vbytes(sig_der) + b"\x0b" + kv_map([("name", b"\x01\x02")], val_utf8=False),
            ),
        ),
        # 17b. acquireCertificate (issuance)
        (
            "req_17b_acquireCert_issuance",
            17,
            "app.example",
            req_frame(
                17,
                "app.example",
                ct1 + pub2 + kv_map(cert_fields, val_utf8=True) + priv_params(None, None)
                + b"\x02" + vstr("https://certifier.example"),
            ),
        ),
        # 18. listCertificates
        (
            "req_18_listCertificates",
            18,
            "app.example",
            req_frame(18, "app.example", varint(1) + pub2 + fixed32_list([ct1]) + opt_u32(10) + opt_u32(0) + priv_params(None, None)),
        ),
        # 19. proveCertificate (prefixed sig inside cert!)
        (
            "req_19_proveCertificate",
            19,
            "app.example",
            req_frame(19, "app.example", cert_prefixed + str_list(["name"]) + pub3 + priv_params(True, "kyc")),
        ),
        # 20. relinquishCertificate
        ("req_20_relinquishCert", 20, "app.example", req_frame(20, "app.example", ct1 + sn1 + pub2)),
        # 21. discoverByIdentityKey
        ("req_21_discoverByKey", 21, "app.example", req_frame(21, "app.example", pub1 + opt_u32(5) + opt_u32(0) + opt_bool(False))),
        # 22. discoverByAttributes
        ("req_22_discoverByAttr", 22, "app.example", req_frame(22, "app.example", kv_map([("email", "a@b.c")], val_utf8=True) + opt_u32(None) + opt_u32(None) + opt_bool(None))),
        # 23. isAuthenticated
        ("req_23_isAuthenticated", 23, "app.example", req_frame(23, "app.example", b"")),
        # 24. waitForAuthentication
        ("req_24_waitForAuth", 24, "app.example", req_frame(24, "app.example", b"")),
        # 25. getHeight
        ("req_25_getHeight", 25, "app.example", req_frame(25, "app.example", b"")),
        # 26. getHeaderForHeight (VarInt boundary 65536 = 0xfe 00 00 01 00)
        ("req_26_getHeaderForHeight", 26, "app.example", req_frame(26, "app.example", varint(65536))),
        # 27. getNetwork (exact hand oracle from 0100.md!)
        ("req_27_getNetwork_oracle", 27, "app.example", bytes.fromhex("1b0b6170702e6578616d706c65")),
        # 28. getVersion
        ("req_28_getVersion", 28, "app.example", req_frame(28, "app.example", b"")),
    ]

    # Positive response vectors covering ALL 28 call codes (+ error & extension variants)
    pos_resps = [
        # 1. createAction
        (
            "resp_01_createAction",
            1,
            0,
            0,
            ok_resp(
                b"\x01" + txid1
                + b"\x01" + vbytes(b"\x01\x02")
                + opt_outpoint_list([(txid2, 0)])
                + varint(3) + txid1 + b"\x01" + txid2 + b"\x02" + txid1 + b"\x03"
                + b"\x01" + vbytes(b"\xaa") + vbytes(b"ref"),
            ),
        ),
        # 2. signAction
        (
            "resp_02_signAction",
            2,
            0,
            0,
            ok_resp(b"\x01" + txid1 + b"\x00" + MINUS1),
        ),
        # 3. abortAction (empty)
        ("resp_03_abortAction", 3, 0, 0, ok_resp(b"")),
        # 4. listActions (negative signed satoshis -42, status 1, nested input & output)
        (
            "resp_04_listActions",
            4,
            0,
            0,
            ok_resp(
                varint(5)
                + txid1
                + varint(-42)
                + b"\x01"  # completed
                + b"\x01"  # isOutgoing=true
                + vstr("sent 42")
                + opt_str_list(["pay"])
                + varint(1)
                + varint(0)
                + varint(1) + outpoint(txid2, 0) + varint(100) + opt_vbytes(b"\x51") + opt_vbytes(b"\x52") + vstr("in") + varint(0xFFFFFFFF)
                + varint(1) + varint(0) + varint(58) + opt_vbytes(None) + b"\x01" + vstr("chg") + opt_vstr("default") + opt_str_list([]) + opt_vstr(None),
            ),
        ),
        # 5. internalizeAction (empty)
        ("resp_05_internalizeAction", 5, 0, 0, ok_resp(b"")),
        # 6a. listOutputs legacy (no spendable byte)
        (
            "resp_06a_listOutputs_legacy",
            6,
            0,
            0,
            ok_resp(
                varint(2)
                + opt_vbytes(None)
                + outpoint(txid1, 0) + varint(1000) + opt_vbytes(b"\x51") + opt_vstr(None) + opt_str_list(["a"]) + opt_str_list(None),
            ),
        ),
        # 6b. listOutputs ext-1 (-1 ack + spendable=1 and spendable=0 rows)
        (
            "resp_06b_listOutputs_ext1",
            6,
            1,  # extSpendable=True
            0,
            ok_resp(
                MINUS1
                + varint(2)
                + opt_vbytes(b"")  # present-empty BEEF distinct from absent -1!
                + outpoint(txid1, 0) + varint(1000) + opt_vbytes(b"\x51") + b"\x01" + opt_vstr("ci") + opt_str_list([]) + opt_str_list(None)
                + outpoint(txid2, 1) + varint(500) + opt_vbytes(None) + b"\x00" + opt_vstr(None) + opt_str_list(None) + opt_str_list(["l1"]),
            ),
        ),
        # 6c. listOutputs BRC-112 balance (legacy + U64 > 2^32)
        ("resp_06c_listOutputs_balance", 6, 2, 0, ok_resp(varint(0x1_0000_0001) + MINUS1)),
        # 6d. listOutputs BRC-112 balance + ext-1 ack
        ("resp_06d_listOutputs_balance_ext1", 6, 3, 0, ok_resp(MINUS1 + varint(17) + MINUS1)),
        # 7. relinquishOutput (empty)
        ("resp_07_relinquishOutput", 7, 0, 0, ok_resp(b"")),
        # 8. getPublicKey
        ("resp_08_getPublicKey", 8, 0, 0, ok_resp(pub1)),
        # 9. revealCounterpartyKeyLinkage
        (
            "resp_09_revealCounterparty",
            9,
            0,
            0,
            ok_resp(pub1 + pub2 + pub3 + vstr("2026-12-14T00:00:00Z") + vbytes(b"\x01\x02") + vbytes(b"\x03\x04")),
        ),
        # 10. revealSpecificKeyLinkage
        (
            "resp_10_revealSpecific",
            10,
            0,
            0,
            ok_resp(pub1 + pub2 + pub3 + proto_id(2, "test proto") + vstr("kid") + vbytes(b"\x05") + vbytes(b"\x06") + b"\x01"),
        ),
        # 11. encrypt
        ("resp_11_encrypt", 11, 0, 0, ok_resp(b"\xde\xad\xbe\xef")),
        # 12. decrypt
        ("resp_12_decrypt", 12, 0, 0, ok_resp(b"plain")),
        # 13. createHmac
        ("resp_13_createHmac", 13, 0, 0, ok_resp(hmac32)),
        # 14. verifyHmac (empty)
        ("resp_14_verifyHmac", 14, 0, 0, ok_resp(b"")),
        # 15. createSignature
        ("resp_15_createSig", 15, 0, 0, ok_resp(sig_der)),
        # 16. verifySignature (empty)
        ("resp_16_verifySig", 16, 0, 0, ok_resp(b"")),
        # 17. acquireCertificate
        ("resp_17_acquireCert", 17, 0, 0, ok_resp(cert_blob)),
        # 18. listCertificates
        ("resp_18_listCertificates", 18, 0, 0, ok_resp(varint(3) + vbytes(cert_blob))),
        # 19. proveCertificate
        ("resp_19_proveCertificate", 19, 0, 0, ok_resp(kv_map([("name", b"\xaa\xbb")], val_utf8=False))),
        # 20. relinquishCertificate (empty)
        ("resp_20_relinquishCert", 20, 0, 0, ok_resp(b"")),
        # 21. discoverByIdentityKey
        (
            "resp_21_discoverByKey",
            21,
            0,
            0,
            ok_resp(
                varint(1)
                + vbytes(cert_blob)
                + vstr("Certifier") + vstr("https://icon") + vstr("Trusted") + b"\x0a"
                + kv_map([("name", b"\x01")], val_utf8=False)
                + kv_map([("name", "Alice")], val_utf8=True),
            ),
        ),
        # 22. discoverByAttributes
        (
            "resp_22_discoverByAttr",
            22,
            0,
            0,
            ok_resp(
                varint(2)
                + vbytes(cert_blob)
                + vstr("Certifier") + vstr("https://icon") + vstr("Trusted") + b"\x01"
                + kv_map([], val_utf8=False)
                + kv_map([], val_utf8=True),
            ),
        ),
        # 23. isAuthenticated (true & false)
        ("resp_23a_isAuth_true", 23, 0, 0, ok_resp(b"\x01")),
        ("resp_23b_isAuth_false", 23, 0, 0, ok_resp(b"\x00")),
        # 24. waitForAuthentication (empty)
        ("resp_24_waitForAuth", 24, 0, 0, ok_resp(b"")),
        # 25. getHeight (VarInt boundaries: 252, 253, 65535, 65536)
        ("resp_25a_getHeight_252", 25, 0, 0, ok_resp(varint(252))),
        ("resp_25b_getHeight_253", 25, 0, 0, ok_resp(varint(253))),
        ("resp_25c_getHeight_65535", 25, 0, 0, ok_resp(varint(65535))),
        ("resp_25d_getHeight_65536", 25, 0, 0, ok_resp(varint(65536))),
        # 26. getHeaderForHeight
        ("resp_26_getHeader", 26, 0, 0, ok_resp(hdr80)),
        # 27. getNetwork (exact hand oracles 00 00 and 00 01)
        ("resp_27a_getNetwork_main", 27, 0, 0, bytes.fromhex("0000")),
        ("resp_27b_getNetwork_test", 27, 0, 0, bytes.fromhex("0001")),
        # 28. getVersion (pinned UTF-8 String, 7..30 bytes)
        ("resp_28_getVersion", 28, 0, 0, ok_resp(vstr("bendbsv-0.1.0"))),
        # Error response frames: absent (-1), empty (0), non-empty stack
        ("resp_err_absent_stack", 27, 0, 5, err_resp(5, "denied", None)),
        ("resp_err_empty_stack", 27, 0, 7, err_resp(7, "empty-stack", "")),
        ("resp_err_nonempty_stack", 27, 0, 255, err_resp(255, "boom", "at line 1")),
    ]

    # Negative / ambiguous / boundary controls for requests
    neg_reqs = [
        ("neg_req_empty", b"", "truncated"),
        ("neg_req_code_0", req_frame(0, "app.example", b""), "unsupported"),
        ("neg_req_code_29", req_frame(29, "app.example", b""), "unsupported"),
        ("neg_req_code_255", req_frame(255, "", b""), "unsupported"),
        ("neg_req_orig_trunc_oracle", bytes.fromhex("1b0c6170702e6578616d706c65"), "truncated"),
        ("neg_req_orig_len_251", bytes([27, 251]) + b"a" * 251, "invalid-format"),
        ("neg_req_orig_bad_utf8", bytes([27, 2, 0xFF, 0xFE]), "invalid-format"),
        ("neg_req_orig_uppercase", req_frame(27, "App.example", b""), "invalid-format"),
        ("neg_req_orig_leading_dot", req_frame(27, ".app.example", b""), "invalid-format"),
        ("neg_req_orig_double_dot", req_frame(27, "app..example", b""), "invalid-format"),
        ("neg_req_orig_scheme", req_frame(27, "https://app.example", b""), "invalid-format"),
        ("neg_req_orig_space", req_frame(27, "app example", b""), "invalid-format"),
        ("neg_req_orig_bad_port", req_frame(27, "app.example:65536", b""), "invalid-format"),
        ("neg_req_orig_empty_port", req_frame(27, "app.example:", b""), "invalid-format"),
        ("neg_req_empty_body_trailing_23", req_frame(23, "", b"\x00"), "trailing"),
        ("neg_req_empty_body_trailing_27", req_frame(27, "app.example", b"\x00"), "trailing"),
        ("neg_req_nonminimal_varint_252", req_frame(26, "", b"\xfd\xfc\x00"), "non-minimal"),
        ("neg_req_nonminimal_varint_65535", req_frame(26, "", b"\xfe\xff\xff\x00\x00"), "non-minimal"),
        ("neg_req_oversize_len_before_alloc", req_frame(3, "", b"\xfe\x00\x00\x10\x00"), "resource-limit"),
        ("neg_req_create_deferred_zero_len", req_frame(
            1, "",
            vstr("d") + MINUS1
            + varint(1) + outpoint(txid1, 0) + MINUS1 + varint(0) + vstr("in0") + MINUS1
            + MINUS1 + MINUS1 + MINUS1 + MINUS1 + b"\x00",
        ), "invalid-format"),
        ("neg_req_sign_dup_input_index", req_frame(
            2, "",
            varint(2)
            + varint(0) + vbytes(b"\x51") + MINUS1
            + varint(0) + vbytes(b"\x52") + MINUS1
            + vbytes(b"ref") + b"\x00",
        ), "invalid-format"),
        ("neg_req_acquire_dup_field", req_frame(
            17, "",
            ct1 + pub2 + kv_map([("k", "1"), ("k", "2")], val_utf8=True)
            + priv_params(None, None) + b"\x02" + vstr("https://c"),
        ), "invalid-format"),
        ("neg_req_discover_dup_attr", req_frame(
            22, "",
            kv_map([("k", "1"), ("k", "2")], val_utf8=True) + MINUS1 + MINUS1 + b"\xff",
        ), "invalid-format"),
        ("neg_req_list_outputs_bad_ext_2", req_frame(
            6, "",
            vstr("default") + MINUS1 + b"\xff" + b"\xff" + b"\xff\xff\xff" + MINUS1 + varint(0) + b"\xff" + b"\x02",
        ), "invalid-format"),
        ("neg_req_list_outputs_ext1_trailing", req_frame(
            6, "",
            vstr("default") + MINUS1 + b"\xff" + b"\xff" + b"\xff\xff\xff" + MINUS1 + varint(0) + b"\xff" + b"\x01\x00",
        ), "trailing"),
        ("neg_req_priv_reason_128", req_frame(
            8, "",
            b"\x01\x01\x80" + b"a" * 128 + b"\xff",
        ), "invalid-format"),
    ]

    # Negative / ambiguous / boundary controls for responses
    neg_resps = [
        ("neg_resp_empty", 27, 0, b"", "truncated"),
        ("neg_resp_unknown_code_0", 0, 0, ok_resp(b""), "unsupported"),
        ("neg_resp_unknown_code_29", 29, 0, ok_resp(b""), "unsupported"),
        # Extra success byte on ALL 7 empty-response calls: 3, 5, 7, 14, 16, 20, 24
        ("neg_resp_extra_03_abort", 3, 0, ok_resp(b"\x00"), "trailing"),
        ("neg_resp_extra_05_internalize", 5, 0, ok_resp(b"\x00"), "trailing"),
        ("neg_resp_extra_07_relinqOut", 7, 0, ok_resp(b"\x00"), "trailing"),
        ("neg_resp_extra_14_verifyHmac", 14, 0, ok_resp(b"\x00"), "trailing"),
        ("neg_resp_extra_16_verifySig", 16, 0, ok_resp(b"\x00"), "trailing"),
        ("neg_resp_extra_20_relinqCert", 20, 0, ok_resp(b"\x00"), "trailing"),
        ("neg_resp_extra_24_waitAuth", 24, 0, ok_resp(b"\x00"), "trailing"),
        # Error response controls
        ("neg_resp_err_missing_stack", 27, 0, bytes([5]) + vstr("bad"), "truncated"),
        ("neg_resp_err_trailing", 27, 0, err_resp(5, "bad", None) + b"\x00", "trailing"),
        ("neg_resp_err_bad_msg_utf8", 27, 0, bytes([5, 1, 0xFF, 0]), "invalid-format"),
        ("neg_resp_err_bad_stack_utf8", 27, 0, bytes([5, 1, 65, 1, 0xFF]), "invalid-format"),
        # listOutputs ext-1 / balance / count controls
        ("neg_resp_lo_ext1_no_ack", 6, 1, ok_resp(varint(0) + MINUS1), "invalid-format"),
        ("neg_resp_lo_ext1_bad_spendable", 6, 1, ok_resp(
            MINUS1 + varint(1) + MINUS1
            + outpoint(txid1, 0) + varint(10) + MINUS1 + b"\x02" + MINUS1 + MINUS1 + MINUS1,
        ), "invalid-format"),
        ("neg_resp_lo_page_gt_total", 6, 0, ok_resp(
            varint(0) + MINUS1
            + outpoint(txid1, 0) + varint(10) + MINUS1 + MINUS1 + MINUS1 + MINUS1,
        ), "invalid-format"),
        ("neg_resp_lo_balance_with_beef", 6, 2, ok_resp(varint(100) + vbytes(b"")), "invalid-format"),
        ("neg_resp_lo_balance_trailing", 6, 2, ok_resp(varint(100) + MINUS1 + b"\x00"), "trailing"),
        # listActions / listCertificates page > total
        ("neg_resp_la_page_gt_total", 4, 0, ok_resp(
            varint(0) + txid1 + varint(10) + b"\x01\x00" + vstr("d") + MINUS1 + varint(1) + varint(0) + MINUS1 + MINUS1,
        ), "invalid-format"),
        ("neg_resp_lc_page_gt_total", 18, 0, ok_resp(varint(0) + vbytes(cert_blob)), "invalid-format"),
        # proveCertificate duplicate verifier keyring key
        ("neg_resp_prove_dup_key", 19, 0, ok_resp(kv_map([("f", b"\x01"), ("f", b"\x02")], val_utf8=False)), "invalid-format"),
        # Meta method boundaries
        ("neg_resp_isAuth_bad_byte", 23, 0, ok_resp(b"\x02"), "invalid-format"),
        ("neg_resp_hdr_79", 26, 0, ok_resp(bytes(79)), "truncated"),
        ("neg_resp_hdr_81", 26, 0, ok_resp(bytes(81)), "trailing"),
        ("neg_resp_net_bad_byte", 27, 0, ok_resp(b"\x02"), "invalid-format"),
        ("neg_resp_ver_too_short_6", 28, 0, ok_resp(vstr("123456")), "invalid-format"),
        ("neg_resp_ver_too_long_31", 28, 0, ok_resp(vstr("a" * 31)), "invalid-format"),
    ]

    return {
        "pos_reqs": [
            {"name": n, "code": c, "orig": o, "hex": b.hex()} for n, c, o, b in pos_reqs
        ],
        "pos_resps": [
            {"name": n, "code": c, "flags": fl, "err": ec, "hex": b.hex()} for n, c, fl, ec, b in pos_resps
        ],
        "neg_reqs": [
            {"name": n, "hex": b.hex(), "status": st} for n, b, st in neg_reqs
        ],
        "neg_resps": [
            {"name": n, "code": c, "flags": fl, "hex": b.hex(), "status": st} for n, c, fl, b, st in neg_resps
        ],
    }


JS_CHECK = r"""
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const wallet = await import(pathToFileURL(join(process.argv[process.argv.length - 1], 'wallet.mjs')));
const vecs = JSON.parse(readFileSync(0, 'utf8'));
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

const seenReqCodes = new Set();
for (const v of vecs.pos_reqs) {
  const bytes = fromHex(v.hex);
  const res = wallet.walletWire100Request(bytes);
  assert.equal(res.status, 'ok', `${v.name}: expected ok, got ${res.status}`);
  assert.equal(res.callCode, v.code, `${v.name}: callCode mismatch`);
  assert.equal(res.originator, v.orig, `${v.name}: originator mismatch`);
  assert.deepEqual(res.canonical, bytes, `${v.name}: canonical bytes mismatch`);
  seenReqCodes.add(v.code);
}
assert.equal(seenReqCodes.size, 28, 'expected all 28 call codes covered in requests');

const seenRespCodes = new Set();
for (const v of vecs.pos_resps) {
  const bytes = fromHex(v.hex);
  const res = wallet.walletWire100Response({
    callCode: v.code,
    frame: bytes,
    extSpendable: Boolean(v.flags & 1),
    isBalance: Boolean(v.flags & 2),
  });
  assert.equal(res.status, 'ok', `${v.name}: expected ok, got ${res.status}`);
  assert.equal(res.errorCode, v.err, `${v.name}: errorCode mismatch`);
  assert.deepEqual(res.canonical, bytes, `${v.name}: canonical bytes mismatch`);
  if (v.err === 0) seenRespCodes.add(v.code);
}
assert.equal(seenRespCodes.size, 28, 'expected all 28 call codes covered in responses');

for (const v of vecs.neg_reqs) {
  const res = wallet.walletWire100Request(fromHex(v.hex));
  assert.equal(res.status, v.status, `${v.name}: expected ${v.status}, got ${res.status}`);
}

for (const v of vecs.neg_resps) {
  const res = wallet.walletWire100Response({
    callCode: v.code,
    frame: fromHex(v.hex),
    extSpendable: Boolean(v.flags & 1),
    isBalance: Boolean(v.flags & 2),
  });
  assert.equal(res.status, v.status, `${v.name}: expected ${v.status}, got ${res.status}`);
}

console.log(`JS Wire100 consumer OK: ${vecs.pos_reqs.length} pos_req, ${vecs.pos_resps.length} pos_resp, ${vecs.neg_reqs.length} neg_req, ${vecs.neg_resps.length} neg_resp`);
"""

STATUS_MAP = {
    "ok": 0,
    "bad-argument": 1,
    "bad-byte": 2,
    "truncated": 3,
    "trailing": 4,
    "non-minimal": 5,
    "unsupported": 7,
    "resource-limit": 17,
    "invalid-format": 29,
}

C_CHECK = r"""
#include "bendbsv.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *s, uint8_t *out, size_t cap) {
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > cap) { fprintf(stderr, "bad hex len\n"); exit(2); }
    for (size_t i = 0; i < n / 2; ++i) {
        int hi = hex_val(s[2 * i]), lo = hex_val(s[2 * i + 1]);
        if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex char\n"); exit(2); }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: wire100_c <worker> <wallet_worker>\n"); return 2; }
    const char *worker = argv[1];
    const char *wallet_worker = argv[2];

    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(worker, wallet_worker, 60000, &sess);
    if (st != BENDBSV_OK || !sess) { fprintf(stderr, "session_open failed: %d\n", st); return 1; }

    static char line[65536];
    static uint8_t in_buf[16384], canon_buf[16384];
    char orig_buf[260];
    int total = 0, oneshot_checked = 0;

    while (fgets(line, sizeof line, stdin)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (!l) continue;

        /* Format: kind|name|code|flags|expected_status|expected_err|expected_orig_hex|frame_hex */
        char *parts[8];
        char *p = line;
        for (int i = 0; i < 8; ++i) {
            parts[i] = p;
            if (i < 7) {
                char *bar = strchr(p, '|');
                if (!bar) { fprintf(stderr, "bad input line\n"); return 2; }
                *bar = '\0';
                p = bar + 1;
            }
        }
        const char *kind = parts[0];
        const char *name = parts[1];
        uint8_t code = (uint8_t)atoi(parts[2]);
        uint8_t flags = (uint8_t)atoi(parts[3]);
        bendbsv_status exp_st = (bendbsv_status)atoi(parts[4]);
        uint8_t exp_err = (uint8_t)atoi(parts[5]);
        uint8_t exp_orig[260];
        size_t exp_orig_len = parse_hex(parts[6], exp_orig, 255);
        size_t frame_len = parse_hex(parts[7], in_buf, sizeof in_buf);

        if (strcmp(kind, "REQ") == 0) {
            uint8_t got_code = 0;
            size_t got_olen = 0, got_clen = 0;
            st = bendbsv_session_wallet_wire100_request(
                sess, in_buf, frame_len, &got_code, orig_buf, sizeof orig_buf, &got_olen,
                canon_buf, sizeof canon_buf, &got_clen);
            if (st != exp_st) {
                fprintf(stderr, "FAIL %s (session): status got %d want %d\n", name, st, exp_st);
                return 1;
            }
            if (exp_st == BENDBSV_OK) {
                if (got_code != code || got_olen != exp_orig_len ||
                    (exp_orig_len && memcmp(orig_buf, exp_orig, exp_orig_len) != 0) ||
                    orig_buf[got_olen] != '\0' || got_clen != frame_len ||
                    memcmp(canon_buf, in_buf, frame_len) != 0) {
                    fprintf(stderr, "FAIL %s: decoded/canonical mismatch\n", name);
                    return 1;
                }
                /* Also test one-shot and BUFFER_TOO_SMALL on the getNetwork hand oracle */
                if (strcmp(name, "req_27_getNetwork_oracle") == 0) {
                    uint8_t oc = 0;
                    size_t ol = 0, cl = 0;
                    bendbsv_status st1 = bendbsv_wallet_wire100_request(
                        wallet_worker, in_buf, frame_len, &oc, orig_buf, sizeof orig_buf, &ol,
                        canon_buf, sizeof canon_buf, &cl);
                    if (st1 != BENDBSV_OK || oc != 27 || strcmp(orig_buf, "app.example") != 0 ||
                        cl != frame_len || memcmp(canon_buf, in_buf, frame_len) != 0) {
                        fprintf(stderr, "FAIL oneshot req_27_getNetwork_oracle: st=%d\n", st1);
                        return 1;
                    }
                    char tiny_orig[4];
                    bendbsv_status st2 = bendbsv_session_wallet_wire100_request(
                        sess, in_buf, frame_len, &oc, tiny_orig, sizeof tiny_orig, &ol,
                        canon_buf, sizeof canon_buf, &cl);
                    if (st2 != BENDBSV_BUFFER_TOO_SMALL || ol != 11) {
                        fprintf(stderr, "FAIL orig BUFFER_TOO_SMALL: st=%d ol=%zu\n", st2, ol);
                        return 1;
                    }
                    uint8_t tiny_canon[4];
                    bendbsv_status st3 = bendbsv_session_wallet_wire100_request(
                        sess, in_buf, frame_len, &oc, orig_buf, sizeof orig_buf, &ol,
                        tiny_canon, sizeof tiny_canon, &cl);
                    if (st3 != BENDBSV_BUFFER_TOO_SMALL || cl != frame_len) {
                        fprintf(stderr, "FAIL canon BUFFER_TOO_SMALL: st=%d cl=%zu\n", st3, cl);
                        return 1;
                    }
                    oneshot_checked++;
                }
            }
        } else if (strcmp(kind, "RESP") == 0) {
            uint8_t got_err = 0;
            size_t got_clen = 0;
            st = bendbsv_session_wallet_wire100_response(
                sess, code, flags, in_buf, frame_len, &got_err,
                canon_buf, sizeof canon_buf, &got_clen);
            if (st != exp_st) {
                fprintf(stderr, "FAIL %s (session): status got %d want %d\n", name, st, exp_st);
                return 1;
            }
            if (exp_st == BENDBSV_OK) {
                if (got_err != exp_err || got_clen != frame_len ||
                    memcmp(canon_buf, in_buf, frame_len) != 0) {
                    fprintf(stderr, "FAIL %s: resp mismatch\n", name);
                    return 1;
                }
                if (strcmp(name, "resp_27a_getNetwork_main") == 0) {
                    uint8_t oe = 99;
                    size_t cl = 0;
                    bendbsv_status st1 = bendbsv_wallet_wire100_response(
                        wallet_worker, 27, 0, in_buf, frame_len, &oe, canon_buf, sizeof canon_buf, &cl);
                    if (st1 != BENDBSV_OK || oe != 0 || cl != 2 || memcmp(canon_buf, in_buf, 2) != 0) {
                        fprintf(stderr, "FAIL oneshot resp_27a: st=%d\n", st1);
                        return 1;
                    }
                    uint8_t tiny[1];
                    bendbsv_status st2 = bendbsv_session_wallet_wire100_response(
                        sess, 27, 0, in_buf, frame_len, &oe, tiny, sizeof tiny, &cl);
                    if (st2 != BENDBSV_BUFFER_TOO_SMALL || cl != 2) {
                        fprintf(stderr, "FAIL resp BUFFER_TOO_SMALL: st=%d cl=%zu\n", st2, cl);
                        return 1;
                    }
                    oneshot_checked++;
                }
            }
        } else {
            fprintf(stderr, "unknown kind %s\n", kind);
            return 2;
        }
        total++;
    }

    bendbsv_session_close(sess);
    if (oneshot_checked != 2) {
        fprintf(stderr, "oneshot checks did not execute (%d)\n", oneshot_checked);
        return 1;
    }
    printf("C Wire100 consumer OK: %d cases (session + oneshot + buffer guards)\n", total);
    return 0;
}
"""


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: wire100_consumer_check.py <core-build-dir> [node-bin]")
    build_dir = Path(sys.argv[1]).resolve()
    node = sys.argv[2] if len(sys.argv) > 2 else "node"
    esm_dir = build_dir / "js/esm"
    native_dir = build_dir / "c" if (build_dir / "c").is_dir() else build_dir / "native"

    vecs = build_vectors()

    # 1. JS check
    esm_arg = str(esm_dir)
    if node.lower().endswith(".exe"):
        esm_arg = subprocess.check_output(["wslpath", "-w", esm_arg], text=True).strip()
    proc_js = subprocess.run(
        [node, "--input-type=module", "-e", JS_CHECK, "--", esm_arg],
        input=json.dumps(vecs),
        text=True,
    )
    if proc_js.returncode != 0:
        raise SystemExit(f"JS Wire100 consumer check failed (exit {proc_js.returncode})")

    # 2. C check (compile with -std=c99 -Wall -Wextra -Werror and run session + oneshot)
    lines = []
    for v in vecs["pos_reqs"]:
        orig_hex = v["orig"].encode("utf-8").hex()
        lines.append(f"REQ|{v['name']}|{v['code']}|0|0|0|{orig_hex}|{v['hex']}")
    for v in vecs["pos_resps"]:
        lines.append(f"RESP|{v['name']}|{v['code']}|{v['flags']}|0|{v['err']}||{v['hex']}")
    for v in vecs["neg_reqs"]:
        lines.append(f"REQ|{v['name']}|0|0|{STATUS_MAP[v['status']]}|0||{v['hex']}")
    for v in vecs["neg_resps"]:
        lines.append(f"RESP|{v['name']}|{v['code']}|{v['flags']}|{STATUS_MAP[v['status']]}|0||{v['hex']}")
    stdin_payload = "\n".join(lines) + "\n"

    with tempfile.TemporaryDirectory(prefix="wire100-c-") as tmp:
        src = Path(tmp) / "wire100_c.c"
        exe = Path(tmp) / "wire100_c"
        src.write_text(C_CHECK, encoding="utf-8", newline="\n")
        subprocess.run(
            [
                "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                "-I", str(native_dir / "include"),
                str(src), str(native_dir / "lib/libbendbsv.a"), "-pthread", "-o", str(exe),
            ],
            check=True,
        )
        subprocess.run(
            [
                str(exe),
                str(native_dir / "libexec/bendbsv-worker"),
                str(native_dir / "libexec/bendbsv-wallet-worker"),
            ],
            input=stdin_payload,
            text=True,
            check=True,
        )


if __name__ == "__main__":
    main()
