#!/usr/bin/env python3
"""Independent D01-D06 fixture generator (Track D, bsv-av1e.30).

Expectations are computed here with the Python standard library only
(hashlib double-SHA256 + a from-scratch Base58 codec), never from Bend
output.  The two pinned BRC-16 example addresses are taken verbatim from
ReferenceRepos/BRCs/scripts/0016.md lines 47 and 49 (mainnet 0x00 /
testnet 0x6F); their hashes are recovered by decoding the pinned strings,
then every other vector is built from those hashes or from stated byte
patterns.  Re-running this script must reproduce fixtures.jsonl and
bridge_vectors.json byte-for-byte.
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
PINNED_MAINNET = "1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU"   # BRC-16 line 47
PINNED_TESTNET = "mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis"   # BRC-16 line 49
VERSION = {"mainnet": 0x00, "testnet": 0x6F}


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def b58encode(bs: bytes) -> str:
    zeros = 0
    while zeros < len(bs) and bs[zeros] == 0:
        zeros += 1
    value = int.from_bytes(bs, "big")
    out = ""
    while value:
        value, rem = divmod(value, 58)
        out = ALPHABET[rem] + out
    return "1" * zeros + out


def b58decode(s: str) -> bytes:
    zeros = len(s) - len(s.lstrip("1"))
    value = 0
    for ch in s:
        value = value * 58 + ALPHABET.index(ch)
    body = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    return b"\x00" * zeros + body


def address(version: int, h: bytes) -> str:
    body = bytes([version]) + h
    return b58encode(body + dsha(body)[:4])


def script_of(h: bytes) -> bytes:
    return bytes.fromhex("76a914") + h + bytes.fromhex("88ac")


def decode_pinned(addr: str, version: int) -> bytes:
    raw = b58decode(addr)
    assert len(raw) == 25, (addr, raw.hex())
    assert raw[0] == version
    assert raw[-4:] == dsha(raw[:-4])[:4]
    # Independent re-encode must reproduce the pinned string exactly.
    assert address(version, raw[1:21]) == addr
    return raw[1:21]


HASH_MAIN = decode_pinned(PINNED_MAINNET, 0x00)
HASH_TEST = decode_pinned(PINNED_TESTNET, 0x6F)
ZERO_HASH = bytes(20)
FF_HASH = b"\xff" * 20
LEAD2_HASH = b"\x00\x00" + bytes(range(1, 19))          # 00 00 01..12
TAIL1_HASH = bytes(19) + b"\x01"


def ok_addr(net, h):
    return {"status": "ok", "network": net, "hash_hex": h.hex(),
            "script_hex": script_of(h).hex()}


def rows():
    r = []

    def add(**kw):
        r.append(kw)

    # --- D01: encode pinned + independent examples -------------------------
    add(id="d01-pinned-mainnet-encode", card="D01", op="encode",
        network="mainnet", hash_hex=HASH_MAIN.hex(),
        expected={"status": "ok", "address": PINNED_MAINNET})
    add(id="d01-pinned-testnet-encode", card="D01", op="encode",
        network="testnet", hash_hex=HASH_TEST.hex(),
        expected={"status": "ok", "address": PINNED_TESTNET})
    add(id="d01-allzero-mainnet-encode", card="D01", op="encode",
        network="mainnet", hash_hex=ZERO_HASH.hex(),
        expected={"status": "ok", "address": address(0x00, ZERO_HASH)})
    add(id="d01-allzero-testnet-encode", card="D01", op="encode",
        network="testnet", hash_hex=ZERO_HASH.hex(),
        expected={"status": "ok", "address": address(0x6F, ZERO_HASH)})
    add(id="d01-ff-mainnet-encode", card="D01", op="encode",
        network="mainnet", hash_hex=FF_HASH.hex(),
        expected={"status": "ok", "address": address(0x00, FF_HASH)})
    add(id="d01-ff-testnet-encode", card="D01", op="encode",
        network="testnet", hash_hex=FF_HASH.hex(),
        expected={"status": "ok", "address": address(0x6F, FF_HASH)})
    add(id="d01-leading-zero-hash-mainnet", card="D01", op="encode",
        network="mainnet", hash_hex=LEAD2_HASH.hex(),
        expected={"status": "ok", "address": address(0x00, LEAD2_HASH)})
    add(id="d01-many-leading-zeros-mainnet", card="D01", op="encode",
        network="mainnet", hash_hex=TAIL1_HASH.hex(),
        expected={"status": "ok", "address": address(0x00, TAIL1_HASH)})
    add(id="d01-leading-zero-hash-testnet", card="D01", op="encode",
        network="testnet", hash_hex=LEAD2_HASH.hex(),
        expected={"status": "ok", "address": address(0x6F, LEAD2_HASH)})
    add(id="d01-hash-19-bytes", card="D01", op="encode",
        network="mainnet", hash_hex=HASH_MAIN[:19].hex(),
        expected={"error": "InvalidHash"})
    add(id="d01-hash-21-bytes", card="D01", op="encode",
        network="testnet", hash_hex=(HASH_TEST + b"\x00").hex(),
        expected={"error": "InvalidHash"})
    add(id="d01-hash-empty", card="D01", op="encode",
        network="mainnet", hash_hex="",
        expected={"error": "InvalidHash"})
    add(id="d01-hash-byte-256", card="D01", op="encode_raw",
        network="mainnet", hash_ints=[256] + list(HASH_MAIN[1:]),
        expected={"error": "InvalidHash"})

    # --- D02: decode boundaries --------------------------------------------
    add(id="d02-pinned-mainnet-decode", card="D02", op="decode",
        address=PINNED_MAINNET, network=None, expected=ok_addr("mainnet", HASH_MAIN))
    add(id="d02-pinned-testnet-decode", card="D02", op="decode",
        address=PINNED_TESTNET, network=None, expected=ok_addr("testnet", HASH_TEST))
    add(id="d02-allzero-mainnet-decode", card="D02", op="decode",
        address=address(0x00, ZERO_HASH), network=None,
        expected=ok_addr("mainnet", ZERO_HASH))
    add(id="d02-leading-zero-decode", card="D02", op="decode",
        address=address(0x00, LEAD2_HASH), network="mainnet",
        expected=ok_addr("mainnet", LEAD2_HASH))
    add(id="d02-many-leading-zeros-decode", card="D02", op="decode",
        address=address(0x00, TAIL1_HASH), network="mainnet",
        expected=ok_addr("mainnet", TAIL1_HASH))
    for ch in ("0", "O", "I", "l"):
        bad = PINNED_MAINNET[:5] + ch + PINNED_MAINNET[6:]
        add(id=f"d02-excluded-char-{ch}", card="D02", op="decode",
            address=bad, network=None, expected={"error": "InvalidCharacter"})
    raw = bytearray(b58decode(PINNED_MAINNET))
    raw[-1] ^= 1
    add(id="d02-checksum-mutation", card="D02", op="decode",
        address=b58encode(bytes(raw)), network=None,
        expected={"error": "BadChecksum"})
    raw2 = bytearray(b58decode(PINNED_TESTNET))
    raw2[10] ^= 0x40
    # Hash mutation breaks the checksum over the mutated payload.
    add(id="d02-payload-mutation", card="D02", op="decode",
        address=b58encode(bytes(raw2)), network=None,
        expected={"error": "BadChecksum"})
    add(id="d02-wrong-version-p2sh", card="D02", op="decode",
        address=address(0x05, HASH_MAIN), network=None,
        expected={"error": "WrongVersion"})
    add(id="d02-wrong-version-wif", card="D02", op="decode",
        address=address(0x80, HASH_MAIN), network=None,
        expected={"error": "WrongVersion"})
    short_body = bytes([0x00]) + HASH_MAIN[:19]
    add(id="d02-decoded-24-bytes", card="D02", op="decode",
        address=b58encode(short_body + dsha(short_body)[:4]), network=None,
        expected={"error": "InvalidLength"})
    # 26-byte payload whose encoding stays within the 35-char bound, so the
    # decoded-length check (not TooLong) is the rejecting rule.
    long_body = bytes([0x00]) + bytes(21)
    long_addr = b58encode(long_body + dsha(long_body)[:4])
    assert len(long_addr) <= 35, long_addr
    add(id="d02-decoded-26-bytes", card="D02", op="decode",
        address=long_addr, network=None,
        expected={"error": "InvalidLength"})
    add(id="d02-extra-leading-one", card="D02", op="decode",
        address="1" + PINNED_MAINNET, network=None,
        expected={"error": "InvalidLength"})
    add(id="d02-empty", card="D02", op="decode", address="", network=None,
        expected={"error": "InvalidLength"})
    add(id="d02-single-one", card="D02", op="decode", address="1", network=None,
        expected={"error": "InvalidLength"})
    add(id="d02-too-long-36", card="D02", op="decode",
        address="1" * 36, network=None, expected={"error": "TooLong"})
    add(id="d02-too-long-100", card="D02", op="decode",
        address=PINNED_MAINNET + "1" * 66, network=None,
        expected={"error": "TooLong"})

    # --- D03: canonical script creation / extraction -----------------------
    good = script_of(HASH_MAIN)

    def script_row(rid, script, error=None, net="mainnet"):
        if error:
            exp = {"error": error}
        else:
            exp = {"status": "ok", "address": address(VERSION[net], HASH_MAIN)}
        add(id=rid, card="D03", op="script_to_address", network=net,
            script_hex=script.hex(), expected=exp)

    script_row("d03-canonical-mainnet", good)
    script_row("d03-canonical-testnet-same-script", good, net="testnet")
    bad = bytearray(good); bad[0] = 0x77
    script_row("d03-wrong-first-opcode", bytes(bad), "InvalidScript")
    bad = bytearray(good); bad[1] = 0xA8
    script_row("d03-wrong-hash160-opcode", bytes(bad), "InvalidScript")
    bad = bytearray(good); bad[2] = 0x13
    script_row("d03-push-19-header", bytes(bad), "InvalidScript")
    script_row("d03-pushdata1-encoding",
               bytes.fromhex("76a94c14") + HASH_MAIN + bytes.fromhex("88ac"),
               "InvalidScript")
    bad = bytearray(good); bad[23] = 0x87
    script_row("d03-equal-not-equalverify", bytes(bad), "InvalidScript")
    bad = bytearray(good); bad[24] = 0xAB
    script_row("d03-wrong-checksig-opcode", bytes(bad), "InvalidScript")
    script_row("d03-truncated-missing-checksig", good[:24], "InvalidScript")
    script_row("d03-truncated-mid-hash", good[:10], "InvalidScript")
    script_row("d03-trailing-opcode", good + b"\xac", "InvalidScript")
    script_row("d03-empty-script", b"", "InvalidScript")
    add(id="d03-script-from-testnet-hash", card="D03", op="script_to_address",
        network="testnet", script_hex=script_of(HASH_TEST).hex(),
        expected={"status": "ok", "address": PINNED_TESTNET})

    # --- D04: address -> script -> address under explicit network ----------
    add(id="d04-roundtrip-mainnet", card="D04", op="roundtrip",
        address=PINNED_MAINNET, network="mainnet",
        expected={"status": "ok", "address": PINNED_MAINNET,
                  "script_hex": script_of(HASH_MAIN).hex()})
    add(id="d04-roundtrip-testnet", card="D04", op="roundtrip",
        address=PINNED_TESTNET, network="testnet",
        expected={"status": "ok", "address": PINNED_TESTNET,
                  "script_hex": script_of(HASH_TEST).hex()})
    add(id="d04-roundtrip-allzero-mainnet", card="D04", op="roundtrip",
        address=address(0x00, ZERO_HASH), network="mainnet",
        expected={"status": "ok", "address": address(0x00, ZERO_HASH),
                  "script_hex": script_of(ZERO_HASH).hex()})
    add(id="d04-mainnet-address-as-testnet", card="D04", op="decode",
        address=PINNED_MAINNET, network="testnet",
        expected={"error": "NetworkMismatch"})
    add(id="d04-testnet-address-as-mainnet", card="D04", op="decode",
        address=PINNED_TESTNET, network="mainnet",
        expected={"error": "NetworkMismatch"})
    add(id="d04-wrong-version-requested-mainnet", card="D04", op="decode",
        address=address(0x05, HASH_MAIN), network="mainnet",
        expected={"error": "WrongVersion"})
    add(id="d04-roundtrip-mismatch", card="D04", op="roundtrip",
        address=PINNED_MAINNET, network="testnet",
        expected={"error": "NetworkMismatch"})

    # --- D05/D06 bridge vectors (consumer C/JS identical bytes) ------------
    bridge = [
        {"id": "d05-encode-pinned-mainnet", "op": "encode", "network": "mainnet",
         "hash_hex": HASH_MAIN.hex(),
         "expected": {"status": "ok", "address": PINNED_MAINNET}},
        {"id": "d05-encode-pinned-testnet", "op": "encode", "network": "testnet",
         "hash_hex": HASH_TEST.hex(),
         "expected": {"status": "ok", "address": PINNED_TESTNET}},
        {"id": "d05-encode-allzero-mainnet", "op": "encode", "network": "mainnet",
         "hash_hex": ZERO_HASH.hex(),
         "expected": {"status": "ok", "address": address(0x00, ZERO_HASH)}},
        {"id": "d05-encode-hash-19", "op": "encode", "network": "mainnet",
         "hash_hex": HASH_MAIN[:19].hex(),
         "expected": {"status": "bad-argument"}},
        {"id": "d05-decode-pinned-mainnet", "op": "decode",
         "address": PINNED_MAINNET, "network": "mainnet",
         "expected": {"status": "ok", "network": "mainnet",
                      "hash_hex": HASH_MAIN.hex(),
                      "script_hex": script_of(HASH_MAIN).hex()}},
        {"id": "d05-decode-detect-testnet", "op": "decode",
         "address": PINNED_TESTNET, "network": None,
         "expected": {"status": "ok", "network": "testnet",
                      "hash_hex": HASH_TEST.hex(),
                      "script_hex": script_of(HASH_TEST).hex()}},
        {"id": "d05-decode-checksum", "op": "decode",
         "address": b58encode(bytes(raw)), "network": None,
         "expected": {"status": "address-bad-checksum"}},
        {"id": "d05-decode-wrong-version", "op": "decode",
         "address": address(0x05, HASH_MAIN), "network": None,
         "expected": {"status": "address-wrong-version"}},
        {"id": "d05-decode-network-mismatch", "op": "decode",
         "address": PINNED_MAINNET, "network": "testnet",
         "expected": {"status": "address-network-mismatch"}},
        {"id": "d05-decode-excluded-char", "op": "decode",
         "address": PINNED_MAINNET[:5] + "0" + PINNED_MAINNET[6:],
         "network": None, "expected": {"status": "invalid-format"}},
        {"id": "d05-decode-too-long", "op": "decode", "address": "1" * 36,
         "network": None, "expected": {"status": "too-long"}},
        {"id": "d05-decode-short-payload", "op": "decode",
         "address": b58encode(short_body + dsha(short_body)[:4]),
         "network": None, "expected": {"status": "invalid-format"}},
        {"id": "d05-script-to-address-mainnet", "op": "script_to_address",
         "network": "mainnet", "script_hex": script_of(HASH_MAIN).hex(),
         "expected": {"status": "ok", "address": PINNED_MAINNET}},
        {"id": "d05-script-to-address-testnet", "op": "script_to_address",
         "network": "testnet", "script_hex": script_of(HASH_MAIN).hex(),
         "expected": {"status": "ok", "address": address(0x6F, HASH_MAIN)}},
        {"id": "d05-script-near-miss", "op": "script_to_address",
         "network": "mainnet",
         "script_hex": (bytes.fromhex("76a94c14") + HASH_MAIN +
                        bytes.fromhex("88ac")).hex(),
         "expected": {"status": "script-invalid"}},
        {"id": "d05-script-truncated", "op": "script_to_address",
         "network": "mainnet", "script_hex": good[:24].hex(),
         "expected": {"status": "script-invalid"}},
    ]
    return r, bridge


def main():
    fixture_rows, bridge_rows = rows()
    ids = [x["id"] for x in fixture_rows]
    assert len(ids) == len(set(ids))
    (HERE / "fixtures.jsonl").write_text(
        "".join(json.dumps(x, sort_keys=True) + "\n" for x in fixture_rows),
        encoding="utf-8")
    (HERE / "bridge_vectors.json").write_text(
        json.dumps({"vectors": bridge_rows}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    print(f"wrote {len(fixture_rows)} fixtures, {len(bridge_rows)} bridge vectors")


if __name__ == "__main__":
    main()
