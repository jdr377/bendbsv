#!/usr/bin/env python3
"""Independent BRC-12 transaction-frame oracle and frozen-vector generator.

Wave 6 Track C (bsv-av1e.29). Expectations are computed here with Python
hashlib (double-SHA256) and a small independent raw-transaction parser --
never from Bend output. Run with --write to regenerate vectors.json and
fixtures.jsonl deterministically; check.py recomputes build() and compares
it against the frozen files, so tampering with an expectation is detected.

Pinned BRC-12 frame (44-byte header, all multi-byte header integers BE):
  offset 0  size 4   Network Magic   0xE3E1F3E8 (receiver MUST reject others)
  offset 4  size 2   Protocol Version 0x02BF on emission; informational,
                     receiver does NOT validate it
  offset 6  size 1   Frame Version   0x01; receiver MUST reject unknown
  offset 7  size 1   Reserved        MUST be 0x00
  offset 8  size 32  Transaction ID  internal byte order (== dSHA256(payload),
                     i.e. the reverse of the display TXID)
  offset 40 size 4   Payload Length  uint32 BE, payload bytes that follow
  offset 44 size *   Payload         raw serialized transaction

Local policy (not in the BRC text, labelled as such): a declared payload
length above MAX_FRAME_PAYLOAD (16 MiB, the multicast module's payload-read
work limit) is a ResourceLimit outcome, rejected by U32 comparison before
any claimed-size allocation. Exact-input vs stream semantics are distinct
operations: exact requires declared == remaining; stream consumes exactly
44+declared bytes and returns the leftover.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN_SHA256 = "51d6ee22bd9781a3599b4100fe2b667e38cbfaad96f836efac82b7decdabe079"
PIN_PATH = "ReferenceRepos/BRCs/transactions/0012.md"
BASE = "6b079ca77ad23d04415e5ced692ed78838dfd54a"
MAX_FRAME_PAYLOAD = 16777216
MAGIC = bytes.fromhex("e3e1f3e8")


def dsha(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def le(value: int, size: int = 4) -> bytes:
    return value.to_bytes(size, "little")


def be32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def compact(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + le(n, 2)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + le(n, 4)
    return b"\xff" + le(n, 8)


def short(data: bytes) -> bytes:
    return compact(len(data)) + data


def build_tx(version, inputs, outputs, locktime):
    """inputs: (prev_txid32, vout, script, sequence); outputs: (sats, script)."""
    out = le(version) + compact(len(inputs))
    for prev, vout, script, seq in inputs:
        out += prev + le(vout) + short(script) + le(seq)
    out += compact(len(outputs))
    for sats, script in outputs:
        out += le(sats, 8) + short(script)
    return out + le(locktime)


# --- independent raw payload parser (syntax only, mirrors TxBytes classes) ---
class PayloadErr(Exception):
    def __init__(self, kind):
        self.kind = kind


def _read_varint(data, pos):
    if pos >= len(data):
        raise PayloadErr("truncated")
    first = data[pos]
    pos += 1
    if first < 253:
        return first, pos
    if first == 253:
        width, minimum = 2, 253
    elif first == 254:
        width, minimum = 4, 65536
    else:
        width, minimum = 8, 1 << 32
    if pos + width > len(data):
        raise PayloadErr("truncated")
    value = int.from_bytes(data[pos:pos + width], "little")
    pos += width
    if value < minimum:
        raise PayloadErr("non-minimal")
    return value, pos


def _need(data, pos, count):
    if pos + count > len(data):
        raise PayloadErr("truncated")
    return data[pos:pos + count], pos + count


def parse_payload(data):
    """Return (first_amount_int_or_None, n_outputs). Raises PayloadErr."""
    _, pos = _need(data, 0, 4)
    n_in, pos = _read_varint(data, pos)
    if n_in > len(data) - pos:  # count narrowing: each input needs >=41 bytes
        raise PayloadErr("too-long")
    for _ in range(n_in):
        _, pos = _need(data, pos, 36)
        slen, pos = _read_varint(data, pos)
        _, pos = _need(data, pos, slen)
        _, pos = _need(data, pos, 4)
    n_out, pos = _read_varint(data, pos)
    if n_out > len(data) - pos:
        raise PayloadErr("too-long")
    first = None
    for i in range(n_out):
        amt, pos = _need(data, pos, 8)
        if i == 0:
            first = int.from_bytes(amt, "little")
        slen, pos = _read_varint(data, pos)
        _, pos = _need(data, pos, slen)
    _, pos = _need(data, pos, 4)
    if pos != len(data):
        raise PayloadErr("trailing")
    return first, n_out


# --- independent frame oracle (spec text above + documented precedence) ---
# Precedence: byte domain (host side) -> sequential header fields
# (magic read+check, proto read (unchecked), frame-ver read+check,
# reserved read+check, txid read, length read+resource-cap) ->
# payload slice bounded by declared length ->
# exact mode: leftover must be empty (before txid) ->
# txid == dSHA256(payload slice) ->
# payload syntax (independent parser above).
ERR_TAG = {
    "bad-byte": "rejected:bad-byte",
    "bad-magic": "rejected:magic",
    "bad-frame-version": "rejected:frame-version",
    "bad-reserved": "rejected:reserved",
    "truncated-header": "rejected:truncated-header",
    "truncated-payload": "rejected:truncated-payload",
    "trailing": "rejected:trailing",
    "resource-limit": "rejected:resource-limit",
    "txid-mismatch": "rejected:txid-mismatch",
}
ERR_CODE = {
    "bad-byte": 2, "truncated-header": 3, "trailing": 4, "bad-magic": 5,
    "bad-frame-version": 6, "bad-reserved": 7, "truncated-payload": 8,
    "resource-limit": 9, "txid-mismatch": 10, "bad-payload": 11,
    "bad-argument": 1,
}


def frame_bytes(payload, proto=703, version=1, reserved=0, txid=None, declared=None):
    if txid is None:
        txid = dsha(payload)
    if declared is None:
        declared = len(payload)
    return (MAGIC + proto.to_bytes(2, "big") + bytes([version, reserved])
            + txid + be32(declared) + payload)


def multicast92(payload):
    """BRC-124 92-byte header: magic|proto|ver02|reserved00|txid32|
    hashkey8|seqnum8|subtree32|payloadlen4|payload. A different format."""
    return (MAGIC + b"\x02\xbf" + b"\x02\x00" + dsha(payload) + (0).to_bytes(8, "big")
            + (0).to_bytes(8, "big") + bytes(32) + be32(len(payload)) + payload)


def oracle_header(data):
    """Return (err_kind_or_None, header_dict)."""
    pos = 0

    def take(count):
        nonlocal pos
        if pos + count > len(data):
            return None
        chunk = data[pos:pos + count]
        pos += count
        return chunk

    magic = take(4)
    if magic is None:
        return "truncated-header", None
    if magic != MAGIC:
        return "bad-magic", None
    proto_b = take(2)
    if proto_b is None:
        return "truncated-header", None
    proto = int.from_bytes(proto_b, "big")
    ver = take(1)
    if ver is None:
        return "truncated-header", None
    if ver[0] != 1:
        return "bad-frame-version", None
    res = take(1)
    if res is None:
        return "truncated-header", None
    if res[0] != 0:
        return "bad-reserved", None
    txid = take(32)
    if txid is None:
        return "truncated-header", None
    len_b = take(4)
    if len_b is None:
        return "truncated-header", None
    declared = int.from_bytes(len_b, "big")
    if declared > MAX_FRAME_PAYLOAD:
        return "resource-limit", None
    return None, {"proto": proto, "txid": txid, "declared": declared, "rest": data[pos:]}


def oracle_decode(data, stream):
    """Return (decision_string, driver_envelope_hex_or_None)."""
    err, hdr = oracle_header(data)
    if err:
        return ERR_TAG[err], bytes([ERR_CODE[err]]).hex()
    declared, rest = hdr["declared"], hdr["rest"]
    if declared > len(rest):
        return ERR_TAG["truncated-payload"], bytes([ERR_CODE["truncated-payload"]]).hex()
    payload, leftover = rest[:declared], rest[declared:]
    if not stream and leftover:
        return ERR_TAG["trailing"], bytes([ERR_CODE["trailing"]]).hex()
    if dsha(payload) != hdr["txid"]:
        return ERR_TAG["txid-mismatch"], bytes([ERR_CODE["txid-mismatch"]]).hex()
    try:
        parse_payload(payload)
    except PayloadErr as exc:
        return f"rejected:payload-{exc.kind}", bytes([ERR_CODE["bad-payload"]]).hex()
    decision = "ok:" + hdr["txid"].hex() + ":" + payload.hex()
    if stream:
        decision += ":" + leftover.hex()
    envelope = (bytes([0]) + hdr["txid"] + be32(declared) + be32(len(leftover))
                + leftover + payload)
    return decision, envelope.hex()


def oracle_header_decision(data):
    err, hdr = oracle_header(data)
    if err:
        return ERR_TAG[err]
    return (f"ok:{hdr['proto']:04x}:{hdr['txid'].hex()}:"
            f"{hdr['declared']:08x}:{hdr['rest'].hex()}")


def oracle_encode(payload):
    try:
        parse_payload(payload)
    except PayloadErr as exc:
        return f"rejected:payload-{exc.kind}", bytes([ERR_CODE["bad-payload"]]).hex()
    framed = frame_bytes(payload)
    return "ok:" + framed.hex(), (bytes([0]) + framed).hex()


def oracle_legacy(data):
    try:
        first, n_out = parse_payload(data)
    except PayloadErr as exc:
        return f"rejected:{exc.kind}"
    if n_out == 0:
        return "rejected:no-output"
    return "ok:" + dsha(data).hex() + ":" + le(first, 8).hex()


def build():
    tx1 = build_tx(2, [(bytes(range(32)), 0x04030201, b"", 0xFEDCBA98)],
                   [(2100000000000000, b"\x51"), (1, b"")], 12)
    tx2 = build_tx(1, [(b"\xaa" * 32, 0, b"\x51\x52", 0xFFFFFFFF)],
                   [(5000, bytes.fromhex("76a914" + "11" * 20 + "88ac")),
                    (12345, bytes.fromhex("6a04deadbeef"))], 0)
    tx0 = build_tx(1, [(b"\xbb" * 32, 3, b"", 0xFFFFFFFE)], [], 0)
    nonminimal = le(2) + b"\xfd\x01\x00" + tx1[5:tx1.index(b"\x02", 45)]
    # rebuild nonminimal explicitly: version | fd0100 (count=1) | input | outputs | lock
    inp = tx1[5:5 + 41]
    nonminimal = le(2) + b"\xfd\x01\x00" + inp + tx1[46:]
    frames = {
        "tx1": frame_bytes(tx1),
        "tx2": frame_bytes(tx2),
        "tx1_proto0": frame_bytes(tx1, proto=0),
        "tx1_protoffff": frame_bytes(tx1, proto=0xFFFF),
        "tx0": frame_bytes(tx0),
        "multicast92_tx1": multicast92(tx1),
    }
    txs = {}
    for name, raw in (("tx1", tx1), ("tx2", tx2), ("tx0_zero_outputs", tx0),
                      ("nonminimal", nonminimal), ("truncated_tx1", tx1[:-1]),
                      ("trailing_tx1", tx1 + b"\x00")):
        txs[name] = {"raw_hex": raw.hex(), "txid_internal": dsha(raw).hex(),
                     "txid_display": dsha(raw)[::-1].hex(), "length": len(raw)}
    f1 = frames["tx1"]
    cases = []

    def add(cid, card, cap, data, kind, source, driver_mode=None):
        if cap == "frame-exact":
            decision, drv = oracle_decode(data, stream=False)
            driver_mode = 0
        elif cap == "frame-stream":
            decision, drv = oracle_decode(data, stream=True)
            driver_mode = 1
        elif cap == "frame-header":
            decision, drv = oracle_header_decision(data), None
        elif cap in ("frame-encode", "frame-encode-typed"):
            decision, drv = oracle_encode(data)
            if cap == "frame-encode":
                driver_mode = 2
            else:
                drv = None
        elif cap == "frame-legacy-raw":
            decision, drv = oracle_legacy(data), None
        else:
            raise ValueError(cap)
        case = {"id": cid, "card": card, "capability": cap, "kind": kind,
                "input_hex": data.hex(), "expected": decision, "source": source}
        if driver_mode is not None:
            case["driver"] = {"mode": driver_mode, "expected_hex": drv}
        cases.append(case)
        return case

    def mutate(data, offset, value):
        b = bytearray(data)
        b[offset] = value
        return bytes(b)

    def with_declared(data, declared):
        return data[:40] + be32(declared) + data[44:]

    # C01 construction / offsets / permitted neighbours / multicast distinction
    src1 = "BRC-12 L47 frame table; magic/proto/ver/reserved/txid-internal/BE-len offsets pinned"
    add("c01-frame-tx1-exact", "C01", "frame-exact", f1, "permitted", src1)
    add("c01-frame-tx1-stream", "C01", "frame-stream", f1, "permitted", src1)
    add("c01-altproto-zero-exact", "C01", "frame-exact", frames["tx1_proto0"], "permitted",
        "BRC-12 protocol version informational; receiver does not validate")
    add("c01-altproto-ffff-exact", "C01", "frame-exact", frames["tx1_protoffff"], "permitted",
        "BRC-12 protocol version informational; receiver does not validate")
    add("c01-frame-tx2-exact", "C01", "frame-exact", frames["tx2"], "permitted", src1)
    add("c01-multicast92-exact", "C01", "frame-exact", frames["multicast92_tx1"], "forbidden",
        "BRC-124 multicast 92-byte header (FrameVer 0x02) is a different format; BRC-12 must reject")
    add("c01-multicast92-header", "C01", "frame-header", frames["multicast92_tx1"], "forbidden",
        "BRC-124 multicast header fed to BRC-12 header decoder")
    add("c01-header-valid", "C01", "frame-header", f1, "permitted", src1)

    # C02 header truncation at each field boundary + field rejects
    for n in (0, 1, 3, 4, 5, 6, 7, 8, 20, 39, 40, 43):
        add(f"c02-trunc-{n}", "C02", "frame-header", f1[:n], "boundary",
            f"BRC-12 header truncated at {n} of 44 bytes (field boundary)")
    add("c02-header-44-only", "C02", "frame-header", f1[:44], "boundary",
        "exactly 44 header bytes: header ok, payload absent is a later stage")
    add("c02-magic-byte0", "C02", "frame-header", mutate(f1, 0, 0xE2), "forbidden",
        "BRC-12 magic E3E1F3E8 byte0 rejected")
    add("c02-magic-byte3", "C02", "frame-header", mutate(f1, 3, 0xE9), "forbidden",
        "BRC-12 magic E3E1F3E8 byte3 rejected")
    add("c02-magic-reversed", "C02", "frame-header",
        bytes.fromhex("e8f3e1e3") + f1[4:], "forbidden", "reversed magic rejected")
    add("c02-magic-exact", "C02", "frame-exact", mutate(f1, 0, 0x00), "forbidden",
        "bad magic also rejected by full exact decoder")
    add("c02-magic-4bytes-only", "C02", "frame-header", bytes([0, 225, 243, 232]), "boundary",
        "magic check fires after 4 bytes are read, before later fields")
    add("c02-magic-3bytes-prefix", "C02", "frame-header", bytes([0, 225, 243]), "boundary",
        "3-byte prefix cannot complete magic field: truncated-header")
    for ver in (0x00, 0x02, 0xFF):
        add(f"c02-version-{ver:02x}", "C02", "frame-header", mutate(f1, 6, ver), "forbidden",
            "BRC-12 frame version must be 0x01; receiver rejects unknown versions")
    add("c02-version02-exact", "C02", "frame-exact", mutate(f1, 6, 0x02), "forbidden",
        "frame version 0x02 (multicast) rejected by full decoder")
    for res in (0x01, 0xFF):
        add(f"c02-reserved-{res:02x}", "C02", "frame-header", mutate(f1, 7, res), "forbidden",
            "BRC-12 reserved byte must be 0x00")
    add("c02-reserved01-exact", "C02", "frame-exact", mutate(f1, 7, 0x01), "forbidden",
        "nonzero reserved rejected by full exact decoder")

    # C03 declared-length binding; exact vs stream
    ln = len(tx1)
    add("c03-declared-plus1-exact", "C03", "frame-exact", with_declared(f1, ln + 1), "forbidden",
        "declared BE length exceeds remaining bytes")
    add("c03-declared-plus1-stream", "C03", "frame-stream", with_declared(f1, ln + 1), "forbidden",
        "stream mode also cannot invent the missing payload byte")
    add("c03-declared-minus1-exact", "C03", "frame-exact", with_declared(f1, ln - 1), "forbidden",
        "exact mode: 1 leftover byte after declared payload")
    add("c03-declared-minus1-stream", "C03", "frame-stream", with_declared(f1, ln - 1), "forbidden",
        "stream mode consumes ln-1 slice; its txid differs from header txid")
    add("c03-declared0-exact", "C03", "frame-exact", with_declared(f1, 0), "forbidden",
        "exact mode: whole payload is leftover")
    add("c03-declared0-stream", "C03", "frame-stream", with_declared(f1, 0), "forbidden",
        "stream mode: empty slice txid != header txid")
    add("c03-extra-bytes-exact", "C03", "frame-exact", f1 + bytes.fromhex("deadbeef"), "forbidden",
        "exact mode rejects trailing stream bytes")
    add("c03-extra-bytes-stream", "C03", "frame-stream", f1 + bytes.fromhex("deadbeef"), "permitted",
        "stream mode returns deadbeef as leftover, payload unchanged")
    add("c03-declared-max32-exact", "C03", "frame-exact", with_declared(f1, 0xFFFFFFFF), "forbidden",
        "impossible declared count rejected by resource cap before allocation")
    add("c03-declared-max32-header", "C03", "frame-header", with_declared(f1, 0xFFFFFFFF), "forbidden",
        "resource cap applies at header stage")
    add("c03-declared-capplus1-header", "C03", "frame-header",
        with_declared(f1, MAX_FRAME_PAYLOAD + 1), "forbidden", "declared = 16MiB+1 exceeds local cap")
    add("c03-declared-cap-header", "C03", "frame-header", with_declared(f1, MAX_FRAME_PAYLOAD),
        "boundary", "declared == 16MiB cap is not a resource rejection at header stage")
    add("c03-declared-cap-exact", "C03", "frame-exact", with_declared(f1, MAX_FRAME_PAYLOAD),
        "boundary", "declared == cap but far above remaining: truncated-payload, not resource-limit")
    add("c03-declared-plus100-exact", "C03", "frame-exact", with_declared(f1, ln + 100), "forbidden",
        "declared within cap but above remaining")
    add("c03-payload-truncated-by1", "C03", "frame-exact", f1[:-1], "forbidden",
        "actual bytes one short of declared length")

    # C04 txid binding in internal order
    add("c04-txid-reversed", "C04", "frame-exact",
        f1[:8] + dsha(tx1)[::-1] + f1[40:], "forbidden",
        "display-order (reversed) txid must not be accepted as internal txid")
    add("c04-txid-of-tx2-on-tx1", "C04", "frame-exact",
        f1[:8] + dsha(tx2) + f1[40:], "forbidden",
        "valid unrelated tx2 txid does not bind tx1 payload")
    flipped = tx1[:-1] + bytes([tx1[-1] ^ 1])
    add("c04-payload-byte-flipped", "C04", "frame-exact", frame_bytes(flipped, txid=dsha(tx1)),
        "forbidden", "changed payload byte without txid update")
    add("c04-payload-flipped-txid-updated", "C04", "frame-exact", frame_bytes(flipped), "permitted",
        "changed payload with correctly recomputed internal txid is a new valid frame")
    add("c04-txid-zero", "C04", "frame-exact", f1[:8] + bytes(32) + f1[40:], "forbidden",
        "zero txid does not match dSHA256(payload)")
    add("c04-txid-reversed-stream", "C04", "frame-stream",
        f1[:8] + dsha(tx1)[::-1] + f1[40:], "forbidden", "stream mode also binds internal txid")

    # C05 encode + payload-syntax layering
    add("c05-encode-tx1", "C05", "frame-encode", tx1, "permitted", "canonical encode emits proto 02BF")
    add("c05-encode-tx2", "C05", "frame-encode", tx2, "permitted", "canonical encode of unrelated tx")
    add("c05-encode-typed-tx1", "C05", "frame-encode-typed", tx1, "permitted",
        "typed TransactionBytes encode (serialize then frame_header)")
    add("c05-encode-typed-tx2", "C05", "frame-encode-typed", tx2, "permitted",
        "typed encode of unrelated tx")
    add("c05-encode-truncated", "C05", "frame-encode", tx1[:-1], "forbidden",
        "encode refuses payload that does not parse")
    add("c05-encode-empty", "C05", "frame-encode", b"", "forbidden", "empty payload does not parse")
    add("c05-encode-nonminimal", "C05", "frame-encode", nonminimal, "forbidden",
        "non-minimal CompactSize count in payload")
    add("c05-decode-payload-truncated", "C05", "frame-exact", frame_bytes(tx1[:-1]), "forbidden",
        "txid/length correct over truncated tx: payload layer rejects")
    add("c05-decode-payload-trailing", "C05", "frame-exact", frame_bytes(tx1 + b"\x00"), "forbidden",
        "txid/length correct over tx+00: payload layer trailing")
    add("c05-decode-payload-nonminimal", "C05", "frame-exact", frame_bytes(nonminimal), "forbidden",
        "payload layer rejects non-minimal count")
    add("c05-decode-payload-empty", "C05", "frame-exact", frame_bytes(b""), "forbidden",
        "zero-length payload with correct txid still fails payload parse")
    add("c05-decode-payload-garbage20", "C05", "frame-exact", frame_bytes(b"\xff" * 20), "forbidden",
        "huge CompactSize input count exceeds remaining (too-long class)")
    add("c05-decode-zerooutputs", "C05", "frame-exact", frames["tx0"], "permitted",
        "frame layer is syntax-only: zero-output payload parses (shape policy is separate)")

    # C06 legacy raw decoding stays intact (same TxBytes entry as bridge op1)
    add("c06-legacy-tx1", "C06", "frame-legacy-raw", tx1, "permitted", "legacy inspectRawTx path unchanged")
    add("c06-legacy-tx2", "C06", "frame-legacy-raw", tx2, "permitted", "legacy path on unrelated tx")
    add("c06-legacy-truncated", "C06", "frame-legacy-raw", tx1[:-1], "forbidden", "legacy truncated")
    add("c06-legacy-trailing", "C06", "frame-legacy-raw", tx1 + b"\x00", "forbidden", "legacy trailing")
    add("c06-legacy-nonminimal", "C06", "frame-legacy-raw", nonminimal, "forbidden", "legacy non-minimal")
    add("c06-legacy-zerooutputs", "C06", "frame-legacy-raw", tx0, "forbidden",
        "legacy inspect reports no-output although syntax parses")

    frame_info = {}
    for name, data in frames.items():
        frame_info[name] = {
            "hex": data.hex(), "length": len(data),
            "header": {"magic": data[0:4].hex(), "proto_be": data[4:6].hex(),
                       "frame_version": data[6], "reserved": data[7],
                       "txid_internal": data[8:40].hex(),
                       "payload_len_be": int.from_bytes(data[40:44], "big")},
            "offsets": {"magic": [0, 4], "proto": [4, 6], "frame_version": [6, 7],
                        "reserved": [7, 8], "txid": [8, 40], "payload_len": [40, 44],
                        "payload": [44, len(data)]}}
    return {
        "bead": "bsv-av1e.29", "brc": 12, "base": BASE,
        "pin": {"path": PIN_PATH, "sha256": PIN_SHA256,
                "note": "ReferenceRepos submodule absent in this worktree; pin recorded from planning/brc-coverage.json"},
        "clause": "BRC-12 frame header table (transactions/0012.md L47) + field definitions",
        "local_policy": {
            "max_frame_payload": MAX_FRAME_PAYLOAD,
            "semantics": "exact: declared==remaining else trailing/truncated; stream: consume 44+declared, return leftover",
            "precedence": "header fields sequentially, then resource cap, then payload slice, then exact-leftover, then txid, then payload syntax",
            "error_codes_driver": ERR_CODE},
        "transactions": txs, "frames": frame_info, "cases": cases,
    }


def main():
    if "--write" not in sys.argv:
        print("usage: gen_vectors.py --write", file=sys.stderr)
        return 2
    doc = build()
    (HERE / "vectors.json").write_text(
        json.dumps(doc, indent=1, sort_keys=False) + "\n", encoding="utf-8", newline="\n")
    lines = []
    for c in doc["cases"]:
        lines.append(json.dumps(
            {"id": c["id"], "card": c["card"], "kind": c["kind"],
             "capability": c["capability"], "input_hex": c["input_hex"],
             "expected": {"kind": "value", "value": c["expected"]},
             "source": c["source"]}, separators=(",", ":")))
    (HERE / "fixtures.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(doc['cases'])} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
