#!/usr/bin/env python3
"""Sweep 9 N30/N31 independent BEEF V1/V2/Atomic wire oracle (bsv-av1e.34).

Written from the pinned BRC texts (62 bfd8343f..., 95 fd78fbab..., 96
a926b715...), not from Bend output. It models the parts of
pkgs/transactions/beef_wire.bend and atomic_beef.bend that the serializer
lanes exercise:

  * canonical CompactSize (non-minimal forms rejected),
  * BRC-12 raw transactions,
  * BRC-74 BUMP blobs (via bump_witness.parse_bump / bump_hex),
  * BEEF V1 (rawtx then presence byte then optional bumpIndex),
  * BEEF V2 (format byte first; 01 = index then rawtx; 02 = 32-byte txid),
  * the checked V1/V2 serializers (bump-index range, txid-only width,
    raw-tx representability, BUMP representability),
  * the Atomic header (01010101 + 32-byte subject) and inner V1/V2 dispatch.

`--check` replays every frozen F row the model covers and compares the
canonical outcome string with conformance/core-wave-6/F/fixtures.jsonl.
That both validates the model against the frozen generator and documents
which F lanes it reproduces.

`--emit` writes W9-wire-sketch.jsonl with four new rows for the gaps this
worker found: Atomic-V1 inner trailing byte, typed V1/V2 index == BUMPs
length with a non-empty BUMPs array, and typed V1 index == last.

Run:  python -B conformance/core-wave-9/wire/wire_oracle.py --check
      python -B conformance/core-wave-9/wire/wire_oracle.py --emit
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
F_FIX = ROOT / "conformance/core-wave-6/F/fixtures.jsonl"

sys.path.insert(0, str(HERE))
import bump_witness as BUMP  # noqa: E402


# ---------------------------------------------------------------- primitives
def varint(n):
    return BUMP.varint(n)


def read_varint(bs, i):
    if i >= len(bs):
        raise WireError(["Truncated"])
    first = bs[i]
    need = 0 if first < 0xFD else 2 if first == 0xFD else 4 if first == 0xFE else 8
    if i + 1 + need > len(bs):
        raise WireError(["Truncated"])
    return BUMP.read_varint(bs, i)


MINIMAL_TX = bytes([1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
DUMMY_BUMP = BUMP.varint(100) + bytes([1, 1, 0, 2]) + bytes([0]) * 32


class WireError(Exception):
    def __init__(self, chain):
        super().__init__(chain)
        self.chain = chain  # e.g. ["Trailing"] or ["Inner", "BadVersion"]


def parse_tx(bs, i):
    start = i
    if i + 4 > len(bs):
        raise WireError(["Truncated"])
    ver = bs[i:i + 4]
    i += 4
    n_in, i = read_varint(bs, i)
    for _ in range(n_in):
        if i + 32 + 4 > len(bs):
            raise WireError(["Truncated"])
        i += 36
        slen, i = read_varint(bs, i)
        if i + slen + 4 > len(bs):
            raise WireError(["Truncated"])
        i += slen + 4
    n_out, i = read_varint(bs, i)
    for _ in range(n_out):
        if i + 8 > len(bs):
            raise WireError(["Truncated"])
        i += 8
        slen, i = read_varint(bs, i)
        if i + slen > len(bs):
            raise WireError(["Truncated"])
        i += slen
    if i + 4 > len(bs):
        raise WireError(["Truncated"])
    i += 4
    return bs[start:i], i


def parse_bump(bs, i):
    start = i
    if i >= len(bs):
        raise WireError(["Truncated"])
    _, i = read_varint(bs, i)          # block height
    if i >= len(bs):
        raise WireError(["Truncated"])
    th = bs[i]
    i += 1
    for _ in range(th):
        n, i = read_varint(bs, i)
        for _ in range(n):
            _, i = read_varint(bs, i)  # offset
            if i >= len(bs):
                raise WireError(["Truncated"])
            flags = bs[i]
            i += 1
            if flags & 1 == 0:
                if i + 32 > len(bs):
                    raise WireError(["Truncated"])
                i += 32
    return bs[start:i], i


def parse_beef_v1(bs):
    if len(bs) < 4:
        raise WireError(["Truncated"])
    if bs[:4] != bytes([1, 0, 190, 239]):
        raise WireError(["BadVersion"])
    i = 4
    nb, i = read_varint(bs, i)
    bumps = []
    for _ in range(nb):
        b, i = parse_bump(bs, i)
        bumps.append(b)
    nt, i = read_varint(bs, i)
    txs = []
    for _ in range(nt):
        raw, i = parse_tx(bs, i)
        if i >= len(bs):
            raise WireError(["Truncated"])
        presence = bs[i]
        i += 1
        idx = None
        if presence == 1:
            idx, i = read_varint(bs, i)
        elif presence != 0:
            raise WireError(["BadPresenceFlag"])
        txs.append((raw, idx))
    if i != len(bs):
        raise WireError(["Trailing"])
    return {"version": 1, "bumps": bumps, "txs": txs}


def parse_beef_v2(bs):
    if len(bs) < 4:
        raise WireError(["Truncated"])
    if bs[:4] != bytes([2, 0, 190, 239]):
        raise WireError(["BadVersion"])
    i = 4
    nb, i = read_varint(bs, i)
    bumps = []
    for _ in range(nb):
        b, i = parse_bump(bs, i)
        bumps.append(b)
    nt, i = read_varint(bs, i)
    txs = []
    for _ in range(nt):
        if i >= len(bs):
            raise WireError(["Truncated"])
        fmt = bs[i]
        i += 1
        if fmt == 0:
            raw, i = parse_tx(bs, i)
            txs.append(("raw", raw, None))
        elif fmt == 1:
            idx, i = read_varint(bs, i)
            raw, i = parse_tx(bs, i)
            txs.append(("raw", raw, idx))
        elif fmt == 2:
            if i + 32 > len(bs):
                raise WireError(["Truncated"])
            txs.append(("txid", bs[i:i + 32], None))
            i += 32
        else:
            raise WireError(["BadFormatFlag"])
    if i != len(bs):
        raise WireError(["Trailing"])
    return {"version": 2, "bumps": bumps, "txs": txs}


def parse_atomic(bs):
    if len(bs) < 36:
        raise WireError(["Truncated"])
    if bs[:4] != bytes([1, 1, 1, 1]):
        raise WireError(["BadPrefix"])
    subject = bs[4:36]
    inner = bs[36:]
    def inner_error(e):
        # atomic_error_of_wire: the inner stream's own exact-remainder
        # failure is the Atomic-level Trailing arm; everything else is Inner.
        return WireError(["Trailing"]) if e.chain == ["Trailing"] else WireError(["Inner"] + e.chain)

    try:
        if inner[:4] == bytes([1, 0, 190, 239]):
            v = parse_beef_v1(inner)
            # project_v1: every record is raw
            v["txs"] = [("raw", raw, idx) for raw, idx in v["txs"]]
        else:
            v = parse_beef_v2(inner)
    except WireError as e:
        raise inner_error(e)
    return subject, v


# ---------------------------------------------------------------- summaries
def summary(v):
    parts = []
    for kind, payload, idx in v["txs"]:
        if kind == "txid":
            parts.append("T:" + payload.hex())
        else:
            parts.append("-" if idx is None else str(idx))
    return f"bumps={len(v['bumps'])} txs={len(v['txs'])} idx={','.join(parts)}"


# ---------------------------------------------------------------- serializers
def serialize_tx(raw):
    """Parse then re-emit; raises WireError when not representable."""
    _, end = parse_tx(raw, 0)
    if end != len(raw):
        raise WireError(["Trailing"])
    return raw


def bump_representable(b):
    try:
        parsed = BUMP.parse_bump(b)
    except ValueError:
        return False
    return BUMP.bump_hex(parsed) == b


def serialize_v1(v, checked=True):
    if checked:
        if any(idx is not None and idx >= len(v["bumps"]) for _, idx in v["txs"]):
            raise WireError(["BadBumpIndex"])
        for b in v["bumps"]:
            if not bump_representable(b):
                raise WireError(["BadFormatFlag"])
        for raw, _ in v["txs"]:
            serialize_tx(raw)
    out = bytes([1, 0, 190, 239])
    out += varint(len(v["bumps"])) + b"".join(v["bumps"])
    out += varint(len(v["txs"]))
    for raw, idx in v["txs"]:
        out += raw + (bytes([0]) if idx is None else bytes([1]) + varint(idx))
    return out


def serialize_v2(v, checked=True):
    if checked:
        if any(idx is not None and idx >= len(v["bumps"]) for _, _, idx in v["txs"]):
            raise WireError(["BadBumpIndex"])
        for b in v["bumps"]:
            if not bump_representable(b):
                raise WireError(["BadFormatFlag"])
        for kind, payload, idx in v["txs"]:
            if kind == "txid":
                if len(payload) < 32:
                    raise WireError(["Truncated"])
                if len(payload) > 32:
                    raise WireError(["Trailing"])
                if any(b > 255 for b in payload):
                    raise WireError(["BadFormatFlag"])
            else:
                serialize_tx(payload)
    out = bytes([2, 0, 190, 239])
    out += varint(len(v["bumps"])) + b"".join(v["bumps"])
    out += varint(len(v["txs"]))
    for kind, payload, idx in v["txs"]:
        if kind == "txid":
            out += bytes([2]) + payload
        elif idx is None:
            out += bytes([0]) + payload
        else:
            out += bytes([1]) + varint(idx) + payload
    return out


def atomic_serialize(subject, inner):
    if len(subject) < 32:
        raise WireError(["Truncated"])
    if len(subject) > 32:
        raise WireError(["Trailing"])
    if any(b > 255 for b in subject):
        raise WireError(["BadPrefix"])
    try:
        body = serialize_v2(inner)
    except WireError as e:
        raise WireError(["Inner"] + e.chain)
    return bytes([1, 1, 1, 1]) + subject + body


# ---------------------------------------------------------------- outcomes
def fail(e):
    return "Fail:" + "/".join(e.chain)


def outcome(row):
    lane = row["lane"]
    if lane == "wire1":
        return "Ok " + summary(parse_beef_v1(bytes.fromhex(row["bytes"])))
    if lane == "wire2":
        return "Ok " + summary(parse_beef_v2(bytes.fromhex(row["bytes"])))
    if lane == "wire1ser":
        bs = bytes.fromhex(row["bytes"])
        try:
            v = parse_beef_v1(bs)
            out = serialize_v1(v)
        except WireError as e:
            return fail(e)
        return "Ok " + summary(v) + " hex=" + out.hex()
    if lane == "wire2ser":
        bs = bytes.fromhex(row["bytes"])
        try:
            v = parse_beef_v2(bs)
            out = serialize_v2(v)
        except WireError as e:
            return fail(e)
        return "Ok " + summary(v) + " hex=" + out.hex()
    if lane == "typed_txidonly":
        txid = row["txid_bytes"]
        try:
            out = serialize_v2({"version": 2, "bumps": [], "txs": [("txid", bytes(txid), None)]})
        except WireError as e:
            return fail(e)
        return "Ok hex=" + out.hex()
    if lane == "typed_bumpidx":
        idx, nb = row["index"], row["bumps"]
        try:
            out = serialize_v2({"version": 2, "bumps": [DUMMY_BUMP] * nb,
                                "txs": [("raw", MINIMAL_TX, idx)]})
        except WireError as e:
            return fail(e)
        return "Ok hex=" + out.hex()
    if lane == "typed_v1_bumpidx":
        idx, nb = row["index"], row["bumps"]
        try:
            out = serialize_v1({"version": 1, "bumps": [DUMMY_BUMP] * nb,
                                "txs": [(MINIMAL_TX, idx)]})
        except WireError as e:
            return fail(e)
        return "Ok hex=" + out.hex()
    if lane in ("typed_rawscript", "typed_v1_rawscript"):
        sb = row["script_byte"]
        if sb > 255:
            # +List<U32> can carry a non-byte word; the raw decoder's cursor
            # rejects it as BadByte, which the BEEF serializer maps to
            # BadFormatFlag (beef_wire.bend ser_tx_error).
            return "Fail:BadFormatFlag"
        # one output, 8 satoshi bytes, script = [sb]
        raw = bytes([1, 0, 0, 0, 0, 0, 1]) + bytes(8) + bytes([1, sb]) + bytes(4)
        if lane == "typed_rawscript":
            out = serialize_v2({"version": 2, "bumps": [], "txs": [("raw", raw, None)]})
        else:
            out = serialize_v1({"version": 1, "bumps": [], "txs": [(raw, None)]})
        return "Ok hex=" + out.hex()
    if lane == "typed_atomic":
        subject = bytes(row["subject_bytes"])
        kind = row["inner_kind"]
        if kind == 2:
            inner = {"version": 2, "bumps": [], "txs": [("txid", bytes(BUMP_MIN_TXID) + b"\x00", None)]}
        elif kind == 1:
            inner = {"version": 2, "bumps": [], "txs": [("txid", bytes(BUMP_MIN_TXID), None)]}
        else:
            inner = {"version": 2, "bumps": [], "txs": [("raw", MINIMAL_TX, None)]}
        try:
            out = atomic_serialize(subject, inner)
        except WireError as e:
            return fail(e)
        return "Ok hex=" + out.hex()
    if lane == "atomic_parse":
        try:
            subject, inner = parse_atomic(bytes.fromhex(row["bytes"]))
        except WireError as e:
            return fail(e)
        return "Ok subject=" + subject.hex() + " " + summary(inner)
    raise ValueError("uncovered lane " + lane)


# 32-byte txid used by the F atomic fixtures is opaque to the model; the
# typed_atomic lane only needs *some* 32-byte value for kind 1.
BUMP_MIN_TXID = [0] * 32


def check(rows):
    bad, n = [], 0
    for r in rows:
        try:
            got = outcome(r)
        except (ValueError, KeyError):
            continue
        n += 1
        want = r["expected"]["value"]
        if got != want:
            bad.append((r["id"], want, got))
    return n, bad


def emit():
    atomic_v1 = next(json.loads(l) for l in F_FIX.read_text().splitlines()
                     if json.loads(l)["id"] == "W6F-F03-06-atomic-v1-parse-ok")["bytes"]
    rows = [
        {"id": "W9-N30-01-atomic-v1-inner-trailing-reject", "card": "F03",
         "lane": "atomic_parse", "bytes": atomic_v1 + "00",
         "expected": {"value": "Fail:Trailing"}},
        {"id": "W9-N30-02-typed-v1-idx-eq-len-nonzero-reject", "card": "F02",
         "lane": "typed_v1_bumpidx", "index": 1, "bumps": 1,
         "expected": {"value": "Fail:BadBumpIndex"}},
        {"id": "W9-N30-03-typed-v2-idx-eq-len-nonzero-reject", "card": "F02",
         "lane": "typed_bumpidx", "index": 1, "bumps": 1,
         "expected": {"value": "Fail:BadBumpIndex"}},
        {"id": "W9-N30-04-typed-v1-idx-last-ok", "card": "F02",
         "lane": "typed_v1_bumpidx", "index": 1, "bumps": 2,
         "expected": {"value": "Ok hex=" + serialize_v1(
             {"version": 1, "bumps": [DUMMY_BUMP] * 2,
              "txs": [(MINIMAL_TX, 1)]}).hex()}},
    ]
    for r in rows:
        r["source"] = ("Sweep 9 N30 serializer-entrypoint gap; independent "
                       "Python oracle (wire_oracle.py) from the BRC-62/95/96 tables")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--emit", action="store_true")
    a = ap.parse_args()
    rc = 0
    if a.check:
        rows = [json.loads(l) for l in F_FIX.read_text().splitlines() if l.strip()]
        n, bad = check(rows)
        print(f"F rows replayed by the wire model: {n}, mismatches: {len(bad)}")
        for rid, want, got in bad[:20]:
            print(f"  MISMATCH {rid}\n    want {want}\n    got  {got}")
        rc |= 1 if bad else 0
    if a.emit:
        out = HERE / "W9-wire-sketch.jsonl"
        with out.open("w", newline="\n") as f:
            for r in emit():
                f.write(json.dumps(r, separators=(",", ":")) + "\n")
        print(f"wrote {out.relative_to(ROOT)} ({len(emit())} rows)")
    return rc


if __name__ == "__main__":
    sys.exit(main())
