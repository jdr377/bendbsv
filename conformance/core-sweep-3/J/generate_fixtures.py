#!/usr/bin/env python3
"""Deterministic generator for Track J fixtures (W3-J01..J12).

All transaction bytes, txids (independent SHA-256d), BUMP blobs, headers
(deterministic easy-target nonce search) and expected outcomes are built
here from the pinned BRC-62/95/96 clauses BEFORE any Bend run.  No Bend
output is consulted.  Run: python3 conformance/core-sweep-3/J/generate_fixtures.py
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PINS = json.loads((ROOT / "conformance/fixtures/wire/pins.json").read_text(encoding="utf-8"))


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def tx(version, inputs, outputs, locktime=0):
    out = version.to_bytes(4, "little") + varint(len(inputs))
    for prev, vout, script, seq in inputs:
        assert len(prev) == 32
        out += prev + vout.to_bytes(4, "little") + varint(len(script)) + script + seq.to_bytes(4, "little")
    out += varint(len(outputs))
    for sats, script in outputs:
        out += sats.to_bytes(8, "little") + varint(len(script)) + script
    return out + locktime.to_bytes(4, "little")


def script34(b):
    return bytes([b]) * 34


ZERO32 = b"\x00" * 32
FORGED = bytes([0x66]) * 32
EE32 = bytes([0xEE]) * 32
COINBASE_SCRIPT = b"\x04\x01\x02\x03"


def coinbase(version, outputs, script=COINBASE_SCRIPT):
    return tx(version, [(ZERO32, 0xFFFFFFFF, script, 0xFFFFFFFF)], outputs)


# --- synthetic tx graph (independent Python serialization + SHA-256d) ---
TX_A = coinbase(1, [(100, script34(0xAA)), (50, script34(0xBB))])
TXID_A = sha256d(TX_A)
TX_M = tx(3, [(TXID_A, 0, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TXID_M = sha256d(TX_M)
TX_MS = tx(4, [(TXID_A, 1, b"", 0xFFFFFFFF)], [(20, script34(0xBB))])          # spends A:1
TXID_MS = sha256d(TX_MS)
TX_N = tx(5, [(TXID_M, 0, b"", 0xFFFFFFFF)], [(5, script34(0xBB))])
TXID_N = sha256d(TX_N)
TX_M2 = tx(6, [(TXID_A, 0, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])          # conflicts M on A:0
TXID_M2 = sha256d(TX_M2)
TX_MB = tx(15, [(TXID_A, 2, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])         # A has outputs 0,1 only
TXID_MB = sha256d(TX_MB)
TX_F99 = tx(20, [(FORGED, 99, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TX_MBIG = tx(16, [(TXID_A, 0xFFFFFFFF, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TX_CHILD99 = tx(17, [(TXID_A, 99, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TX_U = tx(7, [(FORGED, 0, b"", 0xFFFFFFFF)], [(7, script34(0xBB))])
TXID_U = sha256d(TX_U)
TX_MU = tx(8, [(TXID_U, 0, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TXID_MU = sha256d(TX_MU)
TX_P = coinbase(11, [(100, script34(0xAA)), (60, script34(0xCC))], b"\x04\x05\x06\x07")
TXID_P = sha256d(TX_P)
TX_L = tx(12, [(TXID_P, 0, b"", 0xFFFFFFFF)], [(40, script34(0xBB))])
TXID_L = sha256d(TX_L)
TX_RR = tx(13, [(TXID_P, 1, b"", 0xFFFFFFFF)], [(30, script34(0xBB))])
TXID_RR = sha256d(TX_RR)
TX_S = tx(14, [(TXID_L, 0, b"", 0xFFFFFFFF), (TXID_RR, 0, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TXID_S = sha256d(TX_S)
TX_RROOT = coinbase(21, [(80, script34(0xCC))], b"\x04\x08\x09\x0a")
TXID_RROOT = sha256d(TX_RROOT)
TX_CHILD_R1 = tx(18, [(TXID_RROOT, 1, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TX_CHILD_R0 = tx(19, [(TXID_RROOT, 0, b"", 0xFFFFFFFF)], [(10, script34(0xBB))])
TX_FROOT = tx(22, [(FORGED, 0, b"", 0xFFFFFFFF)], [(9, script34(0xAA))])
TX_DD = tx(24, [(TXID_A, 0, b"", 0xFFFFFFFF), (TXID_A, 0, b"", 0xFFFFFFFF)], [(15, script34(0xBB))])
TX_MIN = bytes.fromhex("01000000000000000000")  # version1, 0 in, 0 out, locktime0 (wire-only)
assert len(TX_MIN) == 10 and sha256d(TX_MIN).hex() == PINS["V2_KNOWN_MATCHING"]
TX_CRAFT = tx(1, [(bytes([0x11]) * 32, 5, b"\xaa\xbb\xcc", 0xFFFFFFFE)], [])
assert len(TX_CRAFT) == 54


def bump1(height, txid, flag=2):
    return varint(height) + bytes([1, 1, 0, flag]) + txid


BUMP_A = bump1(1000, TXID_A)
BUMP_M = bump1(1001, TXID_M)
BUMP_N = bump1(1002, TXID_N)
BUMP_U = bump1(2000, TXID_U)
BUMP_RROOT = bump1(1002, TXID_RROOT)
BUMP_P = bump1(1000, TXID_P)
BUMP_FORGED = bump1(1001, FORGED)
# BRC-74: flag 01 leaves carry NO hash bytes on the wire.
BUMP_M_UNMARKED = varint(1001) + bytes([1, 1, 0, 1])


def mine_header(prev_id, root, timestamp, bits=0x207FFFFF):
    exp, mant = bits >> 24, bits & 0x7FFFFF
    target = mant << (8 * (exp - 3))
    prefix = (1).to_bytes(4, "little") + prev_id + root + timestamp.to_bytes(4, "little") + bits.to_bytes(4, "little")
    nonce = 0
    while True:
        hdr = prefix + nonce.to_bytes(4, "little")
        if int.from_bytes(sha256d(hdr), "little") <= target:
            return hdr
        nonce += 1
        assert nonce < 100000


H1000 = mine_header(ZERO32, TXID_A, 1700100000)
ID1000 = sha256d(H1000)
H1001 = mine_header(ID1000, TXID_M, 1700100060)
ID1001 = sha256d(H1001)
H1002 = mine_header(ID1001, TXID_N, 1700100120)
H1002R = mine_header(ID1001, TXID_RROOT, 1700100120)
H1001_BADROOT = mine_header(ID1000, bytes([0x19]) * 32, 1700100060)
H1001_BADLINK = mine_header(bytes([0x33]) * 32, TXID_M, 1700100060)
HU2000 = mine_header(ZERO32, TXID_U, 1700200000)
HP1000 = mine_header(ZERO32, TXID_P, 1700300000)
IDP1000 = sha256d(HP1000)
HL1001 = mine_header(IDP1000, TXID_L, 1700300060)
IDL1001 = sha256d(HL1001)
HR1002 = mine_header(IDL1001, TXID_RR, 1700300120)


def view(base, anchor_height, headers):
    return {"base_height": str(base), "anchor_height": (None if anchor_height is None else str(anchor_height)),
            "anchor_index": 0, "headers": [h.hex() for h in headers]}


VIEW_EMPTY = view(0, None, [])
VIEW_FULL = view(1000, 1000, [H1000, H1001, H1002])
VIEW_NOANCHOR = view(1000, None, [H1000, H1001, H1002])
VIEW_FULLR = view(1000, 1000, [H1000, H1001, H1002R])
VIEW_U = view(2000, 2000, [HU2000])
VIEW_BADROOT = view(1000, 1000, [H1000, H1001_BADROOT])
VIEW_BADLINK = view(1000, 1000, [H1000, H1001_BADLINK])
VIEW_D = view(1000, 1000, [HP1000, HL1001, HR1002])


def beef1(bumps, records):
    out = bytes.fromhex("0100beef") + varint(len(bumps)) + b"".join(bumps) + varint(len(records))
    for raw, idx in records:
        out += raw + (b"\x01" + varint(idx) if idx is not None else b"\x00")
    return out


def beef2(bumps, records):
    """records: ('raw', rawbytes, idx|None) | ('txid', txidbytes). Table order (BRC-96 rows 59-60)."""
    out = bytes.fromhex("0200beef") + varint(len(bumps)) + b"".join(bumps) + varint(len(records))
    for rec in records:
        if rec[0] == "txid":
            out += b"\x02" + rec[1]
        elif rec[2] is None:
            out += b"\x00" + rec[1]
        else:
            out += b"\x01" + varint(rec[2]) + rec[1]
    return out


def atomic(subject, inner):
    return b"\x01\x01\x01\x01" + subject + inner


def R(idx, raw):
    return ("raw", raw, idx)


def T(txid):
    return ("txid", txid)


def wire1_ok(nb, idxs, checked=False):
    return f"{'OkCheck' if checked else 'Ok'} bumps={nb} txs={len(idxs)} idx={','.join('-' if i is None else str(i) for i in idxs)}"


def wire2_ok(nb, entries, checked=False):
    return f"{'OkCheck' if checked else 'Ok'} bumps={nb} txs={len(entries)} idx={','.join(entries)}"


def graph_ok(records, anchored, agreement, status):
    return f"GraphOk records={records} anchored={anchored} agreement={agreement} status={status}"


def atomic_ok(records, anchored, agreement, status, subject):
    return (f"AtomicOk records={records} anchored={anchored} agreement={agreement} "
            f"status={status} subject={subject.hex()}")


def fail(chain):
    return f"Fail:{chain}"


S62_TABLE = "BRC-0062-R009 lines 61-69; ReferenceRepos/BRCs/transactions/0062.md"
S62_VER = "BRC-0062-R008 lines 59-63; ReferenceRepos/BRCs/transactions/0062.md"
S62_ORDER = "BRC-0062-R010 line 74; ReferenceRepos/BRCs/transactions/0062.md"
S62_VALID = "BRC-0062-R016 lines 183-191; ReferenceRepos/BRCs/transactions/0062.md"
S62_STREAM = "BRC-0062-R007 lines 43-50; ReferenceRepos/BRCs/transactions/0062.md"
S62_EXAMPLE = "BRC-0062-R011 lines 148-170; ReferenceRepos/BRCs/transactions/0062.md"
S95_HEAD = "BRC-0095-R001,R002 lines 29-37; ReferenceRepos/BRCs/transactions/0095.md"
S95_INCL = "BRC-0095-R004 lines 41-45; ReferenceRepos/BRCs/transactions/0095.md"
S95_ERR = "BRC-0095-R005,R006 lines 51-69; ReferenceRepos/BRCs/transactions/0095.md"
S95_STEP2 = "BRC-0095-R007 lines 54-56; ReferenceRepos/BRCs/transactions/0095.md"
S96_TABLE = "BRC-0096-R001,R002,R004 lines 46-61; ReferenceRepos/BRCs/transactions/0096.md"
S96_CONFLICT = "BRC-0096-R003 lines 58-60; ReferenceRepos/BRCs/transactions/0096.md"
S96_VALID = "BRC-0096-R005,R006 lines 63-67; ReferenceRepos/BRCs/transactions/0096.md"
S96_ORDER = "BRC-0096-R007 line 69; ReferenceRepos/BRCs/transactions/0096.md"
S96_MULTI = "BRC-0096-R008 lines 21-57; ReferenceRepos/BRCs/transactions/0096.md"
S96_EXHAUST = "BRC-0096-R009 lines 58-61; ReferenceRepos/BRCs/transactions/0096.md"

CARDS = {f"W3-J{n:02d}": [] for n in range(1, 13)}


def add(card, scenario, lane, payload, expected, source, view_=None, known=None):
    row = {"id": f"{card}-{len(CARDS[card]) + 1:02d}", "card": card, "scenario": scenario,
           "source": source, "lane": lane, "bytes": payload.hex(), "expected": {"value": expected}}
    if view_ is not None:
        row["view"] = view_
    if known is not None:
        row["known"] = [k.hex() for k in known]
    CARDS[card].append(row)


# ---------------- J01: version/framing/count boundaries v1+v2 ----------------
c = "W3-J01"
add(c, "v1-minimal-ok", "wire1", beef1([], [(TX_MIN, None)]), wire1_ok(0, [None]), S62_TABLE)
add(c, "v1-zero-counts-ok", "wire1", bytes.fromhex("0100beef0000"), wire1_ok(0, []), S62_TABLE)
add(c, "v1-bad-version-03", "wire1", bytes.fromhex("0300beef0000"), fail("BadVersion"), S62_VER)
add(c, "v1-version-only-truncated", "wire1", bytes.fromhex("0100beef"), fail("Truncated"), S62_TABLE)
add(c, "v1-nonminimal-nbumps", "wire1", bytes.fromhex("0100beef") + bytes.fromhex("fd0000") + b"\x00", fail("NonMinimal"), S62_TABLE)
add(c, "v1-nbumps-2pow32-toolong", "wire1", bytes.fromhex("0100beef") + b"\xff" + (1 << 32).to_bytes(8, "little"), fail("TooLong"), S62_TABLE)
add(c, "v1-nbumps-252-truncated", "wire1", bytes.fromhex("0100beef") + b"\xfc", fail("Truncated"), S62_TABLE)
add(c, "v2-minimal-ok", "wire2", beef2([], [R(None, TX_MIN)]), wire2_ok(0, ["-"]), S96_TABLE)
add(c, "v2-zero-counts-ok", "wire2", bytes.fromhex("0200beef0000"), wire2_ok(0, []), S96_TABLE)
add(c, "v1-lane-on-v2-bytes", "wire1", beef2([], [R(None, TX_MIN)]), fail("BadVersion"), S62_VER + "; " + S96_TABLE)
add(c, "v2-lane-on-v1-bytes", "wire2", beef1([], [(TX_MIN, None)]), fail("BadVersion"), S62_VER + "; " + S96_TABLE)
add(c, "v2-version-only-truncated", "wire2", bytes.fromhex("0200beef"), fail("Truncated"), S96_TABLE)
add(c, "v1-ntxs-253-records-ok", "wire1", beef1([], [(TX_MIN, None)] * 253), wire1_ok(0, [None] * 253), S62_TABLE)
add(c, "v1-ntxs-2-one-record-truncated", "wire1",
    bytes.fromhex("0100beef") + b"\x00\x02" + TX_MIN + b"\x00", fail("Truncated"), S62_TABLE)

# ---------------- J02: v1 proof presence + bump index ----------------
c = "W3-J02"
add(c, "pres0-no-bump", "wire1", beef1([], [(TX_MIN, None)]), wire1_ok(0, [None]), S62_TABLE)
add(c, "pres1-idx0-with-bump", "wire1", beef1([BUMP_A], [(TX_MIN, 0)]), wire1_ok(1, [0]), S62_TABLE)
add(c, "pres1-idx0-zero-bumps-checked", "wire1c", beef1([], [(TX_MIN, 0)]), fail("BadBumpIndex"), S62_TABLE)
add(c, "pres2-bad-flag", "wire1", bytes.fromhex("0100beef") + b"\x00\x01" + TX_MIN + b"\x02", fail("BadPresenceFlag"), S62_TABLE)
add(c, "pres255-bad-flag", "wire1", bytes.fromhex("0100beef") + b"\x00\x01" + TX_MIN + b"\xff", fail("BadPresenceFlag"), S62_TABLE)
add(c, "pres1-idx1-eq-nbumps-checked", "wire1c", beef1([BUMP_A], [(TX_MIN, 1)]), fail("BadBumpIndex"), S62_TABLE)
add(c, "pres1-missing-varint-truncated", "wire1", bytes.fromhex("0100beef") + b"\x00\x01" + TX_MIN + b"\x01", fail("Truncated"), S62_TABLE)
add(c, "pres1-nonminimal-idx-varint", "wire1",
    bytes.fromhex("0100beef") + b"\x00\x01" + TX_MIN + b"\x01" + bytes.fromhex("fd0000"), fail("NonMinimal"), S62_TABLE)
add(c, "published-brc62-example-ok", "wire1", bytes.fromhex(PINS["V1_BRC62"]), wire1_ok(1, [0, None]), S62_EXAMPLE)
add(c, "published-bad-bump-index-checked", "wire1c", bytes.fromhex(PINS["V1_BAD_BUMP_INDEX"]), fail("BadBumpIndex"), S62_EXAMPLE)
add(c, "pres1-idx0-two-bumps-checked", "wire1c", beef1([BUMP_A, BUMP_M], [(TX_MIN, 0)]), wire1_ok(2, [0], checked=True), S62_TABLE)
add(c, "published-bad-presence-07", "wire1", bytes.fromhex(PINS["V1_BAD_PRESENCE"]), fail("BadPresenceFlag"), S62_EXAMPLE)

# ---------------- J03: v2 record formats / unsupported / truncated ----------------
c = "W3-J03"
add(c, "fmt00-raw-no-bump", "wire2", beef2([], [R(None, TX_MIN)]), wire2_ok(0, ["-"]), S96_TABLE)
add(c, "fmt01-table-order-idx-then-raw", "wire2", beef2([BUMP_A], [R(0, TX_MIN)]), wire2_ok(1, ["0"]), S96_TABLE)
# Prose reading (01 || rawTx || idx0): under the table-order reading (rows 59-60)
# the first raw byte (0x01) is the bump index varint and the remaining bytes parse
# as a version-0, 0-in, 0-out tx consuming the stream exactly: Ok idx=1.
prose = bytes.fromhex("0200beef") + b"\x00\x01" + b"\x01" + TX_MIN + b"\x00"
add(c, "fmt01-prose-order-under-table-reading", "wire2", prose, wire2_ok(0, ["1"]), S96_CONFLICT)
add(c, "fmt02-txid-only", "wire2", beef2([], [T(TXID_A)]), wire2_ok(0, ["T:" + TXID_A.hex()]), S96_TABLE)
add(c, "fmt02-truncated-31b", "wire2", bytes.fromhex("0200beef") + b"\x00\x01\x02" + TXID_A[:31], fail("Truncated"), S96_TABLE)
add(c, "fmt03-unsupported", "wire2", bytes.fromhex("0200beef") + b"\x00\x01\x03" + TX_MIN, fail("BadFormatFlag"), S96_EXHAUST)
add(c, "fmtff-unsupported", "wire2", bytes.fromhex("0200beef") + b"\x00\x01\xff" + TX_MIN, fail("BadFormatFlag"), S96_EXHAUST)
add(c, "fmt01-incomplete-idx-varint", "wire2", bytes.fromhex("0200beef") + b"\x00\x01\x01\xfd", fail("Truncated"), S96_TABLE)
add(c, "fmt01-nonminimal-idx-varint", "wire2",
    bytes.fromhex("0200beef") + b"\x00\x01\x01" + bytes.fromhex("fd0000") + TX_MIN, fail("NonMinimal"), S96_TABLE)
add(c, "fmt00-truncated-raw", "wire2", bytes.fromhex("0200beef") + b"\x00\x01\x00" + TX_MIN[:5], fail("Truncated"), S96_TABLE)
add(c, "second-record-fmt03", "wire2",
    bytes.fromhex("0200beef") + b"\x00\x02\x02" + TXID_A + b"\x03" + TX_MIN, fail("BadFormatFlag"), S96_EXHAUST)
add(c, "fmt02-txmin-txid", "wire2", beef2([], [T(sha256d(TX_MIN))]), wire2_ok(0, ["T:" + sha256d(TX_MIN).hex()]), S96_TABLE)
# Wave-4 additions (EMBER-SWEEP-4 section 5): table order 01||CompactSize(idx)||rawTx
# is the retained executable profile; line-58 prose order stays a source conflict.
add(c, "fmt01-two-records-exact-consumption", "wire2",
    beef2([], [R(0, TX_MIN), R(None, TX_MIN)]), wire2_ok(0, ["0", "-"]), S96_TABLE)
add(c, "fmt01-idx252-max-single-byte", "wire2",
    beef2([], [R(252, TX_MIN)]), wire2_ok(0, ["252"]), S96_TABLE)
add(c, "fmt01-idx253-minimal-fd-varint", "wire2",
    beef2([], [R(253, TX_MIN)]), wire2_ok(0, ["253"]), S96_TABLE)
_table1 = beef2([], [R(0, TX_MIN)])
add(c, "fmt01-table-order-canonical-reserialization", "wire2reser", _table1,
    wire2_ok(0, ["0"]) + f" reser={_table1.hex()}", S96_TABLE)
# Paired prose stream for idx=2/TX_MIN: under the table reading the first raw
# byte (0x01) becomes the index and the residue parses as a version-0 tx;
# canonical reserialization reproduces this stream, not the table encoding.
_prose2 = bytes.fromhex("0200beef") + b"\x00\x01" + b"\x01" + TX_MIN + b"\x02"
add(c, "fmt01-prose-paired-reserialization-under-table-reading", "wire2reser", _prose2,
    wire2_ok(0, ["1"]) + f" reser={_prose2.hex()}", S96_CONFLICT)

# ---------------- J04: tx byte consumption / exact-stream trailing ----------------
c = "W3-J04"
add(c, "tx-exact-ok", "tx", TX_M, f"TxOk version=3 in=1 out=1 locktime=0", S62_TABLE)
add(c, "tx-trailing-byte", "tx", TX_M + b"\x00", fail("Trailing"), S62_TABLE)
add(c, "tx-truncated-last-byte", "tx", TX_M[:-1], fail("Truncated"), S62_TABLE)
add(c, "txprefix-consumed-before-junk", "txprefix", TX_M + bytes.fromhex("deadbeef"),
    f"TxPrefixOk consumed={len(TX_M)} version=3 in=1 out=1 locktime=0", S62_TABLE)
add(c, "txprefix-consumed-exact", "txprefix", TX_M,
    f"TxPrefixOk consumed={len(TX_M)} version=3 in=1 out=1 locktime=0", S62_TABLE)
add(c, "v1-two-records-boundaries", "wire1", beef1([], [(TX_M, None), (TX_A, None)]), wire1_ok(0, [None, None]), S62_TABLE)
add(c, "v1-extra-byte-trailing", "wire1", beef1([], [(TX_M, None)]) + b"\x00", fail("Trailing"), S62_TABLE)
add(c, "v2-extra-byte-trailing", "wire2", beef2([], [R(None, TX_M)]) + b"\x00", fail("Trailing"), S96_TABLE)
add(c, "v2-txidonly-then-raw", "wire2", beef2([], [T(TXID_A), R(None, TX_M)]),
    wire2_ok(0, ["T:" + TXID_A.hex(), "-"]), S96_TABLE)
add(c, "tx-crafted-0out-ok", "tx", TX_CRAFT, "TxOk version=1 in=1 out=0 locktime=0", S62_TABLE)
add(c, "txprefix-crafted-consumed-54", "txprefix", TX_CRAFT + b"\xff\xee",
    "TxPrefixOk consumed=54 version=1 in=1 out=0 locktime=0", S62_TABLE)
add(c, "tx-empty-truncated", "tx", b"", fail("Truncated"), S62_TABLE)
add(c, "v1-two-minimal-records", "wire1", beef1([], [(TX_MIN, None), (TX_MIN, None)]), wire1_ok(0, [None, None]), S62_TABLE)

# ---------------- J05: dependency order / missing parent / shared ancestor ----------------
c = "W3-J05"
add(c, "valid-bumped-parent-chain", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)]),
    graph_ok(2, 1, 0, "GraphVerified"), S62_ORDER, VIEW_FULL)
add(c, "forward-ref-child-first", "graph2", beef2([BUMP_A], [R(None, TX_M), R(0, TX_A)]),
    fail("JGraph/MissingDependency"), S62_ORDER + "; " + S96_ORDER, VIEW_FULL)
add(c, "missing-parent-alone", "graph2", beef2([], [R(None, TX_M)]), fail("JGraph/MissingDependency"), S62_ORDER, VIEW_EMPTY)
add(c, "missing-parent-known-omitted", "graph2", beef2([], [R(None, TX_M)]),
    graph_ok(1, 0, 1, "GraphKnownAssumed"), S62_ORDER, VIEW_EMPTY, [TXID_A])
add(c, "shared-ancestor-two-children", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_MS)]),
    graph_ok(3, 1, 0, "GraphVerified"), S62_ORDER, VIEW_FULL)
add(c, "diamond-valid", "graph2", beef2([BUMP_P], [R(0, TX_P), R(None, TX_L), R(None, TX_RR), R(None, TX_S)]),
    graph_ok(4, 1, 0, "GraphVerified"), S62_ORDER, VIEW_D)
add(c, "diamond-missing-one-parent", "graph2", beef2([BUMP_P], [R(0, TX_P), R(None, TX_L), R(None, TX_S)]),
    fail("JGraph/MissingDependency"), S62_ORDER, VIEW_D)
add(c, "three-chain-valid", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_N)]),
    graph_ok(3, 1, 0, "GraphVerified"), S62_ORDER, VIEW_FULL)
add(c, "missing-middle-ancestor", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_N)]),
    fail("JGraph/MissingDependency"), S62_ORDER, VIEW_FULL)
add(c, "forward-ref-despite-known", "graph2", beef2([BUMP_A], [R(None, TX_M), R(0, TX_A)]),
    fail("JGraph/MissingDependency"), S62_ORDER, VIEW_FULL, [TXID_A])
add(c, "known-included-parent-no-agreement", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_N)]),
    graph_ok(3, 1, 0, "GraphVerified"), S62_ORDER, VIEW_FULL, [TXID_A])
add(c, "child-before-txidonly-parent", "graph2", beef2([], [R(None, TX_M), T(TXID_A)]),
    fail("JGraph/MissingDependency"), S96_ORDER, VIEW_EMPTY, [TXID_A])

# ---------------- J06: duplicate records / conflicting spends ----------------
c = "W3-J06"
add(c, "duplicate-raw-record", "graph2", beef2([BUMP_A], [R(0, TX_A), R(0, TX_A)]),
    fail("JGraph/DuplicateTxid"), S62_VALID, VIEW_FULL)
add(c, "duplicate-child-record", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_M)]),
    fail("JGraph/DuplicateTxid"), S62_VALID, VIEW_FULL)
add(c, "conflicting-siblings-same-outpoint", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_M2)]),
    fail("JGraph/ConflictingOutpoint"), S62_VALID, VIEW_FULL)
add(c, "same-tx-duplicate-input", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_DD)]),
    fail("JGraph/ConflictingOutpoint"), S62_VALID, VIEW_FULL)
add(c, "siblings-different-outpoints-ok", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_MS)]),
    graph_ok(3, 1, 0, "GraphVerified"), S62_VALID, VIEW_FULL)
add(c, "duplicate-txidonly-record", "graph2", beef2([], [T(TXID_A), T(TXID_A)]),
    fail("JGraph/DuplicateTxid"), S96_VALID, VIEW_EMPTY, [TXID_A])
add(c, "raw-then-txidonly-same-txid", "graph2", beef2([BUMP_A], [R(0, TX_A), T(TXID_A)]),
    fail("JGraph/DuplicateTxid"), S96_VALID, VIEW_FULL, [TXID_A])
add(c, "txidonly-then-raw-same-txid", "graph2", beef2([BUMP_A], [T(TXID_A), R(0, TX_A)]),
    fail("JGraph/DuplicateTxid"), S96_VALID, VIEW_FULL, [TXID_A])
add(c, "bumped-first-spender-then-conflict", "graph2", beef2([BUMP_A, BUMP_M], [R(0, TX_A), R(1, TX_M), R(None, TX_M2)]),
    fail("JGraph/ConflictingOutpoint"), S62_VALID, VIEW_FULL)
add(c, "conflict-after-valid-chain", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_N), R(None, TX_M2)]),
    fail("JGraph/ConflictingOutpoint"), S62_VALID, VIEW_FULL)
add(c, "duplicate-different-attachment", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_A)]),
    fail("JGraph/DuplicateTxid"), S62_VALID, VIEW_FULL)
add(c, "conflict-over-txidonly-parent", "graph2", beef2([], [T(TXID_A), R(None, TX_M), R(None, TX_M2)]),
    fail("JGraph/ConflictingOutpoint"), S96_VALID, VIEW_EMPTY, [TXID_A])

# ---------------- J07: parent exists, vout range / different output ----------------
c = "W3-J07"
add(c, "vout-eq-count-out-of-range", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_MB)]),
    fail("JGraph/OutOfRangeVout"), S62_VALID, VIEW_FULL)
add(c, "vout-u32max-out-of-range", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_MBIG)]),
    fail("JGraph/OutOfRangeVout"), S62_VALID, VIEW_FULL)
add(c, "vout1-different-output-in-range", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_MS)]),
    graph_ok(2, 1, 0, "GraphVerified"), S62_VALID, VIEW_FULL)
add(c, "vout0-boundary-in-range", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)]),
    graph_ok(2, 1, 0, "GraphVerified"), S62_VALID, VIEW_FULL)
add(c, "single-output-parent-vout1-oor", "graph2", beef2([BUMP_RROOT], [R(0, TX_RROOT), R(None, TX_CHILD_R1)]),
    fail("JGraph/OutOfRangeVout"), S62_VALID, VIEW_FULLR)
add(c, "single-output-parent-vout0-ok", "graph2", beef2([BUMP_RROOT], [R(0, TX_RROOT), R(None, TX_CHILD_R0)]),
    graph_ok(2, 1, 0, "GraphVerified"), S62_VALID, VIEW_FULLR)
add(c, "txidonly-parent-vout99-unchecked", "graph2", beef2([], [T(TXID_A), R(None, TX_CHILD99)]),
    graph_ok(2, 0, 1, "GraphKnownAssumed"), S96_VALID, VIEW_EMPTY, [TXID_A])
add(c, "missing-parent-precedes-range", "graph2", beef2([], [R(None, TX_F99)]),
    fail("JGraph/MissingDependency"), S62_VALID, VIEW_EMPTY)
add(c, "valid-then-oor-spend", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_MS), R(None, TX_MB)]),
    fail("JGraph/OutOfRangeVout"), S62_VALID, VIEW_FULL)
add(c, "atomic-oor-in-closure", "atomic", atomic(TXID_MB, beef2([BUMP_A], [R(0, TX_A), R(None, TX_MB)])),
    fail("OutOfRangeVout"), S95_STEP2, VIEW_FULL)
add(c, "atomic-vout1-in-closure-ok", "atomic", atomic(TXID_MS, beef2([BUMP_A], [R(0, TX_A), R(None, TX_MS)])),
    atomic_ok(2, 1, 0, "AtomicVerified", TXID_MS), S95_STEP2, VIEW_FULL)

# ---------------- J08: TXID-only matching/absent/mismatched knowledge ----------------
c = "W3-J08"
add(c, "txidonly-matching-known", "graph2", beef2([], [T(TXID_A), R(None, TX_M)]),
    graph_ok(2, 0, 1, "GraphKnownAssumed"), S96_VALID, VIEW_EMPTY, [TXID_A])
add(c, "txidonly-absent-known", "graph2", beef2([], [T(TXID_A), R(None, TX_M)]),
    fail("JGraph/MissingDependency"), S96_VALID, VIEW_EMPTY, [])
add(c, "txidonly-mismatched-known", "graph2", beef2([], [T(TXID_A), R(None, TX_M)]),
    fail("JGraph/MissingDependency"), S96_VALID, VIEW_EMPTY, [FORGED])
add(c, "txidonly-alone-matching", "graph2", beef2([], [T(TXID_A)]),
    graph_ok(1, 0, 1, "GraphKnownAssumed"), S96_VALID, VIEW_EMPTY, [TXID_A])
add(c, "txidonly-alone-absent", "graph2", beef2([], [T(TXID_A)]),
    fail("JGraph/MissingDependency"), S96_VALID, VIEW_EMPTY, [])
add(c, "omitted-parent-known", "graph2", beef2([], [R(None, TX_M)]),
    graph_ok(1, 0, 1, "GraphKnownAssumed"), S96_VALID, VIEW_EMPTY, [TXID_A])
add(c, "omitted-parent-wrong-known", "graph2", beef2([], [R(None, TX_M)]),
    fail("JGraph/MissingDependency"), S96_VALID, VIEW_EMPTY, [TXID_M])
add(c, "included-parent-known-not-counted", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)]),
    graph_ok(2, 1, 0, "GraphVerified"), S96_VALID, VIEW_FULL, [TXID_A])
add(c, "txidonly-ancestor-deep-chain", "graph2", beef2([], [T(TXID_A), R(None, TX_M), R(None, TX_N)]),
    graph_ok(3, 0, 1, "GraphKnownAssumed"), S96_VALID, VIEW_EMPTY, [TXID_A])
add(c, "atomic-txidonly-matching", "atomic", atomic(TXID_M, beef2([], [T(TXID_A), R(None, TX_M)])),
    atomic_ok(2, 0, 1, "AtomicStructural", TXID_M), S95_STEP2 + "; " + S96_VALID, VIEW_EMPTY, [TXID_A])
add(c, "atomic-txidonly-absent", "atomic", atomic(TXID_M, beef2([], [T(TXID_A), R(None, TX_M)])),
    fail("MissingDependency"), S95_STEP2 + "; " + S96_VALID, VIEW_EMPTY, [])
add(c, "txidonly-extra-known-entries", "graph2", beef2([], [T(TXID_A), R(None, TX_M)]),
    graph_ok(2, 0, 1, "GraphKnownAssumed"), S96_VALID, VIEW_EMPTY, [TXID_A, FORGED])

# ---------------- J09: atomic prefix/subject/embedded version/malformed ----------------
c = "W3-J09"
add(c, "atomic-v2-inner-valid", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    atomic_ok(2, 1, 0, "AtomicVerified", TXID_M), S95_HEAD, VIEW_FULL)
add(c, "atomic-v1-inner-valid", "atomic", atomic(TXID_M, beef1([BUMP_A], [(TX_A, 0), (TX_M, None)])),
    atomic_ok(2, 1, 0, "AtomicVerified", TXID_M), S95_HEAD, VIEW_FULL)
add(c, "atomic-bad-prefix", "atomic", b"\x01\x01\x01\x02" + TXID_M + beef2([], [R(None, TX_M)]),
    fail("BadPrefix"), S95_HEAD, VIEW_EMPTY)
add(c, "atomic-35-bytes-truncated", "atomic", b"\x01\x01\x01\x01" + TXID_M[:31], fail("Truncated"), S95_HEAD, VIEW_EMPTY)
add(c, "atomic-36-bytes-no-inner", "atomic", b"\x01\x01\x01\x01" + TXID_M, fail("Inner/Truncated"), S95_HEAD, VIEW_EMPTY)
add(c, "atomic-inner-version03", "atomic", atomic(TXID_M, bytes.fromhex("0300beef0000")), fail("Inner/BadVersion"), S95_HEAD, VIEW_EMPTY)
add(c, "atomic-inner-is-rawtx", "atomic", atomic(TXID_M, TX_M), fail("Inner/BadVersion"), S95_HEAD, VIEW_EMPTY)
add(c, "atomic-subject-absent-ee", "atomic", atomic(EE32, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    fail("MissingSubject"), S95_ERR, VIEW_FULL)
add(c, "atomic-subject-reversed-order", "atomic", atomic(TXID_M[::-1], beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    fail("MissingSubject"), S95_HEAD, VIEW_FULL)
add(c, "atomic-3bytes-truncated", "atomic", b"\x01\x01\x01", fail("Truncated"), S95_HEAD, VIEW_EMPTY)
add(c, "atomic-empty-truncated", "atomic", b"", fail("Truncated"), S95_HEAD, VIEW_EMPTY)
# Sweep 8 S01 decision: BRC-95 pin (sha256 fd78fbab... in brc-coverage.json)
# names only MissingSubject/UnrelatedTransactions; trailing attribution is
# local policy. Parse lane unwraps wire Trailing to Atomic Trailing{}
# (atomic_beef.bend atomic_error_of_wire), pinned by law
# w6f_beef_atomic_parse_trailing and Wave-6 F03-07/CLI-F03. Inner/Trailing
# is the typed-serializer lane only (F02-11, atomic_serialize.inner).
add(c, "atomic-inner-trailing", "atomic", atomic(TXID_M, beef2([], [R(None, TX_M)]) + b"\x00"),
    fail("Trailing"), S95_HEAD, VIEW_EMPTY)
add(c, "atomic-inner-bad-format", "atomic",
    atomic(TXID_M, bytes.fromhex("0200beef") + b"\x00\x01\x03" + TX_MIN), fail("Inner/BadFormatFlag"), S95_HEAD, VIEW_EMPTY)

# ---------------- J10: missing/altered/unrelated subject vs valid closure ----------------
c = "W3-J10"
add(c, "valid-closure-anchor", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    atomic_ok(2, 1, 0, "AtomicVerified", TXID_M), S95_STEP2, VIEW_FULL)
add(c, "missing-subject-ee", "atomic", atomic(EE32, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    fail("MissingSubject"), S95_ERR, VIEW_FULL)
add(c, "altered-subject-other-txid", "atomic", atomic(TXID_M2, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    fail("MissingSubject"), S95_ERR, VIEW_FULL)
add(c, "subject-is-ancestor-descendant-extra", "atomic", atomic(TXID_A, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    fail("UnrelatedTransaction"), S95_INCL, VIEW_FULL)
add(c, "unrelated-u-extra-record", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(None, TX_U), R(0, TX_A), R(None, TX_M)])),
    fail("UnrelatedTransaction"), S95_INCL, VIEW_FULL)
add(c, "missing-ancestor-in-closure", "atomic", atomic(TXID_M, beef2([], [R(None, TX_M)])),
    fail("MissingDependency"), S95_STEP2, VIEW_EMPTY)
add(c, "missing-ancestor-covered-by-known", "atomic", atomic(TXID_M, beef2([], [R(None, TX_M)])),
    atomic_ok(1, 0, 0, "AtomicStructural", TXID_M), S95_STEP2, VIEW_EMPTY, [TXID_A])
add(c, "diamond-closure-valid", "atomic", atomic(TXID_S, beef2([BUMP_P], [R(0, TX_P), R(None, TX_L), R(None, TX_RR), R(None, TX_S)])),
    atomic_ok(4, 1, 0, "AtomicVerified", TXID_S), S95_STEP2, VIEW_D)
add(c, "diamond-missing-parent-record", "atomic", atomic(TXID_S, beef2([BUMP_P], [R(0, TX_P), R(None, TX_L), R(None, TX_S)])),
    fail("MissingDependency"), S95_STEP2, VIEW_D)
add(c, "descendant-extra-record", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_N)])),
    fail("UnrelatedTransaction"), S95_INCL, VIEW_FULL)
add(c, "reversed-record-order", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(None, TX_M), R(0, TX_A)])),
    fail("MissingDependency"), S95_STEP2, VIEW_FULL)
add(c, "duplicate-record-in-atomic", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_M)])),
    fail("DuplicateTxid"), S95_ERR, VIEW_FULL)

# ---------------- J11: valid proof wrong tx / mismatched proof index ----------------
c = "W3-J11"
S_BUMP = "BRC-0062-R014 lines 178-182; ReferenceRepos/BRCs/transactions/0062.md"
add(c, "correct-bump-anchor", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)]),
    graph_ok(2, 1, 0, "GraphVerified"), S_BUMP, VIEW_FULL)
add(c, "bump-for-other-tx", "graph2", beef2([BUMP_A], [R(0, TX_M)]),
    fail("JGraph/BumpMissingTxid"), S_BUMP, VIEW_FULL)
add(c, "bump-index-5-of-1", "graph2", beef2([BUMP_M], [R(5, TX_M)]),
    fail("JGraph/BumpIndex"), S_BUMP, VIEW_FULL)
add(c, "swapped-bump-indexes", "graph2", beef2([BUMP_A, BUMP_M], [R(1, TX_A), R(0, TX_M)]),
    fail("JGraph/BumpMissingTxid"), S_BUMP, VIEW_FULL)
add(c, "correct-indexes-multi-bump", "graph2", beef2([BUMP_A, BUMP_M], [R(0, TX_A), R(1, TX_M)]),
    graph_ok(2, 2, 0, "GraphVerified"), S_BUMP, VIEW_FULL)
add(c, "bump-root-vs-header-root-mismatch", "graph2", beef2([BUMP_A, BUMP_M], [R(0, TX_A), R(1, TX_M)]),
    fail("JGraph/Spv/RootMismatch"), S_BUMP, VIEW_BADROOT)
add(c, "unmarked-leaf-flag1", "graph2", beef2([BUMP_M_UNMARKED], [R(0, TX_M)]),
    fail("JGraph/BumpMissingTxid"), S_BUMP, VIEW_FULL)
add(c, "broken-header-link", "graph2", beef2([BUMP_M], [R(0, TX_M)]),
    fail("JGraph/Spv/BrokenLink"), S_BUMP, VIEW_BADLINK)
add(c, "atomic-bump-for-wrong-tx", "atomic", atomic(TXID_M, beef2([BUMP_FORGED], [R(0, TX_M)])),
    fail("Graph/BumpMissingTxid"), S_BUMP + "; " + S95_HEAD, VIEW_FULL)
add(c, "atomic-mismatched-proof-index", "atomic", atomic(TXID_M, beef2([BUMP_A, BUMP_M], [R(0, TX_A), R(5, TX_M)])),
    fail("Graph/BumpIndex"), S_BUMP + "; " + S95_HEAD, VIEW_FULL)
add(c, "bump-valid-no-trusted-anchor", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)]),
    graph_ok(2, 0, 0, "GraphUntrustedAnchor"), S_BUMP, VIEW_NOANCHOR)
add(c, "parent-proof-on-child-record", "graph2", beef2([BUMP_M], [R(0, TX_N)]),
    fail("JGraph/BumpMissingTxid"), S_BUMP, VIEW_FULL)

# ---------------- J12: extra unrelated record general vs atomic ----------------
c = "W3-J12"
add(c, "general-extra-mined-root-ok", "graph2", beef2([BUMP_A, BUMP_RROOT], [R(0, TX_A), R(None, TX_M), R(1, TX_RROOT)]),
    graph_ok(3, 2, 0, "GraphVerified"), S96_MULTI, VIEW_FULLR)
add(c, "atomic-extra-mined-root-reject", "atomic", atomic(TXID_M, beef2([BUMP_A, BUMP_RROOT], [R(0, TX_A), R(None, TX_M), R(1, TX_RROOT)])),
    fail("UnrelatedTransaction"), S95_INCL, VIEW_FULLR)
add(c, "general-valid-chain-ok", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)]),
    graph_ok(2, 1, 0, "GraphVerified"), S62_TABLE, VIEW_FULL)
add(c, "atomic-valid-chain-ok", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M)])),
    atomic_ok(2, 1, 0, "AtomicVerified", TXID_M), S95_INCL, VIEW_FULL)
add(c, "general-terminated-chain-ok", "graph2", beef2([BUMP_U], [R(0, TX_U), R(None, TX_MU)]),
    graph_ok(2, 1, 0, "GraphVerified"), S62_VALID, VIEW_U)
add(c, "atomic-terminated-chain-ok", "atomic", atomic(TXID_MU, beef2([BUMP_U], [R(0, TX_U), R(None, TX_MU)])),
    atomic_ok(2, 1, 0, "AtomicVerified", TXID_MU), S95_STEP2, VIEW_U)
add(c, "general-conflicting-companion-reject", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_M2)]),
    fail("JGraph/ConflictingOutpoint"), S62_VALID, VIEW_FULL)
add(c, "atomic-conflicting-companion-reject", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_M2)])),
    fail("Graph/ConflictingOutpoint"), S95_INCL, VIEW_FULL)
add(c, "general-diamond-ok", "graph2", beef2([BUMP_P], [R(0, TX_P), R(None, TX_L), R(None, TX_RR), R(None, TX_S)]),
    graph_ok(4, 1, 0, "GraphVerified"), S96_MULTI, VIEW_D)
add(c, "atomic-diamond-ok", "atomic", atomic(TXID_S, beef2([BUMP_P], [R(0, TX_P), R(None, TX_L), R(None, TX_RR), R(None, TX_S)])),
    atomic_ok(4, 1, 0, "AtomicVerified", TXID_S), S95_STEP2, VIEW_D)
add(c, "general-extra-known-root-ok", "graph2", beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_FROOT)]),
    graph_ok(3, 1, 1, "GraphKnownAssumed"), S96_MULTI, VIEW_FULL, [FORGED])
add(c, "atomic-extra-known-root-reject", "atomic", atomic(TXID_M, beef2([BUMP_A], [R(0, TX_A), R(None, TX_M), R(None, TX_FROOT)])),
    fail("UnrelatedTransaction"), S95_INCL, VIEW_FULL, [FORGED])


def main():
    for card, rows in CARDS.items():
        path = HERE / f"{card}.jsonl"
        path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows), encoding="utf-8", newline="\n")
        canon = {json.dumps({k: v for k, v in r.items() if k not in ("id", "scenario", "source")}, sort_keys=True) for r in rows}
        print(f"{card}: rows={len(rows)} distinct={len(canon)} -> {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
