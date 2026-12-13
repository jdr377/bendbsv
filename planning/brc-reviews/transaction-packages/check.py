"""Independent offline witnesses for bsv-av1e.12 (BRC-62, BRC-95, BRC-96).

Constructs a synthetic signed transaction package from pure Python stdlib
(secp256k1/RFC-6979 BIP-143, BRC-74 BUMP, PoW headers) plus single-fact package
mutations, verifies BRC-62/95/96 spec pins, tests the BRC-96 format-01 table vs
prose byte-order ambiguity with independent bytes, and asserts exact C/JS parity
against a built BendBSV consumer prefix.
"""
from hashlib import sha256
import hmac
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

# --- Pure Python secp256k1 / RFC-6979 / BIP-143 ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


def sha256d(data: bytes) -> bytes:
    return sha256(sha256(data).digest()).digest()


def hash160(data: bytes) -> bytes:
    import hashlib
    return hashlib.new("ripemd160", sha256(data).digest()).digest()


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mul(k: int, pt):
    k %= N
    if k == 0 or pt is None:
        return None
    acc = None
    addend = pt
    while k:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def sec_compressed(pt) -> bytes:
    x, y = pt
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def rfc6979_k(priv: int, z_bytes: bytes) -> int:
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(z_bytes, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, sha256).digest()
    v = hmac.new(k, v, sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, sha256).digest()
    v = hmac.new(k, v, sha256).digest()
    while True:
        v = hmac.new(k, v, sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", sha256).digest()
        v = hmac.new(k, v, sha256).digest()


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def ecdsa_sign_der_low_s(priv: int, digest32: bytes) -> bytes:
    z = int.from_bytes(digest32, "big")
    k = rfc6979_k(priv, digest32)
    r = scalar_mul(k, G)[0] % N
    s = (pow(k, N - 2, N) * (z + r * priv)) % N
    if s > N // 2:
        s = N - s
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def pushdata(b: bytes) -> bytes:
    assert len(b) < 76
    return bytes([len(b)]) + b


def p2pkh_lock(pub33: bytes) -> bytes:
    return b"\x76\xa9\x14" + hash160(pub33) + b"\x88\xac"


def serialize_tx(version: int, inputs, outputs, locktime: int) -> bytes:
    out = version.to_bytes(4, "little") + varint(len(inputs))
    for txid, vout, script, seq in inputs:
        out += txid + vout.to_bytes(4, "little") + varint(len(script)) + script + seq.to_bytes(4, "little")
    out += varint(len(outputs))
    for sats, script in outputs:
        out += sats.to_bytes(8, "little") + varint(len(script)) + script
    return out + locktime.to_bytes(4, "little")


def bip143_sighash(version, inputs, outputs, locktime, idx, script_code, src_sats, sighash_type=0x41) -> bytes:
    prevouts = b"".join(txid + vout.to_bytes(4, "little") for txid, vout, _, _ in inputs)
    seqs = b"".join(seq.to_bytes(4, "little") for _, _, _, seq in inputs)
    outs = b"".join(sats.to_bytes(8, "little") + varint(len(sc)) + sc for sats, sc in outputs)
    txid, vout, _, seq = inputs[idx]
    pre = (
        version.to_bytes(4, "little")
        + sha256d(prevouts)
        + sha256d(seqs)
        + txid + vout.to_bytes(4, "little")
        + varint(len(script_code)) + script_code
        + src_sats.to_bytes(8, "little")
        + seq.to_bytes(4, "little")
        + sha256d(outs)
        + locktime.to_bytes(4, "little")
        + sighash_type.to_bytes(4, "little")
    )
    return sha256d(pre)


def sign_p2pkh_tx(priv: int, inputs_meta, outputs, locktime=0, version=2) -> bytes:
    """inputs_meta: list of (prev_txid, vout, seq, src_sats, src_lock)."""
    pub = sec_compressed(scalar_mul(priv, G))
    base_inputs = [(txid, vout, b"", seq) for txid, vout, seq, _, _ in inputs_meta]
    signed_inputs = []
    for i, (txid, vout, seq, src_sats, src_lock) in enumerate(inputs_meta):
        digest = bip143_sighash(version, base_inputs, outputs, locktime, i, src_lock, src_sats, 0x41)
        sig = ecdsa_sign_der_low_s(priv, digest) + b"\x41"
        signed_inputs.append((txid, vout, pushdata(sig) + pushdata(pub), seq))
    return serialize_tx(version, signed_inputs, outputs, locktime)


def build_bump_1leaf(height: int, txid: bytes) -> bytes:
    return varint(height) + bytes([1, 1, 0, 2]) + txid


def build_bump_2leaf(height: int, txid_left: bytes, sibling_right: bytes) -> bytes:
    return varint(height) + bytes([1, 2, 0, 2]) + txid_left + bytes([1, 0]) + sibling_right


def compact_target(bits: int) -> int:
    exp = bits >> 24
    mant = bits & 0x7FFFFF
    return mant << (8 * (exp - 3)) if exp >= 3 else mant >> (8 * (3 - exp))


def mine_header(prev_id: bytes, merkle_root: bytes, timestamp: int, bits: int = 0x207FFFFF):
    target = compact_target(bits)
    prefix = (1).to_bytes(4, "little") + prev_id + merkle_root + timestamp.to_bytes(4, "little") + bits.to_bytes(4, "little")
    for nonce in range(100000):
        hdr = prefix + nonce.to_bytes(4, "little")
        h = sha256d(hdr)
        if int.from_bytes(h, "little") <= target:
            return hdr, h
    raise RuntimeError("failed to mine header")


def beef_v1(bumps, records) -> bytes:
    """records: list of (raw_tx, bump_idx_or_None)."""
    out = bytes.fromhex("0100beef") + varint(len(bumps)) + b"".join(bumps) + varint(len(records))
    for raw, bidx in records:
        out += raw + (b"\x01" + varint(bidx) if bidx is not None else b"\x00")
    return out


def beef_v2_table(bumps, records) -> bytes:
    """BRC-96 table order: 00||raw, 01||bumpIndex||raw, 02||txid32."""
    out = bytes.fromhex("0200beef") + varint(len(bumps)) + b"".join(bumps) + varint(len(records))
    for kind, payload, bidx in records:
        if kind == 0:
            out += b"\x00" + payload
        elif kind == 1:
            out += b"\x01" + varint(bidx) + payload
        elif kind == 2:
            out += b"\x02" + payload
        else:
            raise ValueError(kind)
    return out


def beef_v2_prose_format01(bumps, raw_with_bump, bidx, unmined_raw) -> bytes:
    """BRC-96 line-58 prose reading: 01 || rawTx || bumpIndex (raw followed by index)."""
    return (
        bytes.fromhex("0200beef")
        + varint(len(bumps)) + b"".join(bumps)
        + varint(2)
        + b"\x01" + raw_with_bump + varint(bidx)
        + b"\x00" + unmined_raw
    )


def wrap_atomic(subject_txid: bytes, inner_beef: bytes) -> bytes:
    return bytes([1, 1, 1, 1]) + subject_txid + inner_beef


def check_pins():
    cov = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    found = {}
    for s in cov["standards"]:
        if s["number"] in (62, 95, 96):
            raw = (ROOT / s["path"]).read_bytes()
            assert s["sha256"] in {sha256(raw).hexdigest(), sha256(raw.replace(b"\r\n", b"\n")).hexdigest()}
            found[s["number"]] = True
    assert len(found) == 3


def generate_vectors():
    check_pins()
    priv_a = 0x22
    priv_b = 0x33
    pub_a = sec_compressed(scalar_mul(priv_a, G))
    pub_b = sec_compressed(scalar_mul(priv_b, G))
    lock_a = p2pkh_lock(pub_a)
    lock_b = p2pkh_lock(pub_b)

    # Mined parent A (2 outputs: 10000 sats to A, 6000 sats to B)
    parent_a = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x01", 0xFFFFFFFF)],
        [(10000, lock_a), (6000, lock_b)],
        0,
    )
    txid_a = sha256d(parent_a)

    # Second mined independent root R (1 output: 8000 sats to B) in block 1001
    root_r = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x02", 0xFFFFFFFF)],
        [(8000, lock_b)],
        0,
    )
    txid_r = sha256d(root_r)

    # Signed child C spending A:0 -> 9500 sats to B (fee 500)
    child_c = sign_p2pkh_tx(priv_a, [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)])
    txid_c = sha256d(child_c)

    # Conflicting sibling child C2 also spending A:0 -> 9400 sats to B (fee 600)
    child_c2 = sign_p2pkh_tx(priv_a, [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9400, lock_b)])

    # Same-tx duplicate spend: spends A:0 twice -> 19500 sats to B
    dup_in_tx = sign_p2pkh_tx(
        priv_a,
        [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a), (txid_a, 0, 0xFFFFFFFF, 10000, lock_a)],
        [(19500, lock_b)],
    )
    txid_dup_in = sha256d(dup_in_tx)

    # BUMP for A at height 1000 (2 leaves) and BUMP for R at height 1001 (1 leaf)
    sib = sha256d(b"brc-62-95-96-sibling")
    bump_a = build_bump_2leaf(1000, txid_a, sib)
    root_1000 = sha256d(txid_a + sib)
    bump_r = build_bump_1leaf(1001, txid_r)
    root_1001 = txid_r

    hdr_1000, id_1000 = mine_header(b"\x00" * 32, root_1000, 1700010000)
    hdr_1001, id_1001 = mine_header(id_1000, root_1001, 1700010600)

    # 1. Valid BRC-62 V1 and BRC-96 V2 (table order) + Atomic V1/V2
    v1_ok = beef_v1([bump_a], [(parent_a, 0), (child_c, None)])
    v2_ok = beef_v2_table([bump_a], [(1, parent_a, 0), (0, child_c, None)])
    atomic_v1_ok = wrap_atomic(txid_c, v1_ok)
    atomic_v2_ok = wrap_atomic(txid_c, v2_ok)

    # 2. BRC-96 format-01 prose reading (01 || rawTx || bumpIndex)
    v2_prose_fmt01 = beef_v2_prose_format01([bump_a], parent_a, 0, child_c)
    atomic_prose_fmt01 = wrap_atomic(txid_c, v2_prose_fmt01)

    # 3. Missing parent (child C alone)
    v2_missing_parent = beef_v2_table([], [(0, child_c, None)])
    atomic_missing_parent = wrap_atomic(txid_c, v2_missing_parent)

    # 4. Out-of-order / forward reference ([child C, parent A])
    v2_forward_ref = beef_v2_table([bump_a], [(0, child_c, None), (1, parent_a, 0)])
    atomic_forward_ref = wrap_atomic(txid_c, v2_forward_ref)

    # 5. Duplicate txid ([parent A, parent A, child C])
    v2_dup_txid = beef_v2_table([bump_a], [(1, parent_a, 0), (1, parent_a, 0), (0, child_c, None)])

    # 6. Duplicate spends (same-tx and cross-tx)
    v2_dup_spend_same = beef_v2_table([bump_a], [(1, parent_a, 0), (0, dup_in_tx, None)])
    atomic_dup_spend_same = wrap_atomic(txid_dup_in, v2_dup_spend_same)
    v2_dup_spend_cross = beef_v2_table([bump_a], [(1, parent_a, 0), (0, child_c, None), (0, child_c2, None)])

    # 7. Unrelated record: multi-root BEEF [parent A (bump 0), root R (bump 1), child C]
    v2_multi_root = beef_v2_table([bump_a, bump_r], [(1, parent_a, 0), (1, root_r, 1), (0, child_c, None)])
    atomic_unrelated = wrap_atomic(txid_c, v2_multi_root)

    # 8. Wrong subject (subject=parent A while child C is also present -> UnrelatedTransaction)
    #    and missing subject (unknown 32-byte subject -> MissingSubject)
    atomic_wrong_subject = wrap_atomic(txid_a, v2_ok)
    missing_subj = bytes([0xEE]) * 32
    atomic_missing_subject = wrap_atomic(missing_subj, v2_ok)

    # 9. BRC-96 txid-only (format 02): [TxidOnly(A), child C] + raw parent BEEF for merge upgrade
    v2_txid_only = beef_v2_table([], [(2, txid_a, None), (0, child_c, None)])
    atomic_txid_only = wrap_atomic(txid_c, v2_txid_only)
    v2_parent_only = beef_v2_table([bump_a], [(1, parent_a, 0)])

    # 10. Mixed anchored + txid-only agreement Atomic BEEF (for Atomic.verify_atomic & CLI)
    #     Child M spends A:0 (BUMP-anchored) and R:0 (txid-only agreement, known=[txid_r])
    mixed_child = sign_p2pkh_tx(
        priv_a,
        [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)],
        [(9000, lock_b)],
    )
    # Build an unsigned-script 2-input raw tx spending A:0 and R:0 for Atomic graph/closure lane
    mixed_raw = serialize_tx(
        2,
        [
            (txid_a, 0, b"", 0xFFFFFFFF),
            (txid_r, 0, b"", 0xFFFFFFFF),
        ],
        [(17000, lock_b)],
        0,
    )
    txid_mixed = sha256d(mixed_raw)
    atomic_mixed_agr = wrap_atomic(
        txid_mixed,
        beef_v2_table([bump_a], [(1, parent_a, 0), (2, txid_r, None), (0, mixed_raw, None)]),
    )

    return {
        "hdr_1000": hdr_1000,
        "id_1000": id_1000,
        "hdr_1001": hdr_1001,
        "id_1001": id_1001,
        "txid_a": txid_a,
        "txid_r": txid_r,
        "txid_c": txid_c,
        "missing_subj": missing_subj,
        "v1_ok": v1_ok,
        "v2_ok": v2_ok,
        "atomic_v1_ok": atomic_v1_ok,
        "atomic_v2_ok": atomic_v2_ok,
        "v2_prose_fmt01": v2_prose_fmt01,
        "atomic_prose_fmt01": atomic_prose_fmt01,
        "v2_missing_parent": v2_missing_parent,
        "atomic_missing_parent": atomic_missing_parent,
        "v2_forward_ref": v2_forward_ref,
        "atomic_forward_ref": atomic_forward_ref,
        "v2_dup_txid": v2_dup_txid,
        "v2_dup_spend_same": v2_dup_spend_same,
        "atomic_dup_spend_same": atomic_dup_spend_same,
        "v2_dup_spend_cross": v2_dup_spend_cross,
        "v2_multi_root": v2_multi_root,
        "atomic_unrelated": atomic_unrelated,
        "atomic_wrong_subject": atomic_wrong_subject,
        "atomic_missing_subject": atomic_missing_subject,
        "v2_txid_only": v2_txid_only,
        "atomic_txid_only": atomic_txid_only,
        "v2_parent_only": v2_parent_only,
        "atomic_mixed_agr": atomic_mixed_agr,
        "txid_mixed": txid_mixed,
    }


def spv_package_fixture_rows():
    v = generate_vectors()
    view = {
        "base_height": "1000",
        "anchor": {"height": "1000", "id": v["id_1000"].hex()},
        "headers_hex": [v["hdr_1000"].hex(), v["hdr_1001"].hex()],
    }
    pol = {"budget": 200, "chronicle": False, "minimum_tx_fee": "1", "finality": None}
    src = {
        "protocols": "BRC-62, BRC-95, BRC-96",
        "oracle": "Independent Python stdlib wire serialization, SHA-256d, BIP-143/RFC-6979, and BRC-96 table-vs-prose comparison",
    }
    return [
        {
            "id": "pkg-brc96-prose-fmt01-reject",
            "mode": "beef",
            "bytes": v["v2_prose_fmt01"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"error": "WireFailure"},
            "source": {**src, "note": "BRC-96 line-58 prose order (01 || rawTx || bumpIndex) fails checked V2 wire parse; table order (01 || bumpIndex || rawTx) is required."},
        },
        {
            "id": "pkg-atomic-unrelated-second-root-reject",
            "mode": "atomic",
            "bytes": v["atomic_unrelated"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"error": "AtomicFailure"},
            "source": {**src, "note": "A second valid BUMP-anchored root in Atomic BEEF is outside subject closure and rejects."},
        },
        {
            "id": "pkg-beef-multi-root-ok",
            "mode": "beef",
            "bytes": v["v2_multi_root"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"txid": v["txid_c"].hex(), "total_fee": "500"},
            "source": {**src, "note": "The exact same multi-root V2 BEEF accepted under bare BEEF mode (BRC-96 multi-root)."},
        },
        {
            "id": "pkg-atomic-wrong-subject-reject",
            "mode": "atomic",
            "bytes": v["atomic_wrong_subject"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"error": "AtomicFailure"},
            "source": {**src, "note": "Naming the mined parent as Atomic subject leaves the child record outside closure."},
        },
        {
            "id": "pkg-atomic-missing-subject-reject",
            "mode": "atomic",
            "bytes": v["atomic_missing_subject"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"error": "AtomicFailure"},
            "source": {**src, "note": "Naming an absent 32-byte TXID as Atomic subject rejects with MissingSubject."},
        },
        {
            "id": "pkg-beef-forward-ref-reject",
            "mode": "beef",
            "bytes": v["v2_forward_ref"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"error": "MissingParentOutput"},
            "source": {**src, "note": "Child serialized before parent violates topological prefix order."},
        },
        {
            "id": "pkg-beef-dup-spend-cross-tx-reject",
            "mode": "beef",
            "bytes": v["v2_dup_spend_cross"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"error": "GraphFailure/ConflictingOutpoint"},
            "source": {**src, "note": "Two sibling transactions spending the same parent outpoint reject with ConflictingOutpoint."},
        },
        {
            "id": "pkg-atomic-txid-only-absent-agreement-reject",
            "mode": "atomic",
            "bytes": v["atomic_txid_only"].hex(),
            "view": view,
            "policy": pol,
            "expected": {"error": "MissingParentOutput"},
            "source": {**src, "note": "Format-02 txid-only parent fails closed in production SPV (known=empty)."},
        },
    ]


def atomic_mixed_fixture_row():
    """Retained wire/atomic.jsonl row proving mixed anchored + txid-only agreement is never AtomicVerified."""
    pins = json.loads((ROOT / "conformance/fixtures/wire/pins.json").read_text(encoding="utf-8"))
    txid_u = bytes.fromhex(pins["TXID_U"])
    txid_a = bytes.fromhex(pins["TXID_A"])
    # Parent U (same raw bytes as atomic-termination in atomic.jsonl, version=7)
    parent_u = serialize_tx(
        7,
        [(bytes([0x63]) * 32, 0, b"", 0xFFFFFFFF)],
        [(7, bytes([0xBB]) * 34)],
        0,
    )
    assert sha256d(parent_u) == txid_u
    bump_u = build_bump_1leaf(3000, txid_u)
    # Mixed subject spending U:0 (BUMP-anchored at 3000) and A:0 (format-02 txid-only in known)
    mixed_tx = serialize_tx(
        9,
        [(txid_u, 0, b"", 0xFFFFFFFF), (txid_a, 0, b"", 0xFFFFFFFF)],
        [(10, bytes([0xBB]) * 34)],
        0,
    )
    txid_mixed = sha256d(mixed_tx)
    atomic_bytes = wrap_atomic(
        txid_mixed,
        beef_v2_table([bump_u], [(1, parent_u, 0), (2, txid_a, None), (0, mixed_tx, None)]),
    )
    return {
        "id": "atomic-mixed-anchored-agreement-not-verified",
        "capability": "atomic-lane",
        "input": {"atomic": atomic_bytes.hex()},
        "context": {"view": "u", "known": [txid_a.hex()], "linkage": True},
        "expected": {"kind": "outcome", "n_records": 3, "n_anchored": 1, "n_agreement": 1, "status": "AtomicStructural"},
        "source": {
            "name": "Atomic BEEF (BRC-0095 / BRC-0096) mixed-branch soundness vector",
            "revision": "spec BRC-0095, BRC-0096; bsv-av1e.12",
            "oracle": "Independent Python SHA-256d and mixed anchored+txid-only closure semantics",
            "note": "One BUMP-anchored parent plus one known txid-only parent must never produce AtomicVerified.",
        },
    }


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--emit-spv-fixtures":
        for row in spv_package_fixture_rows():
            print(json.dumps(row, separators=(",", ":")))
        return
    if len(sys.argv) == 2 and sys.argv[1] == "--emit-atomic-fixture":
        print(json.dumps(atomic_mixed_fixture_row(), separators=(",", ":")))
        return

    prefix = Path(sys.argv[1]).resolve()
    js = prefix / "js/esm"
    c = prefix / "c"
    data = generate_vectors()
    node = sys.argv[2] if len(sys.argv) > 2 else "node"

    def native(path):
        if node.endswith(".exe"):
            return subprocess.check_output(["wslpath", "-w", str(path)], text=True).strip()
        return str(path)

    js_out = subprocess.check_output(
        [node, native(HERE / "consumer.mjs"), native(js)],
        input=json.dumps({k: v.hex() for k, v in data.items()}),
        text=True,
    )
    with tempfile.TemporaryDirectory() as td:
        generated = Path(td) / "vectors.h"
        generated.write_text(
            "".join(
                f"static const unsigned char {k}[] = {{" + ",".join(map(str, v)) + "};\n"
                for k, v in data.items()
            ),
            encoding="utf-8",
        )
        exe = Path(td) / "consumer"
        subprocess.run(
            [
                "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
                "-I", td, "-I", c / "include",
                HERE / "consumer.c", c / "lib/libbendbsv.a", "-pthread", "-o", exe,
            ],
            check=True,
        )
        c_out = subprocess.check_output(
            [exe, c / "libexec/bendbsv-worker"],
            text=True,
        )
    assert c_out == js_out, f"C/JS mismatch:\nC:\n{c_out}\nJS:\n{js_out}"
    print(c_out, end="")
    print("TRANSACTION_PACKAGES_PARITY_OK")


if __name__ == "__main__":
    main()
