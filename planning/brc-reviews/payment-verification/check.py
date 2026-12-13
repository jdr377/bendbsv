"""Independent offline witnesses for bsv-av1e.11 (BRC-9, BRC-67, BRC-74).

Generates one synthetic BRC-29 payment with pure Python stdlib secp256k1,
RFC-6979 BIP-143 signing, BRC-42/43 key derivation, BRC-74 BUMP, and 2-block
PoW header chain, then mutates one fact at a time and exercises:
  1. C consumer (bendbsv_verify_payment, bendbsv_verify_receipt,
     bendbsv_wallet_internalize_action, bendbsv_header_chain_compare_fork)
  2. JS consumer (verifyPayment, verifyReceipt, internalizeAction,
     headerChainCompareFork)
  3. Optionally writes matching brc9-payment lines for spv-package fixtures.
"""
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

# --- Pure-Python secp256k1 + RFC-6979 + BIP-143 + BRC-42/43/29 oracle ---

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def sha256(b):
    return hashlib.sha256(b).digest()


def sha256d(b):
    return sha256(sha256(b))


def hash160(b):
    return hashlib.new("ripemd160", sha256(b)).digest()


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
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k, pt=(GX, GY)):
    k %= N
    res = None
    addend = pt
    while k:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def compress(pt):
    x, y = pt
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def decompress(pub):
    assert len(pub) == 33 and pub[0] in (2, 3)
    x = int.from_bytes(pub[1:], "big")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y & 1) != (pub[0] & 1):
        y = P - y
    return (x, y)


def rfc6979_k(priv_int, digest32):
    x = priv_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + digest32, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + digest32, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def der_int(val):
    b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def sign_low_s(priv_int, digest32):
    z = int.from_bytes(digest32, "big")
    k = rfc6979_k(priv_int, digest32)
    r = point_mul(k)[0] % N
    s = (pow(k, N - 2, N) * (z + r * priv_int)) % N
    if s > N // 2:
        s = N - s
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def brc42_derive_pub(priv_int, counterparty_pub, invoice_str):
    shared = compress(point_mul(priv_int, decompress(counterparty_pub)))
    offset = int.from_bytes(hmac.new(shared, invoice_str.encode("utf-8"), hashlib.sha256).digest(), "big") % N
    return compress(point_add(decompress(counterparty_pub), point_mul(offset)))


def brc42_derive_self_pub(priv_int, counterparty_pub, invoice_str):
    shared = compress(point_mul(priv_int, decompress(counterparty_pub)))
    offset = int.from_bytes(hmac.new(shared, invoice_str.encode("utf-8"), hashlib.sha256).digest(), "big") % N
    child_priv = (priv_int + offset) % N
    return compress(point_mul(child_priv))


def compact(n):
    if n < 253:
        return bytes([n])
    if n < 65536:
        return b"\xfd" + n.to_bytes(2, "little")
    if n < 2**32:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def p2pkh_lock(pub):
    return b"\x76\xa9\x14" + hash160(pub) + b"\x88\xac"


def push_data(b):
    assert len(b) < 76
    return bytes([len(b)]) + b


def build_raw_tx(version, inputs, outputs, locktime):
    out = version.to_bytes(4, "little") + compact(len(inputs))
    for txid, vout, script, seq in inputs:
        out += txid + vout.to_bytes(4, "little") + compact(len(script)) + script + seq.to_bytes(4, "little")
    out += compact(len(outputs))
    for sats, script in outputs:
        out += sats.to_bytes(8, "little") + compact(len(script)) + script
    out += locktime.to_bytes(4, "little")
    return out


def sign_p2pkh_tx(version, prev_txid, prev_vout, prev_sats, prev_lock, sender_priv, outputs, locktime=0, seq=0xFFFFFFFF):
    prevout = prev_txid + prev_vout.to_bytes(4, "little")
    hash_prevouts = sha256d(prevout)
    hash_sequence = sha256d(seq.to_bytes(4, "little"))
    outs_ser = b"".join(s.to_bytes(8, "little") + compact(len(sc)) + sc for s, sc in outputs)
    hash_outputs = sha256d(outs_ser)
    sighash_type = 0x41  # SIGHASH_ALL | SIGHASH_FORKID
    preimage = (
        version.to_bytes(4, "little")
        + hash_prevouts
        + hash_sequence
        + prevout
        + compact(len(prev_lock))
        + prev_lock
        + prev_sats.to_bytes(8, "little")
        + seq.to_bytes(4, "little")
        + hash_outputs
        + locktime.to_bytes(4, "little")
        + sighash_type.to_bytes(4, "little")
    )
    sig = sign_low_s(sender_priv, sha256d(preimage)) + bytes([sighash_type])
    pub = compress(point_mul(sender_priv))
    unlock = push_data(sig) + push_data(pub)
    return build_raw_tx(version, [(prev_txid, prev_vout, unlock, seq)], outputs, locktime)


def build_bump_2leaf(block_height, txid, sibling):
    # treeHeight = 1, level 0 has offset 0 (0x02 marked txid) and offset 1 (0x00 sibling)
    return (
        compact(block_height)
        + bytes([1])
        + compact(2)
        + compact(0) + bytes([2]) + txid
        + compact(1) + bytes([0]) + sibling
    )


def build_atomic_beef(subject_txid, bump_bytes, parent_tx, subject_tx):
    # BRC-95 01010101 || subject_txid || BRC-62/96 0200beef || 1 BUMP || 2 txs (parent with bump 0, subject unmined)
    beef = (
        bytes.fromhex("0200beef")
        + compact(1) + bump_bytes
        + compact(2)
        + bytes([1]) + compact(0) + parent_tx
        + bytes([0]) + subject_tx
    )
    return b"\x01\x01\x01\x01" + subject_txid + beef


def expand_compact_target(bits):
    exp = bits >> 24
    mant = bits & 0x7FFFFF
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def mine_header(prev_block, merkle_root, timestamp, bits=0x207FFFFF):
    target = expand_compact_target(bits)
    prefix = (1).to_bytes(4, "little") + prev_block + merkle_root + timestamp.to_bytes(4, "little") + bits.to_bytes(4, "little")
    for nonce in range(100000):
        hdr = prefix + nonce.to_bytes(4, "little")
        hid = sha256d(hdr)
        if int.from_bytes(hid, "little") <= target:
            return hdr, hid
    raise RuntimeError("failed to mine synthetic header")


def verify_pins():
    manifest = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    pins = {}
    for spec in manifest["standards"]:
        if spec["number"] in (9, 67, 74):
            raw = (ROOT / spec["path"]).read_bytes()
            lf = raw.replace(b"\r\n", b"\n")
            assert spec["sha256"] in {hashlib.sha256(v).hexdigest() for v in (raw, lf, lf.replace(b"\n", b"\r\n"))}, (
                f"BRC-{spec['number']} pin mismatch"
            )
            pins[spec["number"]] = lf.decode("utf-8")
    assert len(pins) == 3
    return pins


def generate_vectors():
    verify_pins()
    sender_priv = 7
    recipient_priv = 11
    other_priv = 13
    sender_pub = compress(point_mul(sender_priv))
    recipient_pub = compress(point_mul(recipient_priv))
    other_pub = compress(point_mul(other_priv))

    prefix_str = "pay11"
    suffix_str = "0001"
    invoice_str = f"2-3241645161d8-{prefix_str} {suffix_str}"
    brc29_pub_sender = brc42_derive_pub(sender_priv, recipient_pub, invoice_str)
    brc29_pub_recip = brc42_derive_self_pub(recipient_priv, sender_pub, invoice_str)
    assert brc29_pub_sender == brc29_pub_recip, "BRC-42/29 derivation disagreement"

    sender_lock = p2pkh_lock(sender_pub)
    recip_lock = p2pkh_lock(brc29_pub_recip)
    other_lock = p2pkh_lock(other_pub)

    # Mined funding transaction at height 1000: 10,000 sats to sender
    funding_tx = build_raw_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x11\x01", 0xFFFFFFFF)],
        [(10000, sender_lock)],
        0,
    )
    funding_txid = sha256d(funding_tx)
    sibling = bytes.fromhex("ab6f7f4023c367dc45fb3df9ba4e5c6a771aeb60da61d6cf672049659e947c05")
    merkle_root_1000 = sha256d(funding_txid + sibling)
    bump_1000 = build_bump_2leaf(1000, funding_txid, sibling)

    header_1000, id_1000 = mine_header(b"\x00" * 32, merkle_root_1000, 1700001000)
    other_root_1001 = sha256d(b"block-1001-merkle-root")
    header_1001, id_1001 = mine_header(id_1000, other_root_1001, 1700001600)

    # 1. Accepted payment: 5,000 sats to recipient BRC-29 script, 4,500 change, 500 fee
    tx_ok = sign_p2pkh_tx(2, funding_txid, 0, 10000, sender_lock, sender_priv, [(5000, recip_lock), (4500, sender_lock)])
    txid_ok = sha256d(tx_ok)
    atomic_ok = build_atomic_beef(txid_ok, bump_1000, funding_tx, tx_ok)

    # 2. Short payment: 4,999 sats to recipient BRC-29 script (inclusion & script VALID!)
    tx_short = sign_p2pkh_tx(2, funding_txid, 0, 10000, sender_lock, sender_priv, [(4999, recip_lock), (4501, sender_lock)])
    txid_short = sha256d(tx_short)
    atomic_short = build_atomic_beef(txid_short, bump_1000, funding_tx, tx_short)

    # 3. Substituted script: 5,000 sats to other_lock instead of recip_lock (inclusion & amount VALID!)
    tx_wrong_script = sign_p2pkh_tx(2, funding_txid, 0, 10000, sender_lock, sender_priv, [(5000, other_lock), (4500, sender_lock)])
    txid_wrong_script = sha256d(tx_wrong_script)
    atomic_wrong_script = build_atomic_beef(txid_wrong_script, bump_1000, funding_tx, tx_wrong_script)

    # 4. Incorrect root: flip 1 byte of BUMP sibling hash
    bad_sibling = bytes([sibling[0] ^ 1]) + sibling[1:]
    bump_bad_root = build_bump_2leaf(1000, funding_txid, bad_sibling)
    atomic_bad_root = build_atomic_beef(txid_ok, bump_bad_root, funding_tx, tx_ok)

    # 5. Correct root paired with wrong height (1002 absent from [1000, 1001])
    bump_wrong_height_absent = build_bump_2leaf(1002, funding_txid, sibling)
    atomic_wrong_height_absent = build_atomic_beef(txid_ok, bump_wrong_height_absent, funding_tx, tx_ok)

    # 6. Correct root paired with wrong height (1001 present in [1000, 1001], different header root)
    bump_wrong_height_in_view = build_bump_2leaf(1001, funding_txid, sibling)
    atomic_wrong_height_in_view = build_atomic_beef(txid_ok, bump_wrong_height_in_view, funding_tx, tx_ok)

    # 7. Wrong anchor ID (1-bit flip)
    wrong_anchor_id = bytes([id_1000[0] ^ 1]) + id_1000[1:]

    # 8. Competing fork at height 1000 for header-chain fork choice (equal work vs strictly greater work)
    fork_cand_1, _ = mine_header(id_1000, sha256d(b"fork-cand-1"), 1700001610)
    fork_cand_2, _ = mine_header(sha256d(fork_cand_1), sha256d(b"fork-cand-2"), 1700002210)

    return {
        "sender_pub": sender_pub,
        "recipient_priv": recipient_priv.to_bytes(32, "big"),
        "recip_lock": recip_lock,
        "expected_sats": (5000).to_bytes(8, "little"),
        "expected_fee": (500).to_bytes(8, "little"),
        "header_1000": header_1000,
        "id_1000": id_1000,
        "header_1001": header_1001,
        "id_1001": id_1001,
        "wrong_anchor_id": wrong_anchor_id,
        "txid_ok": txid_ok,
        "atomic_ok": atomic_ok,
        "txid_short": txid_short,
        "atomic_short": atomic_short,
        "txid_wrong_script": txid_wrong_script,
        "atomic_wrong_script": atomic_wrong_script,
        "atomic_bad_root": atomic_bad_root,
        "atomic_wrong_height_absent": atomic_wrong_height_absent,
        "atomic_wrong_height_in_view": atomic_wrong_height_in_view,
        "fork_cand_1": fork_cand_1,
        "fork_cand_2": fork_cand_2,
    }


def spv_package_fixture_rows():
    v = generate_vectors()
    base_view = {
        "base_height": "1000",
        "anchor": {"height": "1000", "id": v["id_1000"].hex()},
        "headers_hex": [v["header_1000"].hex(), v["header_1001"].hex()],
    }
    base_policy = {"budget": 200, "chronicle": False, "minimum_tx_fee": "1", "finality": None}
    expected_outs = [{"locking_script_hex": v["recip_lock"].hex(), "satoshis": "5000"}]
    src = {
        "protocols": "BRC-9 step 12, BRC-67, BRC-74, BRC-29, BRC-95",
        "oracle": "Independent Python stdlib secp256k1/RFC-6979 BIP-143, BRC-42/29 derivation, BUMP, and PoW headers",
    }
    return [
        {
            "id": "spv-payment-accepted",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_ok"].hex(),
            "view": base_view,
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"txid": v["txid_ok"].hex(), "subject_fee": "500", "total_fee": "500"},
            "source": {**src, "note": "Valid synthetic BRC-29 payment: anchored PoW, BUMP, BIP-143 script, fee=500, exact script and 5000 sats."},
        },
        {
            "id": "spv-payment-short-amount-reject",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_short"].hex(),
            "view": base_view,
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"error": "PaymentAmountShort/0"},
            "source": {**src, "note": "Single-fact mutation: valid inclusion/script/signature, 4999 sats < 5000 requested."},
        },
        {
            "id": "spv-payment-substituted-script-reject",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_wrong_script"].hex(),
            "view": base_view,
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"error": "PaymentScriptMismatch/0"},
            "source": {**src, "note": "Single-fact mutation: valid inclusion/signature/5000 sats, locking script substituted."},
        },
        {
            "id": "spv-payment-incorrect-root-reject",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_bad_root"].hex(),
            "view": base_view,
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"error": "GraphFailure/Spv/RootMismatch"},
            "source": {**src, "note": "Single-fact mutation: BUMP sibling corrupted; Merkle root mismatches header 1000."},
        },
        {
            "id": "spv-payment-wrong-height-absent-reject",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_wrong_height_absent"].hex(),
            "view": base_view,
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"error": "GraphFailure/Spv/UnknownHeight"},
            "source": {**src, "note": "Single-fact mutation: correct Merkle root paired with height 1002 outside view [1000,1001]."},
        },
        {
            "id": "spv-payment-wrong-height-other-block-reject",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_wrong_height_in_view"].hex(),
            "view": base_view,
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"error": "GraphFailure/Spv/RootMismatch"},
            "source": {**src, "note": "Single-fact mutation: correct Merkle root paired with height 1001 whose header has a different root."},
        },
        {
            "id": "spv-payment-untrusted-chain-reject",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_ok"].hex(),
            "view": {"base_height": "1000", "anchor": None, "headers_hex": [v["header_1000"].hex(), v["header_1001"].hex()]},
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"error": "UntrustedAnchor"},
            "source": {**src, "note": "Single-fact mutation: valid payment/headers with no trusted anchor."},
        },
        {
            "id": "spv-payment-wrong-anchor-reject",
            "mode": "atomic",
            "profile": "brc9-payment",
            "bytes": v["atomic_ok"].hex(),
            "view": {
                "base_height": "1000",
                "anchor": {"height": "1000", "id": v["wrong_anchor_id"].hex()},
                "headers_hex": [v["header_1000"].hex(), v["header_1001"].hex()],
            },
            "policy": base_policy,
            "expected_outputs": expected_outs,
            "expected": {"error": "GraphFailure/Spv/AnchorMismatch"},
            "source": {**src, "note": "Single-fact mutation: trusted anchor ID does not match header 1000."},
        },
    ]


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--emit-fixtures":
        for row in spv_package_fixture_rows():
            print(json.dumps(row, separators=(",", ":")))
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
            [exe, c / "libexec/bendbsv-worker", c / "libexec/bendbsv-wallet-worker"],
            text=True,
        )
    assert c_out == js_out, f"C/JS mismatch:\nC:\n{c_out}\nJS:\n{js_out}"
    print(c_out, end="")
    print("PAYMENT_VERIFICATION_PARITY_OK")


if __name__ == "__main__":
    main()
