"""Independent offline witnesses for bsv-av1e.13 (BRC-29 & BRC-155).

Generates synthetic offline BRC-29 peer payment + BRC-155 deterministic receive
deposit, two competing blocks at height 1001 (reorg A -> B), and unsigned spend
drafts, then runs both C and JS consumers through:
  1. Failed imports (untrusted anchor, wrong suffix, wrong sender) -> unchanged state
  2. Persistence drop before CAS commit -> retry succeeds without double credit
  3. Replay of committed BRC-29 and BRC-155 deposits -> duplicate-reference rejected
  4. Confirmed inclusion (block 1001A) -> reorg detachment (1001B) -> re-confirm (1001B)
  5. Fresh client restart from minimal persisted state (WST + derivation metadata +
     funding BEEF + canonical headers + root identity key): re-derive BRC-29 and
     BRC-155 child keys, createAction, BIP-143 sign, signAction, actionBeef, and
     independently verify both later spends via BRC-9 verifyPayment.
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


def brc42_scalar(priv_int, counterparty_pub, invoice_bytes):
    shared = compress(point_mul(priv_int, decompress(counterparty_pub)))
    return int.from_bytes(hmac.new(shared, invoice_bytes, hashlib.sha256).digest(), "big") % N


def brc42_derive_public(priv_int, counterparty_pub, invoice_bytes):
    tweak = brc42_scalar(priv_int, counterparty_pub, invoice_bytes)
    return compress(point_add(decompress(counterparty_pub), point_mul(tweak)))


def brc42_derive_private(priv_int, counterparty_pub, invoice_bytes):
    tweak = brc42_scalar(priv_int, counterparty_pub, invoice_bytes)
    return (priv_int + tweak) % N


def varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def p2pkh_lock(pub33):
    return b"\x76\xa9\x14" + hash160(pub33) + b"\x88\xac"


def push_data(b):
    assert len(b) < 0x4C
    return bytes([len(b)]) + b


def build_tx(version, inputs, outputs, locktime=0):
    out = bytearray(version.to_bytes(4, "little"))
    out += varint(len(inputs))
    for prev_txid, prev_vout, script_sig, seq in inputs:
        out += prev_txid + prev_vout.to_bytes(4, "little")
        out += varint(len(script_sig)) + script_sig + seq.to_bytes(4, "little")
    out += varint(len(outputs))
    for sats, script in outputs:
        out += sats.to_bytes(8, "little") + varint(len(script)) + script
    out += locktime.to_bytes(4, "little")
    return bytes(out)


def bip143_sighash(version, inputs, outputs, locktime, idx, prev_script, prev_sats, sighash_type=0x41):
    prevouts = b"".join(txid + vout.to_bytes(4, "little") for txid, vout, _, _ in inputs)
    seqs = b"".join(seq.to_bytes(4, "little") for _, _, _, seq in inputs)
    outs = b"".join(sats.to_bytes(8, "little") + varint(len(sc)) + sc for sats, sc in outputs)
    txid, vout, _, seq = inputs[idx]
    preimage = (
        version.to_bytes(4, "little")
        + sha256d(prevouts)
        + sha256d(seqs)
        + txid
        + vout.to_bytes(4, "little")
        + varint(len(prev_script))
        + prev_script
        + prev_sats.to_bytes(8, "little")
        + seq.to_bytes(4, "little")
        + sha256d(outs)
        + locktime.to_bytes(4, "little")
        + sighash_type.to_bytes(4, "little")
    )
    return sha256d(preimage)


def sign_single_p2pkh_tx(prev_txid, prev_vout, prev_sats, prev_priv_int, outputs):
    pub = compress(point_mul(prev_priv_int))
    prev_lock = p2pkh_lock(pub)
    unsigned = [(prev_txid, prev_vout, b"", 0xFFFFFFFF)]
    digest = bip143_sighash(1, unsigned, outputs, 0, 0, prev_lock, prev_sats, 0x41)
    sig = sign_low_s(prev_priv_int, digest) + b"\x41"
    script_sig = push_data(sig) + push_data(pub)
    return build_tx(1, [(prev_txid, prev_vout, script_sig, 0xFFFFFFFF)], outputs, 0)


def mine_header(prev_id, merkle_root, timestamp, bits=0x207FFFFF):
    exp = bits >> 24
    mant = bits & 0x7FFFFF
    target = mant << (8 * (exp - 3))
    prefix = (
        (1).to_bytes(4, "little")
        + prev_id
        + merkle_root
        + timestamp.to_bytes(4, "little")
        + bits.to_bytes(4, "little")
    )
    for nonce in range(1_000_000):
        hdr = prefix + nonce.to_bytes(4, "little")
        hid = sha256d(hdr)
        if int.from_bytes(hid, "little") <= target:
            return hdr, hid
    raise RuntimeError("failed to mine synthetic header")


def make_bump_two_leaf(height, txid, sibling):
    return (
        varint(height)
        + bytes([1, 2, 0, 2])
        + txid
        + bytes([1, 0])
        + sibling
    )


def encode_beef_v2(bumps, records):
    out = bytearray(bytes([0x02, 0x00, 0xBE, 0xEF]))
    out += varint(len(bumps))
    for b in bumps:
        out += b
    out += varint(len(records))
    for kind, raw_tx, bump_idx in records:
        out.append(kind)
        if kind == 1:
            out += varint(bump_idx)
        out += raw_tx
    return bytes(out)


def encode_atomic_beef(subject_txid, beef_v2):
    return bytes([0x01, 0x01, 0x01, 0x01]) + subject_txid + beef_v2


def build_vectors():
    sender_priv = int("11" * 32, 16)
    receiver_priv = int("22" * 32, 16)
    anyone_priv = 1
    next_priv = int("33" * 32, 16)

    sender_pub = compress(point_mul(sender_priv))
    receiver_pub = compress(point_mul(receiver_priv))
    anyone_pub = compress(point_mul(anyone_priv))
    next_pub = compress(point_mul(next_priv))

    sender_lock = p2pkh_lock(sender_pub)
    anyone_lock = p2pkh_lock(anyone_pub)
    next_lock = p2pkh_lock(next_pub)

    # Funding parent tx mined at block 1000:
    #   vout 0 = 10000 sats to sender_pub (funds BRC-29 payment)
    #   vout 1 =  8000 sats to anyone_pub (funds BRC-155 pull-discovery deposit)
    parent_tx = build_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x04\x13\x00\x00\x00", 0xFFFFFFFF)],
        [(10000, sender_lock), (8000, anyone_lock)],
        0,
    )
    parent_txid = sha256d(parent_tx)
    sib_1000 = sha256(b"bsv-av1e.13-block-1000-sibling")
    root_1000 = sha256d(parent_txid + sib_1000)
    header_1000, id_1000 = mine_header(b"\x00" * 32, root_1000, 1700000000)
    bump_1000 = make_bump_two_leaf(1000, parent_txid, sib_1000)

    # 1) BRC-29 peer payment: prefix="inv-brc29-restart", suffix="out-0"
    brc29_prefix = "inv-brc29-restart"
    brc29_suffix = "out-0"
    brc29_invoice = f"2-3241645161d8-{brc29_prefix} {brc29_suffix}".encode("utf-8")
    brc29_child_pub = brc42_derive_public(sender_priv, receiver_pub, brc29_invoice)
    brc29_child_priv = brc42_derive_private(receiver_priv, sender_pub, brc29_invoice)
    assert compress(point_mul(brc29_child_priv)) == brc29_child_pub
    brc29_lock = p2pkh_lock(brc29_child_pub)

    payment_tx = sign_single_p2pkh_tx(
        parent_txid, 0, 10000, sender_priv,
        [(5000, brc29_lock), (4500, sender_lock)],
    )
    payment_txid = sha256d(payment_tx)

    # Unconfirmed Atomic BEEF (parent anchored at 1000)
    payment_beef_unconf = encode_beef_v2([bump_1000], [(1, parent_tx, 0), (0, payment_tx, None)])
    payment_atomic_unconf = encode_atomic_beef(payment_txid, payment_beef_unconf)

    # Mined in block 1001A
    sib_1001_a = sha256(b"bsv-av1e.13-block-1001-branch-A")
    root_1001_a = sha256d(payment_txid + sib_1001_a)
    header_1001_a, id_1001_a = mine_header(id_1000, root_1001_a, 1700000600)
    bump_1001_a = make_bump_two_leaf(1001, payment_txid, sib_1001_a)
    payment_beef_mined_a = encode_beef_v2([bump_1001_a], [(1, payment_tx, 0)])
    payment_atomic_mined_a = encode_atomic_beef(payment_txid, payment_beef_mined_a)

    # Reorged into replacement block 1001B (same parent 1000, distinct block ID)
    sib_1001_b = sha256(b"bsv-av1e.13-block-1001-branch-B")
    root_1001_b = sha256d(payment_txid + sib_1001_b)
    header_1001_b, id_1001_b = mine_header(id_1000, root_1001_b, 1700000660)
    assert id_1001_b != id_1001_a
    bump_1001_b = make_bump_two_leaf(1001, payment_txid, sib_1001_b)
    payment_beef_mined_b = encode_beef_v2([bump_1001_b], [(1, payment_tx, 0)])
    payment_atomic_mined_b = encode_atomic_beef(payment_txid, payment_beef_mined_b)

    # 2) BRC-155 deterministic receive deposit: counterparty=anyone (1*G), prefix="receive", suffix="0"
    brc155_prefix = "receive"
    brc155_suffix = "0"
    brc155_invoice = f"2-3241645161d8-{brc155_prefix} {brc155_suffix}".encode("utf-8")
    brc155_child_pub = brc42_derive_public(anyone_priv, receiver_pub, brc155_invoice)
    brc155_child_priv = brc42_derive_private(receiver_priv, anyone_pub, brc155_invoice)
    assert compress(point_mul(brc155_child_priv)) == brc155_child_pub
    brc155_lock = p2pkh_lock(brc155_child_pub)

    discovery_tx = sign_single_p2pkh_tx(
        parent_txid, 1, 8000, anyone_priv,
        [(3000, brc155_lock), (4500, anyone_lock)],
    )
    discovery_txid = sha256d(discovery_tx)
    discovery_beef = encode_beef_v2([bump_1000], [(1, parent_tx, 0), (0, discovery_tx, None)])
    discovery_atomic = encode_atomic_beef(discovery_txid, discovery_beef)

    # 3) Unsigned spend drafts used by the fresh client after restart
    spend_brc29_draft = build_tx(
        1, [(payment_txid, 0, b"", 0xFFFFFFFF)], [(4500, next_lock)], 0
    )
    spend_brc155_draft = build_tx(
        1, [(discovery_txid, 0, b"", 0xFFFFFFFF)], [(2500, next_lock)], 0
    )

    return {
        "sender_pub": sender_pub.hex(),
        "receiver_priv": receiver_priv.to_bytes(32, "big").hex(),
        "receiver_pub": receiver_pub.hex(),
        "anyone_pub": anyone_pub.hex(),
        "next_lock": next_lock.hex(),
        "brc29_lock": brc29_lock.hex(),
        "brc29_child_priv": brc29_child_priv.to_bytes(32, "big").hex(),
        "brc29_child_pub": brc29_child_pub.hex(),
        "brc155_lock": brc155_lock.hex(),
        "brc155_child_priv": brc155_child_priv.to_bytes(32, "big").hex(),
        "brc155_child_pub": brc155_child_pub.hex(),
        "header_1000": header_1000.hex(),
        "id_1000": id_1000.hex(),
        "header_1001_a": header_1001_a.hex(),
        "id_1001_a": id_1001_a.hex(),
        "header_1001_b": header_1001_b.hex(),
        "id_1001_b": id_1001_b.hex(),
        "payment_txid": payment_txid.hex(),
        "payment_atomic_unconf": payment_atomic_unconf.hex(),
        "payment_atomic_mined_a": payment_atomic_mined_a.hex(),
        "payment_atomic_mined_b": payment_atomic_mined_b.hex(),
        "discovery_txid": discovery_txid.hex(),
        "discovery_atomic": discovery_atomic.hex(),
        "spend_brc29_draft": spend_brc29_draft.hex(),
        "spend_brc155_draft": spend_brc155_draft.hex(),
        "expected_fee_500": (500).to_bytes(8, "little").hex(),
    }


def write_c_header(path, vecs):
    lines = ["#ifndef BSV_AV1E_13_VECTORS_H", "#define BSV_AV1E_13_VECTORS_H", "#include <stdint.h>"]
    for name, hx in vecs.items():
        raw = bytes.fromhex(hx)
        body = ", ".join(f"0x{b:02x}" for b in raw)
        lines.append(f"static const uint8_t {name}[{len(raw)}] = {{{body}}};")
    lines.append("#endif")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_kv(stdout):
    out = {}
    for line in stdout.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def main():
    if len(sys.argv) < 2:
        print("usage: check.py <consumer-artifacts-dir> [node-bin]", file=sys.stderr)
        sys.exit(2)
    art = Path(sys.argv[1]).resolve()
    node_bin = sys.argv[2] if len(sys.argv) > 2 else "node"
    vecs = build_vectors()

    c_dir = art / "c"
    js_dir = art / "js" / "esm"
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        write_c_header(tmp_path / "vectors.h", vecs)
        c_bin = tmp_path / "consumer_c"
        subprocess.run(
            [
                "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                f"-I{c_dir / 'include'}", f"-I{tmp_path}",
                str(HERE / "consumer.c"), str(c_dir / "lib" / "libbendbsv.a"),
                "-pthread", "-o", str(c_bin),
            ],
            check=True,
        )
        c_res = subprocess.run(
            [str(c_bin), str(c_dir / "libexec" / "bendbsv-worker"), str(c_dir / "libexec" / "bendbsv-wallet-worker")],
            capture_output=True, text=True,
        )
        if c_res.returncode != 0:
            print("C consumer failed:", c_res.stderr, c_res.stdout, file=sys.stderr)
            sys.exit(c_res.returncode)
        c_out = parse_kv(c_res.stdout)

        js_script = str(HERE / "consumer.mjs")
        js_esm = str(js_dir)
        if node_bin.endswith(".exe"):
            js_script = subprocess.check_output(["wslpath", "-w", js_script], text=True).strip()
            js_esm = subprocess.check_output(["wslpath", "-w", js_esm], text=True).strip()
        js_res = subprocess.run(
            [node_bin, js_script, js_esm],
            input=json.dumps(vecs), capture_output=True, text=True,
        )
        if js_res.returncode != 0:
            print("JS consumer failed:", js_res.stderr, js_res.stdout, file=sys.stderr)
            sys.exit(js_res.returncode)
        js_out = parse_kv(js_res.stdout)

    if c_out != js_out:
        print("MISMATCH between C and JS outputs!", file=sys.stderr)
        print("C :", c_out, file=sys.stderr)
        print("JS:", js_out, file=sys.stderr)
        sys.exit(1)

    for k, v in c_out.items():
        print(f"  {k}: {v}")
    print(f"OK: {len(c_out)} BRC-29/155 receipt-to-spend checks match identically across C and JS.")


if __name__ == "__main__":
    main()
