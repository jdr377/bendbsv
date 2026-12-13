"""Independent offline witnesses for bsv-av1e.15 (BRC-32, 75, 38, 39, 140, 157 recovery).

Runs both the generated C consumer library (libbendbsv.a + bendbsv-worker +
bendbsv-wallet-worker) and the generated JS ESM consumer (@bendbsv/core) on the
same deterministic synthetic artifacts and checks step-by-step parity across:
  1. BRC-75 pinned mnemonic vector (exact privkey + compressed pubkey) and negative
     controls (wrong checksum, unknown word, wrong word count, passphrase separation).
  2. BRC-157 worked-example 12-word entropy -> mnemonic -> seed -> BIP-32 m/0'/0'
     exact root key (27e442c8...), profile m/0'/1' isolation, and strict entropy
     validation (rejecting valid BIP-39 zero-entropy and >= n 24-word mnemonics).
  3. BRC-32 BIP-32 master/child/neuter parity (xpub normal derivation matches
     neutered xprv child), hardened-from-xpub refusal, bad Base58 checksum refusal,
     and short-seed refusal.
  4. Clean-wallet recovery from synthetic BRC-157 mnemonic + BRC-29/155 metadata:
     rejects wrong passphrase, tampered derivation metadata, and untrusted/tampered
     funding BEEF without partial commits; then restores both outputs (8000 sats),
     re-derives child spending keys via BRC-42, builds/signs a spend via
     createAction/signAction/actionBeef, and verifies the spend via BRC-9 verifyPayment.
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

# Pinned BRC-157 worked example (ReferenceRepos/BRCs/key-derivation/0157.md lines 136-178)
BRC157_ENTROPY_HEX = "7f" * 16
BRC157_WORDS = "legal winner thank year wave sausage worth useful legal winner thank yellow"
BRC157_ROOT_KEY_HEX = "27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55"

# Pinned BRC-75 vector (ReferenceRepos/BRCs/key-derivation/0075.md lines 73-83)
BRC75_WORDS = "dial tunnel valid cry exhaust stand match purse hope since demand palace"
BRC75_PRIV_HEX = "1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250"
BRC75_PUB_HEX = "021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db"

ZERO_MNEMONIC = " ".join(["abandon"] * 11 + ["about"])
GE_N_MNEMONIC = " ".join(["zoo"] * 23 + ["vote"])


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
    for txid, vout, script_sig, seq in inputs:
        out += txid + vout.to_bytes(4, "little") + varint(len(script_sig)) + script_sig + seq.to_bytes(4, "little")
    out += varint(len(outputs))
    for sats, script_pub in outputs:
        out += sats.to_bytes(8, "little") + varint(len(script_pub)) + script_pub
    out += locktime.to_bytes(4, "little")
    return bytes(out)


def bip143_sighash(tx_version, inputs, outputs, locktime, idx, script_code, amount, sighash_type=0x41):
    prevouts = b"".join(txid + vout.to_bytes(4, "little") for txid, vout, _, _ in inputs)
    seqs = b"".join(seq.to_bytes(4, "little") for _, _, _, seq in inputs)
    outs = b"".join(sats.to_bytes(8, "little") + varint(len(sc)) + sc for sats, sc in outputs)
    txid, vout, _, seq = inputs[idx]
    pre = (
        tx_version.to_bytes(4, "little")
        + sha256d(prevouts)
        + sha256d(seqs)
        + txid
        + vout.to_bytes(4, "little")
        + varint(len(script_code))
        + script_code
        + amount.to_bytes(8, "little")
        + seq.to_bytes(4, "little")
        + sha256d(outs)
        + locktime.to_bytes(4, "little")
        + sighash_type.to_bytes(4, "little")
    )
    return sha256d(pre)


def make_header(prev_id, merkle_root, timestamp, bits=0x207FFFFF):
    prefix = (1).to_bytes(4, "little") + prev_id + merkle_root + timestamp.to_bytes(4, "little") + bits.to_bytes(4, "little")
    exp = bits >> 24
    mant = bits & 0x7FFFFF
    target = mant << (8 * (exp - 3)) if exp > 3 else mant >> (8 * (3 - exp))
    for nonce in range(1 << 24):
        hdr = prefix + nonce.to_bytes(4, "little")
        h = sha256d(hdr)
        if int.from_bytes(h, "little") <= target:
            return hdr, h
    raise RuntimeError("PoW failed")


def encode_bump_singleton(height, txid):
    return varint(height) + bytes([1, 1]) + varint(0) + bytes([2]) + txid


def encode_beef_v2(bumps, txs):
    out = bytearray(b"\x02\x00\xbe\xef")
    out += varint(len(bumps))
    for b in bumps:
        out += b
    out += varint(len(txs))
    for kind, payload in txs:
        if kind == "raw":
            out += bytes([0x00]) + payload
        elif kind == "bump":
            raw, bidx = payload
            out += bytes([0x01]) + varint(bidx) + raw
        else:
            raise ValueError(kind)
    return bytes(out)


def encode_atomic(subject_txid, beef_v2):
    return b"\x01\x01\x01\x01" + subject_txid + beef_v2


def build_vectors():
    root_priv = int(BRC157_ROOT_KEY_HEX, 16)
    root_pub = compress(point_mul(root_priv))
    sender_priv = 0x5151515151515151515151515151515151515151515151515151515151515151
    sender_pub = compress(point_mul(sender_priv))
    anyone_pub = compress(point_mul(1))
    merchant_priv = 0x6262626262626262626262626262626262626262626262626262626262626262
    merchant_pub = compress(point_mul(merchant_priv))
    merchant_lock = p2pkh_lock(merchant_pub)

    # Funding ancestor mined at height 1000
    anchor_tx = build_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x15\x00", 0xFFFFFFFF)],
        [(10000, p2pkh_lock(sender_pub)), (10000, p2pkh_lock(sender_pub))],
    )
    anchor_txid = sha256d(anchor_tx)
    header_1000, id_1000 = make_header(b"\x00" * 32, anchor_txid, 1700000000)
    bump_1000 = encode_bump_singleton(1000, anchor_txid)

    # BRC-29 payment (5000 sats) to recovered BRC-157 root key (prefix="inv-rec", suffix="0")
    brc29_invoice = b"2-3241645161d8-inv-rec 0"
    brc29_pub = brc42_derive_public(sender_priv, root_pub, brc29_invoice)
    brc29_lock = p2pkh_lock(brc29_pub)
    p29_inputs = [(anchor_txid, 0, b"", 0xFFFFFFFF)]
    p29_outputs = [(5000, brc29_lock), (4500, p2pkh_lock(sender_pub))]
    sig29 = sign_low_s(sender_priv, bip143_sighash(1, p29_inputs, p29_outputs, 0, 0, p2pkh_lock(sender_pub), 10000))
    p29_tx = build_tx(1, [(anchor_txid, 0, push_data(sig29 + b"\x41") + push_data(sender_pub), 0xFFFFFFFF)], p29_outputs)
    p29_txid = sha256d(p29_tx)
    p29_beef = encode_beef_v2([bump_1000], [("bump", (anchor_tx, 0)), ("raw", p29_tx)])
    p29_atomic = encode_atomic(p29_txid, p29_beef)

    # BRC-155 deterministic receive deposit (3000 sats, counterparty = anyone, prefix="recv", suffix="0")
    brc155_invoice = b"2-3241645161d8-recv 0"
    brc155_pub = brc42_derive_public(1, root_pub, brc155_invoice)
    brc155_lock = p2pkh_lock(brc155_pub)
    p155_inputs = [(anchor_txid, 1, b"", 0xFFFFFFFF)]
    p155_outputs = [(3000, brc155_lock), (6500, p2pkh_lock(sender_pub))]
    sig155 = sign_low_s(sender_priv, bip143_sighash(1, p155_inputs, p155_outputs, 0, 0, p2pkh_lock(sender_pub), 10000))
    p155_tx = build_tx(1, [(anchor_txid, 1, push_data(sig155 + b"\x41") + push_data(sender_pub), 0xFFFFFFFF)], p155_outputs)
    p155_txid = sha256d(p155_tx)
    p155_beef = encode_beef_v2([bump_1000], [("bump", (anchor_tx, 0)), ("raw", p155_tx)])
    p155_atomic = encode_atomic(p155_txid, p155_beef)

    # Tampered Atomic BEEF (flip one byte in anchor txid inside BUMP)
    tampered_atomic = bytearray(p29_atomic)
    tampered_atomic[44] ^= 0x01
    tampered_atomic = bytes(tampered_atomic)

    # Unsigned spend draft spending the recovered 5000-sat BRC-29 output -> 4400 sats to merchant (600 fee)
    spend_draft = build_tx(1, [(p29_txid, 0, b"", 0xFFFFFFFF)], [(4400, merchant_lock)])

    return {
        "brc157_entropy": BRC157_ENTROPY_HEX,
        "brc157_words": BRC157_WORDS,
        "brc157_root_key": BRC157_ROOT_KEY_HEX,
        "brc75_words": BRC75_WORDS,
        "brc75_priv": BRC75_PRIV_HEX,
        "brc75_pub": BRC75_PUB_HEX,
        "zero_mnemonic": ZERO_MNEMONIC,
        "ge_n_mnemonic": GE_N_MNEMONIC,
        "sender_pub": sender_pub.hex(),
        "anyone_pub": anyone_pub.hex(),
        "merchant_lock": merchant_lock.hex(),
        "header_1000": header_1000.hex(),
        "id_1000": id_1000.hex(),
        "brc29_lock": brc29_lock.hex(),
        "p29_txid": p29_txid.hex(),
        "p29_beef": p29_beef.hex(),
        "p29_atomic": p29_atomic.hex(),
        "tampered_atomic": tampered_atomic.hex(),
        "p155_txid": p155_txid.hex(),
        "p155_atomic": p155_atomic.hex(),
        "spend_draft": spend_draft.hex(),
    }


def emit_header(vecs, path):
    lines = ["#ifndef RECOVERY_VECTORS_H", "#define RECOVERY_VECTORS_H", "#include <stdint.h>"]
    str_keys = {"brc157_words", "brc75_words", "zero_mnemonic", "ge_n_mnemonic"}
    for name, val in vecs.items():
        if name in str_keys:
            lines.append(f'static const char {name}[] = "{val}";')
        else:
            raw = bytes.fromhex(val)
            body = ", ".join(str(b) for b in raw)
            lines.append(f"static const uint8_t {name}[{len(raw)}] = {{{body}}};")
    lines.append("#endif")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: check.py <consumer-artifacts-dir> [node-bin]")
    art = Path(sys.argv[1]).resolve()
    node_bin = sys.argv[2] if len(sys.argv) > 2 else "node"
    vecs = build_vectors()
    payload = json.dumps(vecs)

    js_script = str(HERE / "consumer.mjs")
    js_esm = str(art / "js" / "esm")
    if node_bin.lower().endswith(".exe"):
        js_script = subprocess.check_output(["wslpath", "-w", js_script], text=True).strip()
        js_esm = subprocess.check_output(["wslpath", "-w", js_esm], text=True).strip()

    js_run = subprocess.run([node_bin, js_script, js_esm], input=payload, text=True, capture_output=True)
    if js_run.returncode != 0:
        sys.stderr.write(f"JS FAILED:\n{js_run.stdout}\n{js_run.stderr}\n")
        raise SystemExit(1)

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        emit_header(vecs, td / "vectors.h")
        bin_path = td / "consumer"
        cc = subprocess.run(
            [
                "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
                f"-I{art / 'c' / 'include'}", f"-I{td}",
                str(HERE / "consumer.c"), str(art / "c" / "lib" / "libbendbsv.a"),
                "-pthread", "-o", str(bin_path),
            ],
            text=True, capture_output=True,
        )
        if cc.returncode != 0:
            sys.stderr.write(f"CC FAILED:\n{cc.stdout}\n{cc.stderr}\n")
            raise SystemExit(1)
        c_run = subprocess.run(
            [str(bin_path), str(art / "c" / "libexec" / "bendbsv-worker"), str(art / "c" / "libexec" / "bendbsv-wallet-worker")],
            text=True, capture_output=True,
        )
        if c_run.returncode != 0:
            sys.stderr.write(f"C FAILED:\n{c_run.stdout}\n{c_run.stderr}\n")
            raise SystemExit(1)

    js_lines = [line.strip() for line in js_run.stdout.splitlines() if line.strip()]
    c_lines = [line.strip() for line in c_run.stdout.splitlines() if line.strip()]
    if js_lines != c_lines:
        sys.stderr.write("PARITY MISMATCH!\nJS:\n" + "\n".join(js_lines) + "\nC:\n" + "\n".join(c_lines) + "\n")
        raise SystemExit(1)
    for line in js_lines:
        print(line)
    print(f"PARITY OK ({len(js_lines)} steps matched across C and JS)")


if __name__ == "__main__":
    main()
