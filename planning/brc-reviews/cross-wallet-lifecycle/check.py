"""Independent cross-wallet C <-> JS payment lifecycle qualification (bsv-av1e.16).

Orchestrates two genuinely independent clients (c_client.c linked against
libbendbsv.a and js_client.mjs importing @bendbsv/core) communicating solely
through a simulated file mailbox with isolated per-wallet disk directories:

  Phase 1 (C client):
    - Boots from synthetic BRC-157 mnemonic A (m/0'/0') with two funded UTXOs
      (10000 + 7000 = 17000 sats).
    - Negative control: denied grant (unapproved origin) leaves WST1 byte-identical.
    - Dual-origin concurrent pending drafts (shop-a -> draftA, shop-b -> draftB):
      op 52 on S1 yields refA, op 52 on S2 yields refB (later snapshot cannot
      substitute shop-a's refA); cross-origin signAction/abortAction denied for
      both origins; shop-b aborts draftB releasing 7000 sats.
    - shop-a derives unlocking script purely from draftA's returned op-52
      signableTransaction packet (atomicSubject + decodeAtomicBeef +
      txInputOutpoints + beefSourceOutputs + brc42DerivePrivate + sighashDigest +
      ecdsaSign + p2pkhUnlockScript), executes signAction + actionBeef, persists,
      and delivers C->JS BRC-29 payment (6000 sats, 500 fee) to mailbox.

  Phase 2 (JS client):
    - Boots from synthetic BRC-157 mnemonic B (m/0'/0') with empty disk storage.
    - Negative controls on C's payment: changed recipient (payment-script-mismatch
      + brc29-mismatch), short amount (6001 -> payment-amount-short), wrong height
      (valid root at height 1001 -> invalid-receipt).
    - Positive BRC-9 verifyPayment (6000 sats, 500 fee) matches Python oracle.
    - Failed persistence (CAS write failure drops in-memory state) -> retry
      succeeds once (6000 sats, 1 store-internalized event) -> replay rejects
      (bad-argument, zero double credit).
    - Full process restart from disk files only.
    - Denied grant + cross-origin pending draft refusal + op-52 packet-driven
      signing (no precomputed unlocking script) to send JS->C BRC-29 payment
      (5400 sats, 600 fee) back to C.

  Phase 3 (C client, fresh process + clean restore):
    - Negative controls on JS's payment (changed recipient, short amount 5401,
      wrong height 1001) + positive BRC-9 verifyPayment (5400 sats, 600 fee).
    - Failed persistence + retry + replay on internalizeAction.
    - WIPES local WST1 storage & closes session; restores into brand-new clean
      storage from synthetic BRC-157 mnemonic A + persisted derivation metadata +
      funding Atomic BEEF + trusted header; derives unlocking script purely from
      op-52's returned signableTransaction packet; signs and delivers post-restore
      spend (4900 sats to merchant, 500 fee) to mailbox.

  Phase 4 (JS client):
    - Independently verifies C's post-restore spend via BRC-9 verifyPayment
      (4900 sats, 500 fee) + negative controls (changed recipient, short amount,
      wrong height).

Every txid, key, locking script, fee, and balance is checked against an
independent pure-Python secp256k1 / BIP-39 / BIP-32 / BRC-42 / BIP-143 oracle.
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

# Two synthetic offline BRC-157 mnemonics (both valid BIP-39 English, non-zero, < n)
MNEMONIC_C = "legal winner thank year wave sausage worth useful legal winner thank yellow"
MNEMONIC_JS = "dial tunnel valid cry exhaust stand match purse hope since demand palace"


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


def bip32_master(seed):
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(i[:32], "big"), i[32:]


def bip32_ckd_priv(priv_int, chain, index):
    assert index >= 0x80000000
    data = b"\x00" + priv_int.to_bytes(32, "big") + index.to_bytes(4, "big")
    i = hmac.new(chain, data, hashlib.sha512).digest()
    child = (int.from_bytes(i[:32], "big") + priv_int) % N
    return child, i[32:]


def brc157_root_priv(mnemonic_str):
    seed = hashlib.pbkdf2_hmac("sha512", mnemonic_str.encode("utf-8"), b"mnemonic", 2048, 64)
    k, c = bip32_master(seed)
    k, c = bip32_ckd_priv(k, c, 0x80000000)
    k, c = bip32_ckd_priv(k, c, 0x80000000)
    return k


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


def mine_header(prev_id, merkle_root, timestamp, bits=0x207FFFFF):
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


def make_bump_two_leaf(height, txid, sibling):
    return varint(height) + bytes([1, 2, 0, 2]) + txid + bytes([1, 0]) + sibling


def encode_beef_v2(bumps, records):
    out = bytearray(b"\x02\x00\xbe\xef")
    out += varint(len(bumps))
    for b in bumps:
        out += b
    out += varint(len(records))
    for kind, payload in records:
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


def build_oracle():
    c_root = brc157_root_priv(MNEMONIC_C)
    c_pub = compress(point_mul(c_root))
    js_root = brc157_root_priv(MNEMONIC_JS)
    js_pub = compress(point_mul(js_root))
    anyone_pub = compress(point_mul(1))
    faucet_priv = 0x4141414141414141414141414141414141414141414141414141414141414141
    faucet_pub = compress(point_mul(faucet_priv))
    merchant_priv = 0x7373737373737373737373737373737373737373737373737373737373737373
    merchant_pub = compress(point_mul(merchant_priv))
    merchant_lock = p2pkh_lock(merchant_pub)
    wrong_lock = p2pkh_lock(compress(point_mul(0x88)))

    # Coinbase mined at height 1000 funding faucet
    cb_tx = build_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x03\x16\x00\x01", 0xFFFFFFFF)],
        [(20000, p2pkh_lock(faucet_pub))],
    )
    cb_txid = sha256d(cb_tx)
    sib = sha256(b"bsv-av1e.16-block-1000-sibling")
    root_1000 = sha256d(cb_txid + sib)
    header_1000, id_1000 = mine_header(b"\x00" * 32, root_1000, 1700001000)
    bump_1000 = make_bump_two_leaf(1000, cb_txid, sib)

    # Funding tx paying TWO BRC-155 outputs to C (vout 0 = 10000, vout 1 = 7000; 3000 fee)
    c_recv0_pub = brc42_derive_public(1, c_pub, b"2-3241645161d8-recv 0")
    c_recv1_pub = brc42_derive_public(1, c_pub, b"2-3241645161d8-recv 1")
    c_recv0_lock = p2pkh_lock(c_recv0_pub)
    c_recv1_lock = p2pkh_lock(c_recv1_pub)
    fund_in = [(cb_txid, 0, b"", 0xFFFFFFFF)]
    fund_out = [(10000, c_recv0_lock), (7000, c_recv1_lock)]
    fund_sig = sign_low_s(faucet_priv, bip143_sighash(1, fund_in, fund_out, 0, 0, p2pkh_lock(faucet_pub), 20000))
    fund_tx = build_tx(1, [(cb_txid, 0, push_data(fund_sig + b"\x41") + push_data(faucet_pub), 0xFFFFFFFF)], fund_out)
    fund_txid = sha256d(fund_tx)
    fund_beef = encode_beef_v2([bump_1000], [("bump", (cb_tx, 0)), ("raw", fund_tx)])
    fund_atomic = encode_atomic(fund_txid, fund_beef)

    # Independent expected Phase 1: C -> JS BRC-29 payment (6000 to JS, 3500 change to C, 500 fee)
    c_chg0_pub = brc42_derive_public(1, c_pub, b"2-3241645161d8-chg 0")
    c_chg0_lock = p2pkh_lock(c_chg0_pub)
    p1_js_pub = brc42_derive_public(c_root, js_pub, b"2-3241645161d8-c-to-js 0")
    p1_js_lock = p2pkh_lock(p1_js_pub)
    p1_draft_in = [(fund_txid, 0, b"", 0xFFFFFFFF)]
    p1_out = [(6000, p1_js_lock), (3500, c_chg0_lock)]
    p1_draft = build_tx(1, p1_draft_in, p1_out)
    c_recv0_priv = brc42_derive_private(c_root, anyone_pub, b"2-3241645161d8-recv 0")
    p1_sig = sign_low_s(c_recv0_priv, bip143_sighash(1, p1_draft_in, p1_out, 0, 0, c_recv0_lock, 10000))
    p1_signed = build_tx(1, [(fund_txid, 0, push_data(p1_sig + b"\x41") + push_data(c_recv0_pub), 0xFFFFFFFF)], p1_out)
    p1_txid = sha256d(p1_signed)

    # Concurrent second draft B (shop-b, spending vout 1 = 7000 -> 4000 to JS, 2500 change, 500 fee; aborted)
    p1b_js_pub = brc42_derive_public(c_root, js_pub, b"2-3241645161d8-c-to-js 1")
    p1b_draft = build_tx(1, [(fund_txid, 1, b"", 0xFFFFFFFF)], [(4000, p2pkh_lock(p1b_js_pub)), (2500, c_chg0_lock)])

    # Independent expected Phase 2: JS -> C BRC-29 payment (6000 -> 5400 to C, 600 fee)
    p2_c_pub = brc42_derive_public(js_root, c_pub, b"2-3241645161d8-js-to-c 0")
    p2_c_lock = p2pkh_lock(p2_c_pub)
    p2_draft_in = [(p1_txid, 0, b"", 0xFFFFFFFF)]
    p2_out = [(5400, p2_c_lock)]
    p2_draft = build_tx(1, p2_draft_in, p2_out)
    js_child_priv = brc42_derive_private(js_root, c_pub, b"2-3241645161d8-c-to-js 0")
    p2_sig = sign_low_s(js_child_priv, bip143_sighash(1, p2_draft_in, p2_out, 0, 0, p1_js_lock, 6000))
    p2_signed = build_tx(1, [(p1_txid, 0, push_data(p2_sig + b"\x41") + push_data(p1_js_pub), 0xFFFFFFFF)], p2_out)
    p2_txid = sha256d(p2_signed)

    # Independent expected Phase 3: C post-restore spend (5400 -> 4900 to merchant, 500 fee)
    p3_draft_in = [(p2_txid, 0, b"", 0xFFFFFFFF)]
    p3_out = [(4900, merchant_lock)]
    p3_draft = build_tx(1, p3_draft_in, p3_out)
    c_child_priv = brc42_derive_private(c_root, js_pub, b"2-3241645161d8-js-to-c 0")
    p3_sig = sign_low_s(c_child_priv, bip143_sighash(1, p3_draft_in, p3_out, 0, 0, p2_c_lock, 5400))
    p3_signed = build_tx(1, [(p2_txid, 0, push_data(p3_sig + b"\x41") + push_data(p2_c_pub), 0xFFFFFFFF)], p3_out)
    p3_txid = sha256d(p3_signed)

    return {
        "mnemonic_c": MNEMONIC_C,
        "mnemonic_js": MNEMONIC_JS,
        "c_root_expected": c_root.to_bytes(32, "big").hex(),
        "c_pub_expected": c_pub.hex(),
        "js_root_expected": js_root.to_bytes(32, "big").hex(),
        "js_pub_expected": js_pub.hex(),
        "anyone_pub": anyone_pub.hex(),
        "merchant_lock": merchant_lock.hex(),
        "wrong_lock": wrong_lock.hex(),
        "header_1000": header_1000.hex(),
        "id_1000": id_1000.hex(),
        "fund_txid": fund_txid.hex(),
        "fund_beef": fund_beef.hex(),
        "fund_atomic": fund_atomic.hex(),
        "p1_draft": p1_draft.hex(),
        "p1b_draft": p1b_draft.hex(),
        "p1_expected_txid": p1_txid.hex(),
        "p1_expected_signed": p1_signed.hex(),
        "p1_js_lock": p1_js_lock.hex(),
        "p2_c_lock": p2_c_lock.hex(),
        "p2_expected_txid": p2_txid.hex(),
        "p2_expected_signed": p2_signed.hex(),
        "p3_expected_txid": p3_txid.hex(),
        "p3_expected_signed": p3_signed.hex(),
    }


def emit_c_header(oracle, path):
    lines = ["#ifndef LIFECYCLE_CONFIG_H", "#define LIFECYCLE_CONFIG_H", "#include <stdint.h>"]
    str_keys = {"mnemonic_c"}
    byte_keys = [
        "c_pub_expected", "js_pub_expected", "anyone_pub", "merchant_lock", "wrong_lock",
        "header_1000", "id_1000", "fund_txid", "fund_beef", "fund_atomic",
        "p1_draft", "p1b_draft", "p1_expected_txid", "p1_expected_signed",
        "p2_c_lock", "p2_expected_txid", "p3_expected_txid", "p3_expected_signed",
    ]
    for k in str_keys:
        lines.append(f'static const char {k}[] = "{oracle[k]}";')
    for k in byte_keys:
        raw = bytes.fromhex(oracle[k])
        lines.append(f"static const uint8_t {k}[{len(raw)}] = {{{', '.join(str(b) for b in raw)}}};")
    lines.append("#endif")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def wsl_path(p, node_bin):
    s = str(p)
    if node_bin.lower().endswith(".exe"):
        return subprocess.check_output(["wslpath", "-w", s], text=True).strip()
    return s


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: check.py <consumer-artifacts-dir> [node-bin]")
    art = Path(sys.argv[1]).resolve()
    node_bin = sys.argv[2] if len(sys.argv) > 2 else "node"
    oracle = build_oracle()

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        c_dir = td / "c_wallet"
        js_dir = td / "js_wallet"
        mailbox = td / "mailbox"
        c_dir.mkdir()
        js_dir.mkdir()
        mailbox.mkdir()

        emit_c_header(oracle, td / "config.h")
        c_bin = td / "c_client"
        cc = subprocess.run(
            [
                "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
                f"-I{art / 'c' / 'include'}", f"-I{td}",
                str(HERE / "c_client.c"), str(art / "c" / "lib" / "libbendbsv.a"),
                "-pthread", "-o", str(c_bin),
            ],
            text=True, capture_output=True,
        )
        if cc.returncode != 0:
            sys.stderr.write(f"CC FAILED:\n{cc.stdout}\n{cc.stderr}\n")
            raise SystemExit(1)

        # Public non-secret runtime config given to JS client (zero hidden signing keys!)
        js_cfg = {
            "mnemonic_js": oracle["mnemonic_js"],
            "c_pub": oracle["c_pub_expected"],
            "merchant_lock": oracle["merchant_lock"],
            "wrong_lock": oracle["wrong_lock"],
            "header_1000": oracle["header_1000"],
            "id_1000": oracle["id_1000"],
        }
        js_cfg_path = td / "js_config.json"
        js_cfg_path.write_text(json.dumps(js_cfg), encoding="utf-8")

        worker = str(art / "c" / "libexec" / "bendbsv-worker")
        wworker = str(art / "c" / "libexec" / "bendbsv-wallet-worker")
        js_script = wsl_path(HERE / "js_client.mjs", node_bin)
        js_esm = wsl_path(art / "js" / "esm", node_bin)
        js_cfg_arg = wsl_path(js_cfg_path, node_bin)
        js_dir_arg = wsl_path(js_dir, node_bin)
        mailbox_arg = wsl_path(mailbox, node_bin)

        def run_c(phase):
            r = subprocess.run([str(c_bin), phase, worker, wworker, str(c_dir), str(mailbox)], text=True, capture_output=True)
            if r.returncode != 0:
                sys.stderr.write(f"C {phase} FAILED:\n{r.stdout}\n{r.stderr}\n")
                raise SystemExit(1)
            for line in r.stdout.splitlines():
                if line.strip():
                    print(line)

        def run_js(phase):
            r = subprocess.run([node_bin, js_script, phase, js_esm, js_cfg_arg, js_dir_arg, mailbox_arg], text=True, capture_output=True)
            if r.returncode != 0:
                sys.stderr.write(f"JS {phase} FAILED:\n{r.stdout}\n{r.stderr}\n")
                raise SystemExit(1)
            for line in r.stdout.splitlines():
                if line.strip():
                    print(line)

        # Phase 1: C creates concurrent drafts, enforces origin/snapshot isolation, signs from op-52 packet -> JS
        run_c("phase1")
        p1_env = json.loads((mailbox / "c_to_js_payment.json").read_text(encoding="utf-8"))
        assert p1_env["txid"] == oracle["p1_expected_txid"], "Phase 1 txid mismatch vs Python oracle"
        assert p1_env["signed_tx"] == oracle["p1_expected_signed"], "Phase 1 signed tx bytes mismatch vs Python oracle"
        assert p1_env["fee"] == 500

        # Phase 2: JS verifies C's payment (with negative controls), fails persistence + retries, restarts, signs from op-52 packet -> C
        run_js("phase2_import")
        run_js("phase2_restart_and_spend")
        p2_env = json.loads((mailbox / "js_to_c_payment.json").read_text(encoding="utf-8"))
        assert p2_env["txid"] == oracle["p2_expected_txid"], "Phase 2 txid mismatch vs Python oracle"
        assert p2_env["signed_tx"] == oracle["p2_expected_signed"], "Phase 2 signed tx bytes mismatch vs Python oracle"
        assert p2_env["fee"] == 600

        # Phase 3: C verifies JS's payment (with negative controls), fails persistence + retries, wipes WST1, restores into fresh storage, signs from op-52 packet
        run_c("phase3")
        p3_env = json.loads((mailbox / "c_restored_spend.json").read_text(encoding="utf-8"))
        assert p3_env["txid"] == oracle["p3_expected_txid"], "Phase 3 txid mismatch vs Python oracle"
        assert p3_env["signed_tx"] == oracle["p3_expected_signed"], "Phase 3 signed tx bytes mismatch vs Python oracle"
        assert p3_env["fee"] == 500

        # Phase 4: JS independently verifies C's post-restore spend (plus negative controls)
        run_js("phase4_verify")

    print("CROSS-WALLET C <-> JS LIFECYCLE QUALIFICATION PASSED (ALL ORACLE BYTES & NEGATIVE CONTROLS MATCH)")


if __name__ == "__main__":
    main()
