#!/usr/bin/env python3
"""Independent Python stdlib oracle generating BRC-100 action lifecycle fixtures.

Generates conformance/fixtures/actions100/fixtures.jsonl with real secp256k1
ECDSA (RFC 6979 low-S), BIP-143 sighash, P2PKH locking/unlocking scripts,
BRC-62/95/96 BEEF & Atomic BEEF, BRC-74 BUMP + PoW block headers, BRC-42/43/29
payment key derivation, and BRC-46 basket insertion vectors.

References:
  - ReferenceRepos/BRCs/wallet/0100.md (createAction/signAction/abortAction/internalizeAction)
  - ReferenceRepos/BRCs/payments/0029.md (BRC-29 P2PKH derivation)
  - ReferenceRepos/BRCs/wallet/0046.md (BRC-46 output baskets)
"""

from pathlib import Path
import hashlib
import hmac
import json
import struct

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def dsha(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


def pt_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    slope = (
        3 * x1 * x1 * pow(2 * y1, -1, P)
        if x1 == x2
        else (y2 - y1) * pow((x2 - x1) % P, -1, P)
    ) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def pt_mul(k: int, point):
    acc = None
    while k:
        if k & 1:
            acc = pt_add(acc, point)
        k >>= 1
        point = pt_add(point, point)
    return acc


def be32(v: int) -> bytes:
    return v.to_bytes(32, "big")


def sec_compressed(priv: int) -> bytes:
    x, y = pt_mul(priv, G)
    return bytes([2 | (y & 1)]) + be32(x)


def encode_point(pt) -> bytes:
    x, y = pt
    return bytes([2 | (y & 1)]) + be32(x)


def sign_rfc6979(priv: int, digest: bytes):
    z = int.from_bytes(digest, "big") % N
    seed = be32(priv) + be32(z)
    key, val = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        key = hmac.digest(key, val + tag + seed, "sha256")
        val = hmac.digest(key, val, "sha256")
    while True:
        val = hmac.digest(key, val, "sha256")
        k = int.from_bytes(val, "big")
        if 0 < k < N:
            r = pt_mul(k, G)[0] % N
            s = ((z + r * priv) * pow(k, -1, N)) % N
            if r and s:
                s = min(s, N - s)
                return r, s
        key = hmac.digest(key, val + b"\x00", "sha256")
        val = hmac.digest(key, val, "sha256")


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def der_sig(priv: int, digest: bytes) -> bytes:
    r, s = sign_rfc6979(priv, digest)
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def u32(v: int) -> bytes:
    return struct.pack("<I", v)


def u64(v: int) -> bytes:
    return struct.pack("<Q", v)


def compact(v: int) -> bytes:
    if v < 253:
        return bytes([v])
    return b"\xfd" + struct.pack("<H", v)


def varbytes(b: bytes) -> bytes:
    return compact(len(b)) + b


def push(b: bytes) -> bytes:
    assert len(b) <= 75
    return bytes([len(b)]) + b


def p2pkh_lock(pubkey: bytes) -> bytes:
    return bytes.fromhex("76a914") + hash160(pubkey) + bytes.fromhex("88ac")


def raw_out(out) -> bytes:
    sats, locking = out
    return u64(sats) + varbytes(locking)


def raw_tx(inputs, outputs, locktime: int = 0) -> bytes:
    return (
        u32(2)
        + compact(len(inputs))
        + b"".join(txid + u32(vout) + varbytes(script) + u32(seq) for txid, vout, script, seq in inputs)
        + compact(len(outputs))
        + b"".join(map(raw_out, outputs))
        + u32(locktime)
    )


def bip143_sighash(inputs, outputs, idx: int, source, scope: int = 0x41, locktime: int = 0) -> bytes:
    sats, locking = source
    txid, vout, _, seq = inputs[idx]
    return dsha(
        u32(2)
        + dsha(b"".join(t + u32(v) for t, v, _, _ in inputs))
        + dsha(b"".join(u32(s) for _, _, _, s in inputs))
        + txid
        + u32(vout)
        + varbytes(locking)
        + u64(sats)
        + u32(seq)
        + dsha(b"".join(map(raw_out, outputs)))
        + u32(locktime)
        + u32(scope)
    )


def p2pkh_unlock(priv: int, inputs, outputs, idx: int, source, scope: int = 0x41, locktime: int = 0) -> bytes:
    sig = der_sig(priv, bip143_sighash(inputs, outputs, idx, source, scope, locktime=locktime)) + bytes([scope])
    return push(sig) + push(sec_compressed(priv))


def bump_single(mined_tx: bytes, sibling: bytes) -> bytes:
    return compact(1000) + bytes([1, 2, 0, 2]) + dsha(mined_tx) + bytes([1, 0]) + sibling


def mine_header(merkle_root: bytes, valid_pow: bool) -> bytes:
    bits = 0x207FFFFF
    target = 0x7FFFFF << (8 * (0x20 - 3))
    prefix = u32(1) + bytes(32) + merkle_root + u32(1700000000) + u32(bits)
    for nonce in range(0, 512):
        cand = prefix + u32(nonce)
        if (int.from_bytes(dsha(cand), "little") <= target) == valid_pow:
            return cand
    raise AssertionError("header search failed")


def beef_v2(mined_tx: bytes, unmined_txs, sibling: bytes) -> bytes:
    records = [b"\x01\x00" + mined_tx] + [b"\x00" + tx for tx in unmined_txs]
    return bytes([2, 0, 190, 239, 1]) + bump_single(mined_tx, sibling) + compact(len(records)) + b"".join(records)


def atomic_beef(beef_bytes: bytes, subject_tx: bytes) -> bytes:
    return b"\x01\x01\x01\x01" + dsha(subject_tx) + beef_bytes


def brc29_for_self_pubkey(wallet_priv: int, sender_priv: int, prefix: str, suffix: str) -> bytes:
    invoice = f"2-3241645161d8-{prefix} {suffix}".encode("utf-8")
    # ECDH shared secret = wallet_priv * sender_pub == sender_priv * wallet_pub
    shared_pt = pt_mul(wallet_priv, pt_mul(sender_priv, G))
    shared_sec = encode_point(shared_pt)
    tweak = int.from_bytes(hmac.digest(shared_sec, invoice, "sha256"), "big") % N
    child_priv = (wallet_priv + tweak) % N
    return sec_compressed(child_priv)


def main():
    # Keys
    k_spend1 = 7
    k_spend2 = 11
    k_wallet = 42
    k_sender = 99
    k_wrong_sender = 101

    sibling = hashlib.sha256(b"BRC-100 actions100 fixed right sibling").digest()

    # 1. Mined funding transaction (coinbase-shaped -> P2PKH for k_spend1, 5000 sats)
    fund_out0 = (5000, p2pkh_lock(sec_compressed(k_spend1)))
    fund_tx = raw_tx([(bytes(32), 0xFFFFFFFF, bytes.fromhex("0101"), 0xFFFFFFFF)], [fund_out0])
    fund_txid = dsha(fund_tx)
    fund_root = dsha(fund_txid + sibling)
    good_hdr = mine_header(fund_root, True)
    good_anchor = dsha(good_hdr)
    bad_pow_hdr = mine_header(fund_root, False)
    bad_pow_anchor = dsha(bad_pow_hdr)

    # Valid BEEF containing just the mined funding tx (valid inputBEEF for createAction!)
    fund_beef = beef_v2(fund_tx, [], sibling)
    bad_sibling = bytes([sibling[0] ^ 1]) + sibling[1:]
    bad_merkle_beef = beef_v2(fund_tx, [], bad_sibling)

    # 2. Draft tx1 spending fund_tx:0 -> 4500 sats P2PKH(k_spend2) (fee = 500 sats)
    tx1_inputs_unsigned = [(fund_txid, 0, b"", 0xFFFFFFFF)]
    tx1_outputs = [(4500, p2pkh_lock(sec_compressed(k_spend2)))]
    draft1_tx = raw_tx(tx1_inputs_unsigned, tx1_outputs)
    unlock1 = p2pkh_unlock(k_spend1, tx1_inputs_unsigned, tx1_outputs, 0, fund_out0, 0x41)
    signed1_tx = raw_tx([(fund_txid, 0, unlock1, 0xFFFFFFFF)], tx1_outputs)
    signed1_txid = dsha(signed1_tx)

    # Tampered unlocking script (flip 1 bit inside DER signature)
    bad_unlock1 = unlock1[:10] + bytes([unlock1[10] ^ 1]) + unlock1[11:]
    # Wrong-key unlocking script (signed with k_spend2 instead of k_spend1)
    wrong_key_unlock1 = p2pkh_unlock(k_spend2, tx1_inputs_unsigned, tx1_outputs, 0, fund_out0, 0x41)
    # Insufficient input value draft (output 5001 > input 5000)
    over_outputs = [(5001, p2pkh_lock(sec_compressed(k_spend2)))]
    over_draft = raw_tx(tx1_inputs_unsigned, over_outputs)
    over_unlock = p2pkh_unlock(k_spend1, tx1_inputs_unsigned, over_outputs, 0, fund_out0, 0x41)

    # 3. Draft tx2 spending signed1_tx:0 -> 4000 sats P2PKH(k_spend1) (fee = 500 sats) for sendWith chain
    tx2_inputs_unsigned = [(signed1_txid, 0, b"", 0xFFFFFFFF)]
    tx2_outputs = [(4000, p2pkh_lock(sec_compressed(k_spend1)))]
    draft2_tx = raw_tx(tx2_inputs_unsigned, tx2_outputs)
    unlock2 = p2pkh_unlock(k_spend2, tx2_inputs_unsigned, tx2_outputs, 0, tx1_outputs[0], 0x41)
    signed2_tx = raw_tx([(signed1_txid, 0, unlock2, 0xFFFFFFFF)], tx2_outputs)
    signed2_txid = dsha(signed2_tx)

    # 4. Real BRC-29 payment transaction inside Atomic BEEF (spending fund_tx:0 -> output 0 BRC-29 child P2PKH, output 1 OP_TRUE basket token)
    prefix = "pref01"
    suffix = "suff02"
    brc29_child_pub = brc29_for_self_pubkey(k_wallet, k_sender, prefix, suffix)
    pay_outputs = [
        (3000, p2pkh_lock(brc29_child_pub)),
        (1500, b"\x51"),  # OP_TRUE output for BRC-46 basket insertion
    ]
    pay_inputs_unsigned = [(fund_txid, 0, b"", 0xFFFFFFFF)]
    pay_unlock = p2pkh_unlock(k_spend1, pay_inputs_unsigned, pay_outputs, 0, fund_out0, 0x41)
    pay_tx = raw_tx([(fund_txid, 0, pay_unlock, 0xFFFFFFFF)], pay_outputs)
    pay_txid = dsha(pay_tx)

    pay_beef = beef_v2(fund_tx, [pay_tx], sibling)
    pay_atomic = atomic_beef(pay_beef, pay_tx)

    # Bad Atomic BEEF with invalid unlocking signature in pay_tx
    bad_pay_unlock = pay_unlock[:10] + bytes([pay_unlock[10] ^ 1]) + pay_unlock[11:]
    bad_pay_tx = raw_tx([(fund_txid, 0, bad_pay_unlock, 0xFFFFFFFF)], pay_outputs)
    bad_sig_atomic = atomic_beef(beef_v2(fund_tx, [bad_pay_tx], sibling), bad_pay_tx)

    # Bad Atomic BEEF with tampered BUMP sibling
    bad_merkle_atomic = atomic_beef(beef_v2(fund_tx, [pay_tx], bad_sibling), pay_tx)

    # 5. BRC-67 receipt-profile fixtures for internalizeAction (bsv-spv-receipt-profile)
    # 5a. Valid signed BRC-29 payment with zero subject fee (5000 -> 3500 + 1500)
    zero_fee_outputs = [
        (3500, p2pkh_lock(brc29_child_pub)),
        (1500, b"\x51"),
    ]
    zero_fee_unlock = p2pkh_unlock(k_spend1, pay_inputs_unsigned, zero_fee_outputs, 0, fund_out0, 0x41)
    zero_fee_pay_tx = raw_tx([(fund_txid, 0, zero_fee_unlock, 0xFFFFFFFF)], zero_fee_outputs)
    zero_fee_pay_atomic = atomic_beef(beef_v2(fund_tx, [zero_fee_pay_tx], sibling), zero_fee_pay_tx)

    # 5b. Valid signed BRC-29 payment with nondefault locktime=500 (sequences all UINT_MAX -> final, yet wrong terms)
    bad_lt_unlock = p2pkh_unlock(k_spend1, pay_inputs_unsigned, pay_outputs, 0, fund_out0, 0x41, locktime=500)
    bad_lt_pay_tx = raw_tx([(fund_txid, 0, bad_lt_unlock, 0xFFFFFFFF)], pay_outputs, locktime=500)
    bad_lt_pay_atomic = atomic_beef(beef_v2(fund_tx, [bad_lt_pay_tx], sibling), bad_lt_pay_tx)

    # 5c. Valid signed BRC-29 payment with locktime=0 and non-final sequence=0xfffffffe (final, yet wrong terms)
    bad_seq_inputs = [(fund_txid, 0, b"", 0xFFFFFFFE)]
    bad_seq_unlock = p2pkh_unlock(k_spend1, bad_seq_inputs, pay_outputs, 0, fund_out0, 0x41, locktime=0)
    bad_seq_pay_tx = raw_tx([(fund_txid, 0, bad_seq_unlock, 0xFFFFFFFE)], pay_outputs, locktime=0)
    bad_seq_pay_atomic = atomic_beef(beef_v2(fund_tx, [bad_seq_pay_tx], sibling), bad_seq_pay_tx)

    # 5d. Confirmed (mined) BRC-29 payment with BUMP inclusion only (separately scoped confirmed path)
    mined_pay_tx = raw_tx([(bytes(32), 0xFFFFFFFF, bytes.fromhex("0102"), 0xFFFFFFFF)], pay_outputs)
    mined_pay_txid = dsha(mined_pay_tx)
    mined_pay_root = dsha(mined_pay_txid + sibling)
    mined_pay_hdr = mine_header(mined_pay_root, True)
    mined_pay_anchor = dsha(mined_pay_hdr)
    mined_pay_atomic = atomic_beef(beef_v2(mined_pay_tx, [], sibling), mined_pay_tx)

    ref1 = b"ref-alpha-01"
    ref2 = b"ref-beta-02"
    change_basket = b"change-basket"

    cases = []

    def add(fid, cap, args_bytes, expected_value, note, protocol="BRC-100"):
        cases.append(
            {
                "id": fid,
                "capability": cap,
                "args": [b.hex() for b in args_bytes],
                "expected": {"kind": "value", "value": expected_value},
                "source": {
                    "protocol": protocol,
                    "oracle": "Independent Python stdlib secp256k1/RFC6979/BIP-143/BRC-42/BRC-29/BEEF/SPV reference",
                    "revision": "ReferenceRepos/BRCs/wallet/0100.md",
                    "note": note,
                },
            }
        )

    # --- createAction & inputBEEF SPV + reservation exclusion ---
    add(
        "create-valid-input-beef",
        "create-with-beef",
        [ref1, draft1_tx, fund_txid, u32(0), fund_beef, good_anchor, good_hdr],
        "ok",
        "createAction verifies real inputBEEF PoW + BUMP against trusted anchor",
        "BRC-100 / BRC-9 / BRC-62",
    )
    # N04/A03: the reservation set must be the draft's actual inputs, never a
    # separate builder report. Same valid BEEF/draft, one-bit-different reserved txid.
    add(
        "create-reject-reserved-not-in-draft",
        "create-with-beef",
        [ref1, draft1_tx, bytes([fund_txid[0] ^ 1]) + fund_txid[1:], u32(0), fund_beef, good_anchor, good_hdr],
        "OutpointNotSpendable",
        "reserved outpoint is not an input of the draft transaction",
        "BRC-100 / BRC-181",
    )
    add(
        "create-reject-untrusted-anchor",
        "create-with-beef",
        [ref1, draft1_tx, fund_txid, u32(0), fund_beef, b"", good_hdr],
        "InvalidBeef/UntrustedAnchor",
        "createAction rejects inputBEEF when no trusted anchor is supplied",
        "BRC-100 / BRC-67",
    )
    add(
        "create-reject-bad-pow",
        "create-with-beef",
        [ref1, draft1_tx, fund_txid, u32(0), fund_beef, bad_pow_anchor, bad_pow_hdr],
        "InvalidBeef/GraphFailure",
        "createAction rejects inputBEEF whose block header fails PoW target",
        "BRC-100 / BRC-9",
    )
    add(
        "create-reject-bad-merkle",
        "create-with-beef",
        [ref1, draft1_tx, fund_txid, u32(0), bad_merkle_beef, good_anchor, good_hdr],
        "InvalidBeef/GraphFailure",
        "createAction rejects inputBEEF with tampered BUMP sibling",
        "BRC-100 / BRC-74",
    )
    add(
        "create-reject-duplicate-ref",
        "create-dup-ref",
        [ref1, draft1_tx, fund_txid, u32(0), fund_beef, good_anchor, good_hdr],
        "DuplicateReference",
        "createAction rejects reusing an existing live draft reference",
    )
    add(
        "create-reject-pending-outpoint-conflict",
        "create-conflict-outpoint",
        [ref1, ref2, draft1_tx, fund_txid, u32(0), fund_beef, good_anchor, good_hdr],
        "OutpointAlreadyReserved",
        "two pending drafts cannot reserve the same outpoint",
    )
    add(
        "create-reject-duplicate-reserved-input",
        "create-dup-reserved",
        [ref1, draft1_tx, fund_txid, u32(0)],
        "DuplicateReservedInput",
        "a single draft cannot reserve the same outpoint twice",
    )
    add(
        "create-reject-spent-tracked-output",
        "create-spent-tracked",
        [ref1, draft1_tx, fund_tx, u32(0)],
        "OutpointNotSpendable",
        "createAction rejects reserving a tracked output already marked Spent",
    )

    # --- abortAction reservation release & reference lifecycle ---
    add(
        "abort-releases-reservation-for-new-draft",
        "abort-releases-reservation",
        [ref1, ref2, draft1_tx, fund_tx, u32(0)],
        "ok:reserved-by-ref2",
        "abortAction releases reserved tracked output so a new draft with fresh ref2 can reserve it",
    )
    add(
        "abort-then-sign-rejected",
        "abort-then-sign",
        [ref1, draft1_tx, fund_tx, unlock1],
        "ReleasedReference",
        "signAction rejects an aborted/released draft reference",
    )
    add(
        "reuse-released-ref-rejected",
        "reuse-released-ref",
        [ref1, draft1_tx, fund_tx],
        "DuplicateReference",
        "createAction rejects reusing a previously aborted reference",
    )

    # --- signAction real BIP-143 Script verification, state updates, and sendWith ---
    add(
        "sign-real-p2pkh-verified",
        "sign-real-p2pkh",
        [ref1, draft1_tx, fund_tx, unlock1, change_basket],
        f"ok:{signed1_txid.hex()}",
        "signAction verifies real BIP-143 P2PKH unlocking script via Interpreter/SigOps, marks input Spent, inserts output into basket, and emits Broadcast",
        "BRC-100 / BIP-143",
    )
    add(
        "sign-reject-tampered-signature",
        "sign-real-p2pkh",
        [ref1, draft1_tx, fund_tx, bad_unlock1, change_basket],
        "ScriptVerificationFailed/ScriptInvalid",
        "signAction rejects a 1-bit tampered DER ECDSA signature via real Interpreter/SigOps",
        "BRC-100 / BIP-143",
    )
    add(
        "sign-reject-wrong-pubkey",
        "sign-real-p2pkh",
        [ref1, draft1_tx, fund_tx, wrong_key_unlock1, change_basket],
        "ScriptVerificationFailed/ScriptInvalid",
        "signAction rejects an unlocking script signed by the wrong key",
        "BRC-100 / BIP-143",
    )
    add(
        "sign-reject-insufficient-input-value",
        "sign-real-p2pkh",
        [ref1, over_draft, fund_tx, over_unlock, change_basket],
        "ScriptVerificationFailed/InsufficientInputValue",
        "signAction rejects a draft whose outputs exceed its parent source input value",
        "BRC-100",
    )
    add(
        "sign-reject-unknown-ref",
        "sign-wrong-ref",
        [ref1, ref2, draft1_tx, fund_tx, unlock1],
        "UnknownReference",
        "signAction rejects an unknown draft reference",
    )
    add(
        "sign-twice-rejected",
        "sign-transition",
        [ref1, draft1_tx, fund_tx, unlock1, u32(0)],
        "InvalidTransition",
        "signAction rejects signing a draft that is already Signed",
    )
    add(
        "abort-after-sign-rejected",
        "sign-transition",
        [ref1, draft1_tx, fund_tx, unlock1, u32(1)],
        "InvalidTransition",
        "abortAction rejects aborting a draft that is already Signed",
    )
    add(
        "sign-nosend-then-sendwith-chain",
        "sign-nosend-sendwith",
        [ref1, draft1_tx, fund_tx, unlock1, ref2, draft2_tx, unlock2, u32(0)],
        f"ok:sendwith:{signed1_txid.hex()}:{signed2_txid.hex()}",
        "signAction honors noSend on tx1, spends tx1:0 in tx2 with sendWith=[txid1], flushes no_send_txids, and emits SendWith([txid1, txid2])",
        "BRC-100",
    )
    add(
        "sign-reject-nosend-with-sendwith",
        "sign-nosend-sendwith",
        [ref1, draft1_tx, fund_tx, unlock1, ref2, draft2_tx, unlock2, u32(1)],
        "InvalidSendWith",
        "signAction rejects combining noSend=true with non-empty sendWith",
        "BRC-100",
    )
    add(
        "sign-reject-unknown-sendwith-txid",
        "sign-nosend-sendwith",
        [ref1, draft1_tx, fund_tx, unlock1, ref2, draft2_tx, unlock2, u32(2)],
        "InvalidSendWith",
        "signAction rejects sendWith referencing a txid not held in no_send_txids",
        "BRC-100",
    )

    # --- internalizeAction real Atomic BEEF SPV + BRC-29 + BRC-46 ---
    add(
        "internalize-brc29-wallet-payment-ok",
        "internalize-brc29",
        [
            pay_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        f"ok:brc29:{pay_txid.hex()}",
        "internalizeAction verifies real Atomic BEEF (PoW+Merkle+Script) and BRC-29 forSelf child P2PKH derivation, tracks output in default basket, and emits StoreInternalized",
        "BRC-100 / BRC-95 / BRC-29",
    )
    add(
        "internalize-brc29-reject-wrong-suffix",
        "internalize-brc29",
        [
            pay_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            b"wrong-suffix",
            u32(0),
        ],
        "Brc29Mismatch",
        "internalizeAction rejects BRC-29 wallet payment when derivationSuffix mismatches output locking script",
        "BRC-100 / BRC-29",
    )
    add(
        "internalize-brc29-reject-wrong-sender",
        "internalize-brc29",
        [
            pay_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_wrong_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        "Brc29Mismatch",
        "internalizeAction rejects BRC-29 wallet payment when senderIdentityKey mismatches output locking script",
        "BRC-100 / BRC-29",
    )
    add(
        "internalize-brc29-reject-invalid-script-spv",
        "internalize-brc29",
        [
            bad_sig_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        "InvalidBeef/ScriptInvalid",
        "internalizeAction rejects Atomic BEEF with tampered unlocking signature before BRC-29 internalization",
        "BRC-100 / BRC-95 / BRC-67",
    )
    add(
        "internalize-brc29-reject-untrusted-anchor",
        "internalize-brc29",
        [
            pay_atomic,
            b"",
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        "InvalidBeef/UntrustedAnchor",
        "internalizeAction rejects Atomic BEEF when no trusted anchor is supplied",
        "BRC-100 / BRC-67",
    )
    add(
        "internalize-brc29-reject-bad-merkle",
        "internalize-brc29",
        [
            bad_merkle_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        "InvalidBeef/GraphFailure",
        "internalizeAction rejects Atomic BEEF whose BUMP does not fold to the anchored Merkle root",
        "BRC-100 / BRC-74",
    )
    add(
        "internalize-brc46-basket-insertion-ok",
        "internalize-brc46",
        [
            pay_atomic,
            good_anchor,
            good_hdr,
            b"tokens-basket",
            b'{"memo":"verified"}',
            b"asset-tag",
            u32(1),
        ],
        f"ok:brc46:{pay_txid.hex()}",
        "internalizeAction verifies real Atomic BEEF and inserts output 1 into BRC-46 basket with customInstructions and tag",
        "BRC-100 / BRC-46",
    )
    add(
        "internalize-brc46-reject-oversized-ci",
        "internalize-brc46",
        [
            pay_atomic,
            good_anchor,
            good_hdr,
            b"tokens-basket",
            b"x" * 1001,
            b"asset-tag",
            u32(1),
        ],
        "InvalidRemittance",
        "internalizeAction rejects BRC-46 customInstructions exceeding 1000 bytes",
        "BRC-100 / BRC-46",
    )
    add(
        "internalize-brc46-reject-output-out-of-range",
        "internalize-brc46",
        [
            pay_atomic,
            good_anchor,
            good_hdr,
            b"tokens-basket",
            b"",
            b"asset-tag",
            u32(5),
        ],
        "OutputIndexOutOfRange",
        "internalizeAction rejects an outputIndex past the subject transaction output list",
        "BRC-100",
    )
    add(
        "internalize-reject-duplicate-output-index",
        "internalize-dup-output",
        [pay_atomic, good_anchor, good_hdr, b"tokens-basket", u32(1)],
        "DuplicateReservedInput",
        "internalizeAction rejects duplicate outputIndex entries in a single internalization request",
        "BRC-100",
    )
    add(
        "internalize-brc29-reject-zero-subject-fee",
        "internalize-brc29-zero-floor",
        [
            zero_fee_pay_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        "InvalidBeef/SubjectFeeNotPositive",
        "internalizeAction rejects an unmined valid signed BRC-29 payment with zero subject fee even under a zero caller fee floor before any state mutation",
        "BRC-100 / BRC-67 / BRC-29",
    )
    add(
        "internalize-brc29-reject-wrong-locktime",
        "internalize-brc29-zero-floor",
        [
            bad_lt_pay_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        "InvalidBeef/PaymentTermsLocktimeMismatch",
        "internalizeAction rejects an unmined BRC-29 payment with locktime=500 under default BRC-67 terms despite UINT_MAX sequence",
        "BRC-100 / BRC-67 / BRC-29",
    )
    add(
        "internalize-brc29-reject-nonfinal-sequence",
        "internalize-brc29-zero-floor",
        [
            bad_seq_pay_atomic,
            good_anchor,
            good_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        "InvalidBeef/PaymentTermsSequenceMismatch",
        "internalizeAction rejects an unmined BRC-29 payment with sequence=0xfffffffe under default BRC-67 terms despite locktime=0",
        "BRC-100 / BRC-67 / BRC-29",
    )
    add(
        "internalize-brc29-confirmed-mined-ok",
        "internalize-brc29-zero-floor",
        [
            mined_pay_atomic,
            mined_pay_anchor,
            mined_pay_hdr,
            be32(k_wallet),
            sec_compressed(k_sender),
            prefix.encode("ascii"),
            suffix.encode("ascii"),
            u32(0),
        ],
        f"ok:brc29:{mined_pay_txid.hex()}",
        "internalizeAction preserves the separately scoped confirmed-payment inclusion + checked BRC-29 remittance path for a mined subject",
        "BRC-100 / BRC-95 / BRC-29",
    )

    out_dir = Path(__file__).resolve().parent
    out_path = out_dir / "fixtures.jsonl"
    out_path.write_text("\n".join(json.dumps(c, separators=(",", ":")) for c in cases) + "\n", encoding="utf-8")
    batch_lines = [
        "|".join([c["id"], c["capability"], *c["args"], c["expected"]["kind"], c["expected"]["value"]])
        for c in cases
    ]
    batch_path = out_dir / "actions100_batch.txt"
    batch_path.write_text("\n".join(batch_lines) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} fixtures to {out_path} and {batch_path}")


if __name__ == "__main__":
    main()
