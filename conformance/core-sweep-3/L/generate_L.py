"""W3-L generator: BRC-67 payment verification / receipt binding scenarios.

Independent Python-stdlib oracle (secp256k1 RFC6979 BIP-143 signing, BEEF v2 /
Atomic BEEF encoding, BUMP folding, PoW header mining) in the style of
planning/brc-reviews/payment-verification/check.py and
conformance/fixtures/spv-package/generate_fixtures.py, but with NEW synthetic
keys (sender 31, merchant 37, other 41), NEW funding amounts
(20000/9000 at height 2000) and NEW scenario amounts.  Baseline signed vectors
are NOT reused except as labelled construction anchors inside this file'
`s own builders; every txid/fee below is recomputed here from the constructed
bytes before any Bend run.

Expectations are frozen in this generator from the pinned BRC texts:
  BRC-67 (0067.md sha256 2cb62d70...e88f232): step1 script TRUE (L17,28),
    step2 sum-in > sum-out STRICT (L19,32-36), step3 Merkle path / recursive
    ancestry (L21,40), step4 nLocktime/nSequence expected values (L23,49),
    defaults locktime 0 / sequence FFFFFFFF (L49).
  BRC-9 (0009.md sha256 cf082f98...8280e2, LEGACY/HISTORICAL per its own
    Status Note L17-19): step7 sum-in >= sum-out (L29) -- DEVIATES from
    BRC-67 step2 at zero fee; step8 locktime as requested (L30); step9 future
    locktime => all UINT_MAX sequences unless payment-channel (L31);
    step10/11 script+signature (L32-33); step12 requested output scripts and
    amounts (L34); step13 sufficient fee per host fee model (L35) -- the
    driver's minimum_tx_fee is that LOCAL fee model, not a BRC-67 number.

Merchant terms (expected_outputs script/amount, payment_terms locktime/
sequences beyond BRC-67 defaults, minimum_tx_fee floor) are supplied inputs
in the rows, kept distinct from the protocol rules above.  In the production
lane ExpectedOutput carries no output index and amount is ">= requested"
(pkgs/merkle/spv_package.bend verify_payment_outputs, comment L864-870);
L03 freezes that any-index/minimum reading explicitly.
"""
import hashlib
import hmac
import json
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
FINAL = 0xFFFFFFFF
H2000 = 2000


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    s = (3 * x1 * x1 * pow(2 * y1, -1, P) if x1 == x2
         else (y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    return (s * s - x1 - x2) % P, (s * (x1 - (s * s - x1 - x2) % P) - y1) % P


def mul(k, pt=G):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return r


def sec(priv):
    x, y = mul(priv)
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def p2pkh(pub):
    return bytes.fromhex("76a914") + hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest() + bytes.fromhex("88ac")


def der_int(v):
    d = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if d[0] & 0x80:
        d = b"\x00" + d
    return b"\x02" + bytes([len(d)]) + d


def sign_der(priv, digest):
    z = int.from_bytes(digest, "big") % N
    seed = priv.to_bytes(32, "big") + z.to_bytes(32, "big")
    key, val = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        key = hmac.digest(key, val + tag + seed, "sha256")
        val = hmac.digest(key, val, "sha256")
    while True:
        val = hmac.digest(key, val, "sha256")
        k = int.from_bytes(val, "big")
        if 0 < k < N:
            r = mul(k)[0] % N
            s = ((z + r * priv) * pow(k, -1, N)) % N
            if r and s:
                s = min(s, N - s)
                return bytes([0x30, len(der_int(r) + der_int(s))]) + der_int(r) + der_int(s)
        key = hmac.digest(key, val + b"\x00", "sha256")
        val = hmac.digest(key, val, "sha256")


def u32(v):
    return struct.pack("<I", v)


def u64(v):
    return struct.pack("<Q", v)


def compact(v):
    if v < 253:
        return bytes([v])
    if v <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", v)
    if v <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", v)
    return b"\xff" + struct.pack("<Q", v)


def field(b):
    return compact(len(b)) + b


def push(b):
    return bytes([len(b)]) + b


def raw_out(o):
    return u64(o[0]) + field(o[1])


def raw_tx(inputs, outputs, locktime=0):
    return (u32(2) + compact(len(inputs)) +
            b"".join(t + u32(v) + field(s) + u32(q) for t, v, s, q in inputs) +
            compact(len(outputs)) + b"".join(map(raw_out, outputs)) + u32(locktime))


def sighash(inputs, outputs, idx, source, locktime):
    sats, locking = source
    t, v, _, q = inputs[idx]
    pre = (u32(2) + dsha(b"".join(t2 + u32(v2) for t2, v2, _, _ in inputs)) +
           dsha(b"".join(u32(q2) for _, _, _, q2 in inputs)) +
           t + u32(v) + field(locking) + u64(sats) + u32(q) +
           dsha(b"".join(map(raw_out, outputs))) + u32(locktime) + u32(0x41))
    return dsha(pre)


def sign_inputs(skel, outputs, sources, privs, locktime=0):
    out = []
    for i, ((t, v, _, q), src, priv) in enumerate(zip(skel, sources, privs)):
        sig = push(sign_der(priv, sighash(skel, outputs, i, src, locktime)) + b"\x41")
        out.append((t, v, sig + push(sec(priv)), q))
    return out


# --- synthetic chain (NEW material, distinct from check.py / baseline) -----
SENDER, MERCH, OTHER = 31, 37, 41
sender_lock, merch_lock, other_lock = p2pkh(sec(SENDER)), p2pkh(sec(MERCH)), p2pkh(sec(OTHER))
FUND_OUTS = [(20000, sender_lock), (9000, other_lock)]
FUND = raw_tx([(bytes(32), FINAL, b"\x02\x21\x01", FINAL)], FUND_OUTS)
FUND_ID = dsha(FUND)
SIBLING = hashlib.sha256(b"W3-L synthetic right sibling").digest()
SRC0 = (20000, sender_lock)   # FUND:0
SRC1 = (9000, other_lock)     # FUND:1

_view_cache = {}


def mine_header(root):
    if root in _view_cache:
        return _view_cache[root]
    bits = 0x207FFFFF
    target = 0x7FFFFF << (8 * (0x20 - 3))
    prefix = u32(1) + bytes(32) + root + u32(1700002000) + u32(bits)
    for nonce in range(100000):
        cand = prefix + u32(nonce)
        if int.from_bytes(dsha(cand), "little") <= target:
            view = {"base_height": str(H2000),
                    "anchor": {"height": str(H2000), "id": dsha(cand).hex()},
                    "headers_hex": [cand.hex()]}
            _view_cache[root] = view
            return view
    raise AssertionError("header search")


def bump_single(tx):
    return compact(H2000) + bytes([1, 1, 0, 2]) + dsha(tx)


def bump_two(tx, sibling=SIBLING):
    return compact(H2000) + bytes([1, 2, 0, 2]) + dsha(tx) + bytes([1, 0]) + sibling


def beef_single(fund_tx, subject_tx):
    return (bytes.fromhex("0200beef01") + bump_single(fund_tx) +
            bytes([2, 1, 0]) + fund_tx + b"\x00" + subject_tx)


def atomic_bump_single(subject_tx, fund_tx=FUND):
    return b"\x01" * 4 + dsha(subject_tx) + beef_single(fund_tx, subject_tx)


def beef_chain(records, bump):
    """records: [(bump_index_or_None, tx)] mined-first order."""
    body = b"".join((b"\x01" + bytes([i]) if i is not None else b"\x00") + tx for i, tx in records)
    return bytes.fromhex("0200beef01") + bump + compact(len(records)) + body


def atomic_of(beef_bytes, subject_tx):
    return b"\x01" * 4 + dsha(subject_tx) + beef_bytes


def corrupt_unlock(unlock, off=8):
    b = bytearray(unlock)
    b[off] ^= 1
    return bytes(b)


# --- row helpers ------------------------------------------------------------
def pol(minfee="1", finality=None):
    return {"budget": 200, "chronicle": False, "minimum_tx_fee": minfee, "finality": finality}


def fin(height, mtp):
    return {"height": str(height), "median_time_past": str(mtp)}


def eo(script, sats):
    return {"locking_script_hex": script.hex(), "satoshis": str(sats)}


def ok_pay(tx, subject_fee, total_fee):
    return {"txid": dsha(tx).hex() if tx is not None else "", "subject_fee": str(subject_fee), "total_fee": str(total_fee)}


def ok_gen(tx, total_fee):
    return {"txid": dsha(tx).hex(), "total_fee": str(total_fee)}


def err(e):
    return {"error": e}


SRC67 = "BRC-0067-R003/R004/R005/R006/R007/R009/R010/R012 ReferenceRepos/BRCs/transactions/0067.md:17-24,28,32-36,40,49 (sha256 2cb62d70c5e63b16ffad2f97b00597e2856a6c4d9355d4d543948be8dd88f232)"
SRC9 = "BRC-0009-R001/R008/R009/R010/R011/R012/R013/R014 ReferenceRepos/BRCs/transactions/0009.md:17-19,29-35 LEGACY (sha256 cf082f98bc99ac65754a51ca2aa5e17580c3bebf5af6ef4f1b2ee2755b8280e2)"
ORACLE = "expectation frozen pre-Bend from independent Python BIP-143/RFC6979 signing oracle (keys 31/37/41, funding 20000+9000@2000) in this generator; txid/fee recomputed from constructed bytes"

CARDS = {f"W3-L{i:02d}": [] for i in range(1, 13)}


def add(card, scen, mode, profile, pkg, view, policy, expected, note, exp_outs=None, terms=None, tx_for_id=None):
    row = {"id": f"w3-l{card[-2:]}-{scen}", "card": card, "scenario": scen,
           "source": f"{SRC67}; {SRC9}; {ORACLE}; {note}",
           "mode": mode, "profile": profile, "bytes": pkg.hex(), "view": view, "policy": policy}
    if terms is not None:
        row["payment_terms"] = terms
    if exp_outs is not None:
        row["expected_outputs"] = exp_outs
    row["expected"] = expected
    CARDS[card].append(row)


def spend1(outputs, locktime=0, seq=FINAL, src=SRC0, prev=FUND_ID, vout=0, priv=SENDER):
    skel = [(prev, vout, b"", seq)]
    signed = sign_inputs(skel, outputs, [src], [priv], locktime)
    return raw_tx(signed, outputs, locktime), signed


def pay1(card, scen, tx, pkg, expected, note, exp_outs=None, terms=None, policy=None, view=None, mode="atomic"):
    add(card, scen, mode, "brc9-payment", pkg, view or mine_header(FUND_ID),
        policy or pol(), expected, note, exp_outs=exp_outs, terms=terms)


# ================= L01 valid offline signed payment =========================
c = "W3-L01"
for scen, outs, exp_sats in [
        ("exact-12345-fee655", [(12345, merch_lock), (7000, sender_lock)], 12345),
        ("exact-6000-fee1-change", [(6000, merch_lock), (13999, sender_lock)], 6000),
        ("single-19999-fee1", [(19999, merch_lock)], 19999),
        ("single-6000-nochange", [(6000, merch_lock)], 6000),
        ("exact-7777", [(7777, merch_lock), (12000, sender_lock)], 7777),
        ("exact-42-minimum", [(42, merch_lock), (19957, sender_lock)], 42)]:
    tx, _ = spend1(outs)
    fee = 20000 - sum(s for s, _ in outs)
    pay1(c, scen, tx, atomic_bump_single(tx), ok_pay(tx, fee, fee),
         f"BRC-9 step12/BRC-67 steps1-2: valid signed payment, exact merchant script+{exp_sats}, fee {fee}>0",
         exp_outs=[eo(merch_lock, exp_sats)])
# beef-mode twins (distinct rows: mode differs, same policy)
tx, _ = spend1([(9001, merch_lock), (10998, sender_lock)])
pay1(c, "beef-mode-9001", tx, beef_single(FUND, tx), ok_pay(tx, 1, 1),
     "non-atomic BEEF payment lane, exact merchant 9001, fee 1", exp_outs=[eo(merch_lock, 9001)], mode="beef")
tx, _ = spend1([(15000, merch_lock), (4000, sender_lock)])
pay1(c, "beef-mode-15000-fee1000", tx, beef_single(FUND, tx), ok_pay(tx, 1000, 1000),
     "non-atomic BEEF payment lane, exact merchant 15000, fee 1000", exp_outs=[eo(merch_lock, 15000)], mode="beef")

# ================= L02 script/amount neighbours =============================
c = "W3-L02"
tx, _ = spend1([(6000, other_lock), (13999, sender_lock)])
pay1(c, "right-value-wrong-script", tx, atomic_bump_single(tx), err("PaymentScriptMismatch/0"),
     "6000 sats to OTHER script: BRC-9 step12 script mismatch at expected index 0", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(5999, merch_lock), (14000, sender_lock)])
pay1(c, "right-script-short-by-1", tx, atomic_bump_single(tx), err("PaymentAmountShort/0"),
     "merchant script present with 5999<6000 requested: amount short", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)])
pay1(c, "right-script-exact-anchor", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "permitted neighbour: exact script+6000 passes", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(6001, merch_lock), (13998, sender_lock)])
pay1(c, "right-script-overpay-1", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "merchant script 6001>=6000 requested-minimum passes in this lane (amount is a requested minimum, pkgs comment >=; exact-amount merchant policy is local and not represented)", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(1, merch_lock), (19998, sender_lock)])
pay1(c, "right-script-1sat-short", tx, atomic_bump_single(tx), err("PaymentAmountShort/0"),
     "merchant script with only 1 sat <6000: short (no aggregation with change)", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)])
pay1(c, "second-expected-other-missing", tx, atomic_bump_single(tx), err("PaymentScriptMismatch/1"),
     "first expected consumed by merchant output; second expected (other 9000) has no distinct output", exp_outs=[eo(merch_lock, 6000), eo(other_lock, 9000)])
tx, _ = spend1([(6000, merch_lock), (9000, other_lock), (4999, sender_lock)])
pay1(c, "two-expected-both-present", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "two distinct expected outputs each consume a distinct subject output", exp_outs=[eo(merch_lock, 6000), eo(other_lock, 9000)])
tx, _ = spend1([(6000, sender_lock), (6000, merch_lock), (7999, sender_lock)])
pay1(c, "merchant-at-index1-anchor", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "permitted neighbour: merchant output present (any index in this lane, see L03)", exp_outs=[eo(merch_lock, 6000)])

# ================= L03 output index =========================================
c = "W3-L03"
NOTE_IDX = ("ExpectedOutput has NO index field (spv_package.bend:62-63) and BRC-9 step12 only requires "
            "the tx CONTAIN requested scripts/amounts; BRC-67 lists no output index. Frozen: any-index fulfillment")
tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)])
pay1(c, "merchant-index0", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1), NOTE_IDX, exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(13999, sender_lock), (6000, merch_lock)])
pay1(c, "merchant-index1", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1), NOTE_IDX + "; correct payment at another index still fulfills", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(5000, sender_lock), (8000, other_lock), (6000, merch_lock), (999, sender_lock)])
pay1(c, "merchant-index2-of-4", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1), NOTE_IDX, exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(5999, merch_lock), (6000, merch_lock), (7999, sender_lock)])
pay1(c, "short-decoy-before-exact", tx, atomic_bump_single(tx), ok_pay(tx, 998, 998),
     "scan passes a short same-script decoy and consumes the later sufficient output", exp_outs=[eo(merch_lock, 6000)])
# fee for above: 20000-(5999+6000+7999)=2 ... corrected below by construction assert in generator? keep fee computed:
CARDS[c][-1]["expected"] = ok_pay(tx, 2, 2)
tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)])
pay1(c, "two-expected-one-output", tx, atomic_bump_single(tx), err("PaymentScriptMismatch/1"),
     "duplicate expectation needs a SECOND distinct output; only one merchant output exists", exp_outs=[eo(merch_lock, 6000), eo(merch_lock, 6000)])
tx, _ = spend1([(6000, merch_lock), (6000, merch_lock), (7999, sender_lock)])
pay1(c, "two-expected-two-outputs", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "two identical merchant outputs satisfy two identical expectations distinctly", exp_outs=[eo(merch_lock, 6000), eo(merch_lock, 6000)])
tx, _ = spend1([(5999, merch_lock), (14000, sender_lock)])
pay1(c, "only-short-at-any-index", tx, atomic_bump_single(tx), err("PaymentAmountShort/0"),
     "nearest forbidden neighbour: script present everywhere needed but amount short", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(13999, sender_lock), (6000, merch_lock)])
pay1(c, "merchant-index1-second-expected", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "merchant at index1 as second expected output (change at index0) still fulfills", exp_outs=[eo(sender_lock, 13999), eo(merch_lock, 6000)])

# ================= L04 multiple outputs / change ============================
c = "W3-L04"
tx, _ = spend1([(6000, merch_lock), (13900, sender_lock)])
pay1(c, "change-does-not-top-up-merchant", tx, atomic_bump_single(tx), err("PaymentAmountShort/0"),
     "no aggregation: merchant6000+change13900=19900 does not satisfy merchant13900; change script differs", exp_outs=[eo(merch_lock, 13900)])
tx, _ = spend1([(6000, merch_lock), (13900, sender_lock)])
pay1(c, "correct-terms-with-change", tx, atomic_bump_single(tx), ok_pay(tx, 100, 100),
     "permitted neighbour: merchant6000 + sender change13900, fee100", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(3000, merch_lock), (3000, merch_lock), (13900, sender_lock)])
pay1(c, "split-merchant-no-aggregation", tx, atomic_bump_single(tx), err("PaymentAmountShort/0"),
     "two 3000 merchant outputs do not aggregate to one 6000 expectation", exp_outs=[eo(merch_lock, 6000)])
tx, _ = spend1([(3000, merch_lock), (3000, merch_lock), (13900, sender_lock)])
pay1(c, "split-merchant-two-expectations", tx, atomic_bump_single(tx), ok_pay(tx, 100, 100),
     "two 3000 expectations consume the two split outputs", exp_outs=[eo(merch_lock, 3000), eo(merch_lock, 3000)])
tx, _ = spend1([(6000, merch_lock), (13900, sender_lock)])
pay1(c, "wrong-locktime-term-with-change", tx, atomic_bump_single(tx), err("PaymentTermsLocktimeMismatch"),
     "merchant payment_terms locktime=500 vs tx locktime0 (BRC-67 step4 expected values); change irrelevant", exp_outs=[eo(merch_lock, 6000)], terms={"locktime": 500})
tx, _ = spend1([(6000, merch_lock), (13900, sender_lock)])
pay1(c, "wrong-sequence-term-with-change", tx, atomic_bump_single(tx), err("PaymentTermsSequenceMismatch/0"),
     "merchant terms expect sequence 0xfffffffe; tx sequence is UINT_MAX (BRC-67 step4)", exp_outs=[eo(merch_lock, 6000)], terms={"locktime": 0, "sequences": [0xFFFFFFFE]})
tx, _ = spend1([(6000, merch_lock), (13900, sender_lock)])
pay1(c, "sequence-count-term-with-change", tx, atomic_bump_single(tx), err("PaymentTermsSequenceCountMismatch"),
     "merchant terms list 2 sequences for a 1-input subject", exp_outs=[eo(merch_lock, 6000)], terms={"locktime": 0, "sequences": [FINAL, FINAL]})
tx, _ = spend1([(6000, merch_lock), (7000, other_lock), (6900, sender_lock)])
pay1(c, "three-outputs-wrong-second-term", tx, atomic_bump_single(tx), err("PaymentAmountShort/1"),
     "second expected (other 9000): other script IS present at 7000 (outputs merchant6000/other7000/sender6900) but short, so AmountShort/1 not script mismatch", exp_outs=[eo(merch_lock, 6000), eo(other_lock, 9000)])

# ================= L05 fee difference vs BRC-67 step2 =======================
c = "W3-L05"
NOTE_STRICT = "BRC-67 step2 (0067.md:19,35) sum-in>sum-out STRICT; BRC-9 step7 (0009.md:29) legacy >= DEVIATES at zero"
for scen, outs, expd, note, prof, eo_exp in [
        ("pos500-receipt-min0", [(6000, merch_lock), (13500, sender_lock)], ok_pay(None, 500, 500), "fee +500 passes strict >, minimum_tx_fee=0 isolates protocol rule from local floor", "brc67-receipt", None),
        ("pos1-receipt-min0", [(6000, merch_lock), (13999, sender_lock)], ok_pay(None, 1, 1), "fee +1 is the smallest positive difference and passes", "brc67-receipt", None),
        ("zero-receipt-min0", [(6000, merch_lock), (14000, sender_lock)], err("SubjectFeeNotPositive"), NOTE_STRICT + ": zero fee rejected even with local floor 0", "brc67-receipt", None),
        ("neg1-receipt-min0", [(6000, merch_lock), (14001, sender_lock)], err("InsufficientInputValue"), "outputs exceed inputs by 1 (negative fee): conservation fails before scripts", "brc67-receipt", None),
        ("zero-receipt-min1-localfloor", [(6000, merch_lock), (14000, sender_lock)], err("FeeBelowPolicy"), "same zero fee with LOCAL minimum 1: FeeBelowPolicy precedes subject-positivity (local fee model, BRC-9 step13)", "brc67-receipt", None),
        ("pos1-min2-localfloor", [(6000, merch_lock), (13999, sender_lock)], err("FeeBelowPolicy"), "fee+1 passes BRC-67 strict > but fails LOCAL floor 2 (merchant/local fee, not protocol)", "brc67-receipt", None),
        ("pos500-min500-eqfloor", [(6000, merch_lock), (13500, sender_lock)], ok_pay(None, 500, 500), "fee equals local floor 500: >= floor passes", "brc67-receipt", None),
        ("pos499-min500-localfloor", [(6000, merch_lock), (13501, sender_lock)], err("FeeBelowPolicy"), "fee 499 < local floor 500", "brc67-receipt", None)]:
    tx, _ = spend1(outs)
    if isinstance(expd, dict) and "txid" in expd:
        expd = ok_pay(tx, expd["subject_fee"], expd["total_fee"])
    minfee = "0" if scen.endswith("min0") else ("1" if scen.endswith("min1-localfloor") else ("2" if scen.endswith("min2-localfloor") else "500"))
    add(c, scen, "atomic", prof, atomic_bump_single(tx), mine_header(FUND_ID), pol(minfee), expd, note)
tx, _ = spend1([(6000, merch_lock), (14000, sender_lock)])
pay1(c, "zero-payment-min0", tx, atomic_bump_single(tx), err("SubjectFeeNotPositive"),
     "payment lane inherits receipt strict >: zero fee rejected before output matching", exp_outs=[eo(merch_lock, 6000)], policy=pol("0"))
tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)])
pay1(c, "pos1-payment-min0", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "permitted neighbour: fee+1 payment passes at floor 0", exp_outs=[eo(merch_lock, 6000)], policy=pol("0"))

# ================= L06 parent altered after signing =========================
c = "W3-L06"
P_OUTS = [(6000, merch_lock), (13999, sender_lock)]
tx_ok, _ = spend1(P_OUTS)
pay1(c, "anchor-original-parent", tx_ok, atomic_bump_single(tx_ok), ok_pay(tx_ok, 1, 1),
     "permitted neighbour: payment signed over original parent (20000, sender lock)", exp_outs=[eo(merch_lock, 6000)])


def fund_variant(outs):
    return raw_tx([(bytes(32), FINAL, b"\x02\x21\x01", FINAL)], outs)


for scen, fouts, bump_updated, expd, note in [
        ("parent-amount-19999-bump-orig", [(19999, sender_lock), (9000, other_lock)], False,
         err("GraphFailure/BumpMissingTxid"), "parent amount altered after signing; BUMP still commits original txid (0067 step3)"),
        ("parent-amount-20001-bump-orig", [(20001, sender_lock), (9000, other_lock)], False,
         err("GraphFailure/BumpMissingTxid"), "parent amount raised after signing; BUMP still commits original txid"),
        ("parent-script-bump-orig", [(20000, other_lock), (9000, other_lock)], False,
         err("GraphFailure/BumpMissingTxid"), "parent locking script altered; BUMP still commits original txid"),
        ("parent-outputs-swapped-bump-orig", [(9000, other_lock), (20000, sender_lock)], False,
         err("GraphFailure/BumpMissingTxid"), "parent outputs swapped; BUMP still commits original txid"),
        ("parent-amount-19999-bump-updated", [(19999, sender_lock), (9000, other_lock)], True,
         err("ScriptInvalid/0/FalseFinalTop"), "BUMP updated to altered parent: BIP-143 preimage amount (20000 signed) != supplied 19999, signature fails (BRC-67 step1)"),
        ("parent-amount-20001-bump-updated", [(20001, sender_lock), (9000, other_lock)], True,
         err("ScriptInvalid/0/FalseFinalTop"), "BUMP updated: signed preimage amount 20000 != supplied 20001")]:
    fv = fund_variant(fouts)
    if bump_updated:
        # subject prevout MUST name the altered parent txid (outpoint resolution),
        # while its signature is over the ORIGINAL (20000, sender_lock) source.
        # Outputs sum 19998 so fee vs either altered parent (19999/20001) is >=1
        # and the local floor passes before the script check is reached.
        tx_ok, _signed = spend1([(6000, merch_lock), (13998, sender_lock)], src=SRC0, prev=dsha(fv))
        pkg = b"\x01" * 4 + dsha(tx_ok) + beef_single(fv, tx_ok)
        view = mine_header(dsha(fv))
    else:
        pkg = b"\x01" * 4 + dsha(tx_ok) + beef_single(FUND, tx_ok).replace(FUND, fv, 1) if False else None
        # build manually: bump commits ORIGINAL fund, record carries altered fund
        beef = bytes.fromhex("0200beef01") + bump_single(FUND) + bytes([2, 1, 0]) + fv + b"\x00" + tx_ok
        pkg = b"\x01" * 4 + dsha(tx_ok) + beef
        view = mine_header(FUND_ID)
    pay1(c, scen, tx_ok, pkg, expd, note, exp_outs=[eo(merch_lock, 6000)], view=view)
# re-signed over altered parent -> valid for that parent
fv = fund_variant([(19999, sender_lock), (9000, other_lock)])
tx2, _ = spend1([(6000, merch_lock), (13998, sender_lock)], src=(19999, sender_lock), prev=dsha(fv))
pkg2 = b"\x01" * 4 + dsha(tx2) + beef_single(fv, tx2)
pay1(c, "resigned-over-altered-parent", tx2, pkg2, ok_pay(tx2, 1, 1),
     "permitted neighbour: payment signed over the altered parent itself validates against that parent", exp_outs=[eo(merch_lock, 6000)], view=mine_header(dsha(fv)))

# ================= L07 signature / preimage =================================
c = "W3-L07"
outs = [(6000, merch_lock), (13999, sender_lock)]
tx, signed = spend1(outs)
pay1(c, "valid-sig-anchor", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "valid BIP-143 signature under policy minimum 1 (BRC-67 step1, BRC-9 step11)", exp_outs=[eo(merch_lock, 6000)])
bad = raw_tx([(signed[0][0], signed[0][1], corrupt_unlock(signed[0][2], 8), signed[0][3])], outs)
pay1(c, "corrupted-sig-byte8", bad, atomic_bump_single(bad), err("ScriptInvalid/0/FalseFinalTop"),
     "one byte flipped inside DER signature, same policy/terms: CHECKSIG fails", exp_outs=[eo(merch_lock, 6000)])
bad2 = raw_tx([(signed[0][0], signed[0][1], corrupt_unlock(signed[0][2], 20), signed[0][3])], outs)
pay1(c, "corrupted-sig-byte20", bad2, atomic_bump_single(bad2), err("ScriptInvalid/0/FalseFinalTop"),
     "second corrupted-signature witness at a different DER offset, same policy", exp_outs=[eo(merch_lock, 6000)])
chg = raw_tx(signed, [(6001, merch_lock), (13998, sender_lock)])
pay1(c, "changed-output-preimage", chg, atomic_bump_single(chg), err("ScriptInvalid/0/FalseFinalTop"),
     "signed outputs changed 6000->6001 / 13999->13998 after signing (fee stays 1 so the local floor passes): hash_outputs in preimage differs", exp_outs=[eo(merch_lock, 6000)])
chg2 = raw_tx(signed, [(6000, merch_lock), (13998, sender_lock)])
pay1(c, "changed-change-preimage", chg2, atomic_bump_single(chg2), err("ScriptInvalid/0/FalseFinalTop"),
     "change output altered after signing: preimage differs although merchant output unchanged", exp_outs=[eo(merch_lock, 6000)])
chg3 = raw_tx(signed, outs, locktime=1)
pay1(c, "changed-locktime-preimage", chg3, atomic_bump_single(chg3), err("ScriptInvalid/0/FalseFinalTop"),
     "locktime byte changed 0->1 after signing (sequences final so finality gate passes): preimage differs, script fails before terms", exp_outs=[eo(merch_lock, 6000)])
tx3, _ = spend1([(6001, merch_lock), (13998, sender_lock)])
pay1(c, "valid-sig-different-outputs", tx3, atomic_bump_single(tx3), ok_pay(tx3, 1, 1),
     "permitted neighbour: freshly signed 6001 payment passes under same policy", exp_outs=[eo(merch_lock, 6000)])
tx4, _ = spend1(outs)
pay1(c, "valid-sig-beef-mode", tx4, beef_single(FUND, tx4), ok_pay(tx4, 1, 1),
     "valid signature also passes the non-atomic BEEF payment lane, same policy", exp_outs=[eo(merch_lock, 6000)], mode="beef")

# ================= L08 finality / height boundaries =========================
# terms helpers
def terms_lt_seq(lt, seqs):
    return {"locktime": lt, "sequences": seqs}


c = "W3-L08"
# a default final PASS
tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)])
pay1(c, "lt0-final-default-pass", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "locktime0 + final sequence: absolute finality, default terms (0067 defaults L49)", exp_outs=[eo(merch_lock, 6000)])
# b locktime0 nonfinal seq, exact terms, no context
tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)], seq=0xFFFFFFFE)
pay1(c, "lt0-nonfinalseq-exactterms-pass", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "locktime0 makes tx final regardless of sequence (consensus); exact terms match 0xfffffffe, no finality context needed", exp_outs=[eo(merch_lock, 6000)], terms=terms_lt_seq(0, [0xFFFFFFFE]))
# c locktime0 nonfinal seq, default terms -> terms reject (finality passes)
pay1(c, "lt0-nonfinalseq-defaultterms-reject", tx, atomic_bump_single(tx), err("PaymentTermsSequenceMismatch/0"),
     "finality passes (lt0) but BRC-67 step4 default terms require UINT_MAX sequence", exp_outs=[eo(merch_lock, 6000)])
# d locktime1000 nonfinal, height1001
tx1000, _ = spend1([(6000, merch_lock), (13999, sender_lock)], locktime=1000, seq=0xFFFFFFFE)
T1000 = terms_lt_seq(1000, [0xFFFFFFFE])
pay1(c, "height-lt1000-h1001-pass", tx1000, atomic_bump_single(tx1000), ok_pay(tx1000, 1, 1),
     "height-based (<500M): locktime1000 < supplied height1001, exact terms match", exp_outs=[eo(merch_lock, 6000)], terms=T1000, policy=pol("1", fin(1001, 0)))
pay1(c, "height-lt1000-h1000-equal-reject", tx1000, atomic_bump_single(tx1000), err("NonFinal"),
     "locktime == height cutoff is NOT final (strict <)", exp_outs=[eo(merch_lock, 6000)], terms=T1000, policy=pol("1", fin(1000, 0)))
pay1(c, "height-lt1000-noctx-reject", tx1000, atomic_bump_single(tx1000), err("MissingFinalityContext"),
     "non-final seq + nonzero locktime without supplied authenticated finality fails closed", exp_outs=[eo(merch_lock, 6000)], terms=T1000)
# f locktime1000 seq final, no context, exact terms
txf, _ = spend1([(6000, merch_lock), (13999, sender_lock)], locktime=1000, seq=FINAL)
pay1(c, "lt1000-allfinal-exactterms-pass", txf, atomic_bump_single(txf), ok_pay(txf, 1, 1),
     "all sequences UINT_MAX => final without context (BRC-9 step9); exact terms lt1000/final match", exp_outs=[eo(merch_lock, 6000)], terms=terms_lt_seq(1000, [FINAL]))
pay1(c, "lt1000-allfinal-defaultterms-reject", txf, atomic_bump_single(txf), err("PaymentTermsLocktimeMismatch"),
     "final but locktime1000 != default expected 0 (BRC-67 step4)", exp_outs=[eo(merch_lock, 6000)])
# h/i neighbourhoods
tx999, _ = spend1([(6000, merch_lock), (13999, sender_lock)], locktime=999, seq=0xFFFFFFFE)
pay1(c, "height-lt999-h1000-pass", tx999, atomic_bump_single(tx999), ok_pay(tx999, 1, 1),
     "locktime999 < height1000 passes", exp_outs=[eo(merch_lock, 6000)], terms=terms_lt_seq(999, [0xFFFFFFFE]), policy=pol("1", fin(1000, 0)))
tx1001, _ = spend1([(6000, merch_lock), (13999, sender_lock)], locktime=1001, seq=0xFFFFFFFE)
pay1(c, "height-lt1001-h1000-reject", tx1001, atomic_bump_single(tx1001), err("NonFinal"),
     "locktime1001 > height1000 not final against supplied height", exp_outs=[eo(merch_lock, 6000)], terms=terms_lt_seq(1001, [0xFFFFFFFE]), policy=pol("1", fin(1000, 0)))

# ================= L09 time locktime threshold ==============================
c = "W3-L09"
NOTE_TIME = "locktime>=500000000 is TIME-based vs supplied median_time_past clock; <500000000 is height-based (threshold inclusive on time side)"
for scen, lt, finv, expd, note in [
        ("time-500000100-mtp101-pass", 500000100, fin(1000, 500000101), "ok", "locktime < supplied median clock by 1"),
        ("time-500000100-mtp-eq-reject", 500000100, fin(1000, 500000100), err("NonFinal"), "locktime == median clock: strict < fails"),
        ("time-eq-threshold-mtp101-pass", 500000000, fin(1000, 500000001), "ok", "locktime exactly 500000000 takes TIME branch; < median passes"),
        ("time-eq-threshold-mtp-eq-reject", 500000000, fin(1000, 500000000), err("NonFinal"), "exactly at threshold and at median: non-final"),
        ("below-threshold-median-huge-h1000-reject", 499999999, fin(1000, 1700000000), err("NonFinal"), "499999999 < threshold => HEIGHT branch: vs height1000 non-final despite huge median (branch selection witness)"),
        ("below-threshold-h500m-median0-pass", 499999999, fin(500000000, 0), "ok", "below threshold => height branch: 499999999 < supplied height500000000 passes despite median0"),
        ("time-500000100-mtp99-reject", 500000100, fin(999999999, 500000099), err("NonFinal"), "time branch ignores huge height: locktime > median by1 fails"),
        ("time-500000100-noctx-reject", 500000100, None, err("MissingFinalityContext"), "time locktime without supplied clock/context fails closed")]:
    tx, _ = spend1([(6000, merch_lock), (13999, sender_lock)], locktime=lt, seq=0xFFFFFFFE)
    expd2 = ok_pay(tx, 1, 1) if expd == "ok" else expd
    pay1(c, scen, tx, atomic_bump_single(tx), expd2, NOTE_TIME + "; " + note,
         exp_outs=[eo(merch_lock, 6000)], terms=terms_lt_seq(lt, [0xFFFFFFFE]), policy=pol("1", finv))

# ================= L10 mined vs recursive parents ===========================
c = "W3-L10"
# direct mined parent (already the L01 shape, new outputs)
tx, _ = spend1([(8000, merch_lock), (11999, sender_lock)])
pay1(c, "all-parents-mined-direct", tx, atomic_bump_single(tx), ok_pay(tx, 1, 1),
     "0067 step3 mined case: sole parent directly BUMP-anchored at height2000", exp_outs=[eo(merch_lock, 8000)])
# recursive: F(mined) -> M(unmined, sender 15000, fee5000) -> P(merchant14000, fee1000)
m_skel = [(FUND_ID, 0, b"", FINAL)]
m_signed = sign_inputs(m_skel, [(15000, sender_lock)], [SRC0], [SENDER])
M_TX = raw_tx(m_signed, [(15000, sender_lock)])
p_skel = [(dsha(M_TX), 0, b"", FINAL)]
p_signed = sign_inputs(p_skel, [(14000, merch_lock)], [(15000, sender_lock)], [SENDER])
P_TX = raw_tx(p_signed, [(14000, merch_lock)])
rec_beef = beef_chain([(0, FUND), (None, M_TX), (None, P_TX)], bump_two(FUND))
rec_view = mine_header(dsha(dsha(FUND) + SIBLING))
pay1(c, "one-unmined-parent-recursive", P_TX, atomic_of(rec_beef, P_TX), ok_pay(P_TX, 1000, 6000),
     "0067 step3 unmined case: history followed M->mined FUND; subject fee1000, total6000 (M fee5000)", exp_outs=[eo(merch_lock, 14000)], view=rec_view)
# corrupt M signature
m_bad_signed = [(m_signed[0][0], m_signed[0][1], corrupt_unlock(m_signed[0][2], 8), m_signed[0][3])]
M_BAD = raw_tx(m_bad_signed, [(15000, sender_lock)])
# rebuild P over M_BAD txid so graph/resolution reaches M script check (P signed over M_BAD:0 amount15000 sender)
p2_skel = [(dsha(M_BAD), 0, b"", FINAL)]
p2_signed = sign_inputs(p2_skel, [(14000, merch_lock)], [(15000, sender_lock)], [SENDER])
P2_TX = raw_tx(p2_signed, [(14000, merch_lock)])
rec_beef_bad = beef_chain([(0, FUND), (None, M_BAD), (None, P2_TX)], bump_two(FUND))
pay1(c, "unmined-parent-bad-sig", P2_TX, atomic_of(rec_beef_bad, P2_TX), err("ScriptInvalid/0/FalseFinalTop"),
     "recursive verification replays the unmined parent: its corrupted signature fails even though subject sig is valid", exp_outs=[eo(merch_lock, 14000)], view=rec_view)
# txid-only parent (beef mode)
tx, _ = spend1([(8000, merch_lock), (11999, sender_lock)])
txidonly = bytes.fromhex("0200beef01") + bump_single(FUND) + bytes([2, 2]) + FUND_ID + b"\x00" + tx
pay1(c, "parent-txid-only-beef", tx, txidonly, err("MissingParentOutput"),
     "parent supplied as txid-only cannot supply amount/script (raw parent required)", exp_outs=[eo(merch_lock, 8000)], mode="beef")
# corrupt BUMP sibling on recursive package
bad_sib = bytes([SIBLING[0] ^ 1]) + SIBLING[1:]
rec_beef_badsib = beef_chain([(0, FUND), (None, M_TX), (None, P_TX)], bump_two(FUND, bad_sib))
pay1(c, "recursive-bump-sibling-corrupt", P_TX, atomic_of(rec_beef_badsib, P_TX), err("GraphFailure/Spv/RootMismatch"),
     "corrupted sibling cannot fold to anchored root at height2000", exp_outs=[eo(merch_lock, 14000)], view=rec_view)
# multi-input: both parents mined directly
skel = [(FUND_ID, 0, b"", FINAL), (FUND_ID, 1, b"", FINAL)]
signed = sign_inputs(skel, [(25000, merch_lock)], [SRC0, SRC1], [SENDER, OTHER])
multi_tx = raw_tx(signed, [(25000, merch_lock)])
pay1(c, "multiinput-both-parents-mined", multi_tx, atomic_bump_single(multi_tx), ok_pay(multi_tx, 4000, 4000),
     "both input parents (FUND:0, FUND:1) directly mined; inputs29000-outputs25000 fee4000", exp_outs=[eo(merch_lock, 25000)])
# multi-input recursive+mined: P spends M:0 (15000) + FUND:1 (9000)
skel2 = [(dsha(M_TX), 0, b"", FINAL), (FUND_ID, 1, b"", FINAL)]
signed2 = sign_inputs(skel2, [(23000, merch_lock)], [(15000, sender_lock), SRC1], [SENDER, OTHER])
P3_TX = raw_tx(signed2, [(23000, merch_lock)])
rec3 = beef_chain([(0, FUND), (None, M_TX), (None, P3_TX)], bump_two(FUND))
pay1(c, "multiinput-recursive-plus-mined", P3_TX, atomic_of(rec3, P3_TX), ok_pay(P3_TX, 1000, 6000),
     "one branch recursive through unmined M, other branch directly mined; subject fee1000 total6000", exp_outs=[eo(merch_lock, 23000)], view=rec_view)
# same but M sig corrupt
skel3 = [(dsha(M_BAD), 0, b"", FINAL), (FUND_ID, 1, b"", FINAL)]
signed3 = sign_inputs(skel3, [(23000, merch_lock)], [(15000, sender_lock), SRC1], [SENDER, OTHER])
P4_TX = raw_tx(signed3, [(23000, merch_lock)])
rec4 = beef_chain([(0, FUND), (None, M_BAD), (None, P4_TX)], bump_two(FUND))
pay1(c, "multiinput-recursive-branch-badsig", P4_TX, atomic_of(rec4, P4_TX), err("ScriptInvalid/0/FalseFinalTop"),
     "unmined parent branch fails recursive replay; mined branch cannot rescue it", exp_outs=[eo(merch_lock, 23000)], view=rec_view)

# ================= L11 multi-input branch failure ===========================
c = "W3-L11"
skel = [(FUND_ID, 0, b"", FINAL), (FUND_ID, 1, b"", FINAL)]
outs11 = [(25000, merch_lock)]
signed = sign_inputs(skel, outs11, [SRC0, SRC1], [SENDER, OTHER])
tx = raw_tx(signed, outs11)
pay1(c, "both-branches-valid", tx, atomic_bump_single(tx), ok_pay(tx, 4000, 4000),
     "both inputs valid (29000 in, 25000 out, fee4000)", exp_outs=[eo(merch_lock, 25000)])
bad0 = raw_tx([(signed[0][0], signed[0][1], corrupt_unlock(signed[0][2], 8), signed[0][3]), signed[1]], outs11)
pay1(c, "branch0-sig-corrupt", bad0, atomic_bump_single(bad0), err("ScriptInvalid/0/FalseFinalTop"),
     "first branch signature corrupted; second branch valid cannot rescue", exp_outs=[eo(merch_lock, 25000)])
bad1 = raw_tx([signed[0], (signed[1][0], signed[1][1], corrupt_unlock(signed[1][2], 8), signed[1][3])], outs11)
pay1(c, "branch1-sig-corrupt", bad1, atomic_bump_single(bad1), err("ScriptInvalid/1/FalseFinalTop"),
     "second branch signature corrupted; first branch valid, failure reported at input1", exp_outs=[eo(merch_lock, 25000)])
skel_sw = [(FUND_ID, 1, b"", FINAL), (FUND_ID, 0, b"", FINAL)]
signed_sw = sign_inputs(skel_sw, outs11, [SRC1, SRC0], [OTHER, SENDER])
txsw = raw_tx(signed_sw, outs11)
pay1(c, "swapped-input-order-valid", txsw, atomic_bump_single(txsw), ok_pay(txsw, 4000, 4000),
     "permitted neighbour: branches swapped and re-signed in new order passes", exp_outs=[eo(merch_lock, 25000)])
chg = raw_tx(signed, [(25001, merch_lock)])
pay1(c, "output-changed-after-both-sign", chg, atomic_bump_single(chg), err("ScriptInvalid/0/FalseFinalTop"),
     "output altered after both branches signed: first input preimage fails first", exp_outs=[eo(merch_lock, 25000)])
# second input sequence changed after signing (locktime0 so finality gate passes)
seq_bad = raw_tx([signed[0], (signed[1][0], signed[1][1], signed[1][2], 0xFFFFFFFE)], outs11)
pay1(c, "branch1-sequence-changed", seq_bad, atomic_bump_single(seq_bad), err("ScriptInvalid/0/FalseFinalTop"),
     "input1 sequence altered after signing: BIP-143 hash_sequence commits to ALL input sequences in EVERY input preimage, so input0 signature fails first at index0", exp_outs=[eo(merch_lock, 25000)])
# one parent branch altered (FUND:1 amount) with bump committing original FUND
fv = fund_variant([(20000, sender_lock), (8999, other_lock)])
beef = bytes.fromhex("0200beef01") + bump_single(FUND) + bytes([2, 1, 0]) + fv + b"\x00" + tx
pay1(c, "branch1-parent-altered-bump-orig", tx, b"\x01" * 4 + dsha(tx) + beef, err("GraphFailure/BumpMissingTxid"),
     "second branch parent amount altered; BUMP commits original FUND txid", exp_outs=[eo(merch_lock, 25000)])
tx1, _ = spend1([(28999, merch_lock)], src=SRC0, priv=SENDER)  # placeholder replaced below
# fee-1 multi-input valid control: outputs 28999 from 29000
signed1 = sign_inputs(skel, [(28999, merch_lock)], [SRC0, SRC1], [SENDER, OTHER])
txf1 = raw_tx(signed1, [(28999, merch_lock)])
pay1(c, "both-branches-valid-fee1", txf1, atomic_bump_single(txf1), ok_pay(txf1, 1, 1),
     "permitted neighbour: both branches valid with minimal positive fee1", exp_outs=[eo(merch_lock, 28999)])

# ================= L12 merchant terms vs valid receipt ======================
c = "W3-L12"
tx, _ = spend1([(7777, merch_lock), (12222, sender_lock)])
pkg = atomic_bump_single(tx)
add(c, "receipt-valid", "atomic", "brc67-receipt", pkg, mine_header(FUND_ID), pol(),
    ok_pay(tx, 1, 1), "valid receipt decision alone: BRC-67 steps1-4 pass, no merchant output terms checked")
pay1(c, "payment-valid-same-bytes", tx, pkg, ok_pay(tx, 1, 1),
     "same bytes + merchant expectation merchant7777: payment fulfilled (separately observable from receipt row)", exp_outs=[eo(merch_lock, 7777)])
pay1(c, "payment-short-merchant7778", tx, pkg, err("PaymentAmountShort/0"),
     "SAME valid package fails merchant amount term by 1 (7777<7778) while receipt row passes", exp_outs=[eo(merch_lock, 7778)])
pay1(c, "payment-wrong-merchant-script", tx, pkg, err("PaymentScriptMismatch/0"),
     "same valid package pays other script 7777 in expectation: merchant script term fails, receipt still passes", exp_outs=[eo(other_lock, 7777)])
pay1(c, "payment-wrong-locktime-term", tx, pkg, err("PaymentTermsLocktimeMismatch"),
     "same valid package under merchant locktime term 500 (tx lt0) fails payment terms; receipt default terms pass", exp_outs=[eo(merch_lock, 7777)], terms={"locktime": 500})
add(c, "receipt-wrong-locktime-term", "atomic", "brc67-receipt", pkg, mine_header(FUND_ID), pol(),
    err("PaymentTermsLocktimeMismatch"), "receipt lane with the same wrong locktime term also fails: terms are shared, merchant outputs are payment-only", terms={"locktime": 500})
add(c, "generic-package-same-bytes", "atomic", "generic-package", pkg, mine_header(FUND_ID), pol(),
    ok_gen(tx, 1), "protocol package validity alone (generic) passes; it makes NO merchant-terms decision")
pay1(c, "payment-extra-missing-output", tx, pkg, err("PaymentScriptMismatch/1"),
     "merchant expects merchant7777 PLUS other9000: second term absent though receipt passes", exp_outs=[eo(merch_lock, 7777), eo(other_lock, 9000)])

# --- write -------------------------------------------------------------------
if __name__ == "__main__":
    for card in sorted(CARDS):
        rows = CARDS[card]
        ids = [r["id"] for r in rows]
        assert len(ids) == len(set(ids)), card
        distinct = len({json.dumps(r, sort_keys=True) for r in rows})
        path = OUT / f"{card}.jsonl"
        path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows), encoding="utf-8", newline="\n")
        print(card, len(rows), "distinct", distinct)
