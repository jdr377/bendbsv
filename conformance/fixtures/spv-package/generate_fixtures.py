from pathlib import Path
import copy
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

def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    slope = (3 * x1 * x1 * pow(2 * y1, -1, P) if x1 == x2
             else (y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P

def multiply(k, point):
    accumulator = None
    while k:
        if k & 1:
            accumulator = add(accumulator, point)
        k >>= 1
        point = add(point, point)
    return accumulator

def be32(value):
    return value.to_bytes(32, "big")

def sec(priv):
    x, y = multiply(priv, G)
    return bytes([2 | (y & 1)]) + be32(x)

def signatures(priv, digest):
    z = int.from_bytes(digest, "big") % N
    seed = be32(priv) + be32(z)
    key, value = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        key = hmac.digest(key, value + tag + seed, "sha256")
        value = hmac.digest(key, value, "sha256")
    while True:
        value = hmac.digest(key, value, "sha256")
        k = int.from_bytes(value, "big")
        if 0 < k < N:
            r = multiply(k, G)[0] % N
            s = ((z + r * priv) * pow(k, -1, N)) % N
            if r and s:
                s = min(s, N - s)
                q = multiply(priv, G)
                inv = pow(s, -1, N)
                checked = add(multiply((z * inv) % N, G), multiply((r * inv) % N, q))
                assert checked is not None and checked[0] % N == r
                return r, s
        key = hmac.digest(key, value + b"\x00", "sha256")
        value = hmac.digest(key, value, "sha256")

def der_int(value):
    data = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if data[0] & 128:
        data = b"\x00" + data
    return b"\x02" + bytes([len(data)]) + data

def der_signature(priv, digest):
    r, s = signatures(priv, digest)
    payload = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(payload)]) + payload

def u32(value):
    return struct.pack("<I", value)

def u64(value):
    return struct.pack("<Q", value)

def compact(value):
    if value < 253:
        return bytes([value])
    if value <= 0xffff:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)

def field(value):
    return compact(len(value)) + value

def push(value):
    assert len(value) <= 75
    return bytes([len(value)]) + value

def raw_out(output):
    sats, locking = output
    return u64(sats) + field(locking)

def raw_tx(inputs, outputs, locktime=0):
    return (u32(2) + compact(len(inputs)) +
            b"".join(txid + u32(vout) + field(script) + u32(sequence)
                     for txid, vout, script, sequence in inputs) +
            compact(len(outputs)) + b"".join(map(raw_out, outputs)) + u32(locktime))

def sighash(inputs, outputs, index, source, scope, locktime=0):
    sats, locking = source
    if scope == 0x61:
        stubbed = [(txid, vout, locking if i == index else b"", seq)
                   for i, (txid, vout, _, seq) in enumerate(inputs)]
        return dsha(raw_tx(stubbed, outputs, locktime=locktime) + u32(scope))
    txid, vout, _, sequence = inputs[index]
    return dsha(
        u32(2) + dsha(b"".join(txid + u32(vout) for txid, vout, _, _ in inputs)) +
        dsha(b"".join(u32(seq) for _, _, _, seq in inputs)) +
        txid + u32(vout) + field(locking) + u64(sats) + u32(sequence) +
        dsha(b"".join(map(raw_out, outputs))) + u32(locktime) + u32(scope)
    )

def p2pkh(pubkey):
    digest = hashlib.new("ripemd160", hashlib.sha256(pubkey).digest()).digest()
    return bytes.fromhex("76a914") + digest + bytes.fromhex("88ac")

def sign_spend(inputs, outputs, sources, forms, scopes, locktime=0):
    result = []
    for index, ((prev, vout, _, seq), (form, priv), scope) in enumerate(zip(inputs, forms, scopes)):
        signature = push(der_signature(priv, sighash(inputs, outputs, index, sources[index], scope, locktime=locktime)) + bytes([scope]))
        if form == "p2pkh":
            unlocking = signature + push(sec(priv))
        elif form == "multisig":
            unlocking = b"\x00" + signature
        else:
            unlocking = signature
        result.append((prev, vout, unlocking, seq))
    return result

def bump(funded, sibling, height=1000):
    return compact(height) + bytes([1, 2, 0, 2]) + dsha(funded) + bytes([1, 0]) + sibling

def header(root, valid, first_nonce=0):
    bits = 0x207fffff
    target = 0x7fffff << (8 * (0x20 - 3))
    prefix = u32(1) + bytes(32) + root + u32(1700000000) + u32(bits)
    for nonce in range(first_nonce, first_nonce + 256):
        candidate = prefix + u32(nonce)
        if (int.from_bytes(dsha(candidate), "little") <= target) == valid:
            return candidate
    raise AssertionError("fixture header search")

def with_anchor(header_bytes):
    return {"base_height": "1000", "anchor": {"height": "1000", "id": dsha(header_bytes).hex()},
            "headers_hex": [header_bytes.hex()]}

def beef(root, middle, subject, sibling, version=2):
    records = [b"\x01\x00" + root, b"\x00" + middle, b"\x00" + subject]
    if version == 1:
        records = [root + b"\x01\x00", middle + b"\x00", subject + b"\x00"]
    return bytes([version, 0, 190, 239, 1]) + bump(root, sibling) + compact(len(records)) + b"".join(records)

fund_outputs = [(5000, p2pkh(sec(1))), (7000, p2pkh(sec(2)))]
fund = raw_tx([(bytes(32), 0xffffffff, bytes.fromhex("0101"), 0xffffffff)], fund_outputs)
fund_inputs = [(dsha(fund), j, b"", 0xffffffff) for j in range(2)]
pushdrop = push(bytes.fromhex("b001")) + b"\x75" + push(sec(1)) + b"\xac"
multisig = b"\x51" + push(sec(1)) + push(sec(2)) + b"\x52\xae"
mid_outputs = [(6000, pushdrop), (5700, multisig)]
sibling = hashlib.sha256(b"BRC-74 fixed synthetic right sibling").digest()
root = dsha(dsha(fund) + sibling)
main_header = header(root, True)
good_view = with_anchor(main_header)
policy = {"budget": 200, "chronicle": False, "minimum_tx_fee": "1", "finality": None}
cases = []

def add_case(name, mode, package, view, options, expected, note):
    cases.append({"id": name, "mode": mode, "bytes": package.hex(), "view": view, "policy": options,
                  "expected": expected, "source": {
                      "protocols": "BRC-9/67, BRC-62/95/96, BRC-74, BRC-47/48",
                      "oracle": "Independent Python stdlib wire serialization, SHA256d, BIP-143/OTDA and RFC6979 reference arithmetic",
                      "note": note}})

def atomic(package, subject):
    return b"\x01" * 4 + dsha(subject) + package

def expected(subject):
    return {"txid": dsha(subject).hex(), "total_fee": "500"}

def chain(scopes):
    mid_inputs = sign_spend(fund_inputs, mid_outputs, fund_outputs, [("p2pkh", 1), ("p2pkh", 2)], scopes)
    mid = raw_tx(mid_inputs, mid_outputs)
    last_inputs = [(dsha(mid), j, b"", 0xffffffff) for j in range(2)]
    last_outputs = [(11500, b"\x51")]
    sign = sign_spend(last_inputs, last_outputs, mid_outputs, [("pushdrop", 1), ("multisig", 2)], scopes)
    return mid, raw_tx(sign, last_outputs), sign, last_outputs

mid, last, last_inputs, last_outputs = chain([0x41, 0x41])
package = beef(fund, mid, last, sibling)
add_case("spv-multi-hop-beef-v2", "beef", package, good_view, policy, expected(last),
         "Two inputs at each hop. P2PKH parents feed a PushDrop and multisig pair. Fees are 300 + 200 sats.")
add_case("spv-multi-hop-beef-v1", "beef", beef(fund, mid, last, sibling, 1), good_view, policy, expected(last),
         "Same signed chain in BEEF V1.")
add_case("spv-multi-hop-atomic-v2", "atomic", atomic(package, last), good_view, policy, expected(last),
         "Atomic BEEF subject binds the final transaction in the signed chain.")
add_case("spv-multi-hop-atomic-v1", "atomic", atomic(beef(fund, mid, last, sibling, 1), last), good_view, policy, expected(last),
         "BRC-95 wrapper over the V1 signed chain.")
mid_otda, last_otda, _, _ = chain([0x41, 0x61])
add_case("spv-multi-input-chronicle", "beef", beef(fund, mid_otda, last_otda, sibling), good_view, dict(policy, chronicle=True),
         expected(last_otda), "Each two-input spend uses BIP-143 on input 0 and Chronicle OTDA on input 1.")

bad_view = copy.deepcopy(good_view)
bad_view["headers_hex"] = [header(root, True, int.from_bytes(main_header[-4:], "little") + 1).hex()]
add_case("spv-header-anchor-mismatch", "beef", package, bad_view, policy,
         {"error": "GraphFailure/Spv/AnchorMismatch"}, "Change the header while keeping the anchored ID.")
bad_view = with_anchor(header(root, False))
add_case("spv-header-work-rejected", "beef", package, bad_view, policy,
         {"error": "GraphFailure/Spv/InsufficientWork"}, "The supplied header's hash is above its declared target.")
add_case("spv-no-trusted-anchor", "beef", package, dict(good_view, anchor=None), policy,
         {"error": "UntrustedAnchor"}, "A caller who supplies no anchor cannot get a chain-verified package.")
changed_sibling = bytes([sibling[0] ^ 1]) + sibling[1:]
add_case("spv-bump-sibling-mismatch", "beef", beef(fund, mid, last, changed_sibling), good_view, policy,
         {"error": "GraphFailure/Spv/RootMismatch"}, "A changed right sibling cannot fold to the anchored Merkle root.")

bad_fund = raw_tx([(bytes(32), 0xffffffff, bytes.fromhex("0101"), 0xffffffff)],
                  [(4999, fund_outputs[0][1]), fund_outputs[1]])
add_case("spv-parent-amount-mismatch", "beef", beef(bad_fund, mid, last, sibling).replace(bump(bad_fund, sibling), bump(fund, sibling), 1),
         good_view, policy, {"error": "GraphFailure/BumpMissingTxid"}, "An altered mined parent amount is not in the committed transaction.")
bad_fund = raw_tx([(bytes(32), 0xffffffff, bytes.fromhex("0101"), 0xffffffff)],
                  [(5000, b"\x51"), fund_outputs[1]])
add_case("spv-parent-locking-mismatch", "beef", beef(bad_fund, mid, last, sibling).replace(bump(bad_fund, sibling), bump(fund, sibling), 1),
         good_view, policy, {"error": "GraphFailure/BumpMissingTxid"}, "An altered mined locking script changes the transaction ID.")

txid_first, vout_first, unlocking, sequence = last_inputs[0]
bad_unlocking = unlocking[:8] + bytes([unlocking[8] ^ 1]) + unlocking[9:]
changed = raw_tx([(txid_first, vout_first, bad_unlocking, sequence), last_inputs[1]], last_outputs)
add_case("spv-script-first-input-invalid", "atomic", atomic(beef(fund, mid, changed, sibling), changed), good_view, policy,
         {"error": "ScriptInvalid/0/FalseFinalTop"}, "Only the first PushDrop signature is changed.")
txid_second, vout_second, unlocking, sequence = last_inputs[1]
bad_unlocking = unlocking[:8] + bytes([unlocking[8] ^ 1]) + unlocking[9:]
changed = raw_tx([last_inputs[0], (txid_second, vout_second, bad_unlocking, sequence)], last_outputs)
add_case("spv-script-second-input-invalid", "beef", beef(fund, mid, changed, sibling), good_view, policy,
         {"error": "ScriptInvalid/1/FalseFinalTop"}, "First input still verifies. The changed second multisig signature must fail.")
changed = raw_tx(last_inputs, [(11501, b"\x51")])
add_case("spv-signed-output-mismatch", "beef", beef(fund, mid, changed, sibling), good_view, policy,
         {"error": "ScriptInvalid/0/FalseFinalTop"}, "Changing a conserved output amount invalidates the signed transaction.")
changed = raw_tx(last_inputs, [(11701, b"\x51")])
add_case("spv-fee-underflow", "beef", beef(fund, mid, changed, sibling), good_view, policy,
         {"error": "InsufficientInputValue"}, "Requested output exceeds the two checked parent outputs.")
add_case("spv-bounded-script-budget", "beef", package, good_view, dict(policy, budget=0),
         {"error": "ScriptBudgetExceeded"}, "Zero script budget produces a typed resource outcome.")
missing = bytes.fromhex("0200beef01") + bump(fund, sibling) + b"\x03\x02" + dsha(fund) + b"\x00" + mid + b"\x00" + last
add_case("spv-parent-txid-only", "beef", missing, good_view, policy,
         {"error": "MissingParentOutput"}, "A txid-only record cannot supply either source amount or script.")


# A one-link signed spend also supplies the constants for the canonical
# full package proof. A height-one BUMP can contain a single marked leaf.
single_outputs = [(5000, push(sec(1)) + b"\xac")]
single_fund = raw_tx([(bytes(32), 0xffffffff, bytes.fromhex("0101"), 0xffffffff)], single_outputs)
single_fund_id = dsha(single_fund)
single_inputs = [(single_fund_id, 0, b"", 0xffffffff)]
single_outputs_after_fee = [(4999, b"\x51")]
single_signed = sign_spend(single_inputs, single_outputs_after_fee, single_outputs, [("p2pk", 1)], [0x41])
single_spend = raw_tx(single_signed, single_outputs_after_fee)
single_bump = compact(1000) + bytes([1, 1, 0, 2]) + single_fund_id
single_beef = bytes.fromhex("0200beef01") + single_bump + bytes([2, 1, 0]) + single_fund + b"\x00" + single_spend
add_case("spv-single-signed-beef", "beef", single_beef, with_anchor(header(single_fund_id, True)), policy,
         {"txid": dsha(single_spend).hex(), "total_fee": "1"}, "Single marked BUMP leaf and one BIP-143 P2PK signature.")

# ------------------------------------------------------------------------------
# BRC-67 receipt-profile vs generic-package scenarios (bsv-spv-receipt-profile)
# ------------------------------------------------------------------------------
def add_profile_case(name, mode, profile_name, pkg, view, options, expected_out, note, payment_terms=None):
    row = {
        "id": name,
        "mode": mode,
        "profile": profile_name,
        "bytes": pkg.hex(),
        "view": view,
        "policy": options,
        "expected": expected_out,
        "source": {
            "protocols": "BRC-9/67, BRC-62/95/96, BRC-74, BRC-47/48",
            "oracle": "Independent Python stdlib wire serialization, SHA256d, BIP-143/OTDA and RFC6979 reference arithmetic",
            "note": note,
        },
    }
    if payment_terms is not None:
        row["payment_terms"] = payment_terms
    cases.append(row)

single_view = with_anchor(header(single_fund_id, True))
zero_floor_pol = {"budget": 200, "chronicle": False, "minimum_tx_fee": "0", "finality": None}

# 1. Zero-fee valid signed subject (5000 -> 5000): generic-package succeeds, brc67-receipt rejects
zero_fee_outputs = [(5000, b"\x51")]
zero_fee_signed = sign_spend(single_inputs, zero_fee_outputs, single_outputs, [("p2pk", 1)], [0x41])
zero_fee_spend = raw_tx(zero_fee_signed, zero_fee_outputs)
zero_fee_beef = bytes.fromhex("0200beef01") + single_bump + bytes([2, 1, 0]) + single_fund + b"\x00" + zero_fee_spend
add_profile_case(
    "spv-zero-fee-subject-generic-ok", "beef", "generic-package", zero_fee_beef, single_view, zero_floor_pol,
    {"txid": dsha(zero_fee_spend).hex(), "total_fee": "0"},
    "Zero-fee valid signed subject passes generic-package under zero floor.",
)
add_profile_case(
    "spv-zero-fee-subject-receipt-reject", "beef", "brc67-receipt", zero_fee_beef, single_view, zero_floor_pol,
    {"error": "SubjectFeeNotPositive"},
    "Same zero-fee valid signed subject is rejected under strict brc67-receipt even when caller floor is zero.",
)

# 2. One-satoshi valid signed subject passes brc67-receipt under zero floor, rejects under caller floor 2
add_profile_case(
    "spv-one-sat-subject-receipt-ok", "beef", "brc67-receipt", single_beef, single_view, zero_floor_pol,
    {"txid": dsha(single_spend).hex(), "subject_fee": "1", "total_fee": "1"},
    "One-satoshi valid signed subject passes strict brc67-receipt.",
)
add_profile_case(
    "spv-subject-below-caller-floor-receipt-reject", "beef", "brc67-receipt", single_beef, single_view,
    dict(zero_floor_pol, minimum_tx_fee="2"),
    {"error": "FeeBelowPolicy"},
    "One-satoshi valid signed subject still enforces caller minimum_tx_fee floor of 2.",
)

# 3. Positive ancestor (300 sats) + zero-fee subject (0 sats): generic succeeds (total_fee=300), receipt rejects!
zero_sub_inputs = [(dsha(mid), j, b"", 0xffffffff) for j in range(2)]
zero_sub_outputs = [(11700, b"\x51")]
zero_sub_signed = sign_spend(zero_sub_inputs, zero_sub_outputs, mid_outputs, [("pushdrop", 1), ("multisig", 2)], [0x41, 0x41])
zero_sub_tx = raw_tx(zero_sub_signed, zero_sub_outputs)
pos_anc_zero_sub_beef = beef(fund, mid, zero_sub_tx, sibling)
add_profile_case(
    "spv-pos-ancestor-zero-subject-generic-ok", "beef", "generic-package", pos_anc_zero_sub_beef, good_view, zero_floor_pol,
    {"txid": dsha(zero_sub_tx).hex(), "total_fee": "300"},
    "Ancestor pays 300 sats while subject pays 0; generic-package accepts under zero floor with aggregate total_fee=300.",
)
add_profile_case(
    "spv-pos-ancestor-zero-subject-receipt-reject", "atomic", "brc67-receipt",
    atomic(pos_anc_zero_sub_beef, zero_sub_tx), good_view, zero_floor_pol,
    {"error": "SubjectFeeNotPositive"},
    "Ancestor paying 300 sats never substitutes for a zero subject fee under strict brc67-receipt.",
)

# 4. Mined inclusion-only subject: generic-package succeeds (total_fee=0), brc67-receipt rejects with MinedSubjectMissingSpendEvidence
mined_only_beef = bytes.fromhex("0200beef01") + single_bump + bytes([1, 1, 0]) + single_fund
add_profile_case(
    "spv-mined-subject-generic-ok", "atomic", "generic-package", atomic(mined_only_beef, single_fund), single_view, zero_floor_pol,
    {"txid": single_fund_id.hex(), "total_fee": "0"},
    "Mined subject with verified BUMP inclusion passes generic-package scope.",
)
add_profile_case(
    "spv-mined-subject-receipt-reject", "atomic", "brc67-receipt", atomic(mined_only_beef, single_fund), single_view, zero_floor_pol,
    {"error": "MinedSubjectMissingSpendEvidence"},
    "Mined subject with inclusion evidence only cannot yield strict brc67-receipt success.",
)

# 5. Payment terms: defaults, nondefault explicit, wrong locktime (all-final), wrong later sequence (locktime=0), wrong count, active locktime cutoff
add_profile_case(
    "spv-terms-defaults-ok", "atomic", "brc67-receipt", atomic(package, last), good_view, zero_floor_pol,
    {"txid": dsha(last).hex(), "subject_fee": "200", "total_fee": "500"},
    "Default BRC-67 terms (locktime=0, all sequences UINT_MAX) accept matching multi-hop subject.",
)

def signed_last_with_terms(locktime, seq0, seq1):
    ins = [(dsha(mid), 0, b"", seq0), (dsha(mid), 1, b"", seq1)]
    outs = [(11500, b"\x51")]
    signed = sign_spend(ins, outs, mid_outputs, [("pushdrop", 1), ("multisig", 2)], [0x41, 0x41], locktime=locktime)
    tx = raw_tx(signed, outs, locktime=locktime)
    return tx, atomic(beef(fund, mid, tx, sibling), tx)

# Nondefault locktime=1000, sequences=[0xfffffffe, 0xfffffffd]
tx_nd, pkg_nd = signed_last_with_terms(1000, 0xfffffffe, 0xfffffffd)
nd_terms = {"locktime": 1000, "sequences": [0xfffffffe, 0xfffffffd]}
add_profile_case(
    "spv-terms-nondefault-matching-ok", "atomic", "brc67-receipt", pkg_nd, good_view,
    dict(zero_floor_pol, finality={"height": "1001", "median_time_past": "0"}),
    {"txid": dsha(tx_nd).hex(), "subject_fee": "200", "total_fee": "500"},
    "Matching nondefault locktime=1000 and ordered sequences pass when authenticated height 1001 > 1000.",
    payment_terms=nd_terms,
)
add_profile_case(
    "spv-terms-active-locktime-missing-context-reject", "atomic", "brc67-receipt", pkg_nd, good_view, zero_floor_pol,
    {"error": "MissingFinalityContext"},
    "Matched active locktime=1000 without authenticated finality context fails with MissingFinalityContext.",
    payment_terms=nd_terms,
)
add_profile_case(
    "spv-terms-active-locktime-at-cutoff-reject", "atomic", "brc67-receipt", pkg_nd, good_view,
    dict(zero_floor_pol, finality={"height": "1000", "median_time_past": "0"}),
    {"error": "NonFinal"},
    "Matched active locktime=1000 at equal height cutoff 1000 fails with NonFinal.",
    payment_terms=nd_terms,
)

# Active MTP locktime=500000100, sequences=[0xfffffffe, 0xfffffffd]
tx_mtp, pkg_mtp = signed_last_with_terms(500000100, 0xfffffffe, 0xfffffffd)
mtp_terms = {"locktime": 500000100, "sequences": [0xfffffffe, 0xfffffffd]}
add_profile_case(
    "spv-terms-active-mtp-at-cutoff-reject", "atomic", "brc67-receipt", pkg_mtp, good_view,
    dict(zero_floor_pol, finality={"height": "1000", "median_time_past": "500000100"}),
    {"error": "NonFinal"},
    "Matched active MTP locktime=500000100 at equal MTP cutoff fails with NonFinal.",
    payment_terms=mtp_terms,
)
add_profile_case(
    "spv-terms-active-mtp-below-cutoff-ok", "atomic", "brc67-receipt", pkg_mtp, good_view,
    dict(zero_floor_pol, finality={"height": "1000", "median_time_past": "500000101"}),
    {"txid": dsha(tx_mtp).hex(), "subject_fee": "200", "total_fee": "500"},
    "Matched active MTP locktime=500000100 strictly below MTP cutoff 500000101 passes.",
    payment_terms=mtp_terms,
)

# Wrong locktime despite all-final sequences (absolute finality passes, terms must reject!)
tx_bad_lt, pkg_bad_lt = signed_last_with_terms(500, 0xffffffff, 0xffffffff)
add_profile_case(
    "spv-terms-wrong-locktime-allfinal-reject", "atomic", "brc67-receipt", pkg_bad_lt, good_view, zero_floor_pol,
    {"error": "PaymentTermsLocktimeMismatch"},
    "locktime=500 with all-UINT_MAX sequences is final, yet fails default BRC-67 terms expecting locktime=0.",
)

# Wrong second-input sequence despite locktime=0 (absolute finality passes, terms must reject!)
tx_bad_seq, pkg_bad_seq = signed_last_with_terms(0, 0xffffffff, 0xfffffffe)
add_profile_case(
    "spv-terms-wrong-later-sequence-reject", "atomic", "brc67-receipt", pkg_bad_seq, good_view, zero_floor_pol,
    {"error": "PaymentTermsSequenceMismatch/1"},
    "locktime=0 with input 1 sequence 0xfffffffe is final, yet fails default BRC-67 terms expecting UINT_MAX.",
)

# Wrong sequence count (1 expected sequence for a 2-input subject)
add_profile_case(
    "spv-terms-wrong-sequence-count-reject", "atomic", "brc67-receipt", atomic(package, last), good_view, zero_floor_pol,
    {"error": "PaymentTermsSequenceCountMismatch"},
    "Explicit payment_terms.sequences length 1 disagrees with 2-input subject.",
    payment_terms={"locktime": 0, "sequences": [0xffffffff]},
)


# Preserve the original closed OP_TRUE law as a concrete dual-build example.
op_true_fund = raw_tx([(bytes(32), 0xffffffff, bytes.fromhex("0101"), 0xffffffff)], [(5000, b"\x51")])
op_true_spend = raw_tx([(dsha(op_true_fund), 0, b"", 0xffffffff)], [(4999, b"\x51")])
op_true_bump = bump(op_true_fund, bytes(32))
op_true_header = header(dsha(dsha(op_true_fund) + bytes(32)), True)
op_true_beef = bytes.fromhex("0200beef01") + op_true_bump + b"\x02\x01\x00" + op_true_fund + b"\x00" + op_true_spend
assert len(op_true_beef) == 206 and op_true_header[-4:] == bytes(4)
add_case(
    "spv-beef-op-true-original", "beef", op_true_beef, with_anchor(op_true_header),
    dict(policy, budget=20), {"txid": dsha(op_true_spend).hex(), "total_fee": str(5000 - 4999)},
    "Exact original OP_TRUE law: pinned synthetic height-1000 anchor, 20-step budget, and one-satoshi fee.",
)

def add_heights_case(name, pkg, expected_out, note):
    cases.append({
        "id": name, "profile": "required-header-heights", "bytes": pkg.hex(),
        "expected": expected_out, "source": {
            "protocols": "BRC-62/95/96 and BRC-74",
            "oracle": "Independent Python wire serialization and U64 CompactSize encoding",
            "note": note,
        },
    })


# Package inspection must not assume a single BUMP, wire order or U32 heights.
wide_height = (1 << 32) + 9
height_bumps = bump(fund, sibling, wide_height) + bump(mid, sibling) + bump(fund, sibling, wide_height)
height_records_v2 = b"\x02\x01\x00" + fund + b"\x01\x01" + mid
height_records_v1 = b"\x02" + fund + b"\x01\x00" + mid + b"\x01\x01"
heights_v1 = bytes.fromhex("0100beef03") + height_bumps + height_records_v1
heights_v2 = bytes.fromhex("0200beef03") + height_bumps + height_records_v2
ordered_heights = {"heights": ["1000", str(wide_height)]}
for version, pkg in ((1, heights_v1), (2, heights_v2)):
    add_heights_case(f"spv-proof-heights-beef-v{version}", pkg, ordered_heights,
                     "Widely separated proof heights in reverse order, with a repeated height.")
    add_heights_case(f"spv-proof-heights-atomic-v{version}", atomic(pkg, mid), ordered_heights,
                     "The Atomic wrapper preserves the deduplicated heights of either BEEF version.")
add_heights_case("spv-proof-heights-truncated-beef", heights_v2[:-1], {"error": "WireFailure"},
                 "A partial transaction after a complete BUMP list must fail.")
add_heights_case("spv-proof-heights-truncated-atomic", atomic(heights_v2[:-1], mid),
                 {"error": "AtomicFailure"}, "The Atomic wrapper does not admit a partial inner BEEF.")
add_heights_case("spv-proof-heights-no-bumps", bytes.fromhex("0200beef000100") + fund,
                 {"heights": []}, "An envelope with no declared BUMPs requests no headers.")

# Two independent mined ancestors far apart and a transaction spending both.
# The proof headers are caller-authenticated at their own heights.
old_height, recent_height = 1000, 950000
recent_fund = raw_tx([(bytes(32), 0xffffffff, bytes.fromhex("0102"), 0xffffffff)], [(6000, b"\x51")])
multi_spend = raw_tx([
    (dsha(op_true_fund), 0, b"", 0xffffffff),
    (dsha(recent_fund), 0, b"", 0xffffffff),
], [(10980, b"\x51")])
old_bump = bump(op_true_fund, bytes(32), old_height)
recent_bump = bump(recent_fund, sibling, recent_height)
recent_root = dsha(dsha(recent_fund) + sibling)
recent_header = header(recent_root, True)
reorg_header = header(dsha(b"replacement canonical block"), True)


def canonical_record(height, payload):
    return {"height": str(height), "id": dsha(payload).hex(), "header": payload.hex()}


old_record = canonical_record(old_height, op_true_header)
recent_record = canonical_record(recent_height, recent_header)
canonical_records = [old_record, recent_record]
multi_records = b"\x03\x01\x00" + op_true_fund + b"\x01\x01" + recent_fund + b"\x00" + multi_spend
multi_prefix = bytes.fromhex("0200beef02")
multi_beef = multi_prefix + old_bump + recent_bump + multi_records
multi_result = {"txid": dsha(multi_spend).hex(), "total_fee": "20"}


def sparse_case(name, mode, pkg, records, expected_out, note):
    add_case(name, mode, pkg, {"canonical_headers": records}, dict(policy, budget=20), expected_out, note)


sparse_case("spv-sparse-signed-beef", "beef", multi_beef, canonical_records, multi_result,
            "Two independently anchored ancestors, separated by 949000 blocks, feed one unmined spend.")
sparse_case("spv-sparse-signed-atomic", "atomic", atomic(multi_beef, multi_spend), canonical_records, multi_result,
            "The same package also checks as a closed Atomic BEEF.")
sparse_case("spv-sparse-absent-ancestral-header", "beef", multi_beef, [recent_record],
            {"error": "GraphFailure/Spv/UnknownHeight"}, "An authenticated recent block cannot cover the missing old ancestor.")
sparse_case("spv-sparse-tampered-later-bump", "atomic",
            atomic(multi_prefix + old_bump + bump(recent_fund, changed_sibling, recent_height) + multi_records, multi_spend),
            canonical_records, {"error": "GraphFailure/Spv/RootMismatch"}, "Corrupt only the second BUMP.")
sparse_case("spv-sparse-stale-header-id", "beef", multi_beef,
            [old_record, dict(recent_record, id=dsha(reorg_header).hex())],
            {"error": "GraphFailure/Spv/AnchorMismatch"}, "The raw previous header cannot satisfy the replacement block ID.")
sparse_case("spv-sparse-reorg-replaced-root", "beef", multi_beef,
            [old_record, canonical_record(recent_height, reorg_header)],
            {"error": "GraphFailure/Spv/RootMismatch"}, "The old proof cannot match the new canonical block's root.")
sparse_case("spv-sparse-conflicting-header-height", "beef", multi_beef,
            [old_record, recent_record, canonical_record(recent_height, reorg_header)],
            {"error": "InvalidCanonicalView"}, "Two competing references at one height make the view invalid.")
sparse_case("spv-sparse-unordered-header-heights", "beef", multi_beef,
            [recent_record, old_record], {"error": "InvalidCanonicalView"},
            "The height-addressed view requires a deterministic increasing order.")

if __name__ == "__main__":
    target = Path(__file__).with_name("fixtures.jsonl")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("".join(json.dumps(row, separators=(",", ":")) + "\n" for row in cases), encoding="utf-8", newline="\n")
    print(f"wrote {len(cases)} fixture rows")
