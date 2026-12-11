from pathlib import Path
import hashlib
import hmac
import json
import struct
import sys

spv = Path(__file__).resolve().parents[1] / "spv-package"
sys.path.insert(0, str(spv))
from generate_fixtures import N, atomic, bump, canonical_record, der_signature, dsha, header, p2pkh, raw_tx, sec, sign_spend, u32, u64

def u16(n):
    return struct.pack("<H", n)

def blob(value):
    return u16(len(value)) + value

def fund(tag, sats, key):
    output = (sats, p2pkh(sec(key)))
    tx = raw_tx([(bytes(32), 0xffffffff, bytes([1, tag]), 0xffffffff)], [output])
    return tx, output

old, old_output = fund(1, 5000, 1)
recent, recent_output = fund(2, 6000, 2)
pending_output = (4900, old_output[1])
parent_inputs = [(dsha(old), 0, b"", 0xffffffff)]
pending = raw_tx(sign_spend(parent_inputs, [pending_output], [old_output], [("p2pkh", 1)], [0x41]), [pending_output])
# Independent BRC-29 oracle using the existing secp256k1 scalar helper for ECDH.
import_prefix = b"cGF5bWVudA=="
import_suffix = b"b3V0cHV0"
invoice = b"2-3241645161d8-" + import_prefix + b" " + import_suffix
tweak = int.from_bytes(hmac.digest(sec(1 * 2), invoice, "sha256"), "big") % N
import_tx = raw_tx([(bytes(32), 0xffffffff, b"\x01\x05", 0xffffffff)],
                   [(2500, p2pkh(sec((1 + tweak) % N))), (50, b"\x51")])
import_height = 1100
import_beef = atomic(bytes.fromhex("0200beef01") + bump(import_tx, bytes(32), import_height) +
                     b"\x01\x01\x00" + import_tx, import_tx)
import_header = canonical_record(import_height, header(dsha(dsha(import_tx) + bytes(32)), True))
import_basket, import_instructions, import_tag = b"fixture tokens", b"Original context", b"fixture"
import_payment = u32(0) + b"\x00" + blob(import_prefix) + blob(import_suffix) + blob(sec(2))
import_insertion = (u32(1) + b"\x01" + blob(import_basket) + b"\x01" + blob(import_instructions) +
                    u16(1) + blob(import_tag))
import_specs = u16(2) + import_payment + import_insertion
import_wrong_specs = import_specs.replace(import_suffix, b"YmFkCg==")
desktop_input = [(dsha(import_tx), 0, b"", 0xffffffff)]
desktop_payment = [(1700, p2pkh(sec(3))), (0, b"\x00\x6a\x01\x42")]
desktop_change_script = p2pkh(sec(1))
desktop_estimated = raw_tx([(dsha(import_tx), 0, bytes(107), 0xffffffff)],
                           desktop_payment + [(0, desktop_change_script)])
desktop_fee = (len(desktop_estimated) * 100 + 999) // 1000
desktop_change = 2500 - 1700 - desktop_fee
desktop_outputs = desktop_payment + [(desktop_change, desktop_change_script)]
desktop_draft = raw_tx(desktop_input, desktop_outputs)
desktop_source = (2500, p2pkh(sec((1 + tweak) % N)))
desktop_signatures = sign_spend(desktop_input, desktop_outputs, [desktop_source], [("p2pkh", (1 + tweak) % N)], [0x41])
desktop_signed = raw_tx(desktop_signatures, desktop_outputs)
desktop_create = b"\x00" + u16(0) + u16(0) + u16(1) + u32(2) + b"\x01" + blob(b"change") + u16(0) + b"\x00" + u16(0)
desktop_sign = b"\x00" + u16(1) + u32(0) + blob(desktop_signatures[0][2]) + b"\x00" + u16(0)
desktop_child_inputs = [(dsha(desktop_signed), 2, b"", 0xffffffff)]
desktop_child_outputs = [(desktop_change - 100, p2pkh(sec(4)))]
desktop_child_draft = raw_tx(desktop_child_inputs, desktop_child_outputs)
desktop_child_signed_inputs = sign_spend(desktop_child_inputs, desktop_child_outputs,
                                         [(desktop_change, desktop_change_script)], [("p2pkh", 1)], [0x41])
desktop_child_signed = raw_tx(desktop_child_signed_inputs, desktop_child_outputs)
desktop_child_unlock = desktop_child_signed_inputs[0][2]
desktop_child_sign = b"\x01" + u16(1) + u32(0) + blob(desktop_child_unlock) + b"\x00" + u16(0)
desktop_child_beef = bytes.fromhex("0200beef01") + bump(import_tx, bytes(32), import_height) + bytes.fromhex("020100") + import_tx + bytes(1) + desktop_signed
desktop_competing_outputs = [(2400, p2pkh(sec(4)))]
desktop_competing_inputs = sign_spend(desktop_input, desktop_competing_outputs, [desktop_source],
                                     [("p2pkh", (1 + tweak) % N)], [0x41])
desktop_competing = raw_tx(desktop_competing_inputs, desktop_competing_outputs)
desktop_spend_height = import_height + 1
desktop_spend_proof = bump(desktop_competing, bytes(32), desktop_spend_height)
desktop_spend_beef = bytes.fromhex("0200beef01") + desktop_spend_proof + b"\x01\x01\x00" + desktop_competing
desktop_spend_atomic = atomic(desktop_spend_beef, desktop_competing)
desktop_spend_header = canonical_record(desktop_spend_height, header(dsha(dsha(desktop_competing) + bytes(32)), True))
desktop_spend_fork = canonical_record(desktop_spend_height, header(dsha(b"desktop competing-spend fork"), True))
old_height, recent_height = 1000, 950000
old_proof = bump(old, bytes(32), old_height)
recent_proof = bump(recent, bytes(32), recent_height)
prefix = bytes.fromhex("0200beef01")
old_beef = prefix + old_proof + b"\x02\x01\x00" + old + b"\x00" + pending
recent_beef = prefix + recent_proof + b"\x01\x01\x00" + recent
height_rows = [
    canonical_record(old_height, header(dsha(dsha(old) + bytes(32)), True)),
    canonical_record(recent_height, header(dsha(dsha(recent) + bytes(32)), True)),
]
replacement = canonical_record(recent_height, header(dsha(b"replacement"), True))
pay_inputs = [(dsha(recent), 0, b"", 0xffffffff), (dsha(pending), 0, b"", 0xffffffff)]
pay_outputs = [(10800, p2pkh(sec(3)))]
draft = raw_tx(pay_inputs, pay_outputs)
signed_inputs = sign_spend(pay_inputs, pay_outputs, [recent_output, pending_output], [("p2pkh", 2), ("p2pkh", 1)], [0x41, 0x41])
signed = raw_tx(signed_inputs, pay_outputs)
# A signed caller input and a deferred input bind the same ordered outputs.
multi_outputs = [(10750, pay_outputs[0][1]), (50, b"\x51"), (0, b"\x00\x6a\x01\x42")]
multi_draft = raw_tx(pay_inputs, multi_outputs)
multi_signed_inputs = sign_spend(pay_inputs, multi_outputs, [recent_output, pending_output],
                                [("p2pkh", 2), ("p2pkh", 1)], [0x41, 0x41])
multi_unlocks = [row[2] for row in multi_signed_inputs]
multi_signed = raw_tx(multi_signed_inputs, multi_outputs)
multi_initial = u16(1) + u32(0) + blob(multi_unlocks[0]) + b"\x00"
multi_create = bytes(9) + multi_initial
multi_finish = b"\x00" + u16(1) + u32(1) + blob(multi_unlocks[1]) + b"\x00" + u16(0)
multi_changed = raw_tx(pay_inputs, [(10749, multi_outputs[0][1]), (51, b"\x51"), multi_outputs[2]])
spend_height = 950001
spend_outputs = [(4800, pay_outputs[0][1])]
spend_inputs = sign_spend([(dsha(pending), 0, b"", 0xffffffff)], spend_outputs,
                          [pending_output], [("p2pkh", 1)], [0x41])
external = raw_tx(spend_inputs, spend_outputs)
external_proof = bump(external, bytes(32), spend_height)
external_beef = prefix + external_proof + b"\x01\x01\x00" + external
external_header = canonical_record(spend_height, header(dsha(dsha(external) + bytes(32)), True))
external_replacement = canonical_record(spend_height, header(dsha(b"replacement spend block"), True))
outpoints = b"".join(txid + u32(index) for txid, index, _, _ in pay_inputs)

outputs = [(dsha(pending), pending_output), (dsha(recent), recent_output)]
initial = b"WST\x01" + u16(0) + u16(0) + u16(len(outputs))
for txid, (sats, lock) in outputs:
    basket = b"\x01" + blob(b"default") if txid == dsha(recent) else b"\x00"
    initial += txid + u32(0) + u64(sats) + blob(lock) + basket + u16(0) + b"\x00\x00"
initial += u16(0)
sign_payload = b"\x00" + u16(len(signed_inputs))
for i, (_, _, unlocking, _) in enumerate(signed_inputs):
    sign_payload += u32(i) + blob(unlocking) + b"\x00"
sign_payload += u16(0)
specs = u16(1) + u32(0) + b"\x01" + blob(b"fixture") + b"\x00" + u16(0)
def distribution_case(tx_inputs, scripts, rate):
    ins = sorted(tx_inputs)
    size = len(raw_tx([(txid, vout, bytes(107), 0xffffffff) for txid, vout, _ in ins],
                      [(0, script) for script in scripts]))
    fee = (size * rate + 999) // 1000
    total = sum(amount for _, _, amount in ins)
    amount, remainder = divmod(total - fee, len(scripts))
    draft = raw_tx([(txid, vout, b"", 0xffffffff) for txid, vout, _ in ins],
                   [(amount + (i < remainder), script) for i, script in enumerate(scripts)])
    return {
        "scripts": [s.hex() for s in scripts], "raw": draft.hex(), "fee": fee, "rate": rate,
        "signedSize": size, "inputTotal": total, "outputTotal": total - fee,
    }


funding_inputs = [(txid, 0, sats) for txid, (sats, _) in outputs]
wide_amount = 2 ** 40 + 103
distribution = {
    "sweep": distribution_case(funding_inputs, [pay_outputs[0][1]], 1001),
    "split": distribution_case([(outputs[0][0], 0, wide_amount)],
                               [p2pkh(sec(key)) for key in (4, 5, 6)], 1001),
    "consolidate": distribution_case(funding_inputs, [p2pkh(sec(4))], 1001),
}
protected_amount = recent_output[0] - 192
protected_recipient = p2pkh(sec(3))
protected_return = p2pkh(sec(4))
def protected_spend(script, sighash=0x41):
    ins = [(dsha(recent), 0, b"", 0xffffffff)]
    outs = [(protected_amount, script)]
    return raw_tx(sign_spend(ins, outs, [recent_output], [("p2pkh", 2)], [sighash]), outs)

protected_root = protected_spend(protected_recipient)
def protected_child(parent, source, from_key, amount, to_key):
    inputs = [(dsha(parent), 0, b"", 0xffffffff)]
    output = (amount, p2pkh(sec(to_key)))
    return raw_tx(sign_spend(inputs, [output], [source], [("p2pkh", from_key)], [0x41]), [output])

batch_child = protected_child(protected_root, (protected_amount, protected_recipient), 3, 5500, 4)
batch_sibling = protected_child(protected_root, (protected_amount, protected_recipient), 3, 5400, 5)
batch_grandchild = protected_child(batch_child, (5500, p2pkh(sec(4))), 4, 5200, 5)
batch_beef = prefix + recent_proof + b"\x03\x01\x00" + recent + b"\x00" + protected_root + b"\x00" + batch_child
lifecycle = {"version": 1, "network": "mainnet", "rootTXID": dsha(protected_root)[::-1].hex(),
             "anchor": dsha(recent)[::-1].hex() + ".0", "mode": "timestamp", "value": 110}
lifecycle_message = b"BRC177-LIFECYCLE-V1\n" + json.dumps(lifecycle, separators=(",", ":")).encode()
lifecycle_signer = sec(2)
lifecycle_child = (2 + int.from_bytes(hmac.digest(lifecycle_signer, b"2-p nosend lifecycle-1", "sha256"), "big")) % N
lifecycle_signature = der_signature(lifecycle_child, hashlib.sha256(lifecycle_message).digest())
protected_draft = raw_tx([(dsha(recent), 0, b"", 0xffffffff)], [(protected_amount, protected_recipient)])
# The first input's script is short enough to use one CompactSize byte.
def protected_unlock(tx):
    return tx[42:42 + tx[41]]

batch_child_draft = raw_tx([(dsha(protected_root), 0, b"", 0xffffffff)], [(5500, protected_return)])
batch_child_beef = prefix + recent_proof + b"\x02\x01\x00" + recent + b"\x00" + protected_root
batch_child_spends = b"\x01" + u16(1) + u32(0) + blob(protected_unlock(batch_child)) + b"\x00" + u16(0)

protected_reclaim = protected_spend(protected_return)
reclaim_height = recent_height + 2
reclaim_bump = bump(protected_reclaim, bytes(32), reclaim_height)
reclaim_atomic = atomic(prefix + reclaim_bump + b"\x01\x01\x00" + protected_reclaim, protected_reclaim)
mixed_fee = 192 + 148
mixed_amount = recent_output[0] + old_output[0] - mixed_fee
mixed_inputs = [(dsha(recent), 0, b"", 0xffffffff), (dsha(old), 0, b"", 0xffffffff)]
mixed_outputs = [(mixed_amount, protected_recipient)]
mixed_signatures = sign_spend(mixed_inputs, mixed_outputs, [recent_output, old_output],
                             [("p2pkh", 2), ("p2pkh", 1)], [0x41, 0x41])
mixed_beef = bytes.fromhex("0200beef02") + old_proof + recent_proof + bytes.fromhex("020100") + old + bytes.fromhex("0101") + recent
mixed_caller_beef = prefix + old_proof + bytes.fromhex("010100") + old
mixed_spend_payload = b"\x01" + u16(2) + b"".join(
    u32(i) + blob(item[2]) + b"\x00" for i, item in enumerate(mixed_signatures)) + u16(0)
# A different dedicated anchor with a height expiry, joined to the signed
# foreign timestamp root. Both root outputs are committed by the child.
join_amount = old_output[0] - 192
join_recipient = p2pkh(sec(5))
join_return = p2pkh(sec(6))
join_root = protected_child(old, old_output, 1, join_amount, 5)
join_reclaim = protected_child(old, old_output, 1, join_amount, 6)
join_state = (b"WST\x01" + u16(0) + u16(0) + u16(1) + dsha(old) + u32(0) + u64(old_output[0]) +
              blob(old_output[1]) + b"\x01" + blob(b"default") + u16(0) + b"\x00\x00" + u16(0))
join_inputs = [(dsha(protected_root), 0, b"", 0xffffffff), (dsha(join_root), 0, b"", 0xffffffff)]
join_outputs = [(10200, p2pkh(sec(7)))]
join_signatures = sign_spend(join_inputs, join_outputs, [(protected_amount, protected_recipient), (join_amount, join_recipient)],
                            [("p2pkh", 3), ("p2pkh", 5)], [0x41, 0x41])
join_child = raw_tx(join_signatures, join_outputs)
join_child_draft = raw_tx(join_inputs, join_outputs)
join_child_spends = b"\x01" + u16(2) + b"".join(
    u32(i) + blob(item[2]) + b"\x00" for i, item in enumerate(join_signatures)) + u16(0)
join_beef = (bytes.fromhex("0200beef02") + old_proof + recent_proof + b"\x04\x01\x00" + old +
             b"\x01\x01" + recent + b"\x00" + protected_root + b"\x00" + join_root)
# BRC-162 fixed binary deploy with no required extension profile. The
# protected child spends an independent, admitted token output and its root.
color_source = (10, b"\x00\x59\x6d" + p2pkh(sec(5)))
color_deploy = raw_tx([(bytes(32), 0xffffffff, b"\x01\x15", 0xffffffff)], [color_source])
color_id = dsha(color_deploy)
color_point = color_id + u32(0)
color_height = recent_height + 3
color_proof = bump(color_deploy, bytes(32), color_height)
color_header = canonical_record(color_height, header(dsha(color_id + bytes(32)), True))
def color_value(units, carrier=10):
    return carrier, b"\x20" + color_id + bytes([0x50 + units, 0x6d]) + p2pkh(sec(6))

color_inputs = [(dsha(protected_root), 0, b"", 0xffffffff), (color_id, 0, b"", 0xffffffff)]
color_outs = [color_value(9), (5400, protected_recipient)]
color_draft = raw_tx(color_inputs, color_outs)
color_signatures = sign_spend(color_inputs, color_outs, [(protected_amount, protected_recipient), color_source],
                             [("p2pkh", 3), ("p2pkh", 5)], [0x41, 0x41])
color_signed = raw_tx(color_signatures, color_outs)
color_spends = b"\x01" + u16(2) + b"".join(
    u32(i) + blob(item[2]) + b"\x00" for i, item in enumerate(color_signatures)) + u16(0)
color_package = bytes.fromhex("0200beef02") + recent_proof + color_proof
color_ancestors = b"\x01\x00" + recent + b"\x01\x01" + color_deploy + b"\x00" + protected_root
color_beef = color_package + b"\x03" + color_ancestors
color_chain_beef = color_package + b"\x04" + color_ancestors + b"\x00" + color_signed
color_next_inputs = [(dsha(color_signed), vout, b"", 0xffffffff) for vout in (1, 0)]
color_next = raw_tx(color_next_inputs, [color_value(9), (5100, protected_recipient)])

result = {
    "source": "Independently encoded funding and spend fixtures with mined ancestors at 1000 and 950000, a canonical external spender at 950001, and replacement blocks.",
    "mixed": {
        "amount": mixed_amount, "callerSatoshis": old_output[0], "callerInputs": (dsha(old) + u32(0) + u32(107)).hex(),
        "callerBeef": mixed_caller_beef.hex(), "mergedBeef": mixed_beef.hex(),
        "draft": raw_tx(mixed_inputs, mixed_outputs).hex(), "signed": raw_tx(mixed_signatures, mixed_outputs).hex(),
        "unlocking": [item[2].hex() for item in mixed_signatures], "spendPayload": mixed_spend_payload.hex(),
    },
    "protected": {
        "amount": protected_amount, "anchor": (dsha(recent) + u32(0)).hex(), "anchorScript": recent_output[1].hex(),
        "recipientScript": protected_recipient.hex(), "reclaimScript": protected_return.hex(),
        "draft": protected_draft.hex(), "unlock": protected_unlock(protected_root).hex(),
        "weakUnlock": protected_unlock(protected_spend(protected_recipient, 0xC1)).hex(),
        "root": protected_root.hex(), "reclaim": protected_reclaim.hex(), "reclaimAtomic": reclaim_atomic.hex(),
        "reclaimHeader": canonical_record(reclaim_height, header(dsha(dsha(protected_reclaim) + bytes(32)), True)),
        "reclaimReplacement": canonical_record(reclaim_height, header(dsha(b"reclaim fork"), True)),
        "label": "p nosend expiry seconds 10",
    },
    "protectedBatch": {
        "beef": batch_beef.hex(), "rootId": dsha(protected_root).hex(),
        "child": batch_child.hex(), "childId": dsha(batch_child).hex(),
        "childDraft": batch_child_draft.hex(), "childCommitment": dsha(batch_child_draft).hex(),
        "childBeef": batch_child_beef.hex(), "childSpends": batch_child_spends.hex(),
        "sibling": batch_sibling.hex(), "grandchild": batch_grandchild.hex(),
        "grandchildId": dsha(batch_grandchild).hex(),
    },
    "protectedColor": {
        "point": color_point.hex(), "header": color_header, "beef": color_beef.hex(),
        "nextBeef": color_chain_beef.hex(), "nextDraft": color_next.hex(),
        "draft": color_draft.hex(), "commitment": dsha(color_draft).hex(), "signed": color_signed.hex(),
        "signedId": dsha(color_signed).hex(), "spends": color_spends.hex(),
        "unlocking": [row[2].hex() for row in color_signatures],
        "overDraft": raw_tx(color_inputs, [color_value(10), color_outs[1]]).hex(),
        "burnDraft": raw_tx(color_inputs, [color_value(8), color_outs[1]]).hex(),
        "carrierDraft": raw_tx(color_inputs, [color_value(9, 9), color_outs[1]]).hex(),
    },
    "protectedLifecycle": {
        "message": lifecycle_message.hex(), "signer": lifecycle_signer.hex(), "signature": lifecycle_signature.hex(),
    },
    "protectedJoin": {
        "state": join_state.hex(), "beef": join_beef.hex(), "root": join_root.hex(), "rootId": dsha(join_root).hex(),
        "reclaim": join_reclaim.hex(), "child": join_child.hex(), "childId": dsha(join_child).hex(),
        "childDraft": join_child_draft.hex(), "childCommitment": dsha(join_child_draft).hex(),
        "childSpends": join_child_spends.hex(), "childUnlocking": [item[2].hex() for item in join_signatures],
        "anchor": (dsha(old) + u32(0)).hex(), "anchorScript": old_output[1].hex(),
        "recipientScript": join_recipient.hex(), "reclaimScript": join_return.hex(), "amount": join_amount,
        "heightDeadline": recent_height + 5,
    },
    "distribution": distribution,
    "wideAmount": wide_amount,
    "recentAtomic": atomic(recent_beef, recent).hex(),
    "externalAtomic": atomic(external_beef, external).hex(),
    "externalHeader": external_header,
    "externalReplacement": external_replacement,
    "externalId": dsha(external).hex(),
    "headers": height_rows, "replacement": replacement,
    "oldBeef": old_beef.hex(), "recentBeef": recent_beef.hex(),
    "pendingAtomic": atomic(old_beef, pending).hex(),
    "draft": draft.hex(), "orderedOutpoints": outpoints.hex(),
    "lockingScript": pay_outputs[0][1].hex(),
    "sources": [{"txid": txid.hex(), "amount": sats, "script": lock.hex()} for txid, (sats, lock) in outputs],
    "mixedImport": {
        "atomic": import_beef.hex(), "header": import_header, "txid": dsha(import_tx).hex(),
        "prefix": import_prefix.decode(), "suffix": import_suffix.decode(), "sender": sec(2).hex(),
        "basket": import_basket.decode(), "instructions": import_instructions.decode(), "tag": import_tag.decode(),
        "specs": import_specs.hex(), "wrongSpecs": import_wrong_specs.hex(),
    },
    "desktopHeldChild": {
        "draft": desktop_child_draft.hex(), "txid": dsha(desktop_child_signed).hex(),
        "beef": desktop_child_beef.hex(), "unlock": desktop_child_unlock.hex(), "signPayload": desktop_child_sign.hex(),
    },
    "desktopCompeting": {
        "atomic": desktop_spend_atomic.hex(), "txid": dsha(desktop_competing).hex(),
        "header": desktop_spend_header, "replacement": desktop_spend_fork,
    },
    "desktopFlow": {
        "recipients": [{"satoshis": sats, "script": script.hex()} for sats, script in desktop_payment],
        "sourceScript": desktop_source[1].hex(), "changeScript": desktop_change_script.hex(),
        "draft": desktop_draft.hex(), "signed": desktop_signed.hex(), "txid": dsha(desktop_signed).hex(),
        "fee": desktop_fee, "change": desktop_change,
        "createPayload": desktop_create.hex(), "signPayload": desktop_sign.hex(),
        "unlock": desktop_signatures[0][2].hex(),
    },
    "generalizedAction": {
        "recipients": [{"satoshis": sats, "script": script.hex()} for sats, script in multi_outputs],
        "draft": multi_draft.hex(),
        "signed": multi_signed.hex(),
        "changedDraft": multi_changed.hex(),
        "initialSpends": [script.hex() for script in multi_unlocks],
        "createPayload": multi_create.hex(),
        "finishPayload": multi_finish.hex(),
    },
    "state": initial.hex(), "signPayload": sign_payload.hex(),
    "unlockingScripts": [unlocking.hex() for _, _, unlocking, _ in signed_inputs],
    "signed": signed.hex(), "signedId": dsha(signed).hex(),
    "pendingId": dsha(pending).hex(), "specs": specs.hex(),
    "balances": {
        "legacy": [0, 10900],
        "fundingMined": [6000, 4900],
        "externalMined": [6000, 0],
        "bothDetached": [0, 10900],
        "localSigned": [0, 0],
    },
}
Path(__file__).with_name("funding.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8",newline="\n")
