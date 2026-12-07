#!/usr/bin/env python3
"""Generate independent BRC-215 vectors from the pinned BRC and ecdsa 0.19.2."""

import argparse
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import re

from ecdsa import SECP256k1, SigningKey
from ecdsa.util import sigencode_der_canonize

HERE = Path(__file__).resolve().parent
DEADLINE = 840000
SOURCE_AMOUNT = 100000
OUTPUT_AMOUNT = 99000
OUTPUT = bytes.fromhex("76a9145eb85c2c837384ef9f23fb5818248d6ae86d634b88ac")
OUTPOINTS = tuple(bytes.fromhex(txid)[::-1] + bytes(4) for txid in (
    "fe962404dcb1c22c6384eca59fa63ea9fc7b23f2b4ebda23f4361f49b1b00ae6",
    "b0d5a863d3d45985a8e149304065b7a09e7fdf8ae31560fcf8f8c1446cb7f4d9",
))
FORMS = {
    "split": ("8254947f758254947f", "820120947f758254947f7704feffffff87"),
    "chronicle": ("7658b554b4", "012cb554b404feffffff87"),
}
KINDS = ("the gate on its own", "gate and one key", "two-key", "threshold, 2 of 3")
AFTER, ANYTIME = "after-deadline key", "anytime key"
APPROVERS = tuple(f"approver {i}" for i in (1, 2, 3))


def le(value, size=4):
    return value.to_bytes(size, "little")


def hash256(data):
    return sha256(sha256(data).digest()).digest()


def compact(data):
    size = len(data)
    return (bytes([size]) if size < 253 else b"\xfd" + le(size, 2)) + data


def push(data):
    return (bytes([len(data)]) if len(data) <= 75 else b"\x4d" + le(len(data), 2)) + data


def make_preimage(lock, version, count, height, sequence, amount=OUTPUT_AMOUNT):
    seq = le(sequence)
    return (le(version) + hash256(b"".join(OUTPOINTS[:count])) + hash256(seq * count)
            + OUTPOINTS[0] + compact(lock) + le(SOURCE_AMOUNT, 8) + seq
            + hash256(le(amount, 8) + compact(OUTPUT)) + le(height) + le(65))


def raw_spend(unlock, version, count, height, sequence, amount=OUTPUT_AMOUNT):
    inputs = b"".join(outpoint + compact(script) + le(sequence)
                      for outpoint, script in zip(OUTPOINTS[:count], (unlock, b"")))
    return le(version) + bytes([count]) + inputs + b"\x01" + le(amount, 8) + compact(OUTPUT) + le(height)


def public_keys(rows):
    keys = {}
    for _, role, pub in rows:
        seed = sha256(f"timelock covenant test vector: {role}".encode()).digest()
        key = SigningKey.from_string(seed, curve=SECP256k1)
        assert key.verifying_key.to_string("compressed").hex() == pub
        keys[role] = key
    return keys


def templates(part_a, pub, form, kind):
    cut, sequence = (bytes.fromhex(h) for h in FORMS[form])
    gate = (b"\x76" + part_a + bytes.fromhex("76547f7701207f01207f7701247f75aa88")
            + cut + bytes.fromhex("810340d10c040065cd1da569") + sequence)
    after = push(pub[AFTER])
    delayed = gate + b"\x69" + after + b"\xac"
    anytime = push(pub[ANYTIME])
    threshold = b"".join(push(pub[role]) for role in APPROVERS)
    return (
        (gate, b""),
        (delayed, pub[AFTER]),
        (b"\x63" + anytime + b"\xac\x67" + delayed + b"\x68", pub[ANYTIME] + pub[AFTER]),
        (b"\x63\x52" + threshold + b"\x53\xae\x67" + delayed + b"\x68",
         b"".join(pub[role] for role in (*APPROVERS, AFTER))),
    )[kind]


def unlock_options(kind, case, keys, digest, preimage):
    def sig(role):
        return push(keys[role].sign_digest_deterministic(
            digest, hashfunc=sha256, sigencode=sigencode_der_canonize) + b"\x41")

    if kind == 0:
        yield push(preimage)
    elif "anytime branch" in case:
        if kind == 2:
            yield sig(ANYTIME) + b"\x51"
        else:
            for first, second in combinations(APPROVERS, 2):
                yield b"\x00" + sig(first) + sig(second) + b"\x51"
    else:
        role = ANYTIME if "signature" in case else AFTER
        yield sig(role) + push(preimage) + (b"\x00" if kind > 1 else b"")


def table_rows(section):
    rows = [line for line in section.splitlines() if line.startswith("| ")]
    return [[c.strip().strip("`") for c in line.split("|")[1:-1]] for line in rows[1:]]


def identity(description):
    return KINDS.index(description.lower().rsplit(" (", 1)[0])


def add(cases, name, capability, args, want, **source):
    cases.append({"id": f"brc215-{name}", "capability": capability, "args": [a.hex() for a in args],
                  "expected": {"kind": "value", "value": want}, "source": source})


def make_spend(kind, label, keys, locking, tx_fields, txid):
    preimage = make_preimage(locking, *tx_fields)
    digest = hash256(preimage)
    if "preimage of another" in label:
        # The BRC identifies the foreign transaction by role only.
        foreign = make_preimage(locking, *tx_fields, amount=OUTPUT_AMOUNT - 1)
        unlock = next(unlock_options(kind, label, keys, digest, foreign))
        raw = raw_spend(unlock, *tx_fields)
        return unlock, raw, digest, hash256(raw)[::-1].hex() == txid

    for unlock in unlock_options(kind, label, keys, digest, preimage):
        raw = raw_spend(unlock, *tx_fields)
        if hash256(raw)[::-1].hex() == txid:
            return unlock, raw, digest, True
    raise ValueError(f"Published txid did not match for {KINDS[kind]} / {label}: {txid}")


def generate(path):
    text = path.read_text(encoding="utf-8")
    part_a = bytes.fromhex(re.search(r"\n([0-9a-f]{1884})\n", text)[1])
    assert sha256(part_a).hexdigest() == "a7689b1f7f38b3a10b1581998d4ffa957a72ebdd371d0a723a3caab29fbbd42b"
    text = text.split("## Test Vectors", 1)[1].split("## Implementations", 1)[0]
    key_text, templates_text = text.split("### Template scripts", 1)
    templates_text, spends_text = templates_text.split("### Spending cases", 1)
    keys = public_keys(table_rows(key_text))
    pub = {role: key.verifying_key.to_string("compressed") for role, key in keys.items()}
    cases, locks, delayed = [], {}, {}

    for label, form, size, digest in table_rows(templates_text):
        kind = identity(label)
        lock, serialized_keys = templates(part_a, pub, form, kind)
        assert len(lock) == int(size)
        assert sha256(lock).hexdigest() == digest
        tag = bytes([form == "chronicle", kind])
        args = [tag, le(DEADLINE), serialized_keys, lock]
        locks[form, kind] = args
        add(cases, f"template-{form}-{kind}", "template", args, "ok", sha256=digest, bytes=int(size))

    for section in spends_text.split("\n#### ")[1:]:
        heading = section.splitlines()[0]
        label, form = heading.rsplit("), ", 1)
        kind, form = identity(label), form.removesuffix(" form")
        args = locks[form, kind]
        for number, row in enumerate(table_rows(section), 1):
            label, valid, version, count, height, sequence, txid, digest, za = row
            fields = int(version), int(count), int(height), int(sequence, 16)
            unlock, raw, computed, exact = make_spend(kind, label, keys, args[-1], fields, txid)
            assert computed.hex() == digest, (heading, label, computed.hex(), digest)
            traced_txid = hash256(raw)[::-1].hex()
            source = {"case": label, "digest": digest, "txid": traced_txid}
            if za:
                source["script_number_product_bytes"] = int(za)
            if not exact:
                source["published_txid"] = txid
                source["note"] = "Independently generated foreign witness with output amount lowered by one."
            suffix = "" if exact else "-derived"
            want = f"{'verified' if valid == 'yes' else 'invalid'}:{digest}:{traced_txid}"
            add(cases, f"script-{form}-{kind}-{number}{suffix}", "script",
                [args[0][:1], args[-1], raw, le(SOURCE_AMOUNT, 8)], want, **source)
            if label == "after-deadline spend at the deadline":
                delayed[form, kind] = args, unlock, raw, fields
                add(cases, f"delayed-{form}-{kind}", "delayed",
                    args + [raw, le(SOURCE_AMOUNT, 8), le(DEADLINE + 1, 8)], "ok",
                    case="published spend in the first eligible block")

    args, unlock, raw, fields = delayed["split", 1]
    version, count, height, sequence = fields
    for label, wire, sats, block, result in (
        ("missing-height", raw, SOURCE_AMOUNT, b"", "missing-authenticated-height"),
        ("height-before", raw, SOURCE_AMOUNT, le(DEADLINE - 1, 8), "not-final"),
        ("height-at-locktime", raw, SOURCE_AMOUNT, le(DEADLINE, 8), "not-final"),
        ("amount-changed", raw, SOURCE_AMOUNT + 1, le(DEADLINE + 1, 8), "preimage-mismatch"),
        ("output-changed", raw_spend(unlock, *fields, amount=OUTPUT_AMOUNT - 1),
         SOURCE_AMOUNT, le(DEADLINE + 1, 8), "preimage-mismatch"),
        ("sequence-changed", raw_spend(unlock, version, count, height, sequence - 1),
         SOURCE_AMOUNT, le(DEADLINE + 1, 8), "wrong-sequence"),
    ):
        add(cases, f"delayed-{label}", "delayed", args + [wire, le(sats, 8), block], result, case=label)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--brc", type=Path, default=HERE.parents[2] / "ReferenceRepos/BRCs/scripts/0215.md")
    cases = generate(parser.parse_args().brc)
    with (HERE / "fixtures.jsonl").open("w", encoding="utf-8", newline="\n") as output:
        for case in cases:
            output.write(json.dumps(case, separators=(",", ":")) + "\n")
    print(f"{len(cases)} covenant fixtures")


if __name__ == "__main__":
    main()
