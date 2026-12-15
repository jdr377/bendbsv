#!/usr/bin/env python3
"""E1 checker: published BRC-42 vectors vs. retained brc43-derive fixtures.

Requirements: BRC-0042-R019 / BRC-0042-R020
(Pinned BRC-42 lines 81-151, ReferenceRepos/BRCs/key-derivation/0042.md)

Reads the pinned document directly and extracts the two published
``js`` blocks as data using explicit field names.  The JavaScript is
never evaluated.  Compares the result, byte for byte, against the
``published-private-N`` / ``published-public-N`` rows in
``conformance/fixtures/brc43-derive/fixtures.jsonl``:

  published-private-N: input.priv              = recipientPrivateKey
                       input.counterparty.sec  = senderPublicKey   (Explicit)
                       input.operation         = Private
                       expected.priv           = privateKey
  published-public-N:  input.priv              = senderPrivateKey
                       input.counterparty.sec  = recipientPublicKey (Explicit)
                       input.operation         = Public
                       expected.sec            = publicKey

Both directions require capability ``derive_child``, ``expected.value``
``ok`` and ``input.rawInvoice`` equal to the UTF-8 bytes of the literal
``invoiceNumber`` string (never Base64-decoded).

Exit 0 with ``RESULT ok`` iff all ten published rows match.  On mismatch
the failing fixture id and field are reported, without printing any
secret byte values.  All failures are explicit ``raise`` statements so
they survive ``python -O``, which cannot disable explicit raises.

On success this checker also writes ``.scratch/E1/published.jsonl``
containing only the ten published rows (fixture-file order), for the
compiled-driver run described in EMBER-KICKOFF.md.  The Python check
establishes transcription fidelity; the driver checks the actual Bend
computation.  An in-memory self-test flips one expected byte and
confirms this same checker rejects that exact field.
"""

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PIN_REL = "ReferenceRepos/BRCs/key-derivation/0042.md"
PIN_SHA256 = "f243f3f66775cfa48258f4061d588e5f8f79a0e2b3b7867847e26aba89602ed9"
COVERAGE_REL = "planning/brc-coverage.json"
FIXTURES_REL = "conformance/fixtures/brc43-derive/fixtures.jsonl"
SCRATCH_REL = ".scratch/E1/published.jsonl"


class CheckFailure(Exception):
    """Explicit, optimisation-proof check failure (id + field, no secrets)."""


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


def hex_field_values(block, field, block_label):
    values = re.findall(r"\b" + field + r":\s*'([0-9a-fA-F]+)'", block)
    require(
        len(values) == 5,
        f"FAIL pinned-{block_label} {field}: expected 5 values, found {len(values)}",
    )
    return values


def invoice_values(block, block_label):
    values = re.findall(r"\binvoiceNumber:\s*'([^']*)'", block)
    require(
        len(values) == 5,
        f"FAIL pinned-{block_label} invoiceNumber: expected 5 values, found {len(values)}",
    )
    for value in values:
        require(len(value) > 0, f"FAIL pinned-{block_label} invoiceNumber: empty value")
    return values


def decode_hex(value, expected_len, fixture_id, field):
    require(
        isinstance(value, str) and len(value) == expected_len * 2,
        f"FAIL {fixture_id} {field}: missing or wrong-length hex value",
    )
    require(
        all(ch in "0123456789abcdefABCDEF" for ch in value),
        f"FAIL {fixture_id} {field}: non-hex value",
    )
    return bytes.fromhex(value)


def pinned_vectors():
    coverage_path = ROOT / COVERAGE_REL
    try:
        manifest = json.loads(coverage_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise CheckFailure("FAIL pin planning/brc-coverage.json: unreadable")
    standards = manifest.get("standards") if isinstance(manifest, dict) else None
    require(isinstance(standards, list), "FAIL pin standards: missing list")
    entry = None
    for item in standards:
        if isinstance(item, dict) and item.get("number") == 42:
            entry = item
            break
    require(entry is not None, "FAIL pin standard-42: missing entry in brc-coverage.json")
    require(entry.get("path") == PIN_REL, "FAIL pin path: brc-coverage.json path mismatch")
    require(
        entry.get("sha256") == PIN_SHA256,
        "FAIL pin sha256: brc-coverage.json hash differs from the exact pin hash",
    )

    pin_path = ROOT / PIN_REL
    try:
        raw = pin_path.read_bytes()
    except OSError:
        raise CheckFailure(f"FAIL pin {PIN_REL}: unreadable")
    require(
        hashlib.sha256(raw).hexdigest() == PIN_SHA256,
        "FAIL pin sha256: pinned document hash mismatch",
    )

    try:
        text = raw.decode("utf-8")
    except ValueError:
        raise CheckFailure("FAIL pin encoding: pinned document is not UTF-8")
    lines = text.splitlines()
    require(len(lines) >= 151, "FAIL pinned lines 81-151: document too short")
    require(lines[80].strip() == "```js", "FAIL pinned-private line81: expected opening fence")
    require(lines[113].strip() == "```", "FAIL pinned-private line114: expected closing fence")
    require(
        lines[115].strip() == "### For Testing Public Key Derivation",
        "FAIL pinned-public line116: unexpected heading",
    )
    require(lines[117].strip() == "```js", "FAIL pinned-public line118: expected opening fence")
    require(lines[150].strip() == "```", "FAIL pinned-public line151: expected closing fence")

    private_block = "\n".join(lines[80:114])
    public_block = "\n".join(lines[117:151])

    priv_peer = hex_field_values(private_block, "senderPublicKey", "private")
    priv_key = hex_field_values(private_block, "recipientPrivateKey", "private")
    priv_invoices = invoice_values(private_block, "private")
    priv_expected = hex_field_values(private_block, "privateKey", "private")

    pub_key = hex_field_values(public_block, "senderPrivateKey", "public")
    pub_peer = hex_field_values(public_block, "recipientPublicKey", "public")
    pub_invoices = invoice_values(public_block, "public")
    pub_expected = hex_field_values(public_block, "publicKey", "public")

    private_vectors = []
    for index in range(5):
        fid = f"published-private-{index}"
        private_vectors.append(
            {
                "senderPublicKey": decode_hex(priv_peer[index], 33, fid, "senderPublicKey"),
                "recipientPrivateKey": decode_hex(priv_key[index], 32, fid, "recipientPrivateKey"),
                "invoiceNumber": priv_invoices[index],
                "privateKey": decode_hex(priv_expected[index], 32, fid, "expected.priv"),
            }
        )
    public_vectors = []
    for index in range(5):
        fid = f"published-public-{index}"
        public_vectors.append(
            {
                "senderPrivateKey": decode_hex(pub_key[index], 32, fid, "input.priv"),
                "recipientPublicKey": decode_hex(pub_peer[index], 33, fid, "input.counterparty.sec"),
                "invoiceNumber": pub_invoices[index],
                "publicKey": decode_hex(pub_expected[index], 33, fid, "expected.sec"),
            }
        )
    return private_vectors, public_vectors


def load_fixture_rows():
    path = ROOT / FIXTURES_REL
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        raise CheckFailure(f"FAIL fixtures {FIXTURES_REL}: unreadable")
    rows = []
    for lineno, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            raise CheckFailure(f"FAIL fixtures line{lineno}: invalid JSON")
    return rows


def is_byte_list(value):
    return isinstance(value, list) and all(
        isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255
        for item in value
    )


def require_bytes(actual, expected_bytes, fixture_id, field):
    require(
        is_byte_list(actual) and actual == list(expected_bytes),
        f"FAIL {fixture_id} {field}: byte mismatch",
    )


def check_published_rows(rows, private_vectors, public_vectors):
    expected_ids = [f"published-private-{i}" for i in range(5)] + [
        f"published-public-{i}" for i in range(5)
    ]
    expected_set = set(expected_ids)

    published = []
    for row in rows:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            if row["id"].startswith("published-"):
                published.append(row)

    by_id = {}
    for row in published:
        fid = row["id"]
        require(fid in expected_set, f"FAIL {fid} id: extra published row")
        require(fid not in by_id, f"FAIL {fid} id: duplicate published row")
        by_id[fid] = row
    for fid in expected_ids:
        require(fid in by_id, f"FAIL {fid} id: missing published row")

    for index, vector in enumerate(private_vectors):
        fid = f"published-private-{index}"
        row = by_id[fid]
        require(row.get("capability") == "derive_child", f"FAIL {fid} capability: mismatch")
        inp = row.get("input")
        require(isinstance(inp, dict), f"FAIL {fid} input: missing object")
        require_bytes(
            inp.get("rawInvoice"),
            vector["invoiceNumber"].encode("utf-8"),
            fid,
            "input.rawInvoice",
        )
        require_bytes(inp.get("priv"), vector["recipientPrivateKey"], fid, "input.priv")
        counterparty = inp.get("counterparty")
        require(
            isinstance(counterparty, dict) and counterparty.get("$") == "Explicit",
            f"FAIL {fid} input.counterparty.$: expected Explicit",
        )
        require_bytes(
            counterparty.get("sec"), vector["senderPublicKey"], fid, "input.counterparty.sec"
        )
        operation = inp.get("operation")
        require(
            isinstance(operation, dict) and operation.get("$") == "Private",
            f"FAIL {fid} input.operation.$: expected Private",
        )
        expected = row.get("expected")
        require(isinstance(expected, dict), f"FAIL {fid} expected: missing object")
        require(expected.get("value") == "ok", f"FAIL {fid} expected.value: expected ok")
        require("priv" in expected, f"FAIL {fid} expected.priv: missing expected bytes")
        actual = decode_hex(expected.get("priv"), 32, fid, "expected.priv")
        require(actual == vector["privateKey"], f"FAIL {fid} expected.priv: byte mismatch")

    for index, vector in enumerate(public_vectors):
        fid = f"published-public-{index}"
        row = by_id[fid]
        require(row.get("capability") == "derive_child", f"FAIL {fid} capability: mismatch")
        inp = row.get("input")
        require(isinstance(inp, dict), f"FAIL {fid} input: missing object")
        require_bytes(
            inp.get("rawInvoice"),
            vector["invoiceNumber"].encode("utf-8"),
            fid,
            "input.rawInvoice",
        )
        require_bytes(inp.get("priv"), vector["senderPrivateKey"], fid, "input.priv")
        counterparty = inp.get("counterparty")
        require(
            isinstance(counterparty, dict) and counterparty.get("$") == "Explicit",
            f"FAIL {fid} input.counterparty.$: expected Explicit",
        )
        require_bytes(
            counterparty.get("sec"),
            vector["recipientPublicKey"],
            fid,
            "input.counterparty.sec",
        )
        operation = inp.get("operation")
        require(
            isinstance(operation, dict) and operation.get("$") == "Public",
            f"FAIL {fid} input.operation.$: expected Public",
        )
        expected = row.get("expected")
        require(isinstance(expected, dict), f"FAIL {fid} expected: missing object")
        require(expected.get("value") == "ok", f"FAIL {fid} expected.value: expected ok")
        require("sec" in expected, f"FAIL {fid} expected.sec: missing expected bytes")
        actual = decode_hex(expected.get("sec"), 33, fid, "expected.sec")
        require(actual == vector["publicKey"], f"FAIL {fid} expected.sec: byte mismatch")

    return expected_ids


def run_self_test(rows, private_vectors, public_vectors):
    mutated = copy.deepcopy(rows)
    target = None
    for row in mutated:
        if isinstance(row, dict) and row.get("id") == "published-private-0":
            target = row
            break
    require(target is not None, "FAIL self-test published-private-0 id: missing row")
    original = bytes.fromhex(target["expected"]["priv"])
    flipped = bytes([original[0] ^ 0xFF]) + original[1:]
    target["expected"]["priv"] = flipped.hex()
    try:
        check_published_rows(mutated, private_vectors, public_vectors)
    except CheckFailure as exc:
        message = str(exc)
        require(
            "published-private-0" in message and "expected.priv" in message,
            "FAIL self-test published-private-0 expected.priv: wrong rejection reported",
        )
        return
    raise CheckFailure(
        "FAIL self-test published-private-0 expected.priv: mutated row was accepted"
    )


def write_scratch(rows, expected_ids):
    expected_set = set(expected_ids)
    selected = [
        row
        for row in rows
        if isinstance(row, dict) and row.get("id") in expected_set
    ]
    require(len(selected) == 10, "FAIL scratch published.jsonl: expected 10 rows")
    scratch_path = ROOT / SCRATCH_REL
    scratch_path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(
        json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in selected
    )
    with scratch_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def main():
    try:
        private_vectors, public_vectors = pinned_vectors()
        rows = load_fixture_rows()
        expected_ids = check_published_rows(rows, private_vectors, public_vectors)
        run_self_test(rows, private_vectors, public_vectors)
        write_scratch(rows, expected_ids)
    except CheckFailure as exc:
        print(str(exc), file=sys.stderr)
        return 1
    for fid in expected_ids:
        print(f"PASS {fid}")
    print("PASS self-test published-private-0 expected.priv rejected")
    print("RESULT ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
