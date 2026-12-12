#!/usr/bin/env python3
"""Audit retained BRC-42 vectors against the pinned text and independent Python arithmetic."""
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "conformance" / "e2e"))
from generate_e2e_fixtures import (
    SECP_N, brc42_derive_priv, brc42_derive_pub, priv_to_pub, pt_add, pt_mul, sec_encode,
)

FIXTURES = ROOT / "conformance/fixtures/crypto/fixtures.jsonl"


def published():
    manifest = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf8"))
    spec = next(s for s in manifest["standards"] if s["number"] == 42)
    raw = (ROOT / spec["path"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != spec["sha256"]:
        raise ValueError("BRC-42 differs from its pinned digest")
    section = raw.decode().replace("\r\n", "\n").split("## Test Vectors\n")[1]
    private, public = re.findall(r"```js\n(.*?)\n```", section, re.S)
    for role, section, secret, peer, derive in (
        ("private", private, "recipientPrivateKey", "senderPublicKey", brc42_derive_priv),
        ("public", public, "senderPrivateKey", "recipientPublicKey", brc42_derive_pub),
    ):
        # Restricted literal syntax of the pin. Never execute JS from reference documents.
        rows = json.loads(re.sub(r"(\w+):", r'"\1":', section).replace("'", '"'))
        if len(rows) != 5:
            raise ValueError(f"Review the changed {role} vector set")
        for index, item in enumerate(rows, 1):
            name = f"brc42-{role}-{index}"
            args = [item[secret], item[peer], item["invoiceNumber"].encode().hex()]
            inputs = (bytes.fromhex(item[secret]), bytes.fromhex(item[peer]), item["invoiceNumber"])
            expected = derive(*inputs, False) if role == "public" else derive(*inputs)
            if expected.hex() != item[role + "Key"]:
                raise ValueError(f"{name} disagrees with independent arithmetic")
            yield name, f"brc42-child-{role}", args, {"kind": "hex", "value": expected.hex()}


def word(n):
    return n.to_bytes(32, "big")


def controls():
    # Same recipient, then a one-byte invoice mutation and a different sender.
    # case-179 gives a leading zero byte in the real HMAC for 2G and 3G.
    recipient = word(3)
    children = set()
    for label, scalar, invoice in (
        ("leading-zero", 2, "case-179"),
        ("changed-invoice", 2, "case-178"),
        ("changed-sender", 4, "case-179"),
    ):
        sender = word(scalar)
        a, b = priv_to_pub(sender), priv_to_pub(recipient)
        child = brc42_derive_priv(recipient, a, invoice)
        point = brc42_derive_pub(sender, b, invoice, False)
        if point != priv_to_pub(child) or point in children:
            raise ValueError(f"bilateral or mutation check failed for {label}")
        children.add(point)
        for role, key, peer, result in (("public", sender, b, point), ("private", recipient, a, child)):
            yield f"brc42-pair-{label}-{role}", f"brc42-child-{role}", [
                key.hex(), peer.hex(), invoice.encode().hex()
            ], {"kind": "hex", "value": result.hex()}

    digest = hmac.digest(sec_encode(pt_mul(6)), b"case-179", "sha256")
    if digest[0] != 0 or digest[1] == 0:
        raise ValueError("lost leading-zero digest witness")
    # Directly inject the reversed digest and exceptional scalars at the point-add boundary.
    for label, base, tweak in (
        ("reversed", 3, int.from_bytes(digest, "little")),
        ("infinity", 1, SECP_N - 1),
        ("zero-mod-n", 1, SECP_N),
    ):
        result = pt_add(pt_mul(base), pt_mul(tweak))
        if label == "reversed" and sec_encode(result) in children:
            raise ValueError("digest reversal did not distinguish the child")
        expected = ({"kind": "error", "value": "Internal"} if result is None
                    else {"kind": "hex", "value": sec_encode(result).hex()})
        yield f"brc42-public-tweak-{label}", "brc42-child-public-tweak-sum", [
            priv_to_pub(word(base)).hex(), word(tweak).hex()
        ], expected


def main():
    rows = {}
    for line, raw in enumerate(FIXTURES.read_text(encoding="utf8").splitlines(), 1):
        row = json.loads(raw)
        if row["id"] in rows:
            raise ValueError(f"duplicate fixture at line {line}")
        rows[row["id"]] = (line, row)
    for name, capability, args, expected in (*published(), *controls()):
        line, row = rows[name]
        if (row["capability"], row["args"], row["expected"]) != (capability, args, expected):
            raise ValueError(f"{name} at line {line} does not match the oracle")
        print(f"{name} L{line} {expected['value']}")


if __name__ == "__main__":
    main()
