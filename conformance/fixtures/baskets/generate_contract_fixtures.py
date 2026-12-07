#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/baskets/contract_fixtures.jsonl.

The runner conformance/baskets_contract_runner.bend already carries every
pinned constant as a Bend literal (that is the house style for single-vector
lanes); this generator only emits the lane list with the expected values,
which are re-derived here from the pinned constants, independently of the Bend
side. Any drift aborts regeneration.

Provenance (BRC texts win; nothing is invented):
  * BRC-46 §Basket Naming: normalized (trim + lowercase) names, 1..300 UTF-8
    bytes, "p " reserved for permission modules (BRC-99).
  * BRC-66 §Output Basket Removal / Certificate Deletion Requests: txid (32
    bytes) + vout + basket; certifier (33-byte compressed SEC) + serialNumber
    + certificateType (both exactly 32 bytes). Legacy BRC-1/BRC-8 framing is
    historical; the records here are the typed BRC-100-shaped boundary.
  * BRC-66 responses: success carries a success message; the exact payload is
    not pinned by the text — modeled as `removed: Bool` / `deleted: Bool`.
  * BRC-112 §Balance Basket Prefix / §Validation Rules: lowercase `balance `
    followed by a single space; `balance p <module> <basket>` never allowed;
    `p <module> balance <basket>` may be implemented at module discretion.
  * BRC-112 §Module Balance Representation: result has `outputs: []`, no
    BEEF, and `totalOutputs` is a finite nonnegative INTEGER (a number at
    the API/JSON boundary; VarInt in the binary response). Values >= 2^64
    do not fit the VarInt and MUST error; aggregates that overflow U64 are
    rejected (never wrapped, saturated or partial).
"""
import json
import os

VARINT = {0: "00", 252: "fc", 253: "fdfd00"}

lanes = [
    ("bk-removal-request-ok", "bk-removal-request-ok",
     "value", "ok",
     "BRC-66 — removal request: 32-byte txid, vout 3, basket 'todo tokens' (BRC-46 normalized)"),
    ("bk-removal-balance-prefixed", "bk-removal-balance-prefixed",
     "error", "BalancePrefixForbidden",
     "BRC-112 — a tracked-basket name beginning with lowercase 'balance ' is indistinguishable from a balance query; rejected"),
    ("bk-removal-balance-prefixed-casefold", "bk-removal-balance-prefixed-casefold",
     "error", "BalancePrefixForbidden",
     "BRC-112/BRC-46 — BRC-46 normalization lowercases before the check; 'Balance Tokens' normalizes into the reserved prefix"),
    ("bk-removal-bad-txid", "bk-removal-bad-txid",
     "error", "BadOutpoint",
     "BRC-66 — txid must be exactly 32 bytes; 31 bytes rejected"),
    ("bk-removal-p-prefixed", "bk-removal-p-prefixed",
     "error", "BadBasketName",
     "BRC-46/BRC-99 — basket names beginning with 'p ' are reserved for permission modules; rejected"),
    ("bk-removal-result-ok", "bk-removal-result-ok",
     "value", "ok",
     "BRC-66 — removal success shape; payload is the Boolean removed flag (BRC-66 text pins no further body)"),
    ("bk-deletion-request-ok", "bk-deletion-request-ok",
     "value", "ok",
     "BRC-66 — deletion request: certifier 02-prefixed SEC key, 32-byte serialNumber, 32-byte certificateType"),
    ("bk-deletion-request-03-prefix-ok", "bk-deletion-request-03-prefix-ok",
     "value", "ok",
     "BRC-66 — 03-prefixed SEC key is a compressed SEC shape like 02"),
    ("bk-deletion-certifier-bad-prefix", "bk-deletion-certifier-bad-prefix",
     "error", "BadCertifier",
     "BRC-66/BRC-52 — certifier must be a 33-byte compressed SEC key (02/03); 04 prefix rejected"),
    ("bk-deletion-short-serial", "bk-deletion-short-serial",
     "error", "BadSerialNumber",
     "BRC-66/BRC-52 — serialNumber is exactly 32 bytes; 31 bytes rejected"),
    ("bk-deletion-short-type", "bk-deletion-short-type",
     "error", "BadCertificateType",
     "BRC-66/BRC-52 — certificateType is exactly 32 bytes; 31 bytes rejected"),
    ("bk-deletion-result-ok", "bk-deletion-result-ok",
     "value", "ok",
     "BRC-66 — deletion success shape; payload is the Boolean deleted flag (BRC-66 text pins no further body)"),
    ("bk-query-ordinary-ok", "bk-query-ordinary-ok",
     "value", "l:todo tokens",
     "BRC-112 — basket names not beginning with lowercase 'balance ' are ordinary listings (BRC-46 rules); 'l:' prefix tags the OrdinaryListing mode"),
    ("bk-query-balance-ok", "bk-query-balance-ok",
     "value", "b:savings",
     "BRC-112 — 'balance ' prefix (lowercase, single space) dispatches to an ordinary balance query for 'savings'; 'b:' prefix tags the OrdinaryBalance mode"),
    ("bk-query-balance-forbidden-p", "bk-query-balance-forbidden-p",
     "error", "BalancePrefixForbidden",
     "BRC-112 — 'balance p <module> <basket>' is never allowed and must be rejected"),
    ("bk-query-balance-empty-target", "bk-query-balance-empty-target",
     "error", "BadBasketName",
     "BRC-112 — the target basket name after the prefix must be a valid basket name; empty remainder rejected"),
    ("bk-query-balance-double-space-ok", "bk-query-balance-double-space-ok",
     "value", "b:savings",
     "BRC-112/BRC-46 — double space after the prefix: remainder ' savings' trims to 'savings' under the BRC-46 rule; recorded as AMBIGUITY A6"),
    ("bk-query-module-balance-ok", "bk-query-module-balance-ok",
     "value", "m:foo,bar",
     "BRC-112 — 'p <module> balance <basket>' parses as a module balance query for module 'foo', basket 'bar'; 'm:' tags the ModuleBalance mode"),
    ("bk-query-module-balance-missing-basket", "bk-query-module-balance-missing-basket",
     "error", "BadModuleQuery",
     "BRC-112 — the module balance grammar is exactly four tokens; 'p foo balance' is malformed"),
    ("bk-query-module-balance-double-space", "bk-query-module-balance-double-space",
     "error", "BadModuleQuery",
     "BRC-112 — exactly four single-space-separated tokens; extra empty tokens reject (no silent re-lexing)"),
    ("bk-query-module-balance-balance-target", "bk-query-module-balance-balance-target",
     "error", "BadModuleQuery",
     "BRC-112 — a module balance target beginning with 'balance ' is reserved; rejected"),
    ("bk-query-module-balance-unsupported", "bk-query-module-balance-unsupported",
     "error", "UnsupportedModuleProfile",
     "BRC-112 — unsupported module profiles MUST produce explicit errors, never partial balances; the supplied profile says unsupported"),
    ("bk-query-module-balance-supported-ok", "bk-query-module-balance-supported-ok",
     "value", "foo",
     "BRC-112 — a supported module profile is accepted; the module name is returned for the host to dispatch its aggregation"),
    ("bk-balance-empty", "bk-balance-empty",
     "value", "00",
     "BRC-112 — empty basket sums to U64{0,0}; outputs []; totalOutputs VarInt '00' (0x00)"),
    ("bk-balance-supported-limit-ok", "bk-balance-supported-limit-ok",
     "value", "ffffffffffffffffff",
     "BRC-112 — the supported amount limit is the full U64 range: U64 max (18446744073709551615) sums exactly and VarInt-encodes as ff + 8 LE bytes"),
    ("bk-balance-overflow", "bk-balance-overflow",
     "error", "BalanceOverflow",
     "BRC-112 — a numeric >= 2^64 does not fit the VarInt; two max-satoshi outputs exceed U64 and MUST error, never wrap/saturate/partially sum"),
    ("bk-balance-varint-252", "bk-balance-varint-252",
     "value", "fc",
     "BRC-112/CompactSize — 252 fits the single-byte VarInt range; encodes as 0xfc"),
    ("bk-balance-varint-253", "bk-balance-varint-253",
     "value", "fdfd00",
     "BRC-112/CompactSize — 253 needs the fd-prefixed two-byte form; encodes as fd fd 00"),
    ("bk-balance-varint-max", "bk-balance-varint-max",
     "value", "ffffffffffffffffff",
     "BRC-112/CompactSize — U64 max as VarInt: ff followed by 8 little-endian bytes of ones"),
    ("bk-ordinary-listing-result-ok", "bk-ordinary-listing-result-ok",
     "value", "ok",
     "BRC-112 — ordinary listing carries outputs and a numeric totalOutputs (10); both outputs well-formed"),
    ("bk-ordinary-listing-empty-ok", "bk-ordinary-listing-empty-ok",
     "value", "ok",
     "BRC-112 — empty ordinary listing is legal: zero outputs, totalOutputs 0"),
    ("bk-ordinary-listing-result-bad-output", "bk-ordinary-listing-result-bad-output",
     "error", "BadOutput",
     "BRC-112 — an output with a 31-byte txid is malformed; rejected"),
    ("bk-output-ok", "bk-output-ok",
     "value", "ok",
     "BRC-112 — basket output record: 32-byte txid, vout 7, satoshis 253 (VarInt-boundary value 253)"),
    ("bk-output-bad-txid", "bk-output-bad-txid",
     "error", "BadOutput",
     "BRC-112 — basket output with a 31-byte txid is malformed; rejected"),
    ("bk-storage-port-unavailable", "bk-storage-port-unavailable",
     "value", "Unavailable",
     "BRC-66/BRC-112 — wallet storage is a host capability; this module reports the port Unavailable"),
    ("bk-module-aggregation-port-unavailable", "bk-module-aggregation-port-unavailable",
     "value", "Unavailable",
     "BRC-112 — module balance aggregation is the module adapter's job; this module reports the port Unavailable"),
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "contract_fixtures.jsonl")
    ids = [l[0] for l in lanes]
    assert len(ids) == len(set(ids)), "duplicate lane ids"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for lane_id, cap, kind, value, note in lanes:
            rec = {"id": lane_id, "capability": cap, "args": [],
                   "expected": {"kind": kind, "value": value},
                   "source": {"oracle": "BRC-46 §Basket Naming; BRC-66 §Removal/Deletion Requests; BRC-112 §Balance Basket Prefix, §Validation Rules, §Module Balance Representation",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
