#!/usr/bin/env python3
"""Generate N21 interface100 validation fixtures from the tracked baseline.

Reads the tracked conformance/fixtures/interface100/fixtures.jsonl, clones the
known-valid internalizeAction row, and swaps only derivationPrefix /
derivationSuffix. Expected outcomes come from the independent byte-length
rule in BRC-29:121 + BRC-43 key-ID 1..800 UTF-8 bytes, not from the wallet.

Output: n21_interface100_fixtures.jsonl (run with
  node conformance/interface100_driver.mjs <interface100 artifact> \\
       conformance/core-wave-9/consumer/n21_interface100_fixtures.jsonl )

The tracked baseline is never modified.
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "conformance" / "fixtures" / "interface100" / "fixtures.jsonl"
OUT = HERE / "n21_interface100_fixtures.jsonl"

# (suffix, prefix, expected) -- expected is "ok" or "fail:Invalid".
CASES = [
    ("unicode-bmp", "w6-g-r\u00e9\u00e7u-\u2603", "out-0", "ok"),
    ("unicode-astral", "pay-\U0001F680-1", "out-\U0001F680", "ok"),
    ("cjk", "\u652f\u4ed8-\u524d\u7f00", "\u8f93\u51fa-0", "ok"),
    ("nfc", "caf\u00e9-one", "s\u00f8rt-0", "ok"),
    ("nfd", "cafe\u0301-one", "s\u00f8rt-0", "ok"),
    ("tab", "a\tb-pay", "out-0", "ok"),
    ("non-base64", "inv-brc29-restart", "out-0", "ok"),
    ("base64-looking-literal", "dGVzdA==", "QQ==", "ok"),
    ("url-safe-alphabet", "ab-_12", "-_8", "ok"),
    ("mid-padding", "Q==Q", "==Qg", "ok"),
    ("combined-800", "p" * 700, "s" * 99, "ok"),
    ("combined-801", "p" * 700, "s" * 100, "fail:Invalid"),
    ("empty-prefix", "", "out-0", "fail:Invalid"),
    ("empty-suffix", "validpre", "", "fail:Invalid"),
]


def main():
    row = None
    for line in BASE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        fx = json.loads(line)
        if fx["id"] == "actions-internalize-valid-payment":
            row = fx
            break
    if row is None:
        print("FAIL baseline row actions-internalize-valid-payment not found")
        return 1
    rows = []
    for name, prefix, suffix, expected in CASES:
        fx = json.loads(json.dumps(row))
        fx["id"] = "w9-n21-internalize-" + name
        payment = fx["input"]["args"]["outputs"][0]["paymentRemittance"]["value"]
        payment["derivationPrefix"] = prefix
        payment["derivationSuffix"] = suffix
        fx["expected"]["value"] = expected
        rows.append(fx)
    # Lone surrogate: json.dumps keeps it as \ud800, matching G01-12.
    fx = json.loads(json.dumps(row))
    fx["id"] = "w9-n21-internalize-lone-surrogate-prefix"
    payment = fx["input"]["args"]["outputs"][0]["paymentRemittance"]["value"]
    payment["derivationPrefix"] = "\ud800x"
    fx["expected"]["value"] = "fail:Invalid"
    rows.append(fx)
    with OUT.open("w", encoding="utf-8", newline="\n") as f:
        for fx in rows:
            f.write(json.dumps(fx, ensure_ascii=True, separators=(",", ":")) + "\n")
    print(f"wrote {OUT.name}: {len(rows)} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
