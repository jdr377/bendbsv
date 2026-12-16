#!/usr/bin/env python3
"""Build the shared C/JS consumer vectors for the proposed OP_HTTP402 (N36).

Reads only frozen, independent inputs:
- conformance/core-wave-6/H/W6-H02/H03/H04.jsonl (oracle-derived BRC-166 rows)
- conformance/core-wave-9/http402/vectors/http402_stage_vectors.jsonl
  (derived by the N35 stage oracle)

It never runs Bend or Node and never reads Bend output. It writes
`http402_consumer_vectors.json` and the matching C header
`http402_consumer_vectors.h`, so the JS and C test texts are fed identical
bytes.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
H = REPO / "conformance" / "core-wave-6" / "H"
STAGE = REPO / "conformance" / "core-wave-9" / "http402" / "vectors" / "http402_stage_vectors.jsonl"
OUT_JSON = HERE / "http402_consumer_vectors.json"
OUT_H = HERE / "http402_consumer_vectors.h"

PAY_TO = "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn"
EXPIRES = "2026-12-31T23:59:59Z"
SERVER = "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097"
SENDER = "02" + "11" * 32


def h_rows(name):
    rows = {}
    for line in (H / name).read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            rows[row["id"]] = row
    return rows


def ascii_field(hex_text):
    return bytes.fromhex(hex_text).decode("ascii")


def expected_of(value):
    if value.startswith("ok:"):
        return {"status": "ok", "paidSats": int(value[3:], 16)}
    return {"status": "invalid-receipt"}


def p2pkh_request(row, script_override=None):
    amount, script, invoice, rawtx = row["args"]
    return {
        "scheme": "exact",
        "network": "bsv:mainnet",
        "amount": ascii_field(amount),
        "asset": "BSV",
        "payTo": PAY_TO,
        "maxTimeoutSeconds": 900,
        "chain": "bsv",
        "unit": "satoshi",
        "invoiceId": ascii_field(invoice),
        "lockingScriptHex": script_override or ascii_field(script),
        "expiresAt": EXPIRES,
        "payloadFormatKind": "p2pkh-rawtx",
        "submitUrl": None,
        "rawtx": rawtx,
    }


def preflight(sats, server, beef, sender, nonce, time, vout, expected, note):
    return {
        "id": f"n36-simple-preflight-{note}",
        "request": {"sats": sats, "serverHex": server, "beefB64": beef,
                    "senderHex": sender, "nonce": nonce, "time": time, "vout": vout},
        "expected": {"decision": expected},
    }


def split_request(text):
    method, url, body = text.split(" ", 2)
    return [method, url, body]


def ascii_hex(text):
    return text.encode("ascii").hex()


def u64le_hex(value):
    return value.to_bytes(8, "little").hex()


def wire_hex(expected):
    """Model of http402_stage_wire for the expected stage string."""
    if expected.startswith("refused:"):
        return "00" + ascii_hex(expected[len("refused:"):])
    if expected.startswith("preflight:"):
        return "01" + ascii_hex(expected[len("preflight:"):])
    if expected.startswith("verified:"):
        return "02" + u64le_hex(int(expected[len("verified:"):]))
    _, paid, how = expected.split(":")
    return "03" + u64le_hex(int(paid)) + ("01" if how == "from-record" else "00")


def c_str(value):
    if value is None:
        return "NULL"
    return json.dumps(value)


def main():
    h02 = h_rows("W6-H02.jsonl")
    h03 = h_rows("W6-H03.jsonl")
    h04 = h_rows("W6-H04.jsonl")

    pre = [
        preflight("1200", SERVER, "AQID", SENDER, "cHJvb2Y=", "1719500000000", "0", "accepted", "ok"),
        preflight("12x", SERVER, "AQID", SENDER, "cHJvb2Y=", "1719500000000", "0", "rejected:sats", "bad-sats"),
        preflight("1200", "zz", "AQID", SENDER, "cHJvb2Y=", "1719500000000", "0", "rejected:server", "bad-server"),
        preflight("1200", SERVER, "###", SENDER, "cHJvb2Y=", "1719500000000", "0", "rejected:beef", "bad-beef"),
        preflight("1200", SERVER, "AQID", SENDER, "###", "1719500000000", "0", "rejected:nonce", "bad-nonce"),
        preflight("1200", SERVER, "AQID", SENDER, "cHJvb2Y=", "x", "0", "rejected:time", "bad-time"),
        preflight("1200", SERVER, "AQID", SENDER, "cHJvb2Y=", "1719500000000", "x", "rejected:vout", "bad-vout"),
    ]

    p2 = []
    for rid, note in [
        ("h03-p166-base-overpay-nosig", "base overpay, no detached signature"),
        ("h03-p166-base-exact-nosig", "base exact boundary"),
        ("h02-p166-amount-mutated-underpay", "required amount above paid sum"),
        ("h04-p166-malformed-truncated", "truncated rawtx"),
        ("h04-p166-malformed-trailing", "trailing byte after exact parse"),
        ("h04-p166-wrong-destination", "internally valid tx pays another script"),
    ]:
        src = h02.get(rid) or h03.get(rid) or h04.get(rid)
        p2.append({"id": f"n36-{rid}", "request": p2pkh_request(src),
                   "expected": expected_of(src["expected"]["value"]), "source": note})

    # Altered control: the valid overpay tx presented for a different script.
    other_script = ascii_field(h02["h02-p166-script-mutated"]["args"][1])
    over = h03["h03-p166-base-overpay-nosig"]
    p2.append({"id": "n36-p2pkh-altered-script-control",
               "request": p2pkh_request(over, script_override=other_script),
               "expected": {"status": "invalid-receipt"},
               "source": "altered control: valid tx, wrong required script"})

    stage = []
    for row in map(json.loads, STAGE.read_text(encoding="utf-8").splitlines()):
        if not row:
            continue
        req = dict(row["request"])
        req["original"] = split_request(req["original"])
        req["paid"] = split_request(req["paid"])
        stage.append({"id": row["id"], "request": req, "expected": row["expected"],
                      "expectedWireHex": wire_hex(row["expected"])})

    doc = {
        "schema": "N36 proposed OP_HTTP402 consumer vectors; inputs are frozen H oracle rows and N35 stage vectors, never Bend output",
        "preflight": pre,
        "p2pkh": p2,
        "stage": stage,
    }
    OUT_JSON.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")

    lines = [
        "/* Generated by gen_consumer_vectors.py from frozen oracle-derived inputs.",
        " * Do not edit; rerun the generator. */",
        "#ifndef HTTP402_CONSUMER_VECTORS_H",
        "#define HTTP402_CONSUMER_VECTORS_H",
        "",
        "typedef struct {",
        "    const char *id, *sats, *server_hex, *beef, *sender_hex, *nonce, *time, *vout;",
        "    const char *expected_decision;",
        "} http402_preflight_vector;",
        "",
        "typedef struct {",
        "    const char *id, *amount, *script_hex, *invoice, *rawtx_hex;",
        "    int expected_status;  /* 0 ok, 9 invalid-receipt */",
        "    unsigned long long expected_paid_sats;",
        "} http402_p2pkh_vector;",
        "",
        "typedef struct {",
        "    const char *id;",
        "    int profile;  /* 0 simple402, 1 p2pkh402 */",
        "    const char *preflight;",
        "    const char *orig[3];  /* method, url, body */",
        "    const char *paid[3];",
        "    unsigned long long now_ms, expires_at_ms;",
        "    const char *time;",
        "    int chain_present, offer_bound;",
        "    int verification;  /* 0 absent, 1 done, 2 failed */",
        "    unsigned long long paid_sats;",
        "    int wallet, wallet_merge, durable;",
        "    const char *durable_txid_hex;",
        "    int broadcast;",
        "    const char *expected_wire_hex;",
        "} http402_stage_vector;",
        "",
    ]
    lines.append("static const http402_preflight_vector http402_preflight_vectors[] = {")
    for v in pre:
        r = v["request"]
        lines.append("    {%s, %s, %s, %s, %s, %s, %s, %s, %s}," % (
            c_str(v["id"]), c_str(r["sats"]), c_str(r["serverHex"]), c_str(r["beefB64"]),
            c_str(r["senderHex"]), c_str(r["nonce"]), c_str(r["time"]), c_str(r["vout"]),
            c_str(v["expected"]["decision"])))
    lines.append("};")
    lines.append("")
    lines.append("static const http402_p2pkh_vector http402_p2pkh_vectors[] = {")
    for v in p2:
        r = v["request"]
        e = v["expected"]
        lines.append("    {%s, %s, %s, %s, %s, %d, %dull}," % (
            c_str(v["id"]), c_str(r["amount"]), c_str(r["lockingScriptHex"]),
            c_str(r["invoiceId"]), c_str(r["rawtx"]),
            0 if e["status"] == "ok" else 9, e.get("paidSats", 0)))
    lines.append("};")
    lines.append("")
    lines.append("static const http402_stage_vector http402_stage_vectors[] = {")
    for v in stage:
        r = v["request"]
        lines.append("    {%s, %d, %s, {%s, %s, %s}, {%s, %s, %s}, %dull, %dull, %s, %d, %d, %d, %dull, %d, %d, %d, %s, %d, %s}," % (
            c_str(v["id"]), 1 if r["profile"] == "p2pkh402" else 0, c_str(r["preflight"]),
            c_str(r["original"][0]), c_str(r["original"][1]), c_str(r["original"][2]),
            c_str(r["paid"][0]), c_str(r["paid"][1]), c_str(r["paid"][2]),
            r["nowMs"], r["expiresAtMs"], c_str(str(r["timeMs"]) if r["profile"] == "simple402" else "0"),
            1 if r["chainPresent"] else 0, 1 if r["offerBound"] else 0,
            {"absent": 0, "done": 1, "failed": 2}[r["verification"]],
            r["paidSats"],
            {"absent": 0, "accepted": 1, "rejected": 2}[r["wallet"]],
            1 if r["walletIsMerge"] else 0,
            {"absent": 0, "save-failed": 1, "saved-new": 2, "saved-settled": 3}[r["durable"]],
            c_str(r["durableTxid"]),
            {"absent": 0, "accepted": 1, "rejected": 2, "unavailable": 3}[r["broadcast"]],
            c_str(v["expectedWireHex"])))
    lines.append("};")
    lines.append("")
    lines.append("#endif")
    OUT_H.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT_JSON.name} and {OUT_H.name}: preflight={len(pre)} p2pkh={len(p2)} stage={len(stage)}")


if __name__ == "__main__":
    main()
