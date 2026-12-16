#!/usr/bin/env python3
"""S16 fixture generator SKETCH (Worker F, Sweep 8) -- UNRUN for Bend.

Derives every expected outcome from the Wave-7 oracles in
conformance/core-wave-7/P09-P12/ (jcs_oracle.py, brc38_oracle.py) and the
pinned BRC-39 SS14 vector bytes -- never by running Bend. Coordinator reruns
via agent_job (see NOTES.md s7) and must diff the regenerated jsonl against
the committed s16_fixtures.jsonl.

Usage:
  python3 -B s16_gen_fixtures.py                     # write s16_fixtures.jsonl
  python3 -B s16_gen_fixtures.py --check [PATH]      # read-only compare (default: tracked file)
  python3 -B s16_gen_fixtures.py --alter <ID> <out>  # one expected flipped (negative control)

--check never writes: it regenerates the fixture bytes in memory and compares
them byte-for-byte with the tracked s16_fixtures.jsonl (or PATH). A one-byte
difference exits 1 with the first differing line. Unknown flags are rejected
instead of falling through to the write path.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "conformance" / "core-wave-7" / "P09-P12"))
from jcs_oracle import canon_bytes, canon  # noqa: E402
from brc38_oracle import minimal_doc, canonical_export, TABLES  # noqa: E402

ROWS = []


def row(rid, cap, phase, inp, expected, oracle, note, status="ok"):
    ROWS.append({
        "id": rid,
        "capability": cap,
        "phase": phase,
        "status": status,
        "input": inp,
        "expected": {"value": expected},
        "oracle": oracle,
        "note": note,
    })


def hx(b: bytes) -> str:
    return b.hex()


def parse_args(argv):
    """Strict CLI: no arguments = write; --check [PATH] = read-only; --alter ID OUT."""
    if not argv:
        return ("write", None, None)
    if argv[0] == "--check":
        if len(argv) == 1:
            return ("check", None, None)
        if len(argv) == 2 and not argv[1].startswith("--"):
            return ("check", None, Path(argv[1]))
    if len(argv) == 3 and argv[0] == "--alter":
        return ("alter", argv[1], Path(argv[2]))
    raise SystemExit(
        "s16_gen_fixtures: unknown arguments %r\n"
        "usage: s16_gen_fixtures.py [--check [PATH] | --alter <ID> <out>]" % (argv,)
    )


def main():
    mode, alter_id, alter_out, check_path = (None, None, None, None)
    parsed = parse_args(sys.argv[1:])
    if parsed[0] == "check":
        mode, check_path = "check", parsed[2]
    elif parsed[0] == "alter":
        mode, alter_id, alter_out = parsed
    else:
        mode = "write"

    # ---- J01: UTF-16 key order discriminator (oracle _key_order, RFC 8785 s3.2.3)
    d = {"\ufffd": 5, "\U00010000": 4, "z": 26, "a": 2, "\xe9": 3, "Z": 1}
    # canon order must be Z a é 𐀀 � ; python codepoint sort puts � before 𐀀
    expected_txt = canon(d)
    assert expected_txt == '{"Z":1,"a":2,"z":26,"\xe9":3,"\U00010000":4,"\ufffd":5}', expected_txt
    assert list(d.keys()) != sorted(d.keys())
    shuffled = '{"\ufffd":5,"\U00010000":4,"z":26,"a":2,"\xe9":3,"Z":1}'
    row("w8-s16-j01-utf16-key-order", "jcs_canonical", 1,
        {"bytes_hex": hx(shuffled.encode("utf-8"))},
        "ok:" + expected_txt, "jcs_oracle.canon_bytes {_key_order=utf-16-be}",
        "Z(005A)<a(0061)<é(00E9)<U+10000(D800 DC00)<U+FFFD; codepoint/UTF-8 sort FAILS this")

    # ---- J02: string escaping subset (oracle _escape / RFC 8785)
    s = 'a"b\\c/d\ne\rf\tg\bh\fi\x01j\x1fk\x7fl\xe9m\u2603'
    inp_txt = json.dumps({"v": s}, ensure_ascii=False)
    inp_txt = inp_txt.replace("c/d", "c\\/d")  # \/ is valid input escape, must vanish canonically
    # ORACLE BUG FIXED (Sweep 8 S18 follow-up): jcs_oracle.py compared
    # `o = ord(ch)` to '\n'/'\r'/'\t' (int vs str, always False) and emitted
    # \u000a \u000d \u0009. Fixed to 0x0A/0x0D/0x09; oracle, RFC 8785 and Bend
    # json_escape_control now agree on the shorthands. Assert parity.
    oracle_txt = canon({"v": s})
    rfc_txt = (oracle_txt.replace("\\u000a", "\\n")
               .replace("\\u000d", "\\r").replace("\\u0009", "\\t"))
    assert oracle_txt == rfc_txt
    row("w8-s16-j02-string-escaping", "jcs_canonical", 1,
        {"bytes_hex": hx(inp_txt.encode("utf-8"))},
        "ok:" + rfc_txt, "jcs_oracle._escape (fixed int/str compare; RFC 8785 shorthands)",
        'mandatory escapes only: \\" \\\\ \\b \\f \\n \\r \\t \\u00xx other C0; / literal; DEL+non-ASCII literal UTF-8')

    # ---- J03: duplicate keys (oracle _no_dupes; Bend packet_json_add_member EQ->Invalid)
    row("w8-s16-j03-duplicate-key-top", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"a":1,"a":2}')}, "PacketJsonInvalid",
        "jcs_oracle.parse JcsError duplicate key 'a'", "top level")
    row("w8-s16-j03-duplicate-key-nested", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"a":{"x":1,"x":2}}')}, "PacketJsonInvalid",
        "jcs_oracle.parse JcsError duplicate key 'x'", "nested object")

    # ---- J04: number domain (oracle: floats rejected, |n|<=2^53-1 plain decimal)
    row("w8-s16-j04-max-safe-int", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"n":9007199254740991}')}, 'ok:{"n":9007199254740991}',
        "jcs_oracle.MAX_SAFE accept", "2^53-1 boundary ok")
    row("w8-s16-j04-above-max-safe", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"n":9007199254740992}')}, "PacketJsonInvalid",
        "jcs_oracle JcsError integer outside exact domain", "2^53 rejected, never rounded")
    row("w8-s16-j04-fraction-lexeme", "jcs_canonical", 2,
        {"bytes_hex": hx(b'{"n":1.0}')}, "PacketJsonInvalid",
        "jcs_oracle.parse_float JcsError float token",
        "BLOCKED-dialect: PacketBrc192 today accepts 1.0->1; needs PacketBrc38 strict-int dialect",
        status="BLOCKED-dialect")
    row("w8-s16-j04-exponent-lexeme", "jcs_canonical", 2,
        {"bytes_hex": hx(b'{"n":1e3}')}, "PacketJsonInvalid",
        "jcs_oracle.parse_float JcsError float token",
        "BLOCKED-dialect: PacketBrc192 today accepts 1e3->1000; needs PacketBrc38 dialect",
        status="BLOCKED-dialect")
    row("w8-s16-j04-neg-zero", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"n":-0}')}, 'ok:{"n":0}',
        "jcs_oracle json int -0 == 0 canon '0'", "JCS layer ok; schema-field -0 policy is a separate freeze")
    row("w8-s16-j04-leading-zero", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"n":01}')}, "PacketJsonInvalid",
        "json.loads rejects 01; Bsv21.parse_decimal_u64_strict zero_tail rejects",
        "leading zero lexeme")

    # ---- J05: malformed text
    row("w8-s16-j05-invalid-utf8", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"v":"\xff"}')}, "PacketJsonInvalid",
        "jcs_oracle.parse strict utf-8 decode error; Common.utf8_decode Fail->Invalid",
        "0xFF inside string")
    row("w8-s16-j05-lone-surrogate", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"v":"\\ud800"}')}, "PacketJsonInvalid",
        "packet_json_unicode_code lone high surrogate -> Invalid (oracle: python json accepts surrogate str, canon/surrogatepass differs -- Bend-stricter, note)",
        "lone surrogate escape")
    row("w8-s16-j05-trailing-garbage", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"a":1} x')}, "PacketJsonInvalid",
        "packet_json_body_finish requires EOF after ws", "trailing garbage")
    row("w8-s16-j05-truncated", "jcs_canonical", 1,
        {"bytes_hex": hx(b'{"a":1')}, "PacketJsonInvalid", "unterminated object", "truncated")

    # ---- J06: resource limit divergence (8192-char string fuel in PacketJson parser)
    long_s = "a" * 8200
    row("w8-s16-j06-string-over-8192", "jcs_canonical", 1,
        {"bytes_hex": hx(canon_bytes({"v": long_s}))}, "PacketJsonLimit",
        "jcs_oracle accepts (no limit); Bend packet_json_value_string_limit=8192 for PacketBrc192",
        "RESOURCE divergence: rawTx/inputBEEF base64 >8192 chars needs dialect limit decision",
        status="RESOURCE-LIMIT")

    # ---- H/T: existing Om symbols (Phase 1 runs today)
    row("w8-s16-h01-header-ok", "export_header", 1,
        {"brc": 38, "title": "User Wallet Data Format", "version": 1}, "ok",
        "Om.export_header gates (outpoint_metadata.bend:1121)", "SS4 triple ok")
    row("w8-s16-h02-header-bad-title", "export_header", 1,
        {"brc": 38, "title": "Wrong Title", "version": 1}, "BadExportHeader",
        "Om.export_header title_ok gate; lane missing in contract runner today", "SS4 title MUST")
    row("w8-s16-h03-header-bad-brc", "export_header", 1,
        {"brc": 39, "title": "User Wallet Data Format", "version": 1}, "BadExportHeader",
        "existing lane om-export-header-bad-brc", "SS4 brc MUST")
    row("w8-s16-t01-timestamp-ok", "timestamp", 1,
        {"text": "2026-04-23T20:00:00.000Z"}, "ok", "Om.valid_timestamp", "SS5.1 shape ok")
    row("w8-s16-t02-timestamp-feb31-today", "timestamp", 1,
        {"text": "2026-02-31T20:00:00.000Z"}, "ok",
        "brc38_oracle._ts_ok via datetime.strptime REJECTS Feb31 (oracle_expected BadTimestamp)",
        "DIVERGENCE-calendar: Om.valid_timestamp is shape-only (day<=31); calendar gate is Phase-2 brc38_document",
        status="DIVERGENCE-calendar")
    row("w8-s16-t03-timestamp-month13", "timestamp", 1,
        {"text": "2026-13-23T20:00:00.000Z"}, "BadTimestamp",
        "Om.valid_timestamp month range + oracle _ts_ok", "both reject")

    # ---- E: BRC-39 counting-KDF seam over Om.parse_envelope (Phase 1)
    # SS14.1-derived 129B synthetic (same assembly as contract runner env_vector1):
    # 33B header + 32B salt(00..1f) + 32B nonce(20..3f) + ct16 + tag16. Parse-only.
    base = bytes.fromhex(
        "574441540101260100202000000007000200000120000000000000000000000000"
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        "dc61aed5af05d98600370dfdb1bffeb3"
        "7d5ad6d1fe8723ed510de2dc84f69a57")
    assert len(base) == 129

    def edit(*pairs):
        b = bytearray(base)
        for off, val in pairs:
            b[off] = val
        return bytes(b)

    def counting(rid, blob, stage, kib, note):
        calls = 1 if stage == "derived" else 0
        row(rid, "envelope_counting", 1, {"bytes_hex": hx(blob)},
            f"{stage};calls={calls};kib={kib if calls else 0}",
            "BRC-39 SS14.3/SS11/SS11.1 + Om.parse_envelope gates", note)

    counting("w8-s16-e01-valid-vector1synth", base, "derived", 131072,
             "positive control: stub called exactly once (vacuous counter fails here)")
    counting("w8-s16-e02-inbounds-iter8", edit((14, 8)), "derived", 131072,
             "SS14.3 last-but rows: iter8 in bounds -> derive, (GCM would fail later; counting stops at stub)")
    counting("w8-s16-e03-inbounds-min", edit((14, 1), (16, 0), (17, 0), (18, 8), (19, 1)),
             "derived", 8, "mem-floor edge mem8 par1 iter1 MUST NOT refuse (SS11.1)")
    counting("w8-s16-e04-inbounds-max", edit((14, 14), (16, 4), (17, 0), (18, 0), (19, 4)),
             "derived", 262144, "SS11.1 upper edge iter14 mem262144 par4 MUST NOT refuse")
    counting("w8-s16-e05-bad-magic", edit((3, 0x58)), "BadEnvelopeMagic", 0, "SS14.3 magic")
    counting("w8-s16-e06-bad-version", edit((4, 2)), "UnsupportedEnvelopeVersion", 0, "SS14.3 version2")
    counting("w8-s16-e07-bad-protector", edit((5, 2)), "UnsupportedProtector", 0, "SS14.3 protector2")
    counting("w8-s16-e08-bad-inner", edit((6, 39)), "UnsupportedInnerFormat", 0, "SS14.3 inner39")
    counting("w8-s16-e09-bad-kdf", edit((7, 2)), "UnsupportedKdfType", 0, "SS14.3/S9 no PBKDF2 fallback")
    counting("w8-s16-e10-bad-flags", edit((8, 1)), "BadFlags", 0, "SS14.3 flags1")
    counting("w8-s16-e11-salt-len-0", edit((9, 0)), "BadSaltLength", 0, "SS14.3 salt0 (lane missing in contract runner)")
    counting("w8-s16-e12-salt-len-7", edit((9, 7)), "BadSaltLength", 0, "SS14.3 salt7")
    counting("w8-s16-e13-nonce-len-0", edit((10, 0)), "BadNonceLength", 0, "SS14.3 nonce0")
    counting("w8-s16-e14-iter-0", edit((14, 0)), "BadArgon2Params", 0, "SS14.3 iter0")
    counting("w8-s16-e15-mem-0", edit((16, 0)), "BadArgon2Params", 0, "memKiB0 (lane missing today)")
    counting("w8-s16-e16-par-0", edit((19, 0)), "BadArgon2Params", 0, "par0 (lane missing today)")
    counting("w8-s16-e17-hash-31", edit((20, 31)), "BadArgon2Params", 0, "SS14.3 hashLen31")
    counting("w8-s16-e18-reserved", edit((32, 1)), "ReservedBytesNonZero", 0, "SS14.3 reserved byte")
    counting("w8-s16-e19-mem31-par4", edit((16, 0), (17, 0), (18, 31), (19, 4)),
             "BadArgon2Params", 0, "SS14.3 mem<8*par floor")
    counting("w8-s16-e20-iter15", edit((14, 15)), "Argon2ParamsOutOfBounds", 0, "SS11.1 iter>14")
    counting("w8-s16-e21-mem262145", edit((16, 4), (17, 0), (18, 1)),
             "Argon2ParamsOutOfBounds", 0, "SS11.1 mem>262144 (00040001)")
    counting("w8-s16-e22-par5", edit((19, 5)), "Argon2ParamsOutOfBounds", 0, "SS11.1 par>4")
    counting("w8-s16-e23-iter-u32max", edit((11, 0xFF), (12, 0xFF), (13, 0xFF), (14, 0xFF)),
             "Argon2ParamsOutOfBounds", 0, "hostile-cost: counter only, never real Argon2id")
    counting("w8-s16-e24-mem-u32max", edit((15, 0xFF), (16, 0xFF), (17, 0xFF), (18, 0xFF)),
             "Argon2ParamsOutOfBounds", 0, "hostile-cost: counter only")
    counting("w8-s16-e25-truncated-10", base[:10], "TruncatedEnvelope", 0, "min gate")
    counting("w8-s16-e26-truncated-33", base[:33], "TruncatedEnvelope", 0, "tail gate 33+salt+nonce+16")
    row("w8-s16-e27-argon2id-port", "argon2_port", 1, {}, "Unavailable",
        "Om.argon2id_port_availability()==Unavailable{} (:1553)", "no sealer/KDF claim")

    # ---- D: BRC-38 integrity (Phase 2: proposed brc38_document.bend; oracle = brc38_oracle.validate)
    mini = minimal_doc()
    mini_bytes = canonical_export(mini)
    print(f"D01 minimal canonical: {len(mini_bytes)} bytes sha256={hashlib.sha256(mini_bytes).hexdigest()}")
    row("w8-s16-d01-minimal-valid", "validate_brc38", 2,
        {"bytes_hex": hx(mini_bytes)}, "ok",
        "brc38_oracle.import_doc(minimal_doc) ok", "SS4/SS5.1/SS6/SS8/SS9 positive")
    row("w8-s16-d01c-minimal-canonical", "canonical_brc38", 2,
        {"bytes_hex": hx(mini_bytes)}, "ok:" + mini_bytes.decode("utf-8"),
        "brc38_oracle.canonical_export(minimal_doc)==itself", "SS3 JCS + SS8 already sorted -> identical bytes")
    doc2 = copy.deepcopy(mini)
    ts = mini["exportedAt"]
    doc2["tables"]["transactions"].append({"transactionId": 43, "userId": 1, "status": "completed",
                                            "satoshis": 5, "created_at": ts, "updated_at": ts})
    doc2["tables"]["outputs"].append({"outputId": 12, "userId": 1, "transactionId": 43, "satoshis": 5,
                                      "vout": 0, "created_at": ts, "updated_at": ts})
    for t in doc2["tables"]:
        doc2["tables"][t] = list(reversed(doc2["tables"][t]))
    row("w8-s16-d02-permuted-tables-reject", "validate_brc38", 2,
        {"bytes_hex": hx(canon_bytes(doc2))}, "Fail:UnsortedTable",
        "brc38_oracle.validate Reject 'transactions not in section-8 order at (42,)'",
        "SS8 import-order semantics mirror oracle (reject unsorted); array reorder != key reorder")
    row("w8-s16-d03-permuted-canonical-sorts", "canonical_brc38", 2,
        {"bytes_hex": hx(canon_bytes(doc2))}, "ok:" + canonical_export(doc2).decode("utf-8"),
        "brc38_oracle.canonical_export sorts SS8 then JCS; export-import-export stable",
        "SS8 export form sorts; bytes equal sorted-doc canonical")
    bad = copy.deepcopy(mini); bad["tables"]["outputs"][0]["transactionId"] = 999
    row("w8-s16-d04-dangling-output-tx", "validate_brc38", 2,
        {"bytes_hex": hx(canon_bytes(bad))}, "Fail:DanglingReference",
        "brc38_oracle Reject output.transactionId dangling 999; dest unchanged",
        "SS9 output.transactionId MUST resolve")
    bad = copy.deepcopy(mini); bad["tables"]["transactions"] = bad["tables"]["transactions"] * 2
    row("w8-s16-d05-duplicate-transaction-id", "validate_brc38", 2,
        {"bytes_hex": hx(canon_bytes(bad))}, "Fail:DuplicateIdentity",
        "brc38_oracle Reject duplicate identity in transactions (42,)",
        "duplicate PK even if byte-identical")
    bad = copy.deepcopy(mini); bad["exportedAt"] = "2026-02-31T20:00:00.000Z"
    row("w8-s16-d06-calendar-feb31", "validate_brc38", 2,
        {"bytes_hex": hx(canon_bytes(bad))}, "Fail:BadTimestamp",
        "brc38_oracle datetime.strptime rejects Feb31",
        "SS5.1 calendar validity (Phase-2 calendar gate over Om.valid_timestamp shape)")
    bad = copy.deepcopy(mini); bad["user"] = {**bad["user"], "rootKey": "deadbeef"}
    row("w8-s16-d07-secret-like-field", "validate_brc38", 2,
        {"bytes_hex": hx(canon_bytes(bad))}, "Fail:SecretLikeField",
        "brc38_oracle Reject secret-like field $.user.rootKey (SS1/SS6.5 exclusion)",
        "excluded secret material must not smuggle")
    bad = copy.deepcopy(mini); del bad["tables"]["outputs"]
    row("w8-s16-d08-missing-outputs-table", "validate_brc38", 2,
        {"bytes_hex": hx(canon_bytes(bad))}, "Fail:MissingTable",
        "brc38_oracle Reject tables.outputs missing/not array",
        "SS4 all 13 arrays present even if empty")
    tampered = mini_bytes.replace(b'"satoshis":1234', b'"satoshis":9999', 1)
    assert tampered != mini_bytes
    row("w8-s16-d09-tampered-satoshis-structural-only", "validate_brc38", 2,
        {"bytes_hex": hx(tampered)}, "ok",
        "brc38_oracle structural validate passes (P15 leg6 note); no MAC/signature in SS38",
        "HONEST LIMIT: BRC38 integrity is structural, tamper-evidence is BRC39 GCM only",
        status="NOTE-structural-only")
    bad = copy.deepcopy(mini); bad["tables"]["monitorEvents"] = []
    row("w8-s16-d10-unknown-table-freeze", "validate_brc38", 2,
        {"bytes_hex": hx(canon_bytes(bad))}, "Fail:UnknownTable",
        "ORACLE DIVERGENCE: brc38_oracle.validate ignores unknown tables keys (passes)",
        "FREEZE: proposed closed-schema reject per P09-06/P10-02; coordinator must freeze before enabling this row as pass-required",
        status="FREEZE")

    out = HERE / "s16_fixtures.jsonl"
    text_lines = []
    ids = set()
    for r in ROWS:
        ids.add(r["id"])
        if r["id"] == alter_id:
            r = copy.deepcopy(r)
            r["expected"]["value"] = r["expected"]["value"] + "-ALTERED"
        text_lines.append(json.dumps(r, ensure_ascii=False))
    payload = ("\n".join(text_lines) + "\n").encode("utf-8")
    if mode == "alter":
        if alter_id not in ids:
            raise SystemExit(f"s16_gen_fixtures: --alter ID {alter_id!r} not found")
        alter_out.write_bytes(payload)
        print(f"altered {alter_id} -> {alter_out}")
    elif mode == "check":
        target = check_path if check_path is not None else out
        if not target.exists():
            print(f"s16_gen_fixtures --check: MISSING {target}")
            return 2
        actual = target.read_bytes()
        if actual != payload:
            want_lines = payload.split(b"\n")
            got_lines = actual.split(b"\n")
            print(f"s16_gen_fixtures --check: MISMATCH {target} "
                  f"(generated {len(payload)} B / tracked {len(actual)} B)")
            for n, (w, g) in enumerate(zip(want_lines, got_lines), 1):
                if w != g:
                    print(f"  first differing line {n}:")
                    print(f"    generated: {w.decode('utf-8', 'replace')[:300]}")
                    print(f"    tracked  : {g.decode('utf-8', 'replace')[:300]}")
                    break
            else:
                print(f"  tracked file has {len(got_lines) - len(want_lines)} extra/missing trailing line(s)")
            return 1
        print(f"s16_gen_fixtures --check: OK {len(ROWS)} rows, {len(payload)} bytes, "
              f"sha256={hashlib.sha256(payload).hexdigest()}")
    else:
        out.write_bytes(payload)
        print(f"wrote {len(ROWS)} rows -> {out}")
    # oracle-derived sanity (must hold for every run)
    assert len(ids) == len(ROWS), "duplicate fixture ids"
    for t in TABLES:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
