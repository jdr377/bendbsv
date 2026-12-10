"""Build the C and JS inputs from the same retained BEEF fixtures."""
import json


def cases_from(path):
    source = {row["id"]: row for line in path.read_text().splitlines() if line.strip()
              for row in [json.loads(line)]}
    cases = []
    for row in source.values():
        expected = row["expected"]
        if row.get("profile") == "required-header-heights":
            heights = b"".join(int(height).to_bytes(8, "little") for height in expected.get("heights", []))
            cases.append(dict(id=row["id"], op="HEIGHTS", a=row["bytes"], status=9 if "error" in expected else 0,
                              expected=heights.hex()))
        elif "canonical_headers" in row.get("view", {}):
            result = (bytes.fromhex(expected["txid"]) + int(expected["total_fee"]).to_bytes(8, "little")
                      if "txid" in expected else b"")
            cases.append(dict(id=row["id"], op="SPV", a=row["bytes"], mode=int(row["mode"] == "atomic"),
                              headers=row["view"]["canonical_headers"], work=row["policy"]["budget"],
                              fee=row["policy"]["minimum_tx_fee"], status=9 if "error" in expected else 0,
                              expected=result.hex()))
    seed = source["spv-single-signed-beef"]
    atomic = "01010101" + seed["expected"]["txid"] + seed["bytes"]
    cases.extend([
        dict(id="m3-merge-identical", op="MERGE", a=seed["bytes"], b=seed["bytes"], status=0, expected=seed["bytes"]),
        dict(id="m3-merge-invalid", op="MERGE", a=seed["bytes"], b=seed["bytes"][:-2], status=9, expected=""),
        dict(id="m3-atomic-decode", op="DECODE", a=atomic, status=0, expected=atomic[8:]),
        dict(id="m3-atomic-encode", op="ENCODE", a=seed["expected"]["txid"], b=seed["bytes"],
             status=0, expected=atomic),
        dict(id="m3-atomic-decode-v1", op="DECODE", a=source["spv-multi-hop-atomic-v1"]["bytes"], status=0,
             expected=source["spv-multi-hop-atomic-v2"]["bytes"][8:]),
        dict(id="m3-atomic-truncated", op="DECODE", a=atomic[:-2], status=9, expected=""),
    ])
    return cases


def c_bytes(hexadecimal):
    return "{" + ",".join("0x" + hexadecimal[i:i+2] for i in range(0, len(hexadecimal), 2)) + "}"


def c_buffer(hexadecimal):
    if not hexadecimal:
        return "NULL, 0"
    return f"(const uint8_t[]){c_bytes(hexadecimal)}, {len(hexadecimal) // 2}"


def write_inputs(fixtures, directory):
    cases = cases_from(fixtures)
    lines = ["static const m3_case cases[] = {"]
    for case in cases:
        headers = case.get("headers", [])
        rows = ",".join(f"{{UINT64_C({h['height']}),{c_bytes(h['id'])},{c_bytes(h['header'])}}}" for h in headers)
        pointer = f"(const bendbsv_canonical_header[]){{{rows}}}" if rows else "NULL"
        lines.append(f'    {{"{case["id"]}", {case["op"]}, {c_buffer(case["a"])}, {c_buffer(case.get("b", ""))}, '
                     f'{case["status"]}, {c_buffer(case["expected"])}, {case.get("mode", 0)}, '
                     f'{case.get("work", 0)}, UINT64_C({case.get("fee", "0")}), {pointer}, {len(headers)}}},')
    lines.append("};")
    (directory / "m3_cases.h").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (directory / "m3_cases.json").write_text(json.dumps(cases), encoding="utf-8")
    return [case["id"] for case in cases]
