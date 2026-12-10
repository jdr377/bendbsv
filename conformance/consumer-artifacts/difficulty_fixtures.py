"""Generate native and JS consumer inputs from the same retained cases."""
import json
from pathlib import Path
import shutil


def write_inputs(source, app):
    shutil.copy2(source, app / "mainnet-difficulty.json")
    cases = json.loads(source.read_text(encoding="utf-8"))["cases"]
    statuses = {
        "ok": "BENDBSV_OK",
        "invalid-difficulty": "BENDBSV_INVALID_DIFFICULTY",
        "invalid-format": "BENDBSV_INVALID_FORMAT",
        "invalid-receipt": "BENDBSV_INVALID_RECEIPT",
        "crypto-invalid": "BENDBSV_CRYPTO_INVALID",
    }
    lines = ["static const struct difficulty_call cases[] = {"]
    expected = []
    for case in cases:
        for i, call in enumerate(case["calls"]):
            key = f'{case["id"]}/{i + 1}'
            initial = json.dumps(case["prior"]) if i == 0 else "NULL"
            headers = "".join(call["headers"])
            assert headers and len(headers) % 160 == 0
            tip = json.dumps(call.get("tip", ""))
            digest = json.dumps(call.get("stateSha256", ""))
            status = statuses[call["status"]]
            lines.append(f'    {{"{key}", {initial}, "{headers}", {len(headers) // 160}, {status}, {tip}, {digest}}},')
            expected.append(key)
    lines.append("};")
    (app / "difficulty_cases.h").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return expected
