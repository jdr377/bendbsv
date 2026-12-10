"""Render the same retained funding fixture for native and JS integration tests."""
import json
import shutil
from m3_fixtures import c_bytes


def write_inputs(source, directory):
    shutil.copy2(source, directory / "funding.json")
    row = json.loads(source.read_text(encoding="utf-8"))
    vectors = ("oldBeef", "recentBeef", "pendingAtomic", "draft", "orderedOutpoints",
               "state", "signPayload", "signed", "signedId", "pendingId", "specs",
               "recentAtomic", "externalAtomic", "externalId")
    text = [f"static const uint8_t fixture_{key}[]={c_bytes(row[key])};" for key in vectors]
    text.append(f"static const uint8_t fixture_recipient[]={c_bytes(row['lockingScript'])};")
    text.append("static const bendbsv_funding_input funding[] = {")
    for source in row["sources"]:
        script = source["script"]
        text.append(f"  {{{c_bytes(source['txid'])}, 0, {source['amount']}, 107, UINT32_MAX, "
                    f"(const uint8_t[]){c_bytes(script)}, {len(script) // 2}, NULL, 0}},")
    text.append("};")
    records = row["headers"] + [row["replacement"], row["externalHeader"], row["externalReplacement"]]
    lines = [f"  {{UINT64_C({h['height']}),{c_bytes(h['id'])},{c_bytes(h['header'])}}}," for h in records]
    text.extend(["static const bendbsv_canonical_header headers[] = {", *lines, "};"])
    for name, (confirmed, pending) in row["balances"].items():
        text.append(f"static const uint64_t balance_{name}[] = {{{confirmed}, {pending}}};")
    for name, case in row["distribution"].items():
        text.append(f"static const uint8_t {name}_raw[] = {c_bytes(case['raw'])};")
        text.append(f"static const bendbsv_recipient {name}_outputs[] = {{")
        for script in case["scripts"]:
            text.append(f"  {{0, (const uint8_t[]){c_bytes(script)}, {len(script) // 2}}},")
        text.append("};")
        text.append(f"static const bendbsv_build_tx_result {name}_expected = "
                    f"{{{case['fee']}, 0, UINT64_C({case['inputTotal']}), UINT64_C({case['outputTotal']}), {case['signedSize']}}};")
        text.append(f"static const uint32_t {name}_rate = {case['rate']};")
    text.append(f"static const uint64_t wide_amount = UINT64_C({row['wideAmount']});")
    protected = row["protected"]
    for key in ("anchor", "anchorScript", "recipientScript", "reclaimScript", "draft", "unlock", "weakUnlock", "root", "reclaim", "reclaimAtomic"):
        text.append(f"static const uint8_t nosend_{key}[] = {c_bytes(protected[key])};")
    text.append(f"static const uint8_t nosend_label[] = {json.dumps(protected['label'])};")
    text.append(f"static const uint64_t nosend_amount = {protected['amount']};")
    for name in ("reclaimHeader", "reclaimReplacement"):
        h = protected[name]
        text.append(f"static const bendbsv_canonical_header nosend_{name} = "
                    f"{{UINT64_C({h['height']}),{c_bytes(h['id'])},{c_bytes(h['header'])}}};")
    (directory / "m4_cases.h").write_text("\n".join(text) + "\n", encoding="utf-8")
