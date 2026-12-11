"""Render the same retained funding fixture for native and JS integration tests."""
import hashlib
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
    action = row["generalizedAction"]
    for key in ("draft", "signed", "changedDraft", "createPayload", "finishPayload"):
        text.append(f"static const uint8_t action_{key}[]={c_bytes(action[key])};")
    text.append("static const bendbsv_recipient action_recipients[] = {")
    for output in action["recipients"]:
        script = output["script"]
        text.append(f"  {{{output['satoshis']}, (const uint8_t[]){c_bytes(script)}, {len(script) // 2}}},")
    text.append("};")
    mixed_import = row["mixedImport"]
    for key in ("atomic", "txid", "specs", "wrongSpecs"):
        text.append(f"static const uint8_t import_{key}[]={c_bytes(mixed_import[key])};")
    h = mixed_import["header"]
    text.append(f"static const bendbsv_canonical_header import_header = "
                f"{{UINT64_C({h['height']}),{c_bytes(h['id'])},{c_bytes(h['header'])}}};")
    desktop = row["desktopFlow"]
    for key in ("sourceScript", "changeScript", "draft", "signed", "txid", "createPayload", "signPayload"):
        text.append(f"static const uint8_t desktop_{key}[]={c_bytes(desktop[key])};")
    text.append(f"static const uint64_t desktop_fee = {desktop['fee']};")
    text.append(f"static const uint64_t desktop_change = {desktop['change']};")
    text.append("static const bendbsv_recipient desktop_recipients[] = {")
    for output in desktop["recipients"]:
        script = output["script"]
        text.append(f"  {{{output['satoshis']}, (const uint8_t[]){c_bytes(script)}, {len(script) // 2}}},")
    text.append("};")
    desktop_spend = row["desktopCompeting"]
    text.append(f"static const uint8_t desktop_spending[]={c_bytes(desktop_spend['atomic'])};")
    for name in ("header", "replacement"):
        h = desktop_spend[name]
        text.append(f"static const bendbsv_canonical_header desktop_spend_{name} = "
                    f"{{UINT64_C({h['height']}),{c_bytes(h['id'])},{c_bytes(h['header'])}}};")
    held_child = row["desktopHeldChild"]
    for key in ("draft", "txid", "beef", "signPayload"):
        text.append(f"static const uint8_t held_child_{key}[]={c_bytes(held_child[key])};")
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
    root_id = hashlib.sha256(hashlib.sha256(bytes.fromhex(protected["root"])).digest()).hexdigest()
    text.append(f"static const uint8_t nosend_root_id[] = {c_bytes(root_id)};")
    batch = row["protectedBatch"]
    for key in ("beef", "child", "childId", "sibling", "grandchild", "grandchildId",
                "childDraft", "childCommitment", "childBeef", "childSpends"):
        text.append(f"static const uint8_t batch_{key}[] = {c_bytes(batch[key])};")
    color = row["protectedColor"]
    for key in ("point", "beef", "nextBeef", "nextDraft", "draft", "commitment", "signed", "signedId", "spends",
                "overDraft", "burnDraft", "carrierDraft"):
        text.append(f"static const uint8_t color_{key}[] = {c_bytes(color[key])};")
    h = color["header"]
    text.append(f"static const bendbsv_canonical_header color_header = "
                f"{{UINT64_C({h['height']}),{c_bytes(h['id'])},{c_bytes(h['header'])}}};")
    for key, value in row["protectedLifecycle"].items():
        text.append(f"static const uint8_t lifecycle_{key}[] = {c_bytes(value)};")
    join = row["protectedJoin"]
    for key in ("childDraft", "childCommitment", "childSpends"):
        text.append(f"static const uint8_t join_{key}[] = {c_bytes(join[key])};")
    for key in ("state", "beef", "root", "rootId", "reclaim", "child", "childId", "anchor", "anchorScript", "recipientScript", "reclaimScript"):
        text.append(f"static const uint8_t join_{key}[] = {c_bytes(join[key])};")
    text.append(f"static const uint64_t join_amount = {join['amount']};")
    text.append(f"static const uint64_t join_height_deadline = UINT64_C({join['heightDeadline']});")
    text.append(f"static const uint8_t join_label[] = \"p nosend expiry blockheight {join['heightDeadline']}\";")
    text.append(f"static const uint8_t nosend_label[] = {json.dumps(protected['label'])};")
    text.append(f"static const uint64_t nosend_amount = {protected['amount']};")
    for name in ("reclaimHeader", "reclaimReplacement"):
        h = protected[name]
        text.append(f"static const bendbsv_canonical_header nosend_{name} = "
                    f"{{UINT64_C({h['height']}),{c_bytes(h['id'])},{c_bytes(h['header'])}}};")
    mixed = row["mixed"]
    for key in ("callerInputs", "callerBeef", "mergedBeef", "draft", "signed", "spendPayload"):
        text.append(f"static const uint8_t mixed_{key}[] = {c_bytes(mixed[key])};")
    text.append(f"static const uint64_t mixed_amount = {mixed['amount']};")
    text.append(f"static const uint64_t mixed_callerSatoshis = {mixed['callerSatoshis']};")
    (directory / "m4_cases.h").write_text("\n".join(text) + "\n", encoding="utf-8")
