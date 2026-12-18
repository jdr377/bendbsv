#!/usr/bin/env python3
"""Check installed C and ESM consumer artifacts from a separate directory."""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from difficulty_fixtures import write_inputs as write_difficulty_inputs
from m3_fixtures import write_inputs as write_m3_inputs
from color207_fixtures import write_inputs as write_color_inputs
from m4_fixtures import write_inputs as write_m4_inputs


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BOUNDED = ROOT / "scripts/run_bounded.py"
RECEIPTS = HERE.parent / "fixtures/spv-package/fixtures.jsonl"
FAULTS = ("absent", "abnormal", "truncated", "bad-abi", "bad-length", "trailing", "false-success", "deadline")
SESSION_FAULTS = ("session-abnormal", "session-truncated", "session-bad-abi", "session-bad-length", "session-oversize-len", "session-deadline")
RECEIPT_IDS = {
    "spv-one-sat-subject-receipt-ok": 0,
    "spv-terms-defaults-ok": 0,
    "spv-terms-nondefault-matching-ok": 0,
    "spv-zero-fee-subject-receipt-reject": 13,
    "spv-pos-ancestor-zero-subject-receipt-reject": 13,
    "spv-subject-below-caller-floor-receipt-reject": 18,
    "spv-terms-wrong-later-sequence-reject": 14,
    "spv-mined-subject-receipt-reject": 12,
    "spv-no-trusted-anchor": 10,
    "spv-terms-active-locktime-missing-context-reject": 11,
    "spv-bounded-script-budget": 17,
    "spv-signed-output-mismatch": 15,
}


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


class Wire:
    """Independent reader limited to the fixture wire formats used below."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, count):
        end = self.pos + count
        if end > len(self.data):
            raise ValueError("truncated oracle input")
        data = self.data[self.pos:end]
        self.pos = end
        return data

    def number(self, count):
        return int.from_bytes(self.take(count), "little")

    def compact(self):
        head = self.number(1)
        if head < 253:
            return head
        width = {253: 2, 254: 4, 255: 8}[head]
        value = self.number(width)
        if value < {2: 253, 4: 65536, 8: 4294967296}[width]:
            raise ValueError("nonminimal oracle input")
        return value

    def transaction(self):
        start = self.pos
        self.take(4)
        prevouts = []
        for _ in range(self.compact()):
            prevouts.append((self.take(32), self.number(4)))
            self.take(self.compact())
            self.take(4)
        outputs = []
        for _ in range(self.compact()):
            outputs.append(self.number(8))
            self.take(self.compact())
        self.take(4)
        return sha256d(self.data[start:self.pos]), prevouts, outputs


def receipt_oracle(row):
    wire = Wire(bytes.fromhex(row["bytes"]))
    subject = None
    if row["mode"] == "atomic":
        assert wire.take(4) == b"\x01" * 4
        subject = wire.take(32)
    assert wire.take(4) == bytes.fromhex("0200beef")
    for _ in range(wire.compact()):
        wire.compact()  # block height
        for _ in range(wire.number(1)):
            for _ in range(wire.compact()):
                wire.compact()  # offset in level
                if not wire.number(1) & 1:
                    wire.take(32)
    outputs_by_id = {}
    transactions = {}
    for _ in range(wire.compact()):
        tag = wire.number(1)
        assert tag in (0, 1), "oracle uses included raw transactions"
        if tag == 1:
            wire.compact()
        txid, prevouts, outputs = wire.transaction()
        outputs_by_id[txid] = outputs
        transactions[txid] = prevouts, outputs
    assert wire.pos == len(wire.data)
    txid = subject if subject is not None else next(reversed(transactions))
    prevouts, outputs = transactions[txid]
    fee = sum(outputs_by_id[tx][index] for tx, index in prevouts) - sum(outputs)
    assert (txid.hex(), str(fee)) == (row["expected"]["txid"], row["expected"]["subject_fee"])
    return txid.hex(), fee.to_bytes(8, "little").hex()


def fixtures():
    def tx(amount):
        return bytes.fromhex("0100000001" + "00" * 32 + "ffffffff020101ffffffff01") + (
            amount.to_bytes(8, "little") + bytes.fromhex("015100000000")
        )

    normal = tx(256)
    wide = tx(9007199254740993)
    script_16k = 16384 - len(normal) - 1
    mainnet_16k = normal[:-6] + b"\xfd" + script_16k.to_bytes(2, "little") + b"\x61" * script_16k + normal[-4:]
    assert len(mainnet_16k) == 16384
    script_size = 65536 - len(normal) - 1
    at_cap = normal[:-6] + b"\xfd" + script_size.to_bytes(2, "little") + b"\x61" * script_size + normal[-4:]
    assert len(at_cap) == 65536
    raw = [
        ("raw-256", normal, 0),
        ("raw-high-word", wide, 0),
        ("raw-mainnet-16k", mainnet_16k, 0),
        ("raw-at-byte-cap", at_cap, 0),
        ("raw-byte-cap", at_cap + b"\0", 17),
        ("raw-truncated", normal[:-1], 3),
        ("raw-trailing", normal + b"\0", 4),
        ("raw-nonminimal", normal[:4] + b"\xfd\x01\0" + normal[5:], 5),
        ("raw-count-too-wide", bytes.fromhex("01000000ff0000000001000000"), 6),
    ]
    rows = []
    expected = {}
    for ident, data, code in raw:
        rows.append({"id": ident, "bytes": data.hex()})
        if code == 0:
            oracle = Wire(data)
            txid, _, outputs = oracle.transaction()
            assert oracle.pos == len(data) and len(outputs) == 1
            expected[ident] = (code, txid.hex(), outputs[0].to_bytes(8, "little").hex())
        else:
            expected[ident] = (code,)

    all_receipts = [json.loads(line) for line in RECEIPTS.read_text(encoding="utf-8").splitlines()]
    ids = [row["id"] for row in all_receipts]
    assert len(set(ids)) == len(ids)
    lookup = dict(zip(ids, all_receipts))
    for ident, code in RECEIPT_IDS.items():
        row = lookup[ident]
        rows.append(row)
        expected[ident] = (code, *receipt_oracle(row)) if code == 0 else (code,)
    cap = deepcopy(lookup["spv-one-sat-subject-receipt-ok"])
    cap.update(id="receipt-byte-cap", oversize=131073)
    rows.append(cap)
    expected[cap["id"]] = (17,)
    return rows, expected


def c_array(data):
    return "{" + ", ".join(str(value) for value in data) + "}"


def c_fixture_source(rows):
    declarations = []
    cases = []
    for i, row in enumerate(rows):
        stem = f"fixture_{i}"
        data = bytes.fromhex(row["bytes"])
        if row.get("oversize"):
            declarations.append(f"static const uint8_t {stem}[{row['oversize']}] = {{0}};")
        else:
            declarations.append(f"static const uint8_t {stem}[] = {c_array(data)};")
        options = "NULL"
        if "mode" in row:
            view, policy = row["view"], row["policy"]
            anchor = view["anchor"] or {"height": "0", "id": "00" * 32}
            finality = policy["finality"] or {"height": "0", "median_time_past": "0"}
            terms = row.get("payment_terms") or {}
            sequences = terms.get("sequences")
            seq_count = len(sequences or ())
            seq_ptr = "NULL"
            if seq_count:
                seq_ptr = f"{stem}_seq"
                declarations.append(f"static const uint32_t {seq_ptr}[] = {c_array(sequences)};")
            headers = view["headers_hex"]
            header_ptr = "NULL"
            if headers:
                header_ptr = f"{stem}_headers"
                encoded = ", ".join(c_array(bytes.fromhex(header)) for header in headers)
                declarations.append(f"static const uint8_t {header_ptr}[][80] = {{{encoded}}};")
            options = f"&{stem}_options"
            declarations.extend([
                f"static const bendbsv_receipt_options {stem}_options = {{",
                f"  .mode = {int(row['mode'] == 'atomic')}, .script_flags = {25 | (2 * policy['chronicle'])},",
                f"  .has_anchor = {int(view['anchor'] is not None)}, .has_finality = {int(policy['finality'] is not None)},",
                f"  .exact_sequences = {int(sequences is not None)}, .script_work = {policy['budget']},",
                f"  .base_height = UINT64_C({view['base_height']}), .anchor_height = UINT64_C({anchor['height']}),",
                f"  .anchor_id = {c_array(bytes.fromhex(anchor['id']))}, .minimum_fee = UINT64_C({policy['minimum_tx_fee']}),",
                f"  .finality_height = UINT64_C({finality['height']}), .finality_mtp = UINT64_C({finality['median_time_past']}),",
                f"  .locktime = {terms.get('locktime', 0)}, .headers = {header_ptr}, .header_count = {len(headers)},",
                f"  .sequences = {seq_ptr}, .sequence_count = {seq_count},",
                "};",
            ])
        cases.append(f'    {{"{row["id"]}", {stem}, sizeof {stem}, {options}}},')
    return "\n".join([*declarations, "static const demo_case cases[] = {", *cases, "};", ""])


def check_output(text, expected):
    seen = set()
    for line in text.splitlines():
        ident, code, *data = line.split()
        if ident in seen or ident not in expected:
            raise ValueError(f"duplicate or unexpected ID {ident}")
        seen.add(ident)
        if (int(code), *data) != expected[ident]:
            raise ValueError(f"{ident}: got {(int(code), *data)}, expected {expected[ident]}")
    if seen != set(expected):
        raise ValueError(f"missing IDs {sorted(set(expected) - seen)}")


def run(cwd, label, *args):
    process = subprocess.run(
        [sys.executable, BOUNDED, "--label", label, "--cwd", cwd, "--", *args],
        capture_output=True, check=False, text=True,
    )
    report = json.loads(process.stdout)
    print(json.dumps(report), flush=True)
    process.check_returncode()
    if report["stdout"]["truncated"]:
        raise ValueError(f"truncated output for {label}")
    return report["stdout"]["head"] + report["stdout"]["tail"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--c-prefix", type=Path, required=True)
    parser.add_argument("--js-prefix", type=Path, required=True)
    parser.add_argument("--wsl-node", type=Path, help="Use Windows Node for WSL development evidence.")
    args = parser.parse_args()
    rows, expected = fixtures()
    assert [row["id"] for row in rows] == list(expected)
    with tempfile.TemporaryDirectory(prefix="bendbsv-consumer-gate-") as temp:
        outside = Path(temp)
        native = outside / "native"
        javascript = outside / "javascript"
        app = outside / "app"
        app.mkdir()
        c_prefix = args.c_prefix.resolve()
        for subdir, filename in (
            ("include", "bendbsv.h"),
            ("lib", "libbendbsv.a"),
            ("libexec", "bendbsv-worker"),
            ("libexec", "bendbsv-wallet-worker"),
        ):
            (native / subdir).mkdir(parents=True, exist_ok=True)
            shutil.copy2(c_prefix / subdir / filename, native / subdir / filename)
        js_prefix = args.js_prefix.resolve()
        javascript.mkdir()
        shutil.copy2(js_prefix / "index.mjs", javascript / "index.mjs")
        shutil.copytree(js_prefix / "esm", javascript / "esm")
        for filename in (
            "external.c", "external.mjs", "fault.c",
            "wave1_c.c", "wave1_js.mjs",
            "color207_c.c", "color207_js.mjs", "color207.json",
            "m3_c.c", "m3_js.mjs", "m4_c.c", "m4_js.mjs",
            "difficulty_c.c", "difficulty_js.mjs",
            "wave2_c.c", "wave2_js.mjs", "wave2_wallet_e2e.mjs",
            "session_fault.c", "wave4_session_c.c",
            "certificate_call_c.c", "certificate_oracle.mjs", "certificate_parity.mjs",
        ):
            shutil.copy2(HERE / filename, app / filename)
        color_ids = write_color_inputs(app)
        m3_ids = write_m3_inputs(RECEIPTS, app)
        write_m4_inputs(HERE.parent / 'fixtures/m4-funding/funding.json', app)
        difficulty_ids = write_difficulty_inputs(
            HERE.parent / "fixtures/mainnet-difficulty/mainnet-difficulty.json", app,
        )
        (app / "cases.h").write_text(c_fixture_source(rows), encoding="utf-8")
        (app / "cases.json").write_text(json.dumps(rows), encoding="utf-8")

        archive = native / "lib/libbendbsv.a"
        symbols = run(app, "consumer-archive-symbols", "nm", "-g", "--defined-only", archive)
        base_ops = (
            "inspect_raw_tx", "verify_receipt", "verify_payment", "verify_spv",
            "verify_spv_at_heights", "beef_required_heights", "beef_merge",
            "atomic_beef_decode", "atomic_beef_encode",
            "header_chain_verify_batch", "header_chain_compare_fork", "header_chain_verify_mainnet_batch", "tx_input_outpoints",
            "hash", "public_key_from_private",
            "ecdsa_sign", "ecdsa_verify",
            "brc42_derive_private", "brc42_derive_public", "brc42_recipient_public", "brc42_sign_digest",
            "hmac_sha256", "aes_gcm_encrypt", "aes_gcm_decrypt",
            "hd_master", "hd_derive_child", "hd_neuter",
            "mnemonic_from_entropy", "seed_from_mnemonic",
            "brc75_key_from_mnemonic",
            "brc36_decode", "brc36_encode", "brc36_verify", "tsc_verify",
            "brc157_seed_from_mnemonic",
            "split_recovery_shares", "reconstruct_recovery_shares", "recover_entropy",
            "recover_mnemonic", "seed_from_recovery_shares",
            "p2pkh_address_encode", "p2pkh_address_decode", "p2pkh_locking_script_to_address",
            "tx_frame_decode_exact", "tx_frame_decode_stream", "tx_frame_encode_raw",
            "p2pkh_lock_script", "p2pkh_unlock_script",
            "asm_encode", "asm_decode",
            "sighash_digest", "build_tx", "build_distribution", "build_tx_with_required", "beef_source_outputs",
            "brc43_derive", "brc43_derive_bytes", "brc77_sign", "brc77_verify",
            "brc78_encrypt", "brc78_decrypt",
            "wallet_create_action", "wallet_sign_action",
            "wallet_abort_action", "wallet_internalize_action",
            "wallet_list_outputs", "wallet_list_actions", "wallet_atomic_subject", "wallet_page_beef", "wallet_signable_transaction", "wallet_action_beef", "wallet_create_action_at_heights", "wallet_internalize_action_at_heights",
            "wallet_observe_mined", "wallet_reconcile_chain", "wallet_balance_breakdown", "wallet_nosend", "wallet_color207",
            "wallet_relinquish_output", "wallet_wire100_request", "wallet_wire100_response",
            "wallet_receive_discover", "wallet_receive_adopt", "wallet_receive_allocate",
            "wallet_receive_unsee", "wallet_receive_decide", "wallet_receive_finish",
            "wallet_receive_prune", "wallet_receive_deep_resurrect", "wallet_receive_recover",
            "wallet_receive_gap",
        )
        expected_symbols = (
            {f"bendbsv_{op}" for op in base_ops}
            | {f"bendbsv_session_{op}" for op in base_ops}
            | {"bendbsv_session_open", "bendbsv_session_close", "bendbsv_session_reset", "bendbsv_session_stats"}
            | {"bendbsv_wallet_certificate"}
        )
        actual = set(re.findall(r"\bT (\w+)", symbols))
        if actual != expected_symbols:
            raise AssertionError(f"ABI mismatch: missing={sorted(expected_symbols - actual)} "
                                 f"unexpected={sorted(actual - expected_symbols)}")
        run(app, "external-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "external.c", archive, "-pthread", "-o", app / "external")
        worker = native / "libexec/bendbsv-worker"
        c_output = run(app, "external-c-cases", app / "external", worker)
        check_output(c_output, expected)
        run(app, "external-fault-build", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
            app / "fault.c", "-o", app / "fault")
        for fault in FAULTS[1:]:
            (app / fault).symlink_to("fault")
        run(app, "external-c-fault-controls", app / "external", "--faults", worker,
            *(app / name for name in FAULTS))

        node = args.wsl_node.resolve() if args.wsl_node else "node"
        version = run(app, "external-node-version", node, "--version").strip()
        assert re.fullmatch(r"v22\.\d+\.\d+", version), version
        cert_runner = app / "certificate_call"
        run(app, "certificate-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "certificate_call_c.c", archive, "-pthread", "-o", cert_runner)
        cert_paths = [app / "certificate_parity.mjs", javascript / "esm/wallet.mjs"]
        if args.wsl_node:
            cert_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in cert_paths]
        cert_output = run(app, "certificate-lifecycle-parity", node, *cert_paths, cert_runner,
                          native / "libexec/bendbsv-wallet-worker")
        assert cert_output.startswith("CERTIFICATE_PARITY_OK "), cert_output
        node_paths = [app / "external.mjs", javascript / "index.mjs", app / "cases.json"]
        if args.wsl_node:
            node_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in node_paths]
        js_output = run(app, "external-js-cases", node, *node_paths)
        check_output(js_output, expected)
        assert c_output.splitlines() == js_output.splitlines()

        run(app, "wave1-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "wave1_c.c", archive, "-pthread", "-o", app / "wave1_c")
        wave1_c_out = run(app, "wave1-c-cases", app / "wave1_c", worker)
        wave1_js_paths = [app / "wave1_js.mjs", javascript / "index.mjs"]
        if args.wsl_node:
            wave1_js_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in wave1_js_paths]
        wave1_js_out = run(app, "wave1-js-cases", node, *wave1_js_paths)
        assert wave1_c_out.splitlines() == wave1_js_out.splitlines(), (
            f"Wave 1 C/JS mismatch:\nC:\n{wave1_c_out}\nJS:\n{wave1_js_out}"
        )
        assert len(wave1_c_out.splitlines()) >= 22, wave1_c_out

        run(app, "m3-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "m3_c.c", archive, "-pthread", "-o", app / "m3_c")
        m3_c = run(app, "m3-c-cases", app / "m3_c", worker)
        m3_paths = [app / "m3_js.mjs", javascript / "index.mjs", app / "m3_cases.json"]
        if args.wsl_node:
            m3_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in m3_paths]
        m3_js = run(app, "m3-js-cases", node, *m3_paths)
        assert m3_c.splitlines() == m3_js.splitlines() == m3_ids, (m3_c, m3_js)

        run(app, "difficulty-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "difficulty_c.c", archive, "-pthread", "-o", app / "difficulty_c")
        difficulty_c = run(app, "difficulty-c-cases", app / "difficulty_c", worker)
        difficulty_paths = [app / "difficulty_js.mjs", javascript / "index.mjs", app / "mainnet-difficulty.json"]
        if args.wsl_node:
            difficulty_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in difficulty_paths]
        difficulty_js = run(app, "difficulty-js-cases", node, *difficulty_paths)
        assert difficulty_c.splitlines() == difficulty_js.splitlines() == difficulty_ids, (difficulty_c, difficulty_js)

        wallet_worker = native / "libexec/bendbsv-wallet-worker"
        run(app, "color-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "color207_c.c", archive, "-pthread", "-o", app / "color_c")
        color_c = run(app, "color-c-cases", app / "color_c", worker, wallet_worker)
        color_paths = [app / "color207_js.mjs", javascript / "index.mjs", app / "color-cases.json", app / "color207.json"]
        if args.wsl_node:
            color_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in color_paths]
        color_js = run(app, "color-js-cases", node, *color_paths)
        assert [line.split()[0] for line in color_js.splitlines()] == color_ids
        assert color_c.splitlines() == color_js.splitlines(), (color_c, color_js)
        print(f"1Color parity passed {len(color_ids)} cases", flush=True)

        run(app, "m4-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "m4_c.c", archive, "-pthread", "-o", app / "m4_c")
        m4_c = run(app, "m4-c-cases", app / "m4_c", worker, wallet_worker)
        m4_paths = [app / "m4_js.mjs", javascript / "index.mjs", app / "funding.json"]
        if args.wsl_node:
            m4_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in m4_paths]
        m4_js = run(app, "m4-js-cases", node, *m4_paths)
        assert m4_c.splitlines() == m4_js.splitlines(), (m4_c, m4_js)
        run(app, "wave2-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "wave2_c.c", archive, "-pthread", "-o", app / "wave2_c")
        wave2_c_out = run(app, "wave2-c-cases", app / "wave2_c", worker, wallet_worker)
        wave2_js_paths = [app / "wave2_js.mjs", javascript / "index.mjs"]
        if args.wsl_node:
            wave2_js_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in wave2_js_paths]
        wave2_js_out = run(app, "wave2-js-cases", node, *wave2_js_paths)
        assert wave2_c_out.splitlines() == wave2_js_out.splitlines(), (
            f"Wave 2 C/JS mismatch:\nC:\n{wave2_c_out}\nJS:\n{wave2_js_out}"
        )
        assert len(wave2_c_out.splitlines()) >= 18, wave2_c_out

        wave2_e2e_paths = [app / "wave2_wallet_e2e.mjs", javascript / "index.mjs"]
        if args.wsl_node:
            wave2_e2e_paths = [subprocess.check_output(["wslpath", "-w", p], text=True).strip() for p in wave2_e2e_paths]
        wave2_e2e_out = run(app, "wave2-wallet-e2e", node, *wave2_e2e_paths).strip()
        assert wave2_e2e_out == "E2E_OK local=ok delegated=ok crash_retry=ok negative_controls=6/6", wave2_e2e_out

        run(app, "wave4-session-fault-build", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
            app / "session_fault.c", "-o", app / "session_fault")
        for sf in SESSION_FAULTS:
            (app / sf).symlink_to("session_fault")
        run(app, "wave4-session-c-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", native / "include", app / "wave4_session_c.c", archive, "-pthread", "-o", app / "wave4_session_c")
        wave4_out = run(
            app, "wave4-session-c-cases", app / "wave4_session_c",
            worker, wallet_worker, app / "absent", *(app / sf for sf in SESSION_FAULTS),
        ).strip()
        assert wave4_out.startswith(
            "WAVE4_SESSION_OK calls=300+163 spawns=1+1 faults=6/6 threads=4 fds_leaked=0 "
        ), wave4_out

        altered = dict(expected, **{"raw-256": (3,)})
        duplicate = c_output + c_output.splitlines()[0] + "\n"
        missing = "\n".join(c_output.splitlines()[1:])
        extra = c_output + "extra-fixture 3\n"
        for output, expectation in ((c_output, altered), (duplicate, expected), (missing, expected), (extra, expected)):
            try:
                check_output(output, expectation)
            except ValueError:
                continue
            raise AssertionError("accounting negative control was accepted")
        print(c_output, end="")
        print(json.dumps({
            "fixture_ids": list(expected), "wsl_node": bool(args.wsl_node),
            "mainnet_difficulty_ids": difficulty_ids,
            "fixture_source_sha256": hashlib.sha256(RECEIPTS.read_bytes()).hexdigest(),
            "parity_sha256": hashlib.sha256(c_output.encode()).hexdigest(),
        }))
        print(f"RESULT ok C/JS {len(expected)}/{len(expected)}, 4/4 accounting controls rejected")


if __name__ == "__main__":
    main()
