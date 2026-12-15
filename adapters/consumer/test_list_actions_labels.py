#!/usr/bin/env python3
"""W5-05 BRC-153 consumer-bridge test runner (JS + C parity).

Stages fresh consumer artifacts with adapters/consumer/build.py (which
regenerates wallet_core.mjs and the wallet worker C from wallet_bridge.bend
with the pinned Bend toolchain -- generated files are never hand-edited or
checked in), then runs:

  * list_actions_labels_js.mjs against the staged wallet.mjs (Windows node
    or the node on PATH), and
  * list_actions_labels_c.c compiled against the staged libbendbsv.a and
    run against the staged bendbsv-wallet-worker,

over identical op-50 packets. Shared canonical case lines must be identical
between the two stacks.

Usage (Windows, delegates Linux/WSL steps like scripts/build.ps1):
    python adapters/consumer/test_list_actions_labels.py [--skip-c]
Usage (Linux with node and clang 18 on PATH):
    python3 adapters/consumer/test_list_actions_labels.py [--skip-c]
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent
BOUNDED = ROOT / "scripts/run_bounded.py"


def to_wsl(p):
    p = str(p)
    if len(p) >= 2 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p


def run_bounded(label, argv):
    """Run one bounded command; argv paths must already be host-appropriate."""
    cwd = to_wsl(ROOT) if os.name == "nt" else str(ROOT)
    cmd = [sys.executable, str(BOUNDED), "--label", label, "--cwd", cwd, "--", *argv]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    try:
        report = json.loads(proc.stdout)
    except Exception:
        print(proc.stdout[-4000:])
        print(proc.stderr[-4000:], file=sys.stderr)
        raise SystemExit(f"bounded run {label} produced no report (exit {proc.returncode})")
    print(json.dumps({k: report.get(k) for k in ("label", "exit_code", "killed_for_rss", "killed_for_swap")}))
    if report.get("exit_code") != 0:
        print(report.get("stdout", {}).get("tail", ""), file=sys.stderr)
        print(report.get("stderr", {}).get("tail", ""), file=sys.stderr)
        raise SystemExit(f"bounded run {label} failed with exit {report.get('exit_code')}")
    return report["stdout"]["head"] + report["stdout"]["tail"]


def wsl_exec(argv):
    """Run a Linux command from Windows via wsl --exec (build.ps1 pattern)."""
    distro = os.environ.get("BSV_WSL_DISTRO")
    cmd = ["wsl"] + (["-d", distro] if distro else []) + ["--exec", *argv]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    print(proc.stdout[-4000:])
    if proc.returncode != 0:
        print(proc.stderr[-4000:], file=sys.stderr)
        raise SystemExit(f"wsl command {argv[:2]} failed with exit {proc.returncode}")
    return proc.stdout


def shared_lines(text):
    return {line.split()[1]: line for line in text.splitlines() if line.startswith("case ")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-c", action="store_true", help="run the JS driver only")
    parser.add_argument("--keep-stage", action="store_true", help="keep the temporary staging directory")
    args = parser.parse_args()
    on_windows = os.name == "nt"
    failures = []

    stage = Path(tempfile.mkdtemp(prefix="bendbsv-w5test-"))
    print(f"staging: {stage}")
    try:
        # --- JS: emit wallet_core.mjs and stage the wallet adapter triplet ---
        esm = stage / "js" / "esm"
        esm.mkdir(parents=True)
        core_out = esm / "wallet_core.mjs"
        # On Windows run_bounded delegates to WSL, where it prepends
        # ~/.bend/bin to PATH; a Windows-side `bend` shim must not be passed.
        bend = "bend" if on_windows else (shutil.which("bend") or "bend")
        run_bounded("w5-wallet-emit-js", [bend, "adapters/consumer/wallet_bridge.bend",
                                          "-o", to_wsl(core_out) if on_windows else str(core_out)])
        for name in ("wallet.mjs", "wallet_certificates.mjs"):
            shutil.copy2(SOURCE / name, esm / name)
        out = stage / "js.out"
        proc = subprocess.run(["node", str(SOURCE / "list_actions_labels_js.mjs"), str(esm / "wallet.mjs")],
                              capture_output=True, text=True)
        out.write_text(proc.stdout + proc.stderr, encoding="utf-8")
        print(proc.stdout)
        if proc.returncode != 0:
            print(proc.stderr[-4000:], file=sys.stderr)
            failures.append("js driver failed (see above)")

        if not args.skip_c:
            # --- C: full build.py staging (fresh C archive + wallet worker) ---
            c_root = stage / "cstage"
            if on_windows:
                # build.py ends with `git rev-parse HEAD`; in a linked
                # worktree the .git file holds a Windows path that Linux
                # git cannot resolve, so point GIT_DIR at the WSL form.
                git_bits = []
                git_file = ROOT / ".git"
                if git_file.is_file():
                    text = git_file.read_text(encoding="utf-8").strip()
                    if text.startswith("gitdir:"):
                        git_bits = ["env", f"GIT_DIR={to_wsl(text.split(':', 1)[1].strip())}"]
                wsl_exec([*git_bits, "python3", to_wsl(SOURCE / "build.py"), "--out", to_wsl(c_root)])
            else:
                run_bounded("w5-consumer-build", [sys.executable, str(SOURCE / "build.py"),
                                                  "--out", str(c_root)])
            native = c_root / "c"
            driver = c_root / "list_actions_labels_c"
            clang_args = ["clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                          "-I", str(native / "include"), str(SOURCE / "list_actions_labels_c.c"),
                          str(native / "lib" / "libbendbsv.a"), "-pthread", "-o", str(driver)]
            if on_windows:
                clang_args = ["clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                              "-I", to_wsl(native / "include"), to_wsl(SOURCE / "list_actions_labels_c.c"),
                              to_wsl(native / "lib" / "libbendbsv.a"), "-pthread", "-o", to_wsl(driver)]
                wsl_exec(clang_args)
                c_text = wsl_exec([to_wsl(driver), to_wsl(native / "libexec" / "bendbsv-wallet-worker")])
            else:
                proc = subprocess.run(clang_args, capture_output=True, text=True)
                if proc.returncode != 0:
                    print(proc.stderr[-4000:], file=sys.stderr)
                    failures.append("c driver compile failed")
                    c_text = ""
                else:
                    proc = subprocess.run([str(driver), str(native / "libexec" / "bendbsv-wallet-worker")],
                                          capture_output=True, text=True)
                    c_text = proc.stdout
                    print(c_text)
                    if proc.returncode != 0:
                        print(proc.stderr[-4000:], file=sys.stderr)
                        failures.append("c driver failed (see above)")
            (stage / "c.out").write_text(c_text, encoding="utf-8")
            js_text = out.read_text(encoding="utf-8")
            js_map, c_map = shared_lines(js_text), shared_lines(c_text)
            for case_id in sorted(set(js_map) & set(c_map)):
                if js_map[case_id] != c_map[case_id]:
                    failures.append(f"C/JS mismatch on {case_id}:\n  JS: {js_map[case_id]}\n  C:  {c_map[case_id]}")
            if not failures and "LIST_ACTIONS_LABELS_C_OK" not in c_text:
                failures.append("c driver did not print its OK marker")
    finally:
        if args.keep_stage:
            print(f"kept staging at {stage}")
        else:
            shutil.rmtree(stage, ignore_errors=True)

    if failures:
        print("FAILURES:")
        for failure in failures:
            print(" -", failure)
        return 1
    print("LIST_ACTIONS_LABELS_OK js=ok" + ("" if args.skip_c else " c=ok parity=ok"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
