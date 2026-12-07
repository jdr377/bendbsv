#!/usr/bin/env python3
"""Audit the checked library and verifier import graphs (retained by verify.ps1)."""

import argparse
import re
from pathlib import Path
from tempfile import TemporaryDirectory


REPO = Path(__file__).resolve().parents[1]
ROOTS = ("library.bend", "cli/verify_core.bend")

LEGACY = {
    "pkgs/primitives/field.bend",
    "pkgs/primitives/limb_field.bend",
    "pkgs/primitives/varint.bend",
    "pkgs/crypto/secp256k1.bend",
    "pkgs/crypto/ecdsa.bend",
    "pkgs/crypto/brc42.bend",
    "pkgs/crypto/brc43.bend",
    "pkgs/merkle/bump.bend",
    "pkgs/merkle/stump.bend",
    "pkgs/merkle/tsc.bend",
    "pkgs/script/crypto_ops.bend",
    "pkgs/script/eval.bend",
    "pkgs/transactions/tx.bend",
    "pkgs/transactions/ef.bend",
    "pkgs/transactions/beef.bend",
    "pkgs/wallet/coin_select.bend",
    "pkgs/wallet/baskets.bend",
    "pkgs/wallet/brc100.bend",
}

# Retired toy/legacy modules (removed from disk; must never be reintroduced or
# imported from any public surface).
REMOVED_LEGACY = LEGACY | {
    "pkgs/transactions/tx_legacy_projection.bend",
    "pkgs/wallet/amounts_legacy.bend",
}

# Public v2 graph exclusions: all retired legacy/toy modules plus proof-only
# modules (amounts.bend and interface100.bend are clean checked v2 public
# modules and no longer reach any LEGACY module).
FORBIDDEN = REMOVED_LEGACY | {
    "pkgs/primitives/word_proofs.bend",
    "pkgs/primitives/u64_proofs.bend",
    "pkgs/primitives/cursor_proofs.bend",
    "pkgs/primitives/fe256_proofs.bend",
    "pkgs/crypto/scalar256_proofs.bend",
}

IMPORT_LINE = re.compile(r"^import[ \t]+([^#\r\n]*)", re.MULTILINE)
MODULE_IMPORT = re.compile(r"(\S+\.bend)[ \t]+as[ \t]+[A-Za-z_][A-Za-z0-9_]*")


def walk(repo, root):
    visited = set()
    failures = set()
    frontier = [root]
    while frontier:
        module = frontier.pop()
        if module in visited:
            continue
        visited.add(module)
        path = repo / module
        try:
            source = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as error:
            failures.add(f"UNREADABLE: {module}: {error}")
            continue
        for line in IMPORT_LINE.findall(source):
            statement_text = line.strip()
            if statement_text == "Base":
                continue
            statement = MODULE_IMPORT.fullmatch(statement_text)
            if statement is None:
                failures.add(f"UNRECOGNIZED IMPORT: {module} imports {statement_text}")
                continue
            spec = statement[1]
            try:
                target = (path.parent / spec).resolve().relative_to(repo).as_posix()
            except (ValueError, OSError, RuntimeError):
                failures.add(f"UNRESOLVED: {module} imports {spec}")
                continue
            if target in FORBIDDEN:
                failures.add(f"FORBIDDEN REACHED: {module} imports {target}")
            frontier.append(target)
    return visited, failures


def find_present_legacy(repo):
    return sorted(legacy for legacy in REMOVED_LEGACY if (repo / legacy).exists())


def audit(repo):
    failed = False
    present_legacy = find_present_legacy(repo)
    for legacy in present_legacy:
        print(f"REMOVED LEGACY MODULE PRESENT ON DISK: {legacy}")
    failed |= bool(present_legacy)
    for root in ROOTS:
        visited, failures = walk(repo, root)
        print(f"{root} transitive closure: {len(visited)} modules")
        for failure in sorted(failures):
            print(f"{root}: {failure}")
        failed |= bool(failures)
    if failed:
        print("checked import graphs: FAILED")
        return 1
    print(f"forbidden legacy/toy set absent ({len(REMOVED_LEGACY)} retired modules confirmed removed) and all imports resolve: OK")
    return 0


def self_test():
    with TemporaryDirectory() as temporary:
        repo = Path(temporary).resolve()

        def write(relative, source):
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")

        write("library.bend", "import ./shared.bend as Shared\n")
        write("cli/verify_core.bend", "import ../shared.bend as Shared\n")
        write("shared.bend", "import Base\nimport cycle.bend as Cycle # local import\n")
        write("cycle.bend", "import ./shared.bend as Shared\n")
        if any(walk(repo, root)[1] for root in ROOTS) or find_present_legacy(repo):
            print("self-test failed: clean graph rejected")
            return 1

        imports = []
        for index, legacy in enumerate(sorted(REMOVED_LEGACY)):
            write(legacy, "import Base\n")
            imports.append(f"import ./{legacy} as Legacy{index}\n")
        if find_present_legacy(repo) != sorted(REMOVED_LEGACY):
            print("self-test failed: on-disk retired legacy module check missed a module")
            return 1
        write("cycle.bend", "".join(imports))
        expected = {f"FORBIDDEN REACHED: cycle.bend imports {legacy}" for legacy in REMOVED_LEGACY}
        for root in ROOTS:
            if walk(repo, root)[1] != expected:
                print(f"self-test failed: {root} missed a forbidden transitive import")
                return 1

        write("cycle.bend", "import ./missing.bend as Missing\n")
        if any(not walk(repo, root)[1] for root in ROOTS):
            print("self-test failed: unresolved local import accepted")
            return 1

    print(f"import-graph self-test: clean graphs accepted, all {len(REMOVED_LEGACY)} retired legacy modules (on-disk and imported) and missing imports rejected from both roots")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run clean and failing graph controls")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    return audit(REPO)


if __name__ == "__main__":
    raise SystemExit(main())
