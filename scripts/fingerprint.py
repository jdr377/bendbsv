#!/usr/bin/env python3
"""
Fingerprint the exact sources (and their transitive import closures) that the
A4 build executes.

For each file passed as an argument (repo-relative), prints one JSON object:
  { "<entry>": { "files": { "<repo-rel-path>": "<sha256>", ... },
                 "set_sha256": "<sha256 of sorted file:hash lines>" } }

Imports are resolved as POSIX relative paths from the importing file's
directory (`import Base` and absolute-style imports are ignored; all pkgs/
imports in this tree are relative). Missing files are reported and abort the
fingerprint with exit 3.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IMPORT_RE = re.compile(r"^\s*import\s+(\S+)\s+as\s+\w+", re.MULTILINE)


def fingerprint(entry: str) -> dict:
    entry_path = (REPO / entry).resolve()
    try:
        entry_path.relative_to(REPO)
    except ValueError:
        raise SystemExit(f"error: {entry} is outside the repo")
    if not entry_path.is_file():
        raise SystemExit(f"error: {entry} does not exist")

    files: dict[str, str] = {}
    stack = [entry_path]
    while stack:
        path = stack.pop()
        key = path.relative_to(REPO).as_posix()
        if key in files:
            continue
        data = path.read_bytes()
        files[key] = hashlib.sha256(data).hexdigest()
        if path.suffix == ".bend":
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = data.decode("utf-8", errors="replace")
            for m in IMPORT_RE.finditer(text):
                target = m.group(1)
                if not target.startswith("."):
                    continue
                child = (path.parent / target).resolve()
                try:
                    child.relative_to(REPO)
                except ValueError:
                    continue
                if child.is_file():
                    stack.append(child)
    combined = "".join(f"{k}:{v}\n" for k, v in sorted(files.items()))
    return {"files": files, "set_sha256": hashlib.sha256(combined.encode("utf-8")).hexdigest()}


def main() -> int:
    out = {}
    for entry in sys.argv[1:]:
        out[entry] = fingerprint(entry)
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit as exc:
        if isinstance(exc.code, str):
            print(exc.code, file=sys.stderr)
            sys.exit(3)
        raise
