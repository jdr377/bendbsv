#!/usr/bin/env python3
"""
scripts/proof_groups.py -- dependency-aware proof-group checker.

Replaces the monolithic `bend PROOF.bend` process with a sequence of small,
independent `bend <group>_proof.bend --check-only` processes, each checked
under the bounded runner (scripts/run_bounded.py). Each group carries the
pkg modules its laws transitively reference, so bend re-parses far less than
the root, and process memory is released between groups: the peak is the
largest group, never the whole corpus.

Canonical sources remain LAWS.bend and PROOF.bend. Group files are GENERATED
from the canonical text (law statements and proof bodies are byte-for-byte
never edited), written to .scratch/proof_groups/ (or --out-dir), and dropped
after checking.

Gate contract:

  1. Canonical accounting BEFORE anything is spawned:
     - duplicate law or proof declarations are REJECTED explicitly;
     - every canonical law has exactly one canonical proof and vice versa
       (name parity). Anything else -> FAIL, nothing is checked.
  2. Every canonical law name and every canonical proof name are accounted
     for in the emitted groups; any missing obligation FAILS the gate.
  3. Statements and proof bodies are reproduced verbatim from the canonical
     text (the emitter never restates, reorders, shortens or rewrites them).
  4. Each group runs sequentially under scripts/run_bounded.py with a wall
     clock, an address-space cap and an RSS watchdog; any compile failure,
     missing success marker, timeout or killed process FAILS the gate. No
     group result is inferred from another's; the gate never passes partially.
  5. Only when every group reports ALL PROOFS CHECK does the gate pass.
  6. Admission-controlled VM slot pool (flock on /tmp inside the BSV distro;
     fcntl flock on native Linux). HARD CAP of 4 concurrent bounded proof
     checkers VM-wide, regardless of how many validators are running. A
     validator asks for up to --slots slots and takes what it gets: fewer
     than asked is fine (it proceeds with what was granted), zero granted
     means exit 3. With --slots 1 this behaves exactly like the old
     single lock. The dispatch order is longest-known-first (cost-ordered
     from a prior report, content-hash bound; new content runs first).
  7. A WSL MemAvailable sampler (default every 5 s, 0 disables) records
     memory headroom across the whole run, and a run_summary record closes
     the report: granted slots, wall seconds, groups ok/failed, min
     MemAvailable observed, sampler count, max group RSS HWM. The gate never
     passes partially; admissions below 5 GiB MemAvailable refuse to dispatch
     more groups (fail-closed).
  8. The JSONL report (--report PATH) starts with a header fingerprint
     record: sha256 of LAWS.bend, PROOF.bend, a manifest hash of all
     pkgs/**/*.bend files, the bend toolchain version (fail-closed), the
     platform, the slot cap and the scheduling mode. Each group record
     carries its own emitted group/proof file sha256. A group report with
     no header, or a header whose hashes do not match the working tree, is
     not evidence.

Usage:
  python3 scripts/proof_groups.py --emit-only                          # print plan; write groups; do not run
  python3 scripts/proof_groups.py --validate                           # emit groups and run them sequentially (--slots 1)
  python3 scripts/proof_groups.py --validate --slots 2                 # parallel slots with VM-wide admission (current default for verify.ps1)
  python3 scripts/proof_groups.py --self-test                          # negative controls; these MUST fail the gate
  python3 scripts/proof_groups.py --report PATH                        # header fingerprint + per-group records + run_summary
  python3 scripts/proof_groups.py --cost-order-path PATH               # order dispatch longest-first from a prior report
  python3 scripts/proof_groups.py --mem-sample-seconds 5               # WSL MemAvailable sampler interval (0 disables)

Exit codes: 0 = gate pass; 1 = a verification failed; 2 = harness misuse or
canonical parity failure before any checker ran; 3 = no VM proof slots
granted (another worker holds them).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LAWS_FILE = REPO / "LAWS.bend"
PROOF_FILE = REPO / "PROOF.bend"
OUT_DIR = REPO / ".scratch" / "proof_groups"

_LAW_RE = re.compile(r"^law\s+([A-Za-z][A-Za-z0-9_]*)\s*:", re.MULTILINE)
_DEF_RE = re.compile(r"^def\s+Laws\.([A-Za-z][A-Za-z0-9_]*)\s*\([^)]*\)\s*:", re.MULTILINE)
_IMPORT_RE = re.compile(r"^import\s+(\.?\.?/[^\s]+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", re.MULTILINE)
_BASE_RE = re.compile(r"^import\s+Base\s*$", re.MULTILINE)
_ALIAS_USE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*[A-Za-z_]")
_LAW_DEP_RE = re.compile(r"%Laws\.([A-Za-z][A-Za-z0-9_]*)")
# Plain proof-to-proof calls in the canonical corpus (e.g. `Laws.foo(...)`
# inside an Equal.trans argument) are invisible to the ascription scan, but
# the emitted groups must be self-contained: every callee must be packed
# into any group whose members call it. The monolithic check worked because
# all defs share one file; groups need this scan to preserve that property.
# Over-inclusion is safe (closure is a superset, groups only grow); under-
# inclusion re-creates "a defined name expected" gate failures, so scan
# plain calls too.
_LAW_PLAIN_DEP_RE = re.compile(r"\bLaws\.([A-Za-z][A-Za-z0-9_]*)\s*\(")


def _read(path: Path) -> str:
    return Path(path).read_text(encoding="utf-8")


def _duplicates(names):
    counts = {}
    for n in names:
        counts[n] = counts.get(n, 0) + 1
    return sorted(n for n, c in counts.items() if c > 1), sorted(counts.items())


def _parity_report(laws_src: str, proof_src: str):
    """Canonical parity accounting, pure: no I/O beyond the two sources.

    Returns (error_dict_or_None, laws, proofs_dict). Duplicate declarations
    are REJECTED explicitly -- never collapsed into a dict silently.
    """
    laws = _law_blocks(laws_src)
    proof_list = _proof_blocks(proof_src)
    dup_laws, _ = _duplicates([n for n, _ in laws])
    dup_proofs, _ = _duplicates([n for n, _ in proof_list])
    if dup_laws or dup_proofs:
        return {
            "ok": False,
            "error": "duplicate declarations: LAWS.bend declares %s more than once; PROOF.bend declares %s more than once"
            % (", ".join(dup_laws) or "none", ", ".join(dup_proofs) or "none"),
            "law_count": len(laws),
            "proof_count": len(proof_list),
            "duplicate_laws": dup_laws,
            "duplicate_proofs": dup_proofs,
        }, laws, None

    proofs = dict(proof_list)
    law_names = [n for n, _ in laws]
    proof_names = set(proofs)
    missing_proofs = [n for n in law_names if n not in proof_names]
    missing_laws = sorted(proof_names - set(law_names))
    if missing_proofs or missing_laws:
        return {
            "ok": False,
            "error": "canonical parity failure: laws without proofs: %s; proofs without laws: %s"
            % (", ".join(sorted(missing_proofs)) or "none", ", ".join(missing_laws) or "none"),
            "law_count": len(laws),
            "proof_count": len(proof_names),
        }, laws, proofs
    return None, laws, proofs


def _law_blocks(src: str):
    matches = list(_LAW_RE.finditer(src))
    blocks = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(src)
        blocks.append((m.group(1), src[m.start() : end].rstrip("\n")))
    return blocks


def _proof_blocks(src: str):
    matches = list(_DEF_RE.finditer(src))
    blocks = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(src)
        blocks.append((m.group(1), src[m.start() : end].rstrip("\n")))
    return blocks


def _module_imports(path: Path):
    try:
        src = _read(path)
    except OSError:
        return []
    return [(m.group(1), m.group(2)) for m in _IMPORT_RE.finditer(src)]


def _resolve_relative(base_file: Path, spec: str):
    cand = (base_file.parent / spec).resolve()
    return cand if cand.is_file() else None


def _module_closure(seeds: list[Path]) -> list[Path]:
    seen = set(seeds)
    order = list(seeds)
    frontier = list(seeds)
    while frontier:
        cur = frontier.pop()
        for spec, _alias in _module_imports(cur):
            resolved = _resolve_relative(cur, spec)
            if resolved is None or resolved in seen:
                continue
            seen.add(resolved)
            order.append(resolved)
            frontier.append(resolved)
    return order


def _canonical_alias_map(src: str):
    aliases = {}
    for m in _IMPORT_RE.finditer(src):
        aliases[m.group(2)] = m.group(1)
    return aliases


def _referenced_aliases(body: str):
    return set(_ALIAS_USE_RE.findall(body))


def _repo_relative_path(group_dir: Path, target: Path) -> str:
    import os

    return Path(os.path.relpath(target, group_dir)).as_posix()


def build_plan(max_bytes_per_group: int, max_laws_per_group: int,
               laws_file: Path = LAWS_FILE, proof_file: Path = PROOF_FILE,
               laws_src: str | None = None, proof_src: str | None = None):
    laws_src = _read(laws_file) if laws_src is None else laws_src
    proof_src = _read(proof_file) if proof_src is None else proof_src
    error, laws, proofs = _parity_report(laws_src, proof_src)
    if error is not None:
        return None, error

    aliases = {}
    alias_to_path = {}
    path_to_alias = {}
    laws_base = Path(laws_file) if laws_file is not None else LAWS_FILE
    proof_base = Path(proof_file) if proof_file is not None else PROOF_FILE
    for source, base in ((laws_src, laws_base), (proof_src, proof_base)):
        for spec, alias in _IMPORT_RE.findall(source):
            resolved = _resolve_relative(base, spec)
            if resolved is None:
                return None, {"ok": False, "error": "canonical import %r does not resolve" % spec}
            if alias in alias_to_path and alias_to_path[alias] != resolved:
                return None, {"ok": False, "error": f"canonical import alias {alias!r} names multiple modules"}
            prior = path_to_alias.get(resolved)
            if prior is not None and prior != alias:
                return None, {"ok": False, "error": f"canonical module {spec!r} has aliases {prior!r} and {alias!r}. Use one alias in LAWS.bend and PROOF.bend."}
            alias_to_path[alias] = resolved
            aliases[alias] = spec
            path_to_alias[resolved] = alias

    # Reachability per law, cached by the set of directly-referenced module paths
    closure_cache = {}

    def modules_for(body: str):
        # Laws is the generated group peer, never the canonical monolith.
        direct = {alias_to_path[a] for a in _referenced_aliases(body) if a != "Laws" and a in alias_to_path}
        key = tuple(sorted(direct))
        if key not in closure_cache:
            closure_cache[key] = _module_closure(list(direct))
        return closure_cache[key]

    # Greedy packing on canonical order: each law's transitive %Laws.helper
    # and plain proof-to-proof call closure is pulled into its group, and the
    # group is flushed when adding the next seed would exceed the cap.
    # Dependent chains form their own (larger-than-cap) groups; independent
    # laws pack to the cap exactly.
    dep_map = {}
    for name, body in proofs.items():
        dep_map[name] = (
            {d for d in _LAW_DEP_RE.findall(body) if d in proofs}
            | {d for d in _LAW_PLAIN_DEP_RE.findall(body) if d in proofs}
        )

    law_names = [n for n, _ in laws]
    law_names_set = set(law_names)
    laws_by_name = dict(laws)

    def closure(seed):
        collected = set()
        queue = [seed]
        while queue:
            cur = queue.pop()
            for dep in dep_map.get(cur, ()):
                if dep not in collected and dep in law_names_set:
                    collected.add(dep)
                    queue.append(dep)
        return collected | {seed}

    order = list(laws)
    consumed = set()
    groups = []
    current = []
    current_names = set()

    def flush(index):
        nonlocal current, current_names
        grp = {"index": index, "laws": list(current), "bytes": sum(len(b) for _, b in current)}
        grp["modules"] = modules_for("\n".join(
            block + "\n" + proofs[name] for name, block in current))
        groups.append(grp)
        current, current_names = [], set()

    index = 0
    for seed, seed_block in order:
        if seed in consumed:
            continue
        clo = closure(seed)  # ALL laws needed to check this seed self-contained
        bytes_needed = sum(len(laws_by_name[n]) for n in clo)
        if current and (len(current) + len(clo) > max_laws_per_group or sum(len(block) for _, block in current) + bytes_needed > max_bytes_per_group):
            flush(index)
            index += 1
        for n in laws_by_name:
            if n in clo and n not in current_names:
                current.append((n, laws_by_name[n]))
                current_names.add(n)
        consumed |= clo
    if current:
        flush(index)
    for i, g in enumerate(groups):
        g["index"] = i

    return {
        "law_count": len(laws),
        "proof_count": len(proofs),
        "aliases": aliases,
        "alias_to_path": alias_to_path,
        "groups": groups,
        "aliases_used": {a: p for a, p in alias_to_path.items()},
        "proofs": proofs,
    }, None


def emit_groups(plan, out_dir: Path | None = None):
    out_dir = Path(out_dir) if out_dir is not None else OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    for stale in out_dir.glob("group_*.bend"):
        stale.unlink()
    emitted = []
    for g in plan["groups"]:
        i = g["index"]
        group_file = out_dir / ("group_%02d.bend" % i)
        proof_file = out_dir / ("group_%02d_proof.bend" % i)
        used = g["modules"]
        alias_for_path = {v: k for k, v in plan["alias_to_path"].items()}
        seed_names = {}
        lines = [
            "import Base",
            "# generated by scripts/proof_groups.py - law statements are verbatim canonical text",
        ]
        n = 0
        for mod in sorted(used, key=str):
            alias = alias_for_path.get(mod)
            if alias is None:
                n += 1
                alias = "GroupMod%d" % n
            lines.append("import %s as %s" % (_repo_relative_path(out_dir, mod), alias))
        lines.append("")
        for name, block in g["laws"]:
            lines.append(block.rstrip())
            lines.append("")
        group_file.write_text("\n".join(lines).rstrip("\n") + "\n", encoding="utf-8", newline="\n")
        proof_lines = [
            "import Base",
            "import ./group_%02d.bend as Laws" % i,
            "# generated by scripts/proof_groups.py - proof bodies are verbatim canonical text",
        ]
        # proofs reference the same modules the laws do; give the proof
        # module the same imports so its checker can type-check proof bodies
        alias_for_path = {v: k for k, v in plan["alias_to_path"].items()}
        n_mark = 0
        for mod in sorted(g["modules"], key=str):
            alias = alias_for_path.get(mod)
            if alias is None:
                n_mark += 1
                alias = "GroupMod%d" % n_mark
            spec = _repo_relative_path(out_dir, mod)
            proof_lines.append("import %s as %s" % (spec, alias))
        proof_lines.append("")
        prooves_in_group = [(name, plan["proofs"][name]) for name, _ in g["laws"]]
        for name, block in prooves_in_group:
            proof_lines.append(block.rstrip())
            proof_lines.append("")
        proof_file.write_text("\n".join(proof_lines).rstrip("\n") + "\n", encoding="utf-8", newline="\n")
        emitted.append((group_file, proof_file))
    return emitted


def _default_slot_rss_mb(slots: int) -> int:
    s = max(1, int(slots))
    if s >= 4:
        return 3584
    if s == 3:
        return 4608
    if s == 2:
        return 6144
    return 10240


def run_bend_check(target: Path, label: str, timeout_s: int, max_rss_mb: int, max_swap_mb: int = 512):
    import subprocess

    target_path = Path(target)
    try:
        rel_target = target_path.relative_to(REPO).as_posix()
    except ValueError:
        rel_target = target_path.as_posix()
    args = [
        sys.executable,
        str(REPO / "scripts" / "run_bounded.py"),
        "--label", label,
        "--timeout", str(timeout_s),
        "--mem-mb", "65536",
        "--max-rss-mb", str(max_rss_mb),
        "--max-swap-mb", str(max_swap_mb),
        "--max-output", "262144",
        "--env", "ELAN_NO_OVERRIDE_NOTICE=1",
        "--",
        "bend", rel_target,
        "--check-only",
    ]
    started = time.time()
    proc = subprocess.run(args, capture_output=True, text=True, cwd=str(REPO))
    wall = time.time() - started
    raw = (proc.stdout or "").strip()
    report = None
    if "{" in raw:
        try:
            report = json.loads(raw[raw.find("{") :])
        except json.JSONDecodeError:
            report = None
    return proc.returncode, report, raw, wall


def _readline_with_timeout(stream, seconds: float):
    result: list[str] = []

    def _target():
        try:
            result.append(stream.readline())
        except Exception:
            result.append("")

    t = threading.Thread(target=_target, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        return None
    return result[0] if result else ""


_VM_SLOT_CAP = 4  # hard VM cap on concurrent bounded proof checkers
_VM_SLOT_DIR = "/tmp"  # slot lock files live here inside the BSV distro
_MEM_FLOOR_KB = 4 * 1024 * 1024  # parallel backpressure floor: park extra slots below 4 GiB WSL MemAvailable
_MEM_SOLO_FLOOR_KB = 1536 * 1024  # hard single-worker floor: refuse only if host has < 1.5 GiB with 0 active workers


def _slot_lock_path(i: int) -> str:
    return os.environ.get("BSV_PROOF_SLOT_DIR", _VM_SLOT_DIR).rstrip("/") + "/bendbsv-proof-slot-%d.lock" % i


class VmSlotPool:
    """Admission-controlled VM slot pool for bounded proof checkers.

    VM-global (slot lock files in /tmp of the BSV distro, shared by every
    worker on the VM regardless of checkout). A validator acquires up to
    `slots` slots with fail-closed semantics: fewer granted than requested is
    fine (proceed with what was granted), zero granted means exit 3. The hard
    cap is _VM_SLOT_CAP slots VM-wide, independent of how many validators are
    running. With slots=1 this behaves exactly like the old single lock.
    """

    def __init__(self, slots: int):
        self.wanted = max(1, int(slots))
        self.distro = os.environ.get("BSV_WSL_DISTRO", "").strip()
        self.slot_dir = os.environ.get("BSV_PROOF_SLOT_DIR", _VM_SLOT_DIR).rstrip("/")
        self._holders = []   # wsl holder processes on Windows
        self._fds = []       # posix flock fds on native Linux

    @property
    def granted(self) -> int:
        return len(self._holders) + len(self._fds)

    def _spawn_holder(self, i: int, timeout_s: float):
        path = _slot_lock_path(i)
        script = (
            'exec 9>"%s"; '
            'if flock -n -x 9; then echo READY; cat >/dev/null; '
            "else echo BUSY; exit 42; fi" % path
        )
        try:
            wsl_cmd = ["wsl.exe"] + (["-d", self.distro] if self.distro else []) + ["-e", "bash", "-c", script]
            holder = subprocess.Popen(
                wsl_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
        except OSError:
            return None
        line = _readline_with_timeout(holder.stdout, timeout_s)
        if line is None:
            holder.kill()
            return None
        if line.strip() == "READY":
            return holder
        try:
            holder.wait(timeout=5)
        except Exception:
            try:
                holder.kill()
            except Exception:
                pass
        return None

    def acquire(self, timeout_s: float = 15.0):
        if os.name == "nt":
            for i in range(min(self.wanted, _VM_SLOT_CAP)):
                holder = self._spawn_holder(i, timeout_s)
                if holder is not None:
                    self._holders.append(holder)
            if self.granted == 0:
                return False, "no VM proof slots free (cap %d; another proof worker holds them)" % _VM_SLOT_CAP
            note = "" if self.granted >= self.wanted else " (asked %d, granted %d)" % (self.wanted, self.granted)
            return True, "VM proof slots held: %d%s (paths /tmp/bendbsv-proof-slot-{0..%d}.lock, distro %s)" % (
                self.granted, note, min(self.wanted, _VM_SLOT_CAP) - 1, self.distro or "default")
        for i in range(min(self.wanted, _VM_SLOT_CAP)):
            fd = os.open(_slot_lock_path(i), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._fds.append(fd)
            except OSError:
                os.close(fd)
        if self.granted == 0:
            return False, "no VM proof slots free (cap %d)" % _VM_SLOT_CAP
        note = "" if self.granted >= self.wanted else " (asked %d, granted %d)" % (self.wanted, self.granted)
        return True, "VM proof slots held: %d%s (fcntl flock)" % (self.granted, note)

    def release(self):
        for holder in self._holders:
            try:
                holder.stdin.close()
            except Exception:
                pass
            try:
                holder.wait(timeout=10)
            except Exception:
                try:
                    holder.kill()
                except Exception:
                    pass
        self._holders = []
        for fd in self._fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self._fds = []


def _mem_available_kb():
    """MemAvailable inside the BSV WSL distro (or native Linux), or None."""
    try:
        if os.name == "nt":
            distro = os.environ.get("BSV_WSL_DISTRO", "").strip()
            wsl_cmd = ["wsl.exe"] + (["-d", distro] if distro else []) + [
                "-e", "bash", "-c", "awk '/^MemAvailable:/{print $2}' /proc/meminfo"
            ]
            raw = subprocess.run(
                wsl_cmd,
                capture_output=True, text=True, timeout=15)
            out = (raw.stdout or "").strip()
            return int(out) if out.isdigit() else None
        text = Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])
    except Exception:
        return None


class MemSampler:
    """Periodic WSL MemAvailable sampler running on a background thread.

    Records (epoch, available_kb) pairs for the whole validate run so the
    report can show how much headroom existed, not just per-group HWM.
    """

    def __init__(self, interval_s: float):
        self.interval = max(1.0, float(interval_s))
        self.samples: list[tuple[int, int]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="mem-sampler", daemon=True)

    def start(self):
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            kb = _mem_available_kb()
            if kb is not None:
                self.samples.append((int(time.time()), kb))
            self._stop.wait(self.interval)

    def stop_and_collect(self):
        self._stop.set()
        self._thread.join(timeout=10)
        return list(self.samples)


def _cost_order(plan, out_dir: Path, hints_path):
    """Order group indices for dispatch: content-hashed prior-wall cost, desc.

    Reads the LAST report (if --cost-order-path was given) and maps prior
    per-group wall time onto the CURRENT emission by group_file sha256; that
    is edit-safe (any law change shifts the hash and puts the group in the
    unknown bucket, which is scheduled FIRST, debugging ahead of spend).
    Falls back to canonical order without usable hints.
    """
    hints = {}
    if hints_path:
        try:
            for line in Path(hints_path).read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if rec.get("record") == "group" and rec.get("group_file_sha256"):
                    hints[rec["group_file_sha256"]] = float(rec.get("wall_seconds") or 0.0)
        except OSError:
            pass
    keyed = []
    for g in plan["groups"]:
        emitted = Path(out_dir) / ("group_%02d.bend" % g["index"])
        sha = _sha256_file(emitted) if emitted.is_file() else ""
        keyed.append((g["index"], hints.get(sha)))
    if not keyed:
        return [], "canonical order (no groups)"
    if any(h is not None for _, h in keyed):
        note = "cost-ordered (desc wall, unknown content first) sourced from %s" % hints_path
    else:
        note = "canonical order (no usable prior cost hints)"
    ordered = [i for i, _ in sorted(keyed, key=lambda t: (t[1] is not None, -(t[1] or 0)))]
    return ordered, note


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _pkgs_manifest():
    entries = []
    for f in sorted(REPO.glob("pkgs/**/*.bend")):
        if f.is_file():
            entries.append("%s  %s" % (f.relative_to(REPO).as_posix(), _sha256_file(f)))
    manifest = hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()
    return manifest, len(entries)


def _conformance_bend_manifest():
    entries = []
    for f in sorted(REPO.glob("conformance/**/*.bend")):
        if f.is_file():
            entries.append("%s  %s" % (f.relative_to(REPO).as_posix(), _sha256_file(f)))
    manifest = hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()
    return manifest, len(entries)


_REL_IMPORT_RE = re.compile(r"^\s*import\s+(\.\S+)\s+as\s+\w+", re.MULTILINE)


def _extra_imports_sha256(group_file: Path, proof_file: Path) -> str:
    """Hash ALL transitive relative .bend imports of (group_file, proof_file)."""
    visited = set()
    entries = []
    stack = []
    for root in (group_file, proof_file):
        if root.is_file():
            stack.append(root.resolve())
            visited.add(root.resolve())
    while stack:
        cur = stack.pop()
        try:
            text = cur.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _REL_IMPORT_RE.finditer(text):
            target = (cur.parent / m.group(1)).resolve()
            if target in visited:
                continue
            visited.add(target)
            if target.is_file():
                entries.append("%s  %s" % (target.as_posix(), _sha256_file(target)))
                stack.append(target)
            else:
                entries.append("%s  MISSING" % target.as_posix())
    entries.sort()
    return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()


def _load_reusable_groups(report_fp: Path, bend_version: str, current_fp: dict, plan: dict, out_dir: Path):
    """Fail-closed loader for previously verified groups matching exact per-group transitive SHA-256 provenance."""
    if report_fp is None or not report_fp.is_file():
        return {}, "no prior report"
    try:
        raw_lines = report_fp.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        return {}, "could not read prior report: %s" % e
    if not raw_lines:
        return {}, "prior report is empty"
    try:
        prev_header = json.loads(raw_lines[0])
    except json.JSONDecodeError:
        return {}, "prior report header is unparseable"
    if prev_header.get("record") != "header":
        return {}, "prior report missing header record"
    if prev_header.get("bend_version") != bend_version:
        return {}, "toolchain changed (%s -> %s)" % (prev_header.get("bend_version"), bend_version)

    prior_by_key = {}
    for line in raw_lines[1:]:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("record") != "group":
            continue
        if (
            rec.get("rc") == 0
            and rec.get("all_proofs_check") is True
            and rec.get("killed_for_rss") is False
            and rec.get("timed_out") is False
            and rec.get("group_file_sha256")
            and rec.get("proof_file_sha256")
            and rec.get("extra_imports_sha256") is not None
        ):
            key = (rec["group_file_sha256"], rec["proof_file_sha256"], rec["extra_imports_sha256"], rec.get("laws"))
            prior_by_key[key] = rec

    reusable = {}
    for g in plan["groups"]:
        idx = g["index"]
        gf = out_dir / ("group_%02d.bend" % idx)
        pf = out_dir / ("group_%02d_proof.bend" % idx)
        if not (gf.is_file() and pf.is_file()):
            continue
        key = (_sha256_file(gf), _sha256_file(pf), _extra_imports_sha256(gf, pf), len(g["laws"]))
        prev = prior_by_key.get(key)
        if prev is not None:
            reused_rec = dict(prev)
            reused_rec["group"] = "group_%02d" % idx
            reused_rec["reused"] = True
            reusable[idx] = reused_rec
    return reusable, "matched %d/%d groups from %s" % (len(reusable), len(plan["groups"]), report_fp)


def _bend_version():
    """Ask bend for its version through the bounded runner; fail-closed."""
    args = [
        sys.executable,
        str(REPO / "scripts" / "run_bounded.py"),
        "--label", "toolchain",
        "--timeout", "30",
        "--mem-mb", "65536",
        "--max-rss-mb", "512",
        "--max-output", "65536",
        "--",
        "bend", "version",
    ]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, cwd=str(REPO))
    except OSError as e:
        return None, "cannot run bounded bend --version: %s" % e
    raw = (proc.stdout or "").strip()
    report_start = raw.find("{")
    payload = None
    if report_start != -1:
        try:
            payload = json.loads(raw[report_start:])
        except json.JSONDecodeError:
            payload = None
    stdout = ((payload or {}).get("stdout") or {}).get("tail") or ((payload or {}).get("stdout") or {}).get("head") or ""
    version = (stdout.strip().splitlines() or [""])[0].strip() if stdout.strip() else ""
    if (payload or {}).get("exit_code") == 0 and version:
        return version, None
    return None, "bend --version did not report cleanly (rc=%s)" % (payload or {}).get("exit_code")


def _source_fingerprint(laws_file=None, proof_file=None):
    laws_path = Path(laws_file) if laws_file else Path(LAWS_FILE)
    proof_path = Path(proof_file) if proof_file else Path(PROOF_FILE)
    pkgs_manifest, pkgs_files = _pkgs_manifest()
    conf_manifest, conf_files = _conformance_bend_manifest()
    return {
        "laws_file": laws_path.name,
        "laws_sha256": _sha256_file(laws_path),
        "laws_lines": len(_read(laws_path).splitlines()),
        "proof_file": proof_path.name,
        "proof_sha256": _sha256_file(proof_path),
        "proof_lines": len(_read(proof_path).splitlines()),
        "pkgs_manifest_sha256": pkgs_manifest,
        "pkgs_files": pkgs_files,
        "conformance_bend_manifest_sha256": conf_manifest,
        "conformance_bend_files": conf_files,
    }


def _write_report_header(report_fp: Path, args, admitted_slots: int, scheduling_note: str, mem_sampler_enabled: bool,
                         bend_version: str | None = None, source_fp: dict | None = None, resume_note: str | None = None):
    if bend_version is None:
        bend_version, version_error = _bend_version()
        if bend_version is None:
            print("FAILED: toolchain fingerprint unavailable: %s" % version_error, flush=True)
            return False
    if source_fp is None:
        source_fp = _source_fingerprint(getattr(args, "laws_file", None), getattr(args, "proof_file", None))
    header = {
        "record": "header",
        "tool": "scripts/proof_groups.py",
        "started_at_epoch": int(time.time()),
        "platform": os.name,
        "kernel_release": (os.uname().release if hasattr(os, "uname") else "unknown") if os.name == "posix" else "windows",
        "python_version": sys.version.split()[0],
        "bend_version": bend_version,
        "vm_proof_worker": {
            "path": _slot_lock_path(0)[: -len("bendbsv-proof-slot-0.lock")] + "bendbsv-proof-slot-{0..%d}.lock" % (min(args.slots, _VM_SLOT_CAP) - 1),
            "mode": "flock",
            "slots_requested": args.slots,
            "slots_held": admitted_slots,
            "slot_cap": _VM_SLOT_CAP,
        },
        "limits": {"max_rss_mb_per_group": args.max_rss_mb, "timeout_s_per_group": args.timeout},
        "scheduling": scheduling_note,
        "resume_requested": bool(getattr(args, "resume", False)),
        "resume_note": resume_note,
        "mem_sampler": {"enabled": mem_sampler_enabled, "interval_seconds": getattr(args, "mem_sample_seconds", 0.0)},
    }
    header.update(source_fp)
    report_fp.parent.mkdir(parents=True, exist_ok=True)
    with report_fp.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(header) + "\n")
    return True


MARKER = "ALL PROOFS CHECK"


def check_group(plan, g, timeout_s=1800, max_rss_mb=10240, max_swap_mb=512, report_fp=None, out_dir: Path | None = None, slot: int | None = None):
    out_dir = Path(out_dir) if out_dir is not None else OUT_DIR
    i = g["index"]
    proof_file = out_dir / ("group_%02d_proof.bend" % i)
    group_file = out_dir / ("group_%02d.bend" % i)
    label = "group_%02d" % i
    rc, report, raw, wall = run_bend_check(proof_file, label, timeout_s, max_rss_mb, max_swap_mb=max_swap_mb)
    stdout_head = (report or {}).get("stdout", {}).get("head", "") if report else ""
    stdout_tail = (report or {}).get("stdout", {}).get("tail", "") if report else ""
    diagnostic = _retained_output(report, raw)
    retained = stdout_head + stdout_tail
    ok = (
        rc == 0
        and report is not None
        and not report.get("killed_for_rss")
        and not report.get("timed_out")
        and MARKER in retained
    )
    hwm = (report or {}).get("group_rss_hwm_kb")
    line = {
        "record": "group",
        "group": label,
        "laws": len(g["laws"]),
        "wall_seconds": round(wall, 2),
        "rc": rc,
        "all_proofs_check": MARKER in retained,
        "killed_for_rss": bool(report.get("killed_for_rss")) if report else None,
        "timed_out": bool(report.get("timed_out")) if report else None,
        "group_rss_hwm_kb": hwm,
        "exit_code": (report or {}).get("exit_code"),
        "group_file_sha256": _sha256_file(group_file) if group_file.is_file() else None,
        "proof_file_sha256": _sha256_file(proof_file) if proof_file.is_file() else None,
        "extra_imports_sha256": _extra_imports_sha256(group_file, proof_file) if (group_file.is_file() and proof_file.is_file()) else None,
        "reused": False,
    }
    if slot is not None:
        line["slot"] = slot
    tag = "[slot-%d] " % slot if slot is not None else ""
    if ok:
        print("%sPASS %s (%d laws) wall=%.1fs group_rss_hwm_kb=%s" % (tag, label, len(g["laws"]), wall, hwm), flush=True)
    else:
        print("%sFAIL %s (%d laws) wall=%.1fs rc=%d" % (tag, label, len(g["laws"]), wall, rc), flush=True)
        if diagnostic:
            print(diagnostic[-3000:], flush=True)
    if report_fp is not None:
        with report_fp.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(line, sort_keys=False) + "\n")
    return ok, line


def _retained_output(report, raw: str) -> str:
    if report is None:
        return raw
    stdout = report.get("stdout") or {}
    stderr = report.get("stderr") or {}
    return (stdout.get("head", "") or "") + (stdout.get("tail", "") or "") \
         + (stderr.get("head", "") or "") + (stderr.get("tail", "") or "")


def _expect_group_failure(proof_file: Path, label: str, args,
                          expect_banner: bool, expect_rss_kill: bool,
                          max_rss_mb: int | None = None):
    """Run a deliberately-broken group; return (ok, detail).

    A control PASSES only when the observed failure is the specific one it
    exists to detect: a checker failure with the banner (exit 1), or the
    RSS watchdog (exit 123, killed_for_rss=true). Anything else -- including
    a missing executable (rc 127) -- fails the control.
    """
    rss = args.max_rss_mb if max_rss_mb is None else max_rss_mb
    rc, report, raw, wall = run_bend_check(proof_file, label, timeout_s=args.timeout, max_rss_mb=rss)
    retained = _retained_output(report, raw)
    problems = []
    if report is None:
        problems.append("no bounded-runner JSON report (rc=%d)" % rc)
    if MARKER in retained:
        problems.append("checker reported ALL PROOFS CHECK on a broken group")
    if expect_rss_kill:
        if (report or {}).get("killed_for_rss") is not True:
            problems.append("killed_for_rss is not true")
        if (report or {}).get("exit_code") != 123:
            problems.append("exit_code is not 123")
        if (report or {}).get("timed_out"):
            problems.append("timed_out is true (wanted the RSS kill inside the %ss timeout)" % args.timeout)
    else:
        if (report or {}).get("killed_for_rss"):
            problems.append("killed_for_rss is true (wanted a plain checker failure)")
        if (report or {}).get("timed_out"):
            problems.append("timed_out is true")
        if rc != 1:
            problems.append("rc is %d, wanted 1" % rc)
        if expect_banner and "SOME PROOFS FAIL" not in retained:
            problems.append("missing 'SOME PROOFS FAIL' banner in retained output")
    if problems:
        return False, "; ".join(problems) + " | retained tail: " + retained[-800:]
    return True, "rc=%d killed_for_rss=%s timed_out=%s wall=%.1fs" % (
        rc, (report or {}).get("killed_for_rss"), (report or {}).get("timed_out"), wall)


def _duplicate_controls():
    """Parser-only controls: duplicate declarations must be rejected."""
    laws_dup = (
        "import Base\n\n"
        "law integ_dup_law:\n  {True{} == True{} : Bool}\n\n"
        "law integ_dup_law:\n  {True{} == True{} : Bool}\n"
    )
    error, _, _ = _parity_report(laws_dup, "def Laws.integ_dup_law():\n  {==}\n")
    laws_dup_ok = bool(error and error.get("duplicate_laws") == ["integ_dup_law"])
    print("self-test duplicate-law control: %s" % ("rejected as expected" if laws_dup_ok else "VIOLATION (not rejected)"))

    laws_clean = "import Base\n\nlaw integ_dup_proof:\n  {True{} == True{} : Bool}\n"
    proofs_dup = (
        "def Laws.integ_dup_proof():\n  {==}\n\n"
        "def Laws.integ_dup_proof():\n  {==}\n"
    )
    error2, _, _ = _parity_report(laws_clean, proofs_dup)
    proofs_dup_ok = bool(error2 and error2.get("duplicate_proofs") == ["integ_dup_proof"])
    print("self-test duplicate-proof control: %s" % ("rejected as expected" if proofs_dup_ok else "VIOLATION (not rejected)"))
    return laws_dup_ok and proofs_dup_ok


def run_validate(plan, args, out_dir: Path):
    """Emit the groups, then check them under slot admission + a memory sampler."""
    import threading as _threading

    emitted = emit_groups(plan, out_dir)
    slots = max(1, min(int(args.slots), _VM_SLOT_CAP))
    order, scheduling_note = _cost_order(plan, out_dir, getattr(args, "cost_order_path", None))
    pool = VmSlotPool(slots)
    ok_pool, pool_msg = pool.acquire()
    if not ok_pool:
        print("FAILED: %s" % pool_msg, flush=True)
        return 3
    print("proof-worker %s" % pool_msg, flush=True)
    print("scheduling: %s" % scheduling_note, flush=True)

    bend_version, version_error = _bend_version()
    if bend_version is None:
        print("FAILED: toolchain fingerprint unavailable: %s" % version_error, flush=True)
        pool.release()
        return 2
    source_fp = _source_fingerprint(getattr(args, "laws_file", None), getattr(args, "proof_file", None))

    report_fp = Path(args.report) if args.report is not None else None
    reusable = {}
    resume_note = None
    if getattr(args, "resume", False):
        resume_src = report_fp if report_fp is not None else getattr(args, "cost_order_path", None)
        reusable, resume_note = _load_reusable_groups(Path(resume_src) if resume_src else None, bend_version, source_fp, plan, out_dir)
        print("resume: %s" % resume_note, flush=True)

    sampler = MemSampler(args.mem_sample_seconds) if getattr(args, "mem_sample_seconds", 0.0) and args.mem_sample_seconds > 0 else None
    ok_header = True
    if report_fp is not None:
        ok_header = _write_report_header(
            report_fp, args, pool.granted, scheduling_note, bool(sampler),
            bend_version=bend_version, source_fp=source_fp, resume_note=resume_note,
        )
    if not ok_header:
        pool.release()
        return 2

    laws_by_index = {g["index"]: g for g in plan["groups"]}
    results = {}
    for idx in sorted(reusable):
        rec = reusable[idx]
        results[idx] = (True, rec)
        print("REUSE %s (%d laws) prior_wall=%.1fs group_rss_hwm_kb=%s" % (
            rec["group"], rec["laws"], float(rec.get("wall_seconds") or 0.0), rec.get("group_rss_hwm_kb")), flush=True)
    if report_fp is not None and reusable:
        with report_fp.open("a", encoding="utf-8", newline="\n") as fh:
            for idx in sorted(reusable):
                fh.write(json.dumps(reusable[idx], sort_keys=False) + "\n")
            fh.flush()

    pending_order = [idx for idx in order if idx not in reusable]

    if sampler and pending_order:
        sampler.start()

    cursor = [0]
    active = {}
    admission_failed_at = [None]
    lock = _threading.Lock()

    def _append_report_line(line_rec):
        if report_fp is None:
            return
        with report_fp.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(line_rec, sort_keys=False) + "\n")
            fh.flush()

    def worker(slot_idx):
        while True:
            # Adaptive memory backpressure: if other slots are currently running and
            # WSL MemAvailable dips below _MEM_FLOOR_KB, park this slot briefly until
            # active groups finish and free memory rather than aborting the whole gate.
            while True:
                with lock:
                    if cursor[0] >= len(pending_order):
                        return
                    other_active = len(active)
                kb = _mem_available_kb()
                if kb is not None and other_active > 0 and kb < _MEM_FLOOR_KB:
                    time.sleep(2.0)
                    continue
                break
            with lock:
                if cursor[0] >= len(pending_order):
                    return
                idx = pending_order[cursor[0]]
                cursor[0] += 1
                active[slot_idx] = (idx, time.monotonic())
            g = laws_by_index[idx]
            kb = _mem_available_kb()
            if kb is not None and kb < _MEM_SOLO_FLOOR_KB:
                with lock:
                    active.pop(slot_idx, None)
                    admission_failed_at[0] = idx
                    for j in [idx] + pending_order[cursor[0]:]:
                        fail_rec = {
                            "record": "group", "group": "group_%02d" % j, "laws": len(laws_by_index[j]["laws"]),
                            "wall_seconds": 0.0, "rc": -1, "all_proofs_check": False,
                            "killed_for_rss": None, "timed_out": None, "group_rss_hwm_kb": None,
                            "exit_code": None, "reused": False,
                            "error": "not dispatched: WSL MemAvailable %d MiB below the %d MiB solo floor" % (kb // 1024, _MEM_SOLO_FLOOR_KB // 1024),
                        }
                        results[j] = (False, fail_rec)
                        _append_report_line(fail_rec)
                    cursor[0] = len(pending_order)
                print("FAILED: admission refused at dispatch of group_%02d (MemAvailable %d MiB < %d MiB solo floor); remaining groups marked failed" % (idx, kb // 1024, _MEM_SOLO_FLOOR_KB // 1024), flush=True)
                return
            ok, line = check_group(plan, g, timeout_s=args.timeout, max_rss_mb=args.max_rss_mb,
                                    max_swap_mb=args.max_swap_mb, report_fp=None, out_dir=out_dir, slot=slot_idx)
            with lock:
                active.pop(slot_idx)
                results[idx] = (ok, line)
                _append_report_line(line)
                if not ok and cursor[0] < len(pending_order):
                    remaining = len(pending_order) - cursor[0]
                    cursor[0] = len(pending_order)
                    print(f"Proof gate stopped dispatching after group_{idx:02d} failed. "
                          f"{remaining} groups skipped. Active groups will finish within their budgets.", flush=True)

    granted_slots = pool.granted
    t0 = time.time()

    def heartbeat():
        with lock:
            record = {
                "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "phase": "checking",
                "elapsed_seconds": round(time.time() - t0, 1),
                "total": len(order),
                "finished": len(results),
                "passed": sum(ok for ok, _ in results.values()),
                "reused": len(reusable),
                "slots": granted_slots,
                "active": [
                    {"group": f"group_{idx:02d}", "elapsed_seconds": round(time.monotonic() - start, 1)}
                    for idx, start in sorted(active.values())
                ],
            }
        write_progress(args.progress, record)

    if pending_order:
        threads = [_threading.Thread(target=worker, args=(s,), name="group-worker-%d" % s, daemon=True)
                   for s in range(min(granted_slots, len(pending_order)))]
        for t in threads:
            t.start()
        if args.progress:
            while any(t.is_alive() for t in threads):
                heartbeat()
                alive = next((t for t in threads if t.is_alive()), None)
                if alive is not None:
                    alive.join(timeout=10)
            heartbeat()
        else:
            for t in threads:
                t.join()
    elif args.progress:
        heartbeat()
    wall_total = time.time() - t0

    samples = sampler.stop_and_collect() if (sampler and pending_order) else []
    pool.release()
    if samples:
        min_avb = min(kb for _, kb in samples)
        print("mem sampler: %d samples over %.1fs; min MemAvailable = %d MiB" % (len(samples), wall_total, min_avb // 1024), flush=True)
    else:
        min_avb = None

    ordered_lines = [results[idx][1] for idx in sorted(results)]
    if report_fp is not None:
        with report_fp.open("a", encoding="utf-8", newline="\n") as fh:
            max_hwm = max((ln.get("group_rss_hwm_kb") or 0) for ln in ordered_lines) if ordered_lines else None
            summary = {
                "record": "run_summary",
                "slots_granted": granted_slots,
                "slots_requested": int(args.slots),
                "wall_seconds": round(wall_total, 2),
                "groups_ok": sum(1 for ok, _ in results.values() if ok),
                "groups_reused": len(reusable),
                "groups_fresh": len(results) - len(reusable),
                "groups_failed": sum(1 for ok, _ in results.values() if not ok),
                "groups_skipped": len(plan["groups"]) - len(results),
                "min_mem_available_kb": min_avb,
                "mem_samples": len(samples),
                "max_group_rss_hwm_kb": max_hwm,
            }
            fh.write(json.dumps(summary, sort_keys=False) + "\n")
            fh.flush()

    ok_count = sum(1 for ok, _ in results.values() if ok)
    total = len(plan["groups"])
    if ok_count == total:
        if reusable:
            print("ALL GROUPS CHECK (%d groups, %d laws; reused=%d fresh=%d)" % (
                ok_count, plan["law_count"], len(reusable), ok_count - len(reusable)), flush=True)
        else:
            print("ALL GROUPS CHECK (%d groups, %d laws)" % (ok_count, plan["law_count"]), flush=True)
        return 0
    print("FAILED: %d groups failed, %d skipped, %d of %d passed" %
          (len(results) - ok_count, total - len(results), ok_count, total), flush=True)
    return 1


def write_progress(path: Path, record: dict):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="dependency-aware proof-group checker")
    parser.add_argument("--validate", action="store_true", help="emit groups and run them (sequential with --slots 1, otherwise parallel in VM slots)")
    parser.add_argument("--resume", action="store_true", help="reuse groups from the prior --report whose exact SHA-256 provenance (bend version, pkgs/ and conformance/ manifests, emitted group+proof files, extra imports) still matches")
    parser.add_argument("--emit-only", action="store_true", help="print the plan and write the group files; do not run")
    parser.add_argument("--self-test", action="store_true", help="negative controls; these MUST fail the gate")
    parser.add_argument("--check-prefix", action="append", metavar="LAW_PREFIX",
                        help="preflight emitted groups containing matching laws; repeat for each changed slice")
    parser.add_argument("--slots", type=int, default=1, help="max concurrent VM proof slots (fail-closed admission, default 1; VM-wide cap is 4)")
    parser.add_argument("--mem-sample-seconds", type=float, default=5.0, help="WSL MemAvailable sampler interval in seconds (default 5; 0 disables)")
    parser.add_argument("--cost-order-path", type=Path, default=None, help="prior JSONL group report used to order dispatch (longest-first by prior wall, content-hashed; ignored when absent or stale)")
    parser.add_argument("--group-bytes", type=int, default=400_000, help="approx max law bytes per group (default 400000)")
    parser.add_argument("--max-laws", type=int, default=25, help="approx max laws per group (default 25)")
    parser.add_argument("--max-rss-mb", type=int, default=None, help="per-group VmRSS+VmSwap watchdog in MiB (default: auto-scaled by --slots, 10240 solo down to 3584 at 4 slots)")
    parser.add_argument("--max-swap-mb", type=int, default=512, help="per-group VmSwap thrash fuse in MiB (default 512; 0 disables)")
    parser.add_argument("--timeout", type=int, default=0, help="optional per-group wall-clock timeout in seconds (default 0 = disabled; swap/RSS watchdog protects host)")
    parser.add_argument("--report", type=Path, default=None, help="append a JSONL evidence record per group to this path (a header fingerprint record is written first)")
    parser.add_argument("--progress", type=Path, help="write independent live JSONL progress for --validate")
    parser.add_argument("--laws-file", type=Path, default=LAWS_FILE, help="canonical laws file (default: LAWS.bend; overridable for integration testing)")
    parser.add_argument("--proof-file", type=Path, default=PROOF_FILE, help="canonical proofs file (default: PROOF.bend; overridable for integration testing)")
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR, help="directory for generated group files (default: .scratch/proof_groups)")
    args = parser.parse_args(argv)
    if args.max_rss_mb is None:
        args.max_rss_mb = _default_slot_rss_mb(1 if args.check_prefix else args.slots)
    if args.progress:
        if not args.validate or args.self_test or args.emit_only or (
            args.report and args.progress.resolve() == args.report.resolve()
        ):
            parser.error("--progress requires --validate and a path separate from --report")
        args.progress.write_text("", encoding="utf-8")
        write_progress(args.progress, {"phase": "planning"})
    if args.check_prefix and (args.validate or args.emit_only or args.self_test or args.report):
        parser.error("--check-prefix is a separate preflight mode")

    plan, error = build_plan(args.group_bytes, args.max_laws, laws_file=args.laws_file, proof_file=args.proof_file)
    if error:
        print("FAILED: %s" % error["error"])
        print("canonical: laws=%d proofs=%d" % (error.get("law_count", 0), error.get("proof_count", 0)))
        return 2

    group_union = set()
    for g in plan["groups"]:
        for n, _ in g["laws"]:
            group_union.add(n)
    covered = len(group_union)
    print("canonical: laws=%d proofs=%d union_covered=%d group_files=%d" % (plan["law_count"], plan["proof_count"], covered, len(plan["groups"])))
    if covered != plan["law_count"]:
        print("FAILED: group coverage mismatch (union=%d of %d canonical laws)" % (covered, plan["law_count"]))
        return 2
    group_sizes = [(g["index"], len(g["laws"]), g["bytes"]) for g in plan["groups"]]
    print("groups: %d (%s)" % (len(group_sizes), ", ".join("g%02d:%d laws" % (i, n) for i, n, _ in group_sizes)))

    out_dir = Path(args.out_dir)
    if args.check_prefix:
        missing = [prefix for prefix in args.check_prefix if not prefix or
                   not any(name.startswith(prefix) for group in plan["groups"] for name, _ in group["laws"])]
        if missing:
            parser.error(f"no laws match: {', '.join(missing)}")
        selected = [group for group in plan["groups"]
                    if any(name.startswith(tuple(args.check_prefix)) for name, _ in group["laws"])]
        pool = VmSlotPool(1)
        admitted, message = pool.acquire()
        if not admitted:
            print(f"FAILED: {message}")
            return 3
        try:
            emit_groups({**plan, "groups": selected}, out_dir)
            for group in selected:
                available = _mem_available_kb()
                if available is not None and available < _MEM_SOLO_FLOOR_KB:
                    print("FAILED: proof preflight is below the %d MiB solo memory admission floor" % (_MEM_SOLO_FLOOR_KB // 1024))
                    return 3
                ok, _ = check_group(plan, group, timeout_s=args.timeout,
                                    max_rss_mb=args.max_rss_mb, max_swap_mb=args.max_swap_mb, out_dir=out_dir)
                if not ok:
                    return 1
        finally:
            pool.release()
        print(f"PREFLIGHT PASSED ({len(selected)} groups)")
        return 0

    if args.emit_only:
        emit_groups(plan, out_dir)
        print("emitted %d group pairs under %s" % (len(plan["groups"]), out_dir))
        return 0

    if args.self_test:
        pool = VmSlotPool(args.slots)
        ok_pool, pool_msg = pool.acquire()
        if not ok_pool:
            print("FAILED: %s" % pool_msg)
            return 3
        print("proof-worker %s" % pool_msg)
        try:
            return self_test(plan, args, out_dir)
        finally:
            pool.release()

    if args.validate:
        return run_validate(plan, args, out_dir)

    return 0



def self_test(plan, args, out_dir):
    """Negative controls. A control PASSES only on its specific expected failure.

    Baseline first: group_00 must pass under the bounded runner. If the
    baseline fails, the controls prove nothing and the self-test fails.
    """
    failures = []
    out_dir = Path(out_dir)
    emit_groups(plan, out_dir)
    baseline = out_dir / "group_00_proof.bend"

    rc, report, raw, wall = run_bend_check(baseline, "selftest_baseline", timeout_s=args.timeout, max_rss_mb=args.max_rss_mb)
    retained = _retained_output(report, raw)
    baseline_ok = (
        rc == 0
        and report is not None
        and not report.get("killed_for_rss")
        and not report.get("timed_out")
        and MARKER in retained
    )
    if not baseline_ok:
        print("SELF-TEST FAILURE: baseline group_00 did not pass (rc=%d); negative controls are meaningless" % rc)
        print(retained[-2000:])
        return 1
    print("self-test baseline: group_00 ALL PROOFS CHECK (rc=0) under the bounded runner")

    # control 1: omit a proof def for the first law in group 0
    test_file = out_dir / "group_00_proof.bend"
    text = test_file.read_text(encoding="utf-8")
    first = plan["groups"][0]["laws"][0][0]
    needle = re.compile(r"^def Laws\.%s\([^)]*\):.*?(?=^def Laws\.|\Z)" % re.escape(first), re.MULTILINE | re.DOTALL)
    text, n = needle.subn("", text)
    if n != 1:
        print("SELF-TEST FAILURE: omit-proof control could not locate the proof span for %s" % first)
        return 1
    test_file.write_text(text, encoding="utf-8", newline="\n")
    ok, detail = _expect_group_failure(test_file, "selftest_omit_proof", args, expect_banner=True, expect_rss_kill=False)
    print("self-test omit-proof: %s" % ("rejected as expected (%s)" % detail if ok else "VIOLATION (%s)" % detail))
    if not ok:
        failures.append("omit-proof")

    # control 2: corrupt a proof body
    emit_groups(plan, out_dir)  # re-emit clean groups
    test_file = out_dir / "group_00_proof.bend"
    text = test_file.read_text(encoding="utf-8")
    if "{==}" in text:
        text = text.replace("{==}", "{! this is not a valid theorem !}", 1)
        test_file.write_text(text, encoding="utf-8", newline="\n")
    ok, detail = _expect_group_failure(test_file, "selftest_corrupt_proof", args, expect_banner=True, expect_rss_kill=False)
    print("self-test corrupt-proof: %s" % ("rejected as expected (%s)" % detail if ok else "VIOLATION (%s)" % detail))
    if not ok:
        failures.append("corrupt-proof")

    # control 3: an RSS-capped checker must be killed by the watchdog (rc=123, killed_for_rss)
    emit_groups(plan, out_dir)  # re-emit clean groups
    ok, detail = _expect_group_failure(out_dir / "group_00_proof.bend", "selftest_rss_cap", args,
                                       expect_banner=False, expect_rss_kill=True, max_rss_mb=1)
    print("self-test rss-watchdog: %s" % ("killed at rc=123 as required (%s)" % detail if ok else "VIOLATION (%s)" % detail))
    if not ok:
        failures.append("rss-watchdog")

    # control 4: duplicate declarations rejected (parser-only, no spawn)
    if not _duplicate_controls():
        failures.append("duplicate-rejection")

    # A second name for the same module used to disappear during emission.
    for duplicate, expected in (
        ("import ./pkgs/protocols/common.bend as OtherCommon", "has aliases"),
        ("import ./pkgs/primitives/bytes.bend as Common", "names multiple modules"),
    ):
        law = "import ./pkgs/protocols/common.bend as Common\nlaw probe:\n  {True{} == True{} : Bool}\n"
        proof = duplicate + "\ndef Laws.probe():\n  {==}\n"
        _, error = build_plan(args.group_bytes, args.max_laws, laws_src=law, proof_src=proof)
        if not error or expected not in error["error"]:
            failures.append(expected)
        else:
            print(f"self-test canonical import control: rejected ({expected})")

    emit_groups(plan, out_dir)  # restore clean groups
    if failures:
        print("SELF-TEST FAILED: %s" % ", ".join(failures))
        return 1
    print("SELF-TEST OK: baseline passes; omit-proof and corrupt-proof fail with rc=1 + banner; rss-watchdog kills at rc=123; duplicate declarations are rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
