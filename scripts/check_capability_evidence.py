#!/usr/bin/env python3
# ==============================================================================
# Capability evidence checker (bsv-plan-evidence-claims)
#
# Verifies planning/capability-evidence.json — the explicit evidence bindings
# for the DELIVERED slices of the DELIVERED table in scripts/capabilities.py —
# against the CURRENT tree. This is the hard gate; scripts/capabilities.py
# imports it for the same resolution so the generator and the checker can
# never disagree on what "resolvable" means.
#
# Fail-closed semantics:
#   * every cited fixture must exist, carry the recorded file sha256, and be
#     findable by exact id inside the cited file;
#   * every cited law must exist in LAWS.bend, its statement-block sha256 must
#     match the recording, and PROOF.bend must contain its proof;
#   * a stale or missing fingerprint invalidates exactly its binding;
#   * promotion rule: arithmetic/prefix/path/validation clauses require at
#     least one same-scope ref; helper-scope and vector-scope refs never
#     promote;
#   * the DELIVERED table defines the completeness contract: every delivered
#     BRC must be bound, and no binding may reference an undelivered BRC.
#   * kernel bindings are not permitted at BRC level in this tree; the
#     word-bridge verdict is recorded per-theorem, not per-capability.
#
# Usage:
#   python scripts/check_capability_evidence.py [--evidence PATH] [--repo PATH]
#   python scripts/check_capability_evidence.py --self-test
# Exit codes: 0 pass; 1 refusal (evidence defect); 2 misuse.
# ==============================================================================
import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "planning" / "capability-evidence.json"
LAWS = ROOT / "LAWS.bend"
PROOF = ROOT / "PROOF.bend"

_LAW_RE = re.compile(r"^law\s+([A-Za-z][A-Za-z0-9_]*)\s*:", re.MULTILINE)
_DEF_RE = re.compile(r"^def\s+Laws\.([A-Za-z][A-Za-z0-9_]*)\s*\([^)]*\)\s*:", re.MULTILINE)

PROMOTING_KINDS = ("arithmetic", "prefix", "path", "validation")


def _law_blocks(src: str):
    matches = list(_LAW_RE.finditer(src))
    blocks = {}
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(src)
        blocks[m.group(1)] = src[m.start():end].rstrip("\n") + "\n"
    return blocks


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


RAW_DECODER_THEOREM = "bsv_plan_raw_decoder_deserialize_checked_sound"


def profile_fingerprints(repo: Path):
    """Fingerprint the checked theorem closure and the retained Node suite."""
    import conformance
    import proof_groups as groups

    repo = repo.resolve()
    laws_path, proof_path = repo / LAWS.name, repo / PROOF.name
    laws_src = laws_path.read_text(encoding="utf-8")
    proof_src = proof_path.read_text(encoding="utf-8")
    error, laws, proofs = groups._parity_report(laws_src, proof_src)
    if error:
        raise ValueError(error["error"])
    def block_body(block):
        lines = block.splitlines()
        while lines and (not lines[-1].strip() or lines[-1].lstrip().startswith("#")):
            lines.pop()
        return "\n".join(lines)

    laws = {name: block_body(block) for name, block in laws}
    proofs = {name: block_body(block) for name, block in proofs.items()}
    selected = set()
    pending = [RAW_DECODER_THEOREM]
    while pending:
        name = pending.pop()
        if name not in selected:
            selected.add(name)
            pending.extend(groups._LAW_PLAIN_DEP_RE.findall(proofs[name]))
            pending.extend(groups._LAW_DEP_RE.findall(proofs[name]))

    def digest(value):
        return _sha256_bytes(json.dumps(value, sort_keys=True).encode("utf-8"))

    def file_hash(path):
        return _sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))

    def files(paths):
        return {
            p.relative_to(repo).as_posix(): file_hash(p)
            for p in paths
        }

    imports = []
    modules = set()
    for source, canonical, blocks in [(laws_src, laws_path, laws), (proof_src, proof_path, proofs)]:
        body = "\n".join(blocks[name] for name in blocks if name in selected)
        used = groups._referenced_aliases(body)
        aliases = {}
        for alias, target in groups._canonical_alias_map(source).items():
            if alias in used and alias != "Laws":
                module = (canonical.parent / target).resolve()
                aliases[alias] = module.relative_to(repo).as_posix()
                modules.update(conformance.transitive_sources(module))
        imports.append(aliases)

    build = _load_json(repo / "scripts/build-manifest.json")
    manifest = build["raw_decoder"]
    runner = repo / "conformance/raw_decoder_runner.bend"
    entries = [entry for entry in build["entrypoints"] if entry["src"] == runner.relative_to(repo).as_posix()]
    if len(entries) != 1:
        raise ValueError("expected one raw decoder export entry")
    esm_files = conformance.transitive_sources(runner) + [
        repo / "conformance/raw_decoder_driver.mjs",
        repo / manifest["fixtures"],
        repo / manifest["reused_fixtures"],
    ]
    return {
        "statement_sha256": _sha256_bytes(laws[RAW_DECODER_THEOREM].encode("utf-8")),
        "closure_sha256": digest({
            "laws": [(name, body) for name, body in laws.items() if name in selected],
            "proofs": [(name, body) for name, body in proofs.items() if name in selected],
            "imports": imports,
            "modules": files(modules),
        }),
        "law_count": len(selected),
        "esm_inputs_sha256": digest({"manifest": manifest, "entrypoint": entries[0], "files": files(esm_files)}),
        "kernel_record_sha256": file_hash(repo / "planning/evidence/raw-decoder-kernel.md"),
        "esm_record_sha256": file_hash(repo / "planning/evidence/raw-decoder-esm.md"),
        "clause_ledger_sha256": file_hash(repo / "planning/requirements/raw-decoder.md"),
    }


def resolve_profile(brc, profile, repo):
    if (brc, profile.get("id"), profile.get("theorem")) != (
        "12", "raw-transaction-payload-decoder", RAW_DECODER_THEOREM
    ):
        return "unknown scoped release profile"
    if (profile.get("kernel_evidence"), profile.get("esm_evidence"), profile.get("clause_ledger")) != (
        "planning/evidence/raw-decoder-kernel.md",
        "planning/evidence/raw-decoder-esm.md",
        "planning/requirements/raw-decoder.md",
    ):
        return "missing raw decoder evidence links"
    try:
        expected = profile_fingerprints(repo)
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        return f"cannot fingerprint raw decoder profile: {exc}"
    if profile.get("fingerprints") != expected:
        return "stale or missing raw decoder profile fingerprints"
    return None


def resolve_ref(ref, repo: Path):
    """Resolve one binding reference against the tree.

    Returns (ok: bool, problem: str | None). Exposed for scripts/capabilities.py.
    """
    repo = Path(repo)
    laws_src = (repo / LAWS.name).read_text(encoding="utf-8")
    proof_src = (repo / PROOF.name).read_text(encoding="utf-8")
    law_blocks = _law_blocks(laws_src)
    proof_names = set(_DEF_RE.findall(proof_src))
    t = ref.get("type")
    name = ref.get("id", "?")
    if t == "law":
        block = law_blocks.get(name)
        if block is None:
            return False, "missing law '%s' in LAWS.bend" % name
        if _sha256_bytes(block.encode("utf-8")) != ref.get("statement_sha256"):
            return False, "stale law fingerprint '%s'" % name
        if name not in proof_names:
            return False, "missing proof for law '%s' in PROOF.bend" % name
        return True, None
    if t == "fixture":
        f = repo / ref.get("file", "")
        if not f.is_file():
            return False, "missing fixture file '%s'" % ref.get("file")
        raw = f.read_bytes()
        if _sha256_bytes(raw.replace(b"\r\n", b"\n")) != ref.get("file_sha256"):
            return False, "stale fixture file fingerprint '%s'" % ref.get("file")
        for line in raw.decode("utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("id") == ref.get("id"):
                return True, None
        return False, "fixture id '%s' not found in file %s" % (ref.get("id"), ref.get("file"))
    if t == "kernel":
        return False, "kernel binding '%s' is not permitted at BRC level in this tree" % name
    return False, "unknown ref type '%s'" % t


def verify_capability_evidence(evidence: dict, repo: Path = ROOT):
    """Resolve every binding. Returns (problems, stats)."""
    problems = []
    evidence_refs = 0
    fixture_count = 0
    law_count = 0
    kernel_count = 0

    for brc, cap in sorted(caps_iter(evidence), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 10 ** 9):
        for profile in cap.get("release_profiles", []):
            problem = resolve_profile(brc, profile, repo)
            if problem:
                problems.append(f"BRC-{brc} release profile: {problem}")
        clauses = cap.get("clauses", [])
        if not clauses:
            problems.append("BRC-%s: bound capability carries no clause" % brc)
            continue
        for clause in clauses:
            cid = clause.get("id", "?")
            refs = clause.get("evidence", [])
            for ref in refs:
                evidence_refs += 1
                t = ref.get("type")
                if t == "law":
                    law_count += 1
                elif t == "fixture":
                    fixture_count += 1
                elif t == "kernel":
                    kernel_count += 1
                ok, problem = resolve_ref(ref, repo)
                if problem:
                    problems.append("BRC-%s %s: %s" % (brc, cid, problem))
            kind = clause.get("kind")
            if kind in PROMOTING_KINDS:
                scopes = [r.get("scope") for r in refs]
                promoting = [s for s in scopes if s in set(clause.get("required_scope", [kind]))]
                if not promoting:
                    problems.append(
                        "BRC-%s %s: no promoting ref with scope in %s for %s clause (helper/vector refs cannot promote)"
                        % (brc, cid, clause.get("required_scope", [kind]), kind))

    return problems, {"capabilities": len(evidence.get("capabilities", {})), "references": evidence_refs,
                      "fixture_refs": fixture_count, "law_refs": law_count, "kernel_refs": kernel_count}


def caps_iter(evidence):
    return evidence.get("capabilities", {}).items()


def _load_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _delivered_brcs(repo: Path):
    src = (repo / "scripts" / "capabilities.py").read_text(encoding="utf-8")
    m = re.search(r"^DELIVERED = \{(.*?)^\}", src, re.MULTILINE | re.DOTALL)
    if not m:
        return None
    body = m.group(1)
    return sorted(int(n) for n in re.findall(r"^\s*(\d+):\s*\{", body, re.MULTILINE))


def completeness_problems(evidence: dict, repo: Path):
    """Every DELIVERED BRC must be bound; no binding may name an undelivered BRC."""
    problems = []
    delivered = _delivered_brcs(repo)
    caps = evidence.get("capabilities", {})
    bound = sorted(int(k) for k in caps if k.isdigit())
    if delivered is not None:
        missing = sorted(set(delivered) - set(bound))
        extra = sorted(set(bound) - set(delivered))
        for b in missing:
            problems.append("DELIVERED BRC-%s is not bound in capability-evidence.json (stale binding set)" % b)
        for b in extra:
            problems.append("capability-evidence.json binds BRC-%s but it is not in the DELIVERED table (unaccounted claim)" % b)
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="capability evidence checker")
    parser.add_argument("--evidence", type=Path, default=EVIDENCE)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--self-test", action="store_true", help="negative controls; these MUST fail")
    args = parser.parse_args(argv)

    if not args.evidence.is_file():
        print("FAILED: evidence file not found: %s" % args.evidence)
        return 2

    evidence = _load_json(args.evidence)
    problems, stats = verify_capability_evidence(evidence, args.repo)
    problems += completeness_problems(evidence, args.repo)

    print("capability evidence: %d bound capabilities, %d refs (%d fixtures, %d laws, %d kernel refs)" % (
        stats["capabilities"], stats["references"], stats["fixture_refs"], stats["law_refs"], stats["kernel_refs"]))
    if args.self_test:
        if problems:
            print("SELF-TEST FAILURE: baseline evidence does not pass; controls are meaningless")
            for p in problems[:10]:
                print(" -", p)
            return 1
        print("baseline OK: the retained evidence file passes the checker")
        return self_test(args)
    if problems:
        print("EVIDENCE CHECK FAILED (%d problem(s)):" % len(problems))
        for p in problems:
            print(" -", p)
        return 1
    print("EVIDENCE CHECK OK")
    return 0


def self_test(args) -> int:
    evidence = _load_json(EVIDENCE)
    failures = []

    def control(label, mutate, expect_marker):
        mutant = json.loads(json.dumps(evidence))
        try:
            mutate(mutant)
        except Exception as e:
            print("SELF-TEST FAILED: control '%s' raised %s" % (label, e))
            failures.append(label)
            return
        tmp = ROOT / ".scratch" / ("evidence-mutant-%s.json" % label.replace(' ', '-'))
        tmp.write_text(json.dumps(mutant, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            import subprocess
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "check_capability_evidence.py"), "--evidence", str(tmp)],
                capture_output=True, text=True, cwd=str(ROOT))
            ok = proc.returncode == 1 and expect_marker in (proc.stdout + proc.stderr)
        finally:
            tmp.unlink(missing_ok=True)
        print("self-test %s: gate returned rc=%d %s -> %s" % (
            label, proc.returncode, "with the expected marker" if expect_marker in (proc.stdout + proc.stderr) else "WITHOUT expected marker",
            "rejected as required" if ok else "VIOLATION (accepted)"))
        if not ok:
            failures.append(label)

    def stale_statement(mutant):
        brc = sorted(mutant["capabilities"])[0]
        clause = mutant["capabilities"][brc]["clauses"][0]
        for ref in clause["evidence"]:
            if ref["type"] == "law":
                ref["statement_sha256"] = "0" * 64
                return
        raise SystemExit("no law ref in first clause")

    def removed_fixture(mutant):
        brc = sorted(mutant["capabilities"])[0]
        clause = mutant["capabilities"][brc]["clauses"][0]
        for ref in clause["evidence"]:
            if ref["type"] == "fixture":
                ref["id"] = "definitely-not-a-fixture-id-000"
                return
        # find any clause with a fixture if first clause has none
        for clause in mutant["capabilities"][brc]["clauses"]:
            for ref in clause["evidence"]:
                if ref["type"] == "fixture":
                    ref["id"] = "definitely-not-a-fixture-id-000"
                    return
        raise SystemExit("no fixture ref found")

    def missing_proof(mutant):
        brc = sorted(mutant["capabilities"])[0]
        for clause in mutant["capabilities"][brc]["clauses"]:
            for ref in clause["evidence"]:
                if ref["type"] == "law":
                    ref["id"] = ref["id"] + "_proof_absent"
                    # keep the statement hash stable so the control fails on the LAW absence, not the sha
                    return
        raise SystemExit("no law ref found")

    def helper_promotion(mutant):
        # BRC-11 is the only path-kind clause whose scope coverage rests on one path ref.
        brc = "11"
        clause = mutant["capabilities"][brc]["clauses"][0]
        assert clause["kind"] == "path", clause.get("kind")
        clause["evidence"] = [r for r in clause["evidence"] if r.get("scope") != "path"]
        helper = None
        # use a genuine helper-scope law name carried by another clause, e.g. BRC 46 helper ref
        for cap in mutant["capabilities"].values():
            for cl in cap["clauses"]:
                for r in cl["evidence"]:
                    if r.get("type") == "law" and r.get("scope") == "helper":
                        helper = json.loads(json.dumps(r))
                        break
                if helper:
                    break
            if helper:
                break
        if helper is None:
            raise SystemExit("no helper-scope ref available to clone")
        clause["evidence"].append(helper)

    control("stale-fingerprint", stale_statement, "stale law fingerprint")
    control("removed-fixture", removed_fixture, "fixture id 'definitely-not-a-fixture-id-000' not found")
    control("missing-proof", missing_proof, "missing law")
    control("helper-promotion", helper_promotion, "no promoting ref with scope")
    if evidence["capabilities"].get("12", {}).get("release_profiles"):
        for key in ("statement_sha256", "closure_sha256", "esm_inputs_sha256"):
            def stale_profile(mutant, key=key):
                mutant["capabilities"]["12"]["release_profiles"][0]["fingerprints"][key] = "0" * 64

            control("stale-profile-" + key, stale_profile, "stale or missing raw decoder profile fingerprints")

    if failures:
        print("SELF-TEST FAILED: %s" % ", ".join(failures))
        return 1
    print("SELF-TEST OK: all controls reject the mutant evidence as required")
    return 0


if __name__ == "__main__":
    sys.exit(main())
