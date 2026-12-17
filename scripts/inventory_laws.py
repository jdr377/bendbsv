#!/usr/bin/env python3
"""
scripts/inventory_laws.py - exact law and capability evidence inventory.

Parses LAWS.bend (law declarations, parameter lists, imports), PROOF.bend
(matching proof definitions) and conformance/vectors.bend (oracle strings),
and emits planning/law-evidence.json describing, per law:

  * scope: "closed" (no parameters) vs "parameterized" (with `for`/`exs`/
    `where` clauses), plus the parsed parameter list;
  * proof coverage: matching `def Laws.<name>()` in PROOF.bend with its
    source position, body size and rewrite usage, or an explicit "open"
    result (never silently dropped);
  * referenced modules (by the aliases imported in LAWS.bend) and a
    real/toy backend classification per module with its basis;
  * kernel status as RECORDED (never invented): laws with a documented
    --verdict outcome are marked, everything else stays "not-recorded";
  * review flags (e.g. self-equality-only determinism laws) -- flagged
    for human review, never auto-edited.

It also verifies that every law present in the recorded baseline ref
(default 08e44a3, the 2026-11-11 onboarding base with 227 laws) is still
present in the current LAWS.bend, reports added/removed names, and
documents the known x1000 oracle/comment discrepancy between
conformance/vectors.bend and the live law. The live law is preserved;
nothing is edited by this script except its output file.

Reproducibility: the output contains no timestamps. Per-law source
positions (file + 1-based line) and input file SHA-256 digests are
emitted; the same inputs always produce byte-identical output.

Usage:
  python3 scripts/inventory_laws.py [--repo-root DIR]
                                    [--out PATH]
                                    [--baseline-ref REF | --no-baseline]
                                    [--strict] [--print-summary]

  python3 scripts/inventory_laws.py --triage [--source-ref REF]
                                    [--proof-report PATH] [--out PATH]

  --print-summary by itself is read-only. Add --out PATH to save a report.
  --scope-prefix PREFIX is a read-only declaration audit for a law family.
  Use --scope-prefix "" for all laws. Neither option runs the proof checker.

  --triage emits the assessment inventory. It requires matching law and proof
  coverage and verifies canonical inputs against the named Git revision.
  It neither requires baseline-law retention nor certifies evidence citations.

  --strict exits 1 when a law has no matching proof, when a baseline law
  is missing from the current file, or when an unclassified module is
  referenced. Parsing or I/O failures always exit 2.
"""

import argparse
from collections import Counter, defaultdict
from itertools import combinations
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

TOOL = "scripts/inventory_laws.py"

# --------------------------------------------------------------------------
# Per-module backend classification. Every entry cites its basis. A module
# not listed here is reported as "unknown" and flagged for review; extend
# the table only with a verified basis, never to silence the flag.
# --------------------------------------------------------------------------
MODULE_BACKEND = {
    "Base": ("runtime", "Base library (Nat/U32/List/Maybe/Result); not a protocol backend"),
    "Bytes": ("primitive-bytes", "pkgs/primitives/bytes.bend: hex/bvec byte utilities; no curve or field backend"),
    "VarInt": ("primitive-encoding", "pkgs/primitives/varint.bend: CompactSize/VarInt encoding only"),
    "Stack": ("script-model", "pkgs/script/stack.bend: affine Script stack model; not cryptographic"),
    "Ops": ("script-model", "pkgs/script/opcodes.bend: Script opcode transitions"),
    "Eval": ("script-model", "pkgs/script/eval.bend: pure Script step machine"),
    "CryptoOps": ("script-model", "pkgs/script/crypto_ops.bend: Script opcode wiring for hashes/signatures"),
    "Hash": ("real-hash", "pkgs/primitives/hash.bend: Bend SHA-256/HASH256/RIPEMD-160/HASH160; closed vectors oracle-checked against Python hashlib"),
    "Field": ("toy-nat", "pkgs/primitives/field.bend: generic mod-p arithmetic on unary Nat; grandfathered toy representation (AGENT_PLAYBOOK §4)"),
    "Secp": ("toy-nat", "pkgs/crypto/secp256k1.bend: toy curve over unary Nat; grandfathered toy representation"),
    "Ecdsa": ("toy-nat", "pkgs/crypto/ecdsa.bend: toy ECDSA over unary Nat; grandfathered toy representation"),
    "Fe256": ("real-secp256k1-limb", "pkgs/primitives/fe256.bend: 8xU32 limb field, p = 2^256 - 2^32 - 977; double-and-add mul256; no inverse yet"),
    "SecpLimb": ("real-secp256k1-limb", "pkgs/crypto/secp256k1_limb.bend: Jacobi point add/double/scalar over Fe256; scaffold only (no public dispatch claim)"),
    "Limb": ("toy-fe64", "pkgs/primitives/limb_field.bend: Fe64 2^61-1 demo/toy field"),
    "Tree": ("merkle-structure", "pkgs/merkle/tree.bend: Merkle tree reducer"),
    "Bump": ("merkle-structure", "pkgs/merkle/bump.bend: BRC-74 BUMP"),
    "Tsc": ("merkle-structure", "pkgs/merkle/tsc.bend: BRC-10/11 TSC proofs"),
    "Stump": ("merkle-structure", "pkgs/merkle/stump.bend: BRC-119 STUMP"),
    "Tx": ("tx-format", "pkgs/transactions/tx.bend: raw transaction model"),
    "Ef": ("tx-format", "pkgs/transactions/ef.bend: BRC-30 EF"),
    "Beef": ("tx-format", "pkgs/transactions/beef.bend: BRC-62/95/96 BEEF"),
    "TBytes": ("tx-format", "pkgs/transactions/tx_bytes.bend: checked byte boundaries for transactions"),
    "CoinSelect": ("wallet-model", "pkgs/wallet/coin_select.bend: BRC-221 selection model"),
    "Baskets": ("wallet-model", "pkgs/wallet/baskets.bend: BRC-46 baskets"),
    "Brc100": ("wallet-model", "pkgs/wallet/brc100.bend: BRC-100 wallet interface types"),
    "Brc42": ("derivation-on-toy", "pkgs/crypto/brc42.bend: friend-key derivation over toy Secp/Field (unary Nat); NOT audited as real-parameter derivation"),
    "Brc43": ("derivation-on-toy", "pkgs/crypto/brc43.bend: invoice/key derivation over toy Secp/Field (unary Nat); NOT audited as real-parameter derivation"),
}

# --------------------------------------------------------------------------
# RECORDED kernel (--verdict) outcomes. Sources are quoted in `source`.
# Anything not listed here is "not-recorded" -- absence of a record is not
# evidence of a pass.
# --------------------------------------------------------------------------
KERNEL_OUTCOMES = {
    "bsv_hash_ripemd160_x119": {
        "outcome": "reported-passing",
        "source": "AGENTS.md 'Lean / kernel verification (WSL)' (2026-11-10): roster of kernel-checked anchors that pass includes x119 (2-block max)",
    },
    "bsv_hash_ripemd160_x1000": {
        "outcome": "fuel-exceeded",
        "source": "AGENTS.md 'Lean / kernel verification (WSL)' (2026-11-10): --verdict stops at bsv_hash_ripemd160__x1000: out of fuel",
    },
    "bsv_hash_ripemd160_x200": {
        "outcome": "fuel-exceeded",
        "source": "agent-logs/remarks/2026-11-10.md (2026-11-10): 'x200/4-block also exceeded fuel'; restored append-only 2026-11-12 (commit 0e947a1), kernel outcome not re-run, remains advisory",
    },
    "bsv_merkle_tree_node_reduction": {
        "outcome": "fuel-exceeded",
        "source": "agent-logs/remarks/2026-11-10.md (2026-11-10): earlier verdict stop at bsv_merkle_tree_node_reduction: out of fuel (FOLD_FUEL hard-coded 8192); AGENTS.md now records the x1000 stop point",
    },
}

# conformance/vectors.bend def name -> laws referencing the same vector.
# Verified against the def string and the law proposition text.
CONFORMANCE_REFS = {
    "sha256_empty": ["bsv_hash_sha256_empty"],
    "ripemd160_x1000": ["bsv_hash_ripemd160_x1000"],
    "genesis_merkle_root": ["bsv_bytes_hex_genesis"],
}

DISCREPANCIES = [
    {
        "id": "x1000-oracle-comment-vs-live-law",
        "files": ["conformance/vectors.bend", "LAWS.bend"],
        "summary": (
            "conformance/vectors.bend def ripemd160_x1000 claims (a) the law "
            "bsv_hash_ripemd160__x1000 was retired 2026-11-10 and (b) it was "
            "'Superseded in LAWS.bend by bsv_hash_ripemd160__x200 (4-block "
            "anchor, kernel-provable)'. Neither matches current reality: "
            "fa61037 (2026-11-10 01:58) restored bsv_hash_ripemd160_x1000 as "
            "a live, checker-validated law (present in the 227-law 08e44a3 "
            "baseline), and LAWS.bend carries bsv_merkle_tree_node_reduction/"
            "x1000/x119/x200 side by side. The 'kernel-provable' claim for "
            "x200 additionally contradicts agent-logs/remarks/2026-11-10.md "
            "('x200/4-block also exceeded fuel'). x200 itself was restored "
            "append-only on 2026-11-12 (commit 0e947a1, bead "
            "bsv-plan-restore-ripemd-x200) while the vectors.bend comment "
            "was written against the abandoned retired-x1000 state."
        ),
        "live_law": "bsv_hash_ripemd160_x1000",
        "preserved": "yes - the live law was NOT edited, commented out or retired by this bead (write set: scripts/inventory_laws.py, planning/law-evidence.json)",
        "action": "Coordinator review of the conformance/vectors.bend ripemd160_x1000 comment block (oracle string itself is hashlib-consistent and retained); no law change implied",
    },
]

LAW_RE = re.compile(r"^law\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*$")
PROOF_DEF_RE = re.compile(r"^def\s+Laws\.([A-Za-z_][A-Za-z0-9_]*)\s*\(")
IMPORT_RE = re.compile(r"^import\s+(\S+)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*$")
VECTORS_DEF_RE = re.compile(r"^def\s+([A-Za-z_][A-Za-z0-9_]*)\(\)\s*->\s*String\s*:")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_imports(lines):
    imports = []
    for raw in lines:
        match = IMPORT_RE.match(raw)
        if match:
            path, alias = match.group(1), match.group(2)
            name = alias or path.split("/")[-1].replace(".bend", "")
            imports.append({"alias": name, "path": path})
    return imports


def _depth_scan(text):
    """Yield (index, char, depth) with ()/[]/{} depth tracking."""
    depth = 0
    for index, char in enumerate(text):
        yield index, char, depth
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1


def split_top_level(text):
    """Return positions of depth-0 occurrences of ' == ' and ' : '."""
    eq_positions = []
    colon_positions = []
    depth = 0
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char in "([{":
            depth += 1
            index += 1
            continue
        if char in ")]}":
            depth -= 1
            index += 1
            continue
        if depth == 0:
            if text.startswith(" == ", index):
                eq_positions.append(index)
                index += 4
                continue
            if text.startswith(" : ", index):
                colon_positions.append(index)
                index += 3
                continue
        index += 1
    return eq_positions, colon_positions


def proposition_core(prop):
    """Strip the outer law-body braces, then the trailing type annotation."""
    text = prop.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1].strip()
    _, colon_positions = split_top_level(text)
    if colon_positions:
        text = text[: colon_positions[-1]].strip()
    return text


def self_equality(prop_core):
    eq_positions, _ = split_top_level(prop_core)
    if not eq_positions:
        return False, None
    first_eq = eq_positions[0]
    lhs = prop_core[:first_eq].strip()
    rhs = prop_core[first_eq + 4 :].strip()
    # Normalise whitespace for comparison.
    squash = lambda s: re.sub(r"\s+", " ", s)
    return (squash(lhs) == squash(rhs)), (lhs, rhs)


def parse_laws(lines):
    laws = []
    pending_comments = []
    index = 0
    total = len(lines)
    while index < total:
        raw = lines[index]
        stripped = raw.strip()
        if stripped.startswith("#"):
            pending_comments.append(stripped)
            index += 1
            continue
        if stripped == "":
            pending_comments = []
            index += 1
            continue
        match = LAW_RE.match(raw)
        if match:
            name = match.group(1)
            start_line = index + 1
            body = []
            body_start = index + 2
            cursor = index + 1
            while cursor < total:
                body_line = lines[cursor]
                if body_line.strip() == "":
                    break
                if not body_line.startswith("  "):
                    break
                body.append(body_line.rstrip("\n"))
                cursor += 1
            parameters = []
            proposition_parts = []
            exs = []
            where = []
            for body_line in body:
                content = body_line.strip()
                param_match = re.match(r"^for\s+([+-]?)([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$", content)
                if param_match:
                    parameters.append({
                        "kind": "for",
                        "name": param_match.group(2),
                        "quantity": param_match.group(1) or None,
                        "type": param_match.group(3).strip(),
                    })
                    continue
                exs_match = re.match(r"^exs\s+([+-]?)([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$", content)
                if exs_match:
                    exs.append({
                        "kind": "exs",
                        "name": exs_match.group(2),
                        "quantity": exs_match.group(1) or None,
                        "type": exs_match.group(3).strip(),
                    })
                    continue
                where_match = re.match(r"^where\s+(.+)$", content)
                if where_match:
                    where.append(where_match.group(1).strip())
                    continue
                proposition_parts.append(content)
            proposition = " ".join(proposition_parts).strip()
            # Owning comment: prefer the nearest preceding '# LAW:' line,
            # else the nearest preceding comment line.
            law_comments = [c for c in pending_comments if c.upper().startswith("# LAW:")]
            comment = law_comments[-1] if law_comments else (pending_comments[-1] if pending_comments else "")
            comment = re.sub(r"^#\s*LAW:\s*", "", comment, flags=re.IGNORECASE).strip()
            laws.append({
                "name": name,
                "file": "LAWS.bend",
                "law_line": start_line,
                "comment": comment.lstrip("# ").strip(),
                "parameters": parameters,
                "exs": exs,
                "where": where,
                "proposition": proposition,
                "body_line_count": len(body),
            })
            pending_comments = []
            index = cursor
            continue
        pending_comments = []
        index += 1
    return laws


def parse_proofs(lines):
    proofs = {}
    total = len(lines)
    defs = []
    for index, raw in enumerate(lines):
        match = PROOF_DEF_RE.match(raw)
        if match:
            defs.append((match.group(1), index))
    for position, (name, start) in enumerate(defs):
        end = defs[position + 1][1] if position + 1 < len(defs) else total
        body_lines = lines[start:end]
        body_text = "\n".join(body_lines)
        form = "inductive-or-rewrite" if re.search(r"\bmatch\b|%", body_text) else "reflexivity"
        rewrites = len(re.findall(r"%", body_text))
        cross_refs = sorted(set(re.findall(r"%Laws\.([A-Za-z_][A-Za-z0-9_]*)", body_text)))
        proofs[name] = {
            "file": "PROOF.bend",
            "proof_line": start + 1,
            "proof_body_lines": len(body_lines),
            "form": form,
            "rewrite_markers": rewrites,
            "law_refs": cross_refs,
        }
    return proofs


def parse_vector_defs(lines):
    vectors = {}
    total = len(lines)
    for index, raw in enumerate(lines):
        match = VECTORS_DEF_RE.match(raw)
        if match and index + 1 < total:
            value_line = lines[index + 1].strip().rstrip(",")
            value_match = re.match(r'^"([0-9a-fA-F]*)"', value_line)
            vectors[match.group(1)] = {
                "file": "conformance/vectors.bend",
                "def_line": index + 1,
                "value": value_match.group(1) if value_match else None,
            }
    return vectors


def law_modules(proposition, aliases):
    referenced = []
    for alias in aliases:
        if re.search(r"(?<![A-Za-z0-9_])" + re.escape(alias) + r"\.", proposition):
            referenced.append(alias)
    return sorted(referenced)



# For a wrapper with no unique inferred subject, record its reviewed owner.
WRAPPER_SUBJECTS = {
    "AppProvenanceCases": "pkgs/protocols/app_provenance.bend",
    "BasicVectors": "pkgs/protocols/basic.bend",
    "CommandVectors": "pkgs/protocols/commands.bend",
}

MIXED_SUBJECTS = {
    "bsv_plan_proof_cursor_split_go_prefix_rest": "CursorProofs",
    "bsv_plan_proof_cursor_split_take_prefix_rest": "CursorProofs",
    "bsv_plan_proof_cursor_reads_seq_compose": "CursorProofs",
    "bsv_plan_wallet_queries_duplicate_identity_deduped": "WQ",
    "bsv_plan_coin_search_hmac_block_32": "Cr",
    "bsv_plan_raw_decoder_compactsize_read_count_success": "TBytes",
    "bsv_plan_raw_decoder_compactsize_read_script_success": "TBytes",
    "bsv_plan_crypto_guard_der_full_width_roundtrip": "Der",
}

# These helpers have no pkgs/ qualifier. Assign by the proof property they
# support, without inventing a subject module for a built-in operation.
HELPER_OWNERS = {
    "bsv_crypto_cios_": "crypto",
    "bsv_proof_field_bounds_": "crypto",
    "bsv_plan_proof_": "core",
    "bsv_plan_raw_decoder_": "core",
    "bsv_bytes_append_": "core",
    "satoshi_add_zero": "core",
}
AREA_ORDER = ("messages", "core", "script", "crypto", "wallet",
              "protocols-a", "protocols-b", "protocols-c")
CALL_RE = re.compile(r"(?<![\w.])(\w+)\.([\w.]+)\s*\(")
STUB_RE = re.compile(r"\b(\w*Unavailable|MissingDependency)\s*\{")
QUALIFIER_RE = re.compile(r"\b([A-Za-z_]\w*)\.")
OCTETS_RE = re.compile(r"\[\s*(\d+(?:\s*,\s*\d+)*\s*,?)\s*\]")
HEX_RE = re.compile(r'"((?:[\da-fA-F]{2})+)"')
REAL_CRYPTO_MODULES = {
    "pkgs/crypto/aes_gcm.bend",
    "pkgs/crypto/brc42_limb.bend",
    "pkgs/crypto/ecdsa_limb.bend",
    "pkgs/crypto/hmac.bend",
    "pkgs/crypto/inverse256.bend",
    "pkgs/crypto/kdf.bend",
    "pkgs/crypto/rfc6979.bend",
    "pkgs/crypto/scalar256.bend",
    "pkgs/crypto/secp256k1_limb.bend",
    "pkgs/primitives/fe256.bend",
    "pkgs/primitives/hash.bend",
}


def subject_for(law, aliases, paths):
    core = proposition_core(law["proposition"])
    equals, _ = split_top_level(core)
    lhs = core[:equals[0]] if equals else core
    head = CALL_RE.match(lhs.lstrip())
    candidates = sorted({alias for alias in paths if aliases[alias].startswith("pkgs/")})
    name = law["name"]

    if head and aliases.get(head[1], "").startswith("pkgs/"):
        module, function, basis = aliases[head[1]], head[2], "left-hand-call"
    elif head and head[1] in WRAPPER_SUBJECTS:
        module, function, basis = WRAPPER_SUBJECTS[head[1]], None, "reviewed-fixture-wrapper"
    elif name in MIXED_SUBJECTS or len(candidates) == 1:
        alias = MIXED_SUBJECTS.get(name) or candidates[0]
        if alias not in candidates:
            raise ValueError(f"{name}: reviewed subject {alias} no longer referenced")
        module = aliases[alias]
        calls = sorted({m[2] for m in CALL_RE.finditer(core) if m[1] == alias})
        function = calls[0] if len(calls) == 1 else None
        basis = "reviewed-mixed-subject" if name in MIXED_SUBJECTS else "sole-package-reference"
    else:
        owner = next((area for prefix, area in HELPER_OWNERS.items()
                      if name.startswith(prefix)), None)
        if candidates or not owner:
            raise ValueError(f"{name}: assign a subject explicitly ({', '.join(candidates)})")
        return {"module": None, "function": head[0].rstrip("( ") if head else None,
                "basis": "reviewed-structural-helper"}, owner

    _, directory, filename = module.split("/", 2)
    if directory == "protocols":
        area = "messages" if filename.startswith(("messages", "certificates")) else "protocols"
    else:
        area = {"primitives": "core", "merkle": "core", "transactions": "core"}.get(directory, directory)
    return {"module": module, "function": function, "basis": basis}, area


def protocol_shards(counts):
    paths = sorted(counts)
    sizes = [0]
    for path in paths:
        sizes.append(sizes[-1] + counts[path])

    if len(paths) >= 3:
        def imbalance(pair):
            a, b = pair
            return sizes[a] ** 2 + (sizes[b] - sizes[a]) ** 2 + (sizes[-1] - sizes[b]) ** 2

        cuts = min(combinations(range(1, len(paths)), 2), key=imbalance)
    else:
        cuts = (min(1, len(paths)), min(2, len(paths)))

    shards = {}
    for area, start, end in zip(AREA_ORDER[-3:], (0, *cuts), (*cuts, len(paths))):
        shards[area] = {"modules": paths[start:end], "law_count": sizes[end] - sizes[start]}
    return shards


def verified_source(root, ref, paths):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root)

    revision = git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    result = subprocess.run(
        ["git", "diff", "--quiet", revision, "--", "pkgs", "conformance",
         "scripts/proof_groups.py", "scripts/audit_library_graph.py"], cwd=root,
    )
    if result.returncode != 0:
        raise ValueError(f"module or proof-plan inputs differ from source revision {revision}")
    fingerprints = {}
    for path in paths:
        data = (root / path).read_bytes()
        if data != git("show", f"{revision}:{path}"):
            raise ValueError(f"{path} differs from source revision {revision}")
        fingerprints[path] = hashlib.sha256(data).hexdigest()
    return revision, fingerprints


def proof_costs(root, report, plan, fingerprints, groups):
    if report is None or not report.is_file():
        return {}, {"status": "missing"}
    data = report.read_bytes()
    records = [json.loads(line) for line in data.splitlines() if line.strip()]
    header = records[0] if records else {}
    provenance = {"sha256": hashlib.sha256(data).hexdigest(),
                  "toolchain": header.get("bend_version")}
    if (header.get("record") != "header"
            or header.get("laws_sha256") != fingerprints["LAWS.bend"]
            or header.get("proof_sha256") != fingerprints["PROOF.bend"]):
        return {}, {"status": "source-mismatch", **provenance}

    for directory, key in (("pkgs", "pkgs_manifest_sha256"),
                           ("conformance", "conformance_bend_manifest_sha256")):
        manifest = "\n".join(f"{p.relative_to(root).as_posix()}  {sha256_file(p)}"
                             for p in sorted(root.glob(f"{directory}/**/*.bend")))
        if hashlib.sha256(manifest.encode("utf-8")).hexdigest() != header.get(key):
            return {}, {"status": "source-mismatch", **provenance}

    recorded = {r["group"]: r for r in records[1:] if r.get("record") == "group"}
    scratch = root / ".scratch"
    scratch.mkdir(exist_ok=True)
    costs = {}
    with TemporaryDirectory(dir=scratch, prefix="inventory-groups-") as directory:
        for index, pair in enumerate(groups.emit_groups(plan, Path(directory))):
            label = f"group_{index:02d}"
            row = recorded.get(label, {})
            if (row.get("rc") == 0 and row.get("all_proofs_check") is True
                    and row.get("reused") is False and row.get("wall_seconds") is not None
                    and row.get("group_file_sha256") == sha256_file(pair[0])
                    and row.get("proof_file_sha256") == sha256_file(pair[1])):
                costs[label] = row["wall_seconds"]
    return costs, {"status": "matched" if costs else "no-matching-cold-groups", **provenance}


def evidence_citations(root):
    capability = json.loads((root / "planning/capability-evidence.json").read_text(encoding="utf-8"))
    legacy = json.loads((root / "planning/law-evidence.json").read_text(encoding="utf-8"))
    citations = defaultdict(list)
    for brc, info in capability["capabilities"].items():
        for clause in info["clauses"]:
            for ref in clause["evidence"]:
                if ref["type"] == "law":
                    citations[ref["id"]].append({"brc": brc, "clause": clause["id"],
                                                 "scope": ref.get("scope")})
    historical = {entry["name"] for entry in legacy["laws"]}
    return citations, historical


def literal_octets(proposition):
    # Syntactic estimate only. Count even-length hex strings and flat decimal
    # lists containing only octets, without expanding computed values.
    octets = sum(len(literal) // 2 for literal in HEX_RE.findall(proposition))
    for literal in OCTETS_RE.findall(proposition):
        values = [int(number) for number in literal.rstrip(", ").split(",")]
        if all(value <= 255 for value in values):
            octets += len(values)
    return octets


def triage_inventory(root, source_ref, proof_report):
    import audit_library_graph
    import proof_groups

    revision, fingerprints = verified_source(root, source_ref, (
        "LAWS.bend", "PROOF.bend", "planning/capability-evidence.json", "planning/law-evidence.json",
    ))
    laws_path = root / "LAWS.bend"
    proofs_path = root / "PROOF.bend"
    # Use the same standard packing as proof_groups.py --emit-only.
    plan, error = proof_groups.build_plan(400_000, 25, laws_path, proofs_path)
    if error:
        raise ValueError(f"canonical proof coverage: {error}")
    lines = laws_path.read_text(encoding="utf-8").splitlines()
    laws = parse_laws(lines)
    proofs = parse_proofs(proofs_path.read_text(encoding="utf-8").splitlines())
    names = [law["name"] for law in laws]
    if len(set(names)) != len(names) or set(names) != set(proofs) or len(names) != plan["law_count"]:
        raise ValueError("inventory parser disagrees with canonical proof coverage")

    proof_membership = defaultdict(list)
    for group in plan["groups"]:
        for name, _ in group["laws"]:
            proof_membership[name].append(f"group_{group['index']:02d}")

    costs, cost_source = proof_costs(root, proof_report, plan, fingerprints, proof_groups)
    citations, historical = evidence_citations(root)
    aliases = {item["alias"]: item["path"].removeprefix("./") for item in parse_imports(lines)}
    protocol_counts = Counter()
    entries = []
    for law in laws:
        name, proposition = law["name"], law["proposition"]
        statement = " ".join([proposition, *law["where"],
                              *(p["type"] for p in law["parameters"] + law["exs"])])
        module_aliases = sorted(set(QUALIFIER_RE.findall(statement)) & aliases.keys())
        subject, area = subject_for(law, aliases, module_aliases)
        if area == "protocols":
            protocol_counts[subject["module"]] += 1
        modules = {aliases[alias] for alias in module_aliases}
        backend_inputs = modules | ({subject["module"]} if subject["module"] else set())
        backend = []
        if backend_inputs & audit_library_graph.LEGACY:
            backend.append("quarantined-legacy")
        if backend_inputs & REAL_CRYPTO_MODULES:
            backend.append("real-crypto-or-limb")
        if not backend:
            backend.append("unclassified-package" if modules else "structural-helper")
        entries.append({
            "name": name,
            "area": area,
            "scope": "quantified" if law["parameters"] or law["exs"] else "closed",
            "law_line": law["law_line"],
            "proof_line": proofs[name]["proof_line"],
            "subject": subject,
            "referenced_modules": sorted(modules),
            "backend_hint": backend,
            "stub_markers": sorted(set(STUB_RE.findall(statement))),
            "sdk_or_fixture_hint": bool(re.search(r"sdk|fixture|vector", name, re.IGNORECASE)),
            "literal_octet_estimate": literal_octets(proposition),
            "proof_groups": proof_membership[name],
            "capability_evidence": citations[name],
            "historical_law_evidence": name in historical,
        })

    shards = protocol_shards(protocol_counts)
    shard_by_module = {path: area for area, shard in shards.items() for path in shard["modules"]}
    totals = {area: {"closed": 0, "quantified": 0} for area in AREA_ORDER}
    for entry in entries:
        if entry["area"] == "protocols":
            entry["area"] = shard_by_module[entry["subject"]["module"]]
        totals[entry["area"]][entry["scope"]] += 1

    return {
        "schema_version": 1,
        "tool": TOOL,
        "source_revision": revision,
        "source_sha256": fingerprints,
        "counts_by_area_and_scope": totals,
        "protocol_shards": shards,
        "backend_hint_basis": {
            "quarantined-legacy": "scripts/audit_library_graph.py LEGACY paths",
            "real-crypto-or-limb": "Explicit implementation paths in scripts/inventory_laws.py",
            "unclassified-package": "No recognized backend path in the law or subject",
            "structural-helper": "No imported module referenced by the statement",
        },
        "proof_cost_source": cost_source,
        "proof_group_wall_seconds": {
            f"group_{group['index']:02d}": costs.get(f"group_{group['index']:02d}")
            for group in plan["groups"]
        },
        "evidence_sources": {
            "capability_evidence": "planning/capability-evidence.json (citations only)",
            "historical_law_evidence": "planning/law-evidence.json (by exact name)",
        },
        "laws": entries,
    }


def write_triage(args):
    root = Path(args.repo_root).resolve()
    out_path = Path(args.out) if args.out else root / "planning/law-triage/inventory.json"
    proof_report = Path(args.proof_report) if args.proof_report else root / ".scratch/proof-group-report.jsonl"
    try:
        if args.proof_report and not proof_report.is_file():
            raise ValueError(f"proof report does not exist: {proof_report}")
        report = triage_inventory(root, args.source_ref, proof_report)
        with out_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False, allow_nan=False)
            handle.write("\n")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"inventory_laws.py: {exc}", file=sys.stderr)
        return 2
    if args.print_summary:
        print(f"total_laws={len(report['laws'])}")
        for area, counts in report["counts_by_area_and_scope"].items():
            print(f"{area}: {counts['closed']} closed, {counts['quantified']} quantified")
        print(f"proof_costs={report['proof_cost_source']['status']}")
        print(f"wrote {out_path}")
    return 0


def scope_summary(laws, proof_lines, prefix):
    """Count syntactic scope separately from proof spelling. Never infer proof validity."""
    selected = [law for law in laws if law["name"].startswith(prefix)]
    if not selected:
        raise ValueError(f"no laws match {prefix!r}")
    names = Counter(law["name"] for law in selected)
    defs = Counter(m.group(1) for line in proof_lines if (m := PROOF_DEF_RE.match(line))
                   and m.group(1).startswith(prefix))
    if names != defs or any(count != 1 for count in names.values()):
        raise ValueError(f"expected unique law/proof pairs: missing={list(names - defs)} "
                         f"extra={list(defs - names)} duplicates={[k for k in names if names[k] > 1]}")
    proofs = parse_proofs(proof_lines)
    totals = Counter()
    direct = Counter()
    for law in selected:
        scope = "for" if law["parameters"] else "exs_only" if law["exs"] else "closed"
        totals[scope] += 1
        proof = proofs[law["name"]]
        start = proof["proof_line"] - 1
        lines = proof_lines[start:start + proof["proof_body_lines"]]
        # Only count the literal entire body, never a branch or rewrite ending in {==}.
        body = [line.split("#", 1)[0].strip() for line in lines[1:]]
        if lines[0].rstrip().endswith(":") and [part for part in body if part] == ["{==}"]:
            direct[scope] += 1
    return {scope: {"laws": totals[scope], "direct_reflexivity": direct[scope]}
            for scope in ("for", "exs_only", "closed")}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo-root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--out", default=None, help="default: <repo>/planning/law-evidence.json")
    parser.add_argument("--baseline-ref", default="08e44a3")
    parser.add_argument("--no-baseline", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--print-summary", action="store_true",
                        help="print inventory summary without writing unless --out is given")
    parser.add_argument("--scope-prefix", help="read-only law scope and literal proof body counts")
    parser.add_argument("--triage", action="store_true", help="write the assessment inventory")
    parser.add_argument("--source-ref", default="HEAD", help="Git revision for the triage corpus")
    parser.add_argument("--proof-report", help="cold JSONL proof timings for triage")
    args = parser.parse_args(argv)
    if args.scope_prefix is not None:
        if args.triage or args.out or args.print_summary or args.strict:
            parser.error("--scope-prefix is a standalone read-only audit")
        root = Path(args.repo_root)
        try:
            laws = parse_laws((root / "LAWS.bend").read_text(encoding="utf-8").splitlines())
            proofs = (root / "PROOF.bend").read_text(encoding="utf-8").splitlines()
            print(json.dumps(scope_summary(laws, proofs, args.scope_prefix), indent=2))
        except (OSError, ValueError) as exc:
            print(f"inventory_laws.py: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.triage:
        if args.print_summary:
            parser.error("--triage writes a separate report and cannot be combined with --print-summary")
        return write_triage(args)

    root = os.path.abspath(args.repo_root)
    laws_path = os.path.join(root, "LAWS.bend")
    proofs_path = os.path.join(root, "PROOF.bend")
    vectors_path = os.path.join(root, "conformance", "vectors.bend")
    out_path = args.out or os.path.join(root, "planning", "law-evidence.json")

    try:
        with open(laws_path, "r", encoding="utf-8") as handle:
            laws_lines = handle.read().splitlines()
        with open(proofs_path, "r", encoding="utf-8") as handle:
            proofs_lines = handle.read().splitlines()
        with open(vectors_path, "r", encoding="utf-8") as handle:
            vectors_lines = handle.read().splitlines()
    except OSError as exc:
        sys.stderr.write("inventory_laws.py: cannot read inputs: %s\n" % exc)
        return 2

    laws_imports = parse_imports(laws_lines)
    laws = parse_laws(laws_lines)
    proofs = parse_proofs(proofs_lines)
    vector_defs = parse_vector_defs(vectors_lines)
    aliases = [entry["alias"] for entry in laws_imports]

    problems = []
    law_names = [law["name"] for law in laws]
    seen = {}
    for name in law_names:
        seen[name] = seen.get(name, 0) + 1
    for name, count in sorted(seen.items()):
        if count > 1:
            problems.append("duplicate law declaration: %s (%d)" % (name, count))

    entries = []
    for law in laws:
        name = law["name"]
        proof = proofs.get(name)
        prop_core = proposition_core(law["proposition"])
        is_self_eq, eq_pair = self_equality(prop_core)
        modules = law_modules(law["proposition"], aliases)
        backends = []
        unknown_modules = []
        for module in modules:
            record = MODULE_BACKEND.get(module)
            if record is None:
                unknown_modules.append(module)
            else:
                backends.append(record[0])
        if unknown_modules:
            problems.append("law %s references unclassified module(s): %s" % (name, ", ".join(unknown_modules)))
        backend = sorted(set(backends)) if backends else ["self-contained"]
        scope = "closed" if not law["parameters"] and not law["exs"] else "parameterized"
        flags = []
        if is_self_eq:
            flags.append("self-equality-only")
            if "deterministic" in (name + " " + law["comment"]).lower():
                flags.append("self-equality-only-determinism")
        if re.search(r"\bRETIRED\b", law["comment"]):
            flags.append("stale-comment")
        if name in KERNEL_OUTCOMES and KERNEL_OUTCOMES[name]["outcome"] == "fuel-exceeded":
            flags.append("kernel-fuel-exceeded")
        kernel = KERNEL_OUTCOMES.get(name, {"outcome": "not-recorded", "source": None})
        conformance_refs = []
        for vector_name, law_refs in CONFORMANCE_REFS.items():
            if name in law_refs and vector_name in vector_defs:
                conformance_refs.append({
                    "vector": vector_name,
                    "vector_def_line": vector_defs[vector_name]["def_line"],
                    "relation": "same-vector",
                })
        entries.append({
            "name": name,
            "file": law["file"],
            "law_line": law["law_line"],
            "comment": law["comment"],
            "scope": scope,
            "parameters": law["parameters"],
            "exs": law["exs"],
            "where": law["where"],
            "proposition": law["proposition"],
            "proof": ({
                "status": "present",
                "file": proof["file"],
                "proof_line": proof["proof_line"],
                "form": proof["form"],
                "proof_body_lines": proof["proof_body_lines"],
                "rewrite_markers": proof["rewrite_markers"],
                "law_refs": proof["law_refs"],
            } if proof else {
                "status": "open",
                "file": None,
                "proof_line": None,
                "form": None,
                "proof_body_lines": None,
                "rewrite_markers": None,
                "law_refs": [],
            }),
            "referenced_modules": modules,
            "backend": backend,
            "kernel_status": kernel["outcome"],
            "kernel_source": kernel["source"],
            "conformance_refs": conformance_refs,
            "review_flags": flags,
        })

    open_laws = [entry["name"] for entry in entries if entry["proof"]["status"] == "open"]

    # Baseline accounting (wired through git; degradable, never silent).
    baseline = {"ref": None if args.no_baseline else args.baseline_ref, "status": "skipped"}
    if not args.no_baseline:
        try:
            show = subprocess.run(
                ["git", "show", "%s:LAWS.bend" % args.baseline_ref],
                cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                check=True,
            )
            baseline_laws = parse_laws(show.stdout.decode("utf-8").splitlines())
            baseline_names = [law["name"] for law in baseline_laws]
            added = sorted(set(law_names) - set(baseline_names))
            removed = sorted(set(baseline_names) - set(law_names))
            baseline = {
                "ref": args.baseline_ref,
                "status": "checked",
                "baseline_law_count": len(baseline_names),
                "current_law_count": len(law_names),
                "added_since_baseline": added,
                "missing_vs_baseline": removed,
            }
            if removed:
                problems.append("baseline law(s) missing from current LAWS.bend: %s" % ", ".join(removed))
        except (subprocess.CalledProcessError, FileNotFoundError, OSError) as exc:
            baseline = {"ref": args.baseline_ref, "status": "unavailable", "error": str(exc)}

    self_eq_count = sum(1 for entry in entries if "self-equality-only" in entry["review_flags"])
    flag_counts = {}
    for entry in entries:
        for flag in entry["review_flags"]:
            flag_counts[flag] = flag_counts.get(flag, 0) + 1

    report = {
        "tool": TOOL,
        "inputs": {
            "LAWS.bend": {"sha256": sha256_file(laws_path), "bytes": os.path.getsize(laws_path)},
            "PROOF.bend": {"sha256": sha256_file(proofs_path), "bytes": os.path.getsize(proofs_path)},
            "conformance/vectors.bend": {"sha256": sha256_file(vectors_path), "bytes": os.path.getsize(vectors_path)},
        },
        "baseline": baseline,
        "kernel_gate": {
            "status": "advisory",
            "note": (
                "--verdict is advisory until BendTT kernel fuel is fixed (AGENTS.md, 2026-11-10). "
                "Recorded outcomes only; not re-measured by this bead (x200 restored 2026-11-12, "
                "file order keeps bsv_hash_ripemd160_x1000 and bsv_hash_ripemd160_x119 before "
                "bsv_hash_ripemd160_x200, so the recorded stop point is unaffected)."
            ),
            "recorded_outcomes": [
                {"law": name, **outcome} for name, outcome in sorted(KERNEL_OUTCOMES.items())
            ],
        },
        "module_backends": [
            {"alias": alias, "class": record[0], "basis": record[1]}
            for alias, record in sorted(MODULE_BACKEND.items())
        ],
        "discrepancies": DISCREPANCIES,
        "summary": {
            "total_laws": len(entries),
            "proved_laws": len(entries) - len(open_laws),
            "open_laws": open_laws,
            "closed_scope": sum(1 for entry in entries if entry["scope"] == "closed"),
            "parameterized_scope": sum(1 for entry in entries if entry["scope"] == "parameterized"),
            "self_equality_only": self_eq_count,
            "review_flags": flag_counts,
            "kernel_fuel_exceeded": [name for name, k in KERNEL_OUTCOMES.items() if k["outcome"] == "fuel-exceeded"],
            "kernel_reported_passing": [name for name, k in KERNEL_OUTCOMES.items() if k["outcome"] == "reported-passing"],
            "kernel_not_recorded": sum(1 for entry in entries if entry["kernel_status"] == "not-recorded"),
        },
        "laws": entries,
    }

    if problems:
        report["problems"] = problems

    write_report = not args.print_summary or args.out is not None
    if write_report:
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")

    if args.print_summary:
        print("total_laws=%d proof_definitions_present=%d open=%d closed=%d parameterized=%d self_equality_only=%d" % (
            len(entries), len(entries) - len(open_laws), len(open_laws),
            report["summary"]["closed_scope"], report["summary"]["parameterized_scope"],
            self_eq_count))
        print("baseline=%s status=%s" % (baseline["ref"], baseline["status"]))
        if write_report:
            print("wrote %s" % out_path)
        if problems:
            print("Inventory diagnostics: %d (first five below, use --out for full details)" % len(problems))
            for problem in problems[:5]:
                print("  - %s" % problem)

    if args.strict and (problems or open_laws):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
