#!/usr/bin/env python3
"""
Interval bound checker for the EMITTED arithmetic regions.

    scripts/check_arithmetic_bounds.py [--self-test] [--report PATH]

Scope (bsv-plan-field-bound-checks):
  * pkgs/primitives/fe256.bend    region between BEGIN/END GENERATED mul256
                                  (the p backend; pseudo-Mersenne p = 2^256-2^32-977)
  * pkgs/crypto/scalar256.bend    region between BEGIN/END GENERATED mont256s
                                  (the n backend; secp256k1 group order n)

What it does:
  1. Extracts the committed generated regions (verbatim, from the module files).
  2. Verifies regeneration is byte-identical: scripts/gen_fe256.render() and
     scripts/gen_scalar256.render() must reproduce the committed text exactly.
  3. Parses every `+name = (expr)` instruction in emission order and evaluates
     it with EXACT integer interval arithmetic (non-negative; no wrapping) over
     the emitted dependency graph. U32.and / U32.shrn are modelled exactly.
  4. Reports, per module (p-fold and n-CIOS sections SEPARATELY), every temporary's
     interval. HARD FAIL criterion: any temporary whose upper bound reaches its
     storage width (2^32). Named ceilings from the proof ledgers are reported as
     informational assertions and must also pass.
  5. Executes the retained deterministic boundary corpus
     conformance/fixtures/arithmetic-bounds/boundaries.jsonl through the same
     operation sequences (Python-bigint oracle, via the generators' own emulate
     functions) and prints oracle PASS/FAIL per corpus vector.
  6. `--self-test` mutates a COPY and demonstrates that a carry-bound claim
     mutation and an emitted-instruction mutation are both detected (exit 1).

Honesty notes (kept in the report):
  * The check covers the EMITTED (generated) instruction sequence only.
    Hand-written Bend (add256.normstep, cond_sub_n, the fold helpers) is out
    of scope for interval analysis; it is covered by the module's laws/proofs
    and the generator oracles, not by this script.
  * raw < 2p (fe256) and V < 2n (scalar256) are NOT interval-provable; they are
    generator-oracle assertions (CERT) and are reported here as ORACLE-backed
    conditions that remain open proof obligations.
  * Interval checks are separate from Bend general proofs; no proof is claimed
    by this tool beyond the emitted-code bounds.

Determinism: no randomness anywhere in this script; the corpus is pinned, and
the verdict output lists every temporary with its interval.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FE256 = REPO / "pkgs" / "primitives" / "fe256.bend"
SCALAR256 = REPO / "pkgs" / "crypto" / "scalar256.bend"
CORPUS = REPO / "conformance" / "fixtures" / "arithmetic-bounds" / "boundaries.jsonl"
MBITS = 0xFFFFFFFF

# ---------- region extraction ----------

def extract_region(text: str, begin: str, end: str) -> str:
    i = text.index(begin)
    j = text.index(end) + len(end)
    return text[i:j]


def emitted_instructions(region: str) -> list[tuple[str, str]]:
    """Parse `+name = (expr)` lines from emission order."""
    instrs: list[tuple[str, str]] = []
    for raw in region.splitlines():
        line = raw.rstrip()
        m = re.match(r"^\s*\+([A-Za-z0-9_]+)\s*=\s*\((.*)\)\s*$", line)
        if m:
            instrs.append((m.group(1), m.group(2)))
    return instrs


def scalar_instructions(region: str) -> list[tuple[str, str]]:
    """Inline the committed generic row at each of the 15 scalar call sites."""
    first, subsequent = region.split("def cios_next_row(", 1)
    step, finish = subsequent.split("def cios_finish(", 1)
    def slots(prefix, indices):
        return ", ".join(f"{prefix}{j}" for j in indices)

    carry = range(1, 18)
    limbs = range(16)
    accumulator = slots("t", range(17))
    first_result = "RowState{" + slots("v0_", carry) + "}"
    step_result = "RowState{" + slots("v1_", carry) + "}"
    first_match = "case Scalar256{" + slots("+a", limbs) + "}:"
    step_match = "case RowState{" + slots("+v0_", carry) + "} Scalar256{" + slots("+a", limbs) + "}:"
    if (not first.rstrip().endswith(first_result) or first_match not in first or
            not step.rstrip().endswith(step_result) or step_match not in step or
            "case RowState{" + accumulator + "}:" not in finish or
            f"cond_sub_n({accumulator})" not in finish or
            "case Scalar256{" + slots("b", limbs) + "}:" not in finish or
            "st0 = cios_first_row(a, b0)" not in finish or "cios_finish(st15)" not in finish):
        raise ValueError("unexpected CIOS limb or carry wiring")
    calls = re.findall(r"^\s*st(\d+) = cios_next_row\(st(\d+), a, b(\d+)\)$",
                       finish, re.MULTILINE)
    if [(int(i), int(prev), int(b)) for i, prev, b in calls] != [
        (i, i - 1, i) for i in range(1, 16)
    ]:
        raise ValueError("unexpected scalar row call sequence")
    instructions = emitted_instructions(first)
    template = emitted_instructions(step)
    # v0_j comes from the preceding row. Map b1 and the row-1 temporary
    # names to this iteration while preserving the multiplicand a0..a15.
    row_index = re.compile(r"\b([vqtskrudwhmb])([01])(?=_|\b)")
    for i in range(1, 16):
        def rename(match):
            return f"{match[1]}{i - 1 + int(match[2])}"
        instructions.extend((row_index.sub(rename, name), row_index.sub(rename, expr))
                            for name, expr in template)
    return instructions


# ---------- interval arithmetic ----------

class Interval(tuple):
    pass


class Env:
    def __init__(self) -> None:
        self.bounds: dict[str, tuple[int, int]] = {}

    def set(self, name: str, lo: int, hi: int) -> None:
        self.bounds[name] = (lo, hi)

    def get(self, name: str) -> tuple[int, int]:
        if name not in self.bounds:
            raise KeyError(f"unbound identifier in emitted text: {name}")
        return self.bounds[name]


def transform(expr: str) -> str:
    s = expr.replace("U32.and", "U32_and").replace("U32.shrn", "U32_shrn")
    s = re.sub(r"\s*:\s*U32\)", ")", s)
    s = re.sub(r"\s*:\s*U32\s*$", "", s)
    s = re.sub(r"(\d+)n\b", r"\1", s)
    return s


class Eval(ast.NodeVisitor):
    def __init__(self, env: Env) -> None:
        self.env = env

    def visit_Expression(self, node):
        return self.visit(node.body)

    def visit_Name(self, node):
        return self.env.get(node.id)

    def visit_Constant(self, node):
        if not isinstance(node.value, int):
            raise ValueError(f"non-integer constant in emitted text: {node.value!r}")
        return (node.value, node.value)

    def visit_BinOp(self, node):
        l, r = self.visit(node.left), self.visit(node.right)
        if isinstance(node.op, ast.Add):
            return (l[0] + r[0], l[1] + r[1])
        if isinstance(node.op, ast.Mult):
            return (l[0] * r[0], l[1] * r[1])
        if isinstance(node.op, ast.Sub):
            return (l[0] - r[1], l[1] - r[0])
        raise ValueError(f"unsupported operator {type(node.op).__name__} in emitted text")

    def visit_UnaryOp(self, node):
        v = self.visit(node.operand)
        if isinstance(node.op, ast.UAdd):
            return v
        if isinstance(node.op, ast.USub):
            return (-v[1], -v[0])
        raise ValueError(f"unsupported unary operator {type(node.op).__name__} in emitted text")

    def visit_Call(self, node):
        fn = node.func
        if isinstance(fn, ast.Name):
            args = [self.visit(a) for a in node.args]
            if fn.id == "U32_and":
                (xlo, xhi), (mask_lo, mask_hi) = args
                if mask_lo != mask_hi or mask_hi < 0:
                    raise ValueError(f"U32.and mask is not a literal: {args}")
                return (0, min(xhi, mask_hi))
            if fn.id == "U32_shrn":
                (xlo, xhi), (k_lo, k_hi) = args
                if k_lo != k_hi:
                    raise ValueError(f"U32.shrn shift is not a literal: {args}")
                return (xlo >> k_lo, xhi >> k_lo)
        raise ValueError(f"unsupported call in emitted text: {ast.dump(node)}")


def interval_of(expr: str, env: Env) -> tuple[int, int]:
    tree = ast.parse(transform(expr), mode="eval")
    return Eval(env).visit_Expression(tree)


def input_env(names: dict[str, tuple[int, int]]) -> Env:
    env = Env()
    for name, (lo, hi) in names.items():
        env.set(name, lo, hi)
    return env


def limb_inputs(prefix: str, n: int, width: int = 32) -> dict[str, tuple[int, int]]:
    return {f"{prefix}{i}": (0, (1 << width) - 1) for i in range(n)}


# ---------- named ceilings (from the proof ledgers) ----------

# Named ceilings (from the proof ledgers). Each entry binds a regex over the
# emitted temporary names to its true arithmetic ceiling (tighter than or equal
# to the storage width). All are asserted by this check.
FE_NAMED = [
    (re.compile(r"^e\d+$"), 64158765, "e* (fold-1 digit sums)"),
    (re.compile(r"^g\d+$"), 64158765, "g* (fold-2 digit sums)"),
    (re.compile(r"^u\d+$"), 64159744, "u* (carry pass over e)"),
    (re.compile(r"^w\d+$"), 64159744, "w* (carry pass over g)"),
    (re.compile(r"^c\d+$"), 2097120, "c* (column halves + carries)"),
    (re.compile(r"^t\d+$"), 2097152, "t* (c + k)"),
    (re.compile(r"^(al|ah|bl|bh)\d+$"), 65535, "half-limbs"),
    (re.compile(r"^q\d+_\d+$"), 4294836225, "q* (16x16 products)"),
    (re.compile(r"^(d|f|h)\d+$"), 65535, "low halves"),
    (re.compile(r"^kk\d+$"), 979, "kk* (carry over e)"),
    (re.compile(r"^jj\d+$"), 979, "jj* (carry over g)"),
    (re.compile(r"^k\d+$"), 32, "k* (carry over c)"),
    (re.compile(r"^qtop$"), 979, "qtop (top carry)"),
]
SC_NAMED = [
    (re.compile(r"^[tu]\d+_\d+$"), 4294967295, "t*/u* (carry chains; slot-16 temps handled separately)"),
    (re.compile(r"^[qr]\d+_\d+$"), 4294836225, "q*/r* (products)"),
    (re.compile(r"^[kswv]\d+_\d+$"), 65535, "k/w/v/s low/high halves"),
    (re.compile(r"^[tu]\d+_16$"), 131070, "t{i}_16 / u{i}_16 (slot-16 fold)"),
    (re.compile(r"^[sv]\d+_17$"), 2, "s{i}_17 / v{i}_17 (slot-17 fold)"),
    (re.compile(r"^m\d+$"), 65535, "m* (correction digit)"),
]


def fmt(v: int) -> str:
    return f"{v:#x}" if v > 0xFFFF else str(v)


def check_module(label: str, region: str, inputs: dict[str, tuple[int, int]],
                 named: list[tuple[str, int, str]], verbose: bool = False) -> tuple[list[str], bool]:
    env = input_env(inputs)
    lines: list[str] = []
    try:
        instrs = scalar_instructions(region) if label == "scalar256" else emitted_instructions(region)
    except ValueError as exc:
        return [f"    FAIL {label}: {exc}"], False
    if not instrs:
        lines.append("    NO INSTRUCTIONS PARSED -- emitted region not found or empty")
        return lines, False
    ok = True
    worst_hi = 0
    worst_name = ""
    n_fail = 0
    for name, expr in instrs:
        try:
            lo, hi = interval_of(expr, env)
        except (ValueError, KeyError) as exc:
            lines.append(f"    FAIL {name}: cannot interval-evaluate {expr!r}: {exc}")
            ok = False
            n_fail += 1
            env.set(name, 0, MBITS)
            continue
        env.set(name, lo, hi)
        if hi >= (1 << 32):
            lines.append(f"    FAIL {name}: interval upper bound {hi} reaches storage width (2^32)")
            ok = False
            n_fail += 1
        if hi > worst_hi:
            worst_hi, worst_name = hi, name
    if verbose:
        for k in sorted(env.bounds, key=lambda x: (x[0], int(x[1:] or 0), x)):
            lo, hi = env.bounds[k]
            status = "ok " if hi < (1 << 32) else "FAIL"
            lines.append(f"    [{status}] {k:<12} in [{lo}, {hi}]")
    lines.append(f"    instructions checked: {len(instrs)}; worst upper bound {worst_hi} ({worst_name}); storage-width violations: {n_fail}")
    for pattern, bound_i, what in named:
        keys = [k for k in env.bounds if pattern.match(k)]
        if not keys:
            lines.append(f"    FAIL named ceiling {what}: NO emitted temporary matches {pattern.pattern}")
            ok = False
            continue
        worst = max(env.bounds[k][1] for k in keys)
        ceiling_ok = worst <= bound_i
        status = "ok " if ceiling_ok else "FAIL"
        if not ceiling_ok:
            ok = False
        lines.append(f"    [{status}] named ceiling {what:<52} <= {bound_i}  (worst {worst})")
    return lines, ok


def splice_check() -> tuple[list[str], bool]:
    """Regeneration must be byte-identical to the committed regions."""
    sys.path.insert(0, str(REPO / "scripts"))
    import gen_fe256, gen_scalar256  # noqa: E402

    def fe_region() -> str:
        return extract_region(FE256.read_text(encoding="utf-8"), gen_fe256.BEGIN, gen_fe256.END)

    def sc_region() -> str:
        return extract_region(SCALAR256.read_text(encoding="utf-8"), gen_scalar256.BEGIN, gen_scalar256.END)

    out: list[str] = []
    ok = True
    fe_ok = gen_fe256.render() in FE256.read_text(encoding="utf-8")
    sc_ok = gen_scalar256.render() in SCALAR256.read_text(encoding="utf-8")
    out.append(f"    [{'ok ' if fe_ok else 'FAIL'}] regeneration splice == committed fe256 region")
    out.append(f"    [{'ok ' if sc_ok else 'FAIL'}] regeneration splice == committed scalar256 region")
    return out, fe_ok and sc_ok


def corpus_check() -> tuple[list[str], bool]:
    """Run the retained deterministic corpus through the generators' oracles."""
    sys.path.insert(0, str(REPO / "scripts"))
    import gen_fe256, gen_scalar256  # noqa: E402

    out: list[str] = []
    if not CORPUS.exists():
        out.append(f"    FAIL corpus missing: {CORPUS}")
        return out, False
    ok = True
    n = 0
    for raw in CORPUS.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        obj = json.loads(line)
        n += 1
        kind, a_hex, b_hex = obj["kind"], obj["a"], obj["b"]
        note = obj.get("note", "")
        a, b = int(a_hex, 16), int(b_hex, 16)
        try:
            if kind == "fe256":
                _, canon = gen_fe256.emulate(a, b)
                ok_pair = canon == (a * b) % gen_fe256.P
            elif kind == "scalar256":
                ok_pair = gen_scalar256.mul_mod(a, b) == (a * b) % gen_scalar256.N
            else:
                raise ValueError(f"unknown corpus kind {kind!r}")
        except Exception as exc:  # noqa: BLE001 - corrupt corpus must be loud
            out.append(f"    FAIL {kind} {a_hex[:8]}x{b_hex[:8]}: {exc}")
            ok = False
            continue
        if not ok_pair:
            out.append(f"    FAIL {kind} {a_hex[:8]}x{b_hex[:8]}: {note}")
            ok = False
    out.append(f"    corpus: {n} vectors executed, all oracle checks {'pass' if ok else 'FAIL (see above)'}")
    return out, ok


def self_test() -> int:
    """Detect a carry-bound claim mutation and an emitted-instruction mutation."""
    failures: list[str] = []

    # 1. unmodified committed regions pass the hard storage-width criterion
    fe_text = FE256.read_text(encoding="utf-8")
    sc_text = SCALAR256.read_text(encoding="utf-8")
    fe_region = extract_region(fe_text, "# BEGIN GENERATED mul256", "# END GENERATED mul256")
    sc_region = extract_region(sc_text, "# BEGIN GENERATED mont256s", "# END GENERATED mont256s")
    _, fe_ok = check_module("fe256", fe_region, limb_inputs("a", 8, 32) | limb_inputs("b", 8, 32), FE_NAMED)
    if not fe_ok:
        failures.append("unmodified fe256 region failed the storage-width check (self-test 1)")

    # 2. emitted-instruction mutation: widen an input half-limb mask -> half-limb
    #    named ceiling must trip
    mutated = fe_region.replace("U32.and(a0, 65535)", "U32.and(a0, 262143)", 1)
    _, ok2 = check_module("fe256", mutated, limb_inputs("a", 8, 32) | limb_inputs("b", 8, 32), FE_NAMED)
    if ok2:
        failures.append("emitted-instruction mutation (input half-limb mask) was NOT detected (self-test 2)")

    # 2b. carry-bound claim mutation: change the p fold coefficient in e -> e*
    #     named ceiling must trip
    mutated = fe_region.replace("977 * d16", "1000 * d16", 1)
    if mutated == fe_region:
        failures.append("could not construct p-fold mutation")
    else:
        _, ok2b = check_module("fe256", mutated, limb_inputs("a", 8, 32) | limb_inputs("b", 8, 32), FE_NAMED)
        if ok2b:
            failures.append("p-fold coefficient mutation was NOT detected (self-test 2b)")

    # 3. regeneration mutation: any edit inside the region must break the splice compare
    mutated3 = sc_region.replace("a0 * b0", "a0 * b1", 1)
    if mutated3 == sc_region:
        # 8 limbs: a0 * b0 always exists
        failures.append("could not construct splice mutation")
    else:
        region_in_module = sc_region
        patched = sc_text.replace(region_in_module, mutated3, 1)
        tmp = REPO / ".scratch" / "bounds_mutation_tmp.bend"
        tmp.write_text(patched, encoding="utf-8")
        try:
            sys.path.insert(0, str(REPO / "scripts"))
            import gen_scalar256  # noqa: E402

            if gen_scalar256.render() in patched:
                failures.append("mutated emitted instruction was NOT detected by splice compare (self-test 3)")
        finally:
            tmp.unlink(missing_ok=True)

    # 4. scalar module unmodified passes
    sc_lines, sc_ok = check_module("scalar256", sc_region,
                                   limb_inputs("a", 16, 16) | limb_inputs("b", 16, 16),
                                   SC_NAMED, False)
    if not sc_ok:
        failures.append("unmodified scalar256 region failed the storage-width check (self-test 4)")

    # The repeated step and its connections must both be read from the file.
    for original, altered in [
        ("a0 * b1 : U32", "(a0 * b1 : U32) * 2 : U32"),
        ("RowState{v1_1, v1_2,", "RowState{v1_2, v1_1,"),
        ("st15 = cios_next_row(st14, a, b15)", "st15 = cios_next_row(st13, a, b15)"),
    ]:
        mutated = sc_region.replace(original, altered, 1)
        _, accepted = check_module("scalar256", mutated,
                                   limb_inputs("a", 16, 16) | limb_inputs("b", 16, 16), SC_NAMED)
        if accepted:
            failures.append(f"scalar mutation was not detected: {altered}")

    if failures:
        for f in failures:
            print(f"SELF-TEST FAIL {f}")
        return 1
    print("self-test: PASS (storage-width clean on committed text; carry-bound and emitted-instruction mutations detected)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--report", type=Path, default=None)
    ap.add_argument("--verbose", action="store_true",
                    help="dump every temporary interval (default prints summary lines only)")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    sections: list[str] = []
    overall = True

    def emit(lines: list[str]) -> None:
        sections.extend(lines)

    splice_lines, splice_ok = splice_check()
    emit(["== regeneration identity (committed bytes == generator output) =="] + splice_lines)
    overall = overall and splice_ok

    fe_region = extract_region(FE256.read_text(encoding="utf-8"),
                               "# BEGIN GENERATED mul256", "# END GENERATED mul256")
    fe_lines, fe_ok = check_module("fe256", fe_region,
                                   limb_inputs("a", 8, 32) | limb_inputs("b", 8, 32),
                                   FE_NAMED, args.verbose)
    emit(["", "== p-fold (fe256, mul256, pseudo-Mersenne p = 2^256-2^32-977) =="] + fe_lines)
    overall = overall and fe_ok

    sc_region = extract_region(SCALAR256.read_text(encoding="utf-8"),
                               "# BEGIN GENERATED mont256s", "# END GENERATED mont256s")
    sc_lines, sc_ok = check_module("scalar256", sc_region,
                                   limb_inputs("a", 16, 16) | limb_inputs("b", 16, 16),
                                   SC_NAMED, args.verbose)
    emit(["", "== n-CIOS (scalar256, mont256s, group order n) =="] + sc_lines)
    overall = overall and sc_ok

    corpus_lines, corpus_ok = corpus_check()
    emit(["", "== retained boundary corpus (deterministic) =="] + corpus_lines)
    overall = overall and corpus_ok

    emit(["", "== verdict ==",
          "interval check covers the EMITTED (generated) instruction sequence only;",
          "hand-written fold/normstep/cond_sub_n stay under module laws and generator oracles.",
          "raw < 2p (fe256) and V < 2n (scalar256) are generator-oracle assertions (CERT),",
          "not interval-provable here; both remain open proof obligations in the ledgers.",
          f"VERDICT: {'PASS' if overall else 'FAIL'}"])

    report = "\n".join(sections)
    print(report)
    if args.report is not None:
        Path(args.report).write_text(report + "\n", encoding="utf-8", newline="\n")
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
