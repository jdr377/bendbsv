#!/usr/bin/env python3
"""Generate the `mul256` body of pkgs/primitives/fe256.bend.

The field is secp256k1's base field p = 2^256 - 2^32 - 977.  Each 32-bit limb is
split into two 16-bit halves; the 16x16 convolution is exact in U32 (each
16x16 product is < 2^32 and each coefficient sums at most 32 half-products),
then the product is folded three times with

    2^256 = 2^32 + 977 (mod p)

and normalised by one conditional subtraction of p (`add256.normstep`).

Explicit accumulation bounds (checked by --check on every oracle vector and re-derived
by scripts/check_arithmetic_bounds.py via exact integer interval propagation over the
emitted instruction sequence; see pkgs/primitives/fe256_proofs.bend):
  q{i}_{j}   <= (2^16-1)^2                       = 4294836225 < 2^32
  c{m}       <= 32 * 65535                       = 2097120
  t{i}/k{i-1}= c + carry (carry <= 32)           <= 2097152 ; k/d from 16-bit split
  e{i}       <= 65535 + 977*65535 + 65535        = 64158765
  u{i}       <= e + carry (carry <= 979)         <= 64159744 ; f/kk from 16-bit split (kk <= 979)
  g{i}       <= 65535 + 977*65535 + 65535        = 64158765
  w{i}/jj    <= g + carry (carry <= 979) ; h/jj from 16-bit split (jj <= 979); qtop <= 979
  rXd{i}     <= 65535 + 977*979 + 999             (top shrinks each round)
  L{i}       <= 65535 + 65535*65536              = 4294967295 = 2^32-1
  raw        < 2*p                               (assert before the conditional subtraction)

Usage:
  python scripts/gen_fe256.py           # regenerate + self-check, then rewrite the file
  python scripts/gen_fe256.py --check   # self-check only (edge cases + deterministic random oracle,
                                       #  every accumulation bound and the pre-normalization <2p condition)
  python scripts/gen_fe256.py --write   # self-check, then rewrite the marked region
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

P = (1 << 256) - (1 << 32) - 977
M32 = (1 << 32) - 1
M16 = (1 << 16) - 1

BEGIN = "# BEGIN GENERATED mul256 -- scripts/gen_fe256.py; do not edit by hand"
END = "# END GENERATED mul256"

FE256 = Path(__file__).resolve().parent.parent / "pkgs" / "primitives" / "fe256.bend"


class Builder:
    """Emit Bend `+name = (expr)` bindings and evaluate them in Python."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.env: dict[str, int] = {}

    def let(self, name: str, expr: str, py) -> None:
        self.lines.append(f"  +{name} = ({expr})")
        try:
            self.env[name] = py(self.env) & M32
        except KeyError:
            # Rendering mode without an oracle env: emission only, no evaluation.
            pass


def _sum(terms: list[str]) -> str:
    """Fold a list of U32 terms into a left-nested annotated addition expression."""
    if len(terms) == 1:
        return terms[0]
    acc = terms[0]
    for term in terms[1:]:
        acc = f"({acc} + {term} : U32)"
    return acc


def _sum_py(names: list[str]):
    return lambda e: sum(e[n] for n in names)


def build(a_env: dict[str, int] | None = None) -> Builder:
    """Generate (and, with a_env, evaluate) the whole multiplication body."""
    b = Builder()
    b.env.update(a_env or {})

    # --- split 8x32 limbs into 16x16 halves -------------------------------
    al, ah, bl, bh = [], [], [], []
    for i in range(8):
        al.append(f"al{i}")
        b.let(f"al{i}", f"U32.and(a{i}, 65535)", lambda e, i=i: e[f"a{i}"] & M16)
        ah.append(f"ah{i}")
        b.let(f"ah{i}", f"U32.shrn(a{i}, 16n)", lambda e, i=i: e[f"a{i}"] >> 16)
        bl.append(f"bl{i}")
        b.let(f"bl{i}", f"U32.and(b{i}, 65535)", lambda e, i=i: e[f"b{i}"] & M16)
        bh.append(f"bh{i}")
        b.let(f"bh{i}", f"U32.shrn(b{i}, 16n)", lambda e, i=i: e[f"b{i}"] >> 16)

    A = [x for pair in zip(al, ah) for x in pair]  # A[2i]=low, A[2i+1]=high
    B = [x for pair in zip(bl, bh) for x in pair]

    # --- 16x16 convolution, split into 32 coefficient slots ---------------
    for i in range(16):
        for j in range(16):
            name = f"q{i}_{j}"
            b.let(name, f"{A[i]} * {B[j]} : U32", lambda e, i=i, j=j: e[A[i]] * e[B[j]])

    for m in range(32):
        lo = [f"U32.and(q{i}_{m - i}, 65535)" for i in range(16) if 0 <= m - i < 16]
        hi = [
            f"U32.shrn(q{i}_{m - 1 - i}, 16n)"
            for i in range(16)
            if 0 <= m - 1 - i < 16
        ]
        terms = lo + hi
        py_terms = [f"q{i}_{m - i}" for i in range(16) if 0 <= m - i < 16]
        py_terms += [f"q{i}_{m - 1 - i}" for i in range(16) if 0 <= m - 1 - i < 16]
        b.let(f"c{m}", _sum(terms),
              lambda e, m=m: (
                  sum(e[f"q{i}_{m - i}"] & M16 for i in range(16) if 0 <= m - i < 16)
                  + sum(e[f"q{i}_{m - 1 - i}"] >> 16 for i in range(16) if 0 <= m - 1 - i < 16)
              ))

    # --- carry pass: 32 slots of 16 bits ----------------------------------
    for i in range(32):
        if i == 0:
            b.let("t0", "c0 : U32", lambda e: e["c0"])
        else:
            b.let(f"t{i}", f"c{i} + k{i - 1} : U32",
                  lambda e, i=i: e[f"c{i}"] + e[f"k{i - 1}"])
        b.let(f"d{i}", f"U32.and(t{i}, 65535)", lambda e, i=i: e[f"t{i}"] & M16)
        b.let(f"k{i}", f"U32.shrn(t{i}, 16n)", lambda e, i=i: e[f"t{i}"] >> 16)

    # --- fold 1: d16..d31 * 2^256 -> 977*d at digit-16 + d at digit-14 ----
    for i in range(18):
        terms = []
        if i < 16:
            terms.append(f"d{i}")
            terms.append(f"(977 * d{16 + i} : U32)")
        if i >= 2:
            terms.append(f"d{16 + i - 2}")
        b.let(f"e{i}", _sum(terms),
              lambda e, i=i: (
                  (e[f"d{i}"] if i < 16 else 0)
                  + (977 * e[f"d{16 + i}"] if i < 16 else 0)
                  + (e[f"d{16 + i - 2}"] if i >= 2 else 0)
              ))

    # --- carry pass over 19 digits ---------------------------------------
    for i in range(19):
        src = f"e{i}" if i < 18 else "0"
        if i == 0:
            b.let("u0", f"{src} : U32", lambda e: e["e0"])
        else:
            b.let(f"u{i}", f"{src} + kk{i - 1} : U32",
                  lambda e, i=i, src=src: (e[src] if src != "0" else 0) + e[f"kk{i - 1}"])
        b.let(f"f{i}", f"U32.and(u{i}, 65535)", lambda e, i=i: e[f"u{i}"] & M16)
        b.let(f"kk{i}", f"U32.shrn(u{i}, 16n)", lambda e, i=i: e[f"u{i}"] >> 16)

    # --- fold 2: f16..f18 ------------------------------------------------
    for i in range(16):
        terms = [f"f{i}"]
        if 16 + i < 19:
            terms.append(f"(977 * f{16 + i} : U32)")
        if i >= 2 and 16 + i - 2 < 19:
            terms.append(f"f{16 + i - 2}")
        b.let(f"g{i}", _sum(terms),
              lambda e, i=i: (
                  e[f"f{i}"]
                  + (977 * e[f"f{16 + i}"] if 16 + i < 19 else 0)
                  + (e[f"f{16 + i - 2}"] if i >= 2 and 16 + i - 2 < 19 else 0)
              ))

    # --- carry pass over 16 digits, keep the top carry --------------------
    for i in range(16):
        if i == 0:
            b.let("w0", "g0 : U32", lambda e: e["g0"])
        else:
            b.let(f"w{i}", f"g{i} + jj{i - 1} : U32",
                  lambda e, i=i: e[f"g{i}"] + e[f"jj{i - 1}"])
        b.let(f"h{i}", f"U32.and(w{i}, 65535)", lambda e, i=i: e[f"w{i}"] & M16)
        b.let(f"jj{i}", f"U32.shrn(w{i}, 16n)", lambda e, i=i: e[f"w{i}"] >> 16)
    b.let("qtop", "jj15 : U32", lambda e: e["jj15"])

    # --- fold the top carry until it is provably zero (3 folds) -----------
    digits = [f"h{i}" for i in range(16)]
    top = "qtop"
    for round_no in range(3):
        new_digits = []
        carry = None
        for i in range(16):
            terms = [digits[i]]
            if i == 0:
                terms.append(f"(977 * {top} : U32)")
            if i == 2:
                terms.append(top)
            if carry is not None:
                terms.append(carry)
            raw = f"r{round_no}d{i}"
            b.let(raw, _sum(terms),
                  lambda e, i=i, digits=digits, top=top, carry=carry: (
                      e[digits[i]]
                      + (977 * e[top] if i == 0 else 0)
                      + (e[top] if i == 2 else 0)
                      + (e[carry] if carry is not None else 0)
                  ))
            b.let(f"z{round_no}d{i}", f"U32.and({raw}, 65535)",
                  lambda e, raw=raw: e[raw] & M16)
            carry = f"r{round_no}c{i}"
            b.let(carry, f"U32.shrn({raw}, 16n)", lambda e, raw=raw: e[raw] >> 16)
            new_digits.append(f"z{round_no}d{i}")
        digits = new_digits
        top = carry

    # --- assemble 8x32 limbs ---------------------------------------------
    for i in range(8):
        b.let(f"L{i}",
              f"{digits[2 * i]} + {digits[2 * i + 1]} * 65536 : U32",
              lambda e, i=i, digits=digits: e[digits[2 * i]] + e[digits[2 * i + 1]] * 65536)

    return b


def assert_bounds(env: dict[str, int]) -> None:
    """Every accumulation bound in the reduction chain (see module docstring)."""
    for i in range(16):
        for j in range(16):
            assert env[f"q{i}_{j}"] <= M16 * M16, f"q{i}_{j} bound violated"
    for m in range(32):
        assert env[f"c{m}"] <= 32 * M16, f"c{m} bound violated"
    for i in range(32):
        assert env[f"d{i}"] <= M16, f"d{i} bound violated"
        assert env[f"k{i}"] <= 32, f"k{i} bound violated"
    for i in range(18):
        assert env[f"e{i}"] <= 64158765, f"e{i} bound violated"
    for i in range(19):
        assert env[f"f{i}"] <= M16, f"f{i} bound violated"
        assert env[f"kk{i}"] <= 979, f"kk{i} bound violated"
        assert env[f"u{i}"] <= 64159744, f"u{i} bound violated"
    for i in range(16):
        assert env[f"g{i}"] <= 64158765, f"g{i} bound violated"
        assert env[f"w{i}"] <= 64159744, f"w{i} bound violated"
        assert env[f"h{i}"] <= M16, f"h{i} bound violated"
        assert env[f"jj{i}"] <= 979, f"jj{i} bound violated"
    assert env["qtop"] <= 979, "qtop bound violated"
    for round_no in range(3):
        for i in range(16):
            assert env[f"r{round_no}d{i}"] < 1100000, f"r{round_no}d{i} bound violated"
    for i in range(8):
        assert env[f"L{i}"] <= M32, f"L{i} bound violated"
    raw = sum(env[f"L{i}"] << (32 * i) for i in range(8))
    assert raw < 2 * P, f"pre-normalization value not < 2p: {raw:x}"


def emulate(a: int, b: int) -> tuple[int, int]:
    """Run the generated operation sequence on one pair, return (raw, canonical)."""
    env = {f"a{i}": (a >> (32 * i)) & M32 for i in range(8)}
    env.update({f"b{i}": (b >> (32 * i)) & M32 for i in range(8)})
    gen = build(env)
    assert_bounds(gen.env)
    raw = sum(gen.env[f"L{i}"] << (32 * i) for i in range(8))
    canon = raw - P if raw >= P else raw
    return raw, canon


def self_check() -> None:
    rng = random.Random(0x5EC256)
    edges = [0, 1, 2, 3, 7, 977, (1 << 32) - 1, 1 << 32, (1 << 255), P - 1, P - 2]
    vectors = [(x, y) for x in edges for y in edges]
    vectors += [(rng.randrange(P), rng.randrange(P)) for _ in range(200)]
    for a, b in vectors:
        raw, canon = emulate(a, b)
        assert raw < 2 * P, f"raw product not < 2p for {a:x}*{b:x}"
        assert canon == (a * b) % P, f"mul mismatch for {a:x}*{b:x}: got {canon:x}, want {(a * b) % P:x}"
    print(f"gen_fe256 self-check OK ({len(vectors)} vectors)")


def render() -> str:
    body = build().lines
    inner = "\n".join(body)
    return (
        f"{BEGIN}\n"
        f"def mul256(a: Fe256, b: Fe256) -> Fe256:\n"
        f"  match a:\n"
        f"    case Fe256{{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7}}:\n"
        f"      match b:\n"
        f"        case Fe256{{+b0, +b1, +b2, +b3, +b4, +b5, +b6, +b7}}:\n"
        f"{inner}\n"
        f"          add256.normstep(Fe256{{L0, L1, L2, L3, L4, L5, L6, L7}})\n"
        f"{END}\n"
    )


def write() -> None:
    text = FE256.read_text(encoding="utf-8")
    begin = text.index(BEGIN)
    end = text.index(END) + len(END) + 1
    FE256.write_text(text[:begin] + render() + text[end:], encoding="utf-8")
    print(f"wrote {FE256}")


def main() -> int:
    if "--check" in sys.argv:
        self_check()
        return 0
    self_check()
    write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
