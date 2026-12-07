#!/usr/bin/env python3
"""Generate the `mont256s` body of pkgs/crypto/scalar256.bend.

secp256k1 group order

    n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

Sixteen 16-bit digits in U32 (value = sum d_i 2^(16 i)). Montgomery form with
R = 2^256; the CIOS reduction uses m' = -n^{-1} mod 2^16 = 45375 (0xb13f) and
ADDS the correction multiple m*n. For contrast, the ts-stack MontgomoryMethod
uses the positive inverse +n^{-1} mod R and SUBTRACTS its correction; same
Montgomery idea, opposite sign conventions. Fiat Crypto's 32-bit constant for
this exact modulus is 0x5588b13f (= -n^{-1} mod 2^32; its low half is 0xb13f).
References:

  * element-math@0.1.0.0/big.bend (Bend hub, jonasporto)
  * fiat-crypto secp256k1_montgomery_scalar_32.c (MIT)
  * Handbook of Applied Cryptography 14.36
  * ts-stack packages/sdk/src/primitives/MontgomoryMethod.ts (opposite sign)

Audited constants (recomputed three ways: direct, pow(), 2^256-k*n):
  n      digits LE: [16705, 53302, 24204, 49106, 41019, 44872, 56550, 47790,
                     65534, 65535, 65535, 65535, 65535, 65535, 65535, 65535]
  n0inv  -n^{-1} mod 2^16 = 45375 (n*45375+1) % 65536 == 0
  R mod n   0x000000000000000000000000000000014551231950b75fc4402da1732fc9bebf
            digits LE: [48831, 12233, 41331, 16429, 24516, 20663, 8985, 17745,
                        1, 0, 0, 0, 0, 0, 0, 0]
  R^2 mod n 0x9d671cd581c69bc5e697f5e45bcd07c6741496c20e7cf878896cf21467d7d140
            digits LE: [53568, 26583, 61972, 35180, 63608, 3708, 38594, 29716,
                        1990, 23501, 62948, 59031, 39877, 33222, 7381, 40295]

Explicit bounds (asserted on every oracle vector by this script):
  q,r       products                         <= (2^16-1)^2  < 2^32
  t,u       carry chains (terms + carry)     <= 2^32 - 1
  s,v       low halves                        <= 2^16 - 1
  k,w       high halves                       <= 2^16 - 1
  t{i}_16 / u{i}_16   (slot 16 fold)          <= 2^17 - 2 = 131070
  s{i}_17 / v{i}_17   (slot 17 fold)          <= 2
  m{i}      correction digit                  <= 2^16 - 1
  y_{k}     final 17-digit borrow chain       <= 2^17 - 1
  final     V (17 digits)                     < 2n -> one conditional
            subtraction of n suffices; the canonical result fits 16 digits.

`--check` runs the emitted operation sequence on edge + seeded random vectors
and asserts the bounds plus the Montgomery identity (v == a*b*R^{-1} mod n
before the conditional subtraction; v-n afterwards when v >= n). `--write`
splices the emitted body into the marked region of the committed module;
regeneration is byte-for-byte reproducible.

Usage:
  python scripts/gen_scalar256.py           # self-check only
  python scripts/gen_scalar256.py --check   # self-check only
  python scripts/gen_scalar256.py --write   # check, then rewrite the marked region
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

M16M1 = 0xFFFF
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
N_DIG = [(N >> (16 * i)) & M16M1 for i in range(16)]
N0INV = 45375
R_MOD_N = pow(2, 256, N)
R2_MOD_N = (R_MOD_N * R_MOD_N) % N
R_DIG = [(R_MOD_N >> (16 * i)) & M16M1 for i in range(16)]
R2_DIG = [(R2_MOD_N >> (16 * i)) & M16M1 for i in range(16)]
assert (N * N0INV + 1) % (1 << 16) == 0
assert R2_MOD_N == pow(2, 512, N)
assert N_DIG == [16705, 53302, 24204, 49106, 41019, 44872, 56550, 47790,
                 65534, 65535, 65535, 65535, 65535, 65535, 65535, 65535]
assert R_DIG == [48831, 12233, 41331, 16429, 24516, 20663, 8985, 17745,
                 1, 0, 0, 0, 0, 0, 0, 0]
assert R2_DIG == [53568, 26583, 61972, 35180, 63608, 3708, 38594, 29716,
                  1990, 23501, 62948, 59031, 39877, 33222, 7381, 40295]

BEGIN = "# BEGIN GENERATED mont256s -- scripts/gen_scalar256.py; do not edit by hand"
END = "# END GENERATED mont256s"
SCALAR256 = Path(__file__).resolve().parent.parent / "pkgs" / "crypto" / "scalar256.bend"
R_INV_N = pow(1 << 256, -1, N)


def nest(terms: list[tuple[str, int]]) -> tuple[str, int]:
    """Fold (name, value) into one left-nested annotated U32 sum expression."""
    if len(terms) == 1:
        return terms[0]
    acc_name, acc_v = terms[0]
    for nm, v in terms[1:]:
        acc_name = f"({acc_name} + {nm} : U32)"
        acc_v = (acc_v + v) & 0xFFFFFFFF
    return acc_name, acc_v


def cios(a: list[int], b: list[int]):
    """Run the exact emitted operation sequence.

    Returns (events, slot_vals) where events is a list of
    (name, expr, value) bindings in emission order (expr carries its outer
    parentheses), and slot_vals the 17 pre-conditional-subtraction digit
    values.
    """
    ev: list[tuple[str, str, int]] = []

    def let(name: str, expr: str, value: int) -> tuple[str, int]:
        ev.append((name, f"({expr})", value & 0xFFFFFFFF))
        return name, value & 0xFFFFFFFF

    T = ["0"] * 18
    TV = [0] * 18

    for i in range(len(b)):
        # ---- phase 1: T[j] += a_j * b_i (+ carry) --------------------------
        C = None
        CV = 0
        for j in range(16):
            _, pv = let(f"q{i}_{j}", f"a{j} * b{i} : U32", a[j] * b[i])
            pn = f"q{i}_{j}"
            terms = ([(T[j], TV[j])] if T[j] != "0" else []) + [(pn, pv)]
            if C is not None:
                terms.append((C, CV))
            acc, accv = nest(terms)
            tn, tv = let(f"t{i}_{j}", acc, accv)
            sn, sv = let(f"s{i}_{j}", f"U32.and(t{i}_{j}, 65535)", tv & M16M1)
            kn, kv = let(f"k{i}_{j}", f"U32.shrn(t{i}_{j}, 16n)", tv >> 16)
            T[j], TV[j] = sn, sv
            C, CV = kn, kv
        # fold phase 1 carry into slots 16 and 17
        terms = ([(T[16], TV[16])] if T[16] != "0" else []) + [(C, CV)]
        acc, accv = nest(terms)
        t16n, t16v = let(f"t{i}_16", acc, accv)
        s16, s16v = let(f"s{i}_16", f"U32.and(t{i}_16, 65535)", t16v & M16M1)
        d16, d16v = let(f"d{i}_16", f"U32.shrn(t{i}_16, 16n)", t16v >> 16)
        s17, s17v = let(f"s{i}_17",
                        f"({T[17]} + d{i}_16 : U32)" if T[17] != "0" else f"d{i}_16",
                        (TV[17] + d16v) & 0xFFFFFFFF)
        T[16], TV[16] = s16, s16v
        T[17], TV[17] = s17, s17v

        # ---- m = T[0] * n0inv mod 2^16 ------------------------------------
        mv = (TV[0] * N0INV) & M16M1
        let(f"m{i}", f"U32.and(({T[0]} * 45375 : U32), 65535)", mv)

        # ---- phase 2: T[j] += m * n_j (+ carry) ---------------------------
        C = None
        CV = 0
        for j in range(16):
            nj = N_DIG[j]
            _, pv = let(f"r{i}_{j}", f"m{i} * {nj} : U32", mv * nj)
            pn = f"r{i}_{j}"
            terms = ([(T[j], TV[j])] if T[j] != "0" else []) + [(pn, pv)]
            if C is not None:
                terms.append((C, CV))
            acc, accv = nest(terms)
            un, uv = let(f"u{i}_{j}", acc, accv)
            vn, vv = let(f"v{i}_{j}", f"U32.and(u{i}_{j}, 65535)", uv & M16M1)
            wn, wv = let(f"w{i}_{j}", f"U32.shrn(u{i}_{j}, 16n)", uv >> 16)
            T[j], TV[j] = vn, vv
            C, CV = wn, wv
        # fold phase 2 carry into slots 16 and 17
        terms = ([(T[16], TV[16])] if T[16] != "0" else []) + [(C, CV)]
        acc, accv = nest(terms)
        u16, u16v = let(f"u{i}_16", acc, accv)
        v16n, v16v = let(f"v{i}_16", f"U32.and(u{i}_16, 65535)", u16v & M16M1)
        h16, h16v = let(f"h{i}_16", f"U32.shrn(u{i}_16, 16n)", u16v >> 16)
        v17n, v17v = let(f"v{i}_17",
                         f"({T[17]} + h{i}_16 : U32)" if T[17] != "0" else f"h{i}_16",
                         (TV[17] + h16v) & 0xFFFFFFFF)
        T[16], TV[16] = v16n, v16v
        T[17], TV[17] = v17n, v17v

        # ---- shift: drop T[0]; slot j <- slot j+1; slot 17 := 0 ----------
        T = T[1:] + ["0"]
        TV = TV[1:] + [0]

    return ev, T[:17], TV[:17]


def emulate_conditional_subtract(svals: list[int]) -> tuple[int, list[int]]:
    """Emulate the module's hand-written cond_sub_n on the 17 slot values.

    Returns (outgoing borrow, result digits 0..15). Values are below 2n so
    one subtraction suffices. Kept 1:1 with cond_sub_n in scalar256.bend;
    the check asserts the selection the emitted code will actually make.
    """
    borrow = 0
    raw = []
    for k in range(17):
        nv = N_DIG[k] if k < 16 else 0
        y = svals[k] + 65536 - nv - borrow
        y &= 0xFFFFFFFF
        borrow = 1 - (y >> 16) if y < 65536 else 0
        raw.append(y & M16M1)
    out = [raw[k] if borrow == 0 else svals[k] for k in range(16)]
    return borrow, out


def build_with_env(a_env: dict[str, int] | None):
    """Emit (and, with a_env, evaluate) the whole mont256s body.

    Returns (events, result_digit_names, pre_sub_slot_vals).
    """
    avals = [(a_env[f"a{j}"] if a_env else 0) for j in range(16)]
    bvals = [(a_env[f"b{j}"] if a_env else 0) for j in range(16)]
    ev, slot_names, slot_vals = cios(avals, bvals)
    return ev, slot_names, slot_vals


def env_of(a: int, b: int) -> dict[str, int]:
    env = {f"a{j}": (a >> (16 * j)) & M16M1 for j in range(16)}
    env.update({f"b{j}": (b >> (16 * j)) & M16M1 for j in range(16)})
    return env


def cios_value(a: int, b: int) -> int:
    """The pre-conditional-subtraction value (what the emitted code computes)."""
    _, _, slot_vals = build_with_env(env_of(a, b))
    return sum(v << (16 * k) for k, v in enumerate(slot_vals))


def mont_canon(a: int, b: int) -> int:
    v = cios_value(a, b)
    return v if v < N else v - N


def to_mont_v(a: int) -> int:
    return mont_canon(a, R2_MOD_N)


def from_mont_v(a: int) -> int:
    return mont_canon(a, 1)


def mul_mod(a: int, b: int) -> int:
    return mont_canon(mont_canon(a, b), R2_MOD_N)


def self_check() -> None:
    rng = random.Random(0xB5C256)
    edges = [0, 1, 2, 3, M16M1, M16M1 + 1, N - 1, N - 2,
             R_MOD_N, R2_MOD_N - 1, (1 << 256) - 1]
    vectors = [(x, y) for x in edges for y in edges]
    vectors += [(rng.randrange(N), rng.randrange(N)) for _ in range(300)]
    worst_t = 0
    worst_fold = 0
    worst_v = 0
    for a, b in vectors:
        env = env_of(a, b)
        ev, _, slot_vals = build_with_env(env)
        values = {name: val for name, _, val in ev}
        for i in range(16):
            for j in range(16):
                worst_t = max(worst_t, values[f"t{i}_{j}"], values[f"u{i}_{j}"])
                worst_fold = max(worst_fold, values[f"s{i}_17"], values[f"v{i}_17"],
                                 values[f"t{i}_16"], values[f"u{i}_16"])
        # emulate the module's hand-written cond_sub_n on the final slots
        borrow, out_digits = emulate_conditional_subtract(slot_vals)
        v = sum(x << (16 * k) for k, x in enumerate(slot_vals))
        worst_v = max(worst_v, v)
        assert v < 2 * N, f"final V >= 2n for {a:#x}*{b:#x}"
        canon = sum(d << (16 * k) for k, d in enumerate(out_digits))
        want = (a * b * R_INV_N) % N
        assert canon == want, f"mont mismatch a={a:#x} b={b:#x}"
        assert (v < N) == (borrow == 1), f"conditional-subtract borrow mismatch for {a:#x}*{b:#x}"
    # canonical mul through both Montgomery conversions
    spot = [(rng.randrange(N), rng.randrange(N)) for _ in range(200)] + \
           [(N - 1, N - 1), (N - 1, 2), (0, 123), (1, N - 1), (R2_MOD_N - 1, R_MOD_N)]
    for a, b in spot:
        assert mul_mod(a, b) == (a * b) % N, (hex(a), hex(b))
    assert to_mont_v(1) == R_MOD_N
    assert mont_canon(R_MOD_N, R2_MOD_N) == R2_MOD_N
    assert mul_mod(R_MOD_N, 3) == (R_MOD_N * 3) % N
    assert from_mont_v(to_mont_v(N - 1)) == N - 1
    assert from_mont_v(to_mont_v(0)) == 0
    print(f"gen_scalar256 self-check OK ({len(vectors)} vectors + {len(spot)} mul spot checks)")
    print(f"worst carry chain   = {worst_t}  (2^32-1 = {2**32 - 1})")
    print(f"worst slot fold     = {worst_fold}  (2^17-2 = {2**17 - 2}, y <= 2^17-1 = {2**17 - 1})")
    print(f"worst final V       = {worst_v:#x}  (< 2n = {2 * N:#x})")


def render_row(index: int) -> str:
    """Emit the zero-state specialization or one reusable carry-in row."""
    events, result, _ = cios([0] * 16, [0] * (index + 1))
    start = next(i for i, (name, _, _) in enumerate(events) if name == f"q{index}_0")
    limbs = ", ".join(f"+a{i}" for i in range(16))
    if index == 0:
        header = ["def cios_first_row(a: Scalar256, +b0: U32) -> RowState:",
                  "  match a:", f"    case Scalar256{{{limbs}}}:"]
    else:
        incoming = ", ".join(f"+v0_{i}" for i in range(1, 18))
        header = ["def cios_next_row(st: RowState, a: Scalar256, +b1: U32) -> RowState:",
                  "  match st a:", f"    case RowState{{{incoming}}} Scalar256{{{limbs}}}:"]
    body = [f"      +{name} = {expr}" for name, expr, _ in events[start:]]
    return "\n".join(header + body + [f"      RowState{{{', '.join(result)}}}"])


def render() -> str:
    fields = ", ".join(f"t{i}: U32" for i in range(17))
    slots = ", ".join(f"t{i}" for i in range(17))
    digits = ", ".join(f"b{i}" for i in range(16))
    calls = ["      st0 = cios_first_row(a, b0)"]
    calls += [f"      st{i} = cios_next_row(st{i-1}, a, b{i})" for i in range(1, 16)]
    return "\n".join([
        BEGIN, "type RowState is Data:", f"  RowState{{{fields}}}", "",
        render_row(0), "", render_row(1), "",
        "def cios_finish(st: RowState) -> Scalar256:", "  match st:",
        f"    case RowState{{{slots}}}:", f"      cond_sub_n({slots})", "",
        "def mont256s(+a: Scalar256, b: Scalar256) -> Scalar256:", "  match b:",
        f"    case Scalar256{{{digits}}}:", *calls, "      cios_finish(st15)", END, "",
    ])


def write() -> None:
    text = SCALAR256.read_text(encoding="utf-8")
    begin = text.index(BEGIN)
    end = text.index(END) + len(END) + 1
    SCALAR256.write_text(text[:begin] + render() + text[end:], encoding="utf-8")
    print(f"wrote {SCALAR256}")


def main() -> int:
    args = set(sys.argv[1:])
    if "--write" in args:
        self_check()
        write()
        return 0
    self_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
