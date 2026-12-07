> **Design reference.** This document records earlier work. Follow [AGENTS.md](../AGENTS.md) for current rules
> and the [release review](RELEASE-REVIEW.md) for current status.

# Inverse design: bounded binary GCD for the secp256k1 moduli (p and n)

> Bead: `bsv-plan-inverse-design` · 2026-11-12 · Stage: foundation / decision.
> Prescribed by `planning/ARITHMETIC-STRATEGY.md` §"Inversion: binary GCD with
> combined steps". This bead validates the **prescribed** algorithm, API and
> carry handling with one capped prototype. It does **not** survey alternatives
> and does **not** implement the production backend (that is
> `bsv-plan-inverse-runtime`, P2). No Fermat inversion anywhere.

**Verdict: VALIDATED.** The prescribed combined-step binary GCD closes under a
conservative 512-step bound for both moduli, the 257th carry bit is required
and is exactly handled, and the coefficient invariant holds at every step. One
bounded Bend-level prototype compiled and ran clean.

---

## 1. Scope and non-goals

- Both moduli, one algorithm, two parameterizations. **Coordinate arithmetic
  modulo p and scalar arithmetic modulo n are never mixed.** The shared piece
  is a *raw* 256-bit limb kernel with **no reduction at all** (only
  shift/subtract/raw add), which is modulus-agnostic. Everything p-specific
  (`p = 2^256 − 2^32 − 977`, the `2^256 = 2^32 + 977` pseudo-Mersenne fold in
  `add256`/`sub256`/`mul256`) is **not applied anywhere in the inverse**, and
  n is **not** treated as pseudo-Mersenne — it is a plain 256-bit odd prime
  here as well.
- No unary `Nat` magnitudes; `Nat` is a count only (loop counters).
- No full inverse is added to the proof gate (see §9).
- Not in scope: constant-time guarantees (binary GCD is data-dependent;
  production signing adapters are a separate backend concern), Fermat
  exponentiation, the scalar-Montgomery CIOS backend (`bsv-plan-scalar-field`),
  ECDSA proper.

## 2. The moduli

| name | value | limbs (l0..l7) | bit_length | odd |
|---|---|---|---|---|
| p | `2^256 − 2^32 − 977` = `0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f` | `4294966319, 4294967294, 4294967295, 4294967295, 4294967295, 4294967295, 4294967295, 4294967295` | 256 | yes |
| n | `0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141` | `3493216577, 3218235020, 2940772411, 3132021990, 4294967294, 4294967295, 4294967295, 4294967295` | 256 | yes |

Both are the standard secp256k1 base-field prime and group-order; primality is
taken as cited (libitium/secp256k1 references), not re-proven here. The
termination bound (§6) does **not** depend on primality; the guarantee that
all `1 ≤ x ≤ m−1` are invertible does.

## 3. Pinned APIs

Public surface for the runtime bead (`bsv-plan-inverse-runtime`), all in
`pkgs/primitives/` (p-flavored next to `fe256.bend`), never in LAWS.bend:

```bend
type InvResult is Data:
  InvDone{value: Fe256.Fe256}      # the inverse residue, canonical 0 <= value < m
  InvNonInvertible{}               # input 0 (or gcd > 1; impossible for prime m, x in 1..m-1)
  InvFailure{}                     # 512 combined steps exhausted: invariant/implementation failure

def gcd_inverse(+x: Fe256.Fe256, +m: Fe256.Fe256) -> InvResult   # internal, raw limbs, m odd
def inv_p256(+x: Fe256.Fe256) -> InvResult                       # m := p (base field)
def inv_n256(+x: Fe256.Fe256) -> InvResult                       # m := n (group order)
```

Contract:

- Callers must pass `0 < x < m`. `x = 0` is classified before any iteration
  and returns `InvNonInvertible{}` (verified in the prototype: 0 steps). `x ≥ m`
  is out of contract — the runtime bead must validate or pre-reduce; this
  design never silently accepts it.
- `InvFailure{}` is **never** a valid inverse and **never** evidence that the
  input is noninvertible. It signals a bug or an off-by-one in the bound and
  must abort the caller, not fall back to anything.
- Small witnesses for the normal proof gate are closed vectors only
  (`bsv_limb_fe256_inverse_two`, `bsv_limb_fe256_inverse_three`, `p−1`,
  high-bit). High-entropy full inverses run as compiled fixtures. No witness is
  a universal inverse claim; Fermat stays out of the gate.
- Separate invocations for p and n; the caller picks per domain (coordinates vs
  scalars). The raw kernel is shared; the wrappers carry the modulus constants.
- Constant-time: explicitly **not** claimed. Report this limitation on signing
  APIs; a protected signer is an adapter/backend concern.

## 4. The algorithm (exact)

Given odd `m` and `0 < x < m`, initialize `u = x`, `v = m`, `a = 1`, `b = 0`,
loop (≤ 512 iterations):

1. If `u = 1` return `a`; if `v = 1` return `b`.
2. If either is zero return `InvNonInvertible{}`.
3. If `u` even: `u ← u/2`, `a ← half_mod(a)`.
4. Else if `v` even: `v ← v/2`, `b ← half_mod(b)`.
5. Both odd. If `u ≥ v`: `u ← (u−v)/2`, `a ← half_mod(sub_mod(a, b))`;
   else symmetric on `v, b`.

`half_mod(c)` = `c/2` if `c` even, else `(c+m)/2` **in 257 bits**.
`sub_mod(a, b)` = canonical `(a−b) mod m`, computed as `a−b` when `a ≥ b`
else `m − (b−a)` (both staying in 256 bits).

Coefficient invariant (holds at every step, checked in the oracle):

```
u ≡ a·x (mod m)      v ≡ b·x (mod m)
0 ≤ a < m            0 ≤ b < m
gcd(u, v) = gcd(x, m)   (up to a power of 2, which only ever divides out)
```

`half_mod` preserves residue semantics: for odd `c < m`, `(c+m)/2 ≡ a·(2^{-1})`
consistently with `2·half_mod(a) ≡ a (mod m)` (since `2·(c+m)/2 = c+m ≡ c`),
and range `0 ≤ half_mod(c) < m` holds (`(m−1+m)/2 = m−1 < m`; even case trivial).
At termination `u = 1` ⇒ `a·x ≡ 1 (mod m)`, and symmetrically for `v = 1`.

Edge case `u == v` (both odd): step 5 yields `u ← 0`; the next iteration hits
step 2 → `InvNonInvertible{}`. For prime `m` and `1 ≤ x ≤ m−1` this is
unreachable (`gcd(x, m) = 1`); for composite `m` it is the correct outcome
(the input had a common factor with `m`). `u = v = 1` already terminated at
step 1. Documented defensive ordering, not a reachable bug.

## 5. The 257th carry bit in `half_mod` (c odd)

`c < m` odd ⇒ `c + m` is even and can reach `2^257 − 2`. The correct rule:

```
s   = c + m          (256-bit add with carry-out bit b_256)
r   = (s mod 2^256) shr 1
if b_256: r.limb7 += 2^31        # inject bit 255
```

Why it matters, demonstrated numerically (Python oracle, both moduli):

```
half_mod(p − 2):  c + m = 2^257 − 2^33 − 1956   carry = 1
   correct r    = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc2e
   WRAPPED answer = 0x7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff (wrong)
half_mod(2^32 + 977, p):
   correct r    = 0x8000000000000000000000000000000000000000000000000000000000000000
   WRAPPED answer = 0x0 (wrong — bit 255 lost)
```

For even `c` no modulus add happens and there is no carry to handle. The
runtime kernel must keep `carry_out` from a raw 256-bit add and must never
compare-then-wrap before shifting. The prototype implements exactly this
(`radd.core` + `shr1` + `set_top_bit`), and the `x = p−2` / `x = n−2`
inversions — which exercise the carry on the `half_mod` path — match the
oracle bit-for-bit.

## 6. Progress measure and the 512-step bound

Measure: `μ(u, v) = bitlen(u) + bitlen(v)`.

- Initial: `bitlen(x) ≤ 256` (as `x < m < 2^256`), `bitlen(m) = 256` ⇒ `μ₀ ≤ 512`.
- Every nonterminal transition strictly decreases `μ` by ≥ 1:
  - step 3/4 (halve a positive even value): `bitlen` drops by exactly 1.
  - step 5, `u ≥ v` both odd: `u' = (u−v)/2 < u/2` for `v ≥ 1`, so
    `bitlen(u') ≤ bitlen(u) − 1`. Symmetric for `v > u`.
- Steps 1–2 are terminal; `0` is terminal by step 2.

Therefore any input terminates in **at most 512 combined iterations**. This is
a mathematical bound on the prescribed measure, **not** an observed maximum and
**not** a tunable fuel constant. Exhaustion ⇒ `InvFailure{}` (a bug), never a
default value. Measured reductions (Python oracle, 200 random `x` per modulus,
plus the named edge cases): **max 378 steps over p, max 399 steps over n** —
headroom is expected and irrelevant to the bound's validity. The coefficients
and the exclusive decrease were asserted at every step of every simulated
case.

## 7. High-bit-set inverses and acceptance witnesses

| case | result | evidence |
|---|---|---|
| `inv_p(2^255)` | matches `pow(x, −1, p)` | oracle + compiled probe |
| `inv_n(2^255)`-class boundary | `x = n−2` (carry case) matches oracle | compiled probe |
| `inv_p(p−1) = p−1` (`−1` self-inverse) | limb-exact | oracle + probe |
| `inv_p(p−2)` (odd carry path) | limb-exact, 257-bit carry exercised | probe True |
| `inv_p(2^32+977)` | correct result has bit 255 set | probe True (oracle §5) |
| `inv_p(1) = 1`, `inv_p(2) = (p+1)/2`, `inv_p(3) = (2p+1)/3` | standard | oracle + probe |
| `inv_n(2)`, `inv_n(3)`, `inv_n(n−1) = n−1`, `inv_n(n−2)` | standard | probe True |

The `bsv_limb_*` witnesses in LAWS.bend cover 2/3/(p−1)-style facts only; this
bead adds no laws (decision bead; design evidence lives here and in the probe).

## 8. Python oracle — exact commands and results

```
python .scratch/inverse_oracle.py
```

Reported (abridged): `p: x=1 steps=0 OK` … `p: x=p−1 steps=256`, `n: x=2
steps=1`, `x=0 → NonInvertible`, coefficient invariant held at every step,
measure strictly decreasing at every step, `random 200 over p: max steps 378`,
`random 200 over n: max steps 399`, `=== all checks passed ===`. Independent
oracle: `pow(x, −1, m)` (CPython `libmpdec` big integers).

## 9. Compiled versus checker cost (measured)

Probe: `.scratch/inverse_probe.bend` (same algorithm over raw 8×U32 limbs,
modulus passed as a parameter), compiled with clang 18 via `bend -o`:

```
check-only  : ALL PROOFS CHECK (~0.5–1 s)
clang -o    : 55.7 s wall (user 65.0 s)   # dominated by literal codegen
bounded run : wall 0.005 s, peak RSS ≈ 10.1 MB, 12 GiB address-space cap
output      : inv2_p … inv_n_minus2_carry all True; inv_x_zero → noninvertible
```

Checker cost: **not measured, by design.** A full inverse in the proof checker
costs thousands of `mul256`-equivalent normalizations (~2.5 s each) — hours,
and it is explicitly out of the gate for this bead and its successor. The gate
stays exactly as it is; no full inverse enters LAWS.bend/PROOF.bend from this
or the runtime bead. (Reported honestly as an estimate, not a measurement.)

## 10. What the runtime bead inherits

- This document wholesale, including the pinned APIs and the carry analysis.
- `.scratch/inverse_probe.bend` as the reference raw-limb kernel; it passes
  `bend --check-only` and runs under clang. Expected work: promote it, add
  `inv_p256` / `inv_n256` wrappers with the two modulus constants, keep the
  512-step cap, return `InvResult`, and wire the small witnesses as
  compiled fixtures (not new heavy gate laws).
- Fixture order to reproduce the evidence: `x = 0` (noninvertible), `x = 1`,
  `x = 2`, `x = 3`, `x = p−1`/`n−1`, `x = p−2`/`n−2` (257-bit carry), `x =
  2^255`, one seeded random per modulus. Compare with `pow(x, −1, m)` limbs.
- Jacobian normalization stays at the checked public boundary
  (`CheckedPoint`); no affine normalization inside point arithmetic.

## 11. Coordinates vs scalars (explicit separation)

| | base field p | group order n |
|---|---|---|
| used by | x/y/z coordinates, Jacobian arithmetic | scalars: nonces, private keys, ECDSA k⁻¹ |
| representation | Fe256 (`pkgs/primitives/fe256.bend`, `2^256 = 2^32+977` fold) | Fe256 limb container, **no fold applied** |
| multiplication | generated 16-bit convolution + pseudo-Mersenne reducer | separate CIOS (`bsv-plan-scalar-field`, P2) |
| inverse (this doc) | `inv_p256` | `inv_n256` |
| reduction law source | pseudo-Mersenne | Montgomery subtraction at the boundary (scalar-field bead) |

Sharing the inverse kernel is sound because it contains **no multiplication
and no p-specific reduction**; the separation rule is about reductions and
products, which remain per-domain.

## 12. References

- `planning/ARITHMETIC-STRATEGY.md` (prescription; this bead validates it as written)
- `WORKSTREAM-B-ROADMAP.md` §3.4 (oracle constants and limbs)
- `ReferenceRepos/ts-stack/packages/sdk/src/primitives/MontgomoryMethod.ts`
  (context only; not replicated — the prescribed design is binary GCD)
- `planning/BINARY-PROOF-DESIGN.md` (proof-representation decision; issue-gate
  run mode and the no-unary-Nat discipline)
- Python oracle + Bend probe: `.scratch/inverse_oracle.py`,
  `.scratch/inverse_probe.bend` (scratch, intentionally not committed;
  evidence is recorded here)
