> **Design reference.** This document records earlier work. Follow [AGENTS.md](../AGENTS.md) for current rules
> and the [release review](RELEASE-REVIEW.md) for current status.

# Arithmetic design and bounds

This narrows the critical arithmetic tasks so workers do not search algorithms
or retry expensive normalizations. It is a design with explicit obligations,
not a new claim that the current code has been verified.

## Representations and multiplication

Keep the existing real-p Fe256 API (eight U32 limbs) and promote the corrected
generated 16-bit convolution/pseudo-Mersenne reducer from Workstream B. Every
discarded carry and final subtraction needs its stated bound. The archived
prototype's sampled self-check is useful evidence, not that bound's proof.

For the independent group order **n**, use sixteen 16-bit digits in generated
CIOS Montgomery arithmetic, with an explicit odd-modulus context. Keep canonical
scalars and Montgomery-domain intermediates distinct. For each multiply-accumulate,
`(2^16-1)^2 + (2^16-1) + (2^16-1) = 2^32-1`; carry immediately rather than summing
an entire convolution diagonal in U32. The outer carry slot and final reduction
also need bounds. Do not apply the p-specific `2^256 = 2^32+977` fold to n.

Validate code emitted by the generator against an independent Python integer
oracle and real compiled Bend. Include regeneration equality, zero, modulus
boundaries, high-bit-set operands and adversarial carry chains.

## Inversion: binary GCD with combined steps

Use this algorithm for either fixed odd prime modulus p or n. Validate the input
as `0 < x < m`; represent values as fixed binary limbs, never live unary Nat.

Initialize `u=x`, `v=m`, `a=1`, `b=0`, maintaining:

```text
u = a*x (mod m)
v = b*x (mod m)
0 <= a,b < m
gcd(u,v) = gcd(x,m)
```

At each iteration, in this order:

1. If `u=1`, return a; if `v=1`, return b.
2. If either is zero, return NonInvertible.
3. If u is even: set `u=u/2`, `a=half_mod(a)`.
4. Else if v is even: set `v=v/2`, `b=half_mod(b)`.
5. Otherwise both are odd. Subtract the smaller from the larger **and halve
   in the same iteration**. If `u>=v`, set `u=(u-v)/2` and
   `a=half_mod(sub_mod(a,b))`; otherwise update v/b symmetrically.

Here `half_mod(c)` is `c/2` for even c, and `(c+m)/2` for odd c. The odd case
needs a **257-bit addition/shift**, including its carry bit; wrapping c+m to
256 bits before shifting is wrong. `sub_mod` returns a canonical residue.
Check parity on the low limb and perform shifts/subtraction on fixed limbs.

The progress measure is `bit_length(u)+bit_length(v)`, initially at most 512.
Every nonterminal iteration reduces it: a positive even value halves, or the
larger positive odd value becomes strictly less than half its former value.
Zero is terminal. Thus **512 combined iterations are a conservative bound**.
For nonzero x modulo prime p/n, the gcd invariant ensures a terminal gcd of one.
Prove/preserve these facts; do not silently use a smaller arbitrary fuel count.
An exhausted bound is an implementation/invariant failure, not a valid inverse
or proof that the input is noninvertible.

The design bead validates this exact algorithm, API and carry handling with a
small bounded prototype. It does not compare dozens of alternatives. The runtime
bead implements it and affine normalization; small inverse witnesses stay in
the normal proof gate, high-entropy full inverses run as compiled fixtures.
Full inverses must not become closed Fermat exponentiation laws.

Binary GCD is data dependent. Arithmetic conformance evidence is separate from
constant-time/side-channel properties; report that limitation on signing APIs.
The project is a pure conformance reference, and a production protected signer
is a separate adapter/backend concern.

## Proof structure and evaluation cost

Use local binary carry/borrow lemmas, canonical-range predicates and an erased
mathematical interpretation; compose the loop invariant over bounded steps.
Do not evaluate a large mathematical integer in a live proof to establish it.
The proof-representation bead checks one small quantified lemma before workers
attempt the wider field refinement.

For curve vectors, compare projective coordinates by cross-products and reuse
independently computed affine 2G/3G constants; do not normalize an inverse just
to compare Jacobian points. For runtime SEC encoding/ECDSA, normalize to affine
only at the required boundary. Keep structural proofs, real vectors, general
algebraic claims and kernel evidence distinct.
