# Arithmetic bounds fixtures (bsv-plan-field-bound-checks)

Deterministic boundary corpus for `scripts/check_arithmetic_bounds.py`.
Inputs are pinned byte strings; there is no randomness anywhere in the regeneration.

- `boundaries.jsonl` -- 48 vectors (24 fe256, 24 scalar256) covering:
  zero, identities, all-ones, p-1/p-2 (and n-1/n-2) recursions, half-modulus
  products, fold-coefficient squares, half-limb carries (65535/65536),
  digit/limb swap patterns, R/R^2 Montgomery constants (scalar lane).

Schema: `{"kind":"fe256"|"scalar256","a":"<hex>","b":"<hex>","note":"..."}`

Expected data never comes from the implementation under test: the checker
evaluates these vectors with the generators' Python-bigint oracles
(`gen_fe256.emulate` / `gen_scalar256.mont_canon`), and the interval analysis
in the same tool works over the emitted Bend instruction sequence only.

`--self-test` mutates a COPY of the committed text (input half-limb mask,
p-fold coefficient, splice-compare) and demonstrates detection.
