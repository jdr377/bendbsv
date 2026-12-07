> **Design reference.** This document records earlier work. Follow [AGENTS.md](../AGENTS.md) for current rules
> and the [release review](RELEASE-REVIEW.md) for current status.

# Binary Arithmetic — a tractable proof model (bsv-plan-proof-representation)

> Correction, 2026-11-16 (bsv-plan-proof-word-bridge): the reflexivity family
> is now CANONICAL, not a counterexample in review evidence only. LAWS.bend
> carries `bsv_plan_proof_word_cmp_refl` (Word.cmp(n, w, w) == EQ by structural
> induction on n, wrapped in Equal.cong through Word.cmp.fin), the U32 lifts
> `bsv_plan_proof_u32_cmp_refl` and `bsv_plan_proof_u32_is_eq_refl`, and
> `bsv_plan_proof_byte_list_eq_refl` (list induction using the U32 lift),
> proved in PROOF.bend against pkgs/primitives/word_proofs.bend.
> Base 2.0.40 DOES define Word.mul(n, a, b) and U32.mul; any claim that Base
> lacks word multiplication is unsupported. The statements below are kept as
> history; the correction at the top of each affected section applies.
> Correction, 2026-11-15: missing Base lemmas do not establish a language limitation.
> A structural `Word.cmp(n, w, w) == EQ` proof passed both checkers in under 0.4 seconds.
> Base 2.0.40 also defines `Word.mul` for arbitrary word widths.
> The earlier statements below about impossibility are superseded by
> [the retained counterexample and recovery queue](2026-11-15-COURSE-CORRECTION.md).
> Keep the binary representation discipline. Implement missing induction lemmas locally.

**Status:** decision bead, 2026-11-12. Evidence: one isolated-law probe pair
(executed, output below), Base 2.0.40 source study, the law inventory
(`planning/law-evidence.json`, baseline 08e44a3, 227 laws then; 369 laws now),
and earlier gate-cost measurements.

**Conclusion (short):** Bend 2.0.40 expresses *quantified* binary-arithmetic
statements natively and accepts inductive proofs over two decidable index types:
the type-indexed `Word(n)` (`Word.Nil` / `Word.Con{head: Bool, tail: Word(p)}`)
and `List<U32>` (`Nil{}` / `h <> t`). Magnitude-indexed representations
(`Nat` magnitudes, `Word.to_nat`) are **not** tractable as proof targets at
256 bits. A focused first theorem is feasible: a quantified carry relation at
the full-adder/add-with-carry layer, then a record-level U64 codec theorem on
top. No redesign of the library is needed. Two gaps remain universal claims
that no current law states; they are listed as risks, not as blockers.

---

## 1. What Bend 2.0.40 can and cannot check

### 1.1 Measured in Base (the ceiling is higher than expected)

`~/.bend/bend2/base.bend` ships fully quantified, machine-checked word laws,
e.g. `Word.add_comm`, `Word.add_comm.go`, `Word.add_comm.arm`, and the
unfilled placeholder `law Word.adc` (a named shape used by `Word.add` via
`Word.adc`). `Word.add_comm` is proved by induction over `Word(n)` with an
8-arm `match` on the three relevant Bool heads — small, bounded case analysis,
not numeric enumeration. `U32.add_comm` lifts it through `U32{data = Word(32n)}`
with `Equal.cong`.

Facts established by executing a probe under caps (this bead's primary
evidence):

| Probe (`.scratch/br_proof.bend`) | Result |
|---|---|
| **Prototype A** `law bsv_proof_representation_to_le_bytes_len: for x: U64.U64 {List.length(&2, U32, U64.to_le_bytes(x)) == 8n : Nat}` proved by a single constructor match + `{==}` | ALL PROOFS CHECK, exit 0, wall 0.48 s, peak RSS 68 MB |
| **Prototype B** `law bsv_proof_representation_full_add_majority: for a b c: Bool {Bool.full_add(a, b, c) == (Bool.xor(Bool.xor(a, b), c), (Bool.and(a, b) \|\| Bool.and(Bool.or(a, c), b) \|\| Bool.and(a, c))) : (Bool & Bool)}` proved by 8-arm case analysis + `{==}` | same run, exit 0 |
| Command | `scripts/run_bounded.py --label isolated-law --timeout 60 --mem-mb 2048 -- bend .scratch/br_proof.bend` |

### 1.2 What does *not* work

- **Magnitude indexed proofs.** `Word.to_nat(256n, w)` materialises an unary
  `Nat` of magnitude up to 2^256 — the "bsv-tx-raw hang" scenario. Any erased
  statement that computes `to_nat` on a wide word is out of scope.
- **Arithmetic on unary magnitudes.** Adding two 2^64-sized `Nat`s is
  constructor enumeration; both the checker and the compiled runtime degrade
  quadratically. No erased law may range over `Nat` magnitudes > ~2^20.
- **Rectification lemmas by normalization.** [History; superseded 2026-11-16, see banner.]
  `cmp(w, w) == EQ` for a *variable* word `w` still does not close by `{==}` —
  the checker cannot evaluate a stuck comparison — but it IS closed by a
  structural induction (`bsv_plan_proof_word_cmp_refl`) now in force in the
  canonical corpus. `cmp` ships no lemmas in Base; the lemmas live in
  `LAWS.bend`/`PROOF.bend`. Equality of words is lifted from bit-level
  induction, not normalization.
- **Kernel verdict.** `bend PROOF.bend --verdict` remains advisory
  (`bsv_hash_ripemd160__x1000: out of fuel`; see `KERNEL-FUEL-DESIGN.md`). All
  claims here are checker-checked (`ALL PROOFS CHECK`), not kernel-checked.

## 2. The semantic model: erased statements vs. live magnitudes

Separate the two explicitly, and never let one leak into the other:

### 2.1 Erased statements (laws)

Quantify over **types that carry their shape**: `Word(n)`, `List<U32>`, `Bool`,
`Cmp`, and Data records containing only those (e.g. `U64.U64{lo, hi}`).
Statement shape examples that this model supports, all proven or budgeted:

```
for x: U64.U64  { List.length(&2, U32, U64.to_le_bytes(x)) == 8n : Nat }   -- prototype A, checked
for a b c: Bool { Bool.full_add(a, b, c) == (…) : (Bool & Bool) }          -- prototype B, checked
for n: Nat      { Word.add(n, a, b) == Word.adc(n, a, b, False{}, False{}) : Word(n) }  -- §3
for xs: +List<U32> { Bytes.reverse(Bytes.reverse(xs)) == xs : +List<U32> } -- existing law idiom
```

Rules:

1. Quantification binders are `for <name>: <Type>` over the types above; the
   **type index (`n`) is a Nat count, never a magnitude of the value**.
2. Erased statements never construct `Word.to_nat`, never compare unary
   magnitudes, never divide/multiply unary Nats by 2^k.
3. Rewriting `%Laws.name(p)` and `{==}` are the only permitted close
   mechanisms; `%rewrite : Goal` only with an already-proved law.

### 2.2 Live computation (codec boundary)

Concrete, closed vectors only — the current gate's stance
(`PROOF-ENGINEERING.md`: "Laws are closed standard vectors until the universal
phase"). Examples: digest anchors, LE/BE byte vectors, limb-splitting vectors.
Live computation may also run compiled batches for timing evidence; it may
never be cited as a universal proof.

### 2.3 The interpretation bridge (and why it is cheap)

No separate interpretation function is required. `Word.Con{head: Bool, tail:
Word(p)}` already *is* the recursive binary numeral with its size in the type
index; `Bool` is the digit set; `Word.adc`/`Word.add` are the digit-wise
operations. The U64 record is a two-digit word at a coarser scale. The
structural recursion in every proof follows `n : Nat` (count) and the
`List`/`WCon` constructors — termination is always a subterm, never a value.

## 3. The minimal carry lemma family

Order matters; each lemma is reusable by the next and by downstream beads
(`bsv-plan-proof-u64`, `bsv-plan-proof-field-bounds`, `bsv-plan-proof-cursor`).

| # | Statement (erased) | Role | Status |
|---|---|---|---|
| L1 | `for a b c: Bool {Bool.full_add(a, b, c) == (Bool.xor(Bool.xor(a, b), c), majority(a, b, c)) : (Bool & Bool)}` | full-adder spec; `majority(a,b,c) = a∧b ∨ a∧c ∨ b∧c` | **checked under caps (Prototype B)** |
| L2 | `for n: Nat for a b: Word(n) {Word.add(n, a, b) == Word.adc(n, a, b, False{}, False{}) : Word(n)}` | add factored through add-with-carry; the universal handle for carries | free by definition unfolding (one `{==}`); recommended to record as a named lemma in the proofs' shared scratch before the first theorem |
| L3 | `for n: Nat for a b: Word(n) {Word.cmp(n, Word.adc(n, a, b, f, c), …)}` — exact form to be fixed with the module's actual operations | carry-out of the n-th column; the fact downstream bounds need | open; shape to be fixed with `bsv-plan-proof-u64` against `pkgs/primitives/u64.bend` as it stands (`add_with_flags`/`sub_with_flags`), not against an imagined API |
| L4 | `for x y: U64.U64 {U64.add(x, y) == <checked-add two-word result> : Result<…>}` | record-level assembly of L1–L3; the carry bit `u64` exposes | belongs to `bsv-plan-proof-u64`; sized in §6 |

The `u64.bend` module already refuses overflow with `Fail{Overflow{}}`
(`add_with_flags`: `ov = ov1 || ov2` where `ov1 = is_lt(hsum, lx)`, `ov2 =
is_lt(hfin, hsum)`). L4 should state the *result relation* between the wrapping
sum limbs and the flags, not a magnitude identity:

```
u64_add_result_ok : for x y: U64.U64
  { match U64.add(x, y) : ... }   -- shape: Fail{Overflow{}} iff the h-carry fired, else Done{sum}
```

## 4. Recommended first theorem

**Recommendation: prove `L1`, then `L2`, then the `Word(32n)` instantiation of
the two-word assembly against `pkgs/primitives/u64.bend` — nothing wider.**

Scope: the full-adder carry structure and its direct lift to the checked
two-word add. Explicitly out of scope (report, don't prove):

- `Word.cmp` EQ-reflexivity [Superseded 2026-11-16: IMPLEMENTED as
  `bsv_plan_proof_word_cmp_refl` by bsv-plan-proof-word-bridge; the U32 lifts
  (`bsv_plan_proof_u32_cmp_refl`, `bsv_plan_proof_u32_is_eq_refl`) and
  `bsv_plan_proof_byte_list_eq_refl` are implemented with it. Base ships no
  `Word.cmp` lemmas; the repo carries its own in `LAWS.bend`/`PROOF.bend`.
  Not a blocker for L1/L2.]
- Any arithmetic modulo `p` (field) or `n` (group order), any inverse, any
  point law. Those are `bsv-plan-proof-field-bounds` / curve work, not this one.
- Kernel-checked claims of any kind (verdict is advisory).

Why this order: L1 is checked and tiny; L2 is free; the two-word assembly is
exactly the boundary the roadmap needs next (`bsv-plan-proof-u64` for LE8,
`bsv-plan-proof-field-bounds` for the generated multiply carry). Every
downstream bead can then reuse the same two proof idioms.

## 5. Induction route accepted by Bend 2.0.40

1. **Over `Word(n)`:** match `n` into `0n` / `1n+p`, then `match a b f c` on the
   head Bools (8 arms), rewriting with `%Laws.<name>(p, …)` for the tail. This
   is `Word.add_comm.go`'s shape and it is the only shape with a proven track
   record in Base.
2. **Over `List<U32>`:** match `Nil{}` / `h <> t`, rewrite with
   `%Laws.<name>(t)` — the `bsv_bytes_append_*` idiom already in `PROOF.bend`.
3. **Over records (`U64.U64`):** match the one constructor, then lift lemmas
   (`Equal.cong`-style, or `%rewrite` once the underlying word lemma exists).
4. **No `Nat` accumulator induction on magnitudes** — `1n+p` is used only as a
   count (list length, word length).

## 6. Cost model and measured prices

Gate decomposition (historical baseline): proof phase ≈ 518 s vs ≈ 16 s for the
module loop; the global gate is a batch-level cost, and the isolated-law caps
are 60 s / 2 GiB with a stop-at-one-timeout rule.

| Item | Estimate | Evidence |
|---|---|---|
| Prototype A (len 8 law) | < 0.5 s | measured, RC=0, 0.48 s wall |
| Prototype B (full_add, 8 arms) | same run | measured, same numbers |
| L2 (`Word.add == Word.adc`) | one `{==}` | trivially checked, same family |
| L1 as a committed law | < 1 s proof | same cost as Prototype B |
| L3 (carry-out shape to fix) | 5–20 min isolated | extrapolated from `Word.add_comm.go` (8-arm); flagged uncertain |
| L4 two-word assembly | 5–30 min isolated | needs L1+L3; flagged uncertain |
| Anything reaching the global gate | +≤30 s target, +measured in the batch gate | `PROOF-ENGINEERING.md` |

`planning/law-evidence.json` is pinned to the 227-law baseline (08e44a3); the
live count is 369 laws / 369 proof defs / 375 `{==}` closures. Regenerate with
`python scripts/inventory_laws.py` when a current inventory is wanted (the
tool, not this doc, owns those numbers).

## 7. Explicit risks and honest blockers

- **No `Word.cmp` lemmas exist in Base** (still a fact). The reflexivity
  family and U32 equality reflexivity are now proved in this repo (banner;
  `bsv_plan_proof_word_cmp_refl`, `bsv_plan_proof_u32_cmp_refl`,
  `bsv_plan_proof_u32_is_eq_refl`, `bsv_plan_proof_byte_list_eq_refl`).
  Every *remaining* universal comparison claim — ordering bounds, LE8 roundtrip
  via equality of decoded limbs — needs its own proved lemma in the same idiom.
  That is work, not impossibility, and a real but bounded cost for the full
  `bsv-plan-proof-u64` acceptance; the reflexivity core it needed is in place.
- **`Word.to_nat` is exponentially expensive.** Any erased law that mentions
  it must be rejected in review. If a future theorem appears to need it, the
  theorem is misstated.
## 8. What this unblocks

`bsv-plan-proof-u64` receives: the model (§2), the lemma ladder L1→L4 (§3), the
induction route (§5), and the statement-shape rules (§2.1). `proof-field-bounds`
inherits L3's carry-out form. The bug-class this model eliminates is exactly
the one the batch system cares about: carry/borrow and boundary-form defects
in visible limbs (CompactSize non-minimal boundaries were found by this same
vector discipline).

## 9. Commands and outputs (this bead)

```
$ wsl -- bash .scratch/run_br_proto.sh
{"tool":"scripts/run_bounded.py","label":"isolated-law","limits":{"timeout_seconds":60.0,"mem_bytes":2147483648,...},
 "wall_seconds":0.481,"peak_rss_kb":67568,"exit_code":0,"stdout":{"head":"ALL PROOFS CHECK\nUse --verdict for mathematical validity.\n"}} RC=0
```

Scratch artifacts (not committed): `.scratch/br_laws.bend`,
`.scratch/br_proof.bend`, `.scratch/run_br_proto.sh`. No `.bend` file in the
repo was modified by this bead; `LAWS.bend`/`PROOF.bend` untouched.
