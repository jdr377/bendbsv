# Domain Concepts & Paradigm Translation Guide

> **Background, not rules.** This guide explains Bend idioms for porting from
> [`ReferenceRepos/ts-stack`](./ReferenceRepos/ts-stack) and implementing
> [`ReferenceRepos/BRCs`](./ReferenceRepos/BRCs). Rules live in [AGENTS.md](./AGENTS.md).
> Where the two disagree, AGENTS.md wins.

---

## 1. Paradigm Rosetta Stone

| TypeScript (`ts-stack`) | Bend (`bend-bsv`) | Rationale |
| :--- | :--- | :--- |
| **Mutable class instances** (`tx.addInput(...)`) | **Pure algebraic datatypes** (`Tx{...}`) | Values are immutable. A transformation returns a new value. |
| **Garbage collector** | **Affine typing** | A variable is used at most once unless it is `Data` and bound with `+`. Nodes are freed when matched. |
| **Exceptions** (`throw new Error(...)`) | **Sum types** (`Maybe<T>`, `Result<T, E>`) | Every failure mode is explicit in the type. |
| **Promises and async/await** | **Pure transitions with `IO` in the CLI and adapter runners** | Validation is pure. Effects belong to adapters. |
| **Event-loop concurrency** | **Parallel branches** (`a b = f(x) f(y)`) | Independent computations can run on separate CPU threads. |
| **Number / BigInt** | **Bytes, `U32`/`U64` words, generated limbs** | `Nat` is unary. Use it only for small counts (§6). |

---

## 2. Affine resource management

In Bend:
- A variable is **affine** by default, so it can be used at most once.
- A datatype declared `is Data` can be reused when it is bound with `+`:
  ```python
  type Outpoint is Data:
    Outpoint{txid: +List<U32>, vout: U32}

  def inspect(pt: Outpoint) -> (U32 & Outpoint):
    match pt:
      case Outpoint{+txid, +vout}:
        # vout and txid can be reused because of `+`
        (vout, Outpoint{txid, vout})
  ```
- Declare persistent Bitcoin structures (transactions, keys, hashes, outpoints)
  as `is Data`. Use `is Type` for proofs, erased terms and single-use buffers.
  Return an affine buffer alongside the result instead of consuming it twice.

---

## 3. Error handling

Never write stubs that crash at runtime. Model outcomes explicitly, and keep
distinct failure kinds distinct (`Invalid`, `Unsupported`, `MissingDependency`,
`UntrustedAnchor`, `ResourceLimit`):

```python
type Result<T, E> is Data:
  Ok{val: T}
  Err{err: E}

# A CompactSize value is a U64, never a unary Nat.
def parse_compact_size(bytes: +List<U32>) -> Result<U64.U64, ParseError>:
  match bytes:
    case Nil{}:
      Err{Truncated{}}
    case Con{h, t}:
      ...
```

---

## 4. Parallelism conventions

Bitcoin validation is often tree-shaped. When two branches are independent,
write them in parallel form:

```python
# Sequential
left_root  = compute_root(left_tree)
right_root = compute_root(right_tree)

# Parallel
left_root right_root = compute_root(left_tree) compute_root(right_tree)
```

Partition owned data before the split. Don't clone a whole transaction graph
into every branch. The pinned toolchain runs parallel branches on CPU threads
only. It has no working GPU backend, so don't add `!` annotations.

---

## 5. Laws and proofs

Each law states a property that a pinned BRC clause requires, or a labelled
supporting or local-policy property. Its proof lives in `PROOF.bend`.

1. **The law** (`LAWS.bend`), here a real quantified theorem over byte lists
   (supporting a cursor/parser property):
   ```python
   law bsv_plan_proof_cursor_take_prefix_append:
     for xs: +List<U32>
     {CursorProofs.take_prefix_append(xs) == xs : +List<U32>}
   ```
2. **The proof** (`PROOF.bend`): structural induction on `xs`. Base case `{==}`;
   step case invokes the induction hypothesis and rewrites, then closes with
   `{==}`. See `def Laws.bsv_plan_proof_cursor_take_prefix_append` for the pattern.

Concrete heavy vectors (full-width signatures, SDK transcripts, multi-block wire
data) are compiled fixtures, not laws. A law that is wrong gets corrected through
the procedure in AGENTS.md §5. A law that is right but unproved stays open, and
its bead stays open with it. Neither case is fixed by weakening the statement.

---

## 6. Numbers: counts are `Nat`, values are bytes or limbs

`Nat` is unary, so its cost grows with its magnitude. It suits **counts**: list
lengths, recursion counters and script lengths, all small and ideally forced
small in `U32` first (`… % 64`). It does not suit **values**: satoshis, scalars,
field elements and hashes. Their magnitudes (2^32 to 2^256) become intractable
the moment the proof checker normalises them.

The repository follows the limb style of **element-crypto** on the Bend hub:

- Bytes and words are `List<U32>` or wrapping `(a + b : U32)` arithmetic.
- Field and scalar elements are generated limb structs (see
  `scripts/gen_fe256.py` and `scripts/gen_scalar256.py`). Carries are bounded,
  and every bound is proved or documented. Don't hand-edit generated limb code.
- No `Nat.pow(2, 255)` or other `2^k` terms anywhere.

Rules of thumb:

- If a `Nat` can exceed about 10⁵ at runtime, it is a value in disguise. Use
  bytes or limbs.
- Check a wire count against the remaining input and the configured limits before
  converting it to a small `Nat`. A rejected local limit is `ResourceLimit`, not a
  protocol violation.
- Never match literal `0` with a catch-all on `U32` inside a recursive loop. Use
  `U32.is_eq` with a `Bool` helper.
