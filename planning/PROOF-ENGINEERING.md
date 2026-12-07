# Proof engineering and evidence techniques

> Rules live in [AGENTS.md](../AGENTS.md), which wins any conflict. The resource
> policy is in [AGENTS.md §8](../AGENTS.md#8-resources) and the gate is in
> [§7](../AGENTS.md#7-verification). This file collects **techniques** for
> carrying out a bead within those rules.

## 1. Targeted checks and the batch gate

From the worktree, run the checks for the modules and namespaces you changed:

```bash
bend pkgs/<layer>/<module>.bend --check-only
python3 scripts/proof_groups.py --check-prefix bsv_plan_<slice>_ \
  --out-dir .scratch/proof-preflight
```

Also check any existing law prefixes affected by your changed imports, and run
the changed fixture suites with their negative controls.

- The planner rejects conflicting canonical imports before it spawns Bend. Use
  one alias per module across both canonical files.
- Preflight takes one proof slot and stops at the first failing group.

Before the coordinator starts the batch gate, record three things for each new
suite:
- the gate call site;
- the suite name expected in the gate output;
- the positive and negative fixture counts.

Before closure, check that the gate log contains each recorded suite result.

### Following a long gate

Run the gate once from the frozen integration worktree, with output going
straight to a file:

```powershell
pwsh -NoProfile -File scripts/verify.ps1 *> .scratch/gate.log
```

Read progress with short separate commands:

```powershell
Get-Content .scratch/gate-progress.jsonl -Tail 5
Get-Content .scratch/proof-progress.jsonl -Tail 2
Get-Content .scratch/gate.log -Tail 8
```

What each file holds:
- `gate-progress.jsonl` records stage starts, stage results and the final gate
  exit.
- `proof-progress.jsonl` lists completed groups, and active groups with their
  elapsed times, about every ten seconds.
- Fixture compiles can stay quiet until they exit.

Acceptance rests on the final process exit, the terminal success marker and the
fingerprinted report. A missing exit event means the result is unknown.

**Proof cache.** The normal gate reuses matching results from
`.scratch/proof-group-report.jsonl`.
- Fresh checks are needed when the report is missing, when a group's inputs
  change, or when `-FreshProofs` is set. A new worktree starts cold.
- Timings for reference:
  - The fresh Batch B gate (118 groups) took 1 h 22 m. One BRC-77/78 SDK-example
    group took 53 m of that, and is queued for triage.
  - A warm gate with few changed groups is much faster.
- Elapsed time is not a reason to retry, split or stop (AGENTS.md §8).

## 2. What the evidence means

Record these four kinds separately for each public capability:

| Evidence | What may be claimed |
|---|---|
| Contract | Named BRC clauses translated into types, validation rules and explicit adapter assumptions |
| Vectors | The actual Bend implementation agrees with cited positive and negative fixtures |
| General proof | The exact quantified statement and its preconditions, proved constructively |
| Kernel | The named statement also passed the pinned BendTT/Lean checker |

- Closed equalities proved by `{==}` are evidence for those inputs only. Names
  such as `roundtrip`, `associative`, `sound` or `deterministic` don't widen
  that scope.
- An oracle constant is not an executed conformance test.
- A self-equality of a function call is not an independent correctness argument.
- Toy curves are examples only. They must never be imported into the public
  real-parameter path.

Changing existing laws follows the [law-change procedure](LEGACY-LAW-SCOPE.md).
- A fixture runner or a selected kernel subset never closes a bead whose
  acceptance requires an unproved general theorem.
- Neither does an OPEN ledger entry.

## 3. Numeric and allocation rules

1. **Values use bytes or binary limbs.** `Nat` is for structurally bounded
   counts, never for satoshis, wide offsets, scalars, Script integers or field
   values. Check a wire count against the remaining input and the configured
   work limits before converting it to a small `Nat`. A rejected local limit is
   `ResourceLimit`; it does not assert that the protocol forbids the input.
2. **Keep the field modulus p separate from the group order n.** A generic
   `U256` bit container is not automatically a canonical field element or
   scalar. Untrusted byte lists need range and length checks before
   construction.
3. **Multiplication uses generated, bounded limbs.**
   - With 16-bit digits, a single product plus a digit plus a carry fits in
     `U32`. Summing a whole diagonal without splitting and propagating carries
     does not.
   - Prove or document the exact bound at every accumulation and reduction step.
     Random vectors cannot prove a carry bound.
   - Check the generated Bend output, not only the Python simulator.
4. **Keep parse work linear in the input consumed.** Use a cursor or remainder,
   and reverse-accumulate output; never append to a growing prefix on every
   step. Bound DAG traversal by unique vertices and edges, never by expanding
   every path.
5. **Partition owned data before parallel calls.**
   - Do not clone a whole transaction graph or a large `Array` into every branch.
   - Immutable domain values may be `Data`. Affine buffers stay `Type` and are
     returned alongside the result.
   - A proof can carry a reusable result witness, plus equations about the
     consumed buffer, instead of consuming that buffer twice.

## 4. Choose the proof before the computation

Match the proof shape to the structure:

| Structure | Proof shape |
|---|---|
| Parser composition | Induction over the consumed structure, plus a remainder lemma |
| Bit or limb loop | An accumulator invariant |
| Graph safety | Reasoning over an accepted prefix and explicit validated roots |
| State transition | Case analysis over its constructors |
| Parallel equivalence | Comparison against an independent sequential specification sharing the same hash interface |

None of these requires enumerating a numeric domain, all UTXO subsets or all
permutations.

Treat hash compression and curve arithmetic as named interfaces in structural
proofs. Instantiate them with the real implementation in a small set of
independent fixtures. Keep these distinctions explicit:
- A Merkle fold equation proves consistency with a supplied root. Cryptographic
  binding additionally assumes collision resistance and a trusted chain view.
- ECDSA algebra is distinct from unforgeability.
- A wallet state model is distinct from authorization by a real user.
- Never turn these assumptions into `True` callbacks in a public verifier.

A general arithmetic or group proof needs an explicit strategy: a binary
representation, a semantic map, preconditions, a loop invariant and small
reusable lemmas.
- Reuse an existing strategy where one applies.
- Never normalize a complete 256-bit signature, field exponent or curve point to
  obtain a universal theorem.
- When a cold gate is dominated by repeated normalization, use compositional
  checkpoints for required proofs. Concrete regression vectors move to fixtures
  instead.

**When `{==}` fails on variables**, reduction alone is not enough.
- Try structural induction, a recursive helper lemma, and `Equal.cong` or a
  rewrite.
- Missing Base lemmas are local work unless a reduced example shows a real
  language defect.
- Base 2.0.40 includes `Word.mul`, and the retained word-comparison proof passes
  `--verdict`.

## 5. Running heavy vectors

- `bend file.bend` with a value-returning `main` runs in the normalizer. For
  heavy vectors, compile a dedicated runner (`bend ... -o ...`) and run that
  binary; an `IO` main can print the result. Prefer `scripts/conformance.py`.
- A Python or TS oracle must be independent of the generated implementation,
  pinned and deterministic.
- Time the compiler, the checker and compiled execution separately when the
  cost informs evidence design.

## 6. Breadth contracts

A catalog contract bead is deliberately bounded. It covers:
- the listed request, record, grammar or frame boundary;
- exact field validation;
- the named pure transition, where one is specified.

Extract the relevant MUST and SHOULD clauses into its requirements ledger.
Assign each clause to one of: implemented evidence, an explicit dependency, an
external adapter, or a stated later gap.
- Do not invent a serialization for a BRC that only describes behaviour.
- Do not turn a non-normative opinion into an executable protocol.
- An underspecified clause gets a typed `Unsupported` outcome and a linked
  ambiguity record.

Keep signed-payload construction distinct from signature verification. Types
alone do not authenticate a message. Codecs may hold cryptographic bytes
opaquely, but the capability report must say verification is unavailable until
the real backend is wired.

## 7. Dependencies

A dependency needs a concrete consumed artifact, theorem or semantic contract.
- Reading the same BRC text is not, by itself, a blocking dependency.
- Keep catalog dependencies where shared records or transitions are actually
  required.
- When a primitive can proceed independently, use a cited BRC and an explicit
  local interface.
