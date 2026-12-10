# BRC-NNNN: <Title> — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/<category>/NNNN.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `<hash>`)
- **Normative dependencies read:** <list, e.g. BRC-42, BRC-43, BRC-16>
- **Bend modules reviewed:** <paths>
- **Review date / mode:** <date; inspection only, or list commands executed>
- **Status:** <spot-checked | spot-checked with findings | ...>

## 1. What the BRC requires (mathematics / wire rules)

<Restate in notation. Equations first, prose second. Include MUST/SHOULD
strength and any exceptions carved out by the text itself.>

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|

## 3. Correctness argument

<The chain of equalities / invariants that makes the code conform, and the
lemmas it reduces to (e.g. scalar-mul correctness, encoding round-trips).
Call out where the code takes a shortcut that is equivalent only under a
stated identity.>

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | <types/validation encoding the clause> | |
| Vectors | <compiled fixture lanes, oracle provenance> | fixed inputs only unless quantified |
| General proof | <quantified `LAWS.bend` laws, or "none found"> | note definitional vs substantive |
| Kernel | <PROOF.bend entries / verdict status, or "not re-run in this review"> | |

Cross-check `planning/capability-evidence.json` and
`planning/brc-coverage.json` for the repo's own claimed status; flag any
disagreement with this review.

## 5. Gaps, divergences, and adapter-delegated parts

<Stricter-than-spec checks, spec behaviours delegated to host adapters
(network/storage/UI/clock/entropy/trusted chain data), helper-level bugs,
unproven identities, naming/toy-module traps. Each item: severity for
conformance, and whether it affects the main execution path.>

## 6. Verdict

<One paragraph: conforms / conforms boundedly / does not conform, on which
clauses, resting on which evidence tier. No broader claim than the
evidence supports.>

## 7. Suggested follow-ups (separate tasks, not done here)

<Optional. This spot-check series makes no code changes.>
