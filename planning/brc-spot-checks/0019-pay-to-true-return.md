# BRC-19: Pay to True Return — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0019.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3602b4fdb89f39cbe8e9f34bdacf18f90e9d909da550012aba8219e06197f7df`.
  Whole spec is 37 lines.)
- **Normative dependencies read:** BRC-18 (template it mirrors, with
  OP_TRUE first opcode).
- **Bend modules reviewed:** `pkgs/script/templates_extra.bend`
  (TrueReturn builder/recognizer, shared return engine),
  `pkgs/script/control.bend` + `interpreter.bend` (execution).
- **Review date / mode:** 2026-12-09; inspection only (builder
  re-verified at `templates_extra.bend:543-558`). No code changed, no
  gate re-run.
- **Status:** spot-checked with findings (**template/execution conform;
  the ≥1-satoshi clause is entirely unimplemented**).

## 1. What the BRC requires

Same template as BRC-18 with OP_TRUE first: `TRUE RETURN <data…>`
(lines 23–33), **plus one normative addition over BRC-18: "at least one
satoshi must be locked in the output"** (line 23). Rationale: OP_FALSE
outputs are non-spendable with no value; OP_TRUE makes outputs
spendable and value-bearing (lines 7, 13–17) — "a fully-open system in
which anyone can redeem these tokens" (line 37). OP_TRUE executes as
OP_1 pushing truthy `[1]`, so RETURN halts with a truthy top:
spendable with empty unlocking script. No data limit or push rule stated.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Bytes `51 6a <pushes>` | `TrueReturn{data}` (`templates_extra.bend:543-544`, verified); `true_return_bytes = [81,106] ++ encode_fields(data)` (`:555-558`, verified) | Canonical minimal pushes (local policy, as BRC-18) |
| Recognition (OP_1 head, distinct from 18) | `recognize_true_return_bytes`, `expected_first=81` (`:680-681`); cross-distinctness law-pinned | Same opaque-tail hole as BRC-18 (§5.2) |
| Spendable execution (anyone redeems) | OP_1→`[1]`, RETURN halts, truthy top ⇒ `verified` (`control.bend:167-174, 353-358, 604-613` per research); lane `brc19-return-opaque-tail` lock `516a4c` → verified (`fixtures.jsonl:49`) | Correct semantics, generic machinery |
| **≥1 satoshi locked** | **Nowhere:** `TrueReturn` carries only `data` (verified `:543-544`); sole mention is a comment (`:537`); no amount field in builder/recognizer/lane | §5.1 main gap |

## 3. Correctness argument

Template/execution correctness mirrors BRC-18 with truthy top: builder/
recognizer roundtrip (law-pinned), RETURN halts before data tail,
final truth true ⇒ spendable with empty unlocking — exactly the
anyone-redeems model. The satoshi clause, however, is a statement about
the *output value* in a transaction, a layer this template module never
sees: nothing in the type, builder, recognizer, or the sole execution
lane carries or checks an amount, so a 0-satoshi OP_TRUE OP_RETURN
output is indistinguishable from a compliant one here. Enforcement
would have to live in a transaction/output validation layer, where no
BRC-19 evidence exists.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Distinct `TrueReturn` type; shared return engine with BRC-18 | No amount representation to contract-check |
| Vectors | `brc19-return-opaque-tail` → verified (`conformance/fixtures/script-engine/fixtures.jsonl:49`) — truncated-push tail only; lane carries no `source_satoshis`, so the ≥1-sat clause is unexercised | No well-formed-data-push execution lane; no recognizer fixture lane |
| General proof | Closed laws: builder `[[4]] → [81,106,84]`, recognizer roundtrip, cross-distinctness vs BRC-18 (`LAWS.bend:2558-2560, 2610-2616`) | Single-input pins |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `19/true-return` is `delivered-bounded` but its
assumption claims "No retained fixture lane for BRC-19 in this tree" —
**stale**: `brc19-return-opaque-tail` exists (uncited). (Also note
`LAWS.bend:2537-2538` mislabels BRC-19 with BRC-29's title — doc nit.)

## 5. Gaps, divergences, and adapter-delegated parts

1. **≥1-satoshi rule unimplemented and unevidenced** (main gap): absent
   from type, builder, recognizer, and lane. This is the spec's only
   normative addition over BRC-18.
2. **Recognizer opaque-tail truncation** (shared with BRC-18 doc §5.1):
   trailing `ReturnTail`/nonminimal push silently dropped on recognition.
3. **Stale capability evidence:** "no retained lane" contradicted by
   `fixtures.jsonl:49`; lane itself covers only the truncated tail and
   carries no amount, so even cited it wouldn't evidence the satoshi clause.
4. No data limits (mirrors spec silence); minimal-push canonicality is
   local policy beyond the text.

## 6. Verdict

**Partial (delivered-bounded for template bytes + execution; satoshi
clause is a GAP).** The OP_TRUE distinction, builder/recognizer symmetry
with BRC-18, and truthy-top spendable execution are correctly
implemented and law/lane-evidenced. The spec's one distinguishing
normative clause — at least one satoshi locked — has no implementation
or evidence at any layer examined, and the capability record is stale
about the execution lane that does exist.

## 7. Suggested follow-ups (separate tasks, not done here)

- Enforce/check the ≥1-sat rule at the transaction/output layer that
  consumes TrueReturn outputs (with a 0-satoshi negative control), or
  record it as a host duty in the ledger.
- Fix recognizer tail-dropping (shared with BRC-18) and refresh clause
  `19/true-return` evidence to cite `brc19-return-opaque-tail`.
