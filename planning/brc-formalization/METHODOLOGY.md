# Methodology (binding for all assessors)

## Sources, in authority order
1. Pinned BRC text in `ReferenceRepos/BRCs/...` at the SHA-256 in
   `planning/brc-coverage.json`. Verify the hash; cite section + line range.
2. Production Bend under `pkgs/`, `library.bend`, `cli/`, `adapters/consumer/`.
3. `LAWS.bend`, `PROOF.bend`, `pkgs/**/*_proofs.bend`, `conformance/` fixtures,
   `planning/capability-evidence.json` (a lead — reopen the cited files).
4. `planning/brc-reviews/NNNN.md` and archived spot checks — only after an
   independent reading; record agreement/disagreement, never copy verdicts.

## Per-requirement workflow
1. Read the complete pinned document first. Decompose compound clauses into
   independently assessable obligations. For a new document assign
   `BRC-NNNN-R001…` in document order. On reassessment retain the existing
   IDs, append missing obligations and link any split to its original ID.
   Preserve MUST/SHOULD/MAY/definition strength exactly (`normative_strength`).
2. For each obligation, trace the *reachable production path*: public entry →
   validation/permission → execution → result/commit, per surface (Bend,
   library, CLI, C, JS, native wallet, JS wallet). A helper that no production
   caller reaches is `UNREACHABLE`/`PARTIAL`, not `IMPLEMENTED`.
3. Read the exact law statement (quantifiers, domain, preconditions) and its
   paired proof. Check: does it assume the condition it should establish? Is the
   caller inside its domain? Closed `{==}` = one case only. Name ≠ scope.
4. Classify independently: Nature (A), Implementation (B), Evidence (C),
   Consumer surfaces (D), Verdict (E) — enums in
   `schema/requirement.schema.json`. Never escalate evidence:
   `source_inspection_only` ≠ `EXECUTABLE` ≠ `PROVED` ≠ `KERNEL_VERIFIED`
   (kernel claims need a revision and a verdict record).
5. Adversarial step for security/transaction-critical requirements: write the
   distinguishing counterexample (wrong recipient/height/origin/index, overflow,
   replay, bypass path, commit-before-success). Label honestly:
   `static_contradiction` (code inspection proves it) / `reproducible_failure`
   (actually run) / `hypothetical` (plausible, unconfirmed) /
   `historical_repaired` / `not_applicable`. Hypotheticals are never VIOLATED.
6. Be conservative: `UNKNOWN`/`INDETERMINATE`/`INSUFFICIENT_EVIDENCE` are
   correct answers for lower-reasoning passes. Invent no file, symbol, line,
   hash or test result. Evidence `path`+`symbol`+`lines` must resolve
   (validator checks).

## Difficult formalization
For requirements that cannot carry one general proof, record in rationale +
`recommended_verification`: ideal guarantee, current guarantee, exact gap, why
hard, recommended strategy (limb lemmas / parser soundness / roundtrip +
canonicality / transition invariant / full-width fixture / differential test /
mutation / bounded exploration / host contract / consumer qualification),
residual risk.

## Host-dependent requirements
Separate: (a) what the world must provide, (b) what the host is trusted to
establish, (c) what Bend validates itself, (d) missing/stale/malformed evidence
behaviour, (e) adversarial-host effect, (f) discoverability by wallet devs.
A real-world fact may be unverifiable while acceptance of evidence about it is
fully formalizable — assess the acceptance rules in Bend.

## NON_FORMAL / deferral
`NON_FORMAL` needs a written rationale (validator enforces length; make it
substantive). Before deferring any document, scan for embedded deterministic
clauses (formats, bounds, algorithms) and assess those separately.

## Audit-only assignments

These limits apply to workers delegated the inventory audit. For a request to
[implement a BRC end-to-end](../../AGENTS.md#implement-brc-n-end-to-end),
use the same assessment method and complete both implementation passes.

Write ONLY allocated `reviews/NNNN.{json,md}`. No protocol/law/proof edits, no
shared-manifest edits, no `verify.ps1`, no proof sweeps/kernel runs, no
spawning. Narrow bounded checks only; prefer retained records.

## Human-readable report (`reviews/NNNN.md`) must contain
Title/number/pinned source+hash · purpose/scope · overall scoped judgment ·
requirement table (ID, strength, verdict, evidence) · Bend map · laws/proofs ·
fixtures · C/JS availability · wallet usability · host obligations ·
contradictions/missing · hard-to-formalize items · next actions · beads ·
confidence/uncertainties. State revisions audited.
