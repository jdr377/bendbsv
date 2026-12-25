# AGENTS.md — Contributor & Agent Guidelines

This document states the normative engineering rules for working in this
repository. If another document conflicts with it, **this file wins**.

- **Predict and preemptively address my criticisms.**

## 1. What We Are Building

A pure-Bend implementation of the BSV protocol as specified by the pinned BRC
specifications (`ReferenceRepos/BRCs` when checked out locally; hashes pinned in
[`planning/brc-coverage.json`](./planning/brc-coverage.json)). Two runnable
surfaces sit on top of the library: the public entrypoint `library.bend` and the
offline verifier `cli/verify.mjs` (with Bend core `cli/verify_core.bend`), plus
the C/JS consumer bridge in `adapters/consumer/`. Network, storage, UI, clock,
entropy, and trusted chain data are host adapter inputs, never library code.

- Background: [`README.md`](./README.md), [`CANONICAL_INTENT.md`](./CANONICAL_INTENT.md), [`CONCEPTS.md`](./CONCEPTS.md).
- Assurance & release status: [`planning/RELEASE-REVIEW.md`](./planning/RELEASE-REVIEW.md), [`planning/KERNEL-RESULTS.md`](./planning/KERNEL-RESULTS.md).
- Deep references (read when needed):
  - [`planning/PROOF-ENGINEERING.md`](./planning/PROOF-ENGINEERING.md): proof and numeric techniques.
  - [`planning/LEGACY-LAW-SCOPE.md`](./planning/LEGACY-LAW-SCOPE.md): law-change procedure and ledger.
  - [`planning/law-triage/README.md`](./planning/law-triage/README.md): per-law triage dispositions.

### Implement BRC-N end-to-end

The BRC number is a complete assignment. Own the path from the pinned
document to a result another developer can reproduce. Find the relevant
modules, callers and checks yourself. Follow this loop for the named
document. Use the work order below when choosing unassigned work.

**1. Define success from the document.** Find `standards[].number` in
[`planning/brc-coverage.json`](planning/brc-coverage.json). Verify the
path and SHA-256 (`python -B scripts/brc_review_queue.py` checks the pins).
Read the entire pin, including examples, exceptions and normative dependencies.
Resolve a mismatch against the pinned revision
before claiming compliance. Derive expected behavior before consulting
implementations, old verdicts or SDKs.

- Identify every actor, direction, condition, default, required result,
  refusal and effect on state. Preserve MUST, SHOULD and MAY. Distinguish
  local policy, ambiguity, external facts and informative text. Check even
  deferred documents for embedded deterministic rules.
- Reconcile with `planning/brc-formalization/reviews/NNNN.json` using stable
  requirement IDs. Reuse the numbered review. Find or create one implementation
  Bead and record the acceptance contract before coding. For each applicable
  behavior name the public call, independent expected result, positive case,
  distinguishing near miss and observable consumer effect. Include a case
  outside the rule's domain when relevant. Explain any inapplicable surface.
- Scope covers the whole document. Start with the highest-consequence
  operation and follow it through both passes. Repeat for the remaining
  obligations. Reuse shared primitives and previously qualified dependencies.
  Check the assumptions where BRCs meet. Fix necessary dependencies without
  launching another catalogue review.

**2. Pass one, specification to Bend.** Trace the reachable production path.
Run the existing behavior against the expectations first. Repair deterministic
rules in pure Bend and expose them through the library. Keep clocks, keys,
storage, network and approvals explicit. State what Bend checks about these
inputs and what the host must establish. If existing code suffices, demonstrate
that directly. For genuinely advisory text give the rationale and stop there.

State each tractable invariant in `LAWS.bend` and check its paired proof.
Check that the premises are reachable and do not assume the conclusion.
Run compiled fixtures against independent answers. Use the [case selection
guide](planning/brc-reviews/README.md#choosing-distinguishing-cases).

**3. Pass two, Bend to observable behavior.** Build production artifacts or
verify their manifest, inputs and hashes. Drive shared cases through independent
C and JS callers using only the public package. Preserve common IDs and
expectations. Add boundary cases specific to each surface. Check declarations,
dispatch, bytes, errors and limits. Exercise any relevant CLI. Implement
missing required paths. Keep protocol decisions in Bend.

Leave a runnable example or test a wallet author can follow without reading
the bridge or fixture internals. Use the result in the next real operation
through a consuming wallet or other client. Use synthetic data offline. A disposable copy
of the unmodified client can consume a fresh local package. A patch that
only runs on a temporary copy leaves integration open. Inspect refusals,
events and durable effects where relevant. Show that bypassing or altering
the Bend decision breaks a named consumer check. Agreement between two
wrappers can hide a shared bug. Separate staged, installed and live evidence.

**4. Repair and finish.** Keep the smallest failing case. Recheck the
reading and oracle, then the Bend rule and laws, codec, adapter and host.
Fix the responsible layer, replay both passes and check affected dependants.
Challenge your own result and repair achievable omissions in the same task.
Do not change the expected answer just to match the implementation.

Update the [numbered review and evidence](planning/brc-reviews/README.md#how-to-extend-a-review).
Give one bounded replay command, the tested revisions and a compact answer
to **what can a consumer rely on, what must the host supply, and what remains
unverified?** Reconcile every obligation. Close only the demonstrated scope.
If a required path remains missing or untested, report partial with the
specific blocker and smallest next check. Keep the original obligation open.
Once the agreed behavior is demonstrated, stop. Track wider research or
deployment goals separately.

### Work order and delegation

- [CORE-ASSURANCE.md](planning/CORE-ASSURANCE.md) owns current priorities,
  holds and exit criteria. Beads records live state. Earlier roadmaps and
  closed epics preserve history. A ready issue does not lift an owner hold.
- Assign one accountable Bead per active workstream. Default to one active
  stream, at most two with independent ownership. Park paused work with
  its remaining criterion. Close against the original scope with evidence.
  Keep deployment gaps visible separately. Issue counts cannot measure conformance.
- Before delegation the coordinator records the pinned clause or local rule,
  consuming path, exact theorem signature and premises when applicable,
  distinguishing mutation, expected failure and stopping condition. A blocked
  proof needs a minimal reproducer. A change of claim needs review.
- Run the unmodified control first. Challenge a high-impact change with a
  type-correct mutant in a disposable copy and identify the exact failing
  assertion or theorem. A timeout or unrelated failure is inconclusive.
  The implementer repairs achievable omissions. An independent reviewer
  challenges the contract and evidence before accepting a high-impact claim.

### Cryptographic acceptance

For full-width cryptography, accept a defined behavior at the **executable**
tier when independent golden vectors cover its meaningful boundaries,
the production paths agree with those answers, and distinguishing controls
fail as expected. Explain why each class matters. Keep tractable structural
proofs and existing proof obligations. Record any wider mathematical claim
separately. Exhaustive key enumeration is never an acceptance test.

## 2. Compatibility & Change Policy

1. **Compatibility commitments:**
   - BRC wire formats and behaviour stated by the pinned BRC text.
   - The `library.bend` v2 public API surface.

   Internal modules and helpers should be fixed **in place** with callers
   updated directly. Do not keep broken behaviour alive "for compatibility", and
   do not add parallel `_checked` / `_real` / `_v2` wrappers beside a broken
   original.
2. **Laws are not a scoreboard.** Never report raw law counts as progress or add
   "no law weakened / only appended" boilerplate. Report a concrete
   **law-change summary**: added, corrected, strengthened, moved to fixtures,
   and retired, each with its ledger row in `planning/LEGACY-LAW-SCOPE.md`.
3. **Full-width cryptographic vectors belong in fixtures, not laws.** Structural
   limb-arithmetic laws live in `LAWS.bend`; full-width ECDSA, Schnorr, Rabin,
   curve-point, HMAC-DRBG, and PBKDF2 vectors belong in compiled `conformance/`
   fixtures.

## 3. Laws

### 3.1 Source of truth

A protocol law states what a cited, pinned BRC clause requires, preserving its
conditions and `MUST` / `SHOULD` / `MAY` strength.

- Reference SDK behaviour (`ts-stack`) is interoperability evidence, never the
  normative source of a law.
- Supporting mathematics and local policy (resource limits, typed errors,
  stricter input rules) may be laws when explicitly labelled in the comment
  above them.

### 3.2 What belongs in `LAWS.bend`

- Quantified (`for`) theorems: roundtrips, soundness, rejection of an entire
  input class, transition invariants.
- Small boundary and negative cases that pin a BRC clause and reduce quickly
  (empty input, maximum length, off-by-one).
- Compositional checkpoints that chain into a required theorem.

### 3.3 What goes in compiled `conformance/` fixtures instead

Each fixture carries exact bytes, expected outcome, and provenance:

- Full-width signatures (ECDSA, Schnorr, Rabin), multi-round HMAC-DRBG and
  PBKDF2 runs, and curve-point vectors.
- Multi-block wire, Script, or envelope transcripts, and SDK sample messages.
- Bulk regression vectors.

### 3.4 Changing an existing law

Use the disposition classes and ledger in
[`planning/LEGACY-LAW-SCOPE.md`](./planning/LEGACY-LAW-SCOPE.md):

- **A genuine BRC or mathematical guarantee keeps its proof obligation.**
  Strengthen or restate it, never weaken a statement to make it pass.
- **Correct or retire** laws that pin a bug, test a retired stub
  (`Unavailable{}` / `MissingDependency{}`), model a toy parameter set, or check
  a naive self-equality.
- **Move concrete examples to fixtures** once the compiled fixture runs in the
  gate.
- **Every law change gets a ledger row** in `planning/LEGACY-LAW-SCOPE.md`,
  uses `ALLOW_LAW_UPGRADE=1` for the pre-commit hook when enabled, and updates
  affected `planning/capability-evidence.json` citations followed by
  `python scripts/check_capability_evidence.py`.

### 3.5 Names don't change scope

A closed `{==}` law is evidence for that single input, regardless of its name.

## 4. Evidence and Claims

Record these four tiers separately, and claim only what has been verified:

| Kind | What it shows |
|---|---|
| Contract | Named BRC clauses translated into types, validation rules, and adapter assumptions |
| Vectors | The real implementation passes cited positive and negative compiled fixtures |
| General proof | A quantified law is proved under stated preconditions |
| Kernel | The same statement passes `bend PROOF.bend --verdict` (Lean 4.34 / BendTT) |

- Keep runnable evidence and fixtures outside `.scratch/`.
- A hex string in a source file is not an executed test.

Use one authoritative pure Bend codec per shared wire format. Keep transport
framing separate. Exercise bytes through the production path and independent
callers. Any second parser needs an explicit reason and differential tests
for canonical and malformed inputs.

Retain one replay command, compact results, revision and input bindings,
fixtures and minimal counterexamples. Keep raw iteration logs and builds in
ignored directories. Identify installed, staged and live results separately.
Define expected case IDs per surface before running. Reject missing, extra,
duplicate, failed or stale results. Check exit status and explicit success
markers, including the inner process when a runner emits JSON. A marker
alone cannot stand in for individual results.

## 5. Verification

Agents run targeted checks. The maintainer owns `verify.ps1` and kernel
verdicts. The commands below document both roles.

**On every Bend-changing commit:**
- `bend <module> --check-only` for each changed module.
- `python3 scripts/proof_groups.py --check-prefix <namespace>_` for each changed
  or affected law namespace.
- The affected conformance fixture suites, including their negative controls.

**Full verification gate:**
- `pwsh -NoProfile -File scripts/verify.ps1` runs proof groups, module checks,
  and retained conformance/CLI suites. Acceptance requires exit `0` and its
  terminal success marker.
- `verify.ps1` reuses proof groups, module type-checks, and compiled/contract
  fixture receipts whose full cryptographic input closures are unchanged; pass
  `-FreshProofs`, `-FreshModules`, `-FreshFixtures`, or `-FreshAll` when a cold
  run is required.
- For docs/tooling/evidence-only changes, run the relevant validator (e.g.
  `python scripts/check_capability_evidence.py`).

**Kernel qualification (`--verdict`):**
- `pwsh -NoProfile -File scripts/kernel_check.ps1 -Group <N>` (single group) or
  `-Fuel 1600000000` (full corpus).
- Never retire a law just to turn `--verdict` green.

## 6. Resources

Limits protect the host from swap thrash. Use the defaults of
`scripts/run_bounded.py`, `scripts/proof_groups.py`, and
`scripts/conformance.py`. **Do not pass `--timeout`, `--max-rss-mb`, or
`--mem-mb` overrides.**

| Guard | Default |
|---|---|
| `--mem-mb` | 65536 MiB `RLIMIT_AS` (virtual; zero physical cost) and a 64 MiB stack |
| `--max-swap-mb` | 512 MiB `VmSwap` across the process group (exceeding kills the run with exit 123 and `killed_for_swap=true`) |
| `--max-rss-mb` | 10240–12288 MiB solo, or 3584–6144 MiB per parallel proof slot (scaled automatically) |
| `--timeout` | 0 (disabled) for proofs; `conformance.py` has 1800 s compile and 900 s execution backstops |

From the repository root in Linux or WSL, run one heavy job at a time.
Use the outer deadline **in addition to** the default inner guards.

```bash
bash scripts/agent_job.sh doctor
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py -- bend "$module" --check-only
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix "$prefix"
```

Set `module` to a changed file and `prefix` to the affected namespace
including its trailing underscore. Use `job` (600 seconds) per heavy step,
including builds and compiled suites. Reserve `probe` (120 seconds) for
short diagnostics. A resource stop or timeout is inconclusive. Isolate the
smallest failing case, split independent checks or factor a reusable lemma.
Keep the original claim and test set. Record the obstruction if it persists.

## 7. Bend Rules

- Before editing Bend, read `bend guide` and `bend base` for the pinned toolchain.
- `Nat` is for small structural counts only. Never use `Nat` for satoshis,
  offsets, scalars, field elements, Script numbers, or hashes. Values are bytes
  (`List<U32>`), `U32`/`U64` words, or generated limbs.
- Never match literal `0` with a catch-all on `U32`/`Word(32n)` inside a
  recursive loop. Use `U32.is_eq` with a `Bool` helper.
- Put bulk vectors in compiled runners (`conformance/`). Keep proof checkpoints
  in `*_proofs.bend`.
- Model errors as sum types distinguishing `Invalid`, `Unsupported`,
  `MissingDependency`, `UntrustedAnchor`, and `ResourceLimit`.
- Library modules under `pkgs/` are pure. Only `cli/` and `adapters/` use `IO`.
- `pkgs/` modules never import `LAWS.bend`. Use one alias per module across
  `LAWS.bend` and `PROOF.bend`.
- Write independent branches as `a b = f(x) f(y)` where natural.
- The pinned toolchain has **no working GPU backend**
  ([toolchain notes](./toolchain/patches/README.md)). Do not add `!` GPU
  annotations or claim GPU acceleration.
- Serialize edits to `LAWS.bend` and `PROOF.bend`, and never run concurrent
  proof normalizers against the same RAM budget.

## 8. Toolchain (Linux / WSL2)

- Run Bend and Lean from Linux or a WSL2 shell:
  ```bash
  export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
  ```
- **Bend 2.0.41** (`~/.bend/bin/bend`) is the pinned compiler and proof checker.
- **Lean 4.34.0** (`leanprover/lean4:v4.34.0` via elan at `~/.elan/bin`) is
  required for `--verdict`. Set `ELAN_NO_OVERRIDE_NOTICE=1` to silence directory
  override notices.
- On Windows, PowerShell and Python harness scripts delegate to the system
  default WSL2 distribution automatically; set `BSV_WSL_DISTRO=<distro>` to
  target a specific distribution.
