# AGENTS.md — Contributor & Agent Guidelines

This document states the normative engineering rules for working in this
repository. If another document conflicts with it, **this file wins**.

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

### Required two-pass development loop

1. **Specification to Bend.** Pin the BRC text and map each obligation to its
   domain, result, error, host duties and independent oracle. Implement the
   pure rule, record its actual scope in LAWS and PROOF, and run compiled
   fixtures against the oracle. Distinguish interoperability choices from
   normative requirements.
2. **Bend to observable behavior.** Build the production C and JS interfaces.
   Have independent callers run the same oracle cases, including malformed
   inputs and multi-step boundaries. Exercise an actual consuming wallet
   where applicable. Observe outputs, refusals, side effects and durable
   state. Agreement between C and JS alone cannot establish correctness.
3. **Feed discrepancies back.** Preserve the smallest failing case. Check
   interpretation, pure semantics, theorem scope, encoding, adapters and
   host facts in order. Fix the responsible layer, revisit the Bend model
   and laws, then replay both passes. Keep missing surfaces visible.
   Accept only the demonstrated scope and close its Bead with the receipt.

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

## 5. Verification

**On every Bend-changing commit:**
- `bend <module> --check-only` for each changed module.
- `python3 scripts/proof_groups.py --check-prefix <namespace>_` for each changed
  or affected law namespace.
- The affected conformance fixture suites, including their negative controls.

**Full verification gate:**
- `pwsh -NoProfile -File scripts/verify.ps1` runs proof groups, module checks,
  and retained conformance/CLI suites. Acceptance requires exit `0` and its
  terminal success marker.
- `verify.ps1` reuses proof groups whose input hashes are unchanged; pass
  `-FreshProofs` when a cold run is required.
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

- A long run with zero swap is not a failure. Investigate only exit 123 (the
  swap/RSS watchdog) and genuine non-termination.

## 7. Bend Rules

- Run `bend guide` if Bend is unfamiliar.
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
