# Planning, Assurance & Evidence Index

> Engineering rules live in [AGENTS.md](../AGENTS.md). This directory holds the
> durable assurance artifacts, capability matrices, requirement ledgers, law
> triage records, and technical design notes for BendBSV.

## Directory Map

| What | Where |
|---|---|
| Assurance priorities and next handoff | [CORE-ASSURANCE.md](CORE-ASSURANCE.md), [Sweep 20](brc-reviews/EMBER-SWEEP-20.md) |
| v2 release review, baseline hashes & addendum | [RELEASE-REVIEW.md](RELEASE-REVIEW.md) |
| Lean 4 / BendTT kernel qualification results | [KERNEL-RESULTS.md](KERNEL-RESULTS.md) |
| C and JavaScript consumer ABI & delivery design | [CONSUMER-ARTIFACTS.md](CONSUMER-ARTIFACTS.md), [WALLET-ARCHITECTURE.md](WALLET-ARCHITECTURE.md) |
| BRC catalog breadth review & coverage | [BREADTH-REVIEW.md](BREADTH-REVIEW.md), [BRC-COVERAGE.md](BRC-COVERAGE.md), [brc-coverage.json](brc-coverage.json) |
| Machine-readable capability & evidence matrices | [capabilities.json](capabilities.json), [capability-evidence.json](capability-evidence.json), [law-evidence.json](law-evidence.json), [backlog.json](backlog.json) |
| Law-change procedure and ledger | [LEGACY-LAW-SCOPE.md](LEGACY-LAW-SCOPE.md) |
| Per-law triage dispositions | [law-triage/](law-triage/README.md) |
| Per-slice BRC requirement ledgers (83 ledgers) | [requirements/](requirements/) |
| Per-BRC implementation spot checks (spec text vs Bend code, evidence-tiered) | [brc-spot-checks/](brc-spot-checks/README.md) |
| Raw decoder profile evidence | [evidence/raw-decoder-esm.md](evidence/raw-decoder-esm.md), [evidence/raw-decoder-kernel.md](evidence/raw-decoder-kernel.md) |
| Proof & numeric design references | [PROOF-ENGINEERING.md](PROOF-ENGINEERING.md), [ARITHMETIC-STRATEGY.md](ARITHMETIC-STRATEGY.md), [BINARY-PROOF-DESIGN.md](BINARY-PROOF-DESIGN.md), [INVERSE-DESIGN.md](INVERSE-DESIGN.md), [KERNEL-FUEL-DESIGN.md](KERNEL-FUEL-DESIGN.md), [RABIN-DESIGN.md](RABIN-DESIGN.md) |

## Evidence & Scope Conventions

- [Requirement inventory](brc-formalization/README.md) records the assessment at its
  [intake revision](brc-formalization/INVENTORY.json). Recheck the cited sources
  and current executable evidence before relying on a verdict.
- **Read-only checks** from the repository root
  ```bash
  python3 -B scripts/inventory_laws.py --scope-prefix=
  python3 -B scripts/inventory_laws.py --scope-prefix bsv_plan_cat_receive_discovery_gap_
  python3 -B scripts/check_capability_evidence.py
  ```
  Scope counts describe syntax. Only the proof checker establishes acceptance.
  `planning/law-evidence.json` is a legacy snapshot. The legacy inventory has
  incomplete module classifications. Use `--print-summary` to inspect diagnostics
  and specify `--out` explicitly to save a new report. Running the generator
  without flags still writes the tracked snapshot.
- **Reference pins:** Upstream BRC file SHA-256 hashes are pinned in
  `brc-coverage.json` and `backlog.json`. Updating a pinned standard requires
  explicitly reviewing affected requirement ledgers, laws, and fixtures.
- `.scratch/` is a disposable local build and test workspace ignored by Git.
