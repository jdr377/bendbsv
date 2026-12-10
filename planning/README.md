# Planning, Assurance & Evidence Index

> Engineering rules live in [AGENTS.md](../AGENTS.md). This directory holds the
> durable assurance artifacts, capability matrices, requirement ledgers, law
> triage records, and technical design notes for BendBSV.

## Directory Map

| What | Where |
|---|---|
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

- **250 BRC catalog entries:** 231 delivered slices and 19 explicitly deferred
  entries (16 opinions, withdrawn BRC-92 and BRC-156, and BRC-20 which defines
  no protocol).
- **Contract coverage is not whole-standard conformance.** Every capability in
  `capabilities.json` reports its `contract`, `wire_compatible`, `validated`,
  `quantified`, and `kernel_checked` tiers separately alongside its remaining
  adapter/dependency gaps.
- **Reproducing the evidence checks:**
  ```bash
  python3 scripts/inventory_laws.py --print-summary
  python3 scripts/capabilities.py
  python3 scripts/check_capability_evidence.py
  ```
- **Reference pins:** Upstream BRC file SHA-256 hashes are pinned in
  `brc-coverage.json` and `backlog.json`. Updating a pinned standard requires
  explicitly reviewing affected requirement ledgers, laws, and fixtures.
- `.scratch/` is a disposable local build and test workspace ignored by Git.
