# BendBSV

BendBSV implements Bitcoin SV protocols in [Bend](https://higherorderco.com/) against [pinned BRC specifications](planning/brc-coverage.json). Wallet developers can use the [Bend library](library.bend), [JavaScript and C bindings](adapters/consumer/README.md), or the [offline verifier](cli/README.md).

## Scope

The pure core covers transaction codecs, Script, Merkle proofs and SPV, cryptographic primitives, key derivation, and wallet operations such as coin selection and receipt discovery. Hosts provide network access, persistence, UI and approvals, clocks, entropy, and trusted chain data.

## Check a BRC

[Look up a BRC](planning/brc-reviews/README.md) or [inspect individual requirements](planning/brc-formalization/README.md). For example, compare the [BRC-155 review](planning/brc-formalization/reviews/0155.md) with its [Bend implementation](pkgs/protocols/receive_discovery.bend), [JS declarations](adapters/consumer/wallet.d.ts), [C header](adapters/consumer/bendbsv.h), and [offline wallet tests](conformance/core-wave-17/REPORT.md).

Evidence is scoped by requirement and surface. The [kernel report](planning/KERNEL-RESULTS.md) records qualification of revision `95112d5`. See the [release review](planning/RELEASE-REVIEW.md) for tested boundaries.

## Repository Layout

```text
bendbsv/
├── library.bend           # Public v2 library entrypoint
├── LAWS.bend              # Canonical protocol & mathematical law statements
├── PROOF.bend             # Proofs of LAWS.bend
├── pkgs/
│   ├── primitives/        # Checked bytes, U64, cursor, CompactSize, hashes, Fe256
│   ├── crypto/            # secp256k1 limbs, scalars, DER, ECDSA, BRC-42/43, HD, AES-GCM, Rabin
│   ├── transactions/      # Raw & EF codecs, BEEF v1/v2, Atomic BEEF, graph validation
│   ├── merkle/            # BUMP, TSC, STUMP, Merkle trees, SPV & receipt verification
│   ├── script/            # Opcodes, interpreter, sighash, templates, covenants
│   ├── wallet/            # BRC-100 interface, actions, permissions, baskets, coin selection
│   └── protocols/         # Pure BRC catalog modules (messages, certs, overlays, identity, ...)
├── cli/                   # Offline verifier CLI (verify.mjs + verify_core.bend)
├── adapters/consumer/     # C ABI & JS/ESM consumer bridge and host integration harness
├── conformance/           # Compiled native/ESM conformance runners, drivers, and fixtures
├── examples/              # Native and ESM usage examples
├── planning/              # Capability matrices, requirement ledgers, law triage, release & kernel reports
├── scripts/               # Build, verification gate, proof-group runner, kernel checker, audits
└── toolchain/             # Toolchain notes and calibration
```

## Prerequisites

- Linux or Windows with WSL2. Use PowerShell 7 (`pwsh`) for the scripts below.
- [Build toolchain](scripts/build-manifest.json) — Bend **2.0.41**, Clang **18**, Node.js **22**. On Windows, install Bend and Clang in WSL2 and make Node available to PowerShell.
- Python 3.10+ for build and test tooling.
- Optional Lean 4.34.0 via elan for kernel qualification. Native builds run on CPU.

## Quickstart

### 1. Build Reproducible ESM + Native C Consumer Artifacts

From the repository root, choose a new or empty output directory inside the checkout.

```powershell
pwsh -NoProfile -File scripts/build.ps1 -Out .scratch/dist -ConsumerArtifacts
```

The build emits ESM, native binaries and the C/JS consumer package. It compares the build corpus across ESM and native runs with one and four threads, then writes `.scratch/dist/build-report.json`. See the [embedding guide](planning/CONSUMER-ARTIFACTS.md) for deployment details.

### 2. Run the Offline Verifier CLI

See [cli/README.md](cli/README.md) for full CLI usage, trust-anchor options, and exit codes.

```bash
node cli/verify.mjs --help
```

### 3. Type-Check Modules & Run Proof Groups

From Linux or WSL2:

```bash
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"

# Type-check a single module
bend library.bend --check-only

# Check a specific law namespace
python3 scripts/proof_groups.py --check-prefix bsv_plan_spv_receipt_

# Validate capability evidence bindings
python3 scripts/check_capability_evidence.py
```

### 4. Run the Full Verification Gate & Kernel Check

```powershell
# Full verification gate (proof groups, module checks, conformance & CLI suites)
pwsh -NoProfile -File scripts/verify.ps1

# Optional diagnostic run. Collect failures across independent stages.
pwsh -NoProfile -File scripts/verify.ps1 -ProofsFirst -KeepGoing

# Optional: Lean 4 BendTT kernel qualification (single group or full corpus)
pwsh -NoProfile -File scripts/kernel_check.ps1 -Group 124
pwsh -NoProfile -File scripts/kernel_check.ps1 -Fuel 1600000000
```

By default a failure stops the gate. With `-KeepGoing` (alias `-ContinueOnFailure`)
a failed stage stops at the failed check and later stages still run. Dependent
checks and remaining suites in that stage may be skipped. A failed run exits
nonzero and never prints the success marker. The console lists failed stages.
Filter `.scratch/gate-progress.jsonl` for `stage_failure` events to see the stage,
source line and message. Copy the log before starting another run.

> Keep the [default resource limits](AGENTS.md) for proof and conformance runs.

## Documentation

- [CANONICAL_INTENT.md](CANONICAL_INTENT.md) — Architecture, vision, and assurance tiers
- [CONCEPTS.md](CONCEPTS.md) — Bend idioms and patterns used in this codebase
- [AGENTS.md](AGENTS.md) — Engineering standards, law-change discipline, and verification rules
- [planning/RELEASE-REVIEW.md](planning/RELEASE-REVIEW.md) — v2 release review, baseline hashes, and known boundaries
- [planning/KERNEL-RESULTS.md](planning/KERNEL-RESULTS.md) — Lean 4 / BendTT kernel qualification log
- [planning/CONSUMER-ARTIFACTS.md](planning/CONSUMER-ARTIFACTS.md) — C and JavaScript consumer ABI design
- [planning/README.md](planning/README.md) — Index of capability matrices, requirement ledgers, and law triage
