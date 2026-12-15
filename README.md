# BendBSV

A pure-[Bend](https://higherorderco.com/) implementation of the Bitcoin SV (BSV) protocol family, built against the pinned [BRC](https://brc.dev/) specifications with machine-checked laws, Lean 4 kernel qualification, and dual **JavaScript (ESM)** and **native C** compilation targets.

## What BendBSV Is (and Is Not)

BendBSV is a **pure, deterministic protocol core**:

- **Included:** byte/CompactSize/U64 codecs, SHA-256/RIPEMD-160/HMAC/PBKDF2/AES-GCM, secp256k1 field & scalar limb arithmetic, RFC 6979 ECDSA, BRC-42/43 key derivation, HD keys, Rabin signatures, raw/EF/BEEF/Atomic BEEF transaction codecs and DAG validation, BUMP/TSC/STUMP Merkle proofs and SPV package verification, BSV Script interpreter & sighash, BRC-100 wallet state transitions, BRC-221 deterministic coin selection, and pure protocol contract modules across the BRC catalog — plus an offline verifier CLI (`cli/verify.mjs`) and C/JS consumer integration adapters (`adapters/consumer/`).
- **Explicitly outside scope (host adapter responsibilities):** networking/HTTP/P2P transport, databases/IndexedDB/SQLite storage, UI/approval modals, wall clocks, OS CSPRNG entropy, and trusted block-header chain views. Library modules under `pkgs/` perform no `IO`.

## Assurance Snapshot

**[Look up a BRC by number and assess its implementation](planning/brc-reviews/README.md)**. Start with the pinned text, then follow the clause reviews to Bend, laws, proofs, fixtures and C/JS consumers. The index distinguishes reviewed requirements from unreviewed catalogue entries.

BendBSV tracks evidence per capability in four separate tiers (**Contract**, **Vectors**, **General proof**, and **Kernel**) and does not make blanket whole-standard conformance claims. See [planning/RELEASE-REVIEW.md](planning/RELEASE-REVIEW.md), [planning/KERNEL-RESULTS.md](planning/KERNEL-RESULTS.md), and [planning/capabilities.json](planning/capabilities.json) for exact per-BRC scope and exclusions.

- **Modules:** 173 Bend modules across 6 core layers (`primitives`, `crypto`, `transactions`, `merkle`, `script`, `wallet`) plus `pkgs/protocols/`.
- **Formal laws & proofs:** 2,807 canonical laws in `LAWS.bend` paired with 2,807 proofs in `PROOF.bend` (695 quantified theorems, 0 open proofs, 0 self-equality-only laws).
- **Lean 4 kernel qualification:** All 135 canonical proof groups (2,807/2,807 laws) passed `bend --verdict` under Lean 4.34.0 / BendTT (`0` failures, `0 KiB` swap; see [planning/KERNEL-RESULTS.md](planning/KERNEL-RESULTS.md)).
- **BRC catalog coverage:** 231 delivered slices and 19 explicitly deferred non-executable/opinion/withdrawn BRCs, backed by 1,295 verified evidence bindings (783 fixture + 512 law), 56 protocol suites (1,764 fixtures), 152 crypto vectors, 53 CLI fixtures, 33 ASM cases, and 21/21 C/JS consumer checks.
- **Dual-target parity:** Reproducible **Node/browser ESM** (`.mjs`, zero npm dependencies) and **native C** (via `clang`) builds verified with exact parity across ESM, native 1-thread, and native 4-thread runs (`scripts/build.ps1`).
- **Toolchain caveat:** The pinned Bend 2.0.40 toolchain has **no working GPU (CUDA/Metal) backend** (see [toolchain/patches/README.md](toolchain/patches/README.md)); all native runs execute on CPU threads.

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
└── toolchain/             # Pinned Bend 2.0.40 notes and calibration
```

## Prerequisites

- **Bend 2.0.40** (`bend` on `PATH` or installed under `~/.bend/bin`)
- **Linux or Windows + WSL2** (on Windows, scripts delegate Bend/clang/Lean invocations to your default WSL2 distro; set `BSV_WSL_DISTRO=<name>` to override)
- **clang** (for native C compilation targets)
- **Node.js** (v20+ recommended, for ESM drivers and the offline CLI)
- **Python 3** (3.10+, for build/conformance/evidence tooling)
- **Lean 4.34.0 via elan** (`~/.elan/bin`, optional — required only for `--verdict` kernel qualification)

## Quickstart

### 1. Build Reproducible ESM + Native C Consumer Artifacts

On Windows (PowerShell 5.1+ or `pwsh`):

```powershell
pwsh -NoProfile -File scripts/build.ps1 -Out .scratch/dist -ConsumerArtifacts
```

This compiles the modular ESM surface (`.scratch/dist/esm/`), native C binaries (`.scratch/dist/native/`), and the C/JS consumer package, then verifies ESM / native-t1 / native-t4 parity and writes `.scratch/dist/build-report.json`. See [adapters/consumer/README.md](adapters/consumer/README.md) and [planning/CONSUMER-ARTIFACTS.md](planning/CONSUMER-ARTIFACTS.md) for embedding BendBSV in JavaScript or C host applications.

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

> All runners enforce default memory and swap safety guards (`scripts/run_bounded.py`: 512 MiB `VmSwap` fuse, automatic RSS caps) to prevent swap thrash. Do not override `--mem-mb`, `--max-rss-mb`, or `--timeout` unless debugging a specific bound.

## Documentation

- [CANONICAL_INTENT.md](CANONICAL_INTENT.md) — Architecture, vision, and assurance tiers
- [CONCEPTS.md](CONCEPTS.md) — Bend idioms and patterns used in this codebase
- [AGENTS.md](AGENTS.md) — Engineering standards, law-change discipline, and verification rules
- [planning/RELEASE-REVIEW.md](planning/RELEASE-REVIEW.md) — v2 release review, baseline hashes, and known boundaries
- [planning/KERNEL-RESULTS.md](planning/KERNEL-RESULTS.md) — Lean 4 / BendTT kernel qualification log
- [planning/CONSUMER-ARTIFACTS.md](planning/CONSUMER-ARTIFACTS.md) — C and JavaScript consumer ABI design
- [planning/README.md](planning/README.md) — Index of capability matrices, requirement ledgers, and law triage
