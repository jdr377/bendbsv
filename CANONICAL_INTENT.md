# Canonical Intent: a verified Bitcoin SV library in Bend

> **Status:** background. This file describes vision and architecture.
> **It sets no rules.** Agent rules live only in [AGENTS.md](./AGENTS.md).
> Where this file and AGENTS.md disagree, AGENTS.md wins.
>
> **Repository:** `bend-bsv` · **Runtime:** Bend 2.0.41 · **Reference corpora:**
> [`ReferenceRepos/BRCs`](./ReferenceRepos/BRCs) (requirements) and
> [`ReferenceRepos/ts-stack`](./ReferenceRepos/ts-stack) (interoperability)

---

## 1. Vision

The **Bitcoin Request for Comments (BRCs)** specify BSV's protocol rules:
serialization envelopes, key derivation, Merkle proofs, transaction validation,
wallet interfaces and application protocols. Today the main implementation of
those standards is the TypeScript `ts-stack`. Tests in such a stack can show that
the behaviours they exercise are present. They cannot show that untested edge
cases are absent.

`bend-bsv` aims to deliver the same standards as **a pure, deterministic Bend
library whose behaviour is tied clause by clause to the pinned BRC text.** The
evidence comes in separate, honestly labelled tiers:

| Tier | Where | What it establishes |
|---|---|---|
| Contract | Types, validators and requirement ledgers in `planning/requirements/` | Which BRC clauses are modelled, and which are left to adapters |
| Vectors | Compiled `conformance/` fixtures (native C and Node ESM) | The real implementation agrees with independent byte vectors |
| General proof | Quantified laws in `LAWS.bend`, proved in `PROOF.bend` | The stated property holds for every input that meets its preconditions |
| Kernel | `bend PROOF.bend --verdict` (Lean 4.34) | The proof checker's result is confirmed by the Lean kernel |

The library is only as "formally verified" as the tiers it has actually earned
for a given capability. The release reports those tiers per capability.

## 2. Why Bend

| Property | TypeScript (`ts-stack`) | Bend (`bend-bsv`) |
|---|---|---|
| Correctness model | Unit and integration tests | Laws and proofs, plus compiled conformance fixtures |
| Numerics | IEEE-754 numbers and `BigInt` | Bytes, fixed-width words and generated limbs |
| Side effects | Mutable state and async I/O | Pure functions; I/O only in `cli/` and adapters |
| Memory | Garbage collector | Affine values, freed at pattern match |
| Concurrency | Event loop and workers | Parallel branches (`a b = f(x) f(y)`) on CPU threads |

Bitcoin is applied mathematics. Transactions form a DAG, SPV proofs are tree
reductions, and Script is a pure stack machine. Bend's term rewriting, affine
types and built-in proof checker suit all three.

GPU dispatch (`!`) is part of Bend's long-term design. **The pinned toolchain has
no working GPU backend** (see [toolchain notes](./toolchain/patches/README.md)),
so this project makes no GPU claims.

## 3. Architecture

```text
bendbsv/
├── README.md            # Project overview, assurance snapshot, and quickstart
├── AGENTS.md            # Contributor & agent engineering rulebook
├── LAWS.bend            # Law statements: BRC-derived theorems and small boundary cases
├── PROOF.bend           # Proofs of LAWS.bend
├── library.bend         # Public v2 library entrypoint
├── cli/                 # Offline verifier CLI (verify.mjs + verify_core.bend)
├── adapters/            # C ABI and JavaScript/ESM host integration bridges
├── conformance/         # Compiled fixture runners, drivers, and retained fixtures
├── examples/            # Native and ESM usage examples
├── pkgs/
│   ├── primitives/      # Bytes, validated bytes, U64, cursor, CompactSize, hashes, field arithmetic
│   ├── crypto/          # secp256k1 limbs, scalars, DER, ECDSA/RFC 6979, BRC-42/43, HD keys, AES-GCM, Rabin
│   ├── transactions/    # Raw and EF codecs, BEEF V1/V2, Atomic BEEF, validation
│   ├── merkle/          # BUMP, TSC, STUMP, Merkle trees, SPV and the SPV spend package
│   ├── script/          # Opcodes, interpreter, sighash, templates, covenants
│   ├── wallet/          # BRC-100 interface, actions, permissions, baskets, coin selection, tx builder
│   └── protocols/       # BRC catalog modules: messages, certificates, overlays, identity, payments, ...
├── planning/            # Capability matrices, requirement ledgers, law triage, release & kernel reports
├── scripts/             # Build, verification gate, proof-group runner, conformance runner, audits
└── toolchain/           # Toolchain notes and historical calibration
```

The six core layers (primitives, crypto, transactions, merkle, script, wallet)
are the spine. `pkgs/protocols/` holds the wider catalog on top of them.
Toy-parameter modules from the first skeleton are quarantined. The script
`scripts/audit_library_graph.py` keeps them out of `library.bend` and the CLI.

## 4. Development model

```mermaid
flowchart LR
    A["Pinned BRC clause"] --> B["Requirement ledger entry"]
    B --> C["Implementation in pkgs/"]
    B --> D["Law in LAWS.bend (theorem or boundary case)"]
    B --> E["Compiled fixture in conformance/"]
    C --> D
    C --> E
    D --> F["Proof in PROOF.bend"]
    F --> G["Batch gate: scripts/verify.ps1"]
    E --> G
    F --> H["Kernel: --verdict (tracked separately)"]
```

- **Laws** state what the BRC guarantees. They are general theorems where
  possible, and small boundary cases where those pin a clause. Laws change when
  they are wrong. The procedure for changing them is in AGENTS.md §3.4.
- **Fixtures** carry concrete, heavy and interoperability vectors with provenance.
- **The gate** runs proofs, module checks and fixtures once per batch. Kernel
  qualification across the full corpus is separate roadmap work.

## 5. Target properties

These are the properties the roadmap works toward. A property counts only once it
has evidence in the tier named for it.

- **Codecs** should preserve every representable value through
  `deserialize(serialize(x)) = x`. For a canonical format, every successfully
  decoded complete frame must also re-encode byte for byte. Check both
  directions on the production path, including the consumer ABI.
- **Amounts:** checked arithmetic within `MAX_MONEY`; value conservation for
  accepted spends.
- **BEEF:** accepted graphs are topologically ordered and acyclic, and every
  input resolves to a validated source or a trusted anchor.
- **Merkle and SPV:** a path that verifies against a supplied root places its
  leaf at its index. Parallel and sequential reductions agree. Cryptographic
  binding additionally assumes collision resistance and a trusted chain view.
- **Script:** the driver makes progress, and terminal results are separated.
  Sighash framing matches the BRC.
- **Coin selection (BRC-221):** canonicalization removes enumeration order, and
  every selection is sufficient for target plus fee.
- **Field and scalar arithmetic:** limb operations are congruent to their modular
  specification, with every carry bound proved.

## 6. Release & Assurance Status

The [core assurance plan](planning/CORE-ASSURANCE.md) sets out the next priorities.
Release reviews, capability matrices, and kernel qualification records
live in [planning/README.md](./planning/README.md),
[planning/RELEASE-REVIEW.md](./planning/RELEASE-REVIEW.md), and
[planning/KERNEL-RESULTS.md](./planning/KERNEL-RESULTS.md).
