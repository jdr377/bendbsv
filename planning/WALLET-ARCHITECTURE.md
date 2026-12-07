# Wallet Architecture & Consumer Boundaries

This document records the locked-in architectural boundaries for building
BRC-conformant JavaScript/TypeScript and C99 wallets on top of BendBSV.

> **Core principle:** One verified set of BRC rules, assembled into any kind of
> wallet. **What a wallet does** and **where each piece runs** are independent
> choices.

---

## 1. The Four-Layer Stack

| Layer | Repository | Owns | Stability / Flexibility |
|---|---|---|---|
| **1. BendBSV Core** | `bendbsv` (`pkgs/`, `LAWS.bend`, `PROOF.bend`) | Pure deterministic BRC rules, codecs, crypto, Script, SPV, and pure wallet state transitions | **Rigid** — zero `IO`, zero external dependencies, proof/fixture-backed |
| **2. Typed Consumer Bridge** | `bendbsv` (`adapters/consumer/`) | Zero-dep JS/TS ESM (`@bendbsv/core` + `.d.ts`) and pure C99 (`bendbsv.h`, `libbendbsv.a`, isolated worker(s)) | **Rigid additive wire ABI**, modularly loadable/linkable |
| **3. Wallet Runtime** | Sibling repo (consuming `@bendbsv/core` / `libbendbsv`) | App-facing BRC-100 interface, originator binding, approval coordination, atomic CAS state+outbox commits, crash/restart recovery, effect execution | **Opinionated defaults, swappable interfaces** |
| **4. Host Adapters & Shells** | Sibling repo + builder apps | IndexedDB / SQLite / Postgres store, ARC / 1sat-stack chain & broadcast, OS/WebCrypto CSPRNG, local vs. enclave/hardware custody, browser extension / desktop / companion-device UX | **Fully flexible** — builder's composable lego blocks |

`bendbsv` itself remains **strictly pure and zero-dependency** (0 npm runtime
dependencies for JS/TS, pure C99 + POSIX libc for C). Real networking,
databases, UI prompts, and default wallet shells live in consuming packages.

---

## 2. Where Each Part Runs (Target Profiles)

| Target | Assembly Pattern | Current Qualification |
|---|---|---|
| **Browser extension / Web app** | BRC-100 endpoint + Wallet Runtime + IndexedDB + approval UI + local or delegated custody over zero-dep ESM (`@bendbsv/core`) | Supported by ESM consumer bridge |
| **Linux desktop / server / appliance** | Same Wallet Runtime & tests over native C99 (`libbendbsv.a` + `bendbsv-worker`) + SQLite + chosen chain/custody adapters | Qualified on x86-64 Linux (POSIX `posix_spawn` + `AF_UNIX`, multi-GiB Bend VA reservation) |
| **Constrained / bare-metal hardware** | Companion signer/verifier paired with a host wallet running BendBSV (host owns discovery, history, broadcast; device owns spend confirmation & signing) | Direct-link Bend on constrained boards is **not** claimed unless separately measured and qualified on real target hardware |

---

## 3. Normative Runtime & Bridge Contracts (Wave 2+)

### 3.1 Scoped Working Set & Optimistic Concurrency (CAS)
Real wallets with large output sets cannot serialize an entire database into a
single bounded bridge call.

- **Scoped input:** The store adapter projects only the **bounded working set**
  required for the operation (candidate funding outputs, active pending draft,
  chain view, and current permission decision) together with a versioned state
  schema (`state_version`).
- **Delta + outbox output:** BendBSV evaluates the transition purely and
  returns the **next working-set state / delta**, the typed **response**, and
  idempotent **adapter events** (e.g., pending broadcast work).
- **Atomic CAS commit:** The Wallet Runtime commits state changes, UTXO
  reservations, spend approvals, and pending outbox events in **one atomic
  storage transaction** only if the underlying store records and permission
  state still match what BendBSV evaluated; on conflict, it retries cleanly
  with fresh state.
- **Explicit query/selection scope:** Coin selection states explicitly that it
  operates over the supplied candidate set; listing/pagination requires a
  stable deterministic ordering owned jointly by store index and query filters.

### 3.2 Custody & Authority Boundaries
Custody is a **BRC-42/43-capable `KeyProvider` seam**, not merely a generic
`sign(digest)` callback, because BRC-100 requires counterparty key derivation,
HMAC, AES-GCM, and linkage operations in addition to ECDSA signing.

- **Local software custody (current stateless bridge):** Caller passes key
  material to BendBSV's crypto/wallet operations. Keeping root keys out of
  application memory requires running the signer inside a separate provisioned
  enclave/worker process (not implied by the stateless Wave 1 worker).
- **Delegated / external / hardware signer:** `createAction` / `buildTx`
  separates drafting from signing. Signer approval must bind to the **actual
  spend** (recipient outputs and fee, recomputing `sighashDigest` from the wire
  transaction and source amounts), not an opaque 32-byte digest.
- **Watch-only / delegated receipt (`internalizeAction`):** When ownership
  verification uses a pre-derived public key instead of a local private key,
  that key must remain explicitly bound to `(senderIdentityKey,
  derivationPrefix, derivationSuffix)`.

### 3.3 Modular Compilation Strategy
Bend 2.0.40's C emitter (`-o .c`) peaks near 7.6 GiB RSS for the Wave 1 bridge.
Rather than growing one monolithic Bend file past compiler limits, the consumer
surface stays unified at the API layer (`@bendbsv/core`, `bendbsv.h`) while
backing domains with modular compiled bridges (e.g., `core`, `wallet`,
`protocols`) where measurements justify it — keeping compile RSS bounded and
letting lightweight consumers load or link only what they need.

---

## 4. Verification Standard for Wallet Flows

A wallet configuration's conformance claim is tied to **executed end-to-end
flows under stated host assumptions**, not just a list of modules:

- **Wave 2 in-repo acceptance harness (`conformance/`):** A headless
  two-wallet send, commit, simulated crash/restart, broadcast retry, and
  recipient `internalizeAction` + `listOutputs` scenario over deterministic
  in-memory test adapters (zero external deps), including denied approval,
  duplicate delivery, missing chain trust, and one delegated/isolated signer
  double.
- **Capability disclosure:** Downstream wallet packages publish supported
  BRC methods, pinned protocol revisions, host adapter assumptions, and tested
  flows upfront, linking one level deeper to BendBSV's formal proofs and clause
  ledgers ([RELEASE-REVIEW.md](RELEASE-REVIEW.md),
  [KERNEL-RESULTS.md](KERNEL-RESULTS.md)).
