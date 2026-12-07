# C and JavaScript consumer delivery

Design decision `bsv-consumer-abi-design` for implementation bead `bsv-plan-consumer-artifacts`. Reviewed `d0ed885d2b08c571e237437a34773bcdc3d4cf08` and the `bsv-k9kc` C linkage evidence. The release review requires the consumer gate below. [Linkage baseline](evidence/2026-11-28-c-abi.md)

The read-only developer preview has a focused build and an external-consumer gate. [Run the preview](../adapters/consumer/README.md)

## First supported profile

| Surface | Deliverables | Initial qualification target |
| --- | --- | --- |
| C | Installed `bendbsv.h`, static `libbendbsv.a`, and an installed native `bendbsv-worker` executable | Ubuntu 24.04 x86-64 GNU/Linux, glibc 2.39, with a separately compiled C99 consumer |
| JavaScript | An additive `consumer` export from the existing shipped ESM `index.mjs`, backed by the Bend-built JS modules in the package | Node 22 on the same qualified Linux target, with an external ESM consumer |

Build both distributions from the same commit and pinned Bend 2.0.40 toolchain. Reuse the existing build manifest and ESM index. Keep `library.bend` v2 and its existing JS exports compatible. Give the new foreign interfaces one explicit ABI version. The version describes the consumer interface. `library_version()` continues to describe the Bend API. Document the as-tested compiler, OS and Node versions. Require a clean Linux environment with the documented baseline when claiming Linux support. Record WSL separately as a development environment. [Build manifest](../scripts/build-manifest.json), [current build evidence](evidence/2026-11-27-native-esm.md)

Expose two read-only operations in the first profile.

| Operation | Inputs and output | Claim supported by success |
| --- | --- | --- |
| BRC-12 raw transaction inspection | Exact raw wire bytes. Return the 32-byte internal-order transaction ID and the first output amount as eight little-endian bytes. | Checked structure, exact hashing, and exact wire amount. The amount may exceed JavaScript's safe integer range. Monetary validity is outside this operation. |
| Bounded BRC-67 receipt verification | BEEF or Atomic BEEF bytes, authenticated chain view, existing caller policy and finality context, and optional receipt terms. Return the exact checked subject transaction ID and the subject fee as eight little-endian bytes. | The exact unmined subject satisfies the checked receipt rules. Generic package success and a mined inclusion result cannot stand for strict receipt success. |

Use the live checked BRC-12 decoder and hash operation. Reuse the receipt operation landed by `bsv-spv-receipt-profile` in both targets. Follow its exact BEEF, terms, fee, absolute finality and caller-trust contract. Derive the receipt fee from the verifier's checked subject value. If the public result only exposes an aggregate fee, expose the already-checked subject fee through a narrow adapter to the same verification path. Keep policy and arithmetic in Bend. Keep the CLI as another consumer of that path. [Receipt decision and authority boundaries](law-triage/core-spv-profile.md)

This profile accepts public transaction and proof bytes. Wallet keys, signing, broadcasting, coin reservation and storage remain outside the first foreign interface. An application-facing wallet profile needs a separate design for request-scoped authorization, private key containment, persistent BRC-116 period state, and atomic state updates. Treat chain selection, difficulty, authenticated finality and payment terms as caller obligations in the receipt profile. [Wallet boundary findings](law-triage/wallet.md)

## C runtime and ownership

Keep the linkable C archive as a small adapter. Run the generated Bend evaluation in the packaged local worker. The generated runtime sets `SIGSEGV` and `SIGBUS` handlers in `pool_stack` and can call `_exit(1)` in `err_fail`. The prototype emitter reserves 8 GiB of virtual address space for the CPU corpus, plus a separate machine stack. The C host retains its own signal dispositions, allocator, threads and startup path. The worker requires no network, storage service or external process supervisor.

Use one child process per call in this profile. No context survives a request. Use the installer's explicit trusted absolute worker path. Use a direct process launch with a private channel. Avoid shell command construction and PATH lookup. Pass only the intended IPC descriptors to the worker. Keep process-global signal handling and environment changes outside the host adapter. If the worker uses emitter-private entry points, pin the emitter and fail the build on an incompatible output. The adapter's object code must link without generated Bend runtime symbols. Package the worker and matching adapter together.

Use a versioned, bounded internal request and response frame. Read one exact request and accept one exact reply. Validate the ABI version, operation, lengths, result class and complete reply before copying any result to the caller. Reject truncation, extra bytes, overflow, and unsupported version or operation. On the host, handle interrupted or partial I/O and use a monotonic deadline. A worker exit, fault, deadline, or malformed reply must return a typed adapter failure. Close the descriptors and reap the child on all paths. Keep a failed reply distinct from a checked rejection, even if partial bytes resemble success. A subsequent call starts a fresh child. Document the input caps, work limits, and deadline as local policy. The implementation must use the existing conformance runner resource defaults for verification.

The C API takes borrowed `const` inputs and explicit sizes. Borrowed buffers must stay valid and stable for the call. The caller supplies writable result storage. Publish fixed-width result fields and a fixed-width status. Keep `size_t` at the native length boundary and check conversion before encoding a wire length. Define pointer, size, and overlap preconditions in the installed header. Stage outputs locally and leave caller result buffers untouched on failure. No pointers to worker memory, Bend term layouts, allocator ownership, or process identifiers cross the API. Keep domain failures and transport failures distinct. [Prototype header and shim](../conformance/c-abi/bendbsv.h)

The ESM adapter accepts `Uint8Array` input. Check exact widths and copy caller-owned bytes where needed to keep the operation stable across the call. Return independent bytes for hashes and amounts. JS callers may convert the exact amount bytes to `BigInt`. Use the same public success and typed outcome meanings as C, with JS-local runtime failures where applicable. Reuse the packaged Bend-built JS core directly. [Existing public ESM artifact](evidence/2026-11-27-native-esm.md)

## Consumer gate

1. Build and stage both packages from a clean source commit. Record the artifact hashes, ABI version, dependency manifest and build commands. Install or extract them into a clean prefix outside the source checkout. Run the consumers from outside the repository.
2. Compile the C consumer against only the installed header and archive. Run it without Bend, the source tree, or a repository CLI script. Check exported symbols and show that the installed worker resolves and runs. Import the ESM `index.mjs` from an independent application with only the delivered package. Invoke the same operations through the supported `consumer` export. Run without the C worker on the JS path.
3. Account for each exact fixture ID and compare C, JS and independent expected success bytes or typed failures. Fail the gate for duplicate, missing, or extra IDs. Use the existing ID-accounted comparison where it fits. Record tool versions, runtime and peak memory. Require this consumer gate as release evidence alongside the integrated gate on the staged tree.
4. Qualify the C failure boundary with trusted test helpers or test-time fault injection. Cover startup failure, abnormal exit, an incomplete reply, invalid length or ABI, an apparent success followed by failure, and deadline expiry. Confirm the host continues with unchanged result bytes and a later valid call succeeds. Verify child and descriptor cleanup, unchanged host signal handling, and repeated calls from two host threads. Keep test hooks out of the delivered worker interface.

| Cases required in the gate | Oracle or comparison |
| --- | --- |
| Raw success, high-word wire amount, malformed, trailing, and nonminimal raw bytes | Retain the six spike cases. Check SHA-256d independently and compare all eight amount bytes, including 9,007,199,254,740,993. Add caller buffer checks. The large value tests wire representation. |
| Valid BEEF and Atomic BEEF receipts with independent subject hashes and fees | Use landed receipt fixtures and independently decoded amounts and terms. Include default and explicit matching terms. Compare only the checked subject's result. |
| Otherwise valid Script with zero subject fee, positive ancestor with zero subject fee, mismatched later sequence, and mined inclusion only | Reuse the precise receipt negatives. Keep typed rejection or missing-context outcomes. Do not classify a generic package outcome as receipt success. |
| Unknown anchor, required finality context absent, work or byte cap, and one signed-input mutation | Preserve the separate untrusted or missing context, resource-limit, and invalid Script outcomes. Verify an altered fixture expectation fails the consumer gate. |

The design review reran `node conformance/c-abi/verify.mjs` against the existing spike artifacts. It exited 0 with 6/6 parity cases and 32 C calls per case. A WSL Python subprocess check forced the existing C prototype's real runtime reservation to fail by applying a child-only address-space limit. The child exited 1 with `reservation failed` and an empty reply. Fresh children produced identical valid output before and after. This check took 0.032 seconds. It establishes process fault containment for the prototype's failure, while the delivered host adapter and structured transport still need the tests above. [Original build provenance](evidence/2026-11-28-c-abi.md)

## Developer preview evidence

Built ABI v1 from clean revision `f2df570def1279e2fb7842beb2da64e710047940` in Ubuntu 24.04.4 WSL2 x86-64, glibc 2.39, with Bend 2.0.40, Clang 18.1.3 and Python 3.12.3. JavaScript ran with Windows Node 22.23.5 through WSL interop. The test copied the packages and applications into a fresh directory outside the checkout. The modular v2 build path and the clean Linux Node target still require qualification.

| Command or step | Exit | Evidence |
| --- | ---: | --- |
| `bend adapters/consumer/bridge.bend --check-only` | 0 | Bend typecheck |
| `python3 adapters/consumer/build.py --out .scratch/consumer-f2df570` | 0 | ESM emission 9.00 s, C emission 23.08 s, worker compile 28.06 s. Peak group RSS 4,782,148 KiB, zero group swap. |
| `python3 conformance/consumer-artifacts/verify.py --c-prefix .scratch/consumer-f2df570/c --js-prefix .scratch/consumer-f2df570/js --wsl-node <absolute-wsl-path-to-node.exe>` | 0 | External C 0.443 s, JS 1.574 s, 21/21 matched the independent oracle. Four altered or misaccounted outputs rejected. |
| C fault controls within the external gate | 0 | 8/8 in 5.035 s. Failed calls preserved the result, subsequent calls succeeded, and 16 concurrent calls passed. The caller retained its signal handlers, descriptors and child ownership. |
| `python conformance/e2e/run_e2e.py --self-test` | 0 | 12 accounting controls, 50 unique fixtures and 37 unique CLI requests |
| `python conformance/e2e/run_e2e.py` | 1 | The original E2E core omits five receipt errors in `spv_err_str`. It failed at the first emission on baseline `64c6564`. Tracked as `bsv-d8qo`. [Failing match](../conformance/e2e/e2e_core.bend#L203) |

Raw fixtures use independently calculated SHA-256d and first-output amounts, including 9,007,199,254,740,993 and a complete 8,192-byte transaction. Receipt positives use checked-in signed BEEF and Atomic BEEF fixtures. The gate independently parses the wire package, hashes the subject, and subtracts its outputs from its referenced inputs. Receipt negatives include a positive ancestor with a zero-fee subject, a later sequence mismatch, missing authenticated context, an exceeded work budget and a changed signed output. Fixture source SHA-256 is `02a87469653590e3f3a17e161230f463020ab0d041146fd569910ceb47447fd7`. Exact C and JS output SHA-256 is `d2d5b8ee9ccd2b171861d046f990131815f6a26bf9ecf5ed024baff6c4a6295e`. [Exact fixture IDs and expectations](../conformance/consumer-artifacts/verify.py)

| Preview artifact | SHA-256 |
| --- | --- |
| Build manifest | `7ce1af0c25c0bfb9c324ec6baed0cbf3a85e88c7f8710ed99a19d417943490a3` |
| C header | `105aaa8f3890cf4363b84d64951c1e5bd55a244b5129fff47c73698f61b446e8` |
| C archive | `79dde67108024769dcef98e8195774583609588c151e4a8a8d2d4d4348c343cd` |
| C worker | `0e932b7a738de22a2b402b24d2e633dec77cdb4ecd8890da0a32e10ce717f958` |
| ESM adapter | `124c0601dac6679dd64c33b70d8bda2ea2c319a00dec768362a21436aad18f86` |
| ESM Bend core | `d0a544e07e44815fb7877737e7aa45cd0a8eec0169557d2339e07aa959ec1367` |
| Preview ESM index | `ed2ec6cdd2b91da09f0c6f23e9dd691b3b04116a9e777084af3482fb0db2dc63` |

The initial Node probe hit `RangeError: Maximum call stack size exceeded` in generated `Validated.bytes_ok` on a valid 16,064-byte raw transaction. ABI v1 preview inputs use a common 8 KiB wire cap. The gate exercises the raw success boundary, both byte cap rejections and a receipt work cap rejection. The consumer gate provides contract and vector evidence. Law changes are zero across all disposition classes. [Bend byte validator](../pkgs/primitives/validated.bend#L58)

The `bsv-shea` regression checks the 16,064-byte transaction at the shared Bend bridge. Strict decoding accepts the complete raw transaction, then the bridge computes its txid by hashing the accepted wire bytes. Compiled fixtures compare the exact txid and amount with an independent Node SHA-256d oracle and reject truncation, trailing bytes and a non-byte tail. The public ABI v1 cap is 8 KiB. [Large evidence fixtures](../conformance/fixtures/large_protocol_evidence.mjs)

`bsv-6x1q` qualifies standalone record reserialization and `TxBytes.txid(record)` in generated Node ESM. The original entry points now handle the 16,064-byte reproduction, records built with large scripts, and transactions with thousands of inputs and outputs. The independent encoder and SHA-256d oracle compare the full bytes and transaction ID. [BRC-12 reserialization evidence](requirements/raw-decoder.md#record-reserialization-and-txid)

The targeted `proof_groups.py --check-prefix` run passed 30 groups for the raw wire, roundtrip, decoder, EF and BEEF namespaces. The largest elapsed group took 245.4 seconds. The 118 retained wire fixtures exited 0 on the native backend after 100.2 seconds of compilation and 11.9 seconds of execution. The native wire runner's `tx-txid` case also reserialized the 16,064-byte fixture and matched a Python SHA-256d oracle with exit 0 in 10.74 seconds. Replacing its expected hash with zeros failed that case with exit 1 in 10.58 seconds.

For `bsv-shea`, the standalone preview build and installed consumer gate both exited 0. All 21 cases matched byte-for-byte across C and JavaScript, including the cap boundary and both cap rejections. All four accounting controls failed as expected. The parity SHA-256 was `d2d5b8ee9ccd2b171861d046f990131815f6a26bf9ecf5ed024baff6c4a6295e`. The generated bridge took 8.5 seconds to emit as ESM and 23.7 seconds to emit as C. Clang built the native worker in 32.6 seconds. [Preview build](../adapters/consumer/build.py) [Consumer gate](../conformance/consumer-artifacts/verify.py)

The Windows modular build now invokes the external consumer gate when `-ConsumerArtifacts` is selected. The PowerShell gate step was exercised with the staged preview artifacts. It recorded exit 0, all 21 fixture IDs, the index hash and the parity hash. A copy whose index omitted the consumer export returned exit 1 from the external JavaScript lane and failed the build check. This checks the new gate wiring. The complete modular build and external install on the release target still need to run. [Modular build harness](../scripts/build.ps1)

## Installed package qualification

The full modular build passed from clean integration commit `c12bf18a5c3170a9c5508805e28947b8df6311cb` with `pwsh -NoProfile -File scripts/build.ps1 -Out .scratch/consumer-c12bf18 -ConsumerArtifacts` (exit 0, `build: PASS`). Bend 2.0.40 and Clang 18.1.3 ran in Ubuntu 24.04.4 WSL2. The Windows Node 22.23.5 build pass exercised all 62 corpus cases with exact parity against native runs at one and four threads. The merged tree carries the full verification result from `b942bd5`, with an additional bead-tracking entry.

The same installed C and modular ESM packages passed the external-consumer gate in a fresh Ubuntu 24.04.5 x86-64 container with glibc 2.39, Clang 18.1.3, Python 3.12.3 and the official Linux Node 22.23.0 x64 binary. The Docker Desktop host used the WSL2 kernel. The run used read-only package and fixture mounts, disabled networking, and compiled and ran the two independent applications in a fresh temporary directory. Python ran `conformance/consumer-artifacts/verify.py --c-prefix /artifact/native --js-prefix /artifact` with Linux Node on PATH. The container did not have the Bend compiler or a repo checkout. The Ubuntu image manifest digest was `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391`. Its additional packages were `clang-18 binutils libc6-dev python3`. The Linux Node archive matched the official release SHA-256 list.

| External step | Exit | Time | Peak group RSS |
| --- | ---: | ---: | ---: |
| Check the archive export symbols | 0 | 0.017 s | 4 KiB |
| Compile the external C99 app | 0 | 0.150 s | 167324 KiB |
| Run installed C cases | 0 | 0.419 s | 5420 KiB |
| Run eight C fault controls and repeat/concurrent checks | 0 | 5.030 s | 2952 KiB |
| Run installed ESM cases on Linux Node | 0 | 1.807 s | 189684 KiB |

Both sides matched the independent expected values for all 21 IDs in [the fixture oracle](../conformance/consumer-artifacts/verify.py). The four altered, duplicate, missing and extra result controls were rejected. The exact fixture source SHA-256 was `42b744fa1c8e332e98424188470bbea47d4a5462882aae768a1795b689e9df0f`. The common output SHA-256 was `d2d5b8ee9ccd2b171861d046f990131815f6a26bf9ecf5ed024baff6c4a6295e`. The retained local logs are `.scratch/consumer-c12bf18/build-report.json` and `.scratch/consumer-c12bf18/consumer-clean-ubuntu.log`.

| Installed ABI v1 artifact | SHA-256 |
| --- | --- |
| Build manifest | `7ce1af0c25c0bfb9c324ec6baed0cbf3a85e88c7f8710ed99a19d417943490a3` |
| C header | `105aaa8f3890cf4363b84d64951c1e5bd55a244b5129fff47c73698f61b446e8` |
| C archive | `79dde67108024769dcef98e8195774583609588c151e4a8a8d2d4d4348c343cd` |
| Native worker | `a6971fad9984f32518e2f98a0ae47054933d912f9f6a7f33fb73e789f0ece84f` |
| ESM adapter | `124c0601dac6679dd64c33b70d8bda2ea2c319a00dec768362a21436aad18f86` |
| ESM Bend core | `51de2a2ec1b6d83caf603c842b69dde84d210e1e86c73be04d261a9c50ff9eca` |
| Modular ESM index | `f52b0dcabc804e4d92193e36742989d90adf6d5dca22fd776a043dae6eae37c5` |

The qualified operation and resource scope is the ABI v1 transaction inspection and receipt profile described above. This qualification records the clean Linux userspace and the host kernel used for the run. Law changes were zero.

## Handoff

The installed-artifact evidence fulfills `bsv-plan-consumer-artifacts`. The release review owns wider release acceptance and any publication.
