# BendBSV v2 release review

Audit for `bsv-plan-release-review` on 2026-12-07. Candidate source
`31bac4d30fdf47e0bd82533d1a86f1238b8e2709` was clean at build start.
The reviewed release is a local developer preview of the scope below.
Publishing requires its own task.

## Release contract

- Source API `library.bend` v2 and offline CLI v2. Modular ESM uses the
  v2 `index.mjs` and adds the read-only `consumer` export. C uses ABI v1.
  The ABI version applies to the two foreign consumer operations. [Public API](../library.bend) · [CLI](../cli/README.md) · [Build manifest](../scripts/build-manifest.json) · [Installed consumer contract](../adapters/consumer/README.md)
- Protocol baseline is BRCs revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.
  SDK interoperability evidence comes from ts-stack revision
  `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07` where the cited fixtures use it.
  Both local reference checkouts matched their pins. [Reference pins](backlog.json) · [Requirements ledgers](requirements/)
- Build pins are Bend 2.0.40, Clang 18 and Node 22. The tested development
  build emits modular ESM and native Linux x86-64 executables from Ubuntu
  24.04.4 WSL2. The installed ABI v1 package was also exercised in Ubuntu
  24.04.5 x86-64 GNU/Linux userspace, glibc 2.39, Clang 18.1.3, and Linux
  Node 22.23.0, under the Docker Desktop WSL2 kernel. Native parity
  compares one and four Bend runtime threads. Browser runtimes, native
  Windows, macOS, other architectures, and GPU execution have no release
  qualification here. [Target profiles](../TARGETS.md) · [Installed target baseline](CONSUMER-ARTIFACTS.md)
- The pure API consumes explicit keys, entropy, clocks, replay state,
  originator permissions, certifier and revocation evidence, and trusted
  chain data as required by the operation. Hosts own those inputs plus
  network, UI, persistence, key custody, and broadcast. A parsed payload,
  an unanchored graph, an authenticated signature, and a verified spend
  each have their own acceptance conditions. [Repository contract](../AGENTS.md#1-what-we-are-building) · [SPV payment decisions](law-triage/core-spv-profile.md#implementation-decision)

### Public capability audit

The source exposes 44 unique descriptor codes across 43 distinct BRC
numbers. Each code has a delivered, bounded catalog binding. The table checks the
reachable backend for each public claim and records where the shipped
descriptor exceeds that scope. The independent import-graph
check resolved 74 modules for the library and 51 for the CLI core. The
retired module set was absent and the five zero-caller `backend_ok` shims
identified by the catalog review had been removed. The descriptor's proof
field describes its evidence class. A fixture class is limited to the
executed cases. [Descriptors and alias imports](../library.bend) · [Catalog inventory](capabilities.json) · [Exact evidence bindings](capability-evidence.json)

| Public codes and BRCs | Production Bend path and supported boundary |
| --- | --- |
| 1 (9) | `Spv` and `SpvPackage.verify_beef_spv` / `verify_atomic_spv` check anchored graph, BUMP, header PoW, and unmined spends using `SigOps`. Callers select and authenticate the chain and provide difficulty context, absolute finality and a per-transaction fee floor. Difficulty schedules, invoice outputs, fee-rate models, and BRC-8/mAPI are outside this profile. |
| 2, 3 (10, 11) | `TscWire.deserialize_checked` and its BUMP conversion handle TSC 2020.010-31 v0.5 branches, including the BRC-11 height target. Hash/header/root targets need caller chain context. Tree, composite, reserved bits and index-node encodings are rejected. |
| 4 (14) | `ScriptBin.parse_script` and `encode_script` check and emit binary instruction bytes. `cli/verify.mjs` decodes its Script request fields from hex before handing bytes to Bend. |
| 17 (106) | `Interpreter` and `SigOps` execute checked binary Script with caller-supplied flags, source amounts, transaction context and fuel. The actual BRC-106 ASM text codec lives in `pkgs/protocols/asm.bend`, outside both public import graphs and the modular build manifest. Descriptor 17 advertises ASM, which this release excludes along with .basm and SASM text conversion. `bsv-nvnj` tracks the public claim and backend reachability. [ASM clause ledger](requirements/asm.md) |
| 5–9, 12–13 (16, 29, 17, 18, 19, 47, 48) | `Templates` / `TemplatesExtra` and `SigOps` implement P2PKH, the R-puzzle templates, false/true return templates, bare multisig and Push Drop. BRC-29 payment internalization uses `Actions` and `Brc43`'s actual `forSelf` child derivation and checks the matching output. Constructing a template establishes its shape. Spend acceptance requires the Script context and checks. |
| 10–11 (42, 43) | `Brc42` uses limb-secp256k1 point/key derivation. `Brc43` validates security levels, protocol/key IDs, invoice strings and caller key material, including `forSelf`. No host key discovery is part of the derivation. |
| 14 (67) | `SpvPackage.verify_beef_receipt` / `verify_atomic_receipt` bind the exact subject of BEEF V1/V2 or Atomic BEEF, replay unmined spends and require its strictly positive fee and any caller floor. Plain BEEF uses the last raw transaction record. Atomic BEEF uses the named subject txid. Exact locktime and ordered sequence terms default to zero and all-final sequences. An active absolute locktime requires trusted height or MTP. Mined inclusion returns `MinedSubjectMissingSpendEvidence` on the strict receipt path. Relative sequence locks, a fee-rate calculator and chain selection remain outside the profile. |
| 15, 18 (74, 119) | `BumpWire`, `BumpValidate` and `BumpOps` decode and recompute checked BUMP roots. `StumpWire` uses the shared checked level/leaf codec, supports 1–64 levels and the optional exact 32-byte block hash, and composes against the supplied block path and subtree slot. Root computation requires trusted header binding for SPV. |
| 16, 1008 (100) | `Actions` and `Interface100.execute_engine` implement create, sign, abort and internalize, and the supported crypto and output/action queries. The caller supplies wallet state, keys, IV, resolved funding, policy and trust. Unmined internalization checks default BRC-67 terms before effects. Mined internalization has a separate confirmed-inclusion path. Other engine requests return `RespUnsupported` and require a host adapter. [Action ledger](requirements/wallet-actions.md) |
| 19–20 (2, 3) | `AesGcm`, `Hmac`, `Ecdsa`, `Der`, `Brc43` and `Interface100` use AES-256-GCM, HMAC-SHA256, secp256k1 ECDSA with RFC 6979, and typed DER decoding. The wallet supplies IV and key material and uses its documented `Self` / `Anyone` defaults, checked digest/scalar/SEC boundaries and requested signature policy. |
| 21–22 (52, 53) | `Certificates` verifies the checked binary certificate, BRC-42/ECDSA signature and selective revelation using AES-GCM fields and keyrings. Trust roots, revocation data and disclosure policy are explicit caller inputs. [Certificate ledger](requirements/certificates.md) |
| 23 (73, with 98/99/116) | `Permissions` enforces originator-bound approvals, grouped scopes, registered extensions and cumulative checked U64 spend transitions over supplied state. Hosts own approval UI and atomic persistence of the period ledger. Unknown extensions yield a typed outcome. [Permissions ledger](requirements/wallet-permissions.md) |
| 24–25 (77, 78) | `Messages` authenticates BRC-77 anyone/designated-verifier envelopes using BRC-42 and ECDSA/DER and decrypts BRC-78 using BRC-42 ECDH and AES-GCM. BRC-77 accepts version bytes `42 42 33 01`. BRC-78 recognizes `42 42 10 33` and `10 33 42 42`. Callers provide the designated key and any creation entropy. [Message ledger](requirements/messages.md) |
| 26, 1004 (112, 46) | `Queries100`, `Interface100` and `Amounts` check spendable outputs, normalize names, deduplicate identical outpoints, reject conflicting entries and sum exact U64 balances. Results depend on supplied wallet rows, permissions and spendable state. |
| 27–29 (159, 160, 217) | `OrdinalValidate` and `Inscriptions` check supplied ordinal ancestry and U64 offsets, parse `ord` envelopes and parent outpoints, and authenticate the bare `OP_RETURN` transcript using recoverable compact ECDSA/BSM with address binding. The host supplies history and chain trust. [Ordinal evidence](requirements/ordinal-provenance-validation.md) · [Inscription ledger](requirements/inscriptions.md) |
| 30 (221) | `CoinSelectV1`, `CoinRandom` and `TxBuilder` use checked U64 values, canonical candidate order, and the deterministic canonical random stream. Wallet UTXO availability and reservation are caller state. [Algorithm ledger](requirements/coin-canonical.md) |
| 31–32 (103, 104) | `Auth` and `AuthReal` run the BRC-103 0.1 transcript with real BRC-43 child derivation, RFC 6979/DER signatures, explicit replay/time policy and certificate exchange. BRC-104 authenticates the exact request/response preimage with the absent-field sentinel. Hosts own HTTP transport, session state, clock and nonce creation. [Auth ledger](requirements/auth.md) |
| 33–34 (161, 176, with 162/163) | `Bsv21`, `OneColor` and `Bsv21Validate` evaluate checked mint, transfer, burn and conservation rules over the supplied DAG. They accept Subject/Outpoint/Bare BEEF V1/V2 proof envelopes, recognize binary 1Color and checked inscription JSON, and reject Atomic BEEF for this packet profile. Trusted proof mode needs a caller anchor. Indexer metadata alone supplies no provenance. [Token ledger](requirements/bsv21.md) |
| 35–36 (32, 75) | `HdProfile` checks the typed path, key and mnemonic boundaries. `Hd` runs master/child derivation, Base58Check and BIP-39 PBKDF2-HMAC-SHA512 plus the separate BRC-75 SHA-256 derivation. The key profile is mainnet `xprv`/`xpub` with hardened-from-public rejection. Mnemonics use English BIP-39 words and checksum; the Unicode adapter supplies NFKD passphrase bytes. Testnet and SLIP-132 versions are outside this path. |
| 1001–1003 (12, 30, 36) | `TxBytes.deserialize_checked` checks raw structure, consumes the entire input and preserves eight-byte little-endian amounts. `EfBytes` checks the six-byte `00 00 00 00 00 ef` marker and the extended input fields. `Outpoint` uses a 32-byte internal-order txid and U32 vout. Raw inspection establishes byte structure. Separate validation establishes money and spend conditions. |
| 1005–1007 (62, 95, 96) | `BeefWire`, `BeefValidate`, `BeefOps`, `AtomicBeef` and `SpvPackage` check BEEF V1 `01 00 be ef` and V2 `02 00 be ef`. V2 adds txid-only records. Atomic uses `01 01 01 01`, a 32-byte internal-order subject, then a checked V1/V2 body. A txid-only record carries no parent output bytes. The graph/linkage API and the spend-replay API have distinct success conditions. |

The 250-entry catalog records 231 delivered bounded slices and 19
explicit deferrals. Per-BRC omitted clauses and required adapters are
recorded in the catalog and linked requirement ledgers. The deferrals cover
BRC-20, withdrawn BRC-92/156, and 16 design or operating opinions. The
catalog contains zero whole-BRC conformance claims. The 231 figure covers
repository delivery slices, with the verified public subset defined by the table above. [Current capability manifest](capabilities.json) · [Catalog deferrals and scope](BREADTH-REVIEW.md#3-explicit-accounting-of-all-19-deferred-brcs)

### Installed preview boundaries

- The offline CLI accepts `tx`, `txid`, `bump`, `beef`, `script`,
  `spv-spend`, `message`, `certificate`, `bsv21-packet` and `auth-transcript`.
  Node loads an emitted `verify_core.mjs`. The `spv-spend` default is the
  strict BRC-67 receipt profile. `generic-package` selects the separately
  scoped package verifier. An `invalid` protocol result is data returned
  on process exit 0. Malformed requests and I/O or backend failures have
  distinct nonzero process exits. [CLI requests and outcomes](../cli/README.md)
- The C archive and its matched worker, and the ESM `consumer` export,
  expose BRC-12 raw inspection and strict BRC-67 receipt verification.
  Success contains a 32-byte internal-order txid and either the first raw
  output amount or the exact subject fee as eight little-endian bytes.
  Inputs are capped at 8,192 bytes each, 128 headers, 1,024 exact
  sequences, and 4,096 work units per Script program. C requires a trusted
  absolute worker path, stable borrowed inputs and separate result
  storage. It uses one isolated worker per call, an 8 GiB virtual
  reservation and a five-second monotonic deadline. JS uses synchronous
  checked bytes and preserves the exact amount for `BigInt` callers.
  Signing, private-key and wallet operations are outside the ABI.
  [Installed header](../adapters/consumer/bendbsv.h) · [Consumer examples and option bounds](../adapters/consumer/README.md)

## Historical acceptance

### Fe256 (`bsv-primitives.1`)

The executable field is `Fe256` with eight little-endian U32 limbs modulo
`2^256 - 2^32 - 977`. The original closure records fixed-input evidence
for add, subtract and multiply, with six canonical-result comparisons
against the prime, exact generator-coordinate products, one distributivity
instance `3*(5+7)`, and inverse witnesses for 2 and 3. The review verified
the 19 retained equalities against an independent Python big-integer
oracle. The canonical comparisons establish the checked result bounds
on those operands. Universal carry/canonicality, distributivity and
inverse correctness are outside the evidence for this closure. The
retired Fe64 teaching field contributes no Fe256 evidence.
[Fe256 implementation](../pkgs/primitives/fe256.bend) · [Original field equalities](../LAWS.bend#L1267) · [Carry comparisons and added vectors](../LAWS.bend#L4028) · [Legacy field disposition](LEGACY-LAW-SCOPE.md#3-ledger)

The original closure description and the names in `LAWS.bend:4052` and
`:4056` identify two operands as `Gy`. Recomputing SEC point doubling
shows those limbs encode `x(2G)`, the value beginning `c6047f94`. The
oracle used `s = 3*Gx^2*(2*Gy)^(-1) mod p` and `x(2G) = s^2 - 2*Gx mod p`.
The two equalities establish `Gx*x(2G)` and `x(2G)^2` with correct residues. The
separate `bsv_limb_fe256_mul_gx_gy` case at `LAWS.bend:1288` uses actual
`Gy`, beginning `483ada77`. Linked defect `bsv-becn` owns the provenance
correction. The original bead remains closed on its recorded concrete
evidence, and no generator-Y square coverage is attributed to the
mislabeled case. [Generator-product laws](../LAWS.bend#L1284) · [Mislabeled literal cases](../LAWS.bend#L4051)

### ECDSA and secp256k1 (`bsv-crypto.1` and `bsv-crypto.2`)

The owner-qualified historical closure landed at
`de71923d6fbbb169e59d6d96ca596a932c734214`, followed by closing
`bsv-crypto.2` and then `bsv-crypto.1`. Its acceptance uses the compiled
real-curve fixtures and executed structural limb laws required by
AGENTS.md §3.3. [Historical closure and replay](evidence/crypto-historical-closure.md)

| Kind | Evidence |
| --- | --- |
| Vectors for `bsv-crypto.1` | Native `crypto_runner.bend` compared deterministic RFC 6979 signatures with `python-ecdsa 0.19.2`, checked composed sign/verify cases `ecdsa-sign-and-verify-k2-mid` and `ecdsa-sign-and-verify-k3-ff`, and rejected wrong-digest and wrong-key controls. |
| Vectors for `bsv-crypto.2` | The same oracle and runner checked real-curve left/right identity, doubling and the `secp256k1-assoc-g-2g-k2g` and `secp256k1-assoc-k1-k2-k3` cases, plus inverse and off-curve boundaries. The historical suite passed 141/141, with both deliberately altered expectations rejected. Historical native compilation and run took 25.29 s and 8.30 s. |
| General proof | The historical run passed nine structural proof groups, including arbitrary Jacobian identity branches and quantified CIOS XOR/full-adder/add-with-carry statements. The inverse witness and input-boundary laws retain their stated premises and fixed values. [Historical group roster and costs](evidence/crypto-historical-closure.md#4-executed-structural-limb-arithmetic-proof-groups) |
| Kernel | The crypto closure is qualified by the two evidence classes in §3.3. Kernel qualification is reported separately below. |

[Executed crypto source and exact oracle provenance](../conformance/fixtures/crypto/README.md) · [Fixture IDs and byte inputs](../conformance/fixtures/crypto/fixtures.jsonl)

## Current verification and artifact preparation

The release build, integrated gate and external gate are run against the
candidate source identified above. The checklist verifies exit codes and
terminal markers, exact fixture-ID accounting, and output hashes.

| Check | Reproduction and result |
| --- | --- |
| Integrated proof, module and retained fixtures | `pwsh -NoProfile -File scripts/verify.ps1` — exit 0 in 2,201.3 s, `=== SUCCESS: All proofs, modules and fixtures pass verification! ===`. All 173 package modules and the external library caller checked. The retained gate includes 152 native crypto cases, 53 public CLI cases, 33 internal ASM cases and the required negative controls. The 135 proof groups used 131 matching receipts and four fresh checks. The proof runner took 23.2 s with a 2,913 MiB maximum group RSS HWM. |
| Modular build, boundary checks, and parity | `pwsh -NoProfile -File scripts/build.ps1 -Out .scratch/release-review-31bac4d -ConsumerArtifacts` — exit 0 in 491.6 s, `build: PASS`. Emitted 73 modular ESM entrypoints, seven domain barrels and the index. All 14 native drivers passed at one and four threads, 62/62 corpus cases matched with zero exclusions, 47/47 boundary checks passed, and the installed-consumer subgate passed with Windows Node v22.23.5. |
| Staged CLI artifact | `node conformance/fixtures/batch-v-main/verify/test-cli.mjs --core <absolute-candidate-path>/esm/verify_core.mjs` — exit 0 in 21.2 s, 53 public CLI cases passed, `RESULT ok`. [CLI driver and provenance](../conformance/fixtures/batch-v-main/verify/test-cli.mjs) |
| Linux Node parity replay | Linux Node v22.23.0 ran `examples/esm.mjs --build-root .scratch/release-review-31bac4d corpus` and `examples/esm-boundary.mjs --build-root .scratch/release-review-31bac4d`. Both commands exited 0. Independent case-sensitive comparison matched 62/62 IDs and values across Linux and Windows ESM and both native thread counts (exit 0 in 0.23 s for the comparison), with 47/47 Linux Node boundary checks. The sorted result map SHA-256 was `7f7c819b3c376a7870e069ff4bde8ff02f84bd5e4d05145ef239d4b08b2f9220`. |
| Clean Linux installed-consumer check | In the qualified offline container, run `python3 /gate/conformance/consumer-artifacts/verify.py --c-prefix /artifact/native --js-prefix /artifact` with read-only artifact and gate inputs. Exit 0 in 14.4 s. Both independent apps matched the oracle for all 21 IDs. C cases ran in 0.311 s (5,480 KiB group RSS), C fault controls in 5.056 s (3,928 KiB), and JS cases in 3.148 s (191,348 KiB). The eight C fault cases, child/descriptors/signal and concurrent-call checks, and all four accounting controls passed. The fixture-source SHA-256 was `42b744fa1c8e332e98424188470bbea47d4a5462882aae768a1795b689e9df0f`. The common outcome SHA-256 was `d2d5b8ee9ccd2b171861d046f990131815f6a26bf9ecf5ed024baff6c4a6295e`. [Consumer oracle](../conformance/consumer-artifacts/verify.py) |
| Import graph | `python scripts/audit_library_graph.py` — exit 0 in 0.52 s. All imports resolved with no retired toy backend. |
| Pinned capability evidence | `python scripts/check_capability_evidence.py` — exit 0 in 43.51 s, `EVIDENCE CHECK OK`. 1,295 fingerprinted refs on 231 slices. |
| Roadmap / live definitions | `python scripts/plan_beads.py --check --check-live` — exit 0 in 3.28 s, `Plan OK` and `Live Beads OK`. |
| BRC-12 scoped kernel | Replayed the 33-law closure with Lean 4.34.0 and Bend 2.0.40, with the repository's default bounded-runner settings. Replay exit 0 in 9.9 s. Canonical proof exit 0 and `ALL PROOFS CHECK` (4.08 s, 245,364 KiB peak group RSS). Omitting the required witness produced exit 1 (2.03 s, 189,288 KiB). Both used zero swap. [Scoped kernel evidence and replay](evidence/raw-decoder-kernel.md) |

The integrated gate used `LAWS.bend` SHA-256 `2ebea3d1944124ccab17accaada12b03cde0cac10a805fc04bf0d20e71656f78` and `PROOF.bend` SHA-256 `f055c7fa3de3381e51656d4a7439257927051ae0bb438f76ff0625baf79124b3`.

The clean consumer run used the locally retained
`bendbsv-consumer-gate:c12bf18` image ID
`sha256:ae502e844d64d70155155353e0803f864215e540cd1750b28c2f8ffb4b057af0`,
built from the Ubuntu base recorded in the consumer evidence. It used
Linux Node v22.23.0 from the local archive whose SHA-256 matches the
release list (`14d7de44f235534799f8b171a4050d9a6a4bc99c87e053a25d3d54afa580aa20`).
The container had no network, Bend compiler or repository checkout. The
external gate copies the installed artifacts and the two consumers to its
own temporary directory before running them. [Environment and independent consumer procedure](CONSUMER-ARTIFACTS.md#installed-package-qualification)

To repeat the clean target check, stage these files with their relative
paths under a fixture-input directory:

- `conformance/consumer-artifacts/{verify.py,external.c,external.mjs,fault.c}`
- `conformance/fixtures/spv-package/fixtures.jsonl`
- `scripts/run_bounded.py`

In a shell with Docker, point `release_artifacts`, `release_inputs` and
`release_node` at the absolute directories for the build, the staged
fixture inputs and the unpacked Linux Node distribution. Set
`release_image` to the image ID above.

```sh
docker run --rm --pull never --network none \
  --mount "type=bind,source=$release_artifacts,target=/artifact,readonly" \
  --mount "type=bind,source=$release_inputs,target=/gate,readonly" \
  --mount "type=bind,source=$release_node,target=/release-node,readonly" \
  --env 'PATH=/release-node/bin:/usr/local/bin:/usr/bin:/bin' --workdir /tmp \
  "$release_image" python3 /gate/conformance/consumer-artifacts/verify.py \
  --c-prefix /artifact/native --js-prefix /artifact
```

Artifacts for the `31bac4d` audit baseline are staged under `.scratch/release-review-31bac4d/`. The
`build-report.json` records the full input fingerprints, artifact hashes,
tool versions, parity and boundary results. The command logs are
`.scratch/release-review-31bac4d-verify.log`,
`.scratch/release-review-31bac4d-build.log` and
`.scratch/release-review-31bac4d-consumer-linux.log`. (Later post-review commits are tracked in the addendum below; re-run `scripts/build.ps1 -ConsumerArtifacts` at publication time to refresh this table.)

| Artifact or build input (`31bac4d` baseline) | SHA-256 |
| --- | --- |
| `scripts/build-manifest.json` | `7ce1af0c25c0bfb9c324ec6baed0cbf3a85e88c7f8710ed99a19d417943490a3` |
| `build-report.json` | `ac995ee0a37f66df0ae546e0de392c333c1cac8b246822ef0ef1edb3a84c0595` |
| `index.mjs` | `f52b0dcabc804e4d92193e36742989d90adf6d5dca22fd776a043dae6eae37c5` |
| `esm/verify_core.mjs` | `167efe18629c1684c68f94946f2763b3f2663483238e7d6db19d7c13e5a8f842` |
| `esm/raw_decoder.mjs` | `d3c930de3caabdbe67d74dc2266adcb7f55ca35837cc3ec7729e03121d1175f6` |
| `esm/consumer.mjs` | `124c0601dac6679dd64c33b70d8bda2ea2c319a00dec768362a21436aad18f86` |
| `esm/consumer_core.mjs` | `aceca13bd92f4a1e9d591e600edf4a5df11aa0b48e8d6c78c1e4265dfb04cea7` |
| `native/include/bendbsv.h` | `105aaa8f3890cf4363b84d64951c1e5bd55a244b5129fff47c73698f61b446e8` |
| `native/lib/libbendbsv.a` | `79dde67108024769dcef98e8195774583609588c151e4a8a8d2d4d4348c343cd` |
| `native/libexec/bendbsv-worker` | `d20e06e3d2e552aedbdd158e040430a822b0c9d6283bbb44155618bf064c0fad` |

### Kernel claim and unsupported proof scope

BRC-12's named `raw-transaction-payload-decoder` profile qualifies
`bsv_plan_raw_decoder_deserialize_checked_sound` under RP-01 through RP-04.
It establishes successful decode and exact consumption with validated
octets, minimal CompactSize forms, admitted U32 counts/lengths bounded by
the payload, and typed-error policy. The exact eight-byte output value is
part of the relation. Money, Script and chain validity are separate.
The live evidence binding resolved the approved theorem/closure
fingerprints and the separate Node ESM fixture qualification.
[Exact clause and premise ledger](requirements/raw-decoder.md) · [ESM results](evidence/raw-decoder-esm.md)

The latest recorded full-corpus kernel evidence is the
post-cleanup replay at `288b75ef66d37e104427a0148b26283cd2a21b58`. The
rebuilt 1.6B-fuel BendTT kernel passed all 125 canonical groups with both
false-equality controls rejected (exit 0 for the overall harness,
5,025.8 s group wall, 1,775,272 KiB peak group RSS, zero swap). The stock
400M run and older repaired runs apply to their respective recorded
revisions. Current kernel qualification in this review is limited to the
BRC-12 slice above. The ordinary integrated proof gate checks the current
canonical proofs without expanding the kernel or public conformance
claim. [Full-corpus kernel results](KERNEL-RESULTS.md)

## Scope and handoff

- Law changes for this review are zero across added, corrected,
  strengthened, moved to fixtures and retired. The review reused the retained legacy and
  consumer fixtures with their exact
  input bytes and expected outcomes. [Law-change ledger](LEGACY-LAW-SCOPE.md)
- The raw-decoder evidence recipe at
  `planning/evidence/raw-decoder-kernel.md:189–190` and `:303` still
  prescribes resource overrides. AGENTS.md §8 requires the defaults, so
  this replay dropped those options while keeping the same proof
  extraction, assertions and omitted-witness control. Linked defect
  `bsv-04ya` covers the recipe and evidence-fingerprint update. It also records the explicit CLI subprocess backstops in `scripts/verify.ps1:1486` and `:1518`. This review invoked the prescribed integrated command with its own defaults.
  [Repository resource rules](../AGENTS.md#8-resources)
- The build harness compares case-insensitively at `scripts/build.ps1:358–380`.
  The independent case-sensitive comparison confirmed exact parity for
  this candidate. Linked defect `bsv-z2r9` covers tightening the harness
  and adding altered-case controls.
- Publication status is local staging. A separate task can publish the
  qualified packages and the exact scope in this review.

## Post-review resolution addendum (2026-12-07)

All four linked defects raised by the `31bac4d` audit above were fixed and closed on `master` (`95112d5`), followed by full re-verification across every gate:

- **`bsv-nvnj` (`eda7040`):** Wired checked `pkgs/protocols/asm.bend` (`asm_encode` / `asm_decode`) into `library.bend` v2 (descriptors 4 & 17 aligned, 75 transitive modules, 0 forbidden), `scripts/build-manifest.json` (`asm.mjs` + 3 ASM parity cases), `examples/native.bend`, `examples/esm.mjs`, and `examples/esm-boundary.mjs`.
- **`bsv-becn` (`a4ed1eb`):** Renamed the two mislabeled `x(2G)` Fe256 vector laws (`bsv_limb_fe256_mul_{gx_x2g,x2g_x2g}_vector`) and added real secp256k1 `Gy^2 mod p` (`bsv_limb_fe256_mul_gy_gy_vector`, 2,807 laws/proofs).
- **`bsv-04ya` (`58c6781`):** Removed `--timeout`/`--mem-mb`/`--max-rss-mb` overrides from `planning/evidence/raw-decoder-kernel.md` and `scripts/verify.ps1:1486,1518`, replayed positive + omitted-witness kernel checks under defaults, and refreshed `kernel_record_sha256`.
- **`bsv-z2r9` (`f4f99e7`):** Switched `scripts/build.ps1` target parity checks to `StringComparer.Ordinal` / `-cne` / `-ceq` and added 4 altered-case ID and value negative controls.
- **`95112d5` / `613c0fe` full re-verification:**
  - `scripts/verify.ps1` — exit `0` in `1,793.3 s`.
  - `scripts/build.ps1 -Out .scratch/dist -ConsumerArtifacts` — exit `0` (`build: PASS`; 74/74 ESM emits, **65/65** ordinal case-sensitive parity across ESM/t1/t4, 4/4 altered-case controls rejected, `RESULT ok C/JS 21/21, 4/4 accounting controls rejected`).
  - `scripts/kernel_check.ps1 -Fuel 1600000000` — exit `0`, **`KERNEL ALL GROUPS PASS (135 groups, 2807 canonical laws)`** (`5,695.8 s` total wall, `8,483,664 KiB` peak group RSS, **`0 KiB` swap**; recorded in [KERNEL-RESULTS.md](KERNEL-RESULTS.md#final-v2-integrated-gate-and-all-fresh-135-group-rerun-95112d5)).
- **SPV mined-inclusion type separation (`9de6ec8` + D1):** Split `ConfirmedInclusionVerified{txid, total_fee}` out of `ReceiptResult` in `pkgs/merkle/spv_package.bend` so opt-in `allow_mined=True` confirmed inclusion never reuses BRC-67's `ReceiptVerified` constructor. Removed `receipt_to_package_result` so `verify_atomic_internalize_default` returns `Result<PackageError, ReceiptResult>` directly and `pkgs/wallet/actions100.bend` matches `ReceiptVerified` and `ConfirmedInclusionVerified` explicitly (eliminating `FullSpvVerified` conflation); strict CLI (`cli/verify_core.bend`) and C/JS consumer bridge (`adapters/consumer/bridge.bend`) fail closed on `ConfirmedInclusionVerified`.
- **Post-triage bound-law assessment & inventory refresh (D2, D3, D5):** Added `KEEP` triage rows for all 71 post-triage distinct bound laws (including `bsv_plan_spv_receipt_mined_confirmed_allowed`) across `planning/law-triage/{core,crypto,messages,wallet,protocols-a,protocols-b,protocols-c}.jsonl` (`0` unassessed bound laws remaining) and regenerated `planning/law-evidence.json` (`2,807` live laws) and `planning/capabilities.json`.
