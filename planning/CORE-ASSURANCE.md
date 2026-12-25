# BendBSV core assurance plan

This is the active work order under [AGENTS.md](../AGENTS.md). Beads records live status.

**Direct assignment.** When the owner asks to implement BRC-N end-to-end, [start with that document](../AGENTS.md#implement-brc-n-end-to-end). The assignment authorizes work on its requirements and necessary dependencies. The queue below governs selection of unassigned work. A named BRC does not release unrelated holds, authorize live operations or start a sweep.

[BRC-42](brc-reviews/0042.md), [BRC-43](brc-reviews/0043.md), [BRC-44](brc-reviews/0044.md), [BRC-3](brc-reviews/0003.md), [BRC-2](brc-reviews/0002.md), [BRC-77](brc-reviews/0077.md), [BRC-78](brc-reviews/0078.md), [BRC-52](brc-reviews/0052.md), [BRC-103](brc-reviews/0103.md), [BRC-104](brc-reviews/0104.md), [BRC-12](brc-reviews/0012.md), [BRC-74](brc-reviews/0074.md), [BRC-62](brc-reviews/0062.md), [BRC-95](brc-reviews/0095.md), [BRC-67](brc-reviews/0067.md), [BRC-29](brc-reviews/0029.md), [BRC-46](brc-reviews/0046.md), [BRC-116](brc-reviews/0116.md) / [BRC-73](brc-reviews/0073.md), and [BRC-100](brc-reviews/0100.md) demonstrate this approach. Bilateral derivation (BRC-42), protocol identity/permissions/invoices (BRC-43, `bsv-av1e.49`), admin/payment namespace restrictions (BRC-44, `bsv-av1e.50`), digital signatures + OP 71 consumer ABI (BRC-3, `bsv-av1e.57`), data encryption/decryption/HMAC + OP 72 consumer ABI (BRC-2, `bsv-av1e.58`), portable signed messages across Bend/CLI/C/JS/wallet (BRC-77, `bsv-av1e.59`), portable encrypted messages across Bend/CLI/C/JS/wallet (BRC-78, `bsv-av1e.60`), identity certificates & selective disclosure lifecycle across Bend/CLI/C/JS/wallet (BRC-52, `bsv-av1e.61`), peer-to-peer mutual auth & certificate exchange + OP 73 `AST1` stateful consumer ABI (BRC-103, `bsv-av1e.62`), HTTP transport for BRC-103 mutual auth + OP 74 consumer ABI + offline HTTP/1.1 loopback server/client (BRC-104, `bsv-av1e.63`), raw transaction + 44-byte v1 framing (BRC-12, `bsv-av1e.51`), BUMP binary/JSON/validation/merge/trim + OP 70 consumer ABI (BRC-74, `bsv-av1e.52`), BEEF V1 wire/graph/SPV/merge/source-output verification (BRC-62, `bsv-av1e.53`), Atomic BEEF header/closure/SPV/decode/encode verification (BRC-95, `bsv-av1e.54`), SPV receipt/payment verification (BRC-67, `bsv-av1e.55`), authenticated P2PKH payments + BRC-197 fixed-child gate + PeerPay/base64 byte codecs (BRC-29, `bsv-av1e.56`), output baskets + `DraftOutputSpec` binding + reserved-prefix `internalizeAction` gate (BRC-46, `bsv-av1e.64`), wallet permissions, PACT counterparty trust, 64-bit UNIX epoch renewal, cumulative DSAP caps & BRC-73 manifest routing + OP 75 consumer ABI (BRC-116 / BRC-73, `bsv-av1e.65`), and the 28-method Unified Wallet Interface & Wallet Wire ABI + normative `InternalizeOutput` protocol fix (BRC-100, `bsv-av1e.66`) passed quantified proof checks, mutation controls, and independent executable checks across Bend, CLI, C, JS and unmodified `bendbsv-wallet`. Independent review, universal curve proofs and deployment qualification remain separate. Sweep 20 (`bsv-av1e.46`) and the legacy cross-BRC authorization sweep (`bsv-j64p.265`) are deferred by owner decision on 23 December 2026 so active work stays focused on one BRC end-to-end at a time.

## Resync checkpoint

[Evidence and offline replay](brc-formalization/README.md#resync-checkpoint) originally used core 5e45b40 and sibling 0c2ba70. On 23 December 2026, `bsv-av1e.45` completed offline installed acceptance on clean sibling checkout `afea188` (`codex/native-wallet-recovery`) with the W11–W18 receive runtime consolidated and a freshly built, hash-pinned `@bendbsv/core` (`a41975f`, including W19 GAP1 canonicality and BRC-42 bilateral exports) installed with no patch loader. All 20 JS suites (including `test_wave6_approval.mjs` passing all 7 controls against the installed package, `test_address_bend.mjs`, `test_recoverable_flow.mjs`, all W11–W18 receive/store-exclusion/single-save/gap suites, and `test_certificates.mjs`) passed on both Linux/WSL2 and Windows/NTFS (Node v22.23.5), and `test_native_c.py` passed against the matching `libbendbsv` archive. Local store and platform limits are recorded in the sibling README (`FileCasStore` requires `node:sqlite`, Node >= 22.5, local filesystem, single writer; no live-wallet, network, or power-loss claims).

No legacy tasks remain open; only the three programme epics remain open for traceability (`bsv-av1e`, `bsv-h1wa`, `bsv-j64p`), and `bsv-av1e.46` and `bsv-j64p.265` are deferred with their remaining scope preserved. Review live state with `bd list --status in_progress`, `bd ready` and `bd list --status deferred --limit 0`.

## Product and release decision

Keep the primary product a clause-traceable Bend library that independent wallets can consume through stable C and JS interfaces. Maintain the offline verifier as a useful product and regression oracle. Treat the wallet as a downstream acceptance client. Keep the current release at developer preview until the applicable interfaces and deployment profiles have evidence. Avoid a separate host implementation of protocol decisions.

Outside direct assignments, pause new catalogue features and further receipt feature expansion. Continue to address demonstrated correctness defects. A pass through a patch series is a staging result. It cannot establish that a customer can install and use the released package.

## What the evidence says

- On 23 December 2026 at clean `0e6842e`, the maintainer ran `pwsh -NoProfile -File scripts/verify.ps1 -FreshProofs --ProofsFirst` (`148/148` groups fresh, `3,105` canonical laws, `LAWS.bend` `4a2507e66728`, `PROOF.bend` `ab59288b2d66`) and exited `0` with `=== SUCCESS: All proofs, modules and fixtures pass verification! ===`. This establishes acceptance of the checked statements and retained tests; it does not establish completeness against the BRCs.
- The [kernel log](KERNEL-RESULTS.md) records the 23 December 2026 1.6B run at `0e6842e` (`.scratch/kernel-verdict/20261223-120518-49232783/`): **127/148 groups passed `--verdict`** with zero soundness rejections and `0` swap, including `group_147` (all new `bsv_brc43_*`, `bsv_brc44_*`, and `bsv_bkds_*` laws in `17.3 s`) and every other quantified BRC-42/43/44 group. The 21 non-passing groups hit resource limits only (18 Bun/JSC `48 MiB` host stack overflows during JS translation, 2 BendTT 1.6B fuel limits on `group_71` BRC-167 CHIRP / `group_141` BRC-100 zero-unlock, and 1 RSS cap on `group_137`). Whole-corpus kernel qualification remains open. The current [build pins](../scripts/build-manifest.json) are Bend 2.0.41, Clang 18 and Node 22. Leave historical tool versions intact.
- [Sweep 19](../conformance/core-wave-19/REPORT.md) repaired genuine decoder and reply-size defects. The coordinator reran the shared raw corpus against the retained 04f4256 build through JS, direct compiled Bend and C. The C host frames op 69 and forwards bytes. JS also has a GAP1 helper. There are multiple interpretations, but three independent complete GAP1 codecs would overstate the duplication.
- Persistent C workers already exist through [bendbsv_session_open](../adapters/consumer/bendbsv.h) and [host.c](../adapters/consumer/host.c). One-shot calls spawn workers. Five seconds is a default deadline. Distinguish virtual address reservation, resident memory and compile-time peaks. No GPU acceleration or browser production qualification is assumed.
- W11–19 produced useful crash, ordering, retry, identity and malformed-frame controls. The repeated work exposed a planning failure. We treated the exported contract and adoption as successive discoveries, repeatedly stopped at a disposable patch, and let each newly found residual define the next sweep. Require a named consumer, intended property, negative control and exit condition before assigning a workstream.

## Read the statement before the proof

Use these read-only commands. A prefix selects names, not complete BRC coverage.

~~~bash
python3 -B scripts/inventory_laws.py --scope-prefix=
python3 -B scripts/inventory_laws.py --scope-prefix bsv_plan_cat_receive_discovery_gap_
python3 -B scripts/test_inventory_laws.py
~~~

Syntactic audit at dcbc110, for triage only. Direct means the complete proof body is the literal equality witness after stripping comments and whitespace.

| Statement | Direct {==} | Other body | Total |
|---|---:|---:|---:|
| Has a for binder | 322 | 570 | 892 |
| Closed | 2,181 | 4 | 2,185 |

Of the closed statements, 2,104 have the same name and parsed proposition as a closed statement in e199657. This does not compare imported implementation semantics or assign authorship. The imbalance predates recent sweeps. No syntactic self-equalities were flagged by the existing heuristic. Vacuous premises and weak specifications still need review.

- [Stopped ignores any observation](../LAWS.bend#L16137) quantifies over the stop index, hit list and observation. [Its direct proof](../PROOF.bend#L11428) works because the transition reduces to the input for the entire branch.
- [Exact stop](../LAWS.bend#L16157) fixes cursor 2, two prior misses and limit 3. Keep this boundary example. A general obligation would cover every valid scanning state with positive limit and misses below that limit, distinguish the last empty from earlier empties, and show activity resets and unavailable preserves progress. Exact first stop over lists additionally needs a reachable-prefix argument.
- [BRC-42 zero-sum rejection](../LAWS.bend#L11658) is conditional. Review the domain, whether the premise is reachable, and whether the exported call actually invokes the proved path. An implication can be weak even with many binders.

Do not reward proof length or counts. For each priority clause write down the domain, failure consequences and one plausible wrong implementation. Ask whether the theorem excludes it and whether the compiled caller detects it. Keep cheap examples. Move bulk vectors only under the existing gated-fixture and ledger procedure. Never replace a theorem with tests. Keep canonical declarations serialized until profiling shows a reason to change proof grouping. Put reusable lemmas with their pure modules.

## Work order

### Natural dependency pathways (three spines)

Across the 250 pinned BRCs, dependencies grow along **three natural spines** so each end-to-end BRC cleanly unlocks the next layer without rework:

1. **Spine A — Key Derivation, Crypto Primitives & Identity/Auth (Complete):**
   [BRC-42](brc-reviews/0042.md) (BKDS, done) -> [BRC-43](brc-reviews/0043.md) (security levels & invoices, done) -> [BRC-44](brc-reviews/0044.md) (reserved namespaces, done) -> [BRC-3](brc-reviews/0003.md) (signatures, done) & [BRC-2](brc-reviews/0002.md) (encryption/HMAC, done) -> [BRC-77](brc-reviews/0077.md) (signed messages, done) & [BRC-78](brc-reviews/0078.md) (encrypted messages, done) -> [BRC-52](brc-reviews/0052.md) (identity certificates, done) -> [BRC-103](brc-reviews/0103.md) (mutual auth & cert exchange, done) -> [BRC-104](brc-reviews/0104.md) (HTTP transport, done).
2. **Spine B — Transactions, Script, Merkle Proofs, BEEF & SPV:**
   [BRC-12](brc-reviews/0012.md) (raw transactions & 44-byte frame, done) *(with sibling base leaves [BRC-14](brc-reviews/0014.md) Script, BRC-30 EF, [BRC-36](brc-reviews/0036.md) Outpoints)* -> [BRC-74](brc-reviews/0074.md) (BUMP, done) -> [BRC-62](brc-reviews/0062.md) (BEEF, done) -> [BRC-95](brc-reviews/0095.md) (Atomic BEEF, done) -> [BRC-96](brc-reviews/0096.md) (BEEF V2 & agreed-parent SPV, done) -> [BRC-67](brc-reviews/0067.md) (SPV, done).
3. **Spine C — Convergence (Payments, Baskets, Permissions, Unified Wallet & Ecosystem):**
   [BRC-29](brc-reviews/0029.md) (authenticated P2PKH payments, done — where Spine A `42/43/44` meets Spine B `12/74/62/95/96/67`) + [BRC-46](brc-reviews/0046.md) (output baskets, done) + [BRC-116](brc-reviews/0116.md) / [BRC-73](brc-reviews/0073.md) (permissions, PACT & grouped manifests, done — wired live in `bendbsv-wallet` `5530a31` alongside BRC-103/104) -> [BRC-100](brc-reviews/0100.md) (unified wallet interface, done), unlocking [BRC-48](brc-reviews/0048.md) (Pay to PushDrop), [BRC-105](brc-reviews/0105.md) (HTTP monetization), overlays (`BRC-22`/`24`), message relays (`BRC-33`), and token standards.

Complete lower roots on Spine A or Spine B before tackling Spine C convergence specs so downstream harnesses compose already-verified primitives.

| Order | Owner | Finish line |
|---|---|---|
| Active | Direct BRC-N assignment | [Implement BRC-N end-to-end](../AGENTS.md#implement-brc-n-end-to-end), following [BRC-42](brc-reviews/0042.md), [BRC-43](brc-reviews/0043.md), [BRC-44](brc-reviews/0044.md), [BRC-3](brc-reviews/0003.md), [BRC-2](brc-reviews/0002.md), [BRC-77](brc-reviews/0077.md), [BRC-78](brc-reviews/0078.md), [BRC-52](brc-reviews/0052.md), [BRC-103](brc-reviews/0103.md), [BRC-104](brc-reviews/0104.md), [BRC-12](brc-reviews/0012.md), [BRC-74](brc-reviews/0074.md), [BRC-62](brc-reviews/0062.md), [BRC-95](brc-reviews/0095.md), [BRC-67](brc-reviews/0067.md), [BRC-29](brc-reviews/0029.md), [BRC-46](brc-reviews/0046.md), [BRC-116](brc-reviews/0116.md) / [BRC-73](brc-reviews/0073.md), and [BRC-100](brc-reviews/0100.md). Next ecosystem unlocks: `BRC-105` (HTTP monetization), `BRC-22`/`BRC-24` (overlays), `BRC-33` (PeerServ). |
| Completed | `bsv-av1e.67` | [BRC-96 end-to-end](brc-reviews/0096.md) on BendBSV (`bsv-av1e.67`, `SpvPackage.verify_beef_spv_with_known` / `verify_atomic_spv_with_known` + `OP_SPV_KNOWN = 77` agreed-parent SPV with `FullSpv` vs `KnownAssumedSpv` trust tiers, 14 quantified `bsv_brc96_*` laws + 5 mutations, CLI + C + JS + unmodified `bendbsv-wallet` `5530a31`, `bash conformance/brc96/replay.sh`). |
| Completed | `bsv-av1e.66` | [BRC-100 end-to-end](brc-reviews/0100.md) on BendBSV (`bsv-av1e.66`, `OP_BRC69_LINKAGE = 76` BRC-69/72/94/97 provers & verifiers + 28-method Bend-gated Wallet Wire transceiver `wallet.brc100Wire` + normative `InternalizeOutput` protocol fix + full 28-method `bendbsv-wallet` runtime & extension wiring, `bash conformance/brc100/replay.sh`). |
| Completed | `bsv-av1e.65` | [BRC-116 / BRC-73 end-to-end](brc-reviews/0116.md) on BendBSV `8b73585` (`bsv-av1e.65`, `OP_BRC116 = 75`, `permissions116.bend`, 64-bit UNIX epoch renewal + PACT/peer-grouped/grouped routing + `metanet`/`babbage` manifest parser & security scan, C + JS + unmodified wallet `afea188`, `bash conformance/brc116/replay.sh`). |
| Completed | `bsv-av1e.64` | [BRC-46 end-to-end](brc-reviews/0046.md) on BendBSV `fb5098c` (`bsv-av1e.64`, `DraftOutputSpec` binding + reserved-prefix `internalizeAction` gate, fresh consumer build, C + JS + unmodified wallet `afea188`, `bash conformance/brc46/replay.sh`). |
| Completed | `bsv-av1e.63` | [BRC-104 end-to-end](brc-reviews/0104.md) on BendBSV `727cafc` (`bsv-av1e.63`, OP 74 `OP_BRC104` + `AST1` stateful codec, C + JS + offline HTTP/1.1 loopback server/client, `bash conformance/brc104/replay.sh`). |
| Completed | `bsv-av1e.62` | [BRC-103 end-to-end](brc-reviews/0103.md) on BendBSV `69cd9ee` (`bsv-av1e.62`, OP 73 `OP_BRC103` + `AST1` stateful codec, C + JS + unmodified wallet `afea188`, `bash conformance/brc103/replay.sh`). |
| Completed | `bsv-av1e.61` | [BRC-52 end-to-end](brc-reviews/0052.md) on BendBSV `b21215f` (`bsv-av1e.61`, build `5979b35`, CLI + C/JS parity + unmodified wallet `afea188`, `bash conformance/brc52/replay.sh`). |
| Completed | `bsv-av1e.60` | [BRC-78 end-to-end](brc-reviews/0078.md) on BendBSV `f353aff` (`bsv-av1e.60`, build `5979b35`, CLI + C + JS + unmodified wallet `afea188`, `bash conformance/brc78/replay.sh`). |
| Completed | `bsv-av1e.59` | [BRC-77 end-to-end](brc-reviews/0077.md) on BendBSV `8dc308c` (`bsv-av1e.59`, build `5979b35`, CLI + C + JS + unmodified wallet `afea188`, `bash conformance/brc77/replay.sh`). |
| Completed | `bsv-av1e.58` | [BRC-2 end-to-end](brc-reviews/0002.md) on BendBSV `5979b35` (`bsv-av1e.58`, OP 72 `OP_BRC2`, fresh consumer build, unmodified wallet `afea188`, `bash conformance/brc2/replay.sh`). |
| Completed | `bsv-av1e.57` | [BRC-3 end-to-end](brc-reviews/0003.md) on BendBSV `c1a99f9` (`bsv-av1e.57`, OP 71 `OP_BRC3`, fresh consumer build, unmodified wallet `afea188`, `bash conformance/brc3/replay.sh`). |
| Completed | `bsv-av1e.56` | [BRC-29 end-to-end](brc-reviews/0029.md) on BendBSV (`bsv-av1e.56`, fresh consumer build, unmodified wallet `afea188`, `bash conformance/brc29/replay.sh`). |
| Completed | `bsv-av1e.55` | [BRC-67 end-to-end](brc-reviews/0067.md) on BendBSV `2aee692` (build `53693e0`) and sibling `afea188` (`bash conformance/brc67/replay.sh`). |
| Completed | `bsv-av1e.54` | [BRC-95 end-to-end](brc-reviews/0095.md) on BendBSV `69a0a20` (build `53693e0`) and sibling `afea188` (`bash conformance/brc95/replay.sh`). |
| Completed | `bsv-av1e.53` | [BRC-62 end-to-end](brc-reviews/0062.md) on BendBSV `7b983fc` (build `53693e0`) and sibling `afea188` (`bash conformance/brc62/replay.sh`). |
| Completed | `bsv-av1e.52` | [BRC-74 end-to-end](brc-reviews/0074.md) on BendBSV `53693e0` (build `53693e0`, OP 70) and sibling `afea188` (`bash conformance/brc74/replay.sh`). |
| Completed | `bsv-av1e.51` | [BRC-12 end-to-end](brc-reviews/0012.md) on BendBSV `5fa3602` (build `6635875`) and sibling `afea188` (`bash conformance/brc12/replay.sh`). |
| Completed | `bsv-av1e.50` | [BRC-44 end-to-end](brc-reviews/0044.md) on BendBSV `9b08b50` (build `6635875`) and sibling `afea188` (`bash conformance/brc44/replay.sh`). |
| Completed | `bsv-av1e.49` | [BRC-43 end-to-end](brc-reviews/0043.md) on BendBSV `6635875` and sibling `afea188` (`bash conformance/brc43/replay.sh`). |
| Completed | `bsv-av1e.45` | [Installed offline acceptance](#installed-wallet) on sibling `afea188` with pinned `@bendbsv/core` `a41975f` (no patch loader; replay `npm run test:installed` in `bendbsv-wallet`). |
| Deferred | `bsv-av1e.46` | Codec proof feasibility pilot ([EMBER-SWEEP-20.md](brc-reviews/EMBER-SWEEP-20.md)); deferred by owner decision on 23 December 2026. |
| Deferred | `bsv-j64p.265` | Remaining BRC-116/181/213/214 follow-ups; deferred on 23 December 2026 to be absorbed by individual BRC end-to-end assignments. |

When a ticket meets its original criteria, close it with evidence. Keep later deployment obligations separate. For example, bsv-av1e.35 covers the BRC-29 validator and shared recovery exports. A wallet installation has a different acceptance test.

### Proof adequacy

Start from the pinned clause or explicitly named local ABI rule. Use the production function and state the domain independently of successful decoding. Prove value roundtrip for representable inputs and byte roundtrip for every accepted complete canonical frame. Cursor reads must preserve arbitrary suffixes. For noncanonical formats specify normalization. U32 alone does not enforce a u16 bound. Keep v2 signatures and use established checked word and cursor lemmas.

In a disposable archive, change one rule at a time. Record the intended property, a distinguishing witness, and which proof group or fixture detects it. Require the unmodified baseline to pass and the mutant to type-check. Count an unrelated failure, timeout or missing tool as inconclusive. A surviving non-equivalent mutant identifies a missing constraint. A fixture-only rejection is executable evidence. Passing a mutation campaign does not prove completeness.

### Installed wallet

With owner authorization, review the staged runtime diff, install a freshly pinned package, and replay receive, duplicate, restart, reorg and spend from a clean sibling checkout without patches. Keep field testing separate. Before profiling, set latency, throughput and RSS budgets for the intended wallet workload. Measure cold C startup, warm session and ESM p50/p95, failures, RSS and address reservation separately. Measure compilation independently. Require a real browser smoke test before claiming support. If a profile misses its budget, withhold that deployment claim and investigate the measured bottleneck.

### Tooling maintenance

The coordinator owns the WSL launch path, replay discipline and evidence checks. Use the existing agent_job.sh doctor and job commands. The next maintenance change should give one cross-shell entry point for a targeted run with explicit input paths, fresh ignored output, exit and marker checks, and no tracked writes. Test it with a clean archive, a stale artifact and a false success marker. Keep independent gate stages intact when extracting shared runner logic. Do not rewrite the full gate as a side project.

For every assignment follow [AGENTS.md](../AGENTS.md). Run Bend in WSL with the pinned tools, one heavy job at a time under the default resource guards and 600s job fence. Check changed modules, proof prefixes, fixtures, controls, ledger and affected evidence. Only the maintainer runs the full gate and kernel verdict. Record the tested source separately from the evidence commit.

## Evidence hygiene from now on

- Version the oracle, inputs, test IDs, negative controls, one command and a compact receipt. Keep raw iterations, build products and logs in a fresh ignored directory. A replay must accept explicit paths or build from a clean checkout without yesterday's scratch tree. Preserve failed counterexamples as minimal fixtures. Prior reports remain historical evidence. Remove old logs only after mapping references and reproducing replacements.
- Derive expected cases before execution. Fail strict runs for missing, stale, duplicate, orphaned, filtered or mismatched results. Store per-surface outcomes, original requirement IDs, pin, manifest and input hashes. An unavailable surface is a gap. Separate missing evidence from failure. Do not calculate project conformance from issue closures.
- The current capability binding check passes. It verifies references. The [formalization inventory](brc-formalization/README.md) began at 9354719 and contains dated reassessments. Validation checks references and selected bindings. Unreviewed rows retain their historical evidence tier. The separate legacy law-evidence snapshot contains 2,827 entries and the old generator has obsolete backend and kernel tables. Its classification diagnostics are tooling debt. Do not overwrite the ledger to suppress them. Repair the tables or retire that report through a reviewed migration, then refresh changed requirement rows using actual replay evidence.
- Use implementation agents for narrowly specified encoders, test cases and independent callers. Reserve human or independent review for clause interpretation, theorem adequacy, trust boundaries and authorization decisions. Self-audit must repair achievable omissions. A separate reviewer must challenge the expected result before closing a high-impact claim.


## Archived material

Git revision `14b84db` retains the original prompts through Sweep 19, preliminary spot checks and superseded run logs. For example, use `git show 14b84db:planning/brc-reviews/EMBER-SWEEP-9.md`. The [formalization generator](brc-formalization/README.md) reproduces the merged views locally from the individual reviews.
