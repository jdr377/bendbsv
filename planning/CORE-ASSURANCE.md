# BendBSV core assurance plan

This is the active work order under [AGENTS.md](../AGENTS.md). Beads records live status.

**Direct assignment.** When the owner asks to implement BRC-N end-to-end, [start with that document](../AGENTS.md#implement-brc-n-end-to-end). The assignment authorizes work on its requirements and necessary dependencies. The queue below governs selection of unassigned work. A named BRC does not release unrelated holds, authorize live operations or start a sweep.

[BRC-42](brc-reviews/0042.md), [BRC-43](brc-reviews/0043.md), [BRC-44](brc-reviews/0044.md), [BRC-3](brc-reviews/0003.md), [BRC-2](brc-reviews/0002.md), [BRC-77](brc-reviews/0077.md), [BRC-78](brc-reviews/0078.md), [BRC-52](brc-reviews/0052.md), [BRC-103](brc-reviews/0103.md), [BRC-104](brc-reviews/0104.md), [BRC-12](brc-reviews/0012.md), [BRC-74](brc-reviews/0074.md), [BRC-62](brc-reviews/0062.md), [BRC-95](brc-reviews/0095.md), [BRC-96](brc-reviews/0096.md), [BRC-67](brc-reviews/0067.md), [BRC-29](brc-reviews/0029.md), [BRC-46](brc-reviews/0046.md), [BRC-116](brc-reviews/0116.md) / [BRC-73](brc-reviews/0073.md), and [BRC-100](brc-reviews/0100.md) demonstrate this approach. Bilateral derivation (BRC-42), protocol identity/permissions/invoices (BRC-43, `bsv-av1e.49`), admin/payment namespace restrictions (BRC-44, `bsv-av1e.50`), digital signatures + OP 71 consumer ABI (BRC-3, `bsv-av1e.57`), data encryption/decryption/HMAC + OP 72 consumer ABI (BRC-2, `bsv-av1e.58`), portable signed messages across Bend/CLI/C/JS/wallet (BRC-77, `bsv-av1e.59`), portable encrypted messages across Bend/CLI/C/JS/wallet (BRC-78, `bsv-av1e.60`), identity certificates & selective disclosure lifecycle across Bend/CLI/C/JS/wallet (BRC-52, `bsv-av1e.61`), peer-to-peer mutual auth & certificate exchange + OP 73 `AST1` stateful consumer ABI (BRC-103, `bsv-av1e.62`), HTTP transport for BRC-103 mutual auth + OP 74 consumer ABI + offline HTTP/1.1 loopback server/client (BRC-104, `bsv-av1e.63`), raw transaction + 44-byte v1 framing (BRC-12, `bsv-av1e.51`), BUMP binary/JSON/validation/merge/trim + OP 70 consumer ABI (BRC-74, `bsv-av1e.52`), BEEF V1 wire/graph/SPV/merge/source-output verification (BRC-62, `bsv-av1e.53`), Atomic BEEF header/closure/SPV/decode/encode verification (BRC-95, `bsv-av1e.54`), BEEF V2 txid-only & agreed-parent SPV + OP 77 consumer ABI (BRC-96, `bsv-av1e.67`), SPV receipt/payment verification (BRC-67, `bsv-av1e.55`), authenticated P2PKH payments + BRC-197 fixed-child gate + PeerPay/base64 byte codecs (BRC-29, `bsv-av1e.56`), output baskets + `DraftOutputSpec` binding + reserved-prefix `internalizeAction` gate (BRC-46, `bsv-av1e.64`), wallet permissions, PACT counterparty trust, 64-bit UNIX epoch renewal, cumulative DSAP caps & BRC-73 manifest routing + OP 75 consumer ABI (BRC-116 / BRC-73, `bsv-av1e.65`), and the 28-method Unified Wallet Interface & Wallet Wire ABI + normative `InternalizeOutput` protocol fix (BRC-100, `bsv-av1e.66`) passed quantified proof checks, mutation controls, and independent executable checks across Bend, CLI, C, JS and unmodified `bendbsv-wallet`. Independent review, universal curve proofs and deployment qualification remain separate. Sweep 20 (`bsv-av1e.46`) and the legacy cross-BRC authorization sweep (`bsv-j64p.265`) are deferred by owner decision on 23 December 2026 so active work stays focused on one BRC end-to-end at a time.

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

### Natural dependency pathways (fundamentals-ordered spines)

Across the 250 pinned BRCs (231 active normative specs, 16 `opinions/`, 3 withdrawn `BRC-20`/`92`/`156`), implementation order follows the **empirical normative dependency graph** from zero-dependency primitives upward so every end-to-end BRC unlocks the next layer without rework.

**End-to-end bar:** A BRC is marked complete only when its deterministic rules are implemented and proved/tested in pure Bend, exported across C and JS, exercised by mutation controls, and — for every wallet-applicable standard — wired live and tested in `bendbsv-wallet` (never standalone C/JS scripts alone).

#### Layer 0 — Completed Core Foundation (Spines A, B, C — 21 BRCs done E2E)

1. **Spine A — Key Derivation, Crypto Primitives & Identity/Auth (Complete, 10 BRCs):**
   [BRC-42](brc-reviews/0042.md) (BKDS) -> [BRC-43](brc-reviews/0043.md) (security levels & invoices) -> [BRC-44](brc-reviews/0044.md) (reserved namespaces) -> [BRC-3](brc-reviews/0003.md) (signatures) & [BRC-2](brc-reviews/0002.md) (encryption/HMAC) -> [BRC-77](brc-reviews/0077.md) (signed messages) & [BRC-78](brc-reviews/0078.md) (encrypted messages) -> [BRC-52](brc-reviews/0052.md) (identity certificates) -> [BRC-103](brc-reviews/0103.md) (mutual auth & cert exchange) -> [BRC-104](brc-reviews/0104.md) (HTTP transport).
2. **Spine B — Raw Transactions, Merkle Proofs, BEEF & SPV (Complete, 6 BRCs):**
   [BRC-12](brc-reviews/0012.md) (raw transactions & 44-byte frame) -> [BRC-74](brc-reviews/0074.md) (BUMP) -> [BRC-62](brc-reviews/0062.md) (BEEF V1) -> [BRC-95](brc-reviews/0095.md) (Atomic BEEF) -> [BRC-96](brc-reviews/0096.md) (BEEF V2 & agreed-parent SPV) -> [BRC-67](brc-reviews/0067.md) (SPV).
3. **Spine C — Core Wallet Convergence (Complete, 5 BRCs):**
   [BRC-29](brc-reviews/0029.md) (authenticated P2PKH payments) + [BRC-46](brc-reviews/0046.md) (output baskets) + [BRC-116](brc-reviews/0116.md) / [BRC-73](brc-reviews/0073.md) (permissions, PACT & grouped manifests) -> [BRC-100](brc-reviews/0100.md) (28-method unified wallet interface).

*Layer 0 open residuals tracked honestly (do not bury):*
- ~~`BRC-0100-R029`~~ — **resolved in `bsv-79e9.1` (`ce77811` / wallet `7d6e51a`)** via `Interface100.exec_reveal_counterparty_key_linkage_privileged` + `OP 76` + live `bendbsv-wallet` Call 9 with BRC-69 `R003` pre-authorization warning (preserving BRC-44 fail-closed refusal on the unprivileged default engine).
- ~~Stale `bendbsv-wallet` `@bendbsv/core` pin (`3b40466`)~~ — **refreshed in `bendbsv-wallet` `7d6e51a`** to `ce77811` (includes `OP 77` BRC-96 + `OP 76` sub-ops `0..10` BRC-69/72; 23/23 `npm run test:installed` suites passing).
- `native-c` desktop wallet daemon parity remains tracked separately from JS `bendbsv-wallet`.

#### Layer 1 — Fundamental Primitives & Wallet Sovereignty (zero or near-zero unmet dependencies)

4. **Spine D (`bsv-0ola`) — Script, Outpoints, Extended Formats & Script Templates (unlocks Overlays & Tokens):**
   - *Script codecs & assembly:* [BRC-14](brc-reviews/0014.md) (binary/hex/ASM/SASM — closes SASM `VIOL`) & `BRC-106` (ASM format) -> `BRC-15` (Script assembly).
   - *Standard locking templates:* [BRC-16](brc-reviews/0016.md) (P2PKH) & `BRC-18` / `BRC-19` (`OP_FALSE OP_RETURN` / `OP_TRUE OP_RETURN`) -> **`BRC-48`** (Pay to PushDrop — 14 normative dependents, 0 unmet deps; unlocks overlays, handles, and on-chain permission tokens) *(sibling templates: `BRC-17` R-Puzzle, `BRC-21` `OP_PUSH_TX`, `BRC-47` Bare Multisig)*.
   - *Outpoints & transaction extensions:* [BRC-36](brc-reviews/0036.md) (Outpoint format — 11 dependents, C/JS done, needs wallet wiring) -> `BRC-37` (Basket & custom-instructions extension, 9 dependents); `BRC-30` (Extended Format EF — 8 dependents, 0 unmet deps); `BRC-45` (UTXOs as Bitcoin Tokens — 8 dependents); `BRC-158` / `BRC-233` (Outpoint BEEF / Subject BEEF — direct Spine B extensions).
5. **Spine E (`bsv-79e9`) — Key Linkage Proofs, Backup/Recovery & Portable Wallet State (Complete — extends Spine A, 13 normative BRCs + informative BRC-93):**
   - *Key linkage revelation (Complete):* [BRC-69](brc-reviews/0069.md) (**done**, `bsv-79e9.1`) -> [BRC-72](brc-reviews/0072.md) (**done**, `bsv-79e9.2`) -> [BRC-94](brc-reviews/0094.md) (**done**, `bsv-79e9.3`) -> [BRC-97](brc-reviews/0097.md) (**done**, `bsv-79e9.4`) *(informative [BRC-93](brc-reviews/0093.md) audited)*.
   - *Master key backup & recovery (Complete):* [BRC-32](brc-reviews/0032.md) (**done**, `bsv-79e9.5`) -> [BRC-75](brc-reviews/0075.md) (**done**, `bsv-79e9.6`) -> [BRC-140](brc-reviews/0140.md) (**done**, `bsv-79e9.7`) -> [BRC-157](brc-reviews/0157.md) (**done**, `bsv-79e9.8`) -> [BRC-154](brc-reviews/0154.md) (**done**, `bsv-79e9.9`).
   - *Portable wallet data & sync (Complete):* [BRC-38](brc-reviews/0038.md) (**done**, `bsv-79e9.10`) -> [BRC-39](brc-reviews/0039.md) (**done**, `bsv-79e9.11` — closed all 3 `VIOL`s) -> [BRC-40](brc-reviews/0040.md) (**done**, `bsv-79e9.12`) -> [BRC-76](brc-reviews/0076.md) (**done**, `bsv-79e9.13` — exploratory local-profile GASP).

#### Layer 2 — Wallet Extensibility, Substrates & Network Services (unlocks Ecosystem)

6. **Spine F (`bsv-6q7p`) — Modular Permissions, Wallet Lifecycle, Substrates & Agent Policy (extends Spine C):**
   - *Modular permission schemes (highest leverage — 0 unmet deps, mostly coded already):* [BRC-98](brc-reviews/0098.md) (`P` Protocols — 14 dependents) & [BRC-99](brc-reviews/0099.md) (`P` Baskets — 18 dependents) -> `BRC-123` (basket scheme registry); [BRC-65](brc-reviews/0065.md) (action labels — closes `VIOL`) -> [BRC-111](brc-reviews/0111.md) (`P` Labels — 13 dependents).
   - *Core wallet lifecycle & hygiene:* [BRC-53](brc-reviews/0053.md) (certificate creation/revelation — 11 dependents), `BRC-66` (basket removal/cert deletion), [BRC-112](brc-reviews/0112.md) (balance baskets), [BRC-114](brc-reviews/0114.md) (time labels), [BRC-153](brc-reviews/0153.md) (action ref labels), [BRC-155](brc-reviews/0155.md) (pull-based receive discovery), [BRC-164](brc-reviews/0164.md) (output identity tags), `BRC-177` (`noSend` expiry), `BRC-205` / `BRC-212` (version strings & feature flags), `BRC-219` (prompt liveness), `BRC-221` (deterministic coin selection — closes `VIOL`).
   - *Wallet-to-app substrates:* `BRC-56` (abstract messaging layer — 10 dependents, closes `VIOL`) -> `BRC-5` (HTTP, 0 unmet deps), `BRC-6` (XDM), `BRC-7` (Window) -> `BRC-185` (substrate discovery & encrypted mobile).
   - *Agent & vault extensions:* `BRC-179` (capability manifest), `BRC-181` (autonomous-agent spend policy — closes `VIOL`), `BRC-204` (agent allowances), `BRC-208` / `BRC-249` (vault sub-accounts), `BRC-206` / `BRC-229` (Rabin & EC point-mul BRC-98 modules).
7. **Spine G (`bsv-u0gz`) — Monetized HTTP, Peer Messaging, Trust Anchors & Identity Discovery (extends Spines A, B, C):**
   - *HTTP monetization:* **`BRC-105`** (HTTP Service Monetization — 20 dependents; composes `103 + 104 + 29 + 96 §5.3 + 100`) -> `BRC-118` (multipart BRC-105) & `BRC-120` / `BRC-121` / `BRC-166` (x402 / Simple 402 / P2PKH 402).
   - *Trust anchors & peer relay:* **`BRC-68`** (domain trust anchors — 12 dependents, 0 unmet deps); **`BRC-33`** (PeerServ Message Relay — 21 dependents) -> `BRC-34` (PHIP) & `BRC-231` (binary relay).
   - *Handles & personal trust (converges with Spine D `48` & Spine H `24`):* `BRC-169` (Universal Handle Addressing — 19 dependents) -> `BRC-189` (identity/discovery/personal trust), `BRC-202` / `BRC-203` (DIDs / VC interop), `BRC-232` (mailbox delivery).

#### Layer 3 — Distributed Overlays & Token Lineages

8. **Spine H (`bsv-ze32`) — Overlay Networks (builds on Spine B `62/95/96/67`, Spine D `36/48`, Spine G `105`):**
   - *Core sync & lookup:* **`BRC-22`** (Overlay Data Sync — 30 dependents) <-> **`BRC-24`** (Overlay Lookup Services — 33 dependents) -> `BRC-87` (Topic/Lookup naming — 18 dependents) -> `BRC-64` (overlay tx history).
   - *Discovery & federation:* `BRC-101` (SHIP/SLAP advertisements — 9 dependents, 0 unmet deps) -> `BRC-88` (overlay sync architecture — 13 dependents) -> `BRC-23` (CHIP), `BRC-25` (CLAP), `BRC-26` (UHRP) -> `BRC-180` / `BRC-183` / `BRC-199`.
   - *Private, incremental & paid overlays:* `BRC-81`, `BRC-136` (BASM), `BRC-192` -> `BRC-193` -> `BRC-194` -> `BRC-195` -> `BRC-196`.
9. **Spine I (`bsv-ljc8`) — Token Standards & Asset Exchange (builds on Spine D `14/36/37/45/48`, Spine F `98/99/111/123`, Spine H `22/24`):**
   - *1Sat Ordinals / BSV-21:* `BRC-159` + `BRC-160` -> `BRC-147` -> `BRC-150` -> `BRC-165` -> `BRC-161` -> `BRC-163` -> `BRC-176` -> `BRC-217` / `BRC-370`.
   - *1Color:* `BRC-162` -> `BRC-207` (1Color Wallet Module — 17 dependents) -> `BRC-209` -> `BRC-175`.
   - *Bitcoin Native Tokens (BNT) & Issuer-Permissioned Tokens (IPT):* `BRC-214` -> `BRC-251` -> `BRC-252` / `BRC-255` -> `BRC-253` -> `BRC-254`.
   - *Overlay, identity-linked & covenant tokens:* `BRC-79`, `BRC-107` / `BRC-108` / `BRC-115`, `BRC-174`, `BRC-197`, `BRC-226`.

#### Separated Non-Spine Tracks (outside core protocol ordering)

- **Multicast / Network-Layer Broadcast (18 BRCs):** `BRC-82`, [BRC-119](brc-reviews/0119.md) (STUMP), `BRC-124`, `BRC-126`..`135`, `BRC-139`, `BRC-142`..`144`, `BRC-148`..`149`. Orthogonal miner/IPv6 relay framing.
- **Legacy / Superseded / Interop-Only (18 BRCs):** `BRC-1` / `4` (superseded by BRC-100), `BRC-8` / [9](brc-reviews/0009.md) / [10](brc-reviews/0010.md) / [11](brc-reviews/0011.md) / [58](brc-reviews/0058.md) / `61` / [71](brc-reviews/0071.md) (superseded by Spine B), `BRC-13` (TXO), `BRC-27` / `41` / `54` / `55` (superseded by BRC-29/105), `BRC-28` / `70` / `235` (Paymail interop), `BRC-31` (Authrite — superseded by BRC-103/104).
- **Application-Layer, State-Machine & Specialty P2P Leaves:** 16 `apps/` specs, 3 `state-machines/` specs, and specialty P2P/media specs (`BRC-141`, `BRC-225`, `BRC-256`, `BRC-369`, etc.) — implement on demand once Spines D–I supply their primitives.
- **Informative Opinions & Withdrawn (19 BRCs):** 16 `opinions/` specs + 3 withdrawn (`BRC-20`, `BRC-92`, `BRC-156`) — no implementation required beyond checking any embedded deterministic clauses.

Complete Layer 1 roots (Spines D & E) and zero-dependency Layer 2 roots (Spine F `98/99/111`, Spine G `105/68/33`) before tackling Layer 3 overlays (Spine H) and token lineages (Spine I) so every higher-layer harness composes already-verified primitives.

| Order | Owner | Finish line |
|---|---|---|
| Active | Direct BRC-N assignment | [Implement BRC-N end-to-end](../AGENTS.md#implement-brc-n-end-to-end), following Layer 0 Spines A–C (21 BRCs) + completed Spine E (`bsv-79e9`, 13 normative BRCs + informative `BRC-93` = **34 normative BRCs + informative `BRC-93` total done E2E**). Recommended next unlocks in strict dependency order: Spine D (`bsv-0ola`) `[BRC-14 -> BRC-106/15 -> BRC-16/18/19 -> BRC-48 -> BRC-36/37 -> BRC-30]`, Spine F (`bsv-6q7p`) `[BRC-98 -> BRC-99 -> BRC-65/111 -> BRC-53/66]`, Spine G (`bsv-u0gz`) `[BRC-105 -> BRC-68 -> BRC-33]`, then Spine H (`bsv-ze32`) `[BRC-22 <-> BRC-24]`. |
| Completed | `bsv-79e9.13` | [BRC-76 end-to-end](brc-reviews/0076.md) (`graph_sync.bend` `gasp_derive_knowledge`/`gasp_next_step`/`inv_inputs_bound`, `library.bend` `brc76_*`, `OP_GASP76 = 80`, 7 `bsv_brc76_*` laws + 3 Bend mutations `BRC76_PROOFS_OK`, C99 `7` cases + JS `15` cases incl. `MinedBump` & `AtomicAncestry` PoW SPV + Bend-bypass control + exploratory local-profile `gasp_brc76.mjs` in `bendbsv-wallet` `BRC40_76_WALLET_OK`, `bash conformance/brc76/replay.sh`). |
| Completed | `bsv-79e9.12` | [BRC-40 end-to-end](brc-reviews/0040.md) (`outpoint_metadata.bend` Gregorian calendar timestamps, `library.bend` `brc40_*`, `OP_WALLET_DATA = 79` sub-ops `7..9`, 7 `bsv_brc40_*` laws + 3 Bend mutations `BRC40_PROOFS_OK`, C99 `8` cases + JS `14` cases + Bend-bypass control + live producer/consumer `sync_brc40.mjs` in `bendbsv-wallet` `BRC40_76_WALLET_OK`, `bash conformance/brc40/replay.sh`). |
| Completed | `bsv-79e9.11` | [BRC-39 end-to-end](brc-reviews/0039.md) (closed all 3 `VIOL`s `R005`/`R006`/`R018`: pure-Bend `seal_envelope`/`seal_brc38_document`/`open_brc38_document`, `library.bend` `brc39_*`, `OP_WALLET_DATA = 79` sub-ops `4..6`, 7 `bsv_brc39_*` laws + 3 Bend mutations `BRC39_PROOFS_OK`, C99 `6` cases + JS/GCM oracle `30` cases reproducing §14.1 Vector 1 exact 987B SHA-256 & opening §14.2 Wallet Toolbox 2.14.4 file + Bend-bypass control + live `bendbsv-wallet` Argon2id/NFC `BRC38_39_WALLET_OK`, `bash conformance/brc39/replay.sh`). |
| Completed | `bsv-79e9.10` | [BRC-38 end-to-end](brc-reviews/0038.md) (fixed Gregorian calendar timestamps & 2 multi-user isolation bugs in `brc38_document.bend` `br38_select_owned.loop:2896` & `br38_install.loop:3044`, `library.bend` `brc38_*`, `OP_WALLET_DATA = 79` sub-ops `0..3`, 7 `bsv_brc38_*` laws + 3 Bend mutations `BRC38_PROOFS_OK`, C99 `4` cases + JS/JCS oracle `19` cases + Bend-bypass control + live `bendbsv-wallet` `BRC38_39_WALLET_OK`, `bash conformance/brc38/replay.sh`). |
| Completed | `bsv-79e9.9` | [BRC-154 end-to-end](brc-reviews/0154.md) (`vaults.bend` `brc154_*` pure decisions, `library.bend` exports, `OP_VAULT154 = 78`, 8 `bsv_brc154_*` laws + 3 Bend mutations `BRC154_PROOFS_OK`, C99 `13` cases + JS/oracle `24` cases + Bend-bypass control + live loopback HTTP client/server in `bendbsv-wallet` `BRC154_WALLET_OK`, `bash conformance/brc154/replay.sh`). |
| Completed | `bsv-79e9.8` | [BRC-157 end-to-end](brc-reviews/0157.md) (`library.bend` `brc157_*` exports, `OP_HD = 11` sub-ops `6, 9..11` registered in `capabilities.json`, 8 `bsv_brc157_*` laws + 3 Bend mutations `BRC157_PROOFS_OK`, C99 `10` cases + JS/oracle `6` cases incl. exact worked-example `m/0'/0'` root `27e442c8...670e55` & 2-of-3 share roundtrip + Bend-bypass control + live `bendbsv-wallet` `BRC32_75_140_157_WALLET_OK`, `bash conformance/brc157/replay.sh`). |
| Completed | `bsv-79e9.7` | [BRC-140 end-to-end](brc-reviews/0140.md) (`library.bend` `brc140_*` exports, `BRC-140` & `OP_HD = 11` sub-ops `7..8` registered in `capabilities.json`, 8 `bsv_brc140_*` laws + 3 Bend mutations `BRC140_PROOFS_OK`, C99 `12` cases + JS/BigInt-HMAC dealer oracle `9` cases incl. published `(3,5)` vector & all 10 subsets + Bend-bypass control + live `bendbsv-wallet` `BRC32_75_140_157_WALLET_OK`, `bash conformance/brc140/replay.sh`). |
| Completed | `bsv-79e9.6` | [BRC-75 end-to-end](brc-reviews/0075.md) on BendBSV `a79dea1` (7 `bsv_brc75_*` laws + 3 Bend mutations `BRC75_PROOFS_OK`, embedded 2048-word English wordlist SHA-256 `2f5eed53a4727b4b...`, C NFKD contract in `bendbsv.h`, C99 `8` cases + JS/oracle `5` cases + Bend-bypass control + live `bendbsv-wallet` `BRC32_75_140_157_WALLET_OK`, `bash conformance/brc75/replay.sh`). |
| Completed | `bsv-79e9.5` | [BRC-32 end-to-end](brc-reviews/0032.md) on BendBSV `a79dea1` (hardened `derivation_request` version & `< 2^31` bounds, 8 `bsv_brc32_*` laws + 3 Bend mutations `BRC32_PROOFS_OK`, C99 `9` cases + JS/BIP-32 oracle `7` cases + Bend-bypass control + live `bendbsv-wallet` `BRC32_75_140_157_WALLET_OK`, `bash conformance/brc32/replay.sh`). |
| Completed | `bsv-79e9.4` | [BRC-97 end-to-end](brc-reviews/0097.md) on BendBSV `de27486` (`interface100.bend` `proofType <= 255` fix, `OP 76` sub-ops `13..14`, 8 `bsv_brc97_*` laws + 3 Bend mutations `BRC97_PROOFS_OK`, C99 `11` cases + JS `11` cases + Bend-bypass control + live `bendbsv-wallet` `BRC94_97_WALLET_OK`, `bash conformance/brc97/replay.sh`). |
| Completed | `bsv-79e9.3` | [BRC-94 end-to-end](brc-reviews/0094.md) on BendBSV `de27486` (`library.bend` `brc94_schnorr_*`, `OP 76` sub-ops `11..12`, 9 `bsv_brc94_*` laws + 3 Bend mutations `BRC94_PROOFS_OK`, C99 `12` cases + JS/BigInt oracle `11` cases incl. Eq1-pass/Eq2-fail forgery + Bend-bypass control + live `bendbsv-wallet` `BRC94_97_WALLET_OK`, `bash conformance/brc94/replay.sh`). |
| Completed | `bsv-79e9.2` | [BRC-72 end-to-end](brc-reviews/0072.md) on BendBSV `ce77811` and `bendbsv-wallet` `7d6e51a` (pure BRC-72 counterparty/specific encrypt & decrypt without proof fields + `iso8601_utc_ok` + `verifier != anyone` guard + `OP 76` sub-ops `5..8`, 13 `bsv_brc72_*` laws + 3 Bend mutations, C99 `13` cases + JS/node:crypto byte-exact oracle `12` cases + Bend-bypass control + local/delegated wallet custody, `bash conformance/brc72/replay.sh`). |
| Completed | `bsv-79e9.1` | [BRC-69 end-to-end](brc-reviews/0069.md) on BendBSV `ce77811` and `bendbsv-wallet` `7d6e51a` (Method 1 root ECDH shared point, Method 2 specific offset, pair-wide BRC-2 key derivation from `S`, `Interface100.exec_reveal_counterparty_key_linkage_privileged` resolving `BRC-0100-R029`, `library.bend` exports, `OP 76` sub-ops `0..4, 9..10`, 8 `bsv_brc69_*` laws + 3 Bend mutations, C99 `14` cases + JS/oracle `12` cases + Bend-bypass control + live wallet `disclosureWarning`, `bash conformance/brc69/replay.sh`). |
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
