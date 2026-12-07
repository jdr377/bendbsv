# BRC Catalog Breadth Review (`bsv-plan-catalog-review`)

**Review date:** 2026-12-06  
**Tree audited:** `master` @ `0dd460a` (`bsv-plan-protocol-p2p-wire` closed)  
**Normative source of truth:** [`AGENTS.md`](../AGENTS.md) and pinned standards under [`ReferenceRepos/BRCs`](../ReferenceRepos/BRCs)  
**Catalog index:** [`planning/brc-coverage.json`](./brc-coverage.json)

> **Scope & truthfulness statement.** This review audits breadth coverage across all **250** pinned BRC markdown specifications in `ReferenceRepos/BRCs`. **No standard is claimed as "fully BRC-conformant" (`fully_conformant = 0`).** Every delivered standard covers a bounded, pure executable contract slice (types, wire codecs, validation rules, cryptographic/Merkle/SPV/Script checks where pure Layer 0–4 primitives apply). Network transport, durable storage, UI/prompts, wall clocks, entropy generation, live chain-tip selection, and external overlay/wallet runtime hosts remain explicit adapter duties per `AGENTS.md` §1.

---

## 1. Executive Summary & Verified Inventory

| Metric | Audited value | Evidence / Source |
|---|---:|---|
| Pinned numbered BRCs in `ReferenceRepos/BRCs` | **250** | Exact 1:1 match with `planning/brc-coverage.json` (0 missing, 0 extra) |
| Non-deferred (`planned`) BRCs | **231** | Assigned across **91** owner beads; **91/91 closed** in `bd` |
| Deferred BRCs (opinions / withdrawn / non-protocol) | **19** | 16 design opinions + 2 withdrawn (BRC-92, BRC-156) + 1 non-protocol (BRC-20); **0** false implementation claims |
| `bsv-plan-catalog-review` milestone dependencies | **111** | **111/111 closed** in `bd` (`plan_beads.py --check --check-live` passes) |
| Law corpus triage beads (`assess-*` + `apply-*`) | **30** | **30/30 closed** in `bd`; dispositions recorded in `planning/law-triage/` and `planning/LEGACY-LAW-SCOPE.md` |
| Pure Bend modules in `pkgs/` | **173** | `primitives` (15), `crypto` (18), `transactions` (17), `merkle` (11), `script` (17), `wallet` (10), `protocols` (84), `verification` (1) |
| Compiled protocol-evidence suites (`check_receipts_and_positions.mjs`) | **56 suites / 1,764 fixtures** | Plus retained native, ESM, and interpreter contract runners in `scripts/verify.ps1` |
| Requirement ledgers in `planning/requirements/*.md` | **83** | 73 catalog contract ledgers + 10 core/cross-cutting ledgers (superseding the "80" estimate in the 2026-11 bead brief) |
| Tabulated requirement-ledger clause dispositions | **2,499** | `IMPLEMENTED`: 1,507 · `ADAPTER`: 621 · `DEPENDENCY`: 168 · `GAP`: 151 · `AMBIGUITY`: 52 |
| False `fully_conformant` claims | **0** | Full BRC conformance remains explicitly unavailable for incomplete/host-dependent standards |

### Evidence Separation (`AGENTS.md` §6)

- **Contract:** Every non-deferred BRC has typed pure records, explicit error sum types (`Invalid`, `Unsupported`, `MissingDependency`, `UntrustedAnchor`, `ResourceLimit`), and documented adapter boundaries.
- **Vectors:** Real Layer 0–5 and protocol implementations are exercised by compiled ESM/native suites (1,764 fixtures in `conformance/check_receipts_and_positions.mjs` plus retained suites), each paired with negative/altered-expectation controls.
- **General proof:** Quantified (`for`) structural, codec, arithmetic, and untrusted byte-domain rejection theorems are checked across 135 dependency-grouped proof files (`LAWS.bend` / `PROOF.bend`).
- **Kernel:** Lean 4 (`--verdict`) qualification is verified for RIPEMD checkpoints and tracked in `bsv-plan-kernel-repair` (closed) and `bsv-plan-release-review`; no blanket kernel-verified claim is made at the BRC catalog level (`kernel_refs_at_brc_level = 0`).

---

## 2. Category-by-Category Coverage Matrix (All 250 Pinned BRCs)

| Category | Total BRCs | Planned | Deferred | Owner Beads (Closed / Total) | Primary Executable Surface | Key Remaining Adapter / Runtime Boundaries |
|---|---:|---:|---:|---:|---|---|
| `apps` | 16 | 16 | 0 | 9 / 9 | `pkgs/protocols/{app_provenance,app_compute,licensed_content,output_knowledge,timed_reveal,commands,onboarding,documents,media}.bend` | Key-release/entitlement hosts, chain extraction, command dispatch, wallet WIF/claim signing, media container I/O |
| `key-derivation` | 13 | 13 | 0 | 6 / 6 | `pkgs/crypto/{brc42_limb,brc43_contract,hd_keys,keylink}.bend`, `pkgs/protocols/{key_protocols,hd,recovery,linkage}.bend` | Entropy sources, hardware/custodial master-key storage, counterparty transport |
| `opinions` | 16 | 0 | 16 | 0 / 0 | None (deferred by design) | Non-executable design/operating guidance; retained as context only |
| `outpoints` | 5 | 5 | 0 | 2 / 2 | `pkgs/transactions/outpoint.bend`, `pkgs/protocols/{outpoint_metadata,baskets}.bend` | Live UTXO spendability and wallet basket persistence |
| `overlays` | 23 | 23 | 0 | 7 / 7 | `pkgs/protocols/{overlay_core,overlay_adverts,resolution,overlay_sync,overlay_transitions,private_overlays,overlay_sessions,live_services}.bend` | HTTP/GASP/SHIP/SLAP transport, storage/indexing, live eviction timers, operator admission policy |
| `payments` | 17 | 17 | 0 | 7 / 7 | `pkgs/protocols/{dpp,http_payments,http402,pay_identifiers,private_remittance,offline_swaps}.bend` | HTTP 402/DPP network exchange, paymail DNS/TLS resolution, broadcast & settlement |
| `peer-to-peer` | 27 | 27 | 0 | 8 / 8 | `pkgs/protocols/{legacy_auth,auth,certificates,certificates_real,relay,identity_discovery,messages,messages_real,airgap}.bend` | HTTP/WebSocket/WebRTPay sessions, PeerServ mailbox storage/delivery, QR camera/display I/O |
| `scripts` | 12 | 12 | 0 | 6 / 6 | `pkgs/script/{binary,interpreter,stack,templates,covenants,p2pkh}.bend`, `pkgs/protocols/{asm,basic}.bend` | Activation-height policy selection, chain retrieval/deployment for BASIC, external script storage |
| `state-machines` | 3 | 3 | 0 | 1 / 1 | `pkgs/protocols/state_machines.bend` | Live chain state indexing, operator execution loops |
| `tokens` | 29 | 26 | 3 | 10 / 10 | `pkgs/protocols/{ordinal_validate,inscriptions,bsv21,asset_permissions,onecolor,names,token_markets,native_assets,identity_tokens,proof_tokens}.bend` | Live chain lineage/proving-service queries, market matching/settlement, issuer revocation registries |
| `transactions` | 38 | 38 | 0 | 18 / 18 | `pkgs/transactions/{tx_bytes,ef_bytes,beef_wire,beef_validate,atomic_beef}.bend`, `pkgs/merkle/{bump_wire,bump_validate,stump_wire,tsc_wire,spv,spv_package}.bend`, `pkgs/protocols/{tx_envelopes,legacy_merkle,graph_sync,multicast_*,block_frames,subject_evidence}.bend` | Trusted header-chain anchor acquisition, accumulated-work selection, UDP multicast MLDv2/mBGP routing, NACK retry state, mAPI callbacks |
| `wallet` | 51 | 51 | 0 | 21 / 21 | `pkgs/wallet/{interface100,actions100,queries100,coin_canonical,coin_stream,...}.bend`, `pkgs/protocols/{actions,wallet_crypto,substrates,wallet_discovery,baskets,labels,permissions,modules,pcw,vaults,receive_discovery,spend_policy,features,prompt_errors,wallet_assets,wallet_math,identity_app}.bend` | HTTP/XDM/Window substrates, OS keychain/DB storage, interactive user permission prompts, live broadcast/reconciliation |
| **Total** | **250** | **231** | **19** | **91 / 91** | **173 Bend modules + `library.bend` + `cli/verify_core.bend`** | **All runtime/host boundaries remain explicit typed ports or documented adapters** |

---

## 3. Explicit Accounting of All 19 Deferred BRCs

None of the 19 deferred standards appears in `library.bend` or `planning/capability-evidence.json`. In `planning/capabilities.json`, all 19 carry `disposition: "deferred"`, `delivered_by: []`, `fully_conformant: false`, and every evidence flag `false`. No opinion, withdrawn proposal, or non-protocol document is presented as implemented.

### 3.1 Non-Protocol Standard (1)

| BRC | Category | Title | Exact Deferral Reason & Boundary |
|---|---|---|---|
| **BRC-0020** | `tokens` | There is no BRC-20 on Bitcoin SV | Explicitly denies a BRC-20 protocol; no executable wire format or semantics exist to implement. Boundary: permanently non-executable. |

### 3.2 Withdrawn Proposals (2)

| BRC | Category | Title | Exact Deferral Reason & Boundary |
|---|---|---|---|
| **BRC-0092** | `tokens` | Mandala Token Protocol (Withdrawn) | Withdrawn upstream proposal retained for provenance only; active token profiles (BRC-107, BRC-207/1Color, BSV21, BNT/IPT) are implemented under their own active standards. |
| **BRC-0156** | `tokens` | Latched 1Sat Provenance for Basket `1sat` (Withdrawn) | Withdrawn upstream proposal retained for provenance only; active ordinal/inscription provenance lives under BRC-154/155/217 (`ordinal_validate.bend`, `inscriptions.bend`). |

### 3.3 Design Opinions & Operating Guidance (16)

All 16 files under `ReferenceRepos/BRCs/opinions/` are non-executable architectural essays or operational recommendations with no wire format or protocol state machine; each is retained strictly as design context:

| BRC | Title | Boundary |
|---|---|---|
| **BRC-0049** | Users should never see an address | UX / product-design opinion; no pure library contract |
| **BRC-0051** | The list of relevant user experiences | UX / product-design taxonomy; no executable protocol |
| **BRC-0057** | Legitimate Uses for mAPI | Operational guidance; mAPI envelope boundary is covered via BRC-8 (`tx_envelopes.bend`) |
| **BRC-0059** | Security and Scalability Benefits of UTXO-based Overlay Networks | Architectural essay; executable overlay rules live in BRC-22..26 (`overlays/`) |
| **BRC-0080** | Improving on MLD for BSV Multicast Services | Router/network-layer essay; multicast wire frames live in BRC-124..149 |
| **BRC-0089** | Web 3.0 Standard (at a high level) | High-level vision essay; no wire specification |
| **BRC-0090** | Thoughts on the Mandala Network | Architectural essay; no wire specification |
| **BRC-0091** | Outputs, Overlays, and Scripts in the Mandala Network | Architectural essay; no wire specification |
| **BRC-0110** | Zero-Friction, Mobile-First Onboarding for MetaNet-Enabled Apps | UX / onboarding guidance; executable onboarding lives in BRC-227/300 |
| **BRC-0137** | Device-Aware Wallet Onboarding and Fallback Login for BRC-100 Applications | UX / onboarding guidance; executable device login lives in BRC-250 (`vaults.bend`) |
| **BRC-0151** | BRC-100 Risk Assessment and Best Integration Practices | Security/integration guidance; executable wallet interfaces live in BRC-100 |
| **BRC-0152** | Best Practices for Regulated Tokens in a BRC-100 Ecosystem | Operational/compliance guidance; executable asset permissions live in BRC-162/253 |
| **BRC-0186** | Thoughts on UTXO-Driven Applications and Private Overlays | Architectural essay; private overlay contracts live in `private_overlays.bend` |
| **BRC-0187** | Thoughts on Declarative Stewardship | Architectural essay; no wire specification |
| **BRC-0191** | Thoughts on Identity, Privacy and Recovery on the Metanet | Architectural essay; executable identity/recovery live in `identity_*.bend` / `recovery.bend` |
| **BRC-0234** | A Shared Schedule for Reducing Free Blockchain Index Coverage | Operational sunset schedule; no executable protocol |

*(Note: Two out-of-scope disclaimers in `planning/requirements/messages.md:94` and `planning/requirements/resolution.md:49` mistakenly cite `BRC-137` as shorthand for out-of-scope paymail / BRC-48 locking-key linkage; neither claims BRC-137 is implemented. Tracked for wording cleanup in `bsv-x9d4`.)*

---

## 4. Audit of `backend_ok: Bool` Shims & Unavailable Host Ports

### 4.1 Remaining `backend_ok: Bool` Helpers (5 zero-caller legacy helpers discovered)

Scanning all **173** modules under `pkgs/**/*.bend` identified **5** remaining `*_with_backend(+backend_ok: Bool)` helpers across 3 protocol modules, plus 1 hardened legacy helper:

| Location | Function | Callers across repo | Audit classification | Follow-up owner |
|---|---|---:|---|---|
| `pkgs/protocols/licensed_content.bend:141` | `entitlement_check_with_backend(+backend_ok: Bool)` | 0 | Unused legacy boolean helper beside real BRC-170/190/203 verifiers (`verify_lch_envelope`, `verify_gate_manifest`, `evaluate_access_gate`); external entitlement DB remains a genuine host adapter | `bsv-x9d4` (remove dead helper) |
| `pkgs/protocols/licensed_content.bend:154` | `service_effect_with_backend(+backend_ok: Bool)` | 0 | Unused legacy boolean helper; external service side-effects remain a genuine host adapter | `bsv-x9d4` (remove dead helper) |
| `pkgs/protocols/onboarding.bend:624` | `signer_auth_with_backend(+backend_ok: Bool)` | 0 | Unused legacy boolean helper beside real BRC-227/210/300 verifiers (`verify_voucher_funding`, etc.); external wallet signer remains a host adapter | `bsv-x9d4` (remove dead helper) |
| `pkgs/protocols/onboarding.bend:637` | `sponsor_settle_with_backend(+backend_ok: Bool)` | 0 | Unused legacy boolean helper; live broadcast/settlement remains a host adapter | `bsv-x9d4` (remove dead helper) |
| `pkgs/protocols/ordinal_validate.bend:87` | `ancestry_check_with_backend(+backend_ok: Bool)` | 0 | Unused legacy boolean shim where pure Layer 0–4 BEEF/SPV and `verify_inscribed_output` now exist | `bsv-x9d4` (remove shim) |
| `pkgs/protocols/ordinal_validate.bend:338` | `issuer_check_with_backend` | Law-pinned | Already hardened to unconditionally return `IssuerRejected{}` (`bsv_plan_ordinals_inscriptions_real_legacy_issuer_never_approves`); real issuer verification uses `issuer_check` / `verify_inscribed_output` | Closed (`bsv-plan-ordinals-inscriptions-real`) |

**Result:** No live call path, fixture runner, CLI command, or public `library.bend` export relies on any `backend_ok: Bool` shim. All 5 dead helpers are tracked for deletion in linked bead **`bsv-x9d4`** (`discovered-from:bsv-plan-catalog-review`) per `AGENTS.md` §4 (this review bead is read-only on `pkgs/`).

### 4.2 Genuine Unavailable Host Ports

Across **67** protocol and wallet modules, explicit typed `Unavailable{}` / `MissingDependency{}` ports remain **only** for genuinely external runtime boundaries permitted by `AGENTS.md` §1:
- **Network / transport:** HTTP/XDM/Window substrates, DPP/HTTP-402/paymail fetch, overlay GASP/SHIP/SLAP/UHRP transport, PeerServ/WebRTPay delivery and session upgrades, multicast MLDv2/mBGP/NACK routing, header/block/proving-service fetching.
- **Storage / state:** wallet UTXO/basket/label/permission persistence, PeerServ mailbox storage, fragment reassembly slot buffers, revocation/blacklist registries.
- **Host execution / policy / I/O:** interactive permission prompts, wall-clock freshness/TTL evaluation, CSPRNG entropy, live chain-tip / accumulated-work selection, mAPI callbacks, host command dispatch, container/on-chain media extraction, BASIC chain deployment, and activation-height script execution policy.

---

## 5. Requirement Ledger & Manifest Reconciliation

### 5.1 83 Ledgers in `planning/requirements/*.md`

All **83** ledgers in `planning/requirements/*.md` (73 catalog contract ledgers + 10 core/cross-cutting ledgers) were audited programmatically against `planning/brc-coverage.json` and `pkgs/**/*.bend`:

- **Coverage of the 231 planned BRCs:**
  - **223 / 231** are explicitly cited by `BRC-NNNN` inside `planning/requirements/*.md`.
  - **6 / 231** are core Layer 1/2 Script and Covenant standards (`BRC-17`, `BRC-18`, `BRC-19`, `BRC-47` in `pkgs/script/templates.bend`; `BRC-21`, `BRC-215` in `pkgs/script/covenants.bend`) delivered by `bsv-plan-script-templates` and `bsv-plan-covenants`, whose contracts are documented directly in module headers, `planning/capabilities.json`, and compiled/law evidence rather than `planning/requirements/*.md`.
  - **1 / 231** (`BRC-226`) is covered in `planning/requirements/token-markets.md` under the combined heading `BRC-79/197/226/254`.
  - **1 / 231** (`BRC-107`) is implemented in `pkgs/protocols/identity_tokens.bend` (`bsv-plan-cat-identity-tokens`, closed), but `planning/requirements/identity-tokens.md` currently starts with a `## Repair (review findings)` addendum that omitted the original BRC-107 header and clause table — tracked for restoration in **`bsv-x9d4`**.
- **Stale pre-cleanup module paths in 8 ledgers (tracked in `bsv-x9d4`):**
  - `asm.md` cites `pkgs/script/eval.bend` (live module: `pkgs/script/interpreter.bend`).
  - `dpp.md` cites `pkgs/transactions/beef.bend` (live modules: `pkgs/transactions/beef_wire.bend`, `beef_validate.bend`).
  - `multicast-anchors.md`, `multicast-fragments.md`, and `raw-decoder.md` cite `pkgs/transactions/tx.bend` (live module: `pkgs/transactions/tx_bytes.bend`).
  - `multicast-data.md` cites legacy `pkgs/transactions/ef.bend` in a migration note (live module: `pkgs/transactions/ef_bytes.bend`).
  - `offline-swaps.md` cites `pkgs/primitives/varint.bend` (live module: `pkgs/primitives/compactsize.bend`).
  - `subject-evidence.md` cites `pkgs/spv/package.bend` (live module: `pkgs/merkle/spv_package.bend`).

### 5.2 Machine-Readable Capability Manifest Drift (Tracked in `bsv-x9d4`)

- `planning/capabilities.json` was last generated at `2,774` live laws (now `2,806` laws in `LAWS.bend`) and still reports `delivered_capabilities: 176`, leaving **55** planned BRCs across **27 now-closed beads** with `delivered_by: []` (`bsv-plan-cat-{app-compute,app-provenance,auth,basic,baskets,certificates,commands,documents,graph-sync,hd,identity-app,identity-tokens,licensed-content,linkage,media,messages,onboarding,ordinal-provenance,overlay-core,overlay-sync,prompt-errors,proof-tokens,state-machines,timed-reveal,token-markets,tx-envelopes}` and `bsv-plan-covenants`).
- `python scripts/check_capability_evidence.py` passes cleanly on the existing 176 bound capabilities (`1,039 refs`, `0` stale refs), confirming integrity of the recorded bindings while highlighting that regeneration is needed before `bsv-plan-release-review` cuts the release manifest.

---

## 6. Cost- & Evidence-Based Priority Reassessment

Without modifying completed acceptance criteria retrospectively, actual verification cost and audit evidence establish the following priority order for the final pre-release steps:

1. **P1 (Pre-release hygiene — `bsv-x9d4`, discovered from this review):**
   - Delete the 5 zero-caller `backend_ok: Bool` helpers in `licensed_content.bend`, `onboarding.bend`, and `ordinal_validate.bend`.
   - Update the 8 stale legacy module-path citations in `planning/requirements/*.md`, restore the `BRC-107` clause table header in `identity-tokens.md`, and clean up the two `BRC-137` disclaimer references.
   - Regenerate `planning/capabilities.json` and `planning/capability-evidence.json` so all 231 delivered planned BRCs and live proofs/fixtures are bound.
2. **P1 (Integrated verification gate & release sign-off — `bsv-plan-release-review`):**
   - Run the full integrated `pwsh -NoProfile -File scripts/verify.ps1` batch gate on the clean tree (prior cold run on `1043062`: 2,160.4 s wall, 0 swap; proof-group caching reuses unchanged groups).
   - Complete `planning/RELEASE-REVIEW.md`: verify `bsv-primitives.1`, cite compiled real-curve crypto + structural limb-law closure evidence for `bsv-crypto.1` and `bsv-crypto.2` (`AGENTS.md` §3.3), audit the `library.bend` v2 & consumer C/JS artifacts, and sign off the documented capability subset.
3. **P3 (Post-release / outside pure Bend):**
   - Host-side runtime adapters (network, storage, UI, clock, entropy, chain trackers) belong in consumer applications, not inside `pkgs/`.
   - Additional Lean 4 `--verdict` kernel qualification beyond RIPEMD checkpoints remains an explicit post-v2 assurance investment and is not claimed as complete at release.
