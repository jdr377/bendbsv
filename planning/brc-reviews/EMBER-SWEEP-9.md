# Ember Sweep 9 — Wallet data portability, spend authorization and transaction integrity

## Coordinator prompt

> Read AGENTS.md and planning/brc-reviews/EMBER-SWEEP-9.md. Execute N01–N40 in dependency order. Create the live register from the assignment tables. Start with N01, then assign three workers disjoint batches. Keep one serialized heavy queue. Land verified local commits throughout. Continue independent work when blocked. Finish with N37–N40 even if some features remain partial. No verify.ps1 by any route, no --verdict, push, live wallet access or network activity. Leave bendbsv-wallet untouched. Report the tested SHAs, actual supported operations, surviving counterexamples and Bead decisions.

## Ground rules

Baseline inspected at BendBSV `313a37e`, sibling `0c2ba70`. Read `conformance/core-wave-8/REPORT.md`, the relevant sections of `S18-BEADS-AUDIT.md` and current `bd show` records. The audit predates the final S16 fixes. Its proposed notes are historical leads. Do not replay them. Wave 8 already passed 59 S16 cases, repaired the JCS oracle and standalone imports, and executed Wave 3 on clean afc4946. Preserve the sole W3-J03 SPEC_CONFLICT. The standalone 600 s timeout remains inconclusive.

The unit of completion is a cited requirement with a reproducible check. For each row record the current code path, BRC-NNNN-R### IDs from planning/brc-formalization, source section and lines, raw pin SHA-256 verified against planning/brc-coverage.json, strength and exceptions. Check each against the actual pinned document, including conditions missed by the inventory. Distinguish local resource policy, interoperability choices and externally supplied facts. When current code already complies, run the distinguishing test and reuse it. Do not rewrite it for credit. A genuine discrepancy needs a pre-fix reproducer, an in-place fix, a passing rerun and an altered control. No edits to pins or historical snapshots.

### Make timeouts predictable

From repository root in WSL (PowerShell prefix `wsl.exe -e`), run:

```bash
bash scripts/agent_job.sh doctor
bash scripts/agent_job.sh probe -- python3 -B scripts/test_agent_deadline.py
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py
```

- **120 s probe** only for diagnostics known to be cheap. **600 s job from the first attempt** for every Bend module check, proof prefix, fixture suite, build, evidence validator, integration test and unknown-duration computation. A single proof group took 141 s last sweep. Use `bash scripts/agent_job.sh job -- COMMAND ...` separately for each. Run the prescribed affected proof groups. Skip redundant monolithic LAWS/PROOF normalization. Check changed modules per AGENTS.md. Keep run_bounded.py and proof/conformance defaults inside. Never override resource flags.
- Exactly one heavy process tree across workers. Workers prepare diffs, fixtures, independent oracles and reviews concurrently. Coordinator schedules heavy jobs, preserves exit codes and logs, and owns all shared edits, staging, commits and Beads. No Windows executables inside Linux supervision. No background processes left running, shared scratch names, killed parent shells or unaudited retries. Use per-package scratch for disposable material only. Keep retained checks outside scratch. Never timebox durable writes or git commits through the job launcher.
- Record 123 RESOURCE_LIMIT, 124 TIMEBOXED, 125 descendant leak, 127 launch failure and interruptions separately. Save the last completed case and exact command. At most one smaller diagnostic with a changed hypothesis. Stop that computation, leave its exact remaining obligation and continue independent rows. Do not split a theorem into samples or silently drop a case. Quota interruption resumes from the register.
- Preserve v2 library compatibility. No parallel corrected wrapper for an internal bug. Keep pure rules in pkgs. Only adapters perform IO. No secret logging or real user data. No installs or toolchain changes. Use pinned Linux tools via launcher. If unavailable, record the actual blocker.
- Every changed Bend slice gets changed-module checks, affected proof prefixes, affected compiled suites and targeted negative controls. Follow AGENTS.md for proof placement, ledger, fingerprints, hook and evidence validation. Serialize LAWS.bend / PROOF.bend and preserve mixed line endings. No large crypto or document literals in laws. Check mirrored aliases and graph closure. Require intended ID and wrong field on altered controls. A crash, unavailable dependency or unrelated rejection earns no credit.

### Allocation and recovery

Create `conformance/core-wave-9/REGISTER.md` with one row per ID below. Include owner, dependencies, bead, pin/requirements, exact paths, status, evidence links, command/exit, tested source commit and first missing check. Use QUEUED, ACTIVE, BLOCKED, TIMEBOXED, PARTIAL, VERIFIED or ALREADY_VERIFIED. Commit checkpoints after small verified batches. Leave unsatisfied scope explicit. No bulk closure or regrading of the historic inventory.

1. After N01, worker A takes N02–N07, B takes N08–N11, C takes N17–N20 (hold N20 integration until N16 lands). Coordinator settles shared document types, fixture format and dispatch ownership before parallel edits. B and C may prepare field-specific fixture files before shared types land.
2. A continues N12–N16, B takes N21–N25, C takes N26–N29 (prepare N26–N28 while waiting for N16). Then distribute N30–N36 by file owner. Coordinator alone merges bridge dispatch, public exports, headers, shared runners and ledgers. If workers are unavailable, follow the same dependencies serially.
3. Reserve a final integration window for N37–N40. If interrupted, pick up the first unmet check on the current revision. No repeating entire prior sweeps per worker.

## First priority — protect signing and bind decisions to actual transaction bytes

N02–N07 map to `bsv-j64p.265`. Read `conformance/core-wave-6/A/{TRACE,PROPOSED_LAWS}.md`, Wave 5 spend controls, pkgs/protocols/spend_policy.bend, pkgs/wallet/interface100.bend and the current runtime. Missing-provider denial, fee handling and namespace guards already exist in source. Distinguish reachable execution from helper validation.

| ID | Deliverable | Required distinguishing evidence |
|---|---|---|
| N01 | Establish clean base SHAs, dirty-path ownership, live bead state and targeted baseline. | Doctor, deadline controls, capability validator and S16 fixture stability. The Wave 8 report suggests --check but s16_gen_fixtures.py currently only documents write and --alter. Add an explicit read-only --check comparing generated bytes to the tracked file, rejecting unknown flags. Prove a one-byte mismatch fails against a disposable copy and neither check writes the input. Verify known test entrypoints before scheduling. No full Wave 3 run at intake. |
| N02 | Trace BRC-116 R038 through protected public methods and approval provider outcomes. | Missing, rejecting, throwing and malformed provider versus explicit approval. Check refusal precedes privileged effect and state change. Use isolated sibling copy. Record method, origin, counterparty and nonce binding. |
| N03 | BRC-181 R019 fee and signed policy binding. | Enforce verified fee ceiling using exact amounts. Exercise unknown, zero, cap−1, cap, cap+1, negative implied fee and wide sums. Mutate caller fee report independently of draft. Distinguish host-attested previous output values from computed fee. |
| N04 | Resolve A03 input substitution at the real reservation/sign boundary. Use the existing transaction parser to derive input outpoints from draft bytes. | Two distinct same-value inputs, substituted txid or index, repeated outpoint, omitted/extra input and malformed draft. Compare order only where contract requires. Decline before signing and preserve/release reservations as specified. If the entry lacks bytes, trace and fix the upstream pure handoff. |
| N05 | Verify BRC-181 present-destination cap selection against signed envelope. | Two recipients with unequal caps, absent stricter recipient, repeated payments to one recipient and change substitution. Prove the tractable present-only minimum invariant or explain the exact remaining general obligation. Preserve any separate local tighter policy. |
| N06 | Recheck BRC-213 R018/R055 and BRC-214 R014/R018 through every applicable engine route. | Compare reserved names, a valid neighbor, security levels, whitespace and case per pin. Include getPublicKey, signing, encryption, HMAC and linkage where applicable. Exercise genuine approval and permission flags. No blanket rejection of legitimate protocols. |
| N07 | Replay and expiry trace using the public boundary and disposable durable state. | Approve → reserve → restart → sign once → replay. Include revoked/frozen authority, expiry and failed save. Establish which checks Bend performs and which require host atomic nonce consumption. Route N04 through real consumer if available. Do not claim a deployed autonomous signer from an offline trace. |

## First priority — BRC-38 portable wallet document

N08–N20 map to `bsv-j64p.266`. Use `ReferenceRepos/BRCs/outpoints/0038.md`, current S16 driver/generator, pkgs/protocols/brc38_document.bend and overlay_sessions.bend. Extend the real codec. Agree on a typed WalletDocument with a pure conversion boundary, shared validation errors and one fixture schema. Keep public input validation distinct from permissive parsing and canonical export. Do not change unrelated PacketJson dialects. For each §7 group create independently authored valid rows and per-field missing, wrong type, boundary and forbidden-value mutations where applicable. Cite source for every rejection. Preserve optional fields and specified future-extension behavior.

| ID | Deliverable | Required distinguishing evidence |
|---|---|---|
| N08 | Extract the §2–7 field inventory, mapping each pinned name to a typed decoder, encoder, optionality, width and source. | Fail an inventory consistency test on a dropped field or duplicate mapping. Identify pin ambiguities. Keep the independent fixture oracle separate from production schema generation. |
| N09 | §5.1/5.4 timestamps and optional fields, §3–4 document shape. | Omitted versus explicit null, false, zero and empty string. Invalid calendar/time forms and precision boundaries per pin. Preserve S16 duplicate/member and strict-number behavior. |
| N10 | §5.2 binary fields across all relevant tables. | Standard padded base64 for 0–3 byte residues, whitespace, missing/excess padding, alphabet confusion and malformed placement. Distinguish canonical output from accepted input and label stricter rules. |
| N11 | §5.3 structured fields and canonical JSON. | history, notify, syncMap and every remaining listed field. Distinguish stored JSON text from portable decoded values. Check malformed source text, nested structures, escapes, non-ASCII ordering and no double encoding. Retain oracle newline parity. |
| N12 | §7.1–3 user, proven transaction and request rows. | User singleton, proof references, request status and txid equality. Test invalid types and preserve actual binary fields. |
| N13 | §7.4–7 baskets, transactions, commissions and outputs. | Connect one payment to a basket and commissioning record. Preserve exact satoshis, flags, optional references and deleted output semantics. |
| N14 | §7.8–11 output tags, action labels and both map tables. | Same numerical ID across different tables, duplicate composite pair, foreign owner, dangling map side and tombstones. |
| N15 | §7.12–14 certificate, field and sync rows. | Composite field identity, missing parent, sync status, error data and inactive operational values. Preserve rather than auto-activate imported settings. |
| N16 | Integrate all typed rows into production validate, canonical and validated-canonical paths after N08–15. | Synthetic full document plus small valid minimum. Distinguish rejected input from sortable export. Check byte idempotence and exact field preservation through decode → encode → decode. Keep all S16 controls. |
| N17 | §6.1–3 and §6.5 pure export selection from supplied source tables. | Two owners, cross-linked maps, irrelevant storage-global rows and singleton omissions. Assert exact selected IDs and absence of other-user data. No database access in Bend. |
| N18 | §6.4 proof closure. | Include every matching provenTxReq by txid and proofs referenced from either transactions or those requests. Test request-only proof, shared proof, unrelated proof, missing source row and duplicate references. Distinguish export completeness over supplied source from what an importer can know. |
| N19 | §8–9 sort and relationship integrity. | Table-specific sort tuples, final-element duplicate, one-row membership, non-target value preservation, optional unresolved exception and per-edge deletion. Include regression for both Wave 8 defects and a bounded structural law where tractable. |
| N20 | §10 pure import plan and roundtrip after N16–19. Preserve IDs where allowed. | Export → validate → plan → disposable atomic apply → export. Compare all relationships, tombstones, statuses, activeStorage and sync state. Inject late validation and save failures. Live bytes unchanged on refusal. No mandatory remapping or real database writes. |

## Second priority — complete the public paths

| ID | Deliverable | Required distinguishing evidence |
|---|---|---|
| N21 | bsv-av1e.35. Trace BRC-29 arbitrary UTF-8 through production interface100 and the receiving derivation path. | Independently vary prefix and suffix, including non-Base64 text, non-ASCII and distinct byte sequences. Compare with independent expected derivation bytes, exact field order and positive payment acceptance. |
| N22 | Same bead. Map BRC-155 receipt state and DiscoverySource state separately. Extend library and consumer for missing pure prune, deep scan and recovery decisions where defined. | Snapshot with holes, boundary pruning, overlapping scan, replay and explicit unavailable evidence. Preserve existing ops 57–60. Record exact host scanner duties. No network scan. |
| N23 | Same bead. Expose decide/finish delivery semantics through generated consumers. | C and JS callers exercise failed ingestion → retry → commit, restart, stale writer rejection and reorg. Preserve metadata across serialization. Host provides atomic store, CAS/fsync and proof monitor. Unseeing alone must not imply a balance debit. Document any library-only boundary explicitly. |
| N24 | bsv-av1e.37. Use Wave 8 S10/NOTES.md B4/B5/B7/B11–14/B19–20. | Dealer bounds, exhaustion, malformed field, surplus shares and cross-split integrity. Test through OP_HD where reachable. Give 256-cap and surplus strictness their own pinned-versus-local dispositions. No random preimage searches. |
| N25 | Same bead. Complete B25–27/B30 and direct mnemonic recovery negatives. | Independent 15/18/21-word cases → split → quorum → exact original sentence → independently expected identity. Test recorded width versus fallback, genuine leading zeros and malformed inputs. Compare C/JS errors and absence of partial secret output. Native wallet endpoint remains separately tracked. |
| N26 | bsv-j64p.268. Reconcile Wave 6 B/TRACE.md B01–B03 with current reachable PeerPay, DID, grant and CHIRP parsers. | Valid compressed key, invalid prefix/length, x at field boundary and invalid on-curve encoding at actual decode entrypoints. Run original controls. No duplicate curve implementation or full-width law. |
| N27 | Same bead. B04–B05 BRC-117/232/56 exact identifier, MIME length and HMAC encoding. | Exercise 19/20/21-byte destinations, header byte accounting including non-ASCII, minimal vs fixed-width preimages and all published vectors. Distinguish partial parser acceptance from end-to-end behavior. |
| N28 | Same bead. Expose PeerPay/DID operations absent from the consumer via existing library parser paths. | Independent C and JS parse equivalent valid bytes and each malformed class. Check raw ABI length handling, typed errors and no usable result on rejection. Update contract and decide full-curve evidence disposition per BRC. |
| N29 | bsv-j64p.266. After N16–20 expose the supported BRC-38 document operations at library and generated consumer boundaries. | Independent C/JS callers roundtrip public synthetic data and compare exact canonical bytes, semantic preservation and typed failures. Keep partial APIs explicitly scoped. No claim that portable JSON is an encrypted backup. |

## Third priority — transactions, proofs and payment verification

| ID | Deliverable | Required distinguishing evidence |
|---|---|---|
| N30 | bsv-av1e.34. Audit every V1/V2/Atomic serializer entrypoint after S15. Enforce byte, count, subject, txid and BUMP index preconditions in Bend. | Exercise 31/32/33-byte IDs, index last/equal count, malformed typed records and trailing bytes. Test overflow via small arithmetic helpers, never allocate near a word limit. Resolve unreachable AtomicError.Trailing without breaking public v2. Keep J09 attribution. |
| N31 | Same bead. Prove tractable wire inverse components starting with txidonly_roundtrip_iff and explicit well-formed domains. | State preconditions and remaining composition gaps. Run F executable suites and negative controls separately from F self-test. Preserve W3-J03 ambiguity. No universal claim from finite fixtures. |
| N32 | bsv-av1e.33. Take S14/NOTES.md OPEN-A duplicate and ordering rejection proofs first. | Quantify over the intended invalid class with non-vacuous witnesses. Exercise E07 and adjacent valid/invalid encodings. Record actual remaining JSON and E05 proof obligations. |
| N33 | Same bead. Split decimal exactness and E05 merge/fold prerequisites into independently bounded lemmas. | Start with comparison reflexivity and list equality or hash shape congruence as the blocked goal requires. Publish reduced stuck goals if necessary. Exercise BUMP consumer availability and implement missing safe public operation or document boundary with exact obligations. |
| N34 | bsv-h1wa.10. Align planning/requirements/http402.md and cl-120/121 with live Bend, preserving opaque header shape scope. | Check raw versus encoded time, sender/server mismatch and BRC-166 base payload without detached signature. Keep optional extensions separate. Confirm real H01–06 execution via Node and exact IDs. |
| N35 | Same bead. Bind challenge, destination, amount, paid request and settlement evidence in pure decisions. | Underpay, overpay, wrong destination, stale time, swapped request, replay and missing chain evidence. Distinguish preflight, verified and durably settled. Use deterministic host clock and chain inputs. No live HTTP. |
| N36 | Same bead. Export the supported 402 decisions via production C/JS entrypoints. | Compare caller outcomes and state after retry, merge and failed save. No marking paid before successful settlement. Document external custody and trust inputs. Reconcile overlap with bsv-j64p.267 without closing unrelated scope. |

## Integration is part of the assignment

| ID | Deliverable | Required distinguishing evidence |
|---|---|---|
| N37 | bsv-j64p.266. BRC-39 readiness after N20/N29. Verify the §14 published envelope, existing open path, counting-KDF checks and typed BRC-38 validation before adoption. | One-field header mutations must avoid expensive work where specified. Show invalid authenticated contents cannot commit. Label injected dependencies and unreachable stages. Document exact NFC/Argon2id requirements and dependency decision still needed. No new crypto dependency, improvised KDF or sealer claim. |
| N38 | Coordinator. Rebuild consumer artifacts from clean integrated source. Repeat Wave 8 S17 isolated install with local package only. | Hash resolved package before tests. Run affected public C and JS callers, prior S08/S09/S12/S13, test_address_bend and run_all. Check capability declarations, TypeScript types, worker dispatch and opcode/status collisions. Confirm sibling SHA/status unchanged. |
| N39 | Coordinator. Verify affected groups, fixture suites, graph, capability evidence and runner receipts. | Execute each relevant Wave 6 track once per final input set, scope A–H receipts honestly, aggregate only compatible evidence. Run the final Wave 3 execution-only gate once. Exact commands below. |
| N40 | Coordinator. Reconcile all eight parent Beads against current clauses and acceptance text, including gaps outside this sweep. Deliver report and register. | Verify notes via bd show. Close only fully met scopes with tested commits. Avoid duplicate notes. Record newly discovered independent blockers against existing work or a linked follow-up. Keep unrelated epics and the historical audit intact. |

### Final commands and report

Run separately in WSL. For A–H substitute one track letter per job. Keep the tested source tree clean and the same revision throughout receipt collection. Reuse authenticated receipts only if the runner validates their scope and identity. The aggregate cannot promote a structural or self-test lane to executed protocol evidence.

```bash
bash scripts/agent_job.sh job -- python3 -B scripts/audit_library_graph.py
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py --self-test
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --self-test
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track A
# Repeat the preceding command separately for B, C, D, E, F, G and H before aggregating.
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --aggregate-only
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave3.py --execution-only
```

Require zero exit, complete expected IDs and explicit terminal success for each claimed run. For Wave 3 require exactly the preserved W3-J03 status exception and no execution failures. Keep going on independent lanes after failures. Never claim the user's full gate from these checks.

Write `conformance/core-wave-9/REPORT.md` with base, tested and final SHAs, byte hashes of relevant builds, requirement-level changes, host contracts, actual consumer examples, command outcomes, failure IDs, deadline events, law dispositions with ledger references and exact next command for every unfinished package. Separate contract, executed vectors, quantified proof and kernel status. Include a wallet developer table covering API, guaranteed behavior, required host inputs and unsupported cases. Report-only commits cite their tested parent. Review scoped diffs and whitespace, commit locally, check both trees and stop.
