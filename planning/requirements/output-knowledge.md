# Output knowledge and source adapters — requirements ledger

Beads: `bsv-plan-cat-output-knowledge` (Batch VIII, worker lane), `bsv-plan-protocol-content-evidence.8`.
Contract module: `pkgs/protocols/output_knowledge.bend`.
Fixture suites: `conformance/fixtures/output-knowledge/contract_fixtures.jsonl`
(runner: `conformance/output_knowledge_contract_runner.bend`; generator:
`conformance/fixtures/output-knowledge/generate_contract_fixtures.py`) and
compiled evidence suite `conformance/fixtures/output-knowledge/verified_knowledge.mjs`.

## Verified evidence & untrusted byte-domain profile (`bsv-plan-protocol-content-evidence.8`)

- **Byte-domain guards (§9):** `is_32` now enforces `Validated.bytes_ok` in addition to exact 32-byte length; `evidence_32` checks `beef` byte domain; `commit_record_bytes_ok` checks key and body byte domains.
- **Signed packet verification (§1, §9):** `packet_preimage` and `packet_digest` build `UTF8("BRC-OUTPUT/1/" + T) || 0x00 || UTF8(JCS(B))` with 1..1024-byte UTF-8 packet type validation; `verify_signed_packet` enforces on-curve compressed signer identity, BRC-77 `anyone` verifier, signer role match, and real ECDSA verification via `Msg.verify_signed`.
- **Variant IDs & txid-only unresolved (§2, §8):** `evidence_variant_id` rejects non-bytes and empty BEEF (`KvUnresolvedTxidOnly`) and hashes exact decoded BEEF bytes with `Hash.sha256`.
- **Target-specific Atomic BEEF output & spend verification (§2, §8, §10.1):** `verify_output_evidence` routes through `Metadata.verify_outpoint_evidence` (enforcing exact target txid, outputIndex, satoshis, optional script, and full SPV ancestry under the caller's `ChainView` and `PackagePolicy`). `verify_spend_evidence` verifies Atomic BEEF for `spendingTxid` through `Package.verify_atomic_wire`, extracts the verified subject transaction, and proves an actual transaction input consumes `previous` (quantified law on empty inputs).
- **Port status:** `verification_port_availability()` now reports `Available{}`. `network_port_availability()` and `storage_port_availability()` remain `Unavailable{}` (durable storage, JCS canonicalization, network adapters, and §10 multi-frontier stateful reconciliation remain external/deferred as documented below).
- **Compiled evidence:** [verified_knowledge.mjs](../../conformance/fixtures/output-knowledge/verified_knowledge.mjs) runs 33 compiled cases (with 5 altered-expectation negative controls) using independent Node/OpenSSL BRC-77 signing, SHA-256, and SPV Atomic BEEF packages. The tables below describe the original event/revision/membership boundary except where superseded by this verified profile.

**Coverage statement.** This ledger records the exact named boundary for the
source-knowledge event surface of BRC-192 (Application Output Knowledge and
Source Adapters): observations and their payload kinds, dedup/equivocation
keys, batch scope validation, the store commit/replay revision contract, the
per-source membership state machine (output/withdraw/re-entry; generation and
sequence), snapshot reset staging and publication, projector presentation
ordering, and the record-coherence gates of section 8 for Currentness.
**Contract coverage is not whole-BRC conformance.** Every normative statement
below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/output_knowledge.bend` and/or
  cited fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing. Nothing is closed
  by this bead.
- **ADAPTER** — an external operation performed by a host (hashing,
  network, storage, JSON framing, JCS canonicalization, script evaluation,
  chain tracking, UI).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

Parsing signed bytes never proves authentication. Verification of any kind is
an explicit dependency; every host-affecting port returns `Unavailable{}`;
the needed backend returns `Fail{MissingDependency{}}`. The section-10
reconciliation engine is **absent by design** (see G1); membership order
(§10.5) is present. The maker/verifier/projector runtimes are host scope.

**Clause-coverage counts** (§2 rows whose Status cell begins with the
keyword; combined rows count once under their leading keyword):
**IMPLEMENTED 62, DEPENDENCY 7, ADAPTER 21, GAP 32, AMBIGUITY 1**. Rows
carry qualifiers; "IMPLEMENTED" here never implies a whole-BRC claim and
never implies an ADAPTER's unperformed operation. The 32 GAPs are
concentrated exactly where the bead's scope puts them: the entire
verification surface and the section-10 reconciliation engine are absent by
design; nothing here implies any of them works.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-192 §2 | observation record | `Observation` typed exactly (`id: String`, `scope: Scope`, `kind`, `payload`); the four carrying kinds (output/spend/withdraw/assessment-invalidated) | proposal*/BRC-194 kinds (**GAP G4**) |
| 2 | BRC-192 §2 | dedup / equivocation | dedup key = `(partition, scope, id)`; identical replay no-op; same key + different observation bytes = equivocation (typed record equality) | the quarantine of conflicting claims (**GAP G3**); RFC 8785 normalization of bytes (**DEPENDENCY**) |
| 3 | BRC-192 §8 | batch scope | `validate_batch` refuses any batch whose provenance, coverage or any observation carry a scope ≠ the session scope, before any receipt/cursor commit; prefix reuse for provenance/coverage/observation is pinned by fixtures | actual receipt/cursor commit (host) |
| 4 | BRC-192 §8 | sequence rules | groups strictly ascending in a batch; a finite phase maps to groups with sequence 0 (`finite_groups_zero` + `groups_ascending`) | BRC-193 snapshot seeding rules (**DEPENDENCY**) |
| 5 | BRC-192 §10.5 | membership machine | per-outpoint per-source entries (`present: Bool`, generation, sequence, observationId); output→present, withdraw→absent; re-entry makes the source's assertion present again; withdrawal of an unseen outpoint records a tombstone | domain interpretation of membership (**GAP G1**) |
| 6 | BRC-192 §10.5 | generation fence + snapshot staging | a source reset stages a new generation; staged groups apply to the staged entries; publication atomically swaps membership and advances the generation; events tagged with the retired generation — or with the published generation while a snapshot is pending — are refused (`StaleGeneration{}`) | fencing finality vs. durable storage of staged work (**ADAPTER**) |
| 7 | BRC-192 §10.5 | stale replay | re-applying a group with sequence ≤ the published `through` is a no-op (`StaleReplay{}`); a later withdraw/re-entry stands | nothing |
| 8 | BRC-192 §8 | store commit/replay | `commit_mutation`: replay lookup precedes revision comparison; a mismatched `expected_received` is `Conflict{}` with no write; success returns revisions; `received`/`accepted` increments are checked U64 (`Overflow → Limited{}` before any write); replay returns the saved revisions without incrementing; `get_mutation` returns `Saved{saved}` or `Absent{}` | persistence, transaction atomicity of the real store (**ADAPTER**); the mutation bodies' semantics (**GAP G2**) |
| 9 | BRC-192 §8 | presentation order | `pairs_sorted`: lexicographic byte order of caller-supplied (key, id) byte pairs (the JCS-key bytes are the caller's) | JCS computation and object re-serialization (**ADAPTER**/**DEPENDENCY**); this is never an event order |
| 10 | BRC-192 §1/§8 | expiry | exclusive `now >= expiresAt ⇒ expired` (`expired`); `Currentness.expiresAt` honored | the expiry *scheduler* (host) |
| 11 | BRC-192 §3/§8 | Currentness gates | `spent` ⇒ `evidenceIds` non-empty; `reported-unspent` ⇒ `origin.kind=source` ∧ exact scope ∧ `expiresAt` present | the checks that *produce* verification results (**GAP G5**) |
| 12 | BRC-192 §1 | U64 arithmetic | every addition/subtraction is a checked two-word `U64` (`U64.add`/`U64.sub`); overflow never wraps; all protocol magnitudes stay two-word `U64.U64` | JS-number semantics of hosts (**ADAPTER**) |
| 13 | BRC-192 §1/§8 | outpoint identity | `outpoint_eq` compares chain (network string **and** genesis hash), txid, outputIndex — nothing less | the display `<txid>.<vout>` text form (**ADAPTER**) |
| 14 | BRC-192 §8 | projector input records | `SourceGroup{id, sequence, observations}`; within a group, observations are applied and carried in the provider's array order | presentation/reconciliation ordering beyond `pairs_sorted` (**GAP G2**) |
| 15 | BRC-192 §8 | provenance | `Provenance` typed: partition/generation/adapter/scope/authentication (`brc103` | `configured-transport`)/peer/receivedAt; a payload can never set these (they are not on `Observation`) | origin authentication verification (**ADAPTER**) |

## 2. Clause ledger

### 2.1 BRC-192 §1 — Shared representation rules

| Clause (source) | Status | Where / note |
|---|---|---|
| `Hex32` is exactly 64 lowercase hex chars | **IMPLEMENTED** | carriers checked `is_32`: genesis hash, query/rules digests, outpoint txid, evidence txid/variant, policyDigest, assessment ids |
| `Identity` is a valid compressed secp256k1 public key (66 lowercase hex) | **GAP G5** | identity validation is the verifier's; never attempted; a payload never carries a validated identity (host binds it) |
| `Bytes` is canonical RFC 4648 base64 with required padding | **ADAPTER** | no base64 exists in this module; BEEF bytes are carried opaquely |
| `U64` is a decimal string ≤ 18446744073709551615 | **IMPLEMENTED (binary carrier)** | two-word `U64.U64` everywhere; text framing is host (**ADAPTER**); no leading-zero rule is enforceable here |
| Arithmetic MUST be exact and checked | **IMPLEMENTED** | `U64.add` checked everywhere; an overflow is `Limited{}` or a failure before any write |
| `U32` is a JSON integer 0..4294967295 | **IMPLEMENTED (binary carrier)** | `U32` in this module; JSON text form host |
| Times are `U64` whole Unix seconds | **IMPLEMENTED** | typed carriers |
| Expiry is exclusive: a record is expired when `now >= expiresAt` | **IMPLEMENTED** | `expired`; fixture lanes `expired-boundary`, `not-expired` |
| JSON UTF-8, no duplicate names, no non-finite numbers, no lone surrogates | **ADAPTER** | the host decodes; this module never sees raw JSON |
| Protocol objects recursively closed; optional `extensions` object; `critical` duplicate-free | **GAP G4** | `Extensions`/`critical` not carried at this boundary; the extension mechanism (IRI keys, criticality enforcement) is unmodeled |
| Sign preimage `UTF8("BRC-OUTPUT/1/" + T) || 0x00 || UTF8(JCS(B))`; `digest` excludes only the signature | **DEPENDENCY** | digest derivation is the host's (JCS + SHA256); this module treats keys/bodies as opaque bytes |
| Signed packet object `{body, signature}` (BRC-77) | **GAP G8** | no signature verification anywhere; never implied |
| `Chain`/`Partition`/`Scope` record shapes; epochs opaque; access opaque; local partition from trusted config, never from remote payload | **IMPLEMENTED** | records typed; `Scope` pinned by fixtures (`ok-validate-batch`, `bad-scope-*`); the local partition is a caller-supplied argument of every function; no function reads a partition from a payload |
| `Outpoint` equality compares all components incl. both chain fields; genesis hash separates like-named chains | **IMPLEMENTED** | `outpoint_eq`; fixture `outpoint-eq-distinct-genesis` |
| Strings: nonempty UTF-8 ≤ 1024 encoded bytes | **ADAPTER** | no string bounds enforced (**A8**) |
| Unknown non-critical extensions retained; unknown critical extensions fail `unsupported` | **GAP G4** | extension mechanism absent |
| VerificationContext (id, partition, generation, view, policyDigest, now, limits) | **GAP G5** | context-bearing verification is absent by design; this boundary makes no verification decisions |
| VerificationResult status set (verified/invalid/unresolved/limited/cancelled/context-changed) | **GAP G5** | same surface |
| EvidenceCandidate / TransactionFact / ChainView / Accept edInput / Projection / ReconciledState | **GAP G2/G5** | section-10 and projection machinery are out of scope; only the commit/membership halves are modeled |
| `LocalId` is a nonempty string under section 1's bound | **ADAPTER** | nonempty bound not enforced here |
| StoreRevision (received/accepted), CommitResult | **IMPLEMENTED** | `StoreRevision`, `CommitOutcome` |

### 2.2 BRC-192 §2 — Observations and identities

| Clause (source) | Status | Where / note |
|---|---|---|
| `Observation` = {id, scope, kind, payload}; `id` unique within scope epoch, stable on replay | **IMPLEMENTED** | typed record; uniqueness of an id inside a scope epoch is the source's contract; this module never checks it globally (no global store) |
| The runtime adds receipt time, partition, adapter identity, peer evidence; a payload cannot set them | **IMPLEMENTED (by construction)** | those fields live on `Provenance`, never on `Observation`/payload (**A4**) |
| Kind/payload pairs: output, spend, withdraw, assessment-invalidated | **IMPLEMENTED** | typed payloads |
| Proposal/proposal-state/proposal-remove (BRC-194) | **GAP G4** | not carried by this boundary |
| `output` means that source reports the output in its collection | **IMPLEMENTED** | the membership assertion semantics are pinned by the machine |
| `withdraw` removes only that source's membership assertion | **IMPLEMENTED** | `apply_membership_to_entries` |
| The same output from two hosts has two receipts and one identity | **IMPLEMENTED** | two sources keep separate `SourceState`s; nothing merges identities across sources (**A5**) |
| An application object has a third, domain-defined identity | **GAP G1** | domain scope; never attempted |
| Deduplication keys are (partition, scope, id) | **IMPLEMENTED** | `DedupKey` |
| An identical replay is a no-op | **IMPLEMENTED** | `is_equivocation` folds; `apply_group` stale replay of a group is a no-op (`StaleReplay{}`) |
| Different normalized observation bytes under one key = `equivocation`; preserve the conflicting claim in bounded quarantine; invalidate continuity; require recovery | **GAP G3** | the quarantine and the continuity invalidation are not modeled; `is_equivocation` is the decision predicate only |
| Do not let a forged remote receipt overwrite trusted provenance | **IMPLEMENTED (by construction)** | provenance is bound by the trusted adapter (host); this module never reads provenance from a payload |
| Evidence variants are separately keyed by digest of exact BEEF bytes | **IMPLEMENTED (carrier level)** | beef bytes are carried opaquely; the variant-key digest is the caller's |
| A variant key differing in one byte is a different variant | **DEPENDENCY** | byte equality is provided (`bytes_eq`); digest semantics are the host's |
| One rejected variant must not poison the outpoint | **GAP G5** | poisoning resistance is the verifier's rule; no verification exists here |
| Evidence.txid selects the asserted target, not an arbitrary transaction | **GAP G5** | no BEEF assembly/target selection exists here |
| An Atomic BEEF target MUST equal the assertion | **GAP G5** | same surface |
| Txid-only references are unresolved dependencies until bytes are present | **GAP G5** | same surface |
| Retrieval follows configured, bounded adapters, not URLs from a receipt | **ADAPTER** | transport is host |
| `context` is provider data, subject to byte limits and private partition rules, not trusted executable behavior | **ADAPTER** | carried opaquely as `ContextRef{schema, bytes}`; the schema (e.g. the legacy-lookup-context-json-v1 standard) is the application's |
| legacy-lookup-context-json-v1 carries UTF-8 JSON bytes; the enclosing protocol does not reinterpret | **IMPLEMENTED (carrier)** | bytes carried opaquely; never interpreted, never re-serialized (**A3**) |

### 2.3 BRC-192 §3–§7 — Currentness, ports, limits, conformance

| Clause (source) | Status | Where / note |
|---|---|---|
| The verifier accepts an evidence candidate and immutable VerificationContext; result one of six statuses | **GAP G5** | verification absent by design |
| Currentness record (id, outpoint, state, contextId, generation, policyDigest, origin, evidenceIds, expiresAt) | **IMPLEMENTED** | typed `Currentness` |
| `state` ∈ unknown / reported-unspent / spent / conflicted / stale | **IMPLEMENTED** | `CurrentnessState` enum |
| `state` transitions: a source-reported unspent requires origin.kind=source, its exact scope, and an expiry | **IMPLEMENTED** | `unspent_requires_source_scope`; fixtures |
| `state` is usable only in its partition, policy and chain view | **ADAPTER** | view switching is host orchestration; the module never decides usability |
| Late results from an older view MUST NOT overwrite current-view assessments | **ADAPTER** | same |
| A `spent` requires a verified spending transaction and the application's policy | **IMPLEMENTED (record gate)** | `spent_requires_evidence` (evidenceIds non-empty); the verification itself is **GAP G5** |
| Two conflicting unconfirmed spends remain representable | **IMPLEMENTED** | nothing forbids it; `Conflicted{}` exists |
| Confirmation placement records name block hash and height; invalidation by changed chain view possible | **GAP G5** | no verification placement records here; `SourceGroup`/`Coverage` model only membership positions |
| A domain projector interprets scripts/controllers/lineage; MUST be deterministic | **GAP G1** | domain scope; determinism of this module is by construction |
| Successor selection, membership epochs, permissions, vote uniqueness belong to domain protocols | **GAP G1** | domain scope |
| `Source.open` returns a bounded async iterator of SourceBatch; coverage records scope/phase/status/checkpoint; a complete finite response describes that invocation only | **IMPLEMENTED** | `SourceBatch`, `Coverage{phase, status, through?, highWater?}`; iterator management is host (**ADAPTER**); a complete finite batch implies nothing about the network |
| Coverage status: partial / complete / reset-required / unavailable / limited | **IMPLEMENTED** | `CoverageStatus` enum |
| A durable source checkpoint additionally follows BRC-193 | **DEPENDENCY** | BRC-193 is not in this catalog bead's scope; seq rules for live groups are enforced, snapshot seeding is not |
| `KnowledgeStore.commit(expectedRevision, mutation)` atomically persists; mismatched revision → conflict, no partial write | **IMPLEMENTED** | `commit_mutation`; arms: `Conflict{}` before any write; fixtures `store-conflict` |
| A successful commit returns its revision; `read(revision)` provides a coherent snapshot | **IMPLEMENTED (model)** | revisions returned by `Committed{rev}`; a coherent `read` is host storage (**ADAPTER**) |
| Revisions are strictly increasing local U64 values | **IMPLEMENTED** | checked `U64.add(+1)`; equality-based compare via `u64_eq`; persistence of order is host |
| An ambiguous storage result is resolved by reading the mutation's stable idempotency key, never by assuming failure | **IMPLEMENTED** | `getMutation(key)`: `Saved{rev}` | `Absent{}`; only `Absent` permits repetition — fixtures `store-get-saved` / `store-get-absent` |
| A memory adapter declares `durability: volatile`; MUST NOT advertise restart recovery | **ADAPTER** | durability declarations are host; this module never claims restart recovery |
| `Projector.apply` commits projection and checkpoint together | **ADAPTER** | projection is host |
| Retention MUST preserve unresolved work, current source fences, paid obligations | **ADAPTER** | host storage |
| `ActionPort.request(intent)` — observing/verifying MUST NOT automatically sign/pay/broadcast | **IMPLEMENTED (absence)** | no action machinery exists anywhere in this module |
| Common errors: invalid, unsupported, unauthorized, conflict, equivocation, limited, unavailable, expired, reset-required, cancelled, context-changed | **IMPLEMENTED (typed subset)** | `CommitOutcome` carries committed/replayed/conflict/equivocation/limited; coverage status `limited`; `OutputKnowledgeError` carries typed rejections; retryability is explicit by construction |
| Retryability is explicit; budget exhaustion is never reported as invalid cryptographic evidence | **IMPLEMENTED** | `Limited{}` is a distinct outcome, never an evidence verdict |
| Scheduling across sources MUST prevent starvation | **ADAPTER** | host |
| Limits: max batch bytes/observations/pending bytes/concurrency/dependency work/retention/deadline; configuration finite and validated before opening | **ADAPTER** | this module enforces no limits (**A8**) |
| Verification failures are isolated per candidate | **GAP G5** | verification absent |
| Cancellation releases resources and prevents further publication | **ADAPTER** | host cancellation machinery |
| Conformance (§7): two independent source adapters + restart-capable store; duplicate receipts; two hosts one output; bad evidence then valid; alternate proofs; aggregate target selection; unrelated withdrawal; verified spend and successor in one revision; conflicting spends; context changes during verification; projection failure/rebuild; queue overflow; cancellation; restart; account switching; missing dependencies; cursor advance only after durable work exists | **GAP G9** | runtime qualification is out of scope; fixture lanes pin only the pure transitions |
| A volatile implementation may claim the narrower port conformance | **ADAPTER** | host claims |
| Existing SDK exports, BEEF formats, wallet calls, domain token formats remain unchanged | **IMPLEMENTED (absence)** | no existing export is altered; this module adds new types only |

### 2.4 BRC-192 §8–§10 — Structural ports and reconciliation

| Clause (source) | Status | Where / note |
|---|---|---|
| `Chain{network, genesisHash}`; outpoint equality compares both chain fields; genesis hash separates like-named chains | **IMPLEMENTED** | typed; `chain_eq`; fixtures `outpoint-eq-*` |
| `ChainView` (id, chain, tipHash, tipHeight, medianTimePast, chainPolicyDigest) | **GAP G6** | chain view is verifier context; absent |
| `VerificationContext` (id, partition, generation, view, policyDigest, now, limits) | **GAP G5** | absent |
| `Provenance` (partition, generation, adapter, scope, authentication brc103\|configured-transport, peer, receivedAt) | **IMPLEMENTED** | typed; peer/adapter strings carried opaquely |
| `EvidenceCandidate` (chain, evidence, variantId) | **GAP G5** | absent |
| `TransactionFact{chain, txid, rawTransaction, factId}` | **GAP G5** | absent |
| `VerificationResult` (six statuses) | **GAP G5** | absent |
| `Currentness` — `expiresAt` honored; `origin` local or source-with-scope | **IMPLEMENTED** | `Currentness`, `CurrentOrigin`; gates above |
| `SourceGroup{id, sequence, observations}`; within a group, observations retain the provider's committed array order | **IMPLEMENTED** | typed; `apply_membership_to_entries` folds in array order |
| A finite source maps its entire response to one group unless declared rules provide independent boundaries; its `sequence` is zero | **IMPLEMENTED** | `batch_structure_ok` + `finite_groups_zero`; fixture `finite-nonzero-sequence` |
| `SourceBatch{provenance, groups, coverage, checkpoint?}` | **IMPLEMENTED** | typed |
| `Coverage{scope, phase, status, through?, highWater?}`; phase snapshot\|live\|finite; status partial\|complete\|reset-required\|unavailable\|limited | **IMPLEMENTED** | enums |
| A durable checkpoint follows BRC-193 | **DEPENDENCY** | **G7** |
| `Mutation` union (receive/accept/reconcile/invalidate/context) | **GAP G2** | the bodies are not typed here; the commit contract models key/body bytes only |
| `Mutation` key is `digest("knowledge-mutation", body)` | **DEPENDENCY** | digest computation host |
| `commit` compares the expected **received** revision | **IMPLEMENTED** | `commit_mutation` |
| Replay lookup precedes revision comparison; same key/body returns the saved revisions; different bytes for an existing key are equivocation | **IMPLEMENTED** | find-then-compare order; fixtures `store-replay`, `store-equivocation` |
| Every successful new mutation increments received; accepted increments only for a whole accepted group or a local reconciliation/invalidation/context/expiry event | **IMPLEMENTED** | checked arithmetic; kind-driven accepted increment; overflow → `Limited{}` before any write |
| Robustness: overflow is `limited` before any mutation; requires a new explicit store generation/reset | **IMPLEMENTED (limit half)** | `Limited{}` outcome; a fresh store generation/reset is the host's |
| `AcceptedInput`, `Projection`, `ReconciledState`, `ReconciledTransaction`, `SourceMembership` | **GAP G2** | section-10 and projection machinery are out of scope |
| The trusted adapter checks the **entire** scope of every observation against its established session, including coverage and batch scope | **IMPLEMENTED** | `validate_batch` — provenance, coverage and every observation; fixtures `bad-scope-*` |
| Remote `assessment-invalidated` only invalidates source-origin assessments with matching complete scope and contextId | **GAP G4/G5** | assessment invalidation semantics against remote sources is verification-adjacent; not modeled |
| A locally authorized context change computes affected assessment IDs from view/policy and emits one atomic invalidation | **ADAPTER** | host invalidation orchestration |
| `proposal-state` and `proposal-remove` are provider assertions, never fabricate a SignedProposal | **GAP G4** | BRC-194 kinds not carried |
| `commit` replays by idempotency key; a lost commit result resolves by reading `getMutation(key)` (committed/absent/unavailable); only absent permits repeating | **IMPLEMENTED** | `get_mutation`; fixtures `store-get-saved`, `store-get-absent` |
| `read(acceptedRevision)` returns AcceptedInput or revision-unavailable | **GAP G2** | AcceptedInput absent |
| Projector inputs are sorted by UTF-8 bytes of JCS(scope), then UTF-8 observation ID; facts by chain/txid; assessments by ID; identical facts collapse by fact ID; conflicting claims are passed together, never resolved by arrival | **IMPLEMENTED (ordering half)** | `pairs_sorted` over caller-supplied (key, id) byte pairs; collapsing is host composition; the module contains **no** order-based claim collapse (**A7**) |
| Projection inputs sorted by JCS bytes | **DEPENDENCY** | JCS computation host |
| `watch(afterRevision)` provides ordered coherent changes or reset-required | **ADAPTER** | host storage |
| Receipt, acceptance and projection revisions are separate progress indicators | **IMPLEMENTED (model)** | two-word `received`/`accepted` in `StoreRevision`; projection revision is host |
| Expiry scheduler publishes local invalidation at the expiry boundary even with no incoming data; reads evaluate the clock | **ADAPTER** | host scheduler and reads; `expired` gate provided for both |
| Deterministic spend reconciliation (§10): transaction history and state (§10.1), first-seen/readyAt (§10.2), finality and BIP replacement (§10.3), selection and chain overrides (§10.4) | **GAP G1** | the entire algorithmic machinery is absent; largest omission in this bead |
| §10.5 Membership and durable ports: output/withdraw/re-entry order is per source generation and sequence, not Bitcoin transaction order | **IMPLEMENTED** | the membership machine |
| For BRC-193, a completed snapshot seeds that source at W; live groups strictly after W change that seed; processing ascending; stale replay cannot undo a later withdraw/re-entry; verification cannot change that order | **IMPLEMENTED (order)** | ascending sequences; stale replay no-op (`StaleReplay{}`); verification ordering does not exist; the seed-at-W rule is **DEPENDENCY** (BRC-193) |
| A source reset stages a new snapshot generation; publication swaps that source's membership only after completion, fences late work from the old generation | **IMPLEMENTED** | `stage_snapshot` / `apply_pending_group` / `publish_snapshot`; generation fence fixtures |
| Finite adapters serialize their own refresh generations and never infer a chain spend from absence | **IMPLEMENTED** | finite sequence gate; nothing infers spends from absence anywhere |
| Membership and transaction-derived currentness remain separate | **IMPLEMENTED** | separate records, separate machines |
| A later source re-entry for an already-spent output makes that source's assertion present again; it does not make the output unspent | **IMPLEMENTED** | `membership-reentry` fixture and law; no rule promotes membership to currentness |
| A withdrawal removes only that source's assertion, not the transaction fact, spend edge, or another source's membership | **IMPLEMENTED** | `apply_membership_to_entries` alters one source's entry only |
| Transaction reference reconciliation and accepted-chain overrides | **GAP G1** | section 10 out of scope |
| Projection failure leaves its checkpoint unchanged and reports lag/staleness | **ADAPTER** | host projection |

### 2.5 Cross-cutting requirements

| Clause | Status | Where / note |
|---|---|---|
| Parsing signed bytes never proves authentication | **IMPLEMENTED (absence)** | no signature/hash/PoW check exists anywhere; ports report `Unavailable{}` |
| Exact input consumption for structured bytes | **IMPLEMENTED** | no structured bytes are parsed here; typed records only (nothing partial exists) |
| No bounds on statement/message size enforced here | **ADAPTER** | limits are policy (**A8**); no size/count gate exists |
| Explicit ports with typed unavailable results (never booleans) | **IMPLEMENTED** | `network_port_availability` / `storage_port_availability` / `verification_port_availability`; `needed_backend_result` |
| BEEF/SPV assembly of asserted targets | **DEPENDENCY** | `pkgs/transactions/beef_validate.bend` owns BEEF; assembly is the verifier's |
| Checked two-word amounts/ids everywhere | **IMPLEMENTED** | `U64.U64` / `U32`; no protocol magnitudes as Nat anywhere |
| Deterministic emission where specified | **IMPLEMENTED** | none specified here beyond section ordering; module carries records only |
| The display form `<txid>.<vout>` for outpoints | **ADAPTER** | host text framing |
| Refusal code taxonomy: BRC-192's common errors (invalid/unsupported/unauthorized/conflict/equivocation/limited/unavailable/expired/reset-required/cancelled/context-changed) vs this module's typed rejections | **AMBIGUITY A5** | the module's taxonomy (`BadScope{}`, `OutOfOrder{}`, `StaleGeneration{}`, `NoPendingSnapshot{}`, `WrongKind{}`, `CommitOutcome{Committed, Replayed, Conflict, Equivocation, Limited}`, coverage statuses) maps onto the common-error set; refusal strength is preserved; the mapping is recorded here (**A5**) |

## 3. Laws, proofs, fixtures

Laws in `LAWS.bend` (block `bsv-plan-cat-output-knowledge`), proofs in
`PROOF.bend` (`{==}` against Base):

| Law | What it pins |
|---|---|
| `bsv_plan_cat_output_knowledge_validate_batch_fixture` | the cited well-formed batch passes |
| `bsv_plan_cat_output_knowledge_bad_scope_provenance_fixture` | provenance scope ≠ session → `BadScope{}` |
| `bsv_plan_cat_output_knowledge_bad_scope_coverage_fixture` | coverage scope ≠ session → `BadScope{}` |
| `bsv_plan_cat_output_knowledge_bad_scope_observation_fixture` | an observation outside the scope refuses the whole batch |
| `bsv_plan_cat_output_knowledge_finite_nonzero_sequence_fixture` | finite phase ⇒ sequence 0 |
| `bsv_plan_cat_output_knowledge_groups_not_ascending_fixture` | groups strictly ascending |
| `bsv_plan_cat_output_knowledge_apply_output_fixture` | output event inserts the present entry atomically |
| `bsv_plan_cat_output_knowledge_apply_withdraw_fixture` | withdraw flips that entry to absent |
| `bsv_plan_cat_output_knowledge_apply_reentry_fixture` | re-entry makes the source assertion present again |
| `bsv_plan_cat_output_knowledge_stale_replay_fixture` | re-applying an old group is a no-op replay |
| `bsv_plan_cat_output_knowledge_pending_fence_fixture` | old-generation events are fenced during a staged snapshot |
| `bsv_plan_cat_output_knowledge_stage_snapshot_fixture` | staging a snapshot generation resets through=0 and stages Nil entries |
| `bsv_plan_cat_output_knowledge_apply_pending_fixture` | staged entries change nothing published until publication |
| `bsv_plan_cat_output_knowledge_snapshot_publish_fixture` | publication swaps the membership atomically and advances the generation |
| `bsv_plan_cat_output_knowledge_equivocation_fixture` | same key, different observation bytes → equivocation |
| `bsv_plan_cat_output_knowledge_dedup_identical_fixture` | identical replay → no equivocation |
| `bsv_plan_cat_output_knowledge_distinct_key_not_equivocation_fixture` | different ids are never equivocation |
| `bsv_plan_cat_output_knowledge_pairs_sorted_fixture` | byte-pair ascending order passes |
| `bsv_plan_cat_output_knowledge_pairs_not_sorted_fixture` | descending pairs refused |
| `bsv_plan_cat_output_knowledge_expired_boundary_fixture` | exclusive expiry boundary (now == expiresAt ⇒ expired) |
| `bsv_plan_cat_output_knowledge_not_expired_fixture` | now < expiresAt ⇒ not expired |
| `bsv_plan_cat_output_knowledge_spent_without_evidence_rejected_fixture` | `Spent` without evidenceIds refused |
| `bsv_plan_cat_output_knowledge_needed_backend_fixture` | explicit dependency failure, never a boolean |
| `bsv_plan_cat_output_knowledge_port_unavailable_fixture` | the ports report `Unavailable{}` |

**36/36 fixtures PASS under both backends**: interpreter (`--backend interpreter`,
exit 0; `cache_hit=false`; `run_seconds≈6.5`; `peak_rss_kb≈680 MB`) and
native (`--backend native`, `cache_hit=false`; `compiler_seconds≈28.2`;
`run_seconds≈0.32`; `peak_rss_kb≈10,208`; `native_threads=1`, `exit_code=0`).
**Both backends are recorded; the interpreter result is not relabeled native.**

| Proofs | `PROOF.bend`, block `bsv-plan-cat-output-knowledge` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/output-knowledge/contract_fixtures.jsonl` | runner `conformance/output_knowledge_contract_runner.bend` |
| Generator | `conformance/fixtures/output-knowledge/generate_contract_fixtures.py` | deterministic; provenance per lane |

Verification receipts (this candidate state):
- `bend pkgs/protocols/output_knowledge.bend --check-only` → **ALL PROOFS CHECK** (exit 0).
- Targeted law-group probes `bend .scratch/proof_groups/group_60_proof.bend --check-only` → **ALL PROOFS CHECK** (exit 0; 25 laws) and
  `bend .scratch/proof_groups/group_61_proof.bend --check-only` → **ALL PROOFS CHECK** (exit 0; 23 laws; both groups hold the new `bsv_plan_cat_output_knowledge_*` laws — the 24-law block split across the group boundary). 62 groups emitted total (`scripts/proof_groups.py --emit-only`; 1,525 laws total).
- Direct runner batch: **RESULT ok** (36/36).
- No existing law weakened or deleted; `LAWS.bend`/`PROOF.bend` only appended to (CRLF preserved).
- Full global gate (`bend PROOF.bend` → ALL PROOFS CHECK + module loop) is the batch-of-5 obligation and was **not** run here; recorded honestly as pending.
- Native backend passed at face value (see above); no interpreter result was relabeled native.

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | §10 deterministic spend reconciliation: transaction history/state (§10.1), first-seen/readyAt computation (§10.2), exact finality and the BIP-68 replacement predicate (§10.3), selection with accepted-chain overrides and the two-pass rebuild (§10.4) | the entire algorithmic surface is absent by design; membership order (§10.5) is present; no first-seen machinery, finality context, or spend selection exists here |
| G2 | The `Mutation` bodies (receive/accept/reconcile/invalidate/context); `AcceptedInput`, `Projection`, `ReconciledState`, `ReconciledTransaction`, `SourceMembership` as the spec types them | the commit contract models key/body bytes and revisions, not body semantics; reconciler and projector are host; the MembershipEntry record is a module-local stand-in (**A2**) |
| G3 | Equivocation quarantine ("bounded quarantine"; invalidate continuity; require recovery) | no bound model exists anywhere in this module; equivocation is detected (`is_equivocation`), nothing quarantines |
| G4 | BRC-194 proposal kinds (proposal/proposal-state/proposal-remove) and proposal payload validation | this boundary carries output/spend/withdraw/assessment-invalidated only; proposals are a different catalog bead's surface |
| G5 | The verification surface: `VerificationContext`, `VerificationResult`, `EvidenceCandidate`, `TransactionFact`, `ChainView`, proof/SPV assembly of asserted targets (transitively required for aggregate-target selection and poisoning rules) | verification delegates to the BEEF/SPV boundaries; ports report `Unavailable{}` |
| G6 | `ChainView` (tipHash, tipHeight, medianTimePast, chainPolicyDigest) and everything derived from it | chain view is verifier context; absent |
| G7 | BRC-193 durable source checkpoints (snapshot seeding at W, `replayUntil` enforcement) | BRC-193 is not this bead's scope; live groups are ascending and stale-replay-safe; the seed-at-W rule is unmodeled |
| G8 | BRC-77 signature verification of signed packet objects; `Extensions`/`critical` handling; base64 canonical padding enforcement; identity point-on-curve validation | cryptographic and representation machinery is host scope; ports report `Unavailable{}` |
| G9 | §7 conformance: two independent source adapters + restart-capable store exercised as a runtime qualification suite | no runtime exists here; fixtures pin only the pure transitions |
| G10 | Whole-BRC conformance | sections 3, 4 (ports), 5, 7 and 10 of BRC-192 are absent; this ledger claims the event/revision/membership halves only |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | The four carrying kinds are output/spend/withdraw/assessment-invalidated only; proposal*/BRC-194 kinds are unrepresentable here; a proposal observation cannot be constructed in this boundary | module types; this row; **G4** |
| A2 | `MembershipEntry` is a module-local record standing in for the spec's `SourceMembership` shape (per-outpoint per-source: present, generation, sequence, observationId); name mapping recorded; withdrawal of an unseen outpoint records a `present:false` tombstone so re-entry order survives | module; this row |
| A3 | Typed record equality is used as the typed proxy for normalized observation-byte equality (RFC 8785); the host MUST compare decoded bytes at the boundary; JCS computation and canonical equality are **DEPENDENCY** | `observation_eq`; this row |
| A4 | Trusted-provenance binding: receipt time, partition, adapter identity and peer evidence exist only on `Provenance`; no payload constructor can set them | module structure; this row |
| A5 | Refusal code taxonomy: BRC-192's common errors map onto this module's taxonomy (`BadScope{}`, `OutOfOrder{}`, `StaleGeneration{}`, `NoPendingSnapshot{}`, `WrongKind{}`; `CommitOutcome{Committed, Replayed, Conflict, Equivocation, Limited}`; coverage statuses) — refusal strength is preserved; there is no `ERR_*` vocabulary here | §2.5 row; this row |
| A6 | No bounds are enforced anywhere here (batch bytes, observation counts, queue depth, deadlines, retention): limits are adapter policy; nothing in this module errors on size or count | **A8** in text; this row |
| A7 | `pairs_sorted` checks only byte order of caller-supplied (key, id) pairs; it never computes JCS, never collapses identical fact keys, never orders by arrival | module; §2.4 row |
| A8 | The ts-stack package `packages/application/output-knowledge` was read for orientation only; local BRC text is authoritative; no code was ported; TS behavior that diverges from the BRC text was not adopted | this row |
| A9 | `apply_pending_group` permits staged groups with sequence 0 and strictly ascending sequences (the snapshot's own numbering); the published `through` is untouched by staging | module; fixtures; this row |
| A10 | `is_membership_kind` classifies envelope-free event kinds; `AssessmentInvalidatedKind` is deliberately not a membership event (it carries no membership effect) | module; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| Session chain | `network="bsv"`, genesis `0x11` × 32 |
| Distinct-chain example | same network, genesis `0x12` × 32 (outpoint genesis mismatch) |
| Scope | provider `host-a`, service `service-a`, queryDigest `0x22` × 32, rulesDigest `0x33` × 32, access `partition`, epoch `epoch-1` |
| Mutated scopes | `host-b` (provenance and coverage mismatch), `service-b` (observation mismatch) |
| Outpoint / evidence | txid `0x44` × 32, outputIndex 7; genesis `0x11` |
| Output observation | id `obs-1`, payload output (evidence bytes `[1, 2, 3]`); re-entry uses the same outpoint with ascending sequence |
| Withdraw observation | id `obs-2`, same outpoint, reason `superseded` |
| Store keys/bodies | key `0x07` × 32 / key `0x08` × 32; bodies `[9,9,9]`, `[10,10]` |
| Store revisions | `received` increments per commit; `accepted` increments only for accept-kind; overflow at `U64 = 2^64−1` |
| Currentness | state `reported-unspent` with `origin=source` + expiry `2000`; `spent` with and without evidenceIds |
| Projector pairs | `[1,9]`, `[2,9]`, `[2,10]` ascending vs descending |
| Time | `now`/`expiresAt` are the literal `1999`/`2000` at the exclusive boundary |
| Rejections | provenance/coverage/observation scope mismatch; finite with sequence ≠ 0; non-ascending groups; generation fence (retired and pending) |
| Port availability | `Unavailable{}`; backend `MissingDependency{}` |

## 7. Base decisions

| Decision | Effect |
|---|---|
| The module models records and pure transitions only; it contains no IO, hashing or storage | every external effect is an explicit port or an ADAPTER |
| The commit/replay contract is pure and total; every input produces exactly one outcome | no partial writes; replay-before-compare follows the spec's order exactly |
| Membership entries are a single source's view; nothing merges identities across sources | two source adapters never share an entry; re-entry is per source |
| Staged snapshot entries are invisible until publication | the published membership cannot observe a half-staged snapshot |
| Old-generation events are fenced during staging and after publication | replayed history cannot corrupt the new generation's seed |
| Non-empty observation groups with a wrong kind refuse atomically before any entry changes | all-or-nothing groups; no partial membership application |
| `CommitOutcome` is always returned with the resulting `StoreState` (or the unchanged one) | callers never guess whether a write happened |
| Wire bytes are never invented; typed records only; text framing is host | no format was invented where the BRC names none |
| `U64.U64` two-word magnitudes everywhere; no protocol magnitude is ever a Nat | overflow is a value, not a wrap |
| `is_equivocation` requires both same key and different content | identical replays never raise equivocation |
