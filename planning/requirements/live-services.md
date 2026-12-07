# Live services — requirements ledger

Bead: `bsv-plan-cat-live-services` (Batch IX, worker lane). Contract module:
`pkgs/protocols/live_services.bend`. Fixture suite:
`conformance/fixtures/live-services/contract_fixtures.jsonl` (103 lanes; generated
by `generate_contract_fixtures.py`; executed through `scripts/conformance.py`
with `conformance/live_services_contract_runner.bend`).

**Backend record (honestly executed on this host, 2026-11-19).**
`--backend interpreter`: **103/103 PASS**, report `.scratch/live-services-report.json`,
run 19.06 s, peak RSS ≈ 1.34 GiB, `compiler_seconds = 0.0`
(clang not found by the harness inside WSL), exit 0.
`--backend native`: **FAILED — "the machine stack overflowed (a deep recursion, or a
literal too large to expand)", exit code 1** (compile failure; run never executed).
This is the documented Bend 2.0.40 native-emission class for large contract runners
on this host; the interpreter backend is the accepted evidence. This is NOT relabeled
as native success, and the beads 1–2 native passes remain theirs alone.
`kernel_checked = 0`. Module `bend pkgs/protocols/live_services.bend --check-only`:
**ALL PROOFS CHECK**. Changed proof groups (`scripts/proof_groups.py --emit-only
--out-dir .scratch/proof_groups`): `group_67` ALL PROOFS CHECK (3.55 s),
`group_68` ALL PROOFS CHECK (0.46 s). Module loop: 114 modules, 0 failures.

**Coverage statement.** Clause-level coverage for BRC-193 (Incremental Lookup and
Resumable Live Results), BRC-199 (SHIP and SLAP Root-Host Output Eviction
Coordination), BRC-211 (Signed On-Chain Reachability Manifest) and BRC-257
(Proving Service for Bitcoin Native Tokens and 1Sat Ordinals), exactly as far as the
named contract boundary goes. **Contract coverage is not whole-BRC conformance.**
Every normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/live_services.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with the
  resolution chosen.

Fixture provenance: expectations chosen from the pinned BRC clauses (the 16-128 ASCII
request-ID rule, the componentwise-minimum effective limits, the 4 MiB / 1024 / 25000 ms
profile maxima, the 86400-second eviction margin, the strictly increasing
(service,txid,outputIndex) target/blocker orders, the decisionId-iff-applied and
affectedDecisionIds nonempty-iff-applied rules, the six pinned kinds and their ranks,
the seq floor rule at equal-to-floor, the `shape` of `brc-reachability-v1`, the
u8-prefixed proof-type context, the 1Sat claim byte layout and its strict
ascending-vout link order) or from host-port semantics (`unavailable`). None were
taken from implementation output. `ts-stack` overlays sources were consulted ONLY as a
cross-check; no undocumented behavior was copied over a pinned clause.

Cross-cutting decisions:

- **Digests and signatures.** The BRC-199 request and advertisement and the
  BRC-211 manifest are recomputed from their canonical signed representations.
  The BRC-199 decision digest and corresponding signed result remain open.
- **BEEF and SPV.** The BRC-199 spent and advertisement paths and BRC-257
  step lookup path verify the package under a supplied chain view and policy.
- **Step proofs.** SP1 Groth16 verification (BRC-252 section 4) remains a typed
  unavailable dependency.
- **Clock and storage.** New BRC-199 decisions check a supplied clock. The
  adapter provides the clock, exact replay lookup and storage effects.
- **Wire decoding.** BRC-211 decodes and canonicalizes token JSON in Bend.
  BRC-199 signatures verify over a decoded, closed typed request body.

## BRC-193 (Incremental Lookup and Resumable Live Results)

### Scope and capability (§1)

| Clause | Assignment | Notes |
|---|---|---|
| Profile `https://bsv.brc.dev/overlays/0193#lookup-live-v1`; supporting it requires both incremental snapshots and live replay; a finite-only service MUST NOT advertise it | IMPLEMENTED (noted) / ADAPTER | The profile identifier is carried by the caller; no advertisement is minted here (see 0194 manifest rows in bead 4's ledger for the capability path). |
| The provider binds every session to its identity, chain, lookup service, query, rules, access scope and epoch; `Scope` representation is defined by BRC-192; `provider` is the authenticated identity key or the exact HTTPS origin for an explicitly unauthenticated public service | ADAPTER (server state) | Session binding is provider state; this boundary carries `scope` opaquely and never interprets it. |
| This version serves public or access-controlled, uncharged queries; MUST NOT charge per poll or silently invoke a payment agent; Private paid acquisitions use BRC-195 | IMPLEMENTED (noted) | Payment middleware classification is an HTTP/admission duty; nothing here charges. |
| Version 1 uses complete response bodies; HTTP requires an explicitly configured local development transport; never HTTP in production | ADAPTER (transport) | Local-HTTP exception is caller configuration, never an advertisement. |
| TLS is required in production | ADAPTER / noted | Transport. |

### Messages and endpoints (§2)

| Clause | Assignment | Notes |
|---|---|---|
| All requests are POST, `Content-Type: application/json`, `Cache-Control: no-store`, version-1 body; suffixes appended to the advertised base URL path without dropping it; redirects not auto-followed | ADAPTER (HTTP) | HTTP routing is host behavior. |
| `/overlay/v1/lookup/open` accepts `{version:1, requestId, service, query, requiredRulesDigest?, limits:{maxBytes, maxObservations, waitMs}, extensions?, critical?}` | IMPLEMENTED | `LookupOpen` models the pinned members; `query` is `unknown` and is carried opaquely (`query` bytes, no structural check); `requiredRulesDigest` Hex32 optional; `extensions`/`critical` not modeled (no extension assessment exists at this boundary; see BRC-192 row). |
| `/overlay/v1/lookup/read` accepts `Read = {version, session, cursor, limits}` | IMPLEMENTED | `LookupRead`; fixtures `read-ok`, `read-rej-*`. |
| `/overlay/v1/lookup/close` accepts `Close = {version:1, session}` and returns `{version:1, closed:true}`; idempotent for the same principal | IMPLEMENTED (shape) / ADAPTER (response) | `CloseBody` shape-checked; the `{closed:true}` response is host behavior. |
| Session/cursor identifiers are opaque, unguessable, at most 1024 UTF-8 bytes, scoped to the principal or anonymous session capability | IMPLEMENTED (bound) / ADAPTER (unguessability) | `session_ok`/`cursor_ok` enforce 1..1024 bytes printable; unguessability (≥128 bits) is not machine-checkable — the request-ID entropy rule below. |
| A session ID is not authority to impersonate an authenticated principal | ADAPTER (noted) | Authorization is checked per request (§5) — ADAPTER. |
| Open request IDs are stable retry identifiers, 16–128 ASCII letters, digits, `_` or `-`, with at least 128 bits of randomly generated entropy | IMPLEMENTED (shape) / ADAPTER (entropy) | `request_id_ok` enforces 16–128 bytes from `[A-Za-z0-9_-]`; fixtures `open-ok`, `open-rej-request-id-{short,charset,long}`; entropies is not machine-checkable (generation duty — ADAPTER). |
| Same principal and request ID with changed open parameters is `conflict` | ADAPTER (store) | Idempotency keyed storage; not at this boundary. |
| `Batch` shape: `{version, session, scope, phase:'snapshot'|'live', groups, cursor, snapshotComplete, through, highWater, expiresAt, replayUntil, limits}` | IMPLEMENTED | `BatchRecord`; fixtures `batch-ok`, `batch-ok-live`, `batch-rej-*`; laws `bsv_plan_cat_live_services_batch_ok`/`_rej_through_gt`. |
| `queryDigest = digest("lookup-query", {service, query})`; a requested unequal rulesDigest fails before opening; `epoch` changes when continuity or access semantics cannot be preserved | GAP (digest) / ADAPTER | JCS digest carried opaquely; rules rotation is a provider duty. |
| Effective limits are the componentwise minimum of request, provider and profile limits | IMPLEMENTED | `effective_limits`; fixture `limits-min`; law `bsv_plan_cat_live_services_effective_limits`. |
| Every limit is positive except `waitMs`, which can be zero | IMPLEMENTED | `limits_positive_bool` (waitMs unconstrained); fixtures `open-ok-wait-zero`, `open-rej-limits-{bytes,observations}-zero`. |
| Profile maxima are 4 MiB complete response body, 1024 observations and 25000 ms wait; requests exceeding maxima are clamped and the result is returned | IMPLEMENTED | `clamp_profile` (4 MiB = 4194304, 1024, 25000); fixture `limits-clamp`; law `bsv_plan_cat_live_services_clamp_profile`. |
| A provider MUST support at least a 64 KiB response allowance, 1 observation and immediate reads; this minimum allowance does not promise every possible group fits it | GAP (provider config) | Provider-side configuration fact; not a client boundary check. Noted. |
| A client whose byte limit cannot hold the envelope or next whole group gets the bounded `limited` response specified in §8, not a truncated group; it can explicitly raise its limit or use another service; no hidden payload download occurs outside these budgets | ADAPTER (client) / GAP | Client behavior over the §8 `limited` error bound (not implemented here; see §8 rows). |
| `query: unknown` — object members are not constrained beyond the pinned members | IMPLEMENTED (opaque) | `query` is opaque bytes; no structural or schema check anywhere in this module; digest decides legality (provider duty). |
| `Group` = `{id, sequence, observations}`; observation IDs stable per retained session; sequence is U64 | IMPLEMENTED | `GroupRecord`; fixtures `group-ok`; law `bsv_plan_cat_live_services_group_ok`. |

### Snapshot and live boundary (§3)

| Clause | Assignment | Notes |
|---|---|---|
| On open, provider atomically establishes an immutable query snapshot S and log watermark W; every visible mutation through W is in S; every relevant mutation after W is recoverable from the retained log | ADAPTER (storage) | MMVCC/versioned-index construction is server work. |
| Snapshot groups are emitted in a deterministic provider-defined order fixed for the session | ADAPTER (provider) | Ordering policy is provider-side. |
| Until the last snapshot batch, `snapshotComplete=false`, `phase=snapshot`, `through=W`; the last snapshot batch sets `snapshotComplete=true` with `phase=snapshot`; its cursor starts replay strictly after W; the following response has `phase=live` | IMPLEMENTED (carrier) / ADAPTER (boundary) | `phase` enum and `snapshot_complete` carried; the snapshot boundary transition is a provider protocol action (not enforced by this record layer); noted. |
| Snapshot group and observation IDs are stable for the retained session and occupy a session-specific namespace disjoint from live IDs; snapshot group sequence is W | ADAPTER (provider namespace) | Provider ID policy. |
| Live groups have stable IDs within the epoch and are delivered in strictly increasing provider log order | IMPLEMENTED (invariant) / ADAPTER (delivery) | `sequence_increases` (strictly increasing by `sequence`, lexicographic over the list); fixtures `sequence-increases-ok`/`-rej`; law `bsv_plan_cat_live_services_sequence_increases[_reject]`. |
| `through` is the highest examined provider sequence, including irrelevant records skipped by this query; `highWater` is the highest committed sequence known when building the response; both U64; `through <= highWater`; during a snapshot `through=W`; during live replay `through` never decreases | IMPLEMENTED | `high_water_ok` enforces `through <= highWater` (fixture `batch-rej-through-gt-highwater`; law `bsv_plan_cat_live_services_batch_rej_through_gt`); the never-decreases rule is a client-check across batches (not part of a single record, noted). |
| Sequence gaps do not by themselves signify missing query results | IMPLEMENTED (noted) | No surfacing of gaps anywhere. |
| Each committed domain change group is indivisible; a spent listing removal and its replacement cannot be exposed as two separately committed client revisions; groups may span multiple topics only when the provider's declared rules promise that scope | ADAPTER (provider) / noted | No group-spanning logic in this boundary. |
| Membership transitions are query-specific; entering → `output`, leaving → `withdraw`; a relevant actual spend can add `spend` evidence; a changed context produces a new `output`; provider MUST describe all query membership changes its rules promise, including expiry and local eviction; an expired row MUST NOT disappear silently | ADAPTER (provider projection) | Projection/rule promise behavior; not at this boundary. |
| A chain-view reset is either a coherent invalidation/reassessment group or `reset-required`; it is not silently represented as a confirmed spend | ADAPTER (chain view) / DEPENDENCY (0224/BRC-192) | Chain-view reconciliation is §9 + BRC-192 §10 territory — GAP as far as this boundary is concerned. |

### Durability, retry and cursor meaning (§4)

| Clause | Assignment | Notes |
|---|---|---|
| The cursor returned by a batch denotes the position immediately after that batch; a client MUST durably record all observations (or bounded pending work for them) and their source checkpoint in one local commit before using that cursor; successful receipt alone is insufficient; a corrupt/unauthenticated batch is not committed locally; there is no provider acknowledgement in this read-only cursor protocol | ADAPTER (client) | Client-side commit discipline; not a server/record concern at this boundary. |
| Multiple cursors MUST NOT be advanced concurrently for one client session branch | ADAPTER (client) / noted | Client bookkeeping. |
| Read is non-destructive; repeating the same `(session,cursor)` is permitted and MUST NOT skip a relevant group; nonempty committed result/snapshot page is replay-stable for the retained session (IDs and contents cannot change) | ADAPTER (provider) | Retention behavior. |
| `expiresAt` is session expiry; `replayUntil` is the provider's promised retention deadline for the returned cursor; neither may exceed what the provider can actually retain; reads made before both deadlines, under unchanged authorization, MUST resume or report an operational failure; they cannot deliberately discard promised history; version 1 uses fixed deadlines established at open, does not extend them on activity | IMPLEMENTED (arithmetic) / ADAPTER (retention) | `expiresAt`/`replayUntil` fields present and shape-checked (`replay_until >= expires_at`); checked arithmetic `T + sessionSeconds` / `expiresAt + replaySeconds` in `batch_deadlines` (laws `bsv_plan_cat_live_services_deadlines`/`_overflow`); promise retention is provider policy (ADAPTER). |
| Storage loss or epoch discontinuity produces `reset-required`, never an empty successful stream | ADAPTER (store) | Storage duty; uncertainty GAP as respects this boundary. |
| A long poll returns promptly after an eligible committed group or at the selected wait bound; at timeout it returns an empty live batch with coherent watermarks; concurrent writes MUST wake the waiter without a scan/register race | ADAPTER (concurrency) | Waiter machinery is provider implementation work. |
| Disconnect and cancellation release the waiter; they do not consume events; a durable restart retains the epoch/log or forces reset; internal overlay propagation outboxes alone do not meet this contract | ADAPTER (lifecycle) | Not at this boundary. |

### Reset, authorization and source adapters (§5)

| Clause | Assignment | Notes |
|---|---|---|
| An expired cursor, lost snapshot, changed query/rules, lost log interval or incompatible epoch returns `reset-required`; the client opens a new snapshot and reconciles source membership with a new generation; old records may remain visibly stale while replacement is incomplete; after the replacement snapshot is complete, remove only that source's unseen memberships in one coherent revision | ADAPTER (client/provider) / GAP | Reset reconciliation is a streaming engine (see §9); explicitly not implemented at this boundary. |
| Authorization is checked on every request and immediately before serializing each batch; revocation terminates the session with `unauthorized` and invalidates its cursors; renewing credentials can retain a session only if the evaluated access scope is identical; widening/narrowing requires a new epoch/snapshot | ADAPTER (auth/policy) | Authorization is per-request policy evaluation, provider-side; noted. |
| Permission widening that changes query results requires a new epoch/snapshot; log retention is not permission to disclose past private rows after revocation | ADAPTER (policy) / noted | No disclosure decisions at this boundary. |
| Overlay Express integrations use optional lookup/source companions that create a consistent snapshot, read bounded pages, retain coherent mutations, wait for changes; existing `LookupService.lookup()` implementations remain valid finite services; a finite adapter MAY supply a finite adapter but MUST NOT claim this profile without the snapshot/log boundary | ADAPTER (host code) / noted | Host integration duty. |
| Database drivers must propagate cancellation and bound hydration rather than assembling the entire formula or BEEF set before emitting the first batch | ADAPTER (drivers) | Not at this boundary. |

### Errors and compatibility (§6)

| Clause | Assignment | Notes |
|---|---|---|
| Error responses are `{version:1,error:{code,message,retryable,retryAfterMs?}}` with no successful cursor; codes use BRC-192 plus `not-found`; HTTP mappings 400/401/404/409/410/413/422/503; `retryAfterMs` bounded U32; a transport cancellation is local, not a fabricated server response; unknown errors cannot be interpreted as empty lookup success; an authenticated error is verified before it changes trusted state; a 402 here is an unsupported charging behavior and MUST NOT trigger automatic funding | DEPENDENCY (BRC-192 §6 envelope; bead live-services: not this boundary's layer) / ADAPTER | HTTP mapping and error-envelope semantics are host/transport work; this module returns typed `LiveError` results, never HTTP statuses; the 402-must-not-trigger-funding rule is noted as an admission policy. |
| Providers SHOULD rate-limit open sessions, retained bytes, pending waiters and per-principal work, and return explicit capacity errors | ADAPTER (server) | Configuration duty. |
| Cursors and private responses MUST NOT enter public logs, shared caches or GASP messages | ADAPTER (ops) / noted | Operational hygiene. |
| GASP remains available to both strict and federated providers; this client feed does not require all providers to have the same data or a shared global sequence | IMPLEMENTED (noted) | No GASP dependency taken. |

### Required conformance (§7) and Session state, clock and transport contract (§8)

| Clause | Assignment | Notes |
|---|---|---|
| Exercise: mutation before the snapshot boundary, during the last page and between registering a waiter and sleeping — none can be lost; empty snapshots, duplicate pages, commit-before-crash, cursor-before-commit rejection, sparse sequences, expiry, large atomic groups, cancellation, restart, provider reset, rule changes, authorization revocation during a poll, source-specific reconciliation, reorganization; a live demonstration MUST show a second client learning newly admitted state without reload and recovering a missed change while disconnected | DEPENDENCY (integration conformance) | This boundary pins record bindings and invariants; the end-to-end suite with a real durable adapter, HTTP/authentication tests and the crash-trace contract are NOT demonstrated here (conformance note: `packet fixtures` in ./media/0192-0199/README.md define reproducible boundary examples; this boundary does not implement the trace contract). |
| Open has durable states absent/open/closed/expired; idempotency key `(service, principal, requestId)`; in anonymous mode the high-entropy requestId **is the opening bearer capability** and substitutes for principal until a session exists | ADAPTER (authorization/storage) / noted | Bearer-capability treatment of requestIds is client/provider storage; this boundary enforces shape only. |
| Store the complete normalized Open, selected manifest, generated session, exact first Batch, snapshot evaluation time T, W and deadlines in one transaction before responding; identical retry returns that saved first Batch; changed parameters conflict; never create a second snapshot for that key | ADAPTER (store) | Storage semantics. |
| Closing/expiry retains a permanent compact keyed digest fence: a repeated Open then returns expired, never a new snapshot | ADAPTER (storage) / GAP | Permanent fence retention is provider storage policy; nothing here persists a fence. |
| For open committed at T, `expiresAt=T+sessionSeconds`; `replayUntil=expiresAt+replaySeconds`, with checked arithmetic; new reads require now < expiresAt **and** now < replayUntil; retention through replayUntil preserves crash/replay records, not permission to read after session expiry; the provider may compact snapshot/log bytes after replayUntil then retaining the opening/closed fence | IMPLEMENTED (arithmetic) / ADAPTER (promise) | `batch_deadlines` (checked U64 adds; laws `bsv_plan_cat_live_services_deadlines`/`_overflow`); the promise of retention vs the clock evaluation is provider policy. |
| Unknown or expired reads return reset-required | ADAPTER (store) | Not evaluated here. |
| A close with a syntactically valid identifier always returns closed:true (unknown, expired or inaccessible sessions), without revealing existence; only an authorized matching session is mutated; close invalidates future serialization; a poll whose response gate preceded close may complete, one whose gate follows close returns expired; repeating close is harmless | ADAPTER (provider) / noted | Provider state machine. |
| Establish T, apply every timer-driven expiry with deadline <= T to the query index/log, capture S/W atomically; a row is in S only if authorized, present and not expired at T; ordinary data expiry after T remains in S and produces an ordered withdraw after W, including expiry during the last page; before declaring live completeness through a later watermark, the provider processes all timers due through that watermark; access revocation, root serving prohibition and destructive privacy-policy changes prohibit disclosure now — they invalidate the session and return unauthorized or reset-required before another prohibited row is serialized; cannot silently edit immutable S | ADAPTER (provider/timer/disclosure) | Not at this boundary. |
| Every group's observations equal the batch scope; within an epoch and query scope, a live group ID maps to exactly one sequence and immutable ordered observation array, independent of session/limits; an observation ID maps to exactly one group in its namespace; snapshot groups are ordered by the provider's registered query rules; live groups have strictly increasing sequence > incoming through; decreasing, duplicated-with-different-content or out-of-range sequences rejected (`sequence > through` in the returned Batch, or `through > highWater`); sparse sequence is permitted; namespaces avoid collisions; rebatching may change the prefix length, not boundaries/contents/order/identity | IMPLEMENTED (invariants) / ADAPTER (scope) | `sequence_increases` (strictly increasing per list), `high_water_ok` (through ≤ highWater); the scope-equality of observations and ID-maps are provider rules (ADAPTER); digest-vs-duplicate detection is a provider concern (GAP noted). |
| HTTP Content-Encoding MUST be identity; limits count the complete UTF-8 response body including envelope, before parsing; the client enforces the actual length rather than trusting echoed limits; requests are at most 1 MiB, response bodies 4 MiB, header field bytes at most 16 KiB | ADAPTER (HTTP framing) / noted | Transport framing. |
| Decoded BEEF work is bounded separately by BRC-192 verification context; a received group can remain pending/limited without being mislabeled invalid | ADAPTER (BRC-192) / DEPENDENCY | BRC-192 verification context is the packet layer (bead live-services: common code with 0194); not this boundary. |
| `limited` has optional `limit:{kind:"envelope"|"group"|"permanent-group",minimumBytes?:U32,minimumObservations?:U32}` inside error; complete response at most 4096 bytes independently of requested maxBytes; contains no private payload or successful cursor; never advertises a minimum above hard maxima; clients must budget this separate error bound; a permanent-group failure requires a different explicitly selected profile/service or an application change; repeated reset/open cannot make it consumable | GAP | The `limited` error bound is not implemented here (nothing sizes the error envelope at this boundary); it requires the response-envelope work (ADAPTER/DEPENDENCY) — explicitly recorded GAP. |
| Providers must bound groups at mutation admission, or stop promising complete consumption under this profile and return this explicit failure | ADAPTER (provider) / GAP | Not at this boundary. |
| The long-poll deadline is min(request arrival + effective waitMs, session expiry); expiry at serialization returns reset-required, not a successful batch with an expired promise; all responses, including errors, send Cache-Control: private, no-store and Vary: Authorization, x-bsv-auth-identity-key, x-bsv-overlay-capability, x-bsv-overlay-profile; browser endpoints expose all required BRC-104 and selection response headers, allow only configured origins/credentials; wildcard credentialed CORS is forbidden; proxies disable buffering/compression, preserve signed headers/body, disable shared caching, set upstream timeouts above 25 seconds plus bounded transport overhead; reauthentication may resend transport requests but cannot advance a cursor or invoke payments | ADAPTER (transport/HTTP) | Transport contract. |
| Clients verify the entire BRC-104 response and selected peer/headers before parsing observations into trusted receipt commits; no application event is published from a truncated/corrupt/unverified prefix; the client checkpoint store, not the server, rejects advancement before a receipt/pending-group commit; server crash recovery covers snapshot/log/open response atomicity and waiter registration; client recovery covers receipt commit, dependency hydration, verification acceptance and projection separately; the trace contract (./media/0192-0199/README.md) names these crash points without confusing a read cursor with a remote acknowledgement | ADAPTER (client) / DEPENDENCY (BRC-104, trace contract) | Client recovery engine; not this boundary. |

## BRC-257 (Proving Service for Bitcoin Native Tokens and 1Sat Ordinals)

### Names, submitting, proving (§1–§3)

| Clause | Assignment | Notes |
|---|---|---|
| A proving service hosts topic manager `tm_bnt_step` and lookup service `ls_bnt_step`, advertised via SHIP and SLAP (BRC-88); a wallet finds services through SLAP | DEPENDENCY (advertising) / noted | Advertising/registration is advertisement infrastructure; nothing is advertised by this boundary. |
| A wallet submits a transaction `T` to `/submit` with `X-Topics: ["tm_bnt_step"]` and BEEF holding `T` and every transaction `T` spends; the topic manager admits each output of `T` that reads as a BNT locking script under BRC-255 §1; admission means the service will try to prove `T`; it does not mean `T` is valid | ADAPTER (admission) / DEPENDENCY | Admission is overlay policy; not at this boundary. |
| A sender SHOULD submit each transfer it broadcasts so a proof exists before the next holder needs it; a recipient MAY submit a transfer it accepts; a service treats a repeat submission of `T` as one | ADAPTER (wallet/service policy) | Not at this boundary. |
| The service proves `T` with the step program of BRC-252 §4 once both hold: (1) each parent carrying an asset has a proof at the service, or is a deploy; (2) miners have accepted `T` | ADAPTER (proving) / GAP | Admission-to-proof sequencing is service implementation; the step program is external cryptography (SP1/Groth16), a port here only. |
| A service that lacks a parent's proof proves that parent first; when it does not hold the parent's own history, it answers that parent as unknown (§4), and a wallet MAY submit the walk's transactions oldest first | ADAPTER (service) / noted | Not at this boundary. |
| A service MAY wait and prove several admitted transactions in one batch (BRC-252 §4), oldest first; the batch's proof serves every member whose claim it commits; a member whose asset outputs are all spent by later members gets no claim | ADAPTER (service) | Not at this boundary. |
| A service MAY keep each proof in a form cheaper to check inside the step program, and convert it to a registered type when a wallet first looks it up; only a type registered in BRC-252 §4 leaves the service | ADAPTER (service) / noted | Not at this boundary. |

### Looking up (§4)

| Clause | Assignment | Notes |
|---|---|---|
| A wallet sends `/lookup` with service `ls_bnt_step` and query `{ "txids": ["<hex>", ...] }`, naming every transaction whose proof it needs in one request | IMPLEMENTED | `ProofLookupRequest{service, txids}` — service checked against the three registered ids (`ls_bnt_step`, `ls_ipt_audit`, `ls_1sat_step`); each txid Hex32; list nonempty; fixtures `lookup-ok`, `lookup-rej-*`; law via the lookup request binding. |
| A service MAY cap the list and answer the first entries it accepts | ADAPTER (noted) | No cap invented at this boundary. |
| The answer is an `output-list` with at most one entry per named transaction: its lowest-index BNT output; the proof covers the whole transaction, so the other outputs add nothing; transactions proved in one batch share its proof | ADAPTER (service/BRC-24) | output-list semantics; the lowest-index selection is service policy (ADAPTER). |
| The entry's `beef` holds the transaction, with its Merkle path once mined; the entry's `context` holds the proof: `type length (u8) ‖ type (ASCII, e.g. "bnt-step-1") ‖ proof (encoded as BRC-252 §4 registers the type)` | IMPLEMENTED (context parser) / ADAPTER (beef) | `proof_answer` parses the exact wire layout: u8 length, that many ASCII printable bytes as the type name, the remainder as the proof (nonempty for a proven entry); fixtures `answer-proven`, `answer-rej-*`; law `bsv_plan_cat_live_services_proof_answer_proven`. `verify_step_lookup` verifies the complete BEEF and exact output, checks query membership and parses the registered proof envelope. The proof itself remains pending. |
| Answer for a txid: proven (entry with proof in context) / admitted, not yet proven (entry with empty context) / no entry (service does not hold the transaction) | IMPLEMENTED | `ProofAnswerAdmitted{}` (empty context = admitted) and `ProofAnswerProven{type_name, proof}` (encoded context); `answer-admitted`, `answer-proven` fixtures. "No entry" is an output-list absence — not representable in this record type; the client distinguishes at the output-list layer (noted). |
| A service SHOULD answer in the `application/octet-stream` form of BRC-24, which shares one BEEF across entries | IMPLEMENTED (verification) / ADAPTER (HTTP) | The BRC-24 compact decoder feeds the same verified step lookup path and checks shared BEEF once. |

### Keeping proofs (§5), Policy (§6), Wallet duties (§7), Auditing IPT issuers (§8)

| Clause | Assignment | Notes |
|---|---|---|
| A proof stays useful after the outputs it covers are spent; a service SHOULD keep serving a proof at least until every transaction that spends the proven outputs is mined, and answers it whether or not those outputs are spent | ADAPTER (retention) | Retention policy is provider policy. |
| A service MAY charge, limit the rate of requests, or prove only the assets it chooses; payment and authentication are layered on `/submit` and `/lookup` as BRC-22 and BRC-24 allow, for example with the paid lookup of BRC-195; an issuer MAY run a service for its own asset, and a market for the assets it lists | ADAPTER (policy) / DEPENDENCY (BRC-195, bead 3) | Charging policy is out of scope here; BRC-195 lanes live in bead 3. |
| Wallet duties: (1) MUST check each proof under BRC-252 §4 whatever the service; (2) SHOULD pass on the steps it holds; (3) SHOULD ask more than one service found via SLAP; (4) a recipient refused above its walk limit asks another, then the issuer; without a proof from any, sends the history (BRC-255 §6); a wallet is never required to prove | ADAPTER (wallet policy) | Wallet policy; not service boundary. |
| A service MAY audit IPT assets; hosts topic manager `tm_ipt_audit` and lookup service `ls_ipt_audit` | DEPENDENCY (advertising) / noted | Advertisement infrastructure. |
| The service audits each admitted transaction as BRC-253 §11 says; walks inputs back until every path reaches the deploy or an already-audited transaction; when it lacks a parent it answers that asset as not audited | ADAPTER (service) | Not at this boundary. |
| A wallet sends `/lookup` with service `ls_ipt_audit` and query `{ "asset": "<asset id>" }`; the `context` of the answer's entry is `fail` or `clean`; `fail` — evidence against the issuer (wallet checks under BRC-253 §11 before believing it); `clean` — the service found nothing (its word, not a proof; anyone can redo it); no entry — not audited | IMPLEMENTED | `IptAuditRequest{service, asset}` (asset nonempty); `AuditAnswer{context, beef}` with `context ∈ {fail, clean}` enforced and beef nonempty; fixtures `audit-ok`, `audit-answer-ok-{fail,clean}`, `audit-answer-rej-{context,beef-empty}`; law `bsv_plan_cat_live_services_audit_answer_fail`. |
| A wallet SHOULD ask more than one service, SHOULD warn its user about checked evidence against the issuer, and MUST NOT refuse a transfer only because no audit has run | ADAPTER (wallet policy) / noted | Not at this boundary. |
| A service MAY prove 1Sat ordinals; hosts `tm_1sat_step` and `ls_1sat_step`; submit/prove/lookup/keep proofs follow §2–§5 under these names; lookup entry is the transaction's lowest-index 1-satoshi output | DEPENDENCY (advertising) | Advertisement + flow; nothing advertised here. |

### The 1Sat claim and step program (§9)

| Clause | Assignment | Notes |
|---|---|---|
| Claim: `txid (32 bytes, internal order) ‖ count (u16 LE) ‖ link*`, link = `vout (u32 LE) ‖ origin txid (32 bytes, internal order) ‖ origin vout (u32 LE)`; links in ascending vout order, one for every 1-satoshi output of `P`, so a claim has one encoding; an output that starts a chain names itself as its origin | IMPLEMENTED | `bnt_claim_ok` — full structural decode: 32-byte txid, u16-LE count, exactly `count × 40` bytes of links, links strictly ascending by vout (u32 LE); no trailing bytes; fixtures `claim-ok`, `claim-ok-zero-links`, `claim-rej-*`; laws `bsv_plan_cat_live_services_claim_ok`/`_rej_links_unsorted`. The "one encoding" property follows from the strict order check; origin self-reference naming is not checkable without interpreting the transaction (noted). |
| Step program: proves a batch as BRC-252 §4's does; applies BRC-159's transfer rule per 1-satoshi output; commits verifying key digest + claims; checks no scripts; a proof commits a claim only for members with a 1-satoshi output no later member spends | UNSUPPORTED (unfrozen key) | BRC-252 §4 and BRC-257 §9 defer the program and verifying-key pins for `bnt-step-1` and `1sat-step-1`. `proof_verify_availability()` returns `LiveUnsupported{}`. The envelope parser and transaction SPV path cannot authorize skipping the origin walk. |
| Accepting a step: a recipient MAY stop the BRC-159 origin walk at output `v` of `P` when: (1) the proof verifies under the pinned verifying key of `1sat-step-1` and its public values begin with that key's digest; (2) a claim the proof commits has txid `P` and a link for `v`; (3) the recipient holds `P` and sees that output `v` holds 1 satoshi; (4) `P` is mined, or miners have accepted the transaction that spends it, as BRC-252 §4 requires | ADAPTER (wallet/verification) / GAP | Step acceptance is wallet-side verification against external proof systems; the claim parsing half is implemented; proof verification is a port. |
| Proof type: this document registers `1sat-step-1`: an SP1 Groth16 proof over BN254, encoded as BRC-252 §4 encodes `bnt-step-1`; the program and its verifying key are pinned in a revision of this document when the program is frozen; until then no proof of this type skips a walk | IMPLEMENTED (noted) | Registration status; nothing pinned here. |

## Authenticated BRC-199 eviction requests

- **Contract.** Under BRC-199 §§2 and 7 and BRC-192 §1,
  `authenticate_eviction_request` takes the full UTF-8 HTTP body, reads a
  closed `{body, signature}` envelope, and projects the request and its
  RFC 8785 preimage from the same parsed body. All nested objects are closed.
  It enforces canonical base64 and lowercase hex and distinguishes omitted
  restoration IDs from explicit null.
  The BRC-77 envelope must use `anyone` and its on-curve signer must equal
  `requester`. The configured chain and on-curve recipient must match the
  request. The locally authenticated caller must equal `requester` or hold
  an exact configured caller-to-requester relay grant. The result carries
  the typed body, its domain-separated SHA-256 digest and the original
  signed wire bytes for exact forwarding. Relay
  grants preserve attribution and confer no authority to suppress an output.
- **Expiry and size.** The verifier counts the complete received body against
  1 MiB before parsing and enforces the 64-target maximum before projecting
  the array. Request
  duration uses checked U64 subtraction, including near the maximum issue
  time. After consulting its durable replay fence, the root uses
  `check_eviction_request_window` for a new decision. This checks exclusive
  expiry, configured future-clock allowance and the tighter local lifetime.
- **Vectors.** The deterministic Node/OpenSSL oracle independently produces
  BRC-42 child keys, DER signatures and sorted UTF-8 packet bytes. Cases cover
  distinct evidence and action types, authorized and unauthorized relay
  attribution, configured identity and chain mismatch, designated verifiers,
  proof and restoration mutations, malformed encodings and nested fields,
  byte and target limits, and U64 clock boundaries. The large-proof case
  contains 6,145 decoded proof bytes (8,196 base64 characters), beyond the
  shared parser's default 8,192-character limit.
- **General proof.** `bsv_plan_cat_live_services_eviction_designated_rejected`
  rejects a designated verifier for all envelopes and preimages.
  `bsv_plan_cat_live_services_eviction_expired` rejects an expired request
  for either result of the other clock checks.
  `bsv_plan_cat_live_services_eviction_ingress_oversize` rejects an ingress
  marked oversized for every payload and root context.
  `bsv_plan_cat_live_services_eviction_wire_null_digest` fixes the null
  boundary for both restoration IDs and result decision IDs.
- **Reproduction.** The 44 signed-request cases run inside the compiled
  live-services suite in `conformance/check_receipts_and_positions.mjs`.
  The altered signed-request and duplicate-key expectations are negative
  controls in that same suite. With Bend 2.0.40 and Node 22.23.5, the
  175-case suite exited 0 (40.7 s fresh compile, 9.3 s execution). All eight
  negative controls exited 1 at their selected cases. Both module checks
  and proof groups 64–67 exited 0. The retained live-services interpreter
  suite passed 103 cases (41.0 s, 3,050,560 KiB process-group peak RSS),
  and changing the `eviction-request-ok` expectation failed exactly that
  case (39.7 s).
- **Boundary.** The host supplies the authenticated caller, root policy and
  clock, consults the durable replay fence, and authorizes any individual
  suppression or restoration. The 1 MiB limit bounds ingress.

### Generated Node evidence for large signed eviction requests

Bend 2.0.40 on Node 22.23.5 reproduced a call-stack overflow at
16,384 decoded proof bytes in byte reversal. After fixing reversal, the same
request reached a second overflow in base64 encoding. Byte validation,
reversal, base64 encoding and hash padding now use linear, stack-safe
traversals on this path. The compiled fixture uses 16,384 proof bytes and
the independent BRC-42/ECDSA and canonical JSON oracle above. A mutation of
the final decoded byte fails signature verification under the original
signature. The gate also alters the positive digest expectation as an
independent failure control. A separate run with 65,536 proof bytes passed.
The 1 MiB ingress rejection still has its own compiled case.
[Gated fixture](../../conformance/fixtures/live-services/authenticated_eviction_request.mjs)

The compiled live-services suite ran all 176 cases after a 34.6-second emission. Its nine altered-expectation controls exited 1 only at the selected cases. The retained 103-case interpreter suite exited 0 in 31.1 seconds. The four new large-evidence suites passed 20 cases with one altered-expectation control each. They compare SHA-256, SHA-256d, RIPEMD-160, SHA-1, HASH160 and base64 against Node and exercise the raw consumer bridge. [Compiled fixture driver](../../conformance/check_receipts_and_positions.mjs)

`bend --check-only` exited 0 on all 13 changed Bend modules and proof helpers. Targeted `proof_groups.py --check-prefix` runs and bounded reruns covered 40 affected groups. The corrected cursor group 36 took 42.5 seconds and U64 group 119 took 1.8 seconds. Retained native conformance exited 0 for 152 crypto cases (38.0 seconds to compile and 10.1 seconds to run) and 118 wire cases (93.1 seconds to compile and 11.6 seconds to run). The scoped BRC-12 verdict and decoder ESM passed and refreshed the capability fingerprints. [Kernel replay](../evidence/raw-decoder-kernel.md) [Decoder ESM replay](../evidence/raw-decoder-esm.md)

## Verified BRC-199 original advertisement and withdrawal evidence

The BRC-199 target and owner-withdrawal evidence use the decoded BRC-192 Evidence
record, with the explicit display-order txid, output index and BEEF bytes.
Request shape validation binds both Evidence selectors to their target and every
target's chain to the request chain. The verifier also binds the target chain to
the root's configured chain.

- **Contract.** `verify_eviction_advertisement` verifies BEEF under the supplied
  chain view and SPV policy and selects the named raw transaction and output.
  An Atomic BEEF subject must match the named txid. The full verified locking
  script is encoded as standard padded base64 and hashed with the service and
  outpoint using the BRC-192 domain prefix and RFC 8785 serialization of this
  closed schema. The output must authenticate under the configured SHIP/SLAP
  discovery profile. A withdrawal must match the authenticated advertiser
  identity and independently prove the exact same transaction bytes and output.
  Proof variants are permitted. Strict public `self` reports the discovery
  verifier's typed unsupported result.
- **Vectors.** The 28 compiled advertisement cases use independently signed
  SHIP/SLAP fixtures and a Node SHA-256 oracle for the wire, BRC-74 proof, PoW,
  digest and escaping. They cover V1, V2 and both Atomic versions, altered
  evidence and signatures, divergent proofs for one withdrawal, UTF-8 byte
  bounds and a non-BMP network name.
- **General proof.** `bsv_plan_cat_live_services_eviction_advertisement_index`
  shows that evidence selecting index one cannot select index zero regardless
  of proof bytes. The two existing request shape laws use the corrected type.
- **Reproduction.** The compiled protocol suite passed, including 64
  live-services cases and four live-services altered expectations. Both
  changed Bend files passed `--check-only`. The retained interpreter suite
  passed 103 cases in 28.4 seconds, peaking at 2351656 KiB RSS. The altered
  `eviction-request-ok` case exited 1 in 28.9 seconds at the intended row.
  Targeted proof groups 65 and 66 passed in 10.6 and 13.6 seconds.
- **Remaining acceptance.** Strict wire decoding and the root's requester policy and durable decision
  effects remain separate. This verifier establishes the advertiser's identity.
  The signed packet verifier authenticates the claimed requester.

## Verified BRC-199 spent evidence

`bsv-plan-proto-overlays-real`, pinned BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

- **Contract.** BRC-199 §§2 and 7 require a verified transaction that
  consumes the exact advertised outpoint. `verify_eviction_spend`
  matches the configured network and genesis, validates the txids
  and target service, verifies the complete BEEF package under the
  configured SPV policy, and looks up the named raw transaction.
  The spender must directly consume the target txid and output index.
  The protocol input and result carry display-order txids. Input
  comparison uses internal transaction order.
- **Vectors.** `verified_eviction_spend.mjs` reuses independently
  generated signed inputs and PoW from the SPV package oracle.
  The fixtures exercise plain and Atomic BEEF across the two wire
  versions, wrong anchors and forged spends, an intermediate spender,
  and the difference between direct consumption and ancestry.
- **General proof.** `bsv_plan_cat_live_services_eviction_no_inputs`
  proves that an empty input list cannot consume any target.
- **Reproduction.** Both changed Bend modules passed `--check-only`.
  The compiled live-services suite passed 36 cases, including 18 new cases,
  and detected all three altered expectations. The live-services ESM build
  took 44 seconds. The retained interpreter suites passed 25 overlay-core
  cases in 11 seconds and 103 live-services cases in 36 seconds. The altered
  `lookup-ok-compact` and `beef-verify-available` controls exited 1 at
  the intended case. Targeted proof groups 40, 41, 65, 66, and 115 passed.
  Capability evidence, library graph, and live bead plan audits exited 0.
- **Remaining acceptance.** The pinned contract separately requires
  a verified original advertisement and digest as described above,
  a signed request with requester authority, and local policy and persistence.
  The spend evidence result establishes consumption for the supplied chain and
  policy.

## SPV-verified step lookup checkpoint

`bsv-plan-proto-overlays-real`, with BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

- **Contract.** BRC-257 §4 names `ls_bnt_step` and `ls_1sat_step`,
  with at most one output per requested txid. `verify_step_lookup`
  checks the service and request txid bytes, resolves each exact output
  through BRC-24's checked BEEF reply path, and rejects unexpected or
  repeated txids. Typed JSON and compact BRC-24 replies use the same
  path. Request txids use decoded display order, and results use
  internal transaction order.
- **Context.** Empty or absent per-output context yields `StepPending`,
  and an omitted transaction yields no entry. A present proof envelope
  must match the requested service's registered type and carry the
  BRC-252 public-values length, digest prefix and proof bytes.
  `StepProofBytes` carries those bytes for subsequent proof validation.
  Reading a proof and authenticating its transaction leave the token
  and origin claims pending.
- **Vectors.** `conformance/fixtures/live-services/verified_step_lookup.mjs`
  reuses independently serialized signed transactions and proof-of-work
  headers from the SPV package oracle. Its synthetic proof envelopes
  exercise framing and transport. The 18 cases and two negative controls
  run from the shared compiled driver in `verify.ps1`.
- **General proof.** `bsv_plan_cat_live_services_step_reject_duplicate`
  proves the per-entry rejection once a requested transaction has
  already occurred, for any service and context.

**Targeted verification (Bend 2.0.40).** The module and contract runner
passed `bend <file> --check-only` (exit 0).
`proof_groups.py --check-prefix bsv_plan_cat_live_services_` passed groups
65 and 66 (exit 0, 6.8 s and 8.2 s). The shared compiled driver passed 428
cases, including all 18 step lookup cases and their two controls
(exit 0, 7.3 s ESM compile for this module). The retained interpreter suite
passed 103 cases (exit 0, 27.6 s, peak RSS 2.05 GiB). Its altered
BEEF-availability expectation failed on its intended case (exit 1, 24.3 s).
Capability evidence, import graph and live plan checks passed (exit 0).

The caller provides the trusted chain view and package policy. The
step verifier, token-output eligibility, historical origin acceptance
remain separate requirements. The BRC-199 spend-evidence path is documented above.

## BRC-211 authenticated reachability manifests

The BRC-211 token path shares the canonical JSON reader and renderer with
BRC-194. BRC-211 retains its ASCII-key rule.

- **Contract.** `verify_manifest` takes the locally resolved issuer pin and a
  token. It splits at the last dot, decodes unpadded base64url and strict UTF-8,
  parses a JSON object, and computes SHA-256 over the BRC-211 domain and
  canonical JSON. It accepts only strict low-S DER signatures from the
  pinned secp256k1 issuer. The same decoded tree supplies the fields returned
  after verification. Unknown members at every depth remain signed.
- **Client decisions.** A valid additive version is usable unless signed
  `min_reader` requires an upgrade. Service mismatch and sequence rollback
  retain the authenticated payload for diagnosis. `select_current_manifest`
  verifies each candidate against the expected service and inclusive floor.
  It ignores invalid candidates and retains source order on equal sequences.
- **Local parsing policy.** The verifier rejects duplicate decoded member
  names, non-ASCII keys, malformed Unicode, out-of-range and non-integer
  numbers, a leading BOM, padded base64url and high-S signatures. The token
  limit is 8,192 characters and JSON nesting is bounded to 32 levels.
  The reader accepts signed negative sequences, empty locator strings and
  empty endpoint lists as described in section 2.
- **Vectors.** Pinned tokens A through F cover valid signatures, wrong issuer,
  rollback, competing sequences, signed unknown members and reader versions.
  A separate Node/OpenSSL vector covers nested objects, true/false/null,
  negative integers, escaped controls, non-BMP text and default priority.
  Tests also reuse valid signatures over reordered wire JSON and long whitespace
  layouts and reject duplicate decoded keys and tampered messages.
- **Reproduction.** The shared ESM protocol suite passed all 39 new manifest
  cases and its altered-token-A expectation, including the 8,010-character
  re-encoding and a large incorrectly signed string. Both changed Bend
  files passed `--check-only`. Groups 65 and 66 passed in 10.8 and 12.7 seconds.
  The 103 retained interpreter cases passed in 36.2 seconds (2653600 KiB RSS).
  The altered `signature-verify-available` expectation exited 1 at that
  case in 26.9 seconds. Evidence, import graph and live plan audits passed.
- **Remaining acceptance.** Publication, peer retrieval and client floor
  persistence are host duties. The existing endpoint ordering and build-pin
  checks are pure; the signed token cannot change either client's configuration.

## BRC-211 (Signed On-Chain Reachability Manifest)

### Terminology, payload object (§1–§2)

| Clause | Assignment | Notes |
|---|---|---|
| Roles: Signer (offline, builds payload, signs under issuer key) / Publisher (on chain, own funding key) / Token source (node/index/client) / Verifier (checks under a given issuer key) / Client (selects manifest, orders endpoints, connects) | IMPLEMENTED (noted) | Role inventory; no roles are exercised here. |
| Payload is a JSON object; members: `v` (integer; this BRC writes `1`), `service` (string, non-empty), `seq` (integer ≥ 0, the ordering authority), `updated_at` (integer, epoch seconds, informational only), `endpoints` (array, one or more endpoint objects) | IMPLEMENTED | `ReachabilityPayload{v, service, seq, updated_at, endpoints}`; fixtures `payload-ok*`; `v` is any integer ≥ 1 when verifying (higher versions MAY be additive); the signer profile requires exactly `1`. |
| Each endpoint: `kind` (string, one of the kinds in §3), `url` (string, non-empty), `priority` (integer, default `100`; lower tried first; any integer within the bound below is valid, a negative one included) | IMPLEMENTED | `ReachabilityEndpoint{kind, url, priority}`; priority modeled as sign × magnitude bounded at ±(2^53 - 1) (see cross-cutting and AMBIGUITY notes); fixtures `payload-ok-negative-priority`, `payload-rej-priority-overflow`, `payload-rej-url-empty`. |
| A later version MAY add members; it MAY also add a top-level integer `min_reader`, the lowest reader version allowed to use the manifest (§7, step 4); a verifier MUST ignore members it does not recognise; the signature still covers them because canonicalization takes in every member | IMPLEMENTED (verifier) | `min_reader` is enforced after signature verification. Unknown members remain in the canonical signed tree. |
| A signer MUST reject a payload that contains a non-integer number anywhere; a signer MUST also reject an integer whose absolute value exceeds 9007199254740991 (2^53 - 1) | IMPLEMENTED (bounds) | `priority` magnitude bounded at 2^53 − 1 (fixture `payload-rej-priority-overflow`); seq/updated_at carried as U64 (non-negative, within range); the wire verifier enforces the signed safe-integer range and rejects other numeric forms at every depth. |
| Strings SHOULD be printable ASCII | IMPLEMENTED (shape) | `string_printable_nonempty` used for `service`, each `kind`, each `url`; non-printable bytes rejected. |
| A conforming signer never produces a payload whose required members are missing or carry another JSON type; this BRC does not define how a verifier treats such a payload when it is correctly signed, except for `v` and `min_reader` (§7 step 4); the listed readers refuse it | IMPLEMENTED (verifier) | The verifier rejects malformed field types with typed outcomes and projects fields from the signed tree. |

### Endpoint kinds and preference order (§3)

| Clause | Assignment | Notes |
|---|---|---|
| A signer MUST NOT emit any `kind` other than the six below; each has a fixed rank, which breaks ties between endpoints of equal `priority` (§10) | IMPLEMENTED | `kind_known_ok` (closed six for the SIGNER profile); `rank_of_kind` (bsv 0, onion 1, https 2, ip 3, ipfs 4, nostr 5); laws `bsv_plan_cat_live_services_rank_known_kind`/`_unknown_kind`; fixtures `payload-ok-*`, `payload-rej-unknown-kind-signer`. |
| `bsv`: inscription id or txid; never an HTTP URL — immutable, outside every registry; usable only by a client that can fetch inscriptions | IMPLEMENTED (rank) / ADAPTER | Rank 0; locator syntax is publisher-left (unpinned at this boundary — see locators row). |
| `onion`: Tor v3 onion service; self-authenticating; outside every registry | IMPLEMENTED (rank) | Rank 1. |
| `https`: clearnet host (hardened domain or alternate-TLD mirror); exposed to registry and DNS action | IMPLEMENTED (rank) | Rank 2. |
| `ip`: raw IP address; needs no DNS; lower assurance | IMPLEMENTED (rank) | Rank 3. |
| `ipfs`: content identifier; content-addressed; verifier may check the identifier authenticates the content | IMPLEMENTED (rank) | Rank 4. |
| `nostr`: Nostr relay; usually named by a domain, with the exposure of `https` | IMPLEMENTED (rank) | Rank 5. |
| A verifier does not reject a manifest for an unknown kind: it ranks the endpoint 99 (§10), and a client that passes `allowed_kinds` never tries it | IMPLEMENTED | `payload_verifier_ok` accepts any printable kind (rank 99); `rank_of_kind` returns 99 for unknown; fixtures `payload-ok-verifier-unknown-kind`; law `bsv_plan_cat_live_services_rank_unknown_kind`. |
| A signer SHOULD include at least one `onion` endpoint, the only live kind both outside every registry and self-authenticating; publishing without one is permitted but the signer SHOULD warn the operator | ADAPTER (noted) | Signer SHOULD; not enforced (a warning is a signer-side UX act). |
| **Locators.** `kind` names the network, and locator syntax is left to the publisher and its clients; in the listed applications a locator is a host with an optional `:port` and path and no scheme, to which the client adds `https`/`wss` for `https`; nothing ties a locator to its `kind` at verification (*Locator confusion*); the vectors' `example.onion` is a placeholder, not a version 3 address | IMPLEMENTED (alphabet) / noted | Locators are validated as nonempty printable ASCII only; no scheme/host/onion-address grammar is enforced anywhere in this boundary (deliberate, per §3 “locator syntax is left to the publisher and its clients”); the vectors' placeholder nature is noted. |

### Token serialization and canonicalization (§4–§6)

| Clause | Assignment | Notes |
|---|---|---|
| Token = `BASE64URL_NOPAD(wire_json) "." DER_SIG_HEX` | IMPLEMENTED | The token path decodes unpadded base64url, requires hex DER and verifies the resulting signature. |
| `BASE64URL_NOPAD` is the URL-safe base64 alphabet of RFC 4648 §5 with trailing `=` removed; a decoder MUST accept the unpadded form, restoring padding | IMPLEMENTED | The decoder recognizes the URL alphabet, restores padding internally and checks the trailing bits. |
| `DER_SIG_HEX` is the DER-encoded ECDSA signature of §6 in lowercase hex; a token is split at its last `.`, and a string with no `.` is not a token | IMPLEMENTED (split) | `token_split` (single forward scan; last-dot wins by construction); fixtures `token-rej-no-dot`, `token-ok`. |
| The signed bytes are computed from the decoded payload object: object keys sorted ascending recursively, no whitespace, non-ASCII written as UTF-8, no NaN/Infinity, no non-integer numbers | IMPLEMENTED | Object keys are inserted in ASCII order during parsing at each depth; the serializer writes the sorted tree as UTF-8. |
| The rule is Python's `json.dumps(P, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")`; strings are escaped as JSON requires: `\"` and `\` escaped, U+0000 to U+001F as the short escapes where they exist and `\u00xx` lowercase-hex otherwise, everything else as UTF-8 bytes; canonical bytes never contain a raw `0x00` | IMPLEMENTED | The serializer emits the permitted short escapes, lowercase control escapes and UTF-8 Unicode scalars. |
| Member names MUST be ASCII, in this and every later version; a JavaScript implementation MUST sort recursively; a shallow sort leaves endpoint members in wire order and breaks interop | IMPLEMENTED | The JSON parser checks decoded member names at every depth and rejects duplicates. |
| A verifier MUST canonicalize the same decoded object that it then reads fields from | IMPLEMENTED | The verified result is projected from the same JSON tree used for the signed preimage. |
| `DOMAIN` is the 19 ASCII bytes `bsv-reachability-v1`; the signed bytes are `DOMAIN || 0x00 || canonical(P)`; `digest = SHA256(signed)`; `sig = ECDSA_sign(issuer_priv, digest)` secp256k1, DER-encoded, low-S | IMPLEMENTED (verification) | The verifier computes the exact domain-separated single SHA-256 digest and verifies low-S DER. |
| Neither the domain nor the canonical bytes contain `0x00`, so the separator is the only zero byte in `signed`, and the domain confines a signature to this protocol | IMPLEMENTED (noted) | The design intent is recorded; nothing is enforced at this boundary (and nothing leaks 0x00 into signatures from here either). |
| A signer MUST produce low-S signatures (`s <= (n - 1) / 2`, where `n` is the order of the secp256k1 group); the reference signer derives nonces by RFC 6979 §3.2 | ADAPTER (signer) | Signer duty; nothing signed here. |
| A verifier MAY reject a high-S signature; the listed readers differ on this | IMPLEMENTED (local policy) | The verifier rejects high-S DER. |
| Verification is: `digest = SHA256(DOMAIN || 0x00 || canonical(P))`; `valid = ECDSA_verify(issuer_key, DER_decode(DER_SIG_HEX), digest)` | IMPLEMENTED | `Common.verify_der_ecdsa` checks the digest, DER and issuer point. |

### Verification algorithm (§7) and sequence floor/selection (§8)

| Clause | Assignment | Notes |
|---|---|---|
| `verify_manifest(token, issuer_key_hex, expected_service?, min_seq?) -> (ok, manifest?, reason)`; verification MUST NOT throw or raise; every failure returns `ok = false` with a reason | IMPLEMENTED | `verify_manifest` returns a typed result and separates local resource limits from cryptographic and format failures. |
| Step 1: token absent/empty/no dot → `(false, none, "no manifest presented")` | IMPLEMENTED | `NoManifest{}` is returned for an empty token or a token missing a dot. |
| Step 2: split at last dot, base64url-decode first part, parse as JSON, require object, read payload members; failure → `malformed manifest` | IMPLEMENTED | The verifier decodes unpadded base64url and strict UTF-8, then parses one complete JSON object. |
| Step 3: parse `issuer_key_hex` as public key, compute digest, decode signature from hex and DER form, verify against key; failures → `manifest signature does not verify` | IMPLEMENTED | The issuer must come from local pin resolution. Signature and key failures return `ManifestSignatureInvalid{}`. |
| Step 4: `v` missing/not an integer/below 1 → `unsupported manifest version`; `min_reader` present and not an integer or greater than `V` (highest format version implemented; 1 for this BRC) → refuse with a reason containing `requires a newer`; otherwise continue, reading only this BRC's members whatever the value of `v` | IMPLEMENTED | The verifier authenticates the body before checking version and signed `min_reader`. |
| Step 5: `expected_service` given and `service` differs → `(false, manifest, "manifest is for a different service")` | IMPLEMENTED | Service mismatch returns the authenticated manifest in `ManifestServiceMismatch`. |
| Step 6: `min_seq` given and `seq >= min_seq` does not hold → `(false, manifest, "manifest is older than the last-seen (rollback rejected)")`; a `seq` equal to `min_seq` passes | IMPLEMENTED | The wire verifier compares signed sequence values inclusively and returns the authenticated manifest on rollback. |
| Step 4 keeps an upgrade from stranding installed clients; additive version changes raise `v`; breaking changes also set `min_reader`; older readers refuse the manifest | IMPLEMENTED (noted) | Versioning evolution rule; nothing enforced here beyond the `v` bound above. |
| `seq` is the only ordering authority; a client persists the highest `seq` accepted (its floor) and passes it as `min_seq`; on accepting a manifest with `s`, sets `min_seq = max(min_seq, s)`; the floor only rises; a genuine manifest older than an accepted one is never selected while storage keeps the floor; a client with no floor accepts any genuine manifest | IMPLEMENTED (selection) / ADAPTER (storage) | The reader accepts no floor or the configured inclusive floor. Raising and persisting the floor are client storage duties. |
| `select_current` verifies each candidate with the given `expected_service` and `min_seq` and returns the valid manifest with the greatest `seq`, or none | IMPLEMENTED | `select_current_manifest` verifies each token against the pinned issuer, service and floor before comparing sequences. |
| A signer MUST increase `seq` on every change; reusing a `seq` lets both manifests pass the floor, and when two valid candidates share the greatest `seq` the listed implementations keep the first encountered | IMPLEMENTED (ties) / ADAPTER (signing) | Selection retains the first valid candidate at the highest sequence. Sequence allocation is the signer's responsibility. |
| Whether two candidates are different manifests is a question about their canonical payloads (§5), never about token text: a high-S twin and a re-encoded wire JSON are the same manifest | IMPLEMENTED (noted) | No deduplication at this boundary (opaque). |

### On-chain publishing (§9)

| Clause | Assignment | Notes |
|---|---|---|
| A token is written on chain in carrier form or ordinal form; either MAY be accompanied by a marker output | ADAPTER (publisher) / noted | Publishing is a wallet duty; nothing is published by this boundary. |
| Carrier form: `OP_FALSE OP_RETURN "TKRM1" <token>` as `0x00 0x6a PUSH("TKRM1") PUSH(token as ASCII)` | ADAPTER (publisher) / noted | Wire bytes pinned here for reference; the binary encoding is not implemented (this boundary does not emit scripts). |
| Ordinal form: 1-sat output, P2PKH lock, 1Sat Ordinals inscription envelope with content type `text/plain` and the token as body | ADAPTER (publisher) / noted | Same. |
| A publisher MUST put the whole token in that single body push; a 1Sat Ordinals decoder takes the one push after `OP_0` as the whole body; a split token reaches it truncated and never verifies; since Genesis no 520-byte limit requires splitting; a reader MAY still accept a split body, concatenating pushes in order | ADAPTER (publisher/reader) | Not at this boundary. |
| **Discovery marker (optional).** A constant output; marker script hash = `SHA256(marker_script)` with its 32 bytes reversed, in hex; a client MAY query an index that records those outputs but MUST NOT depend on the marker as its only source (Adversaries) | IMPLEMENTED (the pinned constant) / ADAPTER (lookup) | **The BRC-pinned constant `6f33820d5cb3f85c23bdd46daeea10bc197c3ef2c93f9a51b6e2e5bdedab49ce` is reproduced exactly by this workspace's `Hash.sha256` (reversed)** — law `bsv_plan_cat_live_services_marker_script_hash` (a genuine independent check of both the BRC constant and the module's hash). The lookup itself is index work (ADAPTER); the marker is never the only source (noted). |
| `PUSH(data)` writes the length using the first of these encodings that fits: n < 0x4c → `[n]`; 0x4c ≤ n ≤ 0xff → `0x4c [n]` (PUSHDATA1); 0x100 ≤ n ≤ 0xffff → `0x4d [n_lo n_hi]` (PUSHDATA2); n > 0xffff → `0x4e [4-byte little-endian]` (PUSHDATA4) | ADAPTER (publisher) / noted | Wire encoding reference; no push encoder here. |
| A token is normally a few hundred bytes; the Vector 1 token is 613 bytes and goes in a PUSHDATA2 | IMPLEMENTED (noted) | Reference fact. |
| **Extracting candidate tokens.** An implementation that reads a transaction collects candidates from every output: begins with `OP_FALSE OP_RETURN` and first push `TKRM1` → the push that follows; an output carrying an inscription whose content type begins with `text/plain` → the body (pushes concatenated if split), decoded as ASCII | ADAPTER (block/transaction parsing) / GAP | BEEF/transaction parsing is not this module's scope; the ASCII-printable candidate filter IS implemented (`candidate_ok`), law/fixture `candidate_ok`. |
| A candidate that is not valid ASCII is not a token; it MUST be skipped, never accepted, and is never fatal | IMPLEMENTED | `candidate_ok` (printable ASCII 33–126, nonempty); fixtures `candidate-ok`, `candidate-ok-reject-del`. |
| **Trust model.** Anyone can publish stale or forged manifests; a client MUST NOT treat "found on chain" as evidence of anything; a manifest is trusted only if it verifies under the pinned key (§7) and wins selection (§8); the issuer key and funding key are deliberately different | ADAPTER (noted) | No on-chain source is treated as a trust root anywhere at this boundary; issuer/funding key separation is noted. |
| **Broadcast uncertainty.** A publisher that does not know whether its broadcast succeeded MUST NOT simply broadcast again, since a resend can inscribe the ordinal twice; it MUST report the transaction id it built | ADAPTER (publisher) | Not at this boundary. |

### Endpoint ordering and fallback resolver (§10)

| Clause | Assignment | Notes |
|---|---|---|
| Given a verified manifest and an optional `allowed_kinds` set (a client without Tor omits `onion`; one that cannot fetch inscriptions omits `bsv`), the try-order is: filter endpoints whose kind is in `allowed_kinds` (or all when `allowed_kinds` is None), then sort by (priority ascending, RANK ascending, url ascending) | IMPLEMENTED | `endpoints_ordered` — stable insertion sort by (priority, rank, url); fixtures `payload-ok*`; law `bsv_plan_cat_live_services_endpoints_ordered`. |
| `RANK` is the rank of §3, and 99 for an unknown kind | IMPLEMENTED | `rank_of_kind` (law above). |
| Ties left after priority and rank are broken by `url`, compared by code point in the reference and by UTF-16 code unit in the JavaScript readers, which agree on ASCII | AMBIGUITY | The reference implementation compares by code point; the listed JavaScript readers compare by UTF-16 code unit; the two agree on ASCII and diverge above U+FFFF (the BRC's own compatibility note 4 documents this as an accepted differential). This boundary implements the code-point comparison via `string_cmp`; non-ASCII locators may tie-break differently here than in the JavaScript readers. |
| Endpoints that tie on all three keys keep their emit order, since the listed sorts are stable | IMPLEMENTED | Insertion sort is stable; ties keep input order. |
| The filter runs before any probe, and nothing adds a kind to `allowed_kinds`, so failures cannot move a client onto a kind it excluded; a privacy-sensitive client, for example one in a Tor-only mode, MUST leave `bsv` and every clearnet kind out of `allowed_kinds` | ADAPTER (resolver) / noted | The allowed_kinds filtering is the FallbackResolver's policy (see next row). |
| A `FallbackResolver` built from a verified manifest and `allowed_kinds` holds the ordered list; `resolve(probe)` returns the first endpoint for which `probe(endpoint)` is true; an exception thrown by `probe` MUST be treated as that endpoint failing; if every endpoint fails, `resolve` returns none and never substitutes an endpoint of its own | ADAPTER (resolver) | The FallbackResolver object itself is not constructed here; only the ordering primitive it consumes is implemented and pinned (`endpoints_ordered`); probe semantics is out of scope. |

### Issuer key pinning — the build-pin rule (§11, normative)

| Clause | Assignment | Notes |
|---|---|---|
| The pinned issuer key is the whole trust root, so this BRC requires a build pin that configuration cannot override | IMPLEMENTED (decision rule) | `resolve_issuer_key` implements the §11 algorithm exactly (trim, case-insensitive compare, pin-authoritative, conflict → refuse, dev-build override only with no pin); laws `bsv_plan_cat_live_services_resolve_pin_match`/`_conflict`; fixtures `resolve-*` (4 lanes). |
| The issuer key MUST be shipped as a constant compiled into the bundle or binary, inlined at build time; from the offline ceremony | ADAPTER (build) | Build pinship is a build/release concern; this boundary implements only the decision rule. |
| A client MAY honour a locally stored key (a configuration or localStorage value) only in a development build that carries no pin; whether a build is a development build MUST be fixed when built, by a flag no runtime state can change; a production build MUST NOT honour a stored key, with or without a pin | IMPLEMENTED (decision rule) | `dev_build` is a caller-supplied compile-time Boolean parameter of the pure decision function; fixtures `resolve-no-pin-dev`/`resolve-no-pin-prod`. |
| When a build pin is present, a stored value MUST NOT be able to substitute a different key; the resolution rule (with `dev_build` that build-time flag) is: `p = trim(pinned); s = trim(stored)`; `if p != "": if s != "" and lowercase(s) != lowercase(p): return { key: "", conflict: true } # refuse`; `return { key: p, conflict: false }`; `if dev_build: return { key: s, conflict: false }`; `return { key: "", conflict: false }` | IMPLEMENTED | `resolve_issuer_key`/`resolve_decide`/`resolve_pin_present`/`resolve_pin_s_eq`/`resolve_no_pin` implement exactly this rule with §'s exact trim/comparison semantics (`trim_ascii` = ASCII whitespace strip both ends; case-insensitive hex compare via `hex_ci_eq`); fixtures `resolve-pin-match`/`resolve-pin-conflict`/`resolve-pin-empty-stored`/`resolve-no-pin-dev`/`resolve-no-pin-prod`/`resolve-pin-trimmed-match`. |
| The comparison ignores hex case | IMPLEMENTED | `hex_ci_eq` compares lowercase-normalized ASCII pairs. |
| The issuer key SHOULD sign nothing except records that carry their own domain separator; a tag with no `0x00` byte followed by `0x00` (as in §6), or the Bitcoin Signed Message construction | ADAPTER (key-use discipline) | Key-use discipline; noted. |
| The issuer key MUST be generated and kept offline, in a ceremony, and MUST be independent of any wallet or funding key | ADAPTER (ceremony) | Custody is operational; nothing here generates keys. |

### Client bootstrap flow (§12) and Token sources / HTTP binding (§13)

| Clause | Assignment | Notes |
|---|---|---|
| 1. Resolve the effective issuer key with the build-pin rule (§11); if no key is usable, stay on the default connection and stop; 2. Obtain candidates from a token source; 3. Call `select_current`; 4. If a manifest is selected, raise the stored floor to its `seq`; 5. Build a `FallbackResolver`; 6. Call `resolve(probe)` and connect | ADAPTER (client orchestration) | The bootstrap flow is client orchestration; no client loop is implemented here; only its constituent decisions (§10/§11/§8) exist and are pinned. |
| A host that serves candidates over HTTP answers `GET <base>/reachability` with a status-200 body whose member `tokens` is an array of token strings, not filtered by service or issuer; a host MAY add `markerScriptHash` | ADAPTER (host) | Not at this boundary. |
| A client treats a status outside 200–299, a non-JSON body, or a missing/non-array `tokens` member as an empty list; drops entries that are not strings; passes the rest to `select_current` without trimming; connection failure also gives an empty list and keeps the default connection | ADAPTER (client) / noted | Client fetch behavior; noted. |

### Versioning and extensibility (§14), Reasons (§15), Summary (§16)

| Clause | Assignment | Notes |
|---|---|---|
| The signing domain `bsv-reachability-v1` changes only if the construction changes; a payload version changes only if the members' meaning changes; the on-chain tags `TKRM1` and `TKRMREG1` change only if an existing reader would misread | IMPLEMENTED (noted) | Evolution rule. |
| A later version can add payload members, which version 1 readers ignore | IMPLEMENTED (noted) | Extensibility rule. |
| Conformance is decided by `ok`, by the step that produced it, and by whether a manifest is returned (§7); reasons are diagnostic | IMPLEMENTED (noted) | Diagnostics are pipeline concerns; nothing returned here is an `ok`. |
| **Signer**: offline generated issuer key; nonempty `service`; nonempty endpoint `url`; MUST reject non-integer numbers and integers beyond ±(2^53-1); MUST NOT emit other kinds; SHOULD include an onion endpoint; member names MUST be ASCII; strings SHOULD be printable ASCII; MUST produce low-S signatures; MUST increase `seq` on every change; one issuer key MAY sign for several services | IMPLEMENTED (bounds) / ADAPTER (signer policy) | Bounds enforced (ASCII, printable, priority bound, known kinds); offline custody, low-S and monotonic seq are signer duties (ADAPTER); noted. |
| **Publisher**: in the ordinal form, the whole token MUST go in the single body push; a publisher unsure of broadcast success MUST NOT re-broadcast and MUST report the built txid; permitted: the marker output | ADAPTER (publisher) | Not at this boundary. |
| **Token source**: a non-ASCII candidate MUST be skipped, never accepted, never fatal; the HTTP binding of §13 is stated without keywords | IMPLEMENTED (filter) / ADAPTER | ASCII-candidate filter implemented (`candidate_ok`); §13 binding has no keywords (noted). |
| **Verifier**: MUST accept the unpadded base64url form; MUST canonicalize the decoded object it reads fields from; JavaScript MUST sort keys recursively; MUST ignore unrecognised members; MUST NOT throw or raise; runs the steps of §7 in order, the signature check before every semantic check; changing any byte of token A's decoded payload or decoded signature MUST make verification fail; against a floor of 5 a manifest with seq=3 MUST be rejected, one with seq=5 MUST be accepted; permitted: may reject a high-S signature | IMPLEMENTED | The compiled verifier exercises the published signature, tampering and inclusive floor cases. Hosted retrieval and persistence are separate. |
| **Client**: MUST NOT treat "found on chain" as evidence of anything; MUST NOT depend on the marker as its only source; privacy-sensitive clients (e.g. Tor-only) MUST leave `bsv` and every clearnet kind out of `allowed_kinds` | ADAPTER (client policy) | Client obligations noted; `allowed_kinds` is resolver policy (ADAPTER). |

## Verified BRC-199 eviction results

- **Contract.** `authenticate_eviction_result` parses a closed BRC-192
  signed packet, verifies the root's BRC-77 anyone signature over the
  complete JCS body, and binds it to the retained authenticated request and
  frozen policy digest. Outcomes match every requested target in order.
  Applied decisions verify the canonical decision ID. Suppression,
  restoration and restore no-op each name the exact affected basis.
  A result at or after the request deadline cannot report a pending
  outcome. A completed signed result can be recovered after expiry.
  Suppressed and eligible assessments must agree with their blocker lists.
- **Limits.** The received signed packet is bounded by the 1 MiB result
  limit and the local wire budget. Blockers are bounded by local policy.
  The shared decimal parser saturation point now covers the full 1 MiB
  numeric coefficient span. Shared parser work limits and the large-input
  generated-Node qualification tracked by `bsv-shea` still apply.
- **Vectors.** Independent Node/OpenSSL signs requests and results and
  computes outcome digests. Two separately pinned roots report different
  decisions. Signed restoration is checked with another active blocker,
  along with a no-op restore, mismatched request or policy, bad decision
  digest, wrong target inventory and invalid encodings.
- **General proof.** A nonempty request cannot bind an absent outcomes
  list. A suppression cannot report a restore no-op.
- **Verification.** The generated live-services suite passed 155 cases,
  including 27 result cases and seven exact altered controls
  (153.8 seconds total). The generated overlay-session suite passed 214
  cases and nine exact controls (301.9 seconds total). The retained
  interpreter suites passed 103 live-services and 184 overlay-session
  cases (exit 0, 84.7 seconds each). Their exact controls exited 1 in
  47.0 and 113.0 seconds. Both changed modules, both retained runners
  and proof groups 64–67 passed. Proof groups took 25.6–66.2 seconds
  with a peak group RSS of 2,097,028 KiB. Capability evidence, the
  library import graph and the live bead plan audits passed.
- **Adapter boundary.** These are verified historical observations. The
  durable mutation, current serving fence, and signing and sending of
  provider responses still need their own implementation and evidence.

## BRC-199 (SHIP and SLAP Root-Host Output Eviction Coordination)

### Scope and roles (§1)

| Clause | Assignment | Notes |
|---|---|---|
| Four distinct operations that MUST NOT be conflated: owner revoking on chain by spending the output; root independently stopping serving; local operator applying a broader domain/identity policy under its own authority; public history retention. This protocol coordinates exact-outpoint serving suppression only; no global bans, no private-data deletion, no universal root quorum | IMPLEMENTED (noted) | Scope rule; nothing here implements the other three operations. |
| Profile `https://bsv.brc.dev/overlays/0199#root-eviction-v1`; its registered coordination service is `root-advertisements`; exact targets name `ls_ship` or `ls_slap` | IMPLEMENTED (services) / noted | `eviction_service_ok` enforces `ls_ship`/`ls_slap` (fixtures `eviction-rej-target-service`); the profile identifier is advertisement infrastructure (nothing advertised here; see 0194). |
| Requests are admitted only from authenticated identities under a configured local requester policy; an unconfigured peer cannot gain privilege by holding a root advertisement; new deployments default to advisory/manual review, not automatic peer eviction | ADAPTER (admission policy) | Admission policy is root-local configuration; noted. |

### Request and evidence (§2)

| Clause | Assignment | Notes |
|---|---|---|
| `POST /overlay/v1/root-evictions/request` accepts a BRC-192 signed object of type `root-eviction-request` | ADAPTER (HTTP) / IMPLEMENTED (packet) | `authenticate_eviction_request` reads and authenticates the entire UTF-8 JSON body and returns the original signed bytes. The host serves the HTTP route and authenticates the caller. |
| `EvictionRequest`: `{version:1, requestId, requester, recipient, chain, issuedAt: U64, expiresAt: U64, action: 'suppress' \| 'restore', targets: {service, outpoint, advertisementDigest: Hex32, evidence: spent \| owner-withdrawal \| operator-policy, advertisement: Evidence, restores?: Hex32}[], reason: string}` | IMPLEMENTED | `EvictionRequest` models every pinned member including decoded `AdvertisementEvidence`; fixtures `eviction-request-ok*`, `eviction-rej-*`. |
| The signature signer and authenticated caller MUST equal `requester`; forwarding original signed bytes allowed only through a configured relay policy that separately authenticates the relay and preserves requester attribution; relays receive no extra suppression authority | IMPLEMENTED (signature/role binding) / ADAPTER (caller and relay policy) | The verifier compares the parsed BRC-77 signer and authenticated caller with the signed requester. A configured relay grant must match the exact relay and requester. |
| Recipient MUST be this root's configured identity; use a separately signed request for another recipient | IMPLEMENTED | The packet verifies exact equality with the root's configured, on-curve recipient key. |
| `requestId` has BRC-193's constraints; `digest("root-eviction-request", body)` is the request digest | IMPLEMENTED | `request_id_ok` checks the BRC-193 spelling. The packet verifier derives the request digest from its fixed-schema JCS preimage. |
| Every target chain equals the request chain, which equals the selected root's configured chain; targets are unique and sorted by `(service,txid,outputIndex)` | IMPLEMENTED | `targets_sorted_strict` + `target_cmp` enforce the ordering. Shape validation binds every target to the request chain. The advertisement and spend verifiers check the configured root chain; fixtures `eviction-rej-targets-{unsorted,dup}`. |
| `advertisementDigest = digest("root-advertisement", {service,outpoint,lockingScript})`, with lockingScript the complete verified output script in base64; a receiver checks this against actual BEEF or a retained verified output; a mismatching digest cannot suppress a different record | IMPLEMENTED | The verifier computes the domain-separated digest over the complete script from the SPV-verified output, canonical base64 and the bound outpoint and service. |
| `restores` is present exactly for restore and names the precise local suppression decision ID being challenged | IMPLEMENTED | `targets_restores_ok` — every target carries `restores` (Hex32) for `restore` and none for `suppress` (fixtures `eviction-rej-restore-missing`, `eviction-rej-suppress-with-restores`, `eviction-request-ok-restore`). |
| Spent evidence proves the exact output is consumed by the supplied transaction and satisfies the receiver's declared chain-acceptance policy; owner-withdrawal verifies the advertisement and requester attribution against its declared advertiser identity under current advertisement rules; it remains an off-chain request for local suppression, never a spend signature; operator-policy evidence names a locally recognized policy and a digest of the supporting material; receivers MUST NOT fetch arbitrary requester URLs or infer authority from descriptive reason text; unavailable evidence is pending or rejected, not assumed true | IMPLEMENTED (cryptographic and SPV checks) / ADAPTER (policy) | The spend and advertisement verifiers check their respective transaction evidence. Withdrawals compare the requester with the verified advertisement identity. The signed packet and root policy must authenticate and authorize that requester. |
| The maximum request body is 1 MiB and the list contains 1–64 targets | IMPLEMENTED | `authenticate_eviction_request` bounds the actual received HTTP body before parsing. The wire reader bounds the array before projecting its elements, and `targets_count_ok` enforces a nonempty list. |
| Requests expire no later than issuedAt plus 86400 seconds; a root can impose a shorter advertised maximum; local clock policy rejects future-issued or expired new requests | IMPLEMENTED | The request shape checks a positive duration no more than 86400 seconds with checked subtraction. New decisions check exclusive expiry and both local time limits from trusted clock and policy inputs. |
| Exact retries of already recorded requests may recover their outcome after expiry; reusing `(requester,requestId)` with different bodies is `conflict`, including a changed recipient or target list; retain a request fence through the request validity period and every related active decision/recovery obligation | ADAPTER (storage) | Request fence retention is provider storage (ADAPTER). |
| `EvictionResult`: `{version, requestDigest: Hex32, root: Identity, policyDigest: Hex32, issuedAt, outcomes: {service, outpoint, actionStatus:'pending'|'rejected'|'applied'|'no-op', reasonCode:string, decisionId?:Hex32, affectedDecisionIds:Hex32[], revision:U64, serving:{state:'suppressed'|'eligible'|'unresolved', revision:U64, blockers:{decisionId:Hex32,policyDigest:Hex32}[]}}[]}` | IMPLEMENTED | `EvictionResult`/`EvictionOutcome`/`EvictionServing`/`EvictionBlocker`; fixtures `eviction-result-*`; laws `bsv_plan_cat_live_services_outcome_decision_binding`/`_eviction_result_ok`/`_blockers_sorted_reject`. |
| All requested targets occur exactly once in the same order; the policy digest is frozen for evaluating this request; if the root must change the policy while outcomes are pending, those targets are rejected with `policy-changed` and need a new request | IMPLEMENTED (binding) / ADAPTER (policy change) | The verifier compares exact ordered targets and the frozen policy digest. Persisting and updating pending outcomes remains a provider duty. |
| `decisionId` is present exactly when `actionStatus=applied`; pending/rejected have no decisionId and empty affectedDecisionIds | IMPLEMENTED | `outcome_decision_binding` (+ `outcome_affected_binding`: applied → nonempty Hex32 affectedDecisionIds; pending/rejected → empty; no-op → any Hex32 list); fixtures `eviction-result-rej-{applied-no-decision-id,pending-with-decision-id,applied-empty-affected,pending-with-affected}`; law `bsv_plan_cat_live_services_outcome_decision_binding`/`_eviction_result_ok`. |
| Effective serving status is reported separately and cannot obscure whether the requested action happened | IMPLEMENTED (separation) / ADAPTER (effect) | `serving` is a distinct field with its own state enum; separation is structural. |
| A new decision ID is `digest("root-eviction-decision", {root,requestDigest,service,outpoint,revision})`; an applied suppression always creates an independent decision, including when another decision already blocks the same output | IMPLEMENTED (digest) / ADAPTER (decision creation) | Each applied outcome checks the BRC-192 domain-separated digest with its exact root, request digest, service, outpoint and revision. |
| `revision` is the root's durable local serving-policy revision, not a global chain sequence; signing the result attests only that root's actual decision; a sender cannot claim all roots complied | IMPLEMENTED (signed verification) / ADAPTER (provider revision) | The verifier authenticates the selected root and retains the signed historical wire. The provider commits revisions and signs results. |
| `POST /overlay/v1/root-evictions/status` accepts `{version: 1, requester: Identity, requestId: string}`; only that requester or a configured auditor can retrieve its current signed result; pending outcomes may evolve under the same request digest; completed decision history is immutable and appended rather than overwritten; repeated completed requests return the same decisions and cannot repeat side effects; distinct accepted suppressions can coexist on one outpoint; restoration of one does not remove the others | ADAPTER (HTTP/storage) | Status lane + audit history are provider duties; noted. |
| The maximum request body is 1 MiB | ADAPTER (framing) | Body bound is framing. |
| Results are bounded by 1 MiB and contain all targets exactly once in signed request order; blockers are capped by configured active-decision limits; reject a new operation before effects if its future auditable outcome cannot fit the result budget | IMPLEMENTED (ingress) / ADAPTER (pre-effect budgeting) | The verifier enforces wire, ordered target and blocker bounds. The provider budgets future results before effects. |

### Serving tombstones, restoration and distribution (§3–§6)

| Clause | Assignment | Notes |
|---|---|---|
| Before reporting suppressed, commit a serving tombstone and a durable index-removal intent together, or an equivalent atomic transaction; a tombstone records exact outpoint/service/chain, advertisement digest, decision, requester, policy revision, evidence reference, reason and optional local expiry; all serving paths must consult the effective tombstone or a coherently fenced materialization; an index-removal callback succeeding once is insufficient: public GASP or replay must not immediately reinsert the row | ADAPTER (storage) | Tombstone semantics are provider storage; noted. |
| Until downstream indexes are consistent, the serving fence blocks the row; suppressed is reported only after that fence is effective; BRC-193 subscribers receive a coherent source `withdraw` with a policy reason; clients must not interpret it as an on-chain spend; an in-flight snapshot opened before suppression cannot continue disclosing a row newly prohibited by local policy: terminate/reset it or apply an access-safe current serving fence | ADAPTER (fence/projection) | Serving fence machinery; not at this boundary. |
| Retain public evidence/history as required for verification and auditing; do not invoke a permanent-erasure hook unless a separate durable source preserves all required restoration state and the hook's original contract allows it; existing `outputEvicted` implementations may promise permanent removal; a new optional serving-policy companion is the appropriate extension; existing local admin endpoints remain local and are not exposed as peer-authorized routes | ADAPTER (retention/ops) | Operational. |
| Restoration is a new locally authorized decision referring to an exact earlier suppression; before exposing the output, revalidate its advertisement bytes, chain/currentness assessment, configured topic rules and all other active suppressions/bans; a spent output cannot become live merely because a peer withdrew a complaint; Reorganization can invalidate spend evidence but still requires reassessment and a recorded policy decision; expiry of a tombstone similarly initiates reassessment; it does not blindly restore stale cached rows | ADAPTER (policy/store) | Restoration evaluation is provider policy work; noted. |
| Commit restoration and any live membership event coherently; if another suppression remains, report actionStatus=applied for lifting the named decision and serving.state=suppressed with the remaining blockers; a successful action is distinct from permission to serve; a missing local output is recovered using the mandatory advertisement evidence and finite validation procedure in §7; unresolved validation stays pending and expires to rejected with reasonCode `request-expired` | IMPLEMENTED (shape of effect) / ADAPTER (evaluation) | The effect-outcome binding is checked (`decisionId`-iff-applied etc.); the revalidation procedure itself is provider policy (noted). |
| Authenticated requesters under a configured local requester policy; an unconfigured peer cannot gain privilege by holding a root advertisement | ADAPTER (auth) | Admission configuration. |
| Operators can submit separately bound requests to several selected roots and collect each signed result; retrying an unavailable root is bounded and idempotent; request propagation does not use a public transaction graph as a secret-control channel and cannot establish global agreement; coordination records are distinct from ordinary SHIP/SLAP token synchronization | ADAPTER (distribution) | Multi-root flow is a wallet/client concern (ADAPTER). |
| Required tests cover: unauthorized peer; wrong recipient/chain; altered request replay; spent evidence mismatch; absent evidence; partial batch acceptance; commit before crash; failed index removal with effective serving fence; cache/snapshot/live consistency; GASP re-admission; multiple suppressions; restoration under another ban; tombstone expiry; reorganization; new-outpoint publication. Tests MUST demonstrate at least two independently configured roots making different legitimate decisions, without presenting divergence as Bitcoin consensus failure | GAP (interoperability suite) | Two independent roots with divergent legitimate decisions is a conformance demonstration, not a record binding; this boundary's suite pins records/bindings only, never two roots; conformance claim NOT made. |

### Decision history, evidence and delivery fences (§7)

| Clause | Assignment | Notes |
|---|---|---|
| Every target includes `advertisement`, selecting the exact original SHIP/SLAP output, regardless of evidence.kind; a root can therefore evaluate suppression/restoration when its index lacks the row | IMPLEMENTED | `EvictionTarget.advertisement` selects the SPV-verified output and the verifier recomputes its digest for any evidence variant. |
| In owner-withdrawal, evidence.advertisement must select the same output and raw bytes; proof variants may differ but are independently checked; spent evidence proves actual consumption; operator-policy evidence does not replace the original advertisement | IMPLEMENTED | For withdrawals the verifier independently checks both BEEF proofs, requires the exact same transaction bytes, and binds both selectors to the target. The spend-specific verifier checks consumption. |
| The signed request body, including proofs, is immutable: insufficient history is completed only through configured bounded evidence resolvers or a new signed request ID carrying the additional package; pending work terminates before request expiry as applied/rejected, or at expiry as rejected/`request-expired`; a reorg restoration supplies original advertisement evidence plus the root's freshly selected chain/currentness context, never a stale assertion that a removed block proved unspent | ADAPTER (resolvers/policy) | Evidence resolution and reorg reassessment are provider work. |
| A restore target must bind to a retained decision on this root, same chain/service/outpoint/advertisementDigest; Knowledge of its ID confers no authority; the root's frozen request policy must explicitly authorize that requester to lift that particular decision (for example the original owner-withdrawal requester, or a configured operator); another root's ID or an unrelated outpoint fails invalid; each accepted suppress creates its own durable basis even if already suppressed | ADAPTER (policy) / IMPLEMENTED (binding) | The binding triple (chain/service/outpoint/advertisementDigest) is type-carried; authority evaluation is root policy (ADAPTER). |
| Applied suppression has affectedDecisionIds=[its new decisionId]; applied restore creates a new audit decision whose affectedDecisionIds=[the lifted suppression ID], atomically marking that basis inactive; restoring an already lifted basis is no-op with no new decisionId and affectedDecisionIds=[the requested basis]; pending/rejected have no decisionId and empty affectedDecisionIds; duplicate completed requests return the exact saved action outcome/revision, never apply again | IMPLEMENTED (exact bindings) / ADAPTER (effect) | The verifier binds applied suppression to its new decision ID and binds applied and no-op restores to the named prior basis. Pending and rejected outcomes carry no decision or affected IDs. Atomicity remains a storage duty. |
| For A and B independently suppressing X, the deterministic trace is: suppress A → applied(A), blockers[A]; suppress B → applied(B), blockers[A,B]; restore A → applied(RA), affected[A], blockers[B]; restore B → applied(RB), affected[B], blockers[] and eligible only after successful currentness/rule validation; replaying restore A returns its saved applied(RA), even after B changed, with a fresh separately versioned serving assessment; it must not imply RA lifted B; blockers are sorted by decisionId and carry each suppression's original policyDigest; the result's policyDigest is the frozen request evaluation policy; current broader local bans must be represented by root-issued durable blocking decision IDs as well, without fabricating a peer request | IMPLEMENTED (order/shape) / ADAPTER (trace) | Blocker ordering by decisionId is enforced (`blockers_sorted_strict`, law `bsv_plan_cat_live_services_blockers_sorted_reject`; fixture `eviction-result-rej-blockers-unsorted`); the two-root deterministic trace is a conformance demonstration (GAP; not claimed). |
| The root allocates one checked U64 serving-policy revision per committed transaction that changes any decision, pending disposition or effective serving assessment; all affected outcomes in that transaction receive that revision; several targets can share it; partial evaluation at different times allocates later revisions for only those new decisions; a no-op/replay preserves the original action revision; initial pending records use the current revision; their later terminal change allocates a new one; counter overflow is limited before effects | ADAPTER (revision allocation) | Revision assignment is provider state; nothing allocates revisions at this boundary; U64 arithmetic on revisions is available via the shared helpers. |
| Policy changes preserve completed actions and reject pending ones under the old frozen digest with `policy-changed`; expiry/reorganization reassessment is a separate root-authorized audit transition, not retroactive editing of a signed action; status signs a new envelope/issuedAt with immutable saved action outcomes plus current serving snapshots, each with their own revision; a historical signed result remains evidence of its observation time, not today's serving state | ADAPTER (policy/audit) | Noted/provider. |
| Require issuedAt < expiresAt, checked expiry arithmetic, the selected maximum lifetime and a finite configured future-clock allowance | IMPLEMENTED (floor+arithmetic) / ADAPTER (clock) | `issuedAt < expiresAt` enforced, `expiresAt ≤ issuedAt + 86400` checked add enforced; future-clock allowance is provider config. |
| Unknown/unauthorized status or replay returns not-found under current access policy, even when the signature is valid | ADAPTER (auth) / noted | Access policy. |
| Active suppressions, lifted-basis history needed for further restores, request semantic fences and result revisions remain durable for the service identity lifetime; compact evidence bodies may be reclaimed only when no active decision/restore/audit obligation depends on them; retain IDs/digests/outcomes and never reuse the request key | ADAPTER (retention) | Storage hygiene. |
| Serving has a single linearization gate shared by lookup/cache/snapshot/live/GASP-to-query adapters; build/hydrate a candidate response, then under a coherent read fence compare the effective policy revision and current authorization, validate every candidate row against current tombstones, and commit the complete bytes to the transport's send queue before releasing that fence; suppression commits obtain the corresponding write fence | ADAPTER (gate) | Storage/concurrency machinery; not at this boundary. |
| A retained live log's old output is subject to **current** prohibition, just like a snapshot; if replay would disclose a prohibited row, return reset-required before queuing those bytes; do not filter it while claiming uninterrupted replay; a later withdrawal alone does not authorize replay of the forbidden earlier output; new snapshots start after the suppression and exclude it; GASP may synchronize public transaction history under its own policy but cannot repopulate a suppressed serving view; restoration first verifies evidence/currentness, lifts only its named basis, applies all remaining blocks, and commits eligibility plus a coherent live membership event; failing revalidation leaves serving unresolved/suppressed | ADAPTER (projection) | Not at this boundary. |

## Cross-cutting and bead-boundary notes

| Item | Assignment | Notes |
|---|---|---|
| Shared `Chain` / `Outpoint` (BRC-194 §6 shapes, genesis 32 bytes) defined identically in `overlay_sessions.bend` and this module | IMPLEMENTED / GAP (dedup) | Duplication across bead-4 and bead-5 modules is deliberate (each bead is independently mergeable); unification remains a GAP (dedup pending). |
| Shared checked `U64`/`U32`/bytes helpers and typed ports | IMPLEMENTED | BRC-257 reply transactions use checked BEEF/SPV, and step proof verification is explicitly unsupported until keys are pinned. BRC-199 authenticates requests and results from the complete wire and separately verifies advertisement or spending evidence. BRC-211 verifies and selects signed reachability manifests. |
| BRC-192 (packet) and BRC-193/199/211/257 protocol layers re-stated or referenced, not re-implemented | DEPENDENCY / noted | Packet layer (BRC-192) and live observation (BRC-193) are shared with bead 4 and bead 5's own scope; error-envelope semantics (BRC-192 §6) is referenced not implemented. |
| RFC 8785 / JCS canonicalization | IMPLEMENTED (advertisement) / GAP (general) | The BRC-199 advertisement and request schemas have fixed canonical serializers. BRC-211 parses and canonicalizes the complete signed JSON object. |
| Base64 (BEEF, advertisement lockingScript) | IMPLEMENTED (digest) / GAP (packet ingestion) | The digest uses standard padded base64. BEEF evidence in the Bend type is decoded bytes. |
| Signed integers (`priority`) | IMPLEMENTED (sign × magnitude) | Modeled as `Priority{magnitude, negative}` with magnitude ≤ 2^53 − 1; negative priorities are representable and ORDER correctly under `cmp_priority` (a negative-50 sorts before anything non-negative; the two-root trace depends on this). |
| Marker script hash (BRC-211 §9 pinned constant) verified by an actual law over this workspace's SHA-256 | IMPLEMENTED (law) | `bsv_plan_cat_live_services_marker_script_hash` — independent recomputation pinned against the BRC's constant. |
| Laws pin exact closed vectors, nothing universal | IMPLEMENTED | 34 laws in LAWS.bend (`bsv_plan_cat_live_services_*`), all proven with `{==}`; groups 67–68 ALL PROOFS CHECK. |
| End-to-end / interoperability conformance (live snapshots across reconnects, two roots diverging, constant-time signing flows) | DEPENDENCY / GAP | Not claimed; no durable adapter or HTTP/auth tests exist at this boundary. |
| The `limited` error bound (BRC-193 §8) and output-list wire format (BRC-24) | GAP | Nothing sizes the response envelope here; the output-list format is referenced, not implemented. |

## Qualification for bsv-plan-proto-overlays-real

Pinned BRC revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

| Checked entry points | Evidence and inputs |
|---|---|
| `authenticate_eviction_request`, `check_eviction_request_window`, `authenticate_eviction_result` | BRC-199 exact signed wire, recipient/root, caller or relay authorization, frozen policy, ordered targets and outcome semantics. The provider owns durable request and serving fences, current authorization and clock. |
| `verify_eviction_advertisement`, `verify_eviction_spend` | BRC-199 binds the actual advertisement and optional owner withdrawal, or exact spending input, to the selected chain. The host decides whether its policy permits suppression or restoration. |
| `verify_manifest` and signed manifest selection | BRC-211 canonical payload, low-S signature and local issuer pin bind the service, version and sequence. Fetch, publishing and reachability are host duties. |
| `verify_step_lookup` | BRC-257 verifies the exact output and recognizes the requested proof envelope. BRC-252 §4 and BRC-257 §9 leave both SP1 program/key pins unfrozen, so the result supplies no authority to skip the origin walk. |
| BRC-193 record and cursor checks | Typed records enforce the bounded contract. Authentication of the transport uses the session verifier. Live wait, durable checkpoint and loss/reconnect behavior require a host implementation. |

The retained interpreter verifications exited 0 for the 184 overlay-session
cases (96.2 s, 4,284,464 KiB peak group RSS) and the 103 live-service cases
(55.2 s, 3,080,340 KiB peak group RSS). Altering
`collection-beef-verify-available` or `proof-verify-unsupported` exited 1 at
the selected case (87.3 s and 43.6 s). These checks used Bend 2.0.40.

## Historical clause tallies

(The table predates the verification checkpoints above. Tallied mechanically over the assignment column of every row above; each row
contributes exactly one assignment keyword at the head of the cell.)

| Assignment | Count |
|---|---|
| IMPLEMENTED | 90 |
| DEPENDENCY | 7 |
| ADAPTER | 108 |
| GAP | 13 |
| AMBIGUITY | 1 |
| Total normative rows | 219 |

Counts recomputed mechanically at ledger time by `.scratch/tally_ls2.py`
(pipe-aware cell parser; embedded `|` inside backtick spans handled; tally-table
rows excluded). The single AMBIGUITY row: the endpoint `url` ranking tie-break alphabet — the reference
implementation compares by code point and the listed JavaScript readers compare by
UTF-16 code unit; the two agree on ASCII and diverge above U+FFFF (locators that
differ above U+FFFF tie-break differently, per the BRC's own compatibility note 4).
Every GAP above names the missing primitive and the file or bead that owns it.

**Whole-bead coverage roll-up** (this bead only; this is NOT whole-BRC conformance):
BRC-193 boundary IMPLEMENTED (Open/Read/Close bodies, limits minimum+clamp, Batch
records with through≤highWater and expiresAt≤replayUntil, checked deadline arithmetic,
group records with strictly increasing sequences) with storage/reset/long-poll/
reconciliation/`limited` explicitly as ADAPTER rows and DEPENDENCY on the error
envelope; BRC-199 boundary IMPLEMENTED (request/result records: target ordering,
evidence variants, `restores` exactly-for-restore, decisionId-iff-applied,
blockers ordered by decisionId) with compiled spent and advertisement evidence
verification. Request signatures and relay attribution are verified. Result signatures,
retention, restore currentness and the two-root conformance trace remain open; BRC-211 boundary IMPLEMENTED
(payload records, six+unknown kinds and ranks, endpoint ordering, seq floor,
issuer-key build-pin decision, marker hash law) with executable token decoding,
canonicalization, signature checking and highest-valid-sequence selection; BRC-257 boundary IMPLEMENTED (lookup/audit request bodies, the u8-prefixed
proof-context parser, the 1Sat claim codec) with step-proof verification as a port and
nothing claimed about proof correctness.
