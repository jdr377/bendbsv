# Overlay market, non-final proposal sessions & purchases — requirements ledger

Bead: `bsv-plan-cat-overlay-sessions` (Batch IX, worker lane). Contract module:
`pkgs/protocols/overlay_sessions.bend`. Fixture suite:
`conformance/fixtures/overlay-sessions/contract_fixtures.jsonl` (170 lanes; generated
by `generate_contract_fixtures.py`; executed through `scripts/conformance.py`
with `conformance/overlay_sessions_contract_runner.bend`).

**Historical backend record (2026-11-19).**
`--backend interpreter`: **170/170 PASS**, report `.scratch/overlay-sessions-report.json`,
run 30.41 s, peak RSS ≈ 2.39 GiB, `compiler_seconds = 0.0`
(clang not found by the harness inside WSL), exit 0.
`--backend native`: **FAILED — "the machine stack overflowed (a deep recursion, or a
literal too large to expand)", exit code 1** (never reaches the run phase). This is the
documented Bend 2.0.40 native-emission class for large contract runners on this host;
the interpreter backend is the accepted evidence. This is NOT relabeled as native
success, and beads 1–2 native passes remain theirs alone.
`kernel_checked = 0`. Module `bend pkgs/protocols/overlay_sessions.bend --check-only`:
**ALL PROOFS CHECK**. Grouped proof gate for changed groups (`scripts/proof_groups.py
--emit-only --out-dir .scratch/proof_groups`): `group_66` ALL PROOFS CHECK (4.31 s),
`group_67` ALL PROOFS CHECK (0.69 s). Full gate not run per batching policy.

**Coverage statement.** Clause-level coverage for BRC-178 (Race-Settled Collection
Markets), BRC-194 (Overlay Capabilities and Non-Final Proposal Sessions) and
BRC-196 (STEAK with POTATOES), exactly as far as the named contract boundary goes.
**Contract coverage is not whole-BRC conformance.** Every normative statement below is
assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/overlay_sessions.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

Fixture provenance: expectations chosen from the pinned BRC clauses (the four query
classes, the 64-bound on threshold/topK/ranking, the `K >= t unless t == 1` rule, the
floor-fee ≥ 1 rule, the attestation/delivery preimage texts, the complete-payload hash
rule, the BRC-194 closed profile registry matrix, the canonical-base URI spelling rules,
the status-binding matrix of §196-5, the `recoveryUntil >= purchaseUntil + 86400` rule,
and the checked `tipHeight - height + 1 >= confirmations` rule) or from host-port
semantics (`unavailable`). None were taken from implementation output. `ts-stack`
overlays sources were consulted ONLY as a cross-check; no undocumented behavior was
copied over a pinned clause. The BRC-178 example attestation and the FIPS 180-4
sha256("abc") digest (pinned as bytes `ba78...15ad`) are used only inside closed
fixtures/laws.

Cross-cutting decisions (apply to every BRC in this ledger):

- **Digest and signature binding.** The BRC-178 attestation and delivery
  verify their signed preimages. The author-document proposal and policy
  digests are derived from BRC-192 canonical bytes and the proposal signature
  is checked by Bend. Capability discovery verifies the complete canonical
  packet. Purchase delivery recomputes the signed release-evidence digest
  within the retained purchase context.
- **`U64` everywhere the BRC says `U64`.** The attestation and delivery
  preimages render `payloadSize` directly from the two words.
- **Ports never take a Boolean argument that a caller controls to "fake success".**
  Market and processor signatures use BRC-77. The typed
  `verify_mined_release` entry point verifies release BEEF against the
  selected view. `collection_beef_verify_availability` covers BRC-178
  payment evidence and lookup supplements. Purchase release has its own
  typed verification entry points.
- **BRC-192/BRC-193**: primitives of the packet layer (BRC-192) and of the
  lookup/live-observation layer (BRC-193) are NOT this bead's boundary; they are
  named where the 194/196 texts invoke them, and bead
  `bsv-plan-cat-live-services` (this batch, bead 5) owns them.
- **Timestamps**: `U64` epoch seconds for BRC-194/BRC-196 (the BRC types are
  `U64`); ISO 8601 strings for BRC-178 (`expires`, `attestedAt`) carried
  opaquely; full RFC 3339/ISO 8601 grammar validation is not implemented.
- **Local HTTP**: accepted only under a caller-supplied `local_http` flag
  (the 0194 local-development exception); never from an advertisement. All
  identity, chain, path and selection checks still apply.
- **Canonical IPv6 bases** use brackets, lowercase, minimal hextets and the
  leftmost longest zero compression. The validator uses dotted decimal for
  the mapped and translated IPv4 prefixes identified by RFC 5952 §5. The
  caller supplies an already canonical ASCII URI, including any IDNA A-labels.

## Authenticated overlay session checkpoint

`bsv-plan-proto-overlays-real`, pinned BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

- **Contract.** BRC-194 §1 and §6 require both selection headers on signed
  requests and echoed on signed responses. `verify_overlay_request` and
  `verify_overlay_response` use the BRC-103/104 transcript verifier, bind
  both selection values and the authenticated peer to the retained session,
  enforce its byte limits and exclusive deadline, and return the verified
  frame with updated nonce state. Requests bind the exact endpoint target
  including the query. Responses bind the originating request ID. The
  caller supplies trusted time, the selected and authenticated manifest/peer,
  the service-scoped endpoint and session, and the outstanding request ID.
  The adapter persists nonce state before acting on acceptance and applies
  application authority to the verified body.
- **Contract.** BRC-178 §§Attestation payload, Client ranking and Host
  collect response require the BRC-77 signer to be the session's host
  within the open query. `verify_market_attestation` returns the verified
  preimage. The quoted fee and host-claimed time sit outside this preimage.
  `verify_market_delivery` binds the winning hash and size before returning
  the complete verified payload. The caller supplies the authenticated
  peer, query context, expected commitment and BRC-77 verifier key when
  the signature is recipient-bound. Canonical payload construction and
  any overlay-lookup BEEF supplement require their own checks.
- **Vectors.** `authenticated_sessions.mjs` runs 28 compiled cases with
  two altered-expectation controls via
  `conformance/check_receipts_and_positions.mjs` in the full gate.
  `authenticated_vectors.json` records the published BRC-178 signature
  and canonical payload bytes from `overlays/0178-vectors.json`. The
  BRC-104 wire transcripts and BRC-42/DER signatures were independently
  generated with `encode_http_req`, `encode_http_resp` and
  `sign_auth_der` from the Python auth-real fixture oracle. Their bodies
  are synthetic transport bytes. Expected outcomes follow the pinned
  BRC clauses and the local deadline policy.
- **General proof.** The expiry gate rejects an expired retained binding
  for every peer, selection and body-limit verdict. The local law is
  `bsv_plan_cat_overlay_sessions_expired_binding_rejected`.

**Targeted verification (Bend 2.0.40).** Both changed Bend files passed
`bend <file> --check-only` (exit 0).
`scripts/proof_groups.py --check-prefix bsv_plan_cat_overlay_sessions_`
passed groups 64 and 65 (exit 0, 6.6 s and 5.8 s).
`node conformance/check_receipts_and_positions.mjs` passed 305 compiled
fixtures including the 28 overlay session cases and all altered-expectation
controls (exit 0). The session module compiled to ESM in 4.4 s.
`scripts/conformance.py` with the overlay session contract runner and the
interpreter backend passed 184 fixtures (exit 0, 50.8 s, peak RSS 2.45 GiB).
The altered availability expectation failed on its exact case (exit 1, 51.3 s).
Capability evidence, library graph, and the live bead plan checks exited 0.

Durable application transitions remain open. The signed proposal and
BRC-196 checkpoints below describe the implemented evidence checks.

## BRC-178 (Race-Settled Collection Markets)

### Scope, roles, trust boundary (§Scope, §Roles and trust boundary, §Authentication)

| Clause | Assignment | Notes |
|---|---|---|
| Host trusted only to store and return bytes; host-advertised timestamps/ranks/first claims untrusted; arrival measured on the client | IMPLEMENTED (record model) / ADAPTER (receive-time measurement) | `Attestation.attested_at` is carried opaquely and is NEVER a ranking input; the race ranking is the receive-ordered filtered list (`race_ranking`, law `bsv_plan_cat_overlay_sessions_anchor_order_ok`/`…_reject` for the BRC-194 anchor order; ranking law via `race-ranking-count` fixture). |
| Host signature trusted only as a statement by that host's identity key | IMPLEMENTED | BRC-77 verification binds the signed preimage to the selected BRC-103 peer in `verify_market_attestation` and `verify_market_delivery`. |
| Hosts payout/identity key; authenticated client identity is the account for rate limits and reputation | ADAPTER (auth) / DEPENDENCY | Identity binding is BRC-31/BRC-103 territory (bead 1 territory as well); identity keys are carried as SEC-1 compressed keys and shape-checked. |
| Replay protection follows BRC-103 session nonces; host MUST NOT settle a query identifier twice; repeated collect answered with the recorded delivery | ADAPTER / DEPENDENCY (BRC-103) | Session state, replay fencing and retention are host/store duties. No sequence state is kept here; recorded as GAP for the store layer (bead: not this bead). |
| A collected message lost in transit costs a retry, not a second fee | ADAPTER (policy) | Out of scope here; noted. |
| `t = 1`, `K = 1` restores single-server mode and is permitted | IMPLEMENTED | `t = 1` lifts the `K >= t` rule (`query-ok-single` fixture). |
| A client that wants availability from a set of hosts MUST NOT depend on any one host | IMPLEMENTED (eligibility) | `threshold_met` / `distinct_hosts` implement the threshold; the payer's policy beyond the threshold is out of scope. |

### Canonical payload hashing (§Canonical payload hashing)

| Clause | Assignment | Notes |
|---|---|---|
| The content hash is `SHA-256(canonicalPayload)` | IMPLEMENTED (boundary check) / GAP (canonical encoders) | `delivery_hash_ok` checks a supplied payload against a supplied content hash (law `bsv_plan_cat_overlay_sessions_delivery_hash_ok` over the FIPS 180-4 sha256("abc") vector); the canonical encoders themselves are NOT implemented: they require JSON (message-list / message-body) or outpoint-section (overlay-lookup) encodings from BRC-33/BRC-24 territory, i.e. a JSON engine this boundary deliberately does not carry. |
| `message-list` canonical encoding: keys `messageId`, `sender`, `body` in that order, RFC 8785 strings, sorted by messageId/sender/body by code point, empty list hashes `[]` | GAP | JSON canonicalizer not present; not invented. The BRC-33 message object model lives in bead 1 territory. |
| `message-body` canonical encoding: compact JSON, keys sorted lexicographically, no insignificant whitespace; the attested hash MUST be over these canonical bytes, not storage bytes | GAP | Same reason. |
| `overlay-lookup` canonical encoding: `outpoint section of the BRC-24 octet-stream encoding of an output-list`, entries sorted, duplicates removed; BEEF supplement not hashed | GAP | The outpoint section codec is partially covered here only at the level of the shared `Outpoint` shape (txid ‖ varint outputIndex); BEEF parsing, context bytes, sorting of outpoints, and the varint codec itself are not wired for hashing here (GAP). |
| `relay-lookup` canonical encoding: the raw response body the relay would return | GAP (trivial by value) / DEPENDENCY | The raw body is opaque to this boundary; hashing is `delivery_hash_ok` over whatever bytes are supplied. |
| Implementations MUST use the table; a host attesting SHA-256 of non-canonical bytes is not interoperable | ADAPTER (policy) / GAP (encoder) | No canonical encoder exists to diverge from. Recorded as GAP; nothing is pinned that the BRC pins. |

### Query identifiers (§Query identifier)

| Clause | Assignment | Notes |
|---|---|---|
| Query object shape: type, client, hostSetHint?, params{recipient, messageBox}, maxFeeSats, floorFeeSats, threshold, topK, raceMs, expires, nonce | IMPLEMENTED | `MarketQuery` models the pinned fields (params are fixed to BRC-33 message-box fields). Fixtures `query-ok`, `query-ok-single`. |
| `queryId` is SHA-256 of the canonical UTF-8 JSON of the query object as lowercase hex; RFC 8785 subset; numbers safe integers; a non-integer or unsafe number is invalid | GAP | RFC 8785 canonicalization not implemented; `query_id` carried opaquely everywhere (the fixture `query-ok` uses an opaque 32-byte value). |
| Numbers restricted to safe integers `|n| ≤ 2^53 − 1`; non-integer or unsafe number invalid | ADAPTER / GAP | No JSON number model at this boundary; the U64 amounts that flow through are within safe-integer range but that is not machine-checked here (GAP). |
| A host MUST recompute `queryId` from the query body and MUST ignore any client-supplied queryId | ADAPTER (host behavior) / GAP | Pins JSON fidelity this boundary does not assert. |
| `threshold`, `topK`, and the length of a collect ranking MUST NOT exceed 64 | IMPLEMENTED | `u32_in_1_64`, `query_topk_ok`, and `ranking_ok` (fixtures `query-rej-threshold-65`, `query-rej-topk-65`, `collect-rej-ranking-65`). |
| Client broadcasts the query to every host it is willing to pay; hosts not listed MAY still answer; hostSetHint is an optimization, not an allow-list, unless `strictHosts: true` (implementation-defined) | AMBIGUITY | `strictHosts` is implementation-defined per the BRC and is not modeled (no reads of the flag exist anywhere; the hint list is validated but never used as an allow-list). |
| `expires` is ISO 8601 | IMPLEMENTED (shape) / GAP (grammar) | `expires` is required to be nonempty printable ASCII (`string_printable_nonempty`); the ISO 8601 grammar and any freshness/expiry evaluation are NOT implemented here (GAP; evaluation is the host's clock duty and `raceMs` bounds are also unpinned). |
| `raceMs` adaptation from observed RTT; randomization OPTIONAL | IMPLEMENTED (carried) / GAP (semantics) | `race_ms: U32` is carried with NO bound and NO adaptation policy; no bound is invented (see ledger AMBIGUITY family). |
| `K MUST be >= t unless t = 1`; defaults `t = 3`, `K = 5`, `raceMs = 400`, `floorFeeSats = 1000` (MUST be ≥ 1) | IMPLEMENTED | `query_topk_ok` enforces `K >= t unless t == 1`; `floor_fee_ok` enforces `≥ 1`; `max_fee ≥ floor_fee` (`query-rej-max-lt-floor`); defaults are not pinned into validation (values are caller-chosen; the fixture uses 3/5/400/1000/2000). |
| `floorFeeSats` MUST be at least 1 ("Floor fee") | IMPLEMENTED | `query-rej-floor-zero` (BadFloorFee), `economics-rej-floor-zero`. |

### Phase 1 — Attest (§Phase 1 — Attest; §Attestation payload; §Client ranking; §Default parameters)

| Clause | Assignment | Notes |
|---|---|---|
| Attestation payload: type=`attest`, queryId, host, contentHash, payloadSize, quotedFeeSats, attestedAt, signature | IMPLEMENTED | `Attestation` + `attestation_ok` (fixtures `attestation-ok`, `attestation-rej-*`). |
| Attestation preimage is UTF-8 lines joined by `\n`: `BRC-178 attestation` ⏎ `<queryId>` ⏎ `<host>` ⏎ `<contentHash>` ⏎ `<payloadSize decimal>`; no trailing separator; byte order as received; decimal rendering | IMPLEMENTED | `attestation_preimage` (laws `bsv_plan_cat_overlay_sessions_attestation_preimage`; fixture `attest-preimage`, escaped newlines transport). `size_decimal` renders `payloadSize` with U32 limb division. Both preimage suites cover zero, 2^32 and U64 maximum. |
| `quotedFeeSats` is the host's floor for this payload; host is bound by it at collect time | IMPLEMENTED (shape) | `quoted_fee_sats ≥ 1` enforced (`attestation-rej-quoted-fee-zero`); binding is collect-time host behavior (ADAPTER). |
| `attestedAt` is host-claimed, untrusted for ranking | IMPLEMENTED (opacity) | Never inspected for ranking. |
| Host MAY attach the payload in Phase 1; client MAY hash early but MUST still wait for race window and threshold before paying | ADAPTER (client policy) | Not enforced; the race window is the client's clock. |
| Client ranking: arrival order; discard invalid signature/expired queryId/mismatched host; group by contentHash; after raceMs or satisfied-by-t select most-attested hash with tie-break to earliest; winning hash fewer than t distinct hosts → do not pay; order winning-hash attestations by arrival | IMPLEMENTED (ranking shape) / GAP (policy) | `race_ranking` (filter by winning hash, receive order preserved — the sort is the receive order of a single client; ties need no reordering). Selection-of-winning-hash, raceMs expiry, and the not-pay branch are client policy — GAP (policy engine, not a pure boundary). Distinct-host counting: `distinct_hosts` + `threshold_met` (fixture `distinct-hosts`, `threshold-met-2-of-2`, `threshold-met-3-of-2`, law via fixture suite). Arrival measurement itself is the client's receive path — ADAPTER. |
| `raceMs` MAY be adapted; randomizing OPTIONAL | IMPLEMENTED (carried) | No bound invented; see query section. |
| Default parameters t=3, K=5, raceMs=400, floorFeeSats=1000 | IMPLEMENTED (fixture values) | Values used in fixtures; not pinned into the boundary. |
| Eligibility threshold: a host is eligible only if it is one of at least `t` distinct hosts attesting the same contentHash for that queryId; isolated possession is not enough; propagation not required | IMPLEMENTED | `distinct_hosts` + `threshold_met` over the ordinary case; "for that queryId" is enforced at the attestation level only by construction (a caller feeds attestations for one query); cross-query filtering is the caller's — noted. |
| A host attesting a hash it does not hold then failing collect burns reputation | ADAPTER (reputation) | Local reputation is explicitly local; not modeled. |

### Phase 2 — Collect and pay (§Phase 2 — Collect and pay; §Square-root weights; §Host collect response)

| Clause | Assignment | Notes |
|---|---|---|
| Collect request: type=`collect`, queryId, contentHash, ranking (ordered host keys, fastest first), payment{derivationPrefix, derivationSuffix, transaction(Atomic BEEF base64)}, grant? | IMPLEMENTED | `CollectRequest`, `PaymentObject`, `CollectionGrant`; fixtures `collect-ok`, `collect-rej-*`; `ranking` length ≤ 64 with each key valid 33-byte SEC-1 compressed (fixture `collect-rej-ranking-65`). |
| `ranking` carries hosts attesting the winning hash; a client MUST NOT pay a host that attested a different hash | ADAPTER (client policy) | Not machine-checked here (the winning hash is the caller's input to `race_ranking`/`distinct_hosts`); recorded as ADAPTER. |
| Payment is a single transaction with one output per paid host; outputs only for hosts that attested the winning hash | ADAPTER (wallet) / GAP (construction) | Payout transaction construction is BRC-29/BRC-100/BRC-95 territory — not built here. |
| `derivationPrefix` is base64 of the 32 `queryId` bytes; `derivationSuffix` is base64 of the two-byte big-endian rank; both standard base64 (BRC-100) | IMPLEMENTED | `verify_market_collect` compares both canonical strings before deriving the exact BRC-29 payout script. |
| `payment` object in the collect body (avoids header limits); hosts SHOULD also accept BRC-105 `x-bsv-payment` header | ADAPTER (HTTP) | Header mapping is host behavior. |
| **Square-root payout weights**: `weight(i) = sqrt(k - i + 1)`, `k = min(K, number of ranked hosts that attested the winning hash)`; `R = max(floorFeeSats, client-chosen fee, sender grant remainder)`; `S` summed `weight(1)` first; quotient evaluated as `(R * weight(i)) / S` multiplication-first; correctly rounded binary64 ops; `floor` applied only at payout; remainder added to rank 1 | GAP | **Not implemented.** IEEE-754 binary64 `sqrt`, `+`, `*`, `/` do not exist at this boundary (the workspace carries no IEEE-754 semantics in Bend). The pinned vectors in `ReferenceRepos/BRCs/overlays/0178-vectors.json` (weights, S as binary64 bit patterns, floors, remainder handling, fees 2..BSV-supply, k 1..64, "smallest fee that pays every rank") are NOT consumed here; consuming them requires the binary64 codec to be implemented first (bead: not this bead; recorded as GAP with the vectors file cited by path). No satoshi magnitude is approximated or re-derived. |
| `ceil(S)` raises so every one of k ranks receives ≥ 1 sat; at 1000 sats no share floors to zero for any k ≤ 64 (`k = 5` split 269, 238, 206, 168, 119) | IMPLEMENTED (comment only) / GAP | The 1000-sats no-zero fact is noted in `floor_fee_ok`'s comment; not machine-checked (no splitter exists). |
| `minPayoutSats` advertised by each host; a client MUST NOT create an output or send a collect below it; the ranking sent to other hosts is unchanged | ADAPTER (host advertisement) / GAP (split) | No splitter; `EconomicParams.min_payout_sats` is carried opaquely with NO bound (see `economics-ok` fixture; not invented). |
| Host at rank i MUST accept a collect whose output is at least `max(minPayoutSats, floor((quotedFeeSats * weight(i)) / S))`; MUST NOT demand the remainder; remainder-free share is non-decreasing in the fee; host MUST NOT re-evaluate its floor at collect time | IMPLEMENTED (amount comparison) / DEPENDENCY (binary64 quote) | The retained host quote supplies the minimum for the validated ranking. The verifier checks an unambiguous positive payout against that minimum. Quoting requires the pinned binary64 formula and the verified race record. |
| A rank whose payout is zero gets no output and no collect; paid ranks are always 1..m | ADAPTER (wallet policy) | Follows from the splitter; not built. |
| Delivery: `type=payload`, queryId, host, contentHash, payloadSize, payload (base64), supplement?, signature | IMPLEMENTED | `Delivery` + `delivery_ok` + `delivery_preimage` ("BRC-178 payload\n…"; law `bsv_plan_cat_overlay_sessions_attestation_preimage`-family; fixture `payload-preimage`). |
| Delivery preimage leading tag differs from the attestation preimage so attestation signatures cannot replay as delivery signatures | IMPLEMENTED | `verify_market_delivery` uses the delivery preimage, with `market-delivery-attestation-replay` exercising a cross-domain signature. |
| The client MUST hash the entire received payload; accept only on hash equality with the committed `contentHash` and `length == payloadSize`; a prefix is not sufficient | IMPLEMENTED | `verify_market_delivery` combines signed context, full-payload SHA-256 and exact size, with published, truncated and tampered payload fixtures. |
| On mismatch the client MUST NOT acknowledge and SHOULD lower local reputation | ADAPTER (client policy) | Not enforced; policy. |
| The payout broadcasts when the collect requests are dispatched; bounded by `maxFeeSats` | ADAPTER (wallet) | Not built. |

### Verified BRC-178 collect payment and lookup delivery

Under BRC-178 §Canonical payload hashing and §Phase 2, the two entry
points qualify evidence for the receiving host and for the client.

- `verify_market_collect` takes the authenticated payer, the retained
  query and winning hash, the validated ranking's frozen payout minimum,
  and the configured host key. It checks an unexpired collect and its
  one-based ranking, rejects repeated host identities, derives the
  canonical prefix and two-byte rank suffix and checks one positive
  BRC-29 output in the verified Atomic BEEF subject. It returns the exact
  output index, rank and amount. The host supplies the authentic race
  record, ranking policy, floor computation and chain view. Durable
  replay, internalization and optional grant eligibility remain host inputs.
- `verify_market_lookup_delivery` verifies the BRC-77 delivery and its
  full payload commitment. Then it checks the exact split between the
  signed outpoint section and the independent BEEF supplement, strict
  lexicographic txid/index/context order, and each output through BRC-24
  SPV verification. A second proof variant may resolve the same signed
  entries. Each candidate payload and supplement has a 1 MiB ceiling.
  The caller supplies the retained winning hash and size, the selected
  overlay-lookup class, chain view and resource policy.
- The 30 compiled cases use independently serialized transactions, a
  synthetic anchored block, Node/OpenSSL BRC-42 derivation and BRC-77
  signatures. They exercise wrong rank and payer, duplicate scripts, a
  payout below the frozen minimum, a missing outpoint, forged payload,
  a misplaced supplement boundary, proof substitution and sort order.

### Sender-funded collection grants; honor; floor fee; trackers (§Sender-funded collection grants, §Optional query deposits, §Floor fee, §Bootstrapping and default SLAP trackers, §HTTP binding)

| Clause | Assignment | Notes |
|---|---|---|
| Sender MAY attach a collection grant; recipient spends it at collect time; protocol ID `[2, "BRC-178 collection grant"]`, key ID = messageId as decimal string | IMPLEMENTED (shape) / ADAPTER (unlock) | `CollectionGrant{satoshis, expires, min_threshold, transaction}`; unlock derivation (BRC-42/BRC-29) is host duty; `transaction` is carried opaquely (BEEF validation is a port). |
| The grant transaction pays an output the recipient's identity key can unlock under BRC-42/BRC-29 | ADAPTER (crypto) | Not computed here. |
| Message box host MUST store the grant with the message and release details to the authenticated recipient on `listMessages` | ADAPTER (storage) | Host duty. |
| A grant MUST meet the floor fee; effective floor for the client is the maximum of the protocol default and the hosts' advertised floors; hosts MAY refuse grants below it; the floor MAY vary with payload size (+1 sat per 1024 bytes, rounded up) | IMPLEMENTED (floor ≥ 1) / ADAPTER (gossip policy) | Protocol floor ≥ 1 enforced (`grant-ok`, `grant-rej-zero`); the +1-per-1024 schedule and effective-floor max are unpinned client policy (not invented). |
| Unspent grant expires; sender MAY sweep at any time after `expires`; hosts MUST stop advertising expired grants | ADAPTER (storage/clock) | Not tracked; `expires` is carried opaquely (ISO 8601, no grammar). |
| Honor plus reputation is the default profile; optional query deposit (`depositSats`, `depositTx`, `refundIfNoPayloadMs`); proof of non-payment = collect transcript + absence of payout in a subsequent window | ADAPTER (reputation) / GAP (deposit machinery) | Deposits are OPTIONAL by the BRC; not implemented; recorded as GAP. Reputation is local policy. |
| Floor fee default 1000; at 2 sats k=5 splits `[2,0,0,0,0]`; every one of k ranks receives a satoshi only when `R ≥ ceil(S)` (9 for k=5, 346 for k=64); at 1000 no share floors to zero for k ≤ 64 | IMPLEMENTED (floor rule) / GAP | See square-root rows; the constants are noted in comments, not machine-checked. |
| Default SLAP trackers MUST be signed, versioned, replaceable; `hostSetHint` SHOULD init from tracker list then refined by local reputation; eclipse does not fill t | ADAPTER (client policy) / DEPENDENCY (BRC-23/BRC-25) | Tracker list handling is BRC-23/BRC-25 territory (bead 1 ledger records those); not re-derived here. |
| HTTP routes: POST `/economic/query`, POST `/economic/collect`, GET `/economic/params` (unauthenticated); payments ride BRC-105 headers `x-bsv-payment-version`, `x-bsv-payment-satoshis-required`, `x-bsv-payment`; a BRC-33 `listMessages` call MAY be answered as a `message-list` query without the extra hop; hosts that do not implement BRC-178 ignore those fields | ADAPTER (HTTP) / IMPLEMENTED (params shape) | HTTP routing is host behavior; `/economic/params` body shape IMPLEMENTED (`EconomicParams`, `/economic/params` object: `version`, `host`, `threshold`, `topK`, `floorFeeSats`, `minPayoutSats`, `maxQueryTtlMs`, `classes[]`; fixtures `economics-*`); classes entries are required nonempty printable (not restricted to the four defined classes — recorded decision). |
| `/economic/params`: `topK` advertises the largest K the host accepts; a larger K is refused because a longer ranking dilutes every share | IMPLEMENTED (shape) | `top_k: U32` in 1..64 enforced; refusal is host behavior (ADAPTER). |

### Examples, generalization, security (§Examples, §Generalization, §Security considerations)

| Clause | Assignment | Notes |
|---|---|---|
| Example attestation (type, queryId `a4f1...`, host `02c0...`, contentHash `9f86...`, payloadSize 184, quotedFeeSats 1000, attestedAt 2026-09-18T18:59:01.233Z) | IMPLEMENTED (specimen only) | The example attestation shape is exactly the fixture `attestation-ok` with synthetic bytes; no signatures are evaluated. Not a conformance claim of the §Examples bytes. |
| Example collect: fee 12, k=5, outputs 5/2/2/2/1; `derivationSuffix` `AAE=`/`AAI=`/`AAM=`/`AAQ=`/`AAU=` (ranks 1–5) | GAP | Requires the splitter (see square-root rows) and base64. |
| Example empty-wallet collect (20-sat grant; recipient never funded a wallet) | ADAPTER (narrative) | Flow narrative; no boundary constraint. |
| Generalization: any deterministic byte-string read can use the market (UHRP, handles, relay lookups); writes are not raced for payment | IMPLEMENTED (class model) | The four declared query classes are all admitted (`class_ok`); `relay-lookup` covers the generalization for this bead's boundary. |
| Security considerations list | ADAPTER / noted | All rows land on: client-measured arrival (implemented), t as liveness/safety tradeoff, `maxFeeSats` bounds loss, complete-payload hash check (implemented), reputation (local), trackers as trust root (bead 1), canonicalization disagreement fails threshold (host behavior), grants are value (transport), attested-then-fail (reputation), fuzz leak (accepted UX). Nothing here re-opens them; each is ADAPTER or noted IMPLEMENTED as above. |

## BRC-194 (Overlay Capabilities and Non-Final Proposal Sessions)

### Signed discovery and selection checkpoint

- **Contract.** `verify_capabilities` parses the closed BRC-192 packet and
  recomputes the signed preimage from its JSON tree. It checks public BRC-77
  and matches the signer, declared identity and any authenticated BRC-104
  peer against the expected identity. The expected approved base, exact
  chain, exclusive expiry and local clock window all bind the verification.
- **Profiles.** The six registered parameter objects have closed outer
  schemas. Positive limits, acquisition recovery minimums, bounded unique
  lists, BRC-196 release policy alternatives and proposal-policy digests
  are checked. Each service-rules digest binds the exact signed rules object.
  Selection requires a locally installed digest and exact service kind,
  name and profile. It checks expiry again and supplies the capability
  digest, peer and bounds for the authenticated session. Local HTTP can
  select lookup-live only.
- **Canonical bytes.** The shared JSON reader retains the complete signed
  object, including unknown non-critical extension values, and orders keys
  by UTF-16 code units. Duplicate decoded keys, malformed UTF-8 and lone
  surrogates fail. Unknown critical extensions fail closed. BRC-211 keeps
  its ASCII-key requirement and decimal integer token policy. BRC-192
  accepts decimal and exponent spellings of exact safe integers, including
  signed zero. Bend checks the decimal coefficient and exponent with exact
  arithmetic, rejects fractions and values outside the safe-integer range,
  and preserves the separate canonical decimal-string grammar for U64 fields.
- **Vectors.** The pinned BRC-194 capability fixture exercises all six
  profiles. An independent Node SHA-256, ECMAScript JSON and Node/OpenSSL
  BRC-77 oracle covers modified signatures and identities, UTF-16 key
  ordering, parameter and rule mutations, exact expiry and local HTTP.
- **Reproduction.** The compiled suite passed 33 new discovery cases, 105
  overlay-session cases and 127 live-services cases with altered-expectation
  controls. Both protocol modules passed `--check-only`. Targeted proof groups
  64–67 passed in 26.6, 25.8, 31.0 and 24.6 seconds. The retained interpreter
  suites passed all 184 overlay-session cases and 103 live-services cases in
  84.3 and 49.9 seconds. The altered `capabilities-ok` and
  `signature-verify-available` expectations exited 1 at the named row.
  Capability evidence, import graph and live plan audits exited 0.
- **Numeric wire verification.** The compiled suite passed 16 new BRC-192
  discovery cases and one BRC-211 dialect regression. It rejected the
  altered exponent case. Both Bend module checks passed, and targeted
  proof groups 64–67 passed in 23.3, 19.3, 21.7 and 22.1 seconds. The
  retained interpreter suites passed 184 overlay-session cases in 62.9
  seconds and 103 live-services cases in 40.3 seconds. Their altered
  expectations exited 1 at the named rows in 67.3 and 28.1 seconds.
- **Remaining acceptance.** Capability input checks the 256 KiB wire ceiling.
  Generated Node at that ceiling is unqualified under `bsv-shea`. The
  Bracketed canonical IPv6 is covered in the checkpoint below. Registered
  application-specific rules and schemas are installed by the host.
  Successful discovery carries no wallet, payment or admission authority.

### Canonical IPv6 checkpoint

- **Contract.** BRC-194 §6 requires a canonical bracketed IPv6 literal. The
  validator enforces RFC 5952 spelling, rejects zone identifiers, and reuses
  the canonical port and path checks. A root path is represented by the empty
  string. The approved and requested endpoints must still match the signed
  manifest exactly.
- **Vectors.** The retained capability case uses the §6 URI verbatim. The
  compiled discovery suite includes literal, port and path boundary cases,
  plus signed manifests built with Node/OpenSSL for the published URI, a
  different approved endpoint, and a noncanonical spelling.
- **General proof.** A missing closing bracket is rejected for any path and
  HTTPS/local-HTTP selection at the IPv6 authority boundary. Closed laws
  cover the published URI and rejection of a single-word compression.

- **Verification.** The changed module, contract runner and dependent
  live-services module passed Bend checks. The compiled protocol evidence
  runner passed all 153 overlay-session cases and rejected the altered
  `capability-ipv6-published-base` expectation. The retained interpreter
  suites passed 184 overlay-session cases in 88.1 seconds and 103 live-services
  cases in 35.7 seconds (exit 0). Their altered expectations failed at the
  named rows in 86.1 and 31.3 seconds (exit 1). Proof groups 64–67 passed
  (20.2–28.8 seconds per group, peak group RSS 2,050,144 KiB).
  Capability evidence, entrypoint graph and live bead reconciliation passed.

### Discovery and binding (§1)

| Clause | Assignment | Notes |
|---|---|---|
| A host MAY expose `GET /overlay/v1/capabilities` appended to its concrete advertised HTTPS base path | ADAPTER (HTTP) | Endpoint routing is host behavior; not implemented here. |
| The response is a BRC-192 signed object of type `capabilities` with the pinned body (version, identity, baseURL, chain, issuedAt, expiresAt, services[], extensions?, critical?) | IMPLEMENTED | Bend decodes and verifies the closed packet, retains canonical body bytes and computes the capability digest. |
| The signature identity MUST equal `identity`; `baseURL` MUST equal the canonical selected base; a BRC-104 peer identity MUST also match; SHIP/SLAP identity policy and endpoint trust still apply; TLS alone does not prove identity | IMPLEMENTED (binding) / ADAPTER (endpoint trust) | The verifier binds declared identity, BRC-77 signer, optional authenticated peer, approved base URL and chain. The caller supplies its endpoint trust decisions. |
| An explicitly configured local-development caller MAY select an HTTP base for profiles that permit local HTTP; never from an advertisement/redirect/manifest | IMPLEMENTED | `local_http` is a caller-supplied Boolean parameter on `capabilities_ok`/`canonical_base_ok`; no advertisement is ever consulted; identity/chain/path/selection checks still apply (`capability-ok-local-http` fixture). |
| Profiles requiring confidential HTTPS for private results retain that requirement | ADAPTER / GAP | Not evaluated — confidentiality is a policy decision above this boundary; noted. |
| Clients MUST reject duplicate `(kind,name)` services | IMPLEMENTED | The verifier checks verified expiry, local freshness, chain, wire length, service and profile limits, and uniqueness. |
| Clients MUST reject duplicate profile IDs within a service | IMPLEMENTED | `profile_ids_unique` — fixture `capabilities-rej-profile-id-dup`. |
| Clients MUST reject expired manifests | ADAPTER (freshness) | Expiry is a clock decision against a signed `expiresAt`; this boundary checks the structural relation `issuedAt <= expiresAt` only and never compares to wall time. |
| Clients MUST reject a different chain | IMPLEMENTED (shape) / ADAPTER (trust policy) | `chain_ok` shape-checks `{network, genesis_hash}` for the pinned fields and nonempty network; binding to a configured chain identity is host policy. |
| `issuedAt > expiresAt` rejected | IMPLEMENTED | `capabilities-rej-issued-gt-expires` fixture (BadIssuedExpires). |
| A finite local freshness/clock-skew policy before accepting issuedAt; that policy cannot extend signed expiry | ADAPTER (clock) | Local policy; not implemented here. |
| The complete manifest is limited to 256 KiB, 256 services, 32 profiles per service | IMPLEMENTED (counts) / GAP (bytes) | 256 services and 32 profiles per service enforced (`list_len_*`, `capabilities-rej-profile-count-*`, `capabilities-rej-service-bounds` via `BadServiceBounds{}`); the 256 KiB total-bytes cap is NOT enforceable here — no JSON byte counter at this boundary (GAP). |
| A public document may omit private services; authenticated discovery may reveal a caller-specific manifest, which MUST use `Cache-Control: private, no-store` | ADAPTER (HTTP/cache) | Cache headers are host transport behavior. |
| `x-bsv-overlay-capability` (digest) and `x-bsv-overlay-profile` (exact IRI) headers on all packet endpoint requests other than discovery; responses echo both; headers signed by BRC-104 when authentication is selected; selection checked before charging/admitting/disclosing | IMPLEMENTED (authenticated headers) / ADAPTER (endpoint) | `verify_overlay_request` and `verify_overlay_response` check both signed header values. Error mapping and application actions remain endpoint duties. |
| A stale/incompatible selection returns `context-changed`; a missing required profile returns `unsupported`; required capability failure MUST NOT silently fall back to legacy requests | ADAPTER (HTTP/error mapping) | BRC-193 envelope territory (bead `bsv-plan-cat-live-services`). |
| An established session may retain its opening manifest through its promised session lifetime even if discovery changes; if the server can no longer honor the recorded contract it returns reset/error; it does not reinterpret a retired contract | ADAPTER (server state) / DEPENDENCY | Server-side retention; bead live-services territory. |
| Recovery operations can use the recorded contract until their promised deadline, even after manifest expiry | ADAPTER (server state) | Not evaluated here. |

### Registered profiles (§2)

| Clause | Assignment | Notes |
|---|---|---|
| Profile IRIs are `https://bsv.brc.dev/<category>/<number>#<fragment>` | IMPLEMENTED | Closed registry table in `profile_rule_*` (six entries, exact IRI literals). |
| `overlays/0193#lookup-live-v1` — `none` or `brc103` / `none`; required params `replaySeconds:U64`, `sessionSeconds:U64`, `maxObservations:U32`, `maxWaitMs:U32` | IMPLEMENTED (matrix) / GAP (parameter schemas) | Kind lookup, authentication none-or-brc103, payment none enforced (`profile_rule_one`); parameters carried opaquely, their schemas are policy/profile-layer duties (GAP). |
| `overlays/0194#proposal-v1` — `brc103` / `none`; required params `policies:{…}[]`, `maxLifetimeSeconds:U64`, `retentionSeconds:U64` | IMPLEMENTED (matrix) / GAP (parameter schemas) | `proposal-v1` → kind topic, brc103, payment none (`profile_rule_two`; service named with a proposal topic). |
| `overlays/0195#private-publish-v1` — `brc103` / `none`; params `maxPrivateBytes:U32`, `schemas:string[]` | IMPLEMENTED (matrix) / GAP (parameter schemas) | `private-publish-v1` → kind topic, brc103, payment none (`profile_rule_three`). |
| `overlays/0195#paid-lookup-v1` — `brc103` / `brc105`; params `recoverySeconds:U64`, `acceptancePolicy:ReleasePolicy` | IMPLEMENTED (matrix) / GAP (parameter schemas) | `paid-lookup-v1` → kind lookup, brc103, payment brc105 (`profile_rule_four`); `recoverySeconds ≥ 86400` parameter-level floor is the 0195 boundary's rule (bead 3 ledger), not re-asserted here. |
| `overlays/0196#steak-potatoes-v1` — `brc103` / `covenant`; params `recoverySeconds:U64`, `releasePolicies:ReleasePolicy[]`, `domainProfiles:string[]` | IMPLEMENTED (matrix) / GAP (parameter schemas) | `steak-potatoes-v1` → kind topic, brc103, payment covenant (`profile_rule_five`); fixtures `capabilities-rej-auth`, `capabilities-rej-payment`. |
| `overlays/0199#root-eviction-v1` — `brc103` / `none`; params `maxTargets:U32`, `maxLifetimeSeconds:U64` | IMPLEMENTED (matrix) | `root-eviction-v1` → kind coordination, brc103, payment none, name MUST be `root-advertisements` (§6 name rule, `profile_rule_six`); fixtures `capabilities-rej-root-eviction-name`. |
| Each profile's own bounds override larger advertised values; byte/observation/lifetime/retention limits MUST be positive; wait limits may be zero | IMPLEMENTED (positive bounds) / GAP (parameter-specific) | `maxRequestBytes`/`maxResponseBytes` required ≥ 1 (`U32.is_lt(0, …)`); parameter-specific positivity (e.g. `replaySeconds > 0`) is NOT checkable without the parameter schemas (GAP); wait-may-be-zero noted (no zero check anywhere). |
| Unknown parameter fields are rejected for these version-1 profiles; future optional information belongs in manifest extensions | GAP | Parameter objects are opaque `bytes` at this boundary; rejecting unknown fields requires the registered schemas (GAP, with `critical` fail-closed as the only extension assessment available here). |
| `payment=covenant` describes the purchase transaction, not an additional HTTP fee. A service offering a different payment arrangement needs a distinct explicit profile | IMPLEMENTED (registry) | Payment is fixed per registered profile; there is no combination matrix to widen (recorded decision). |
| `Discovery, authentication and these parameter lists are not authority to invoke a wallet payment` | IMPLEMENTED (noted) | No path in this boundary converts a capability into a wallet action. |

## BRC-194 author-document authorization and finalization

- **Contract.** The installed `author-document-v1` configuration selects the
  chain, service, text-byte cap, lifetime, clock allowance and authorized authors.
  Bend derives `digest("proposal-policy", {id,parameters})` and verifies a
  public BRC-77 `proposal` signature over the complete supported body. The
  author and locally authenticated caller must match. Recipients are sorted,
  on-curve, bounded, and include the author. The proposal may select one
  anchor on the configured chain. The decoder supplies document text and
  Bend requires the same canonical UTF-8 `{"text":...}` in the signed payload.
  Proposal transactions and relays are forbidden by this installed policy.
- **Put and read.** `prepare_document_put` checks current caller and policy
  again before advancing the expected head. It enforces immutable author,
  recipients and anchors, sequential revisions with verified predecessor IDs,
  both expiry boundaries and the configured future window. The same head
  digest recovers the existing state, including its terminal status. A
  withdrawal is terminal and cannot initialize a channel. Read permission
  intersects the signed recipient set and host access.
- **Finalize.** `prepare_document_finalization` requires the author, active
  unexpired head, exact signed proposal ID, expected service and valid retry
  ID. It verifies the named BEEF subject under the configured chain view and
  SPV policy. Output zero must hold one satoshi with exact script
  `00 6a 24 || ASCII("PRP1") || proposalId`. If the body names an anchor,
  input zero must consume that exact outpoint. The script framing comes from
  the pinned generate/verify traces. The resulting value carries the exact
  canonical transaction bytes and expected proposal ID for the durable CAS.
- **Vectors.** The pinned BRC packet and query fixtures supply the proposal
  signatures, predecessor digest, valid Atomic BEEF finalization, header and
  raw transaction. Independent Node/OpenSSL BRC-77 signatures add signed
  withdrawal and changed-roster cases. Negative controls cover stale and
  wrong heads, revoked access, proof and signature mutations, wrong outpoint
  and incorrect script framing or amount.
- **Reproduction.** The shared ESM protocol suite passed 44 new author-document
  cases, all 72 compiled overlay-session cases and their three altered
  expectations. The retained interpreter suites passed 184 overlay-session
  cases in 71.1 seconds and 103 live-services cases in 33.6 seconds. The
  altered `proposal-ok` and `eviction-request-ok` expectations each
  exited 1 at the named row, in 64.2 and 29.8 seconds. Both changed protocol
  modules and the retained overlay-session runner passed `--check-only`.
  Targeted proof groups 64–67 passed in 13.1, 11.5, 14.5 and 11.8 seconds.
  Capability evidence, import graph and live plan audits exited 0.
- **General proof.** The law ledger records the three checked rejections for
  a missing commitment output, a missing anchor input and a different head.
- **Adapter and open work.** The selected transport supplies the authenticated
  caller and installed policy. The signed proposal wire checkpoint below adds
  strict signed-envelope ingress. The adapter must atomically store
  the expected head CAS, operation reservation and admission work. Ordinary
  topic admission, recovery, publication and replay after durable admission
  use the retained local operation. The prepared result carries no admission
  or mining claim.

### Signed proposal wire checkpoint

- **Contract.** BRC-194 §§3 and 6 and BRC-192 §§1 and 9 define the closed
  envelope and nested wire objects. The original `SignedProposal` bytes are
  retained with the verified proposal. One parse supplies both the policy
  projection and the entire JCS body for BRC-77 verification and the proposal
  ID. Unknown noncritical extension values stay in those bytes. Absent,
  duplicate, and unregistered critical keys produce typed rejections under
  their respective conditions.
- **Policy.** Bend parses the base64 payload as the concrete author's document
  and checks exact JCS equality and UTF-8 text length. HTTP supplies the
  authenticated caller and a positive wire budget. This implementation also
  applies a local 256 KiB ceiling and the shared parser's bounded work. The
  host still handles request envelopes, retained profile selection, durable
  publication and state recovery.
- **Vectors.** The published signed proposal, predecessor and finalization
  fixtures drive the wire entry point. The independent Node/OpenSSL fixture
  covers a new signed extension with nested Unicode keys and checks
  UTF-16 ordering, equivalent numeric spelling, original wire retention,
  tampering, critical key rejection and closed-object rules.
- **General proof.** Zero wire budget rejects for every installed policy,
  caller and byte list. The required predecessor field rejects omission.

- **Verification.** Bend checked the changed module, its contract runner
  and dependent live-services module (exit 0). The generated ESM
  overlay-session suite passed 171 cases in 23.1 seconds, including 18
  new cases, with seven altered expectations rejected at the named cases.
  The retained interpreter runs passed 184 overlay-session cases in
  106.8 seconds and 103 live-services cases in 48.3 seconds (exit 0).
  Their altered controls exited 1 at the named rows in 77.2 and 48.1
  seconds. Targeted proof groups 64–67 passed in 35.2, 27.7, 24.8 and
  22.9 seconds, with peak group RSS 2,055,356 KiB. Capability evidence,
  entrypoint graph and live plan audits passed.

### Non-final proposal model (§3)

| Clause | Assignment | Notes |
|---|---|---|
| Non-final data is explicitly authorized, separate from admitted outputs; not a universal consensus; may contain a partially signed or non-final transaction or application state with no transaction | IMPLEMENTED (envelope) / noted | `ProposalBody.transaction` is `Maybe<&2, +List<U32>>` — raw bytes, never trusted BEEF, never a broadcast instruction. |
| Each supported policy has an immutable identifier and digest and a locally installed validator; MUST define participant authority, chain/anchor binding, allowed incompleteness, transition meaning, expiry, conflict treatment, eventual finalization relation; digest names the exact policy version; remote code is never fetched; unsupported policies fail closed | ADAPTER (policy installation) / IMPLEMENTED (fail closed) | Policy installation/validation is local policy code, not this boundary. Unknown policy IRIs are carried opaquely as strings; enforcement hook is the `ProfileRule` closed registry (unknown profile IRIs rejected, `capabilities-rej-unknown-profile`). |
| `ProposalBody` shape: version 1; service; chain; policy{id, digest(Hex32)}; channel(Hex32); revision(U64); previous(Hex32|null); author; recipients[]; anchors[]; issuedAt; expiresAt; operation ∈ {update, withdraw}; payload (policy-canonical bytes); transaction? (raw bytes) | IMPLEMENTED | `ProposalBody`; fixtures `proposal-ok`, `proposal-ok-revision-1`, `proposal-rej-*`. The signed wire verifier decodes these fields and distinguishes optional fields from explicit null. The author-document policy parses the canonical payload; the verified proposal retains the original signed envelope. |
| BRC-77 signature type is `proposal`; signer equals `author`; `transaction` is raw Bitcoin transaction bytes, not trusted BEEF | IMPLEMENTED (author-document) | The signed wire verifier checks the public BRC-77 signature on the complete body with any noncritical extensions. The concrete author-document profile rejects transactions in the proposal envelope. |
| Recipients and anchors are duplicate-free, lexicographically sorted by identity and by `(network,genesisHash,txid,outputIndex)` respectively | IMPLEMENTED | `keys_sorted_strict` + `hints_ok` (identity bytes) for recipients; `anchor_order_ok` over the owned outpoint list (strictly increasing by `(network,genesis,txid,outputIndex)`). Ordering comparator: `bytes_cmp` is unsigned bytewise lexicographic from the FIRST differing byte; length decides only when one list is an equal prefix (`bsv-plan-overlay-session-order` 2026-11-19 repair). Fixtures `proposal-rej-recipients-unsorted`, `proposal-rej-recipient-dup`, `proposal-rej-anchor-dup`, plus repaired-order lanes (`proposal-recipient-two-diffs-sorted`, `proposal-rej-recipient-two-diffs-reversed`, `proposal-recipient-equal-suffix-sorted`, `proposal-rej-recipient-equal-suffix-reversed`, `proposal-anchor-genesis-two-diffs-sorted`, `proposal-rej-anchor-genesis-two-diffs-reversed`, `proposal-anchor-txid-two-diffs-sorted`, `proposal-rej-anchor-txid-two-diffs-reversed`); laws `bsv_plan_cat_overlay_sessions_anchor_order_ok`/`…_reject` and `bsv_plan_overlay_session_order_*`. |
| The tuple `(chain, service, policy, channel)` identifies a proposal channel; `channel` is a random 32-byte identifier or a policy-defined commitment; its origin authority MUST be checked by the policy | IMPLEMENTED (shape) / ADAPTER (policy origin check) | `channel` shape-checked as Hex32 (`proposal-rej-channel-short`); origin-authority check is policy duty. |
| Revision zero requires `previous=null`; every next revision is exactly previous revision plus one and names `digest("proposal", previousBody)` | IMPLEMENTED (binding and digest) | `revision_binding_ok` enforces rev0 ⇔ previous=null; rev≥1 ⇔ previous present (`proposal-ok-revision-1`, `proposal-rej-rev0-previous`, `proposal-rej-rev1-no-previous`). The verified proposal ID is the BRC-192 JCS digest. The successor must name the actual previous head and advance its revision by one. |
| An update is accepted by compare-and-swap against the provider's current head; identical digest = idempotent retry; different digest for the same predecessor = `conflict`; a disconnected provider can have a different authorized head; domain policy MUST resolve differences | ADAPTER (CAS storage) / GAP | CAS, idempotence detection and conflict reporting are store/provider duties; no store exists at this boundary. |
| Recipients are sorted; an anchorless proposal needs no fictitious outpoint (lifecycle/visibility without outpoints) | IMPLEMENTED | Anchors may be empty (`proposal-ok`); recipients may be empty (generic envelope; author-document-v1 bounds 1–32). |

### Proposal endpoints and lifecycle (§4)

| Clause | Assignment | Notes |
|---|---|---|
| `POST /overlay/v1/proposals/put` `{version:1, proposal:SignedProposal}`; caller MUST be the author or a policy-authorized relay; success returns `{version:1, proposalId:Hex32, status:"recorded", expiresAt:U64}` after durable storage and event-log commitment | ADAPTER (HTTP/store) / GAP | The verifier derives the proposal ID and the prepare-put result binds the expected predecessor. The endpoint, storage, event log and atomic commit are adapter duties. |
| Store proposals in a distinct namespace; distinct UI lifecycle labels; no proposal may mark ordinary inputs spent, release purchased secrets, propagate through public GASP, or enter ordinary topic admission | ADAPTER (namespace/UI) / noted | Not evaluated at this boundary; orthogonal. |
| `POST /overlay/v1/proposals/get` `{version:1, service, policy, channel}` returns `{version:1, proposal:SignedProposal, state:ProposalState}` | ADAPTER (HTTP) | Endpoint; `ProposalState` shape IS implemented (see §6 below). |
| Authorized recipients can subscribe through a BRC-193 service whose rules explicitly name the proposal partition; legacy queries MUST NOT gain provisional rows silently | ADAPTER (BRC-193) / DEPENDENCY | Bead `bsv-plan-cat-live-services`. |
| Withdrawal is a new signed revision authorized by the policy; a new update/withdrawal MUST be received before both its own expiry and the current head's expiry; each expiry at most issuedAt plus maxLifetimeSeconds; local clock policy also bounds future-issued objects; expiry is exclusive and MUST invalidate active projections | IMPLEMENTED (arithmetic) / ADAPTER (clock) | `proposal_body_ok(body, maxLifetimeSeconds)` enforces `issuedAt < expiresAt ≤ issuedAt + maxLifetime` using checked U64 subtraction. Prepare-put and prepare-finalize check expiry against the trusted clock. |
| Expiry: `expiresAt` at most `issuedAt + maxLifetimeSeconds` | IMPLEMENTED | `lifetime_bound_ok` (checked duration; excessive duration → BadLifetime); fixture `proposal-rej-lifetime`. |
| Full expired heads remain through `expiry + retentionSeconds`; compact terminal fences remain for the lifetime of the service identity incl. across compaction and restart; restarting a terminated channel requires a new channel identity; revocation removes visibility per current authorization but does not erase audit records contrary to retention | ADAPTER (storage/retention) / GAP | Retention/fence semantics are server storage duties; not at this boundary. |
| `POST /overlay/v1/proposals/finalize` `{version:1, operationId:string, service, proposalId:Hex32, beef:Bytes, txid:Hex32}`; verify caller authority, active head, request/proposal relation, strict transaction shape; first finalization of expired/withdrawn fails; replay may recover original result through retention; explicit authorization for submission; never triggered by ingestion; provider durably links admission to proposal | ADAPTER (HTTP/admission) / GAP | Prepare-finalize validates the author, head, expiry, retry ID, named transaction's SPV evidence and installed script/anchor rule. The store reserves and runs topic admission. |
| A conflict or uncertain admission remains unresolved until its exact operation is recovered; consistency MUST serialize updates/withdrawal/reservation on the same channel | ADAPTER (coordinator) | Not at this boundary. |

### §5 Implementation and compatibility (summary rows only; normative rows are in §3/§4/§6)

| Clause | Assignment | Notes |
|---|---|---|
| Optional host and topic companion interfaces; existing topic managers, lookup plugins, STEAK validators and middleware constructors MUST continue unchanged | DEPENDENCY / noted | Adapter seams; not this boundary. |
| A boolean on the legacy submit is insufficient: separate storage, access checks, validation modes, lifecycle labels | IMPLEMENTED (noted) | Documentation requirement. |
| All errors use BRC-193's envelope/mapping; enforce request/response bytes, finite lifetime, per-principal channels | DEPENDENCY (BRC-193, bead live-services) | `x-bsv-` header mapping, envelope, and bounds enforcement are bead 5's scope; this module's errors are typed `SessionError` results, never HTTP statuses. |
| Network non-finality, provisional status, processor acceptance, confirmation depth are separate concepts | IMPLEMENTED (separation) | No field of this boundary merges them: `ProposalState` (off-chain lifecycle), `PurchaseResult` (STEAK/admission), `ReleaseEvidence` (chain assessment), `blockEvidence` (confirmations) are distinct records. |
| `nLockTime`, sequence values or a seller signature alone do not establish secret delivery or a trustless channel | ADAPTER (noted) | Noted; never re-asserted here. |

### §6 Selection registry and complete proposal lifecycle

| Clause | Assignment | Notes |
|---|---|---|
| The profile/service-kind matrix is closed: lookup-live and paid-lookup require kind lookup; private-publish, steak-potatoes, proposal require kind topic; root-eviction requires kind coordination and name root-advertisements | IMPLEMENTED | `profile_rule_*` + `kind_eq`/`name_rule_ok`; fixtures `capabilities-rej-kind-mismatch`, `capabilities-rej-root-eviction-name`. |
| A request's service/topic selects exactly one entry of that kind; session/session-record/publication/acquisition/channel records retain that entry; subsequent identifier-only routes resolve it before interpreting a body | ADAPTER (routing) | Routing is host behavior. |
| A profile header alone cannot select an arbitrary enabled service | IMPLEMENTED (noted) | No floating selection exists at this boundary. |
| Profile parameter arrays have 1–32 unique entries | IMPLEMENTED | `profiles_shape_ok` (1–32) + `profile_ids_unique`; fixtures `capabilities-rej-profile-count-zero`, `capabilities-rej-profile-count-33`, `capabilities-rej-profile-id-dup`. |
| ReleasePolicies contains complete BRC-196 tagged objects compared by JCS equality, not descriptive names; mined confirmations must be positive | IMPLEMENTED (tag shapes, positive confirmations) / GAP (JCS equality) | `ReleasePolicy` variants validated (`PolicyMined` confirmations ≥ 1 — `release-policy-mined-zero` fixture; JCS equality of the complete object is a policy-layer comparison, not constructible here). |
| Domains and schemas are immutable supported IRIs (`https://bsv.brc.dev/tokens/0197#…` for BRC-197) | IMPLEMENTED (shape) / ADAPTER (registry lookup) | `domain_profile`/`DomainEvidence.schema` are required nonempty printable strings; the BRC-197 IRI values are carried opaquely; no IRI-registry trust is asserted. |
| Acquisition recoverySeconds is at least 86400 and is the **minimum promised interval after payableUntil/purchaseUntil**; a longer Offer promise takes precedence | IMPLEMENTED (196 floor) / DEPENDENCY (BRC-195, bead 3) | The 86400 floor is enforced for BRC-196 purchases (`terms_floor_ok`, fixture `terms-ok`, `terms-rej-recovery-short`); BRC-195's equivalent rule is bead 3's ledger row. |
| Parameter combinations contrary to kind/authentication/payment/profile bounds invalidate the manifest before wallet work | IMPLEMENTED | `profile_matrix_pick` (kind, authentication, payment, name rule) → `BadKind{}`/`BadAuthentication{}`/`BadPayment{}`/`BadService{}`; fixtures `capabilities-rej-auth`, `capabilities-rej-payment`. |
| `rulesDigest = digest("service-rules", rules)`; Rules.id is an installed immutable contract IRI with exact parameter schema, selection/order/visibility semantics and compatibility; parameters are public and included in the manifest; a descriptive string or unspecified source hash cannot stand in | IMPLEMENTED (shape) / GAP (digest) / ADAPTER (registration) | `ServiceRules{id, parameters}` shape-checks `id` nonempty printable and carries opaque `parameters` bytes; `rules_digest` is Hex32; the `digest("service-rules", …)` is a JCS digest (GAP); registration/validation of the contract is an installation duty. |
| Proposal policy digests equal `digest("proposal-policy", {id,parameters})`; their parameters appear in the capability; the wire proposal retains id/digest and resolves parameters against the selected retained manifest; an unsupported registration is unsupported | IMPLEMENTED (author-document policy) / GAP (general capability selection) | `proposalPolicy.id` string + `digest` Hex32 enforced (`proposal_body_ok`); the concrete policy derives the exact digest from locally selected parameters. Retained signed capability selection remains a provider obligation. |
| **Canonical bases are ASCII URI strings, at most 2048 bytes.** A DNS name uses lowercase validated A-labels; Unicode host input converted by the caller's IDNA policy; uppercase host input normalizes to lowercase; trailing DNS dots, empty labels, backslashes, zone identifiers and percent-encoded hostnames are rejected; IPv6 literals use RFC 5952 lowercase compressed form in brackets; a nondefault numeric port is retained without leading zeros; 443 omitted for HTTPS (80 for explicitly allowed local HTTP); path percent escapes use uppercase hex; reject escapes for slash, backslash, dot, percent, NUL or unreserved ASCII; reject raw/encoded dot segments and empty intermediate path segments; A terminal slash is removed; root slash becomes empty | IMPLEMENTED / ADAPTER (IDNA) | Implemented in `canonical_base_ok`: ≤2048 bytes (checked), ASCII URI strings, HTTPS (plus caller-flagged local HTTP), no userinfo/query/fragment, lowercase A-labels with per-label 1..63 bytes, labels start/end alphanumeric, no empty labels, no trailing dots, total ≤ 253, omitted default port (443), nondefault ports retained ≤ 65535 without leading zeros, percent escapes uppercase hex only, forbidden escapes (slash/backslash/dot/percent/NUL/unreserved) rejected, raw/encoded dot segments rejected, empty intermediate segments rejected, terminal slash rejected, root = empty path, percent-escaped hostnames rejected (no '%' in host charset), zone identifiers and backslash rejected (charset). Bracketed IPv6 follows RFC 5952 compression and casing. IDNA/punycode conversion is the caller's duty; this boundary accepts already-converted A-labels. Uppercase host input is rejected as non-canonical (the caller normalizes first — the §6 "normalizes to" arrow is not applied silently). |
| Canonical bases at most 2048 bytes; path percent escapes use uppercase hex; escapes for slash, backslash, dot, percent, NUL or unreserved ASCII rejected | IMPLEMENTED | `Nat.is_le(len, 2048n)`; `is_hex_upper`; `pct_forbidden_val`; fixtures `base-url-ok-root`, `base-url-ok-port`, `base-url-ok-unicode-a-label`, `base-url-ok-65535`, `base-rej-*`. |
| `https://[2001:db8::1]:8443/api` is listed as valid in §6 | IMPLEMENTED | `capabilities-ok-base-ipv6` exercises the published URI. Signed discovery fixtures cover endpoint binding and a different approved endpoint. |
| `https://xn--bcher-kva.example/api` is an ASCII base, not authority to trust that host | IMPLEMENTED (shape) / ADAPTER (trust) | A-label `xn--bcher-kva` accepted (fixture `base-url-ok-unicode-a-label`); endpoint trust is host policy. |
| Discovery bootstraps through the TLS origin + expected identity policy; public discovery verifies the manifest BRC-77 signature; BRC-103 challenge exchange may precede caller-specific GET; no paid middleware for discovery/negotiation errors; authenticated responses echo and authenticate the exact request selection headers; failure before authentication can return unauthenticated transport error which cannot be interpreted as protocol state, retried with payment, or repaired by silent downgrade | ADAPTER / DEPENDENCY (BRC-103/104/192, bead live-services) | Transport verification checks the signed echo on authenticated responses. Manifest discovery, transport errors and downgrade handling remain endpoint duties. |
| Clients persist the complete signed manifest and selected service/profile with every operation before any effect; for recovery the server authenticates the caller first, resolves the retained record/selection, then evaluates recorded deadlines; it does NOT reject solely because today's manifest differs or expired; a current capability may recover an old record only if it names the identical service/profile/rules and the record explicitly authorizes that selector; key/endpoint rotation must retain the original authenticated recovery endpoint/identity or supply a separately verified migration accepted by the buyer; missing retained state is operational failure, not permission to create a replacement | ADAPTER (storage) / GAP | Persistence and migration are provider duties; nothing here is machine-checked. |
| `ProposalState` wire shape: `active|withdrawn|expired` `{recordedAt}`; `finalizing` `{recordedAt, operationId, txid}`; `finalization-failed` `{recordedAt, operationId, txid, reason, globalOutcome:'unknown'}`; `finalized` `{recordedAt, operationId, txid, steak:STEAK, assessmentContextId:string}` | IMPLEMENTED | `ProposalState` + `proposal_state_ok` (fixtures `state-active-ok`, `state-finalizing-ok`, `state-finalized-ok`, `state-failed-ok`, `state-rej-*`); `globalOutcome` pinned to exactly `unknown` (fixture `state-rej-outcome-not-unknown`); `steak` opaque BRC-22 object (nonempty bytes). |
| Before finalization reservation, validate current authorization, active head, request/proposal relation and strict transaction shape; a malformed/unauthorized attempt does not consume an operation ID; atomically CAS active head to finalizing and store `(caller,service,operationId)`; semantic identity excludes only validated alternate BEEF proofs of the same raw transaction; persist reservation before external admission | ADAPTER (CAS/admission) / GAP | Prepare-finalize verifies the request and evidence before any reservation. Atomic reservation, exact operation recovery and event-log effects remain adapter duties. |
| Otherwise terminal transitions; finalization-failed, finalized, withdrawn and expired terminate the channel; no later author revision reopens it | IMPLEMENTED | `proposal_transition_ok` — terminal states have no outgoing edge (`transition-withdrawn-active` → BadTransition); `absent→active`, `active→{withdrawn, expired, finalizing}`, `finalizing→{finalized, finalization-failed}` (fixtures `transition-*`). |
| Current read authorization is the intersection of policy permissions and current host access policy; missing and unauthorized get use the same not-found response | ADAPTER (authorization) | Host policy evaluation. |
| Compact terminal fences retain `(chain,service,policy,channel)` and terminal status for the service identity lifetime; loss of fences requires retiring that service identity/namespace | ADAPTER (storage) / GAP | Store duty. |
| Every lifecycle transition including finalizing/failed/finalized and timer expiry emits proposal-state atomically with storage | ADAPTER (atomic commit) | Storage duty. |
| Anchorless proposals therefore need no fictitious outpoint to expire or disappear | IMPLEMENTED | Anchors list may be empty (`proposal-ok`); expiry/retirement are not outpoint-bound at this boundary. |
| Proposal-state validation per state; recordedAt is a U64 any value; the stored ProposalState never carries `absent` | IMPLEMENTED | `proposal_state_ok` rejects `ProposalAbsent{}` (fixture `state-rej-absent`); `recorded_at` unconstrained (any U64 — no freshness claim). |
| The pure lifecycle transitions are closed under the six wire statuses: `absent→active; active→{withdrawn, expired, finalizing}; finalizing→{finalized, finalization-failed}` | IMPLEMENTED | `proposal_transition_ok` (fixtures `transition-*`, 10 fixtures both directions incl. `transition-finalized-finalized` → BadTransition; `transition-absent-finalized` → BadTransition). |
| Conformance must exercise: absent capability, wrong identity/origin/chain, expired manifest, signed-header tampering, no downgrade/payment, unknown policy, concurrent revisions, identical retry, unauthorized relay, expired proposal, partial signatures, explicit finalization, public-feed isolation, changed chain view | DEPENDENCY (bead live-services + integration) | End-to-end suite, not this boundary; recorded as DEPENDENCY. The author-document packet and finalization checks are exercised by compiled fixtures. Durable and network execution remain integration work. |
| `author-document-v1` concrete policy (`{maxTextBytes:U32}` (1–4096); payload JCS `{text:string}`; zero or one anchors; transaction forbidden; author-only put/finalize; 1–32 sorted recipients including the author) | IMPLEMENTED | The installed policy checks canonical text, recipient and anchor limits, current author authority and the exact PRP1 commitment. |
| A BRC-194 proposal is an authenticated application intent, not a verified Bitcoin spend; BRC-197 accepts Script-valid locktime/sequence combinations; prior non-finality alone cannot invalidate a verified settled transition | IMPLEMENTED (noted) | Bitcoin finality semantics are deliberately not encoded here. |

### §7 Private current-channel lookup query

| Clause | Assignment | Notes |
|---|---|---|
| The query-rule IRI `…/0194#proposal-channel-heads-v1` defines one provider's current proposal head per channel; rule parameters exactly `{policy:{id:IRI,digest:Hex32}}`; selects one installed proposal policy and its exact digest; the manifest's proposal topic entry includes the complete parameters and digest; revealing that description does not authorize put or finalize; its query is exactly `{}` or `{channels:[Hex32,…]}` with 1–256 distinct, strictly increasing lowercase hex values; explicit list selects that set; unknown properties/empty lists/duplicates/unsorted lists are invalid | DEPENDENCY (BRC-193, bead live-services) / GAP | Live-service machinery; not this boundary. List validation semantics would be `keys_sorted_strict`-style bytewise checks if they were 194-resident; they are not (explicit GAP). |
| Lookup entry requires BRC-103 authentication, no payment; same service name as proposal topic entry but separate `kind:lookup` capability and applicable lookup profile parameters; a topic capability alone does not authorize a subscription | DEPENDENCY / noted | bead live-services. |
| Whole-group proposal + proposal-state observations; groups ordered by concatenation of policy digest and channel; snapshot sequence W as BRC-193; group order retained page/group order; intent expiry changes state, not membership; expiry of an active head must be committed before any snapshot/boundary at/after its deadline; a head reserved for finalization is not canceled by intent expiry | DEPENDENCY (BRC-193) / ADAPTER | Live/snapshot pipeline; not this boundary. |
| Every durable mutation changing this state represented in one indivisible live group; removal with `proposal-remove` then adds new head/state; lifecycle-only transitions repeat the same head with new state; identifier removal names the old head, never the replacement; group ordering by channel key; recovery via immutable transition identity; revocation handled in the same durable mutation; sessions with invisible channels reset; `unauthorized` for whole-session revocation; `reset-required` for changed readable set; unset channels ordinary entries | DEPENDENCY (BRC-193) / ADAPTER | Not this boundary; all belong to the live/store layer. |
| The frozen proposal-query vectors (`./media/0192-0199/proposal-query-vectors.json`) are checked by independent JavaScript and Python implementations; their mapping models do not establish durable atomicity or current authorization | ADAPTER (vectors) / GAP | The vectors file is not consumed by this bead's boundary; consumption requires the BRC-193 projection implementation (bead live-services). Recorded as GAP. |

## BRC-196 (STEAK with POTATOES)

### BRC-196 release evidence checkpoint

- **Contract.** The registered BRC-196 §6 processor format uses canonical
  UTF-8 JCS for the outer signed packet and BRC-192 domain separation for
  its body. It must match the exact selected chain, historical release
  transaction, policy and acceptance time. A trusted processor pin is an
  explicit adapter input. Mined evidence verifies the BEEF package and
  anchors its transaction's BUMP at the exact claimed block height.
- **Policy.** The processor packet has a local 8 KiB ceiling. The caller
  supplies finite BEEF and header bounds and a locally selected immutable
  chain view for mining. The verifier checks that the view ends at the
  claimed tip and performs the strict package, header-work and linkage
  checks. Selecting the best chain under the configured network rules,
  comparing the snapshot at commit and persisting the release are adapter
  responsibilities. A historical release remains a separate record.
- **Vectors.** The processor oracle constructs BRC-77 evidence with
  independent Node/OpenSSL primitives. Mined cases derive the reference
  anchor from the published Bitcoin genesis fixture, build BRC-74 proofs
  independently, and mine low-work fixtures for two competing branches.
  They test BEEF V1, V2 and Atomic wrappers, exact heights and hashes,
  resource bounds, missing trust and a replacement chain.
- **General proof.** Two quantified laws require an explicit trusted
  processor and a selected chain anchor.

- **Verification.** The compiled Node overlay-session suite passed all
  214 cases (exit 0, 19.1 seconds with the cached artifact), including
  43 release tests. All nine altered expectations failed at the named
  cases (exit 1 per control, 206.5 seconds total). The retained interpreter
  suites passed 184 overlay-session and 103 live-services cases (exit 0,
  93.0 and 36.4 seconds), and both exact controls exited 1 (74.5 and
  32.4 seconds). The changed module, retained runner, dependent live-services
  module and proof groups 64–67 passed (exit 0). Proof checks took
  16.7–22.2 seconds per group, with peak group RSS 2,108,112 KiB. The
  capability evidence, import graph and live plan audits all exited 0.

### Signed BRC-196 purchase delivery

- **Contract.** `authenticate_purchase_delivery` parses a closed delivered
  envelope and verifies seller BRC-77 anyone over the complete canonical
  POTATOES body. The acquisition, request, seller, recipient, topic, asset,
  terms digest, historical txid, candidate commitment, release policy,
  installed schema and recovery deadline bind to the retained purchase.
  The selected topic must have a well-formed BRC-22 STEAK entry.
- **Evidence.** The same parse supplies the selected release evidence
  and its complete canonical BRC-192 digest. Processor claims require a
  pinned processor and exact attestation. Mined claims require the
  historical selected view and verify the BEEF proof. The mined path
  converts the JSON display-order transaction and block hashes at the
  SPV boundary. An optional current alias is carried as separate,
  unverified evidence.
- **Inputs.** This path accepts the concrete BRC-197 purchase profile.
  It receives the original retained terms, independently verified
  candidate identity, selected recipient and installed secret schema.
  It applies a local 1 MiB hard packet ceiling and a caller-supplied wire
  budget. This entry point accepts the original recovery deadline.
  Signed terms ingress, independent commitment derivation, explicit
  extensions to a retained recovery deadline, secret decryption and
  licensing validation have separate acceptance work. The authenticated
  transport supplies the private response and the store supplies the
  release and admission history.
- **Vectors.** Independent Node/OpenSSL signatures and JCS digests bind
  all three release modes. Mined mode uses the published Bitcoin genesis
  header and transaction with a separately encoded BRC-74 BUMP. Negative
  examples cover a different seller or recipient, another signature
  domain, a transplanted release, an untrusted processor, changed chain
  view, invalid curve point, substituted alias and malformed JSON.
- **General proof.** A zero wire budget rejects for every delivery.
  A processor release cannot substitute the local-admission trust mode.

- **Verification.** The compiled Node suite passed all 241 overlay-session
  cases, including 27 delivery cases, and rejected 11 altered expectations
  at their named cases (254.8 seconds including preparation and controls).
  The retained interpreter suites passed 184 overlay-session cases in
  94.5 seconds and 103 live-services cases in 50.7 seconds (exit 0).
  Their exact controls exited 1 in 90.0 and 52.4 seconds. The changed
  module, retained runner, dependent live-services module and proof groups
  64–68 passed. Proof groups took 16.1–34.0 seconds with a peak group RSS
  of 2,211,700 KiB. Capability evidence, import graph and plan audits
  exited 0.

### Preparation before spending (§1)

| Clause | Assignment | Notes |
|---|---|---|
| `Prepare` / `PurchaseTerms` / `SignedPurchaseTerms` shape: version 1; acquisitionId; requestDigest; seller; recipient; topic; listing; assetId; termsDigest; domainProfile; domainEvidence{schema, bytes}; releasePolicy; purchaseUntil; recoveryUntil | IMPLEMENTED | `PurchaseTerms` models every pinned field; fixtures `terms-ok`, `terms-rej-*`. `SignedPurchaseTerms` is not modeled (signature packet; port). |
| The acquisition ID is `digest("purchase", {chain,seller,recipient,topic,requestId})`; the request digest is `digest("purchase-request", Prepare)` | GAP | JCS digests; host duties (see cross-cutting). |
| The result is a signed packet of type `purchase-terms`, signed by seller; identical retries return the original complete signed terms; changed bodies conflict | ADAPTER (signing) / noted | Signature packet type noted; replay/conflict semantics are provider duties. |
| `domainProfile` names an installed purchase validator; for BRC-197 it is `https://bsv.brc.dev/tokens/0197#listing-purchase-v1` and uses the concrete `#revenue-listing-v1` executable family | IMPLEMENTED (shape) / ADAPTER (installation) | `domain_profile` required nonempty printable; the BRC-197 values carried opaquely; installing/selecting validators is policy work. |
| The BRC-197 domain requires exact family-byte, Script and lineage verification, not only a named predicate | ADAPTER / GAP | Script/lineage verification is not this boundary; not claimed. |
| A mined policy requires a positive confirmation count | IMPLEMENTED | `release_policy_ok_bool` (`PolicyMined` confirmations ≥ 1); fixtures `release-policy-mined-zero`, `release-policy-local-ok`, `release-policy-processor-ok`. |
| Processor acceptance needs attributable evidence for the exact transaction under the named policy; a broadcast acknowledgement alone is insufficient | IMPLEMENTED (shape) / ADAPTER (attribution) | `PolicyProcessorAccepted{identity, policy}` requires a policy string and an identity key (`release-policy-processor-ok`); evidence content is carried opaquely (JCS processor-acceptance packet is a policy-layer object; GAP for the JCS check). |
| `recoveryUntil >= purchaseUntil + 86400`; the buyer MUST NOT begin a new purchase at or after purchaseUntil; the seller retains the original obligation through recoveryUntil during recovery; valid first delivery during recovery is accepted without pretending raw transaction bytes contain a reliable creation time | IMPLEMENTED (floor) / ADAPTER (clock) | `terms_floor_ok` (checked U64 add of 86400; overflow → BadTerms); fixtures `terms-ok` (exactly +86400), `terms-rej-recovery-short` (+86399). Buyer begin/end and first-delivery evaluation are clock duties. |
| Preparation does not reserve an on-chain UTXO against competing buyers and does not charge an HTTP fee | IMPLEMENTED (noted) | Not evaluated; no reservation exists at this boundary. |

### Submission and response envelope (§2)

| Clause | Assignment | Notes |
|---|---|---|
| `POST /overlay/v1/purchases/submit` accepts `PurchaseSubmit{version:1, acquisitionId:Hex32, txid:Hex32, beef:Bytes}` | IMPLEMENTED | `PurchaseSubmit`; fixtures `submit-ok`, `submit-rej-version`, `submit-rej-beef-empty`. |
| `PurchaseResult`: `version:1, acquisitionId:Hex32, txid?, purchaseCommitment?, status:'prepared'|'admission-pending'|'admission-rejected'|'admitted-delivery-pending'|'delivery-failed'|'delivered'|'expired', steak?, potatoes?, recoveryUntil:U64, decision?:{reason, policy, evidence, decidedAt, globalOutcome:'unknown'}` | IMPLEMENTED | `PurchaseResult` + the §5 binding matrix (next section). `steak` is carried opaquely (BRC-22 object). |
| STEAK is the existing unmodified BRC-22 object; a response has no STEAK until durable topical processing succeeds; admitted/delivered responses MUST include it | IMPLEMENTED (binding) | STEAK required exactly in admitted-delivery-pending/delivery-failed/delivered (§5 matrix); fixtures `result-admitted-missing-steak`, `result-delivery-failed-missing-steak`, `result-delivered-*`. |
| POTATOES is required exactly in delivered | IMPLEMENTED | Potatoes required exactly in `delivered` (`result-delivered-missing-potatoes`, `result-admission-rejected-with-potatoes`). |
| Only delivered includes POTATOES | IMPLEMENTED | Same rows. |
| `evidenceDigest` commits to ReleaseEvidence using `digest("release-evidence", body)` | IMPLEMENTED | The signed POTATOES body is compared with the SHA-256 digest of the complete BRC-192 canonical release evidence. |
| Delivered MUST include the exact release evidence committed by POTATOES; its policy and txid match the result's historical release transaction | IMPLEMENTED (delivered BRC-197 ingress) | The signed body binds the exact historical transaction, terms and release evidence. The selected release proof is verified and `currentAlias` is carried separately. |
| A local-admission ReleaseEvidence has neither processorEvidence nor blockEvidence; acceptedAt is the provider's durable topical acceptance time and relies on that provider's signed response | IMPLEMENTED | `release_evidence_consistent_bool` (local-admission ⇒ both absent); fixture `evidence-local-ok`. |
| A processor-accepted policy requires processorEvidence and forbids blockEvidence; policy `…/0196#processor-attestation-v1`: processorEvidence is UTF-8 JCS of a signed packet of type `processor-acceptance`, signer equals ReleasePolicy.identity, policy equals this IRI, chain/txid/acceptedAt equal ReleaseEvidence; the processor does not assert mining or universal availability; a client must have explicitly trusted that identity | IMPLEMENTED / ADAPTER (trust pin) | `verify_processor_release` requires the locally configured processor identity and chain, complete canonical UTF-8 JCS packet, exact registered policy, chain, txid and acceptedAt, and verified BRC-77 anyone signature. |
| A mined policy requires blockEvidence and forbids processorEvidence; BEEF proves the target's inclusion in blockHash; Heights and tipHash are NOT sufficient evidence of a best chain; the verifier must resolve both against a locally selected immutable chain-tracker context (contextId/chainPolicyDigest); Unknown headers/budget limits/changed view are unresolved/limited/context-changed, never invented confirmation depth; Release requires positive confirmations, contiguous verified ancestry, checked `tipHeight-height+1`, a final same-context check at commit; acceptedAt is when this assessment first satisfied the release policy, not block time | IMPLEMENTED / ADAPTER (selected chain and commit) | `verify_mined_release` checks the immutable context ID and policy digest, exact block and tip, checked depth, anchored header linkage/work and a BRC-74 proof for the named transaction at the claimed height inside fully verified BEEF. The adapter supplies the tracker-selected view and checks it is still current at durable commit. |
| For BRC-197, `purchaseCommitment` is the full 32-byte SHA256d of the exact authenticated `SIGHASH_ALL|FORKID` (`0x41`) preimage for the listing input at index zero, before reduction modulo the curve order; commits to version, inputs, listing, outputs, locktime, hash type; does not commit to unlocking Scripts; mandatory in every post-reservation PurchaseResult and POTATOES for this domain; the txid remains the identifier of the exact raw transaction selected for admission | AMBIGUITY | The §5 rule is mandatory commitment for BRC-197 post-reservation statuses; the BRC does not state whether other domains with their own candidate identity MUST also carry a commitment ("Other domains carry their defined identity when present"). This boundary implements the strict BRC-197 reading: `purchase_commitment` is REQUIRED (Some) for every post-reservation status (fixtures `result-admission-pending-missing-commitment`, `potatoes-rej-commitment-short`); the non-197 fallback is unverified. **Derivation of the SHA256d preimage commitment is NOT implemented — the preimage is a 32-byte value only after the full raw transaction is independently verified by the topic (GAP).** |
| The `secret` bytes follow the named installed schema, which MUST define recipient binding, content/key commitment and any licensing evidence; raw secret schemas require BRC-103/104 over HTTPS; a signature is evidence of what a seller returned, not proof the key decrypts the intended content; the client verifies that relationship before calling the acquisition usable | IMPLEMENTED (shape) / ADAPTER (schema) | `PotatoesBody.secret` required nonempty (`potatoes-rej-secret-empty`); schema IRI required nonempty printable; decryption/licensing checks are client-side schema duties (ADAPTER). |
| POTATOES uses packet signature type `potatoes`, signed by seller | IMPLEMENTED (verification) / ADAPTER (issuance) | The verifier checks the seller with BRC-77 anyone over the complete canonical POTATOES preimage. |
| The topic verifies exact purchase conditions and the acquisition/request/recipient binding in the transaction; a valid public txid or a copied purchase transaction is not a bearer coupon | ADAPTER (topic) / GAP | Topic enforcement is host behavior; not this boundary. |
| Purchases from two competing listeners: at most one chain spend can survive; a client MUST resolve its first authorized candidate identity and every known txid alias before authorizing another purchase | ADAPTER (wallet policy) | Not at this boundary. |
| After an external effect, a different candidate identity requires a new explicit authorization; verified txid variants with the same purchase commitment join the same acquisition without a second release or charge; two variants cannot both be mined on one chain | ADAPTER / GAP (equivalence verification) | Variant admission control is policy work; not this boundary. |
| Repeated submissions merge valid proof variants for the same transaction; minimum evidence variants recorded per txid | ADAPTER (store) | Not modeled. |
| Publication recoveryObligation: BRC-195 obligations remain necessary even when payment moves from HTTP lookup to a covenant | DEPENDENCY (BRC-195, bead 3) / noted | Cross-reference only; BRC-195 rows live in bead 3's ledger. |

### Atomicity and recovery (§3) / Adapters, compatibility and conformance (§4)

| Clause | Assignment | Notes |
|---|---|---|
| Before external admission work, persist a unique association of acquisitionId, recipient, frozen terms, candidate identity, and exact submitted txid; the public admission, protected release intent, saved STEAK and replay fence MUST commit atomically or via a staged durable coordinator | ADAPTER (store/coordinator) / GAP | Storage semantics; not at this boundary. |
| After durable admission and the release policy satisfied, the result may be marked delivered; failures after admission yield `admitted-delivery-pending` preserving saved STEAK and a recoverable private intent; only the released exact evidence commits a delivery | ADAPTER / IMPLEMENTED (record binding) | The binding is enforced by the record validator; the durability is host duty. |
| `POST /overlay/v1/purchases/recover` accepts `{version:1, acquisitionId:Hex32}` and returns the same wrapper to the authenticated recipient without payment; if admission has not begun, return prepared (or expired at the unpinned recovery deadline) with no claim that a submitted transaction failed; wrong recipients receive the same not-found behavior; the provider retains result-or-protected-material through recoveryUntil; equivalent regenerated encrypted envelopes allowed; asset/rights/recipient/candidate-identity/historical evidence/deadlines cannot change; recovery never authorizes a new payment or second release | ADAPTER / noted | Recovery endpoint is a provider/HTTP duty; binding rules noted; equivalent-envelope verification is policy work. |
| `admission-rejected` → authorized recovery with newly verified eligible evidence for the same candidate identity re-enters `admission-pending` (durable admission/reconciliation intent committed) or links an already-admitted transaction's STEAK directly into `admitted-delivery-pending`; Mining alone does not establish topical admission; incomplete/failing evidence retains the rejection | IMPLEMENTED (transition) / ADAPTER (evidence) | `purchase_transition_ok` admits both recovery edges (`purchase-transition-rejected-pending`, `purchase-transition-rejected-admitted`); evidence evaluation is pending queue work (ADAPTER/GAP). |
| An admitted purchase awaiting delivery survives deadline as an outstanding obligation under BRC-195's rules | DEPENDENCY (BRC-195, bead 3) / noted | Cross-reference only. |
| Adapters: do not append potatoes to an ordinary STEAK; legacy routes keep legacy parsing; selected-host client API; per-host private results not dropped into aggregate broadcasters; no second BRC-105 song charge at submit or recovery | ADAPTER (API design) / noted | Middleware/adapter design guidance; not machine-checked here. |
| Required tests: preparation replay; body conflict; no-key readiness; recipient/acquisition binding; rejection before admission; crash before/after admission; already-public admission with empty duplicate STEAK; release-policy delay; lost response; repeated evidence variants; distinct txid same commitment; rejection of a different commitment under a pinned acquisition; mined variant discovered after local release; unauthorized recovery; GASP replay with no secret release; selected-host routing; races with uncertain earlier purchase; wrong decryption capability; later chain conflict; both immediate local release and delayed release with a real reference implementation | GAP (suite scope) | None of these end-to-end interoperability lanes exist at this boundary. This boundary's suite pins the record bindings, evidence arithmetic and the state machine instead; demonstration of a delayed release policy without fabricating confirmation evidence is likewise NOT claimed here. |

### Reservation, release and recovery details (§5)

| Clause | Assignment | Notes |
|---|---|---|
| Preparation validates selected seller/topic/profile/chain, recipient=caller, exact listing outpoint, asset/terms/request schema, domainEvidence and private result capacity before committing a promise | ADAPTER (endpoint) / IMPLEMENTED (record checks) | Endpoint duties host-side; record shapes here. |
| The complete Prepare digest, original signed PurchaseTerms and all deadlines are immutable on retry | IMPLEMENTED (floor) / ADAPTER (immutability) | Immutability is a store property; the record floor rule is implemented. |
| Submit order: authenticate caller (recipient); resolve original capability/terms; verify bounded target BEEF/raw txid and every input; check configured chain, exact listing consumption, family/domain, asset, terms, receipt acquisition ID, request digest, recipient; derive the BRC-197 purchase commitment (or another domain's specified identity); atomically reserve `(acquisitionId,candidateIdentity)` and durable admission BEFORE any external admission; malformed/conclusively invalid candidates return invalid without reserving; incomplete verification is bounded pending candidate work | ADAPTER (pipeline) / GAP (verification) | Commitment derivation, SPV, input verification and reservation are all pipeline/tracker duties; nothing at this boundary evaluates them. |
| After external effect, a different candidate identity requires a new explicit authorization; unconfirmed alias storage and verification work bounded but verified selected-chain aliases cannot be refused solely because an unconfirmed-alias cache is full | ADAPTER (cache) | Not at this boundary. |
| State transition table — absent→prepared; prepared→admission-pending; prepared→expired; admission-pending→admission-rejected; admission-pending→admitted-delivery-pending; admission-rejected→admission-pending; admission-rejected→admitted-delivery-pending; admitted-delivery-pending→delivered; admitted-delivery-pending→delivery-failed; delivered→delivered; delivery-failed and expired have no outgoing edges | IMPLEMENTED | `purchase_transition_ok` (fixtures `purchase-transition-*`, 15 fixtures both directions). `delivered→delivered` is in the table (reissue of the same right); everywhere else rejected. |
| §5 status binding: post-reservation statuses carry txid and (for BRC-197) purchase commitment; prepared/expired carry neither | IMPLEMENTED | `purchase_result_route` (`result-prepared-with-txid`, `result-admission-pending-missing-commitment`). |
| STEAK is required only in admitted-delivery-pending/delivery-failed/delivered | IMPLEMENTED | Fixtures `result-pending-with-steak`, `result-admitted-missing-steak`, `result-delivery-failed-missing-steak`, `result-delivered-*`. |
| POTATOES and releaseEvidence are required exactly in delivered | IMPLEMENTED | Fixtures `result-delivered-missing-potatoes`, `result-admission-rejected-with-potatoes`, `envelope-delivered-*`. |
| decision is required exactly in admission-rejected/delivery-failed and forbidden otherwise | IMPLEMENTED | Fixtures `result-admission-rejected-missing-decision`, `result-admission-pending-with-decision`, `result-delivered-with-decision`; decision validity: reason nonempty printable free text (spaces allowed), policy well-formed, evidence nonempty, `globalOutcome` exactly `unknown` (fixture `result-admission-rejected-outcome-mismatch`). |
| Finalization failure: a failed candidate pinned before deadline remains recoverable to its retained decision unless newly verified eligible evidence enables recovery transitions; an admitted purchase awaiting delivery survives deadline as an outstanding obligation | IMPLEMENTED (edges) / ADAPTER (evidence) | Both recovery edges implemented in the transition set; eligibility evaluation is pending-work machinery. |
| Recovery never authorizes a new payment, different commitment or second logical private release; retention of earlier per-txid operations in audit history; old decision is not a field of the newly pending/admitted response | IMPLEMENTED (binding) / ADAPTER (audit) | The binding matrix drops `decision` on the pending/admitted paths; audit retention is a store duty. |
| Before first release, select an independently verified topically admitted alias satisfying the release policy and make its exact txid the signed release/settlement target; mined policy additionally requires the actually mined alias; a pending result's selected txid may change to a verified alias; earlier external-operation records remain durable | ADAPTER (selection) / GAP | Alias selection is release work, not this boundary. |
| After release under a weaker policy, selected historical txid is immutable; a different mined alias with the same commitment exposes currentAlias evidence — separate, never rewriting historical signed evidence | IMPLEMENTED (alias record) / ADAPTER (immutability) | `CurrentAlias{txid, beef}` carried (shape-checked, beef nonempty); alias acceptance rules are policy; immutability is store work. |
| Currently non-final candidates pending finality; becoming final permits reassessment but never bypasses the selected admission/release policy; a nonzero locktime or nonfinal sequence alone is not grounds to reject a final purchase or lineage | ADAPTER (noted) | Finality/Script semantics deliberately not encoded. |

## Cross-cutting and bead-boundary notes

| Item | Assignment | Notes |
|---|---|---|
| Shared `Chain` / `Outpoint` (BRC-194 §6 shapes, genesis 32 bytes) defined in this module and used by BRC-194 and BRC-196 | IMPLEMENTED | `Outpoint{network, genesis_hash, txid, output_index}` here; `private_overlays.bend` carries its own 3-field listing `Outpoint`; unification of the two Outpoint spellings across modules is a **GAP (dedup pending; the two modules predate each other)**. |
| Shared `Hex32` comparison/order helpers (`bytes_cmp`) for canonical anchor ordering | IMPLEMENTED (repaired 2026-11-19, bsv-plan-overlay-session-order) | Unsigned bytewise lexicographic from the FIRST differing byte; length decides only when one list is an equal prefix; duplicates still rejected. Pre-repair, `bytes_cmp` retained the last differing byte and reset differences on equal suffixes — re-recorded with the fix (`bsv_plan_overlay_session_order_*` laws; the repair lanes fail on the pre-repair validator: 7/8 fail pre-repair, all pass post-repair; full suite now 178/178). |
| BRC-192 (Packet layer) and BRC-193 (lookup/live) not in this boundary | DEPENDENCY | bead `bsv-plan-cat-live-services`; the digest/STEAK/packet primitives live there or in `pkgs/primitives/*`. |
| RFC 8785 / JCS canonicalization | IMPLEMENTED (named packet schemas) | Capability discovery, author documents, processor acceptance and signed purchase delivery recompute their canonical packet bindings. |
| RFC 3339 / ISO 8601 full grammar | GAP | `expires`, `attestedAt` required nonempty printable ASCII only. |
| Base64 (derivationPrefix/Suffix, BEEF) | IMPLEMENTED (named packet schemas and collect binding) | The shared codec enforces canonical encodings where those packets are ingested. Collect transport passes decoded Atomic BEEF and retains the derivation strings for the rank check. |
| IPv6 literals in canonical bases | IMPLEMENTED | Approved canonical bracketed IPv6 is accepted under the same transport and scope checks as DNS bases. |
| Binary64 square-root split (BRC-178) | GAP | Requires IEEE-754 semantics; pinned vectors in `0178-vectors.json` not consumed; no splitter exists anywhere in this boundary. |
| IEEE-754-dependent quoting/minPayout arithmetic | GAP | Same. |
| `045Brid` / `purchase-commitment` derivation (SIGHASH_ALL\|FORKID preimage) | GAP | Needs full raw transaction verification (SPV) — port + pipeline duty. |
| Digest computation and retained trust | IMPLEMENTED / ADAPTER | BRC-178 commits the complete payload. The named BRC-192 packet verifiers recompute canonical digests and compare them to independently retained policy and context. |
| Decimal rendering of the U64 payload size | IMPLEMENTED | `size_decimal` and the exact `attest-preimage-*` and `payload-preimage-*` fixture families. |
| End-to-end / interoperability conformance (manifests over the wire, purchase flows, live channels) | DEPENDENCY (integration lanes + bead live-services) | The compiled suite exercises authenticated transcripts and signed market packets offline. A live endpoint and settled purchase remain integration work. |
| Canonical base URL scanner, host label machine, port comparison (digitwise, no leading zeros, ≤ 65535), percent-escape rules, dot-segment and empty-segment rules, terminal-slash rule | IMPLEMENTED | `canonical_base_ok` and helpers; 19 `base-url-*` fixtures plus 3 `capabilities-rej-base-*` lanes; laws `bsv_plan_cat_overlay_sessions_canonical_base_ok`/`_rej_default_port`. |
| Laws pin exact closed vectors, nothing universal | IMPLEMENTED | The original closed examples pin record checks. The quantified expiry-gate law is documented in the authenticated session checkpoint. |

## Qualification for bsv-plan-proto-overlays-real

Pinned BRC revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

| Checked entry points | Evidence and inputs |
|---|---|
| `verify_overlay_request`, `verify_overlay_response` | BRC-103/104 transcript authentication binds the selected BRC-194 profile, peer, expiry, route or request ID. The endpoint supplies session state, local key and time. |
| `verify_market_attestation`, `verify_market_delivery`, `verify_market_collect`, `verify_market_lookup_delivery` | BRC-178 signed commitments, one ranked host's BRC-29 payout, and exact BRC-24 outputs survive signature, BEEF, Script and SPV checks. The verified race inputs and binary64 quote, payout execution and optional grant eligibility remain separate dependencies. |
| `verify_capabilities`, `authenticate_document_proposal`, `prepare_document_finalization` | BRC-194 canonical signed capability and author-document ingress, installed policy, predecessor and deadline bind to the selected commit output. The caller supplies durable head and reservation state. |
| `verify_processor_release`, `verify_mined_release`, `authenticate_purchase_delivery` | BRC-196 verifies signed conditional delivery against the retained purchase, with explicit local admission, pinned processor or historical anchored SPV evidence. The host supplies the frozen terms and verified candidate identity. Full BRC-197 executable and lineage coverage stays with catalog review. |

The operator's full gate at the `236b1e0` checkpoint ended with
`SUCCESS: All proofs, modules and fixtures pass verification!`. The reported
SHA-256 prefixes for LAWS and PROOF were `1687607f3003` and `6ec2f4d292b6`.
Both match that checkpoint. Its Bend 2.0.40 proof phase took 250.8 seconds.
The BRC-178 evidence added after that checkpoint is covered by the targeted
module, proof-group and fixture runs.

The matched overlay-session and live-services namespaces passed
`proof_groups.py --check-prefix` for groups 64–67 (exit 0, 354.3 s end
to end, largest group 2,264,064 KiB peak RSS). Both protocol modules and
both retained runners passed `bend <file> --check-only`. Capability
evidence, library graph and live bead-plan checks exited 0.

The shared compiled driver passed 271 overlay-session and 175
live-services cases. Fresh ESM compilation took 49.4 s and 30.6 s,
respectively. Each of the 21 altered expectations exited 1 at its
selected case. The two retained interpreter suites and their alteration
controls are recorded in [the live-services ledger](live-services.md).

## Historical clause tallies

(Tallied mechanically over the assignment column of every row above; each row
contributes exactly one assignment keyword at the head of the cell.)

| Assignment | Count |
|---|---|
| IMPLEMENTED | 107 |
| DEPENDENCY | 11 |
| ADAPTER | 69 |
| GAP | 21 |
| AMBIGUITY | 2 |
| Total normative rows | 210 |

Counts recomputed mechanically at ledger time by `.scratch/tally_ss2.py`
(pipe-aware cell parser; embedded `|` inside backtick spans handled; tally-table
rows excluded). The AMBIGUITY rows: the BRC-178 `strictHosts` policy flag, and the
BRC-196 `purchaseCommitment`-mandatory-for-BRC-197 rule generalized as the strict
reading across domains. Every GAP above names the missing primitive and the file
or bead that owns it. No row was silently dropped; rows that look like two
assignments were split or the primary class was kept with the secondary noted.

**Coverage roll-up** (contract and authenticated session boundaries): BRC-178 boundary IMPLEMENTED (query/attestation/delivery/grant/
params/collect records, ranking, threshold eligibility, canonical list-length
accounting and BRC-77 attestation/delivery verification), with the
square-root split and JSON canonicalization still gaps; BRC-194 boundary IMPLEMENTED (capabilities
manifest + canonical base URL + registry matrix + proposal envelope + state
machine) with JCS digests and the BRC-193 projection explicitly
GAP/DEPENDENCY; BRC-196 boundary IMPLEMENTED (terms/submit/result/envelope/
potatoes records, processor assertions and mined release evidence,
transition tables and signed delivered BRC-197 purchase binding). Full
SHA256d purchase commitment derivation, signed purchase-terms verification
and durable orchestration remain open.

