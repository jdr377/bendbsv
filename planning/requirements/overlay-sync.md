# Overlay sync — requirements ledger

Bead: `bsv-plan-cat-overlay-sync` (Batch VI, main lane). Contract module:
`pkgs/protocols/overlay_sync.bend`. Fixture suite:
`conformance/fixtures/overlay-sync/contract_fixtures.jsonl` (28 lanes; generated
by `generate_contract_fixtures.py`; executed through `scripts/conformance.py`
with `conformance/overlay_sync_contract_runner.bend` — **28/28 PASS on both
backends recorded**: native (compiler_seconds=17.9, run 0.34s, RSS≈10 MiB, rc=0)
and interpreter (run 5.5s, rc=0)).

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-88 (Overlay Services Synchronization Architecture — SHIP/SLAP) and
BRC-136 (Block-Anchored Overlay Synchronization via BASM) as far as the named
contract boundary goes. **Contract coverage is not whole-BRC conformance.**
Every normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/overlay_sync.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-88 §Specification — SHIP/SLAP components and token formats

| Clause | Assignment | Notes |
|---|---|---|
| SHIP token format — Field 1 `SHIP`, Field 2 identity key, Field 3 host base URL, Field 4 topic | IMPLEMENTED | Signed PushDrop requires the exact `SHIP` tag and returns an authenticated `ShipToken` with its identity, URL and topic. |
| SLAP token format — Field 1 `SLAP`, Field 2 identity key, Field 3 host base URL, Field 4 service ID | IMPLEMENTED | Signed PushDrop requires the exact `SLAP` tag and returns an authenticated `SlapToken` with its identity, URL and service. |
| Field 2 identity key — BRC-31 identity key | IMPLEMENTED | The admission path verifies an on-curve compressed identity and the actual derived locking key. |
| Field 3 host base URL — HTTPS expected in production; HTTP for local development | IMPLEMENTED | The signed admission path requires HTTPS in production and accepts HTTP under an explicit local-development setting. The retained shape checks still exercise the original loopback grammar. |
| Field 4 topic — BRC-22 topic identifier (TM expected to begin with `tm_`) | IMPLEMENTED | `tm_` prefix required (`ship-token-rej-topic-prefix`). |
| Field 4 service — BRC-24 service ID (expected to begin with `ls_`) | IMPLEMENTED | `ls_` prefix required (`slap-token-rej-service-prefix`). |
| Local node generation state vs wire fields | IMPLEMENTED | `AdvertiserState{txid_ref, host_base_url, generation, last_advertised}` is node-local and is NEVER encoded to any wire format; wire records carry only BRC-mandated fields. |
| "Token Validation and Admission" — verify the identity key's link to the signature-producing key before admitting the output | IMPLEMENTED | `admit_discovery_output` checks the locking-key linkage and field signature. Public self verification returns a typed unsupported result, and the SDK's public mode is explicitly selected. |
| Submission of advertisements to nodes via `/submit` (BEEF + topics) | ADAPTER / DEPENDENCY | Uses the BRC-22 submission boundary (`bsv-plan-cat-overlay-core`) and the BEEF/Atomic-BEEF acceptance (`bsv-plan-beef-*`); network submission is a host duty; port routed through overlay-core's ports or this module's `reconcile_availability()`. |
| SHIP propagation — notify relevant nodes about transactions on hosted topics | ADAPTER | Network propagation is a host duty; same port family; never simulated here. |
| SLAP lookups — discover interested hosts (`ls_ship`, `{ "topics": [...] }` queries) | ADAPTER | Lookup execution is a host duty; port family; never simulated here. |
| Host resolution caching / stale-while-revalidate / backoff / reputation | ADAPTER | Resolver policy is implementation-defined; port family; not modeled. |
| "Broadcast succeeds when ≥1 responsive host acknowledges every requested topic" | GAP / ADAPTER | Ack semantics are policy; not modeled here; the admittance decision lives in `bsv-plan-cat-overlay-core`'s admitted outputs. |

See the [signed SHIP/SLAP checkpoint](overlay-adverts.md#signed-shipslap-checkpoint)
for the BRC-88/BRC-43 counterparty decision, SDK interoperability profile and
fixture provenance. `admit_discovery_output` returns `AuthenticatedShip` or
`AuthenticatedSlap` after checking the actual output value and locking script
with the configured profile.

## Verified BRC-136 anchors and reconciliation

- **Contract.** Bend constructs the BASM root and admitted count from
  internal-order transaction IDs and strictly increasing in-block offsets.
  It preserves repeated transaction IDs at distinct positions. Empty and
  singleton roots follow BRC-136. Larger trees reuse the existing Bitcoin
  Merkle reducer.
- **Evidence.** The verifier recomputes the root and count, binds the exact
  block hash and height to the selected anchored view, and checks BRC-74
  membership and proof of work. The difference operation uses verified
  lists for the same topic and block. TAC starts at zero and extends over
  consecutive heights using the exact binary hash preimage.
- **Vectors.** Independent Node SHA256d and BUMP serialization check
  order, odd-leaf duplication, missing and unmarked proofs, and a fork
  with the same Merkle root. The compiled suite also checks a two-height
  TAC and differences between two verified subsets.
- **General proof.** A nonempty claim fails without a compound proof.
  A closed checkpoint checks the prescribed empty root and count.
- **Verification.** The compiled Node suite passed 49 cases, including all
  22 BASM cases, and rejected three altered expectations (9.6 seconds
  including preparation and controls). The retained interpreter suite
  passed 28 cases (11.0 seconds, exit 0) and rejected the altered
  availability expectation (11.8 seconds, exit 1). The changed module,
  retained runner, and dependent overlay validator and live-services
  modules passed Bend checks. Proof groups 41, 65–67, 105–106 and 116
  passed (8.6–22.2 seconds per group, 2,102,596 KiB peak group RSS).
  Capability evidence, import graph and live bead checks exited 0.
- **Adapter boundary.** The topic manager supplies the admitted subset.
  The chain tracker supplies the trusted selected view and network
  difficulty policy. The host owns the peer exchange, raw transaction
  retrieval, reorg detection, and persistence of the updated TAC.

## BRC-136 §Specification — BASM / TBA boundary

| Clause | Assignment | Notes |
|---|---|---|
| Topic Block Anchor (TBA) record: `(topic, H, blockHash, R(topic, H), |A|)` | IMPLEMENTED | Typed `Tba{topic: +List<U32>, block_height: U32, block_hash: +List<U32>, basm_root: +List<U32>, admitted_count: U64.U64}`. |
| TBA binary encoding (`topic_len varint \|\| topic \|\| block_height uint32-LE \|\| block_hash 32B internal order \|\| basm_root 32B internal order \|\| admitted_count varint`) | IMPLEMENTED | `encode_tba`/`decode_tba` roundtrips are exact; CompactSize codec for both varints; the encoding is pinned by BRC-136 and reproduced byte-for-byte (`tba-ok-roundtrip`, `tba-rej-truncated`, `tba-rej-hash-length`, `tba-rej-basm-length`). |
| TBA canonical JSON ingress | IMPLEMENTED | `decode_tba_json` reads the five BRC-136 fields from UTF-8, rejects duplicate or unknown members and reverses both lowercase display-order digests. The result uses the same `Tba` type as the binary decoder. `basm-json-anchor-verified` passes the decoded anchor to the real BUMP/PoW checks. |
| Display-order (reversed, lowercase hex) vs internal-order byte order of hash fields | IMPLEMENTED | Hashes are exchanged in internal byte order as the BRC mandates (block_hash and basm_root MUST be internal order in the binary encoding); `internal_to_display`/`display_to_internal` are the only sanctioned conversions and are explicit, named, and tested (`tba-display-roundtrip`). |
| `block_height` is uint32 little-endian | IMPLEMENTED | `put_u32_le`/`Cursor.read_u32_le` are the checked path. |
| BASM root construction (`k=0 → 0x00…00; k=1 → A[0]; k≥2 → SHA256d Merkle with odd-leaf duplication`, internal byte order, block order preserved) | IMPLEMENTED | `basm_summary` validates input digests and computes the root and count. |
| Block-order preservation (normative) | IMPLEMENTED | `AdmittedTx` retains each index and requires strict order without renumbering. |
| Duplicate-leaf rejection (BASM anchor consistency vs SPV-produced txids) | IMPLEMENTED | `verify_tba` matches the exact claimed count and each marked leaf at its original offset. |
| TAC (`TAC(H) = SHA256d(TAC(H-1) \|\| block_hash \|\| basm_root)`, genesis = 0x00…00) | IMPLEMENTED | `begin_tac` and `advance_tac` implement the zero seed, same-topic contiguous extension and internal-order SHA256d preimage. |
| Reconciliation protocol — `TIP_ANCHOR_REQUEST/RESPONSE`, `HEIGHT_RANGE_REQUEST/RESPONSE`, `ADMITTED_LIST_REQUEST/RESPONSE` | IMPLEMENTED (frontier records only) | `TipAnchorRequest`/`TipAnchorResponse` typed records; `tip_anchor_response_ok` validates topic and TAC length (`frontier-tip-anchor-*`). The remaining four messages are typed equivalents and are recorded together below. |
| Reconciliation protocol — the six-message loop (binary search of divergence; compound BUMP paths; raw-tx fetch; recompute) | IMPLEMENTED (pure difference) / ADAPTER (peer exchange) | `reconcile_tba` finds missing entries on both sides after verifying the same topic and block. The network driver remains a host port. |
| `ADMITTED_LIST_RESPONSE` — in-block index per admitted txid | IMPLEMENTED (typed evidence) | The admitted entries carry in-block offsets verified against BRC-74 marks. |
| HEIGHT_RANGE_REQUEST cap (e.g. 1024 heights) | GAP | Policy not enforced in this boundary; recorded. |
| Compound BUMP paths for missing txids (BRC-0074) | IMPLEMENTED | `verify_tba` checks the proof and its anchored block through the existing BUMP and SPV modules. |
| Chain tracker (longest-chain headers) | ADAPTER | The host supplies the selected chain view and the verifier checks the corresponding anchored evidence. |

## Availability

- `token_admit_availability()` — `SyncAvailable{}`
- `sparse_tree_availability()` — `SyncAvailable{}`
- `reconcile_availability()` — `SyncUnavailable{}` for the peer driver. The pure `reconcile_tba` step is executable.
- `anchor_verify_availability()` — `SyncAvailable{}`

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_overlay_sync_topic_tm`, `bsv_plan_cat_overlay_sync_topic_not_tm`,
`bsv_plan_cat_overlay_sync_service_ls`, `bsv_plan_cat_overlay_sync_service_rejected`,
`bsv_plan_cat_overlay_sync_host_https`, `bsv_plan_cat_overlay_sync_host_local_http`,
`bsv_plan_cat_overlay_sync_host_nonlocal_http`, `bsv_plan_cat_overlay_sync_host_ftp`,
`bsv_plan_cat_overlay_sync_internal_to_display`, `bsv_plan_cat_overlay_sync_display_roundtrip`,
`bsv_plan_cat_overlay_sync_port_token_available`, `bsv_plan_cat_overlay_sync_basm_empty`,
`bsv_plan_cat_overlay_sync_basm_missing_proof`,
`bsv_plan_cat_overlay_sync_port_reconcile` (`{==}` reflexivity proofs in PROOF.bend).

## Remaining assumptions (explicit)

1. Verified anchors depend on the chain tracker and the topic manager. Detecting a reorg and replacing the stored TAC from the preceding unaffected height are host duties.
2. Hash byte order is explicit everywhere: internal order in the binary wire encoding (mandatory per BRC-136), display order is a byte-reversed view produced only by the named conversions, and no hash is ever interpreted as a number.
3. Topic strings are opaque UTF-8 with at least one byte; topic-name expectations (`tm_`/`ls_`) are SDK tooling expectations, not hard protocol limits, and are recorded as such.
4. TBA JSON ingress uses an 8 KiB body limit and exact interoperable JSON integers up to 2^53 − 1. The height additionally fits U32. JSON response serialization is a host responsibility. The binary codec carries the full U64 CompactSize count.
5. `admitted_count` is carried as a checked two-word `U64.U64`. The law `bsv_plan_cat_overlay_sync_json_tba_wire_limit` checks that oversized ingress stops before parsing.
