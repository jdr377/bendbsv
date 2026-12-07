# Overlay core — requirements ledger

Bead: `bsv-plan-cat-overlay-core` (Batch VI, main lane). Contract module:
`pkgs/protocols/overlay_core.bend`. Fixture suite:
`conformance/fixtures/overlay-core/contract_fixtures.jsonl` (25 lanes; generated
by `generate_contract_fixtures.py`; executed through `scripts/conformance.py`
with `conformance/overlay_core_contract_runner.bend` — **25/25 PASS under the
interpreter backend** (backend=interpreter, run 6.0s, rc=0). The native backend
deterministically fails on this module ("the machine stack overflowed (a deep
recursion, or a literal too large to expand)", same Bend 2.0.40 class as the
auth module; disclosed, NOT relabeled native evidence).

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-22 (Overlay Network Data Synchronization), BRC-24 (Lookup Services) and
BRC-64 (Transaction History Tracking) as far as the named contract boundary
goes. **Contract coverage is not whole-BRC conformance.** Every normative
statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/overlay_core.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-22 §Specification — API Endpoint and Parameters; node processing steps

| Clause | Assignment | Notes |
|---|---|---|
| POST `/submit` endpoint; `application/octet-stream` body | IMPLEMENTED (body framing only) | The two body forms are modeled: plain BEEF, and the explicit length-prefixed form under `x-includes-off-chain-values: true`. HTTP itself is an ADAPTER; no HTTP implementation is claimed. |
| BEEF body framing: `VarInt(beefByteLength) \|\| beef \|\| offChainValueBytes` | IMPLEMENTED | The checked CompactSize codec bounds the candidate segment. The frame accepts V1, V2 and Atomic BEEF markers and preserves trailing off-chain octets. See `submit-length-prefixed-v1` and the retained `submit-*` framing cases. |
| Plain BEEF body (no off-chain values) | IMPLEMENTED | `submit_body` checks the whole byte domain and selects the BEEF candidate. `apply_live_transition` verifies its SPV package before adding any output. See `submit-beef-v1`, `submit-atomic-v2` and `submit-nonbyte-beef`. |
| `X-Topics` header: JSON array of topic names | ADAPTER (JSON) | JSON never parsed here; the header is an HTTP/JSON adapter duty. |
| Topic names expected to begin with `tm_` | IMPLEMENTED | `topics_ok` and `outputs_admit_ok` use the BRC-87 topic-name rules. See `submit-topics-ok` and `submit-malformed-topic`. |
| Topic admission policy (admit/retain/remove decisions per topic) | ADAPTER | Topic semantics and admission are caller-supplied; port `topic_admit_availability()` = `OverlayUnavailable{}`. Never inferred from bytes. |
| Node validation stack (SPV and/or policy, implementation-defined) | IMPLEMENTED (chosen SPV profile) / ADAPTER (policy) | `OverlayValidate.apply_live_transition` uses `SpvPackage` for ordinary or Atomic BEEF. The host selects the chain view and policy. |
| Step 5 — Admittance Instructions (`outputsToAdmit`, `coinsToRetain`, `coinsRemoved?`) | IMPLEMENTED (shape) | Typed `TopicAdmittance{topic, outputs_admit, coins_retain, coins_removed}` records; indices are `U32`; duplicate indices rejected per array (`admittance-*`). |
| `outputsToAdmit` namespaces vs `coinsToRetain`/`coinsRemoved` | IMPLEMENTED | Kept strictly distinct per BRC-64: output indices admit new outputs; input indices retain/remove predecessors (`admittance-ok` exercises distinct values). |
| `coinsToRetain`/`coinsRemoved` cross-array overlap | AMBIGUITY | The BRC does not pin overlaps; no rule invented or enforced. Recorded. |
| `coinsRemoved` optional | IMPLEMENTED | Either accepted; `Nil{}` allowed. |
| Step 6 — peer notification | ADAPTER | Port `overlay_deliver_availability()` = `OverlayUnavailable{}`. |
| Authentication/payment/monetization (BRC-31/41) | ADAPTER | Optional; out of this boundary. |

## BRC-24 §Specification — API Endpoint and Parameters; node processing steps

| Clause | Assignment | Notes |
|---|---|---|
| POST `/lookup` endpoint; JSON body `{service, query}` | IMPLEMENTED (framing only) | `LookupRequest{service, query}` typed records; query opaque bytes; HTTP/JSON parsing is an ADAPTER. |
| Service names expected to begin with `ls_` | IMPLEMENTED | `lookup_request_ok` uses the BRC-87 lookup-service name rules. The compiled `lookup-malformed-service` case rejects a bare `ls_`. |
| Lookup Answer `output-list`: `{type: "output-list", outputs: [{beef, outputIndex, context?}]}` | IMPLEMENTED | Typed `LookupOutputList`. `verify_lookup_answer` verifies BEEF V1/V2 or Atomic BEEF, then checks the exact output index and returns the output with its optional context. |
| Lookup Answer compact octet-stream form (count of outpoints; per output txid, output index, context length, optional context; then shared BEEF) | IMPLEMENTED | `verify_compact_lookup_answer` decodes the BRC-178 CompactSize framing and checks all entries against the same verified BEEF. Typed callers can use `LookupCompact` directly with `verify_lookup_answer`. |
| Lookup Answers preserve output identifiers, BEEF ancestry and service context | IMPLEMENTED | Output indexes and context are preserved. Result txids are derived from verified raw transactions in internal byte order. |
| Lookup execution (service selection, indexing, event handling) | ADAPTER | Port `lookup_execute_availability()` = `OverlayUnavailable{}`. |
| Authentication/payment/policy MAY be layered | ADAPTER | Optional; out of this boundary. |
| Service-specific context `context` semantics | GAP | Service-defined bytes preserved but never interpreted (the BRC leaves their meaning to the service). |

## Verified lookup checkpoint

`bsv-plan-proto-overlays-real`, pinned BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

- **Contract.** BRC-24 §Overlay Network Node Processing Steps describes JSON
  output-list entries and compact shared BEEF sufficient to reconstruct
  every returned output. `verify_lookup_answer` resolves each typed
  output to the raw transaction output under `SpvPackage`. Per-entry BEEF
  V1/V2 uses the final transaction group record as the target. Atomic BEEF
  uses its explicit subject and verifies closure. Compact replies resolve
  every advertised txid and index against one verified package.
- **Contract.** BRC-178 §Canonical payload hashing specifies the compact
  outpoint framing. `verify_compact_lookup_answer` reads canonical
  CompactSize count, index and context length, followed by the shared BEEF
  suffix. It enforces caller-supplied entry and context limits. The
  `LookupCompactEntry` uses display-order txid bytes, as emitted by
  `OverlayExpress.ts` and consumed by `LookupResolver.ts` in pinned ts-stack
  `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`. Result txids use the
  repository's internal `tx_bytes.txid` byte order.
- **Vectors.** `conformance/fixtures/overlay-core/verified_lookup.mjs` runs
  26 cases and two altered-expectation controls from the shared compiled
  protocol runner in `verify.ps1`. It reuses real transactions and a
  synthetic proof-of-work header independently produced by
  `conformance/fixtures/spv-package/generate_fixtures.py`. The JavaScript
  suite independently frames the compact replies and checks exact output
  sats, script bytes and context, including two outputs in different
  transactions of one shared BEEF.
- **General proof.** `bsv_plan_cat_overlay_core_compact_missing_entries_rejected`
  shows that a compact reply declaring one output and supplying none is
  rejected for arbitrary BEEF bytes, chain view and package policy.

**Targeted verification (Bend 2.0.40).** The module and retained runner
passed `bend <file> --check-only`. The shared
`node conformance/check_receipts_and_positions.mjs` driver passed 331 fixtures,
including the 26 lookup cases and their two controls (exit 0).
`scripts/conformance.py` with the retained overlay-core runner passed
25 fixtures under the interpreter (exit 0, 12.4 s, peak RSS 1.08 GiB).
The overlay-core and byte-equality `proof_groups.py --check-prefix`
preflight passed groups 40, 41 and 115 (exit 0, 5.2 s, 6.8 s and 6.5 s).
The altered compact-count expectation failed on its exact case
(exit 1, 9.8 s). Capability, import-graph and live-plan audits exited 0.

The caller supplies trusted chain data and package policy, and decodes JSON
into typed records. The result authenticates the referenced transaction and
its output bytes under that policy. Service-specific context, response
completeness, topic admission and current unspent status require separate
evidence.

## BRC-64 §Specification — History tracking

| Clause | Assignment | Notes |
|---|---|---|
| Topic managers return `coinsToRetain` input indices for retained historical predecessors | IMPLEMENTED | Typed list; duplicate rejection (`admittance-rej-retain-dup`); never conflated with admitted outputs. |
| `coinsRemoved` input indices for removed-from-live-set predecessors | IMPLEMENTED | Typed list; duplicate rejection (`admittance-rej-remove-dup`). |
| Preserve enough ancestry to later reconstruct source transactions for retained coins | ADAPTER / DEPENDENCY | Retained-history storage and construction are service duties. The lookup verifier checks the supplied BRC-24 BEEF and output independently of the retain decision. |
| `coinsToRetain`/`coinsRemoved` index ordering | AMBIGUITY | Order not specified by the BRC; no ordering enforced (only duplicates rejected). |
| Lookup services accepting queries for previous renditions of specific UTXOs | GAP / ADAPTER | Query formats are service-specific by design; no service profile is pinned in this bead; queries carried opaquely. |

## Ports (host-executed operations; typed Unavailable, never booleans)

- `topic_admit_availability()` — `OverlayUnavailable{}`
- `lookup_execute_availability()` — `OverlayUnavailable{}`
- `overlay_deliver_availability()` — `OverlayUnavailable{}`

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_overlay_core_topics_ok`, `bsv_plan_cat_overlay_core_topics_reject`,
`bsv_plan_cat_overlay_core_admit_dup`, `bsv_plan_cat_overlay_core_admit_distinct`,
`bsv_plan_cat_overlay_core_beef_magic`, `bsv_plan_cat_overlay_core_not_beef`,
`bsv_plan_cat_overlay_core_port_topic`, `bsv_plan_cat_overlay_core_port_lookup`
(`{==}` reflexivity proofs in PROOF.bend).

## Remaining assumptions (explicit)

1. The BEEF substance inside a submitted body is **never deserialized or validated** here; only the outer framing (off-chain prefix, magic) is checked. Full BEEF/SPV/graph validation is the node's implementation-defined validation stack (BRC-22 §Step 3) and is ADAPTER/DEPENDENCY elsewhere (bsv-plan-beef-*, bsv-plan-spv-*).
2. BRC-22 submission framing continues to check the 0200beef prefix. The BRC-24 lookup verifier accepts and verifies the supported BEEF variants.
3. Topic-name rules are the SDK's `tm_`/`ls_` expectations (BRC-22/24 §Status Notes), not hard protocol requirements; deployments may differ and SHOULD be documented by their own facilitators.
4. Indices admitted/retained/removed are `U32`; cross-set overlap (admit ∩ retain) is not prohibited and not interpreted; BRC-64 does not pin it.
