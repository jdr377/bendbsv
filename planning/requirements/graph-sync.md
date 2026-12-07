# Graph-aware sync — requirements ledger

Bead: `bsv-plan-cat-graph-sync` (Batch VI, main lane). Contract module:
`pkgs/protocols/graph_sync.bend`. The native contract runner exercises 21 record, request, availability
and BRC-83 role cases. The gated compiled suite in
`conformance/fixtures/graph-sync/mined_output.mjs` exercises 18 mined-output
and byte-domain cases. It extracts the genesis coinbase and header from the
retained `tsc-root-genesis-full-tx-singleton` wire vector, constructs a
singleton BRC-74 proof, and independently hashes with Node SHA-256.
The altered `inv-scan-accepted` expectation fails on that case alone.

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-76 (Graph Aware Sync Protocol — GASP) and BRC-83 (Scalable Transaction
Processing) as far as the named contract boundary goes. **Contract coverage is
not whole-BRC conformance.** Every normative statement below is assigned to
exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/graph_sync.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-76 — GASP (Graph Aware Sync Protocol)

| Clause | Assignment | Notes |
|---|---|---|
| Steps 1–2 (Bloom filter init; Bob builds the nonmember list) | UNSUPPORTED (filter encoding) / ADAPTER (exchange) | BRC-76 describes the filter role without defining interoperable serialization, parameters or hashing. `bloom_filter_availability()` returns `SyncUnsupported{}`. The host drives the exchange. |
| Step 3 — INV record contents (output, transaction, merkle proof, metadata, spent VOUTs, metadata hashes, preimages) | IMPLEMENTED (named fields only) | `inv_ok` checks inventory txids and metadata hashes, as well as every octet in any supplied raw transaction, direct BUMP or Atomic BEEF attachment. The compiled `shape-*` cases check both the accepted domain and typed refusal. |
| Step 4 — Alice's three-way response | IMPLEMENTED | `gasp_decide(k)` pure function: `Unknown{}` → `RequestTransaction{}` (she lacks the tx; she requests it); `Known{}` → `NoAction{}`; `KnownDifferentMetadata{}` → `RequestMetadata{}` (she has it but the hash differs; she requests updated metadata). Fixtures `inv-decision-*`; laws `bsv_plan_cat_graph_sync_decide_*`. |
| Step 4 — Alice responses: request full tx, updated metadata, or nothing | IMPLEMENTED | Exactly the three decisions above; no fourth outcome invented. |
| Step 5, recursive transaction sync | IMPLEMENTED for supplied ancestry | `AtomicAncestry` invokes strict Atomic BEEF verification over the supplied records. Each unmined spend must resolve earlier parent outputs, satisfy scripts, value and configured finality checks, and reach verified mined evidence. The network exchange that requests missing transactions belongs to the adapter. |
| Step 6, ignore transactions that cannot be anchored | IMPLEMENTED | `scan_inv` checks the decoded raw subject, advertised txid and output index. A direct BUMP must mark that txid. For Atomic BEEF, the verified package subject must equal it. Both modes require an anchored chain view. |
| Step 7 — finalization when Bob has no more INVs | GAP | Termination is a driver-loop property of the network exchange, not of this boundary. |
| Step 8 — role reversal | ADAPTER | Second run of the same exchange with swapped sides; nothing different is required from this module. |
| Security Measures, Merkle proofs and the longest chain | IMPLEMENTED / ADAPTER | Bend checks the proof and supplied headers. The adapter selects the most-work chain, authenticates its anchor and applies expected network difficulty. |
| Preimages for metadata hashes | DEPENDENCY | `metadata` carries the 32-byte commitment. A mutually selected metadata preimage encoding and its policy are required to authenticate metadata content; BRC-76 does not pin an encoding. |
| Proof attachment | LOCAL PROFILE | The typed `MinedBump` and `AtomicAncestry` attachments distinguish direct BRC-74 binary proofs from Atomic BEEF (inner V1 or V2). BRC-76 leaves the encoding open. The verifier receives chain and script policy independently of the attachment. |
| Bloom filter serialization/format | UNSUPPORTED | See `inv-port-bloom-unsupported`. Use of an agreed filter representation belongs to the peer profile. |

## BRC-83 — Scalable transaction processing (roles)

BRC-83 is descriptive: it defines PoP edge validators, regional aggregators,
global aggregation/block assembly and a downstream notifier chain. **It
specifies no wire format.** No wire format is invented in this module or this
ledger. The typed role/context requirements are recorded here; every
operation is an ADAPTER duty.

| Role | Required context (per the BRC) | Treatment |
|---|---|---|
| PoP edge validator (§1, §3) | scripts/signatures verified (DEPENDENCY on script engines); periodic batching; **subtree merkle root** in the summarized graph; **total miner fees** in the summary; partial merkle paths retained locally, never sent upwards | IMPLEMENTED shape check: `PopEdgeValidator{}` requires `merkle_root_present` and `fees_summed`; `b83-edge-ok`, `b83-edge-rej-no-root`, `b83-edge-rej-no-fees`. |
| Regional aggregator (§4) | receives child summaries; **subtree merkle root**; consumed/created output lists; **aggregated miner fees**; notifies children on proof completion | IMPLEMENTED shape check: `RegionalAggregator{}` requires `merkle_root_present` and `fees_summed`. |
| Global aggregator (§5) | **graph consistency** (no edge consumed before its creator); block template with coinbase fees; **PoW header** found and propagated | IMPLEMENTED shape check: `GlobalAggregator{}` requires `graph_consistent` and `pow_valid`; `b83-graph-ok`, `b83-graph-rej-consistency`, `b83-graph-rej-pow`. |
| Block assembler (§5) | **graph consistency**; **valid PoW header**; coinbase fees correct for assembled template | IMPLEMENTED shape check: `BlockAssembler{}` requires `graph_consistent` and `pow_valid`. |
| Downstream notifier (§6) | **children notified** down the notifier chain to edge validators/end-users | IMPLEMENTED shape check: `DownstreamNotifier{}` requires `children_notified`; `b83-notify-ok`, `b83-notify-rej`. |
| Stripped transaction graph format (§2) | txid + consumed output indices + own txid + output count | GAP | No encoding pinned by the BRC; format is an ADAPTER duty. |
| Subtree summarization format (§3) | lists of consumed/created outputs + merkle root + fees | GAP | No encoding pinned by the BRC; format is an ADAPTER duty. |
| Fee aggregation representation | sum of miner fees over the subtree | GAP | No encoding pinned by the BRC; kept as a Boolean at the context boundary; representation is ADAPTER. |
| Graph consistency check algorithm (§5) | edge ordering check over the DAG | GAP | Algorithm/encodings unspecified; kept as a Boolean at the context boundary; implementation is a separate bead. |
| Notifier chain mechanics (§6) | propagation + end-user notification | ADAPTER | Network/UI duty; port `inv_deliver_availability()` returns `SyncUnavailable{}`. |
| Partial merkle paths (§3) "retained locally, never shared upwards" | retention rule | GAP | Not implementable at this boundary; never shared anywhere by this module (no such operation exists here). |

## Port availability

- `network_sync_availability()` — `SyncUnavailable{}`
- `bloom_filter_availability()` — `SyncUnsupported{}` for the unpinned wire format
- `merkle_verify_availability()` — `SyncAvailable{}` for the mined-output verifier
- `inv_deliver_availability()` — `SyncUnavailable{}`
- `branch_sync_availability()` — `SyncUnavailable{}`

## Laws

The three `bsv_plan_cat_graph_sync_decide_*` laws cover closed request
decisions. The `scan_missing_tx` and `scan_missing_proof` laws under the
same prefix quantify rejection over arbitrary outpoints, chain views and package policies.
The closed network-port law records the transport boundary.
The quantified `bsv_plan_cat_graph_sync_nonbyte_attachment_rejected` law
rejects an Atomic proof starting with a nonbyte regardless of its suffix.

## Remaining assumptions (explicit)

1. Item-knowledge is **supplied**, never derived: the module never queries Alice's wallet state,
   Bloom filters, databases or networks. `gasp_decide` is a pure decision over supplied tags.
2. The caller supplies the trusted chain view. A direct mined proof establishes inclusion at the specified height.
3. BRC-76's own scope warning applies: BRC-40 is the current wallet-toolbox storage
   synchronization protocol, and transaction exchange generally uses BEEF/Atomic BEEF rather
   than the GASP INV flow. This module implements the BRC-76 boundary as pinned; adoption
   decisions belong to callers.
4. Inventory hashes and txids have exactly 32 octets. Auxiliary metadata and spent-input claims are outside the outpoint verification result.

The earlier mined-output checkpoint passed on Bend 2.0.40. The native suite compiled in 15.56 s
and ran in 0.25 s with peak RSS 10,356 KiB. An altered port expectation failed
only its own case. Proof group 40 took 2.3 s and peaked at 255,084 KiB.

The historical KEEP dispositions in `planning/law-triage/protocols-a.jsonl`
lines 76-79 cover a caller-supplied status. AGENTS.md section 5.4 requires
replacing that stub. The law-change ledger maps all four to their evidence.

## Unmined ancestry evidence

The gate exercises 16 cases in `conformance/fixtures/graph-sync/ancestry.mjs`.
They reuse the independent Python SPV package oracle's signed two-hop chain
and synthetic PoW header. The fixture checks the transaction hashes before
submitting the raw subject and bundle to the compiled graph-sync module.
Both BEEF inner versions pass. Missing parent outputs, repeated spends,
forward references, invalid signatures, txid-only parents, subject substitution,
untrusted anchors and insufficient script budget reject. An altered
`ancestry-two-hops` expectation must fail on exactly that case.

The result establishes that the advertised output exists and that the supplied
ancestry verifies under the caller's anchor and package policy. Chain selection,
current UTXO state, competing spends outside the supplied package, peer
transport and metadata preimages remain adapter inputs or separate obligations.

The updated native contract suite passed 21 cases (14.11 s compile, 0.21 s
execution, peak RSS 10,340 KiB). Its altered availability expectation failed
on that case alone. Group 40 passed in 3.4 s at 690,948 KiB peak RSS.
