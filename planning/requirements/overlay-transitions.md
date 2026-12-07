# Pure overlay transition coverage (Batch XIV)

## Historical Batch XIV coverage

| Pinned clause | Behavior at the Batch XIV gate | Open at that gate |
|---|---|---|
| BRC-22, Overlay Network Node Processing Steps, and BRC-64, Changes to the BRC-22 Standard | topic_admission_valid only checks a nonempty topic. Laws topic_admission_ok/reject. | No admission, eviction or transaction-history update. |
| BRC-76, Protocol Steps, and BRC-88, Components | overlay_event_valid checks nonempty source and 32-element txid. Laws overlay_event_ok/reject. | No graph or lookup validation, authenticated context binding or byte-domain check. |
| BRC-192 §3, Evidence, currentness and domain meaning, and BRC-193 §§3–5, snapshot, durability and reset | transition_valid returns True for every record. The transition_ok law checks one example of that behavior. | No duplicate, stale, replay or generation checks. No separation of lookup observation, transaction verification and topic admission in this transition. This bead's acceptance remains open. |

BRC revision: 99ee33ea5980313a5c2b01a02a1e42569d981fd6.
The names above refer to closed fixture laws added by Batch XIV. The
[combined gate record](../evidence/batch-xiv-gate-combined-2026-11-23.md)
covers those cases. This ledger records the implemented checks and remaining
obligations. It does not grant conformance credit for unchecked behavior.

## Reopened Batch XIV obligations (base a712f26)

| Acceptance item | Pinned clause | Bend entry point | Expected test | Status |
|---|---|---|---|---|
| Replace unconditional success with pure transition | BRC-22/BRC-64 admission and history | OverlayValidate.position_batch_valid | overlay-transitions fixture transition-ok / duplicate / stale | implemented below |
| Reuse overlay_core and overlay_sync | BRC-22 core records and BRC-88/BRC-136 sync | imports OverlayCore, OverlaySync | module check | imports alone did not exercise these modules |
| Pin duplicate rejection | BRC-64 transaction history tracking | OverlayValidate.transition_valid | transition-duplicate-reject | implemented below |
| Pin stale-generation rejection | BRC-192/BRC-193 currentness | OverlayValidate.transition_valid | transition-stale-reject | implemented below |
| Pin valid forward transition | BRC-22 processing steps | OverlayValidate.transition_valid | transition-ok | retained |
| Keep lookup, tx verification, topic admission distinct | BRC-22/BRC-24/BRC-76 | records only | n/a | retained as ports |

At base a712f26 the local policy required that all admission records must be valid, all events valid, no duplicate event keys, no event below accepted generation, and at least one event strictly above accepted generation. Adapter assumption: lookup, SPV/script validation and topic admission are supplied by separate adapters.

## Live group ordering for bsv-plan-proto-overlays-real

BRC-193 §§3 and 9 order live groups within a provider log and reject late
work from a retired generation. Snapshot groups can share a sequence. This
transition slice concerns live groups only. A source may skip sequences,
advance within its current generation and restart its sequence in a newer
generation. Another source has an independent order. Replaying a retained
position, decreasing the sequence in one generation, or using an older
generation must fail even when other sources intervene. Source identity
and generation assignment are adapter inputs. BRC-87 Master Rules and
the topic-manager prefix apply to the name in an admission record.

The caller supplies authenticated source scopes and local generation numbers.
The positions returned by `advance_live_positions` are tentative until the
adapter durably commits them with the accepted work. An invalid suffix
returns a typed failure without any positions. Distinct live groups may
reference the same transaction. Transaction identity alone does not detect
replay. The cursor batch validates admission instructions. The single-topic application below also checks spend evidence and updates the coin sets. Authenticated snapshot recovery remains open.

The compiled suite passed 13 cases, including interleaved sources, exact
returned positions, a reset, a replay, a late group and high-word sequence
advance. Altering the interleaved result failed only that fixture. The
retained five-case stage passed and rejected its altered control.
`bend --check-only` passed on the module. The
`bsv_plan_cat_overlay_transitions_` proof preflight passed groups 104 and
105 in 2.6 and 2.9 seconds. No law statements or proofs changed.

## Verified topic admission, eviction and history

BRC-22 processing steps 3-5 and BRC-64 define the transaction and per-topic
instructions. For one hosted topic, `apply_live_transition` takes an
authenticated prior snapshot, a submission, the local topic manager's decision,
a trusted chain view and verification policy. The adapter selects the hosted
topic, authenticates the event source and decides topic-specific output
eligibility. The decision includes its subject txid.

The verifier accepts plain BEEF V1/V2 or Atomic BEEF. It matches the verified
subject to the decoded raw transaction, event txid and decision txid. Instruction
indices are unique within each list, in range, and belong to the hosted topic.
The normal entry point checks live-event ordering before returning a new state.
A failure discards all tentative positions and coin updates.

All consumed live outpoints leave the live set. A listed retention index
preserves its predecessor's outpoint for historical lookup. A retained coin
can also appear in the removal list. The optional removal list may be empty.
Both lists can select only a previously live predecessor. The null coinbase
prevout identifies no predecessor. The returned spent set records each observed
non-coinbase spend, including inputs outside the live set, to reject conflicts
and prevent late readmission. A rejected retry returns no state. These sets
track one topic within the supplied snapshot. The host persists the accepted
state together with the BEEF ancestry needed for historical lookup.

The gate exercises 20 compiled cases in
`conformance/fixtures/overlay-transitions/topic_state.mjs` over the signed
two-hop chain from the independent Python SPV fixture generator. Cases
compare the complete live, retained, spent and position records. They cover
ordinary and Atomic BEEF, no admitted outputs, input removal, history,
out-of-range instructions, cross-topic and subject mismatches, replay, malformed
prior snapshots and untrusted chain evidence. The altered
`admit-evict-retain` expectation must fail on precisely that case. The 13
cursor cases and their altered-ordering control remain in the same gated suite.

## Qualification for bsv-plan-overlay-admission-sync

Pinned BRC revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.
Each row scopes the executed evidence to the pure entry point and its inputs.

| Module and checked entry points | Pinned contract and executed evidence | Input or dependency boundary |
|---|---|---|
| `overlay_validate`: `advance_live_positions`, `apply_live_transition` | BRC-22 processing steps 3–5 and BRC-64. Core checks topic instructions and Sync checks the UTF-8 topic boundary. An SPV-verified subject binds the submission, event and topic decision. The fixtures compare admitted, evicted, retained and spent outpoints and source positions. `interleaved-gaps` and `admit-evict-retain` are altered controls. | The host authenticates source and generation, supplies its topic decision, chain and policy, and commits accepted state and history. |
| `overlay_core`: `submit_body`, `topics_ok`, `outputs_admit_ok`, `lookup_request_ok`, `verify_lookup_answer`, `verify_compact_lookup_answer` | BRC-22 current framing, BRC-24 processing steps and BRC-87 names. Signed synthetic BEEF packages verify against an independently built chain. Fixtures cover V1 and Atomic frames, invalid names and bytes, forged spends, and missing transactions or outputs. | The host decodes HTTP headers and lookup JSON into typed inputs, executes topic and lookup policy, and supplies the chain view. The framing check returns candidate bytes. |
| `overlay_adverts`: `verify_discovery_advert` and manifest selection | BRC-88 token creation and validation, BRC-101 URL rules and BRC-180 manifest selection. Signed SHIP/SLAP vectors exercise owner-self and explicitly selected SDK-anyone profiles, with independent field, script and key mutations. | The host selects the profile, endpoint trust, DNS/HTTPS and current output status. Strict public self linkage is unsupported under the pinned rule. Historical CHIP/CLAP execution stays outside scope. |
| `overlay_sync`: `admit_discovery_output`, `decode_tba`, `decode_tba_json`, `verify_tba`, `advance_tac`, `reconcile_tba` | BRC-88 discovery and BRC-136 wire, construction and reconciliation. Independent Node SHA-256 and synthetic headers check BASM count/root, exact BUMP offsets, JSON byte order, invalid anchors, TAC continuity and both directions of the difference. | The host selects the chain and topic predicate and drives the six-message exchange, limits, transaction fetch and reorg invalidation. |
| `graph_sync`: `inv_ok`, `gasp_decide`, `scan_inv` | BRC-76 steps 3–6. The Bitcoin genesis transaction and a constructed BUMP cover mined inclusion. The independent Python SPV fixture's signed two-hop chain covers unmined ancestry, parent order, spends and tampering. Inventory shape rejects nonoctet attachments. | The host supplies local item knowledge and drives peer exchange with a chain view. BRC-76 leaves the filter format and metadata preimage encoding unspecified. BRC-83 role records describe adapter contexts without certifying aggregation. |

The compiled evidence runs in `conformance/check_receipts_and_positions.mjs`
through four module suites. The additions are six submission/name cases,
four inventory attachment cases and twelve JSON anchor cases. The existing
signed adverts, lookup, mined/unmined GASP, BASM/TAC and transition cases run
in the same suites. The module ledgers describe the fixture oracles. All
keys and headers are synthetic or published test inputs.

| Targeted check | Outcome and cost |
|---|---|
| `conformance.py --prepare-artifact` and `node conformance/check_receipts_and_positions.mjs` for `overlay_core`, `graph_sync`, `overlay_sync` and `overlay_validate` | 164 cases exited 0. Compile times were 14.0, 8.6, 28.9 and 33.1 seconds on Bend 2.0.40. Each of 12 changed expectations exited 1 at the selected case. |
| `conformance.py` retained contract runners | Graph sync 21 native cases (20.8 s compile, 0.33 s run), overlay core 25 interpreter cases (11.4 s), overlay sync 28 native cases (39.2 s compile, 0.49 s run) and overlay adverts 51 interpreter cases (10.8 s), all exit 0. The selected altered expectation for each suite exited 1 only on that case. |
| `conformance/fixtures/overlay-transitions/check.py` | Five retained transition fixtures exited 0 (22.4 s). The altered transition law exited 1 (11.6 s). |
| `proof_groups.py --check-prefix` for the five module namespaces | Groups 40, 41, 61, 62, 105 and 106 passed (exit 0, 228.6 s end to end). This is Bend checker evidence. |
