# Action labels, timestamp filters and output identity tags — requirements ledger

Bead: `bsv-plan-cat-labels` (Batch VII, main lane). Contract module:
`pkgs/protocols/labels.bend`. Fixture suite:
`conformance/fixtures/labels/contract_fixtures.jsonl` (27 lanes). The
`bsv-kernel-representation` change passed all 27 in the native runner, with
an altered expected result rejected. [Verification record](../KERNEL-RESULTS.md#first-repairs-at-unchanged-fuel)

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-65 (Transaction Labels and List Actions), BRC-114 (Time Labels:
Backwards-Compatible Action Timestamp Filters for List Actions), BRC-153
(Action Reference Labels for BRC-100 Wallets) and BRC-164 (Output Identity
Tags). **Contract coverage is not whole-BRC conformance.** Every normative
statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/labels.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (storage, network,
  UI, clock). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-65 — Transaction Labels and List Actions (labels list contract)

| Clause | Assignment | Notes |
|---|---|---|
| Labels are application-defined strings attached at transaction creation time | IMPLEMENTED (shape only) | Labels are modeled as `+List<U32>` byte payloads; the module groups them into typed records; no persistence is implemented. |
| `listActions` with `labels`, `labelQueryMode`, `limit`, `offset`, including `$all` and `and`/`or` semantics | ADAPTER | Storage reads are host duty; port `list_actions_availability()` = `LabelUnavailable{}`; same for `tag_query_availability()`. |
| Pagination `limit` (default 10 in the reference implementation) and `offset` | IMPLEMENTED (data only) | `compute_limit(Some/None)` yields the explicit/default limit (`10n`) ; `offset` is caller data; no list slice is performed. |
| `isRunning`/`status` filtering on action records | ADAPTER | Belongs to the BRC-100 action boundary; recorded. |
| Incorrect label match behaviour (exact match only) | IMPLEMENTED (boundary) | The classifier distinguishes reserved control labels from ordinary labels; ordinary labels match as exact byte strings. |
| BRC-100 300-byte label length bound | GAP | No BRC-65 clause mandates the 300-byte bound; it is a BRC-100 implementation convention. `ordinary_label_ok` provides a typed predicate for callers (binds 1..300 bytes) but is deliberately NOT enforced inside `build_filter` (rejecting ordinary labels would break BRC-114's "other labels remain ordinary" rule); recorded. |

## BRC-114 — Time Labels (action time from/to)

| Clause | Assignment | Notes |
|---|---|---|
| Reserved control labels are exactly `action time from <unixMillis>` and `action time to <unixMillis>` | IMPLEMENTED | `classify_label` dispatch on the exact byte prefixes; any other label is ordinary (including other `time `/`action time ` forms). |
| Reserved prefix matching is anchored (exact prefix `action time from ` with a single trailing space) | IMPLEMENTED | `bytes_starts_with` over the ASCII byte sequence of the prefix; fixtures `time-from-ok`, `time-bad-digit`. |
| Values must be valid unsigned base-10 integers representing Unix milliseconds | IMPLEMENTED | `parse_millis`: 1..20 decimal digits, stored as normalized decimal bytes with leading zeros removed. |
| Only one `action time from` and one `action time to` per request | IMPLEMENTED | Duplicate control labels are errors (`DuplicateTimeFrom`/`DuplicateTimeTo`); fixtures `time-dup-from`, `time-dup-to`. |
| `from` MUST be strictly before `to` (both bounds present and from >= to -> error) | IMPLEMENTED | `build_filter` → `finish_filter`; comparison by significant digit count, then digit order. Fixtures cover crossing a digit boundary in both directions, equal bounds, and leading zeros. |
| Timestamps filtered first (privacy), then label matching, then paginate | ADAPTER | Ordering is a host implementation contract; this boundary computes the decision inputs only; port `list_actions_availability()` models the host side. |
| Minimum present | IMPLEMENTED | Both bounds optional individually; absence of both is `ok` with empty part. |
| Other `action time ...` labels (e.g. the response echo form `action time <unixMillis>`) remain valid ordinary labels | IMPLEMENTED | `response-label-ordinary` lane; response form classifies as `ResponseTime` and does NOT act as a control label. |
| Extremely large timestamp values | AMBIGUITY | The BRC does not fix a width; the boundary caps the parse at 20 decimal digits (`TimestampTooLarge`) as local policy. The upper endpoint of the accepted width can exceed U64 maximum. |

## BRC-153 — Action Reference Labels (reference <hex>)

| Clause | Assignment | Notes |
|---|---|---|
| Reserved control label is exactly `reference <hex>`; prefix is lowercase ASCII, single trailing space | IMPLEMENTED | `classify_label`; fixtures `ref-bad-prefix` (payload `0x…` rejected). |
| Hex alphabet `0-9a-f`, lowercase only | IMPLEMENTED | `all_hex` over the payload; `ref-bad-uppercase` rejected. |
| Payload must be non-empty | IMPLEMENTED | `classify_reference.nonempty`; `ref-empty-value` rejected. |
| Payload length must be even | IMPLEMENTED | `even_length` parity fold; `ref-bad-odd-length` rejected. |
| At most one `reference <hex>` per request (duplicate is an error) | IMPLEMENTED | `fold_label.dispatch_ref` emits `InvalidReference` on a second reference label. |
| Reference value consumers (subsequent `signAction`/`abortAction`) | ADAPTER | `reference_decode_availability()` = `LabelUnavailable{}`; Base64→outpoint decode is a host duty. |
| The reference label is not persisted as ordinary metadata | AMBIGUITY | Storage representation is host duty; recorded. |

## BRC-164 — Output Identity Tags (id:<key>)

| Clause | Assignment | Notes |
|---|---|---|
| Reserved tag form is exactly `id:<key>` with prefix lowercase ASCII `id:` | IMPLEMENTED | `classify_label.pick5` byte prefix dispatch; ordinary strings with another prefix are ordinary labels (`uid-prefix-ordinary`). |
| `<key>` must be non-empty | IMPLEMENTED | `classify_after_blank_id`; `id-tag-empty-key` rejected. |
| Readers MUST treat tag equality as case-insensitive; writers SHOULD use a case-insensitive alphabet | AMBIGUITY | This boundary performs no key-case policy (keys are caller vocabulary); `id-tag-mixed-case-key` passes. |
| Writers MUST NOT create `id:` tags with an empty key | IMPLEMENTED | Same check as above. |
| `listActions` `tags` filter semantics (OR of `id:<key>` values) | ADAPTER | Tag query execution is a host duty; port `tag_query_availability()` = `LabelUnavailable{}`. |
| Presence of a tag on a transaction output MUST NOT imply permission or spend authority | IMPLEMENTED (documented) | Tags are identity markers only; not interpreted. |

## Ports (host-executed operations; typed Unavailable, never booleans)

- `list_actions_availability()` — `LabelUnavailable{}`
- `tag_query_availability()` — `LabelUnavailable{}`
- `action_store_availability()` — `LabelUnavailable{}`
- `reference_decode_availability()` — `LabelUnavailable{}`

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_labels_filter_from_ok`,
`bsv_plan_cat_labels_filter_ge_reject`,
`bsv_plan_cat_labels_filter_eq_reject`,
`bsv_plan_cat_labels_filter_duplicate_from`,
`bsv_plan_cat_labels_filter_duplicate_to`,
`bsv_plan_cat_labels_filter_bad_millis`,
`bsv_plan_cat_labels_filter_reference_odd`,
`bsv_plan_cat_labels_reference_ok`,
`bsv_plan_cat_labels_id_tag_ok`,
`bsv_plan_cat_labels_id_tag_invalid`,
`bsv_plan_cat_labels_port_list_actions` (`{==}` reflexivity proofs in PROOF.bend; the appended proofs were group-emitted audited by `proof_groups.py --emit-only` and the labels-bearing group passed `bend <group_proof> --check-only` with ALL PROOFS CHECK).

## Remaining assumptions (explicit)

1. Amounts carried over the wire for this boundary are byte strings; `TimeFilter` values are in milliseconds.
2. Timestamp comparison orders unsigned values numerically. A value of zero is stored as one ASCII zero. All other values carry only their significant digits.
3. The reference-hex and tag-key comparison happen on bytes; normalization/folding is the caller's policy and is out of this boundary.
4. No persistence, caching, or network fetching is implemented or implied; all host effects are typed ports that report `LabelUnavailable{}`.
5. Pagination (`limit`/`offset`) is caller-supplied data; the default limit of `10n` is exposed as `default_limit()`/`compute_limit(None{})`;
   negative offsets are out of scope (modeled as a caller-tagged input at the consumer boundary, decided in the consumer — BRC-65's "count back from the end" is deliberately not computed here).
6. `ordinary_label_ok` (1..300 bytes) is exported for callers that want to enforce the BRC-100 convention; it is not applied inside `build_filter`.
7. The classifier maps malformed control-label payloads to dedicated typed errors: `InvalidTimestamp` (bad digits/empty/non-positive-length payload), `TimestampTooLarge` (>20 digits), `InvalidReference` (malformed reference label), `InvalidIdTag` (empty `id:` key); the BRC-114 from/to/reference rules and the BRC-164 prefix rules are all enforced.

## Wallet input evidence

BRC-65, BRC-114, BRC-153 and BRC-164 classification checks that labels consist of octets before examining reserved prefixes. The BRC-114 fixture uses the exact published endpoints `1738368000000` and `1740787200000`, plus synthetic cross-width, leading-zero, and 20/21-digit cases. The width cap is local policy. The host applies the prepared inclusive lower and exclusive upper bounds to action records, checks permissions, matches ordinary labels and paginates. `LabelPortAvailability` records the storage and decoding duties.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.
