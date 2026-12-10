# BRC-40: User Wallet Data Synchronization — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/outpoints/0040.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `3ed038bad243ec2ed6870a357d72385a789e2430603f8e97444fcaaec1c2a22c`.
  Transport-agnostic chunked sync; encryption out of scope lines 39–41.)
- **Normative dependencies read:** BRC-38 record model (12 entity types +
  `user`), BRC-39 (encryption explicitly out of scope here).
- **Bend modules reviewed:** consumer-side cursor primitives in
  `pkgs/protocols/outpoint_metadata.bend` (same module as 36–39).
  `overlay_sync.bend` is overlay/graph sync — **not** BRC-40.
- **Review date / mode:** 2026-12-09; inspection only (advance entry
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**consumer cursor primitives
  only; producer protocol and most merge semantics absent**).

## 1. What the BRC requires

Incremental chunked resumable sync (lines 7–9): consumer requests
successive chunks with `since` watermark + per-entity offsets; producer
returns records in dependency order; consumer merges idempotently,
maintains remote→local ID mapping, advances until all 12 entity arrays
present-and-empty. Records (54–77): 12 types in fixed order
(`provenTx, outputBasket, outputTag, txLabel, transaction, output,
txLabelMap, outputTagMap, certificate, certificateField, commission,
provenTxReq`) + optional single `user`; each belongs to request
`identityKey`, carries `created_at`/`updated_at`, MUST NOT contain
`null`. Sync state (86–95): per (user, producer) durable
`storageIdentityKey`, `storageName`, `since`, per-entity `count`
offsets, `maxUpdated_at`, `idMap`; resume from stored state. Request
(101–136): offsets MUST be exact spec order (producer rejects
missing/dup/out-of-order); `maxItems`/`maxRoughSize` bound chunks.
Producer: `user` iff initial or newer; entities in order; `updated_at
>= since` (inclusive); skip offsets; stop at exhaustion/bounds
(incl. exceeding record); deterministic order (140–158). Completion iff
all 12 present+empty (193–195); inclusive `since` repeats records —
merge MUST be idempotent (197–203). Merge (207–221): convergent-equality
match → update-or-insert → `idMap` update → track `maxUpdated_at` →
`count += received`; conflicting remap MUST fail. Advance (225–237):
incomplete retain `since`+counts; complete `since :=` max observed,
counts reset 0. Auth: producer returns only authenticated user's data;
cross-user MUST reject (241–248). Errors preserve durable state (252–260).

## 2. Bend implementation map (`outpoint_metadata.bend`)

Module scope (`:47-69`): cursor/delta fields, offset-order rule, idMap
consistency, completion, advance — "No storage, no transport …
chunk production/consumption are ADAPTER duties."

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Entity order / offset-order rule | `sync_entity_names()` exact 12 (`:812-813`); `validate_offsets` positional name+length equality else `BadOffsetOrder` (`:824-843`) | Offset **values** unchecked |
| Cursor (partial) | `SyncCursor{since: Maybe, counts[12]}` (`:160-161`); exactly-12 gate, `since` form = exact `.sssZ` timestamp (`:317-335, 876-909`) | Missing: storage IDs/names, per-entity `maxUpdated_at`, `idMap` collection, durability (GAP G3). Form narrower than RFC3339 SHOULD, yet accepts Feb 31 |
| Completion | `sync_cycle_complete`: exactly 12 booleans folded AND (`:855-874`) | Presence decoding host-side |
| Inclusive `since` filtering | **Absent** — only watermark form checked; `updated_at >= since` over rows is adapter | |
| Merge 1–2 (convergent match; update-or-insert) | **`output` entity only:** `merge_output_delta` exact-outpoint match else `OutpointMismatch`, refreshes txid/satoshis preserving local identity (`:341-342, 947-957`) | No insert path (caller must find row); other 11 entities: nothing (GAP G2/G5); no timestamps in delta → unconditional remote refresh, no freshness arbitration |
| Merge 3 (`idMap`) | `id_map_advance` single-entry: None→record, same→ok, different→`IdMapConflict` (`:911-929`) | Existing entry's producer_id discarded — trusts caller to fetch right entry; relationship-entity omission unmodelled |
| Merge 4–5 (`maxUpdated_at`, `count +=`) | **Absent:** no field, no increment function (incomplete advance returns counts unchanged, `:995-998`) | Host duties |
| Advance state | `sync_cursor_advance` (`:1012-1015`, verified): incomplete retain; complete `since :=` caller cycle-max (form-validated) or retain, counts zeroed (`:978-1000`) | Pure transition implemented |
| Producer behavior, `SyncChunk`, sizing, ordering | **Absent:** no request/response/chunk types (grep-verified), no `maxItems`/`maxRoughSize`, no filtering/skipping/ordering | Adapter |
| Record rules / auth / errors | **Absent** beyond typed-record no-null-by-construction; no identity fields in sync types | Adapter |

## 3. Correctness argument

Implemented fragments are correct as pure transitions: offset-order
equality, exact-12 completion AND-fold, idMap single-entry consistency,
output-delta identity preservation, and the advance transition
(retain vs reset-with-validated-max). Composition into a sync *protocol*
— producer chunking, inclusive filtering, idempotent multi-entity merge
with insert/freshness, durable state — does not exist in Bend, so no
end-to-end correctness argument is available; the ledger's GAP list
(G2/G3/G5/G10) matches the code exactly.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `SyncCursor`/`SyncOffset`/`OutputDelta` (subset shapes) | No chunk/request/response types |
| Vectors | 19 retained lanes: cursor advance complete/no-max/incomplete/bad-max, offsets ok/reversed/missing, cursor ok/initial/bad-since/bad-counts, idmap conflict/repeat/new, cycle complete/incomplete/bad-length, merge-delta ok/mismatch (`contract_fixtures.jsonl:36-54`) | **No compiled BRC-40 lanes** (compiled suite registers only BRC-39/36 cases for this module); adapter grep: no sync surface |
| General proof | Closed laws: offsets ok/reversed, bad-since, idmap-conflict, merge-mismatch, cycle-complete, timestamp-ok, advance-with-max (`LAWS.bend:6770-6803`) | Single-input pins; no merge/advance theorem over records |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clauses `40/cl-40-sync` and `40/cl-40-merge` are
`delivered-bounded` with assumptions naming exactly the host halves
(caller supplies cycle-max + persists cursor; wallet maps IDs, handles
persistence/atomic merge). Clause texts are deliberately narrower than
the BRC — accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Merge completeness (principal gap):** convergent/update-or-insert
   for `output` update-branch only; 11 entities unmodelled; no insert,
   no freshness (delta has no timestamp), no dependency handling.
2. **Sync state incomplete:** storage identities, per-entity
   `maxUpdated_at`, `idMap` collection, durability/resume absent;
   `count += received` has no function.
3. **Producer/chunk protocol absent:** no types, sizing, inclusive
   filtering, offset skipping, deterministic ordering, or
   present-vs-omitted encoding beyond host booleans.
4. **Auth/transport absent:** no identity fields, no cross-user reject,
   no framing; network port `Unavailable{}` (`:965-966`).
5. **Timestamp strictness mismatch:** exact `.sssZ` required (rejects
   valid RFC3339 offsets/no-millis) yet Feb 31 accepted.
6. IdMap single-entry helper trusts caller-fetched entry (§2).

## 6. Verdict

**Delivered-bounded (consumer-side cursor primitives only);
whole-protocol not implemented.** Offset-order/timestamp/advance rules
and the output-delta identity boundary are implemented and pinned by
closed laws + 19 contract lanes, with assumptions exactly naming the
missing host half. Against 0040.md as a sync protocol, most normative
surface is absent: no producer, chunk types/sizing, multi-entity merge,
insert/freshness, complete durable state, authentication, or transport.
Any unqualified "BRC-40 sync implemented" claim would overstate by an
order of magnitude — the ledger itself says so.

## 7. Suggested follow-ups (separate tasks, not done here)

- If wallet sync is ever required, the producer + chunk codec + full
  merge (12 entities, insert/freshness/idMap collections) is a new
  adapter-scoped build; this module's cursor primitives are its consumer-side seed.
- Add `maxUpdated_at` tracking + `count += received` to the cursor helpers.
