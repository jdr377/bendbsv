# BRC-155 runtime mapping review (Sweep 11, worker C)

Read-only review of the wallet snapshot at
`E:\bendbsv\.scratch\wallet11\sibling` (wallet `0c2ba70` + fixture patch +
uncommitted Sweep 11 integration edits) against the pinned BRC-155 text and
the pure Bend boundary in the core repository.

Methods: source inspection only. No build, no test suite, no edit to the
sibling. Line numbers are from the reviewed snapshot.

Evidence tiers used below (AGENTS.md §4): **Contract** = BRC clause
translated into a rule; **Vectors** = byte-level codec fixtures; **General
proof** = quantified law; **Kernel** = `--verdict` evidence. There is no
general proof or kernel evidence for the transitions this review maps.

Files read:

- `ReferenceRepos/BRCs/wallet/0155.md`
- `pkgs/protocols/receive_discovery.bend`
- `adapters/consumer/wallet.mjs`, `adapters/consumer/wallet_bridge.bend`
- sibling `src/runtime/wallet_reconciler.mjs`, `src/runtime/wallet_runtime.mjs`,
  `src/runtime/derivation_registry.mjs`
- sibling tests `test/test_receive_bridge.mjs`, `test/test_receive_projection.mjs`,
  `test/test_recoverable_flow.mjs` (read, not executed)
- `planning/brc-formalization/REQUIREMENTS.jsonl` rows for `"brc": 155`

## 1. Requirement → runtime → Bend mapping

Paths below are relative to the sibling unless prefixed with `core:`.
Bend references are `pkgs/protocols/receive_discovery.bend` (abbreviated
`RD`), `adapters/consumer/wallet_bridge.bend` (`WB`) and
`adapters/consumer/wallet.mjs` (`WM`).

| Req | Sibling implementation (symbol, lines) | Bend transition reached | Bridge / consumer op |
|---|---|---|---|
| **R009** prune: fresh scan, absorb funded, retire only empty stale, status flip only | `WalletReconciler.prune` `wallet_reconciler.mjs:711-716`; `_walkReceiveAddresses` `:770-784` (stale predicate `:778-782`, dispatch `:783`); `_pruneReceipts` `:839-902` (targets `:840-844`, fresh scan `:846-858`, absorb `:860-882`, flags `:884-894`, decision `:895-898`); `applyReceiveReceiptState` `:122-148`; absorb commit `WalletRuntime.internalizeDeposit` `wallet_runtime.mjs:1672-1776` (seen/everFunded `:1746-1756`, CAS `:1763-1765`) | `RD.prune_state` `:547-550` → `prune_entries.go` `:518-535` → `prune_funded_ok` `:495-502` → `prune_entry` `:488-493` | `WB.op_receive_prune` `:3957-3969`, dispatch `:4047`; `WM.receivePrune` `:907-913` |
| **R010** deepScan: explicit, warned, rate-limited; funded pruned address internalized and resurrected; `onProgress` before each address | `deepScan` `wallet_reconciler.mjs:722-727`; `deepScanRange` `:718-720`; `_deepScanReceipts` `:907-968` (targets `:908-912`, progress + throttle `:914-920`, scan `:925-927`, internalize `:928-941`, decision `:949-959`); `applyReceiveReceiptState` `:122-148` | `RD.deep_resurrect` `:566-569` → `deep_entries` `:559-564` → `deep_entry` `:552-557`; `RD.deep_scan_range` `:585-595` is **not** called | `WB.op_receive_deep` `:3984-3996`, dispatch `:4048`; `WM.receiveDeepResurrect` `:915-921` |
| **R015** callbacks: defensive, may await, no re-entrant mutation | `onProgress`/`onError` calls: `_walkReceiveAddresses` `:792`, `:796`; `_pruneReceipts` `:847`, `:856`, `:879`; `_deepScanReceipts` `:915`, `:939`, `:945`, `:964`; `notifyDiscovery` `derivation_registry.mjs:276-282` (awaits, swallows throws); throttle wait `:916-919` | none — callbacks never cross the Bend boundary | n/a |
| **R016** serialized mutating ops; long scans hold the queue | `_withLock` `wallet_reconciler.mjs:440-444`; used by discover `:708`, prune `:715`, deepScan `:726`, unsee `:736`; allocation is separate CAS `wallet_runtime.mjs:532-582` | none — pure transitions are serialized by the host | n/a |
| **R017** private copy, persist, adopt only after save; retry credits once | `_commitReceiveReceipts` `wallet_reconciler.mjs:975-989`; `applyReceiveReceiptState` `:122-148`; `internalizeDeposit` CAS `wallet_runtime.mjs:1763-1765`; `_updateWalletChainState` `:622-635` | `RD.adopt_receipt` `:639-644` exists (op 58, `WB:3678-3706`) but this path adopts inline at `wallet_reconciler.mjs:984` | `WM.receiveAdopt` `:826-831` unused here |
| **R019** multi-writer: single writer, device ranges, or CAS/lease | `_commitReceiveReceipts` CAS retry `wallet_reconciler.mjs:976-987`; `createReceiveAddress` CAS `wallet_runtime.mjs:532-582`; `_updateWalletChainState` `:622-635` | no multi-writer transition; `RD.recover_full` `:607-637` models one synced counter; `RD.allocate_next` `:472-482` is not wired | `WM.receiveRecover` `:923-938` unused |
| **R020** scan is an untrusted hint; credit only through BEEF+SPV internalize | `_scanReceiveAddress` `wallet_reconciler.mjs:752-768`; `_internalizeReceiveHint` `:991-1024` (hash check `:1000-1003`, BUMP height `:1004-1005`, Atomic BEEF `:1007`, own-header anchor `:1008-1011`, funding branch `:1012-1018`, internalize `:1020-1022`); `internalizeDeposit` `wallet_runtime.mjs:1672-1776` (`_callInternalize` `:1713-1726`) | `RD.receipt_eligible` `:373-377`, `can_discover` `:379-382` encode active+unseen eligibility (op 57 unused by this runtime); `RD.prune_entry` consumes `funded` only as an untrusted `Bool`; real SPV lives in the core wallet `Actions` behind the host port | `WM.receiveDiscover` `:818-824` unused |

Requirement text was extracted from `REQUIREMENTS.jsonl` lines 2531-2553
(rows `BRC-0155-R009`, `-R010`, `-R015`, `-R016`, `-R017`, `-R019`, `-R020`).

## 2. Host decisions that remain

| Decision | Where | Why it is a legitimate host input | Residual boundary issue |
|---|---|---|---|
| **Staleness clock** | `wallet_reconciler.mjs:778-782` (`now = Date.now()`, strict `>`); flags `:891-893` | BRC-155 injects `now()` and `pruneAgeMs` as capabilities/tuning (0155.md:61). Bend has no clock. | The *rule*, not just the clock, is host-side. `RD.is_stale` (`:653-663`) exists but no bridge op exposes it (`WB:4043-4067` has no `is_stale` case), so the host decides stale and Bend only consumes the flag. The two implementations can diverge: JS number addition vs saturating U64, and a non-numeric `createdAt` yields `NaN` and silently disables pruning. This is the one item in this list where the boundary is drawn too far host-side. |
| **Funded hint** | scan `:846-858`; `fundedFlags` `:884-894` | `scan` is explicitly an untrusted address-index hint; it never credits (0155.md:57, 83; R020). | None for safety. A lying-empty hint can cause a prune (spec-acknowledged downgrade, recoverable by deepScan); a lying-funded hint can only keep/resurrect watching, never credit. |
| **Ingestion verdict** | `:860` (init 2), `:876` (last error wins), `:896`; deep `:922-923`, `:936`, `:954-957` | Whether SPV verification and the durable commit succeeded is only knowable by the engine (0155.md:58, 93). Bend must not recompute it. | Compressed to a single token for all entries, and `_internalizeReceiveHint` returning `null` (skipped hint: `:999`, `:1010`, `:1013`, `:1015`, `:1017`) leaves the token at `InternalizedDurably`. See F2. |
| **Wallet-state internalize commit** | `wallet_runtime.mjs:1672-1776`, commit `:1763-1765` | SPV/BEEF verification and durable wallet state are host ports; `RD.scan/internalize/persistence/clock_availability` are typed `Unavailable` (`:696-710`). | The diff correctly removes the host status flip from internalize (`wallet_runtime.mjs:1750-1756`). `unsee` (`wallet_reconciler.mjs:741`) and `_resetDetachedReceiveMarks` (`:685`) still flip status host-side. See F5. |
| **CAS retry** | `wallet_reconciler.mjs:975-989`; allocation `wallet_runtime.mjs:532-582` | Store atomicity/versioning is an injected capability (0155.md:59, 93; R019 is HOST_CONTRACT). | Retry re-runs the decision with stale scan evidence. If a competing writer already pruned an entry, the retry sees `status !== 'active'` and drops the loser's funded observation; funds were internalized, but the address stays pruned. See F4/unproven. |

Additional host-owned decisions observed (not in the requested list):

- `unsee` status flip `wallet_reconciler.mjs:736-744` and
  `_resetDetachedReceiveMarks` `:670-689` duplicate `RD.unsee_entry`
  (`:384-389`, op 60 at `WB:3729-3741`).
- `deepScanRange` `:718-720` and the counter read implement what
  `RD.deep_scan_range` (`:592-595`) and `RD.counter` (`:460-463`) model.
- The discover lane's seen write happens in `internalizeDeposit`
  (`wallet_runtime.mjs:1746-1756`) rather than through `RD.discover`
  (`:415-420`, op 57).
- Allocation is the host CAS loop (`wallet_runtime.mjs:532-582`) rather than
  `RD.allocate_next` (`:472-482`, op 59).

## 3. Projection-loss findings, ranked

### F1 (highest severity, latent): flag lists are positional over registry order while the RCV1 entries are sorted

- `receiveReceiptState` sorts a copy by index before encoding
  (`wallet_reconciler.mjs:90-92`).
- `staleFlags`/`fundedFlags` are built over `current.receiveEntries` in
  **registry order** (`:884-894`).
- `prune_state` pairs flags positionally with the entries it receives
  (`RD:518-535`), and the entries it receives are the sorted RCV1 ones.

Smallest counterexample (two entries, reversed order):

```
registry.receiveEntries = [
  { index: 1, status: 'active', createdAt: old, seen: [] },   // fresh scan: 1 live UTXO
  { index: 0, status: 'active', createdAt: old, seen: [] },   // fresh scan: empty
]
nextReceiveIndex = 2
flags sent (registry order): stale = [1,1], funded = [1,0]
entries seen by Bend (sorted): [0, 1]
Bend applies: entry 0 stale=1 funded=1 -> kept active
              entry 1 stale=1 funded=0 -> PRUNED (it holds the live UTXO)
```

Impact: a funded address can be pruned while an empty one is kept, which
violates R009's MUST that pruning never strands a late deposit it just
observed (0155.md:67). Reachability: no in-repo writer currently produces an
unsorted `receiveEntries` (all append increasing indices), but
`readRegistryFromMetadata` accepts any order and the projection deliberately
sorts instead of rejecting, so imported/external metadata or a future writer
hits it. Smallest fix direction: reject unsorted entries in
`receiveReceiptState` (consistent with its duplicate/counter checks) or build
the flags in the same sorted order.

### F2 (medium, reachable): one `ingestion` token for N entries, and skipped hints count as durable

- Single token: `wallet_reconciler.mjs:860`, `:876`, `:896`; deep `:922-923`,
  `:954-957`; the Bend model takes one `result: Ingestion` for the whole
  list (`RD:495-502`, `:518-535`, `:547-550`).
- Counterexample A (prune liveness): stale funded entry A whose UTXO
  internalization throws, stale empty entry B. `ingestion` becomes 0, so
  `prune_funded_ok` is false for A, `prune_entries.go` returns `None`, and
  `prune_state` returns the original state. B is never retired on any pass
  while A keeps failing, although R009 requires drained/never-funded stale
  entries to retire.
- Counterexample B (deep semantics): pruned entry with a UTXO,
  `proofSource.getMerklePath` missing and `chain.requiresFundingEvidence`
  false. `_internalizeReceiveHint` returns `null` at `:1013`; `funded` is
  true and `ingestion` stays 2, so `deep_entry` resurrects the entry with no
  internalization. The BRC outcome is arguably right, but the Bend
  precondition `InternalizedDurably` was asserted falsely.
- Impact: no fund loss; prune can be blocked indefinitely, and the pure
  decision's input is not the truth. Fix direction: per-entry ingestion, or
  one Bend decision per entry, with "skipped" mapped to a non-durable value.

### F3 (medium): the staleness rule is duplicated instead of routed through `is_stale`

- Host `stale` `wallet_reconciler.mjs:778-782` vs `RD.is_stale` `:653-663`;
  no bridge op exposes it (`WB:4043-4067`).
- Counterexample: `createdAt` missing or non-numeric in a legacy/corrupt
  store → `createdAt + pruneAgeMs` is `NaN` → `now > NaN` is false → the entry
  is never stale and never pruned, silently. `is_stale` over `U64` is total and
  would have to be given an explicit invalid-input policy.
- Impact: silent divergence; the pure rule is dead code from the runtime's
  point of view. Fix direction: expose `is_stale` through the bridge, or
  remove it from the module so there is one source of truth.

### F4 (low-medium): deep scan re-internalizes seen outpoints and a partial failure blocks resurrection

- `_deepScanReceipts` `wallet_reconciler.mjs:928-941` has no
  tracked+seen skip (contrast discover `:804`), and one thrown internalize sets
  `ingestion` 0/1 for the whole address.
- Counterexample: pruned entry whose only UTXO is already credited and seen;
  the engine rejects the replay (deterministically); `ingestion` 0 →
  `deep_entry` leaves it pruned even though it is funded and already
  credited. BRC-155 requires internalize to be idempotent, so this depends on
  the engine honoring that; the code neither skips nor enforces it.
- Impact: retry may loop forever on a deterministic rejection.

### F5 (low): status flips outside the Bend unsee transition

- `unsee` sets `entry.status = 'active'` at `wallet_reconciler.mjs:741`;
  `_resetDetachedReceiveMarks` does a bulk equivalent at `:685`.
- Pure counterpart: `RD.unsee_entry` `:384-389`, op 60 `WB:3729-3741`, law
  `bsv_av1e_brc155_unsee_resurrects_pruned` (`LAWS.bend:16521-16525`).
- Impact: two implementations of one rule; the bulk reset cannot be expressed
  as one per-outpoint Bend call.

### F6 (low today, medium if op 65 replaces host recovery): recover projection cannot represent the host counter domain

- `RD.recover_full.count_ok` (`:607-610`) requires the counter's high word to
  be zero and the structural count `n` to equal the counter; `recover_full`
  `:624-637`.
- Counterexample: `nextReceiveIndex = 2^32` (valid in the host's
  safe-integer domain) → `hi != 0` → `recovered: false` with no reason, even
  with `force`. A gapped registry (entries 0 and 2, next 3) has count 2 ≠ 3 and
  is also refused.
- Op 65 is exported (`WB:4011-4041`, `WM:923-938`) but unused by the sibling;
  the host `recoverFromChain` (`wallet_runtime.mjs:1914-2094`) supports the
  full range and gap scan.

### F7 (low): `nextReceiveIndex` is not validated before `BigInt`

- `wallet_reconciler.mjs:109` `BigInt(registry.nextReceiveIndex ?? 0)`.
- Counterexample: `nextReceiveIndex = 1.5` → `RangeError` escapes instead of
  the documented `WalletError('invalid-format')`; `-1` with entries produces a
  misleading "entries must be unique and below nextReceiveIndex" message.

### F8 (info): pure operations exported but unused by the runtime

`receiveDiscover` (57), `receiveAdopt` (58), `receiveAllocate` (59),
`receiveUnsee` (60), `receiveDecide` (61), `receiveFinish` (62) and
`receiveRecover` (65) are all exported by `WM` and have byte-level fixtures,
but the sibling runtime calls only `receivePrune` and
`receiveDeepResurrect` (`grep` over `*.mjs`). The trivial decisions they
encode are duplicated in JS. This is a boundary-usage observation, not a
defect.

### F9 (info): seen encoding

Host seen marks are `"txid.vout"` strings (canonical lowercase from
`outpointKey`, `derivation_registry.mjs:46-51`) UTF-8 encoded
(`wallet_reconciler.mjs:80-82`) and compared bytewise in Bend.
`applyReceiveReceiptState` compares the decoded bytes with the encoded
original (`:136-140`). Two distinct JS strings that share a UTF-8 encoding
(lone surrogates → U+FFFD) would not be distinguished, but the host keeps its
original string and Bend only does byte equality, so no state is lost.
`enc_blob` truncates lengths to u16 (`WB:66-67`); an over-long seen mark makes
the exact-end decoder fail closed (`WB:3584-3589`) rather than truncating
silently. Low.

Projection boundary note: address, keyID, `createdAt`, `expiresAt`, `amount`,
`label` and `everFunded` are deliberately not projected (0155.md data model;
`planning/requirements/receive-discovery.md:31`). `applyReceiveReceiptState`
preserves them because it mutates only `status`. A third status value is
rejected, not folded into active/pruned (`wallet_reconciler.mjs:97-99`),
which is fail-closed.

## 4. What remains unproven

1. **No general proof or fixture for the mapped transitions.**
   `LAWS.bend` has only discover/unsee/delivery laws for this module
   (`:16097-16120`, `:16521-16542`); nothing quantifies `prune_state`,
   `prune_funded_ok`, `deep_resurrect`, `is_stale`, `allocate_next`,
   `recover_full` or `gap_scan`. The contract fixture suite
   (`conformance/fixtures/receive-discovery/contract_fixtures.jsonl`) has no
   prune/deep/recover lanes.
2. **Funded-stale prune with a durable absorb** is covered only by the
   higher-level `test/test_recoverable_flow.mjs:2021-2029` (read, not run in
   this review). The dedicated projection test's funded case uses a skipped
   internalize (`test/test_receive_projection.mjs:273-294`), not a durable
   absorb.
3. **Deep-scan funded resurrection** is covered only by
   `test/test_recoverable_flow.mjs:2053-2067` (read, not run). The dedicated
   bridge test only asserts that unfunded entries stay pruned
   (`test/test_receive_bridge.mjs:145-151`).
4. **Multi-writer across instances.** `test/test_receive_bridge.mjs:186-212`
   injects one competing commit inside a single process; no test runs two
   runtimes/reconcilers over one store. Device-scoped ranges and leases are
   absent, so R019 remains a host contract with only the CAS option exercised.
5. **F1's unsorted-registry counterexample** is unexecuted.
6. **Callback re-entrancy** (R015's second MUST: a mutating call from a
   callback deadlocks) is caller discipline and untested.
7. **RCV1 edge encodings**: over-long/non-ASCII seen blobs and the u16 count
   boundary are untested; they fail closed by inspection, not by vector.
8. **The projection functions themselves** (`receiveReceiptState`,
   `applyReceiveReceiptState`) are JS-side and have no law; they are exercised
   only by the two sibling tests above.
9. **Host vs Bend staleness equivalence** is tested only at an ordinary
   boundary (`test/test_receive_projection.mjs:183-209`), not at U64 extremes
   or with malformed timestamps (F3).
