# N21–N23 findings (worker-d, bead bsv-av1e.35)

Repository `E:\bendbsv` (WSL `/mnt/e/bendbsv`), inspected at HEAD
`e962528c89d47d4d27360e8e96849e9221919b78`. The register baseline is
`313a37e`; this worker ran no Bend, no proofs, no fixtures and no builds, so
nothing below claims a current-revision execution result. Historical executed
evidence is cited by file and row only.

Pins verified this session (read-only, `Get-FileHash -Algorithm SHA256`):

| BRC | Path | Actual SHA-256 | `planning/brc-coverage.json` |
|---|---|---|---|
| 29 | `ReferenceRepos/BRCs/payments/0029.md` | `8339e10622f1529d9215e6af85dcd2babd29784f4fcdfc46578c8fc3fa17cf6b` | `:344` same → **match** |
| 155 | `ReferenceRepos/BRCs/wallet/0155.md` | `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc` | `:1818` same → **match** |

BRC-42 (`ReferenceRepos/BRCs/key-derivation/0042.md`) is used only for the
derivation math; it is not the N21 requirement source.

---

## N21 — BRC-29 arbitrary UTF-8 through interface100 and the receiving derivation path

### Requirement and pin

BRC-29 `payments/0029.md`:

- `:34-45` the invoice number is `2-3241645161d8-<derivationPrefix> <derivationSuffix>`
  (security level 2, magic `3241645161d8`, one separating space).
- `:49-54` the payment tuple `[2, "3241645161d8"]` and key ID
  `<derivationPrefix> <derivationSuffix>` **MUST remain unchanged**.
- `:64-74` sender derives the recipient public key with BRC-42 using that tuple,
  key ID and the recipient identity key as counterparty, then builds P2PKH.
- `:119-121` the output index must identify the intended output; the
  derivation strings are **the strings used in the key ID, not instructions to
  decode or re-encode them**. Exact text MUST be preserved during remittance
  even when generation used base64 random data.
- `:145-147` the recipient checks the output script's public-key hash is
  properly derived from sender identity, recipient identity, prefix and suffix.
- `:32` BRC-197 fixed tuple (`brc197` / `authority` / `anyone`) is a narrow
  exception; a receiver must not silently treat BRC-197 outputs as ordinary
  private payment outputs.
- `:56-59` `anyone` counterparty remains valid (compressed private-key-1 public
  key, not the literal string); fixed prefixes alone are not grounds for rejection.

BRC-100 `wallet/0100.md:296` types `Base64String` as "standard base64 encoded
format" and `:882-903` types `derivationPrefix`/`derivationSuffix` as
`Base64String`. BRC-29 `:121` is the more specific text for these two fields;
the code follows BRC-29 and records the tension (`interface100.bend:2510-2518`).

### Current code path

| Stage | Location |
|---|---|
| Schema/validation of remittance | `pkgs/wallet/interface100.bend:2510-2536` (`derivation_text_parts_ok`, `wallet_payment_ok`, `wallet_payment_valid`), called from `:2554-2579` |
| Engine mapping to action spec | `pkgs/wallet/interface100.bend:4134-4149` (`map_internalize_one`: prefix/suffix passed as `String`, sender hex-decoded) |
| Engine dispatch | `pkgs/wallet/interface100.bss100.bend`… (`interface100.bend:4431-4443` `exec_internalize_action`, `:5058-5059` dispatch) |
| Receiving derivation | `pkgs/wallet/actions100.bend:1105-1109` (`brc29_check_output`: `String.append(prefix, String.append(" ", suffix))` → `Brc43.make_key_id`), `:1092-1103` (`brc29_derive_for_self` → `derive_public_key_with_target(..., for_self=True)`), `:1084-1090` (derived P2PKH vs actual script) |
| Key ID / invoice bytes | `pkgs/crypto/brc43_contract.bend:302-303` (`make_key_id` = UTF-8 encode code points), `:345-353` (`invoice43_bytes` = `<level>-<protocol>-<keyID>`), `:569-574` (for-self private derivation) |
| UTF-8 roundtrip | `pkgs/protocols/common.bend:218-252` (`utf8_decode`), `:320-347` (`utf8_encode`) |
| C/JS internalize spec field order | `adapters/consumer/wallet.mjs:519-537` (`encodeInternalizeSpecs`: `u16 count`, then `u32 outputIndex`, `u8 tag`, prefix blob, suffix blob, sender blob); `adapters/consumer/wallet_bridge.bend:1656-1819` (`read_int_specs` `:1670-1771`, `parse_int_specs` `:1773-1788`, `op_internalize` `:1790-1819`); C callers hand-encode (Wave-6 `conformance/core-wave-6/G/consumer.c:55-73`) |
| Positive acceptance evidence | `conformance/fixtures/interface100/fixtures.jsonl:147` `engine-internalize-brc29-atomic-ok` (literal base64-looking prefix/suffix); Wave-6 G `G01.jsonl:1-8,13-14`, `G02.jsonl:1-8`, `G06 consumer.mjs:31-33`, `G/consumer.c:123-135` (raw UTF-8 prefix `w6-g-réçu-☃`), `G/consumer_vectors.json:2-14` (executed child keys and locks) |

### Verdict

**Core path ALREADY_VERIFIED at the byte level; N21 as scoped PARTIAL.**
The derivation text is carried as code points and re-encoded as UTF-8 exactly
once; it is never base64-decoded. Existing executed vectors already cover
non-base64 text, base64-looking literals, unpadded/mid-padding text, spaces,
CJK, non-BMP, NFC/NFD distinction, tab, 800-byte boundary and wrong
sender/recipient. The new independent oracle (below) reproduces the published
BRC-42 vectors and the executed G06 child keys/locks from first principles.

What is still missing:

1. The N21 interface fixture rows prepared here are **unexecuted** (no Bend
   runs by this worker). The current-revision rerun is the coordinator's job.
2. There is no C helper for the internalize spec payload; every C caller
   hand-encodes the field order. JS has one (`wallet.mjs:519-537`).
3. The BRC-197 fixed-tuple distinction (`0029.md:32`) is not representable:
   `internalizeAction` checks only the derived script, so a BRC-197 payout is
   accepted as an ordinary private payment. No activation-covenant verifier
   exists in this library.

### Distinguishing cases

Prepared and independently derived in `brc29_utf8_vectors.json` (15 rows):

| ID | Prefix / suffix | Distinguishes |
|---|---|---|
| `n21-g06-unicode-suffix0/1` | `w6-g-réçu-☃` / `out-0`,`out-1` | executed G06 values reproduced by an independent oracle; same prefix, distinct suffix → distinct key |
| `n21-b64-looking-literal` vs `n21-b64-decoded-different-key` | `dGVzdA==`/`QQ==` vs `test`/`A` | a decoder would accept both; exact-text derivation gives different child keys |
| `n21-nfc` vs `n21-nfd` | `café-one` vs `cafe\u0301-one` | no normalization anywhere; distinct bytes → distinct key |
| `n21-cjk`, `n21-astral`, `n21-tab` | multi-byte / non-BMP / TAB | code-point handling is exact and non-ASCII is not rejected |
| `n21-space-split-collision-1/2` | `a b`/`c` vs `a`/`b c` | key ID `a b c` collides: the prefix/suffix split is not injective (spec property, not a defect) |
| `n21-boundary-800` / `-801` | 700 `p` + 99/100 `s` | interface boundary accept/reject at exactly 800 UTF-8 bytes |
| `n21-empty-prefix` | `` / `out-0` | interface rejects (ERR_INVALID_ARGS) |

Interface validation rows: `n21_interface100_fixtures.jsonl` (15 rows,
generated from the tracked valid row, expected `ok`/`fail:Invalid`).

### Exact proposed change

1. Land the prepared fixture rows in the tracked interface100 fixture set and
   rerun `interface100_driver.mjs` at the current revision (coordinator).
2. Document the C spec layout at the `bendbsv_wallet_internalize_action`
   declaration in `adapters/consumer/bendbsv.h` (no ABI change):

```c
/* internalize spec payload (one field of bendbsv_wallet_internalize_action):
   u16le count, then per output:
     u32le outputIndex | u8 tag (0 wallet-payment, 1 basket-insertion)
     wallet-payment:   u16le prefixLen, prefix UTF-8 | u16le suffixLen, suffix UTF-8
                       | u16le senderLen (33), sender SEC compressed
     basket-insertion: u16le basketLen, basket | u8 0|1 [u16le ciLen, ci]
                       | u16le nTags, per tag u16le len, tag
   The prefix/suffix are the exact UTF-8 text used in the BRC-29 key ID
   "<prefix> <suffix>"; never base64-decode them (BRC-29:121). The JS
   reference encoder is adapters/consumer/wallet.mjs encodeInternalizeSpecs. */
```
3. No change to `wallet_payment_ok`: it is the correct BRC-29 boundary.
4. BRC-197: leave the library boundary explicit in the coverage note; a real
   distinction needs the on-chain activation covenant, which this pure wallet
   cannot verify.

### Remaining gap

Current-revision execution of the N21 validation rows and one engine-lane
positive payment; C spec-encoding helper; BRC-197 receiver distinction.

---

## N22 — BRC-155 receipt state vs DiscoverySource state; prune / deep scan / recovery

### Requirement and pin

BRC-155 `wallet/0155.md`:

- `:30-48` data model: `State = {nextIndex, entries}`, `Entry = {index,
  address, keyID, createdAt, status active|pruned, everFunded, seen[],
  amount?, label?, expiresAt?}`; `index` is the durable identity.
- `:52-61` injected dependencies `derive`, `scan` (untrusted hint),
  `internalize` (SPV, idempotent per outpoint), `load/save`; tuning
  `now()`, `pruneAgeMs`, `gapLimit`.
- `:63-73` operations: `nextAddress`, `discover`, `prune` (stale =
  `createdAt` older than `pruneAgeMs` or past `expiresAt`; staleness confirmed
  by a **fresh** scan; funded stale address is absorbed and kept active;
  drained address retired; entries never deleted), `deepScan` (pruned only,
  resurrect funded), `deepScanRange`, `unsee`, `recover` (full range with
  synced counter; gap-scan fallback without it; refusal/warning on non-empty),
  `counter`, `snapshot`.
- `:83-89` trust model; `:91-95` atomic candidate→persist→adopt, copy
  isolation; `:97-107` serialization and multi-device CAS/lease;
  `:117-119` reference test-vector list.

### Current code path

| Piece | Location |
|---|---|
| ReceiptState / DiscoverySourceState records | `pkgs/protocols/receive_discovery.bend:196-212`, `:350-361` |
| Delivery decide / commit / finish | `receive_discovery.bend:214-348` (`decide_delivery` `:317-325`, `commit_delivery` `:336-341`, `finish_delivery` `:343-348`) |
| Receipt discover / unsee / can_discover | `receive_discovery.bend:363-423` |
| Allocate / counter / prune / deep / recover / adopt | `receive_discovery.bend:460-651` (`prune_state` `:547-550`, `deep_scan_range` `:592-595`, `deep_resurrect` `:566-569`, `recover_full` `:636-637`, `adopt_receipt` `:639-644`, `adopt_delivery` `:646-651`) |
| Ports (all unavailable) | `receive_discovery.bend:653-678` |
| Library exposure (cap 1010) | `library.bend:87`, `:190`, `:338-384` (wrappers `:341-369`, example pins `:371-384`) |
| Consumer ops 57–60 | `adapters/consumer/wallet_bridge.bend:3472-3748` (RCV1 codec `:3481-3644`, ops `:3664-3748`); `protocol.h:65-68`, `:134-136`; `wallet.mjs:757-807`; `wallet.d.ts:315-336`; `bendbsv.h:769-794`, `:1239-1254`; `host.c:2114-2170`, `:2472-2479`, `:2697-2704`; `wallet_worker.c:47-50`, `:240-250`; `capabilities.json:89`, `:101-102` |
| Compiled tests | `conformance/fixtures/receive-discovery/byte_boundaries.mjs:1-55` (23 cases, incl. prune-adjacent discover/unsee), `conformance/check_receipts_and_positions.mjs:83`, `:123`; `conformance/receive_discovery_contract_runner.bend:90-123` (delivery decide + ports only) |
| Wave-8 traces | `conformance/core-wave-8/S06/NOTES.md` (§2 trace, §8 opcode proposal), `S06/s06_trace_runner.bend`, `S08/receive_callers.mjs`, `S08/receive_caller.c`, `S09/NOTES.md` |

The two states are mapped separately in the library already:
`ReceiptState{next_index, entries[ReceiptEntry{index, active, seen}]}` is the
address list projection; `DiscoverySourceState{source_id, generation,
next_cursor, seen_outpoints}` is the event-source admission state. Host
metadata (`address`, `keyID`, `createdAt`, `amount`, `label`, `expiresAt`,
`everFunded`) is deliberately outside both (`receive_discovery.bend:350-352`).

### Verdict

**PARTIAL.**

- Pure transitions exist and are covered for the receipt lane by Wave-8 S08/S09
  traces and 23 compiled cases, and for the delivery lane by 11 decide cases +
  4 port cases (`contract_fixtures.jsonl`). The current consumer exposes only
  the receipt subset (ops 57–60).
- Missing at the library surface: flat wrappers for `prune_state`,
  `deep_scan_range`, `deep_resurrect`, `recover_full` (`library.bend:338-384`
  has no such wrappers; only `example_receive_discovery_recover` pins
  `recover_full`).
- Missing at the consumer: prune, deep-scan and recovery ops entirely
  (`grep` in `adapters/` for `prune_state|deep_resurrect|deep_scan_range|recover_full`
  returns zero).
- Missing pure decisions "where defined": staleness from
  `createdAt`/`expiresAt`/`now`/`pruneAgeMs`, and the gap-scan stop rule.
- `recover_full` only accepts counters below `2^32`
  (`receive_discovery.bend:607-610` requires `hi == 0`), while the pin's
  `uint` is unbounded (`:71`). Practically it is a resource bound, but it is
  undocumented at the boundary.
- Ops 57–60 are preserved: `protocol.h:65-68`, `wallet_bridge.bend:3745-3748`,
  `wallet.mjs:40-43`, `wallet.d.ts:315-336`, `capabilities.json:89,101-102`.

### Distinguishing cases

Independently modelled in `brc155_case_vectors.json` (40 cases) with RCV1
wire hex where a receipt state is involved:

- snapshot with holes: `next=5`, entries `[0 active, 2 pruned, 4 active]`, positional flags; prune touches only `0`, keeps the funded stale `4` active, never deletes entries.
- boundary pruning: age equal (`now-created == pruneAge`) is **not** stale; `+1` is stale. `now == expiresAt` is not "past"; `+1` is. The equality on `expiresAt` is recorded as an ambiguity (strict vs `>=`).
- funded stale entry without `InternalizedDurably`: whole candidate discarded (state unchanged).
- flag-list length mismatch: discarded.
- deep scan: range lists only pruned indices; overlapping scan of an active entry is a no-op; replay idempotent; unfunded stays pruned.
- recover: empty state 0..N-1; non-empty refused without force, allowed with force; counter/n mismatch refused; counter above `2^32-1` is refused by the single-word check though the pin allows it.
- gap scan: funded flags `[F,T,F,F,T,F,F,F]`, gapLimit 3 → `[1,4]` (stops after 3 consecutive empties).
- ports: all four explicitly unavailable.
- allocate: counter `2^64-1` is the exhaustion sentinel and is never handed out.

### Exact proposed change

1. `pkgs/protocols/receive_discovery.bend` (append near `:460`):

```bend
# BRC-155 :67 staleness over host-supplied clock facts. Strict at both
# boundaries: "older than pruneAgeMs" and "past expiresAt". The pin does not
# say whether equality at expiresAt counts as past; the host policy decides.
def is_stale(+created_at: U64.U64, +expires_at: Maybe<&2, U64.U64>, +now: U64.U64, +prune_age_ms: U64.U64) -> Bool:
  match expires_at:
    case Some{exp}:
      or_bool(u64_gt(now, exp), u64_gt(now, u64_add_or_max_h(created_at, prune_age_ms)))
    case None{}:
      u64_gt(now, u64_add_or_max_h(created_at, prune_age_ms))

# BRC-155 :71 gap-scan fallback over host-supplied funded flags for
# consecutive indices starting at idx. The host performs the real scan and
# the SPV internalize; this only implements the stop rule and collection.
def gap_scan.go(+funded: +List<Bool>, gap_limit: Nat, gap: Nat, +idx: U64.U64, +found: +List<U64.U64>) -> +List<U64.U64>:
  match Nat.is_ge(gap, gap_limit):
    case True{}:
      List.reverse(&2, U64.U64, found)
    case False{}:
      match funded:
        case Nil{}:
          List.reverse(&2, U64.U64, found)
        case f <> rest:
          match f:
            case True{}:
              gap_scan.go(rest, gap_limit, 0n, u64_add_or_max_h(idx, U64.U64{1, 0}), Con{idx, found})
            case False{}:
              gap_scan.go(rest, gap_limit, (1n + gap : Nat), u64_add_or_max_h(idx, U64.U64{1, 0}), found)

def gap_scan(+funded: +List<Bool>, gap_limit: Nat) -> +List<U64.U64>:
  gap_scan.go(funded, gap_limit, 0n, U64.U64{0, 0}, Nil{})
```
   (A `gap_limit` of `0` stops immediately; the pin treats it as a tuning parameter, so document `>= 1`.)

2. `library.bend` (after `:369`): add flat wrappers

```bend
def receive_discovery_prune(+state: ReceiveDiscovery.ReceiptState, +stale: +List<Bool>, +funded: +List<Bool>, result: ReceiveDiscovery.Ingestion) -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.prune_state(state, stale, funded, result)

def receive_discovery_deep_range(+state: ReceiveDiscovery.ReceiptState) -> +List<ReceiveDiscovery.ReceiptEntry>:
  ReceiveDiscovery.deep_scan_range(state)

def receive_discovery_deep_resurrect(+state: ReceiveDiscovery.ReceiptState, +index: U64.U64, funded: Bool, result: ReceiveDiscovery.Ingestion) -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.deep_resurrect(state, index, funded, result)

def receive_discovery_recover_full(+state: ReceiveDiscovery.ReceiptState, force: Bool, +counter: U64.U64, n: Nat) -> Maybe<&2, ReceiveDiscovery.ReceiptState>:
  ReceiveDiscovery.recover_full(state, force, counter, n)

def receive_discovery_is_stale(+created_at: U64.U64, +expires_at: Maybe<&2, U64.U64>, +now: U64.U64, +prune_age_ms: U64.U64) -> Bool:
  ReceiveDiscovery.is_stale(created_at, expires_at, now, prune_age_ms)

def receive_discovery_gap_scan(+funded: +List<Bool>, gap_limit: Nat) -> +List<U64.U64>:
  ReceiveDiscovery.gap_scan(funded, gap_limit)
```

3. Consumer: new ops **61–65** (full Bend patch in N23 below; 63/64/65 are the
   prune/deep/recover lane). Keep 57–60 byte-for-byte:

| Op | Name | Fields | Reply |
|---|---|---|---|
| 61 | `OP_WALLET_RECEIVE_DECIDE` | `[dsv1_state, evt1_event]` | `ok_bytes([tag] or [2, reason])` |
| 62 | `OP_WALLET_RECEIVE_FINISH` | `[dsv1_state, evt1_event, ingestion_u8]` | `ok_bytes(enc_blob(dsv1_state))` |
| 63 | `OP_WALLET_RECEIVE_PRUNE` | `[rcv1_state, stale_flags, funded_flags, ingestion_u8]` | `ok_bytes(enc_blob(rcv1_state))` |
| 64 | `OP_WALLET_RECEIVE_DEEP_RESURRECT` | `[rcv1_state, index_u64le, funded_u8, ingestion_u8]` | `ok_bytes(enc_blob(rcv1_state))` |
| 65 | `OP_WALLET_RECEIVE_RECOVER` | `[rcv1_state, force_u8, counter_u64le, count_u32le]` | `ok_bytes([1] <> enc_blob(rcv1_state))` or `ok_bytes([0])` |

   `stale_flags`/`funded_flags` are one byte per entry (`0`/`1`), exact length
   checked in Bend against the decoded entry count.
   Required wiring sites: `protocol.h:65-68` enum + `:135` range guard;
   `wallet_bridge.bend` codecs/ops/`wallet_eval:3743-3762`;
   `wallet_worker.c:26-59` `valid_count` and `:88-...` `valid_fields`;
   `host.c:2114-2170` impls + `:2472-2479` oneshot + `:2697-2704` session;
   `bendbsv.h:769-794` + `:1239-1254`; `wallet.mjs:40-43` + `:757-807`;
   `wallet.d.ts:315-336`; `capabilities.json:89` opcodes + `:101-102` c_symbols.

### Remaining gap

Consumer prune/deep/recover ops, cross-revision execution of the 40 prepared
cases, metadata persistence contract (host), and the `2^32` recovery bound
documentation.

---

## N23 — decide/finish delivery semantics through generated consumers

### Requirement and pin

BRC-155 `wallet/0155.md`:

- `:58` `internalize` MUST be idempotent per outpoint; unconfirmed deposits may
  be provisional and reversed via `unsee`.
- `:66` `discover`: scan, internalize each unseen outpoint, **then** record it
  in `seen`; a mid-flight failure is retryable and credits nothing unproven;
  one address failure is isolated.
- `:70` `unsee(index, outpoint)` reverses a seen mark after a 0-conf reorg
  learned from the engine's proof monitor; **the engine remains the source of
  truth for spendability**.
- `:71` after recovery, receipts from a later `discover` are
  "deposits internalized this pass", not first-time-credit notifications.
- `:91-95` every mutation is atomic: private copy → persist → adopt only after
  save succeeds; failure leaves live state unchanged; idempotent internalize
  makes retry credit exactly once; readers see committed state only;
  load/save copy isolation.
- `:97-107` mutations serialized per instance; multi-device needs
  single-writer, device-scoped ranges, or compare-and-set/lease.

### Current code path

- Pure: `receive_discovery.bend:322-325` `decide_delivery`, `:336-341`
  `commit_delivery`, `:343-348` `finish_delivery`, `:639-651` adopt gates.
- Library: `library.bend:359-369` (`adopt_delivery`, `decide_str`, `finish`,
  `commit`).
- Consumer: **none for DiscoverySourceState**. Ops 57–60 are ReceiptState
  only (`wallet_bridge.bend:3664-3748`); RCV1 encodes
  `next_index/entries/index/active/seen` (`:3472-3476`, `:3488-3644`). No
  DSV1/EVT1 codec, no decide/finish op, no C/JS entrypoint (grep
  `adapters/` for `DSV1|DeliveredEvent|DiscoverySourceState|decide_delivery|finish_delivery`
  → zero).
- Tests: `conformance/fixtures/receive-discovery/byte_boundaries.mjs:31-36,51-55`
  (pending-only, verification/storage failure, retry, repeat completion,
  stale completion) via direct pkgs import; `contract_fixtures.jsonl` decide
  cases; `receive_discovery_contract_runner.bend:90-123`. None go through the
  consumer.
- Wave-8: `S06/NOTES.md:173-178` already reserved **61/62** for receive
  decide/finish; `S08/receive_callers.mjs` and `receive_caller.c` exercise only
  ops 57–60; `S09/NOTES.md:19-29` states the host atomic-write ordering.

### Verdict

**PARTIAL.** The semantics are implemented purely and proved/tested at the
pkgs boundary, but they are not exposed through the generated consumers, so a
C or JS caller cannot invoke decide/finish today. The "unseeing alone must not
debit balance" property holds structurally: neither `ReceiptState` nor
`DiscoverySourceState` carries satoshis or credit; `DeliveredEvent.satoshis`
is never consulted by decide/finish/discover (`receive_discovery.bend:196-197,
317-325, 336-348`). The engine credit lives in `Actions100.WalletState`
(`actions100.bend:76-116`) and must be reversed by the host proof monitor, not
by `unsee` (`0155.md:70`; Wave-8 `S06/NOTES.md:98`).

### Distinguishing cases

In `brc155_case_vectors.json` (the `w9-n23-*` rows):

- failed ingestion → retry → commit: `finish(VerificationFailed)` and
  `finish(PersistenceFailed)` leave the state unchanged; the retry with
  `InternalizedDurably` advances `next_cursor` by one and prepends the
  outpoint; a repeated completion is a no-op because the outpoint is now seen.
- restart: RCV1 encode/decode is exact-end and preserves `next/index/active/seen`
  order (the S08 caller already restarts by re-reading the store file).
- stale writer: `adopt_delivery(saved=true, candidate_from_old_snapshot, live)`
  returns the stale candidate. The pure gate **cannot** reject it. A host CAS
  (`adopt_delivery_cas(expected_live, candidate, current_live, saved)`) is
  required; the model shows both outcomes.
- reorg: `unsee` removes the mark and resurrects a pruned entry; the next
  decide accepts again. Unseeing changes no balance field.
- metadata across serialization: RCV1 preserves only `index/active/seen`.
  `address/keyID/createdAt/amount/label/expiresAt` are host metadata (pin
  `:36-47`) and must be written in the same atomic record; the library never
  sees them.

### Exact proposed change

Bend code for `adapters/consumer/wallet_bridge.bend`, inserted after
`op_receive_unsee` (`:3741`) and before `wallet_eval` (`:3743`). Ops 57–60 stay
untouched.

```bend
# ==============================================================================
# OP_WALLET_RECEIVE_* extensions (61-65, BRC-155). The ReceiptState ops 57-60
# above are unchanged. Delivery lane: DSV1 state + EVT1 event. Receipt lane:
# prune / deep-resurrect / full-range recover.
# ==============================================================================

# DSV1 = magic "DSV1" | u16le source_len | source | u64le generation |
#        u64le next_cursor | u16le n_seen | per seen: u16le len + bytes.
def encode_discovery_source(st: Rcv.DiscoverySourceState) -> +List<U32>:
  match st:
    case Rcv.DiscoverySourceState{+source_id, +generation, +next_cursor, +seen}:
      app([68, 83, 86, 49], app(enc_blob(source_id), app(U64.to_le_bytes(generation), app(U64.to_le_bytes(next_cursor), enc_blobs(seen)))))

type ReadDiscoverySource is Data:
  ReadDiscoverySource{source_id: +List<U32>, generation: U64.U64, next_cursor: U64.U64, seen: +List<+List<U32>>, rest: +List<U32>}

def read_discovery_source.seen(+source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{items, rest}}:
      Some{ReadDiscoverySource{source_id, generation, next_cursor, items, rest}}

def read_discovery_source.count(+source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{val, rest}}:
      read_discovery_source.seen(source_id, generation, next_cursor, read_blobs(U32.to_nat(val), rest))

def read_discovery_source.cursor(+source_id: +List<U32>, +generation: U64.U64, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_discovery_source.count(source_id, generation, val, read_u16(rest))

def read_discovery_source.generation(+source_id: +List<U32>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_discovery_source.cursor(source_id, val, read_u64(rest))

def read_discovery_source.source(r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{val, rest}}:
      read_discovery_source.generation(val, read_u64(rest))

def decode_discovery_source.done(r: Maybe<&2, ReadDiscoverySource>) -> Maybe<&2, Rcv.DiscoverySourceState>:
  match r:
    case None{}:
      None{}
    case Some{ReadDiscoverySource{source_id, generation, next_cursor, seen, rest}}:
      match rest:
        case Nil{}:
          Some{Rcv.DiscoverySourceState{source_id, generation, next_cursor, seen}}
        case _ <> _:
          None{}

def decode_discovery_source.magic(ok: Bool, +rest: +List<U32>) -> Maybe<&2, Rcv.DiscoverySourceState>:
  match ok:
    case True{}:
      decode_discovery_source.done(read_discovery_source.source(read_blob(rest)))
    case False{}:
      None{}

def decode_discovery_source(+bs: +List<U32>) -> Maybe<&2, Rcv.DiscoverySourceState>:
  match bs:
    case a <> b <> c <> d <> rest:
      decode_discovery_source.magic(U32.is_eq(a, 68) && U32.is_eq(b, 83) && U32.is_eq(c, 86) && U32.is_eq(d, 49), rest)
    case _:
      None{}

# EVT1 = u16le source_len | source | u64le generation | u64le cursor |
#        u16le outpoint_len | outpoint | u64le satoshis (opaque to decide/finish).
def encode_delivered_event(ev: Rcv.DeliveredEvent) -> +List<U32>:
  match ev:
    case Rcv.DeliveredEvent{+source_id, +generation, +cursor, +outpoint, +satoshis}:
      app(enc_blob(source_id), app(U64.to_le_bytes(generation), app(U64.to_le_bytes(cursor), app(enc_blob(outpoint), U64.to_le_bytes(satoshis)))))

type ReadDeliveredEvent is Data:
  ReadDeliveredEvent{source_id: +List<U32>, generation: U64.U64, cursor: U64.U64, outpoint: +List<U32>, satoshis: U64.U64, rest: +List<U32>}

def read_delivered_event.sats(+source_id: +List<U32>, +generation: U64.U64, +cursor: U64.U64, +outpoint: +List<U32>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      Some{ReadDeliveredEvent{source_id, generation, cursor, outpoint, val, rest}}

def read_delivered_event.outpoint(+source_id: +List<U32>, +generation: U64.U64, +cursor: U64.U64, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{val, rest}}:
      read_delivered_event.sats(source_id, generation, cursor, val, read_u64(rest))

def read_delivered_event.cursor(+source_id: +List<U32>, +generation: U64.U64, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_delivered_event.outpoint(source_id, generation, val, read_blob(rest))

def read_delivered_event.generation(+source_id: +List<U32>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_delivered_event.cursor(source_id, val, read_u64(rest))

def read_delivered_event.source(r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{val, rest}}:
      read_delivered_event.generation(val, read_u64(rest))

def decode_delivered_event.done(r: Maybe<&2, ReadDeliveredEvent>) -> Maybe<&2, Rcv.DeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadDeliveredEvent{source_id, generation, cursor, outpoint, satoshis, rest}}:
      match rest:
        case Nil{}:
          Some{Rcv.DeliveredEvent{source_id, generation, cursor, outpoint, satoshis}}
        case _ <> _:
          None{}

def decode_delivered_event(+bs: +List<U32>) -> Maybe<&2, Rcv.DeliveredEvent>:
  decode_delivered_event.done(read_delivered_event.source(read_blob(bs)))

# Decision bytes: [0] accept, [1] skip duplicate, [2, reason]
# reason 0 malformed, 1 source mismatch, 2 old generation,
# 3 unknown generation, 4 behind cursor.
def failure_tag(+e: Rcv.DeliveryFailure) -> U32:
  match e:
    case Rcv.MalformedEvent{}: 0
    case Rcv.SourceMismatch{}: 1
    case Rcv.OldGeneration{}: 2
    case Rcv.UnknownGeneration{}: 3
    case Rcv.BehindCursor{}: 4

def decision_bytes(+d: Rcv.DeliveryDecision) -> +List<U32>:
  match d:
    case Rcv.Accept{_}: [0]
    case Rcv.SkipDuplicate{}: [1]
    case Rcv.RejectEvent{reason}: [2, failure_tag(reason)]

def op_receive_decide.run(st: Maybe<&2, Rcv.DiscoverySourceState>, ev: Maybe<&2, Rcv.DeliveredEvent>) -> +List<U32>:
  match st ev:
    case Some{state} Some{event}:
      ok_bytes(decision_bytes(Rcv.decide_delivery(event, state)))
    case _ _:
      [1]

def op_receive_decide(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, event_b]:
      op_receive_decide.run(decode_discovery_source(state_b), decode_delivered_event(event_b))
    case _:
      [1]

def op_receive_finish.run(st: Maybe<&2, Rcv.DiscoverySourceState>, ev: Maybe<&2, Rcv.DeliveredEvent>, ing: Maybe<&2, Rcv.Ingestion>) -> +List<U32>:
  match st ev ing:
    case Some{state} Some{event} Some{result}:
      ok_bytes(enc_blob(encode_discovery_source(Rcv.finish_delivery(event, state, result))))
    case _ _ _:
      [1]

def op_receive_finish(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, event_b, ing_b]:
      op_receive_finish.run(decode_discovery_source(state_b), decode_delivered_event(event_b), ingestion_of(ing_b))
    case _:
      [1]

def read_flags.step(is0: Bool, is1: Bool, +t: +List<U32>, +acc: +List<Bool>) -> Maybe<&2, +List<Bool>>:
  match is0 is1:
    case True{} _:
      read_flags.go(t, Con{False{}, acc})
    case _ True{}:
      read_flags.go(t, Con{True{}, acc})
    case _ _:
      None{}

def read_flags.go(+xs: +List<U32>, +acc: +List<Bool>) -> Maybe<&2, +List<Bool>>:
  match xs:
    case Nil{}:
      Some{List.reverse(&2, Bool, acc)}
    case +b <> t:
      read_flags.step(U32.is_eq(b, 0), U32.is_eq(b, 1), t, acc)

def read_flags(+xs: +List<U32>) -> Maybe<&2, +List<Bool>>:
  read_flags.go(xs, Nil{})

def op_receive_prune.run(st: Maybe<&2, Rcv.ReceiptState>, stale: Maybe<&2, +List<Bool>>, funded: Maybe<&2, +List<Bool>>, ing: Maybe<&2, Rcv.Ingestion>) -> +List<U32>:
  match st stale funded ing:
    case Some{state} Some(sf) Some(ff) Some{result}:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.prune_state(state, sf, ff, result))))
    case _ _ _ _:
      [1]

def op_receive_prune(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, stale_b, funded_b, ing_b]:
      op_receive_prune.run(decode_receipt_state(state_b), read_flags(stale_b), read_flags(funded_b), ingestion_of(ing_b))
    case _:
      [1]

def bool_of.step(is0: Bool, is1: Bool) -> Maybe<&2, Bool>:
  match is0 is1:
    case True{} _: Some{False{}}
    case _ True{}: Some{True{}}
    case _ _: None{}

def bool_of(+bs: +List<U32>) -> Maybe<&2, Bool>:
  match bs:
    case [v]:
      bool_of.step(U32.is_eq(v, 0), U32.is_eq(v, 1))
    case _:
      None{}

def op_receive_deep.run(st: Maybe<&2, Rcv.ReceiptState>, index: Maybe<&2, U64.U64>, funded: Maybe<&2, Bool>, ing: Maybe<&2, Rcv.Ingestion>) -> +List<U32>:
  match st index funded ing:
    case Some{state} Some{idx} Some(f) Some{result}:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.deep_resurrect(state, idx, f, result))))
    case _ _ _ _:
      [1]

def op_receive_deep(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, index_b, funded_b, ing_b]:
      op_receive_deep.run(decode_receipt_state(state_b), read_exact_u64(index_b), bool_of(funded_b), ingestion_of(ing_b))
    case _:
      [1]

def read_exact_u32.done(value: U32, +rest: +List<U32>) -> Maybe<&2, U32>:
  match rest:
    case Nil{}: Some{value}
    case _ <> _: None{}

def read_exact_u32(+bs: +List<U32>) -> Maybe<&2, U32>:
  match read_u32(bs):
    case None{}: None{}
    case Some{ReadU32{val, rest}}: read_exact_u32.done(val, rest)

def op_receive_recover.outcome(r: Maybe<&2, Rcv.ReceiptState>) -> +List<U32>:
  match r:
    case Some{state}:
      ok_bytes(app([1], enc_blob(encode_receipt_state(state))))
    case None{}:
      ok_bytes([0])

def op_receive_recover.run(st: Maybe<&2, Rcv.ReceiptState>, force: Maybe<&2, Bool>, counter: Maybe<&2, U64.U64>, n: Maybe<&2, Nat>) -> +List<U32>:
  match st force counter n:
    case Some{state} Some{f} Some{c} Some{count}:
      op_receive_recover.outcome(Rcv.recover_full(state, f, c, count))
    case _ _ _ _:
      [1]

def op_receive_recover(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, force_b, counter_b, count_b]:
      match bool_of(force_b):
        case None{}: [1]
        case Some{f}:
          op_receive_recover.run(decode_receipt_state(state_b), Some{f}, read_exact_u64(counter_b), read_exact_u32(count_b))
    case _:
      [1]
```

`wallet_eval` additions (insert after `:3748`, before the `[66, 83, 86, 56]` case):

```bend
    case [66, 83, 86, 61] <> args: op_receive_decide(args)
    case [66, 83, 86, 62] <> args: op_receive_finish(args)
    case [66, 83, 86, 63] <> args: op_receive_prune(args)
    case [66, 83, 86, 64] <> args: op_receive_deep(args)
    case [66, 83, 86, 65] <> args: op_receive_recover(args)
```

C/JS wiring:

- `protocol.h:65-68`: append `OP_WALLET_RECEIVE_DECIDE = 61, OP_WALLET_RECEIVE_FINISH = 62, OP_WALLET_RECEIVE_PRUNE = 63, OP_WALLET_RECEIVE_DEEP_RESURRECT = 64, OP_WALLET_RECEIVE_RECOVER = 65`; `:135` → `op <= OP_WALLET_RECEIVE_RECOVER`.
- `wallet_worker.c:47-50`: `DECIDE` count 2, `FINISH` 3, `PRUNE` 4, `DEEP_RESURRECT` 4, `RECOVER` 4. `valid_fields` (after the `RECEIVE_UNSEE` clause `:248-250`):
```c
    if (op == OP_WALLET_RECEIVE_DECIDE)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_REPLY_BYTES;
    if (op == OP_WALLET_RECEIVE_FINISH)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_REPLY_BYTES
            && fields[2].len == 1 && fields[2].bytes[0] <= 2;
    if (op == OP_WALLET_RECEIVE_PRUNE)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_REPLY_BYTES
            && fields[2].len <= BENDBSV_MAX_REPLY_BYTES
            && fields[3].len == 1 && fields[3].bytes[0] <= 2;
    if (op == OP_WALLET_RECEIVE_DEEP_RESURRECT)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len == 8
            && fields[2].len == 1 && fields[2].bytes[0] <= 1
            && fields[3].len == 1 && fields[3].bytes[0] <= 2;
    if (op == OP_WALLET_RECEIVE_RECOVER)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len == 1 && fields[1].bytes[0] <= 1
            && fields[2].len == 8 && fields[3].len == 4;
```
- `host.c`: one impl per op, same shape as `impl_wallet_receive_discover` (`:2117-2131`), e.g.
```c
static bendbsv_status impl_wallet_receive_decide(exec_target t,
                                                const uint8_t *state, size_t state_len,
                                                const uint8_t *event, size_t event_len,
                                                uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) || !valid_buf(event, event_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || event_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{state, state_len}, {event, event_len}};
    return execute_raw(t, OP_WALLET_RECEIVE_DECIDE, fields, 2, (size_t)-1, out, out_cap, out_len);
}
```
  plus `bendbsv_wallet_receive_decide`/`bendbsv_session_wallet_receive_decide`
  wrappers mirroring `:2472-2479` / `:2697-2704`.
- `bendbsv.h`: declare the five oneshot and five session functions next to `:769-794` and `:1239-1254`.
- `wallet.mjs`: constants `61-65` next to `:40-43`, helper
  `discoverySourceBytes`/`deliveredEventBytes` plus the five exported wrappers
  (validation mirrors `:771-807`; replies use `receiveStateResult` and a small
  decision/discriminator reader).
- `wallet.d.ts:315-336`: declare the five request/result types.
- `capabilities.json:89` add `61, 62, 63, 64, 65`; `:101-102` add the ten C symbols.

### Remaining gap

The consumer exposure above is proposed, not applied. Executed C/JS decide/finish
traces, host CAS implementation (`adopt_delivery_cas` or a versioned store),
and the metadata record in the same atomic write remain open. `unsee` correctly
does not debit the balance; the proof-monitor reversal is a host duty that no
library function performs.

---

## Prepared files in this directory

| File | Status |
|---|---|
| `brc29_utf8_oracle.py` | executable oracle; self-checks 10 BRC-42 published vectors + G06 executed unicode vector |
| `brc29_utf8_vectors.json` | 15 BRC-29 vectors with independent invoice/key-ID/child-key/P2PKH bytes |
| `gen_n21_interface100_fixtures.py` | regenerates the validation fixture rows from the tracked baseline |
| `n21_interface100_fixtures.jsonl` | 15 `validate_request` rows (`w9-n21-*`) |
| `brc155_delivery_oracle.py` | independent BRC-155 model from the pin prose |
| `brc155_case_vectors.json` | 40 cases (delivery, receipt, boundary, ports) with RCV1 hex |
| `N21-N23-FINDINGS.md` | this document |

## Resource event (recorded, bounded form retained)

The first version of `brc155_delivery_oracle.py` materialized
`recover_full(counter=(1<<32)+5, n=(1<<32)+5)`, i.e. a ~4-billion-entry list.
The shell process was stopped, but its Python child (PID 29296) survived and
grew to ~16 GB; the coordinator killed it. The script now records that case
symbolically (`{"pin_allows_full_range": true, "impl_count_ok": false}`) and
does not materialize any recovery list beyond the small cases. The successful
bounded run produced `brc155_case_vectors.json` with 40 unique cases (exit 0).
No materializing version will be rerun; nothing else of this worker's remains
running.

## Summary

**Files:** the seven files above, all under
`conformance/core-wave-9/consumer/`. No existing source file was edited.

**Commands and exit codes** (cheap probes only; no Bend):

| Command | Exit |
|---|---|
| `Get-FileHash -Algorithm SHA256 ReferenceRepos/BRCs/payments/0029.md ReferenceRepos/BRCs/wallet/0155.md` | 0 — both match `planning/brc-coverage.json` |
| `python conformance\core-wave-9\consumer\brc29_utf8_oracle.py --write conformance\core-wave-9\consumer\brc29_utf8_vectors.json` | 0 — `PASS brc42-published-vectors (10)`, `PASS g06-executed-unicode-vector`, `PASS 15 brc29 vectors` |
| `python conformance\core-wave-9\consumer\gen_n21_interface100_fixtures.py` | 0 — 15 rows |
| `python conformance\core-wave-9\consumer\brc155_delivery_oracle.py --write conformance\core-wave-9\consumer\brc155_case_vectors.json` | 0 — 40 cases |

**First missing check per ID:**

- **N21:** run `interface100_driver.mjs` at the current revision over
  `n21_interface100_fixtures.jsonl` (plus one engine-lane positive payment),
  then compare the derived child keys against `brc29_utf8_vectors.json`.
  Also open: C spec-encoder helper and the BRC-197 receiver distinction.
- **N22:** consumer ops for prune/deep-resurrect/recover (63–65) do not exist;
  library flat wrappers for `prune_state`/`deep_scan_range`/`deep_resurrect`/
  `recover_full` and the `is_stale`/`gap_scan` pure helpers are proposed but
  not landed.
- **N23:** consumer ops for delivery decide/finish (61–62) do not exist;
  DSV1/EVT1 codecs and C/JS entrypoints are proposed but not landed, and the
  host CAS for stale-writer rejection is a host duty.
