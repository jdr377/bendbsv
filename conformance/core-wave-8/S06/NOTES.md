# S06 — production receive trace design (bsv-av1e.35, Worker C)

Status: **EXECUTED by coordinator (2026-12-16).** Trace 13/13 PASS via
`library.bend` flat wrappers `receive_discovery_*` (cap 1010; Bend names do
not resolve through the nested `Library.ReceiveDiscovery` path, so the
runner calls `Library.receive_discovery_*` with `Rcv` type annotations —
see runner header). Altered controls on `w8-s06-04` and `w8-s06-08` each
FAIL exactly that ID, exit 1. G regression `core-wave-6/G/check.py` RESULT
ok. `bend library.bend --check-only`, runner `--check-only`,
`audit_library_graph` (99 modules) and `library_fresh_caller` all PASS.
Credit assertions remain on the G06 WalletState lane (7000 pending,
wrong-sender fails closed); S08 exercises the composed host trace.
Files here: `NOTES.md`, `s06_trace_runner.bend`, `s06_trace_rcv.jsonl`,
`driver.mjs`.

## 1. Pin verification (computed this session, read-only)

| BRC | Path (coverage json) | sha256 actual == pinned in `planning/brc-coverage.json` |
|---|---|---|
| 29 | `ReferenceRepos/BRCs/payments/0029.md` (json:344) | `8339e10622f1529d9215e6af85dcd2babd29784f4fcdfc46578c8fc3fa17cf6b` **match** |
| 100 | `ReferenceRepos/BRCs/wallet/0100.md` | `103d315771e1469af17681c137e0a96d4b0a2206fceb8d90044064c7ec1d39b6` **match** |
| 155 | `ReferenceRepos/BRCs/wallet/0155.md` (json:1817-1818) | `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc` **match** |

Matches `conformance/core-wave-6/G/README.md:9-12` prefixes (`8339e106…`, `103d3157…`, `ca71bc3b…`).

## 2. Clause → symbol → caller trace (production)

| Clause (pinned text) | Pure Bend symbol | Production caller today |
|---|---|---|
| BRC-29:121 exact derivation text preserved, never decode/re-encode; :49-54 payment tuple/keyID `<prefix> <suffix>` unchanged | `Actions100.brc29_check_output` (`pkgs/wallet/actions100.bend:1105-1109`, `prefix ++ " " ++ suffix` → `Brc43.make_key_id`); `Interface100.wallet_payment_ok` (`interface100.bend:2526-2529`, UTF-8 text, combined ≤800 bytes, never base64-decoded; rationale `:2510-2518`) | `Interface100.validate_internalize_action_args:2576` → engine; consumer `op_internalize` (`wallet_bridge.bend:1789-1818`, OP 40) → `Actions.internalize_action:1246`; spec bytes via `parse_int_specs`/`Common.utf8_decode` (`wallet_bridge:1686,1698`) |
| BRC-29:147 recipient checks derived P2PKH vs sender/recipient; :119 outputIndex identifies intended output | `brc29_check_output` forSelf derivation vs actual script (`actions100:1101-1109`); `internalize_specs_dup_free:1190`, `has_tracked_outpoint:324`, `nth_tx_output` | OP 40 internalize (above); duplicate outpoint → `DuplicateReservedInput` (`actions100:1166-1176`) |
| BRC-29 credit (spendable outputs) | `TrackedOutput{outpoint,satoshis,…}` (`actions100:76-85`), `WalletState:110-116`; `Chain.Balances{confirmed,pending}` (`pkgs/wallet/chain_state.bend:23-24`), `Chain.balances:295` | OP 46: `op_balance` (`wallet_bridge:2320-2341`) → `Chain.balances`. **Not via `library.bend`**: `chain_state.bend` is not imported there (grep: only `HeaderChain` at `library.bend:43`) |
| BRC-155:58 internalize MUST be idempotent per outpoint; :66 seen only after success | `Rcv.discover` (`receive_discovery.bend:415-420`: non-`InternalizedDurably` ⇒ state unchanged), `can_discover:379-382`, `finish_delivery:343-348` | **None.** No import in `wallet_bridge.bend`, no op (grep `adapters/`: zero `ReceiptState`/`receive_discovery` hits). Test-only: G `driver.mjs` rcv lane, `conformance/receive_discovery_contract_runner.bend` (direct pkgs import) |
| BRC-155:65 `nextAddress` allocate `index=nextIndex`, append, increment; :72 `counter` | `Rcv.allocate_next:479-482` (max U64 = exhausted sentinel), `Rcv.counter:460-463` | None (test-only, above) |
| BRC-155:70 `unsee` reverses one mark after reorg (engine stays source of truth for spendability) | `Rcv.unsee:422-423` (removes mark; resurrects entry only if mark present, `:384-394`) | None. Host proof-monitor must also reverse engine credit — `unsee` alone debits nothing |
| BRC-155:67 `prune`, :68 `deepScan`, :69 range, :71 `recover` 0..N-1 refuse non-empty w/o force | `Rcv.prune_state:547`, `deep_resurrect:566`, `deep_scan_range:592`, `recover_full:636` | None (test-only) |
| BRC-155:93 atomic candidate → persist → adopt; :95 copy isolation; :99 serialization | `Rcv.adopt_receipt:639`, `adopt_delivery:646` (pure gate: `saved=true` ⇒ candidate else live) | None. Save/call/copy/serialize are host duties (module header comments `receive_discovery:447-457`) |
| BRC-155:56 `derive(index)` pure; :57 `scan` untrusted hint; :35-47 Entry{address,keyID,createdAt,everFunded,amount,label,expiresAt} | **Projection only**: `ReceiptEntry{index,active,seen}` + `ReceiptState{next_index,entries}` (`receive_discovery:353-357`); host keeps address/keyID/timestamps keyed by index (`:350-352`). Ports all `Unavailable` (`:661-671`) | Host (S07/S08). No `snapshot()`, no gap-scan, no scan loop in Bend |

Library state today: `library.bend:87` imports `receive_discovery.bend as ReceiveDiscovery`;
capability **1010** (BRC-155) landed Wave 7 (`library.bend:190`, Scope{1,1,2,0}) — Wave-7
REPORT P06 row (`conformance/core-wave-7/REPORT.md:31`): "BRC-155 library cap 1010 landed;
`wallet_bridge` consumer ops + host save-then-adopt NOT landed." Confirmed still true.

## 3. Existing vs missing

Existing (verified by read/grep, not executed):
- Pure transitions complete in `pkgs/protocols/receive_discovery.bend` (678 lines):
  decide/commit/finish (`:322-348`), discover/unsee/can_discover (`:379-423`),
  counter/allocate/prune/deep/recover/adopt (`:460-651`), port_str (`:673-678`).
- Public alias + cap 1010 in `library.bend` (above). **No `example_receive_discovery_*`
  signature pins** (grep `library.bend`: only lines 87, 190).
- Wallet credit path production-reachable via OP 40 (internalize) + OP 46 (balance),
  exercised end-to-end by G06 (`consumer.mjs`/`consumer.c`, guest trace §5).
- Frozen G corpus: G01 (17), G02 (11), G03 (9), G03-rcv (10), G04 (32) — counts in
  `G/check.py:35-36`; rcv expected strings are canonical serializations
  (`G/driver.mjs:202-208`: `src=…;gen=…;cursor=…;seen=hex|…`,
  `next=…;entries=idx:1|0:hex|…`).

Missing (S06 → S07/S08):
- **M1 Consumer ops + `ReceiptState` wire codec.** No encode/decode for `ReceiptState`/
  `DiscoverySourceState` anywhere in `pkgs/` or `adapters/` (grep zero). G driver JSON
  conversion is test-only. S07 must add codec (WST1-style counts/blobs, cf.
  `encode_wallet_state` `wallet_bridge:435-440`) + dispatch.
- **M2 Library signature pins.** Proposed text exists (`G/proposed_library_export.txt:15-30`)
  but was not landed; its cap **1011 is stale** (1011 now = PeerPay/CHIRP,
  `library.bend:191`). See §7.
- **M3 Public balance.** `Chain.balances` unreachable via `library.bend` (no `chain_state`
  import). A library-only caller cannot assert confirmed/pending without summing
  `TrackedOutput.satoshis` itself. Coordinator decision (§7).
- **M4 Composed binding.** No pure function binds (identity, index, txid.vout, satoshis)
  across `WalletState` + `ReceiptState`. `ReceiptState` carries **no satoshis/credit field**
  (`DeliveredEvent.satoshis` at `:197` is ignored by decide/finish/discover).
  S06 design keeps composition host-side (OP40 success ⇒ supply `InternalizedDurably`
  to discover) — recommend **against** a new composed pkgs type until S08 shows need.
- **M5 Entry metadata** (address/keyID/createdAt/amount/label/expiresAt, BRC-155:36-47):
  host-persisted keyed by `index` (projection by design, `receive_discovery:350-352`).
- **M6 `snapshot()` / gap-scan recover / scan+clock loops:** host (`:661-671` ports unavailable).

## 4. Chained trace design (`s06_trace_rcv.jsonl`, UNRUN)

One index (0), one outpoint (`[97,46,48]` = `"a.0"`, opaque byte string per
`receive_discovery:19-20`; long-form G04 outpoints remain in G corpus), state threaded
row-to-row. Expected values use G driver canonical serialization and were derived with
the G oracle semantics (`G/generate_fixtures.py:391-417` `m_can_discover/m_discover/m_unsee`,
`:420-425` `m_allocate`; adopt = `receive_discovery:639-644`) — **coordinator must confirm
Bend parity; not a Bend run.**

| Step | Cap | Input state → expected | G predecessor(s) | Credit (host WalletState lane) |
|---|---|---|---|---|
| 01 initial | counter | s0=`next=0;entries=` → `0` | G04-01 `w6-g04-01-counter` (G04.jsonl:1) | 0 (no ingest yet) |
| 02 hand-out | allocate | s0 → `allocated:0:next=1;entries=0:1:` | G04-03 `w6-g04-03-allocate-empty` (G04.jsonl:3) | 0 |
| 03 failed ingest | discover `VerificationFailed` | s1 → unchanged `next=1;entries=0:1:` | G04-11 `w6-g04-11-discover-persistence-failed-clean`; G03-rcv-102 `w6-g03-102-finish-verification-failed` | 0 — OP40 rejected/untrusted: G06 `fail_untrusted_anchor`/`fail_wrong_sender` credit nothing (`consumer.mjs:38-57`) |
| 04 success | discover `InternalizedDurably` | s1 → `next=1;entries=0:1:612e30` | G04-06 `w6-g04-06-candidate-discover`; G03-rcv-104 `w6-g03-104-finish-succeeds` | OP40 ok ⇒ credit. G06 two-output payment: `pending=7000` (`consumer.mjs:73-76`); G03-01 both-indices `…0:3000;…1:4000`. **This row asserts the seen-mark only** — amount is outpoint-specific, not computed for fictional `"a.0"` |
| 05 failed save | adopt `saved=false` (cand=s2, live=s1) | → live `next=1;entries=0:1:` | G04-07 `w6-g04-07-adopt-after-failed-save` | Host must not adopt WST1 either; crash-retry safety = engine dedup (BRC-155:93) |
| 06 saved | adopt `saved=true` | → `next=1;entries=0:1:612e30` | G04-08 `w6-g04-08-adopt-after-successful-save` | Adopted credit (7000 in G06 analog) |
| 07 duplicate | discover `InternalizedDurably` on s2 | → unchanged s2 | G04-12 `w6-g04-12-restart-duplicate-noop`; G03-rcv-107 repeated-completion-noop | Unchanged: G06 replay `bad-argument`, balance stays 7000 (`consumer.mjs:78-84`); G03-02 `w6-g03-02-replay-idx0-rejected` |
| 08 reorg rollback | unsee | s2 → `next=1;entries=0:1:` | G04-14 `w6-g04-14-unsee-after-adopt` | **Unsee debits nothing** — mark removal only; engine proof-monitor owns reversal (BRC-155:70) |
| 09 rediscover fails | discover `VerificationFailed` | → unchanged | G04-15 `w6-g04-15-rediscover-verification-fails-clean` | 0 additional |
| 10 rediscover ok | discover `InternalizedDurably` | → `…612e30` | G04-16 `w6-g04-16-rediscover-succeeds-once` | Re-credit only if engine re-accepts; engine dedup decides (BRC-155:71 tail) |
| 11 wrong peer (source) | decide | event source `…02` vs state `…01` → `reject:source-mismatch` | No G rcv row (oracle `generate_fixtures.py:364-365`); contract runner cap `event-source-mismatch` (`receive_discovery_contract_runner.bend:102-103`); string `receive_discovery:429-430` | 0 |
| 12–13 finish lane | finish `VerificationFailed` → unchanged; `InternalizedDurably` → cursor 100→101, seen prepends `622e30` (`"b.0"`) | G03-rcv-102/104 (small-outpoint analog) | finish success only counts because host supplies `InternalizedDurably` after OP40 ok |

Credit is asserted on the WalletState lane by reusing exact G03/G06 rows (coordinator runs
`G/check.py` + `--consumer`); the rcv lane asserts exact state. The host contract (§8) is
what joins them — no Bend function does today (M4).

## 5. Pinned examples (exact IDs/lines)

**Non-Base64 UTF-8 (BRC-29:121):**
- `w6-g01-01-nonb64-hyphen-literal` — `G01.jsonl:1`, prefix `"inv-brc29-restart"`/suffix `"out-0"`,
  expected `accepted:true`, post `9c3c24d6…c1f314c.0:5000`. (Generator: `generate_fixtures.py:207-209`.)
- Unicode positives: `w6-g02-01-composed-accepted` … `w6-g02-08-multibyte-combined-800`
  (`G02.jsonl:1-8`); G06 prefix `"w6-g-réçu-☃"` (`consumer_vectors.json:2`), used at
  `consumer.mjs:31-33`, `consumer.c:123`.
- Negatives that must stay rejected: `w6-g01-03-b64-decoded-bytes-not-literal` (`G01.jsonl:3`,
  `ERR_INTERNALIZE`), `w6-g01-09-case-altered-remittance` (`G01.jsonl:9`),
  `w6-g02-03-composed-pay-decomposed-remit` (`G02.jsonl:3`), `w6-g02-07-uppercase-umlaut-altered` (`G02.jsonl:7`).

**Wrong peer (sender identity, BRC-29:147):**
- `w6-g01-17-wrong-sender-valid-shape` — `G01.jsonl:17`, generator `generate_fixtures.py:263`:
  valid-shape wrong `senderIdentityKey` ⇒ `error:ERR_INTERNALIZE`, `post_outputs:""`.
- `w6-g02-10-unicode-wrong-sender` — `G02.jsonl:10` (generator `:307`); sibling
  `w6-g02-11-unicode-wrong-recipient` (`G02.jsonl:11`, generator `:311`, wrong recipient privkey).
- G06 consumer: `fail_wrong_sender` — `consumer.mjs:52-57` (status `brc29-mismatch`, no
  `nextStateBytes`); C twin `consumer.c:155` (`BENDBSV_BRC29_MISMATCH`); wrong key =
  `anyone_pub` `0279be66…98` (`consumer_vectors.json:8`) vs correct `sender_pub` (`:5`).
- BRC-155 sense (wrong source): S06 row 11 above; `decision_reason_str` `receive_discovery:429-430`.

## 6. Runner status

`s06_trace_runner.bend` — thin typed wrappers over the **public** surface
(`Library.ReceiveDiscovery.*`, constructors per `G/proposed_library_export.txt:17-30`
adapted to qualified `Library.U64.U64{…}`), so a green compile proves cap-1010 exposure,
not just direct-pkgs reachability. **UNRUN: never compiled by this worker.**
`driver.mjs` sketch (rcv lane subset, copied conversions from `G/driver.mjs:50-57,171-208`)
threads fixture rows; **UNRUN.** Expected values in `s06_trace_rcv.jsonl` are
oracle-derived (§4), each row carries `source` citing its G predecessor.

Risks for coordinator: Bend alias/typed-wrapper syntax slips (mitigated: every callee
signature copied from `receive_discovery.bend` lines cited in §2); fixture `source`
required non-empty per `G/check.py:99-100` pattern.

## 7. Proposed `library.bend` exposure (coordinator-owned; NOT applied)

Cap 1010 already exists — **do not add a second BRC-155 cap.** Minimal additions:
1. Five signature-pinning examples from `G/proposed_library_export.txt:17-30`
   (`example_receive_discovery_counter/allocate/discover/adopt/recover`), alias already
   matches landed import (`library.bend:87`). No registry change.
2. Optional: `import ./pkgs/wallet/chain_state.bend as Chain` + extend cap-1008 note
   (M3), **or** new cap **1012** if coordinator prefers a registry row. Collision check:
   codes in use = 1–39 and 1001–1011 (`library.bend:142-191`); **1012 is next free**
   (1011 taken at `:191` — the G proposal's "1011 next free" is stale). Recommend (1)
   alone for S06; defer (2) to coordinator.
3. No new composed transition (M4) in S06.

## 8. S07 opcode proposal + host contract (S07/S08)

Existing wallet opcodes: `wallet_bridge.bend` `wallet_eval:3471-3486` —
32 BRC43, 33/34 BRC77 sign/verify, 35/36 BRC78 enc/dec, 37 create, 38 sign, 39 abort,
40 internalize, 41 list-outputs, 42 create-sparse, 43 internalize-sparse, 44 observe-mined,
45 reconcile, 46 balance, 47 nosend (subops 0–20, `op_nosend:3249-3272`), 48 color207,
49 page, 50 list-actions, 51 atomic-subject, 52/53 page variants, 54 wire100, 55 relinquish,
56 certificates. Fallback = `[7]` UNSUPPORTED (`dispatch_wallet.chain:3280`).

Collision evidence for **57+ free**: `protocol.h:45-64` enum ends
`OP_WALLET_CERTIFICATE = 56` (range guard `:131` must be extended by S07);
`capabilities.json:89` wallet list ends at 56 (note: 49–53 present in Bend/protocol.h but
absent from capabilities.json — coordinator reconciles); `bridge.bend` consumer ops 1–30
all used (`capabilities.json:65`; dispatch `bridge.bend:1928-1929`), 31 unused — **do not
use 31** (wallet namespace starts at 32). Grep `57` in `wallet_worker.c`: none.

Proposed (minimum, from `G/proposed_library_export.txt:38-45`, renumbered):
- **57 `OP_WALLET_RECEIVE_DISCOVER`** `[state_blob, index_u64le, outpoint_blob, ingestion_u8] → ok(candidate_blob)`
- **58 `OP_WALLET_RECEIVE_ADOPT`** `[candidate_blob, live_blob, saved_u8] → ok(state_blob)`
- **59 `OP_WALLET_RECEIVE_ALLOCATE`** `[state_blob] → ok(disc_u8, index_u64le?, next_state_blob)` (exhausted ⇒ discriminator, not error status)
- **60 `OP_WALLET_RECEIVE_UNSEE`** `[state_blob, index_u64le, outpoint_blob] → ok(state_blob)`
- 61/62 reserved: receive decide/finish (`DiscoverySourceState` lane) if S07 wants row 11–13 covered.

Host MUST persist **atomically in one save/CAS** (BRC-155:93): (a) WST1 wallet state,
(b) `ReceiptState` blob, (c) index→{address,keyID,createdAt,amount,label,expiresAt}
metadata (M5). Ordering: `candidate = pure transition(committed snapshot)` →
`internalize via OP40` (only its success supplies `InternalizedDurably`) →
`persist(candidate WST1+receipt+metadata)` → `live = adopt_*(saved_ok, candidate, live)`.
Failed save ⇒ live unchanged, retry recomputes from live; crash between OP40-durable and
receipt-save replays outpoint — safe only because OP40 internalize is idempotent per
outpoint (`actions100:1166-1176`, BRC-155:58). Serialize mutating ops per instance
(:99); single-writer/CAS across instances (:101-105); copy-isolate load/save (:95).

## 9. Acceptance commands (coordinator only, via agent_job; UNRUN by Worker C)

```bash
wsl.exe -e bash scripts/agent_job.sh doctor   # from PowerShell, once
bash scripts/agent_job.sh job -- bend conformance/core-wave-8/S06/s06_trace_runner.bend --check-only
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-8/S06/s06_trace_runner.bend
# ARTIFACT = .artifact from returned plan JSON (compare G/check.py:46-69)
bash scripts/agent_job.sh job -- node conformance/core-wave-8/S06/driver.mjs "$ARTIFACT" conformance/core-wave-8/S06/s06_trace_rcv.jsonl
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/G/check.py          # regression: G01/G02/G03/G03-rcv/G04 + self-test
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/G/check.py --consumer <artifacts-dir>  # G06 credit lane (7000, wrong-sender) if artifacts built
```
Negative controls required: mutate one `expected.value` in `s06_trace_rcv.jsonl` (e.g. step 04)
→ driver must FAIL that ID (pattern `G/check.py:104-122`); mutate step-08 expected seen hex
→ FAIL on `w8-s06-08-unsee-reorg`. Altered-expectation on G01-01/G01-17 equivalents via G lane.
