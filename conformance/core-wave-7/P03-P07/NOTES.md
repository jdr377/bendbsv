# Wave 7 static audit · P03 / P05 / P06 / P07

Scope: EMBER-SWEEP-7 P03 (`planning/brc-reviews/EMBER-SWEEP-7.md:66-68`), P05
(`:76-78`), P06 (`:80-82`), P07 (`:84-86`); AGENTS.md read in full. Method:
source inspection only — no bend/proof/verify/--verdict run by this worker
(the one command executed was `python scripts/audit_library_graph.py` for
P05 import-graph evidence; result quoted where used).

**Baseline caveat (load-bearing for P03):** HEAD is
`ae6a2804e2ef923522f2847eb83f843d6fd8dc34` ("Plan Wave 7…"), but the working
tree is dirty: `LAWS.bend` +36/−1, `PROOF.bend` +21/−2 (the seven uncommitted
`bsv_w6b_` laws, EMBER-SWEEP-7 `:34,62-64`), plus
`conformance/inscriptions_contract_runner.bend` (P01 lane, not this audit).
Below, "HEAD" means committed `ae6a280`; "WT" means working tree. Findings
that differ between the two are marked explicitly. The tree was being edited
concurrently by sibling lanes during this audit (WT `LAWS.bend`/`PROOF.bend`
line numbers drifted by a few lines between first and last read); law-name
anchors are authoritative, line numbers are as-read — re-grep before acting.

Evidence tiers are kept separate per AGENTS.md §4: a law *name present in
LAWS.bend with a PROOF.bend counterpart* is reported as landed; fixture-only
coverage is reported as vectors tier, never as a general proof.

---

## P03 · Integrate outstanding proofs

### A — `conformance/core-wave-6/A/PROPOSED_LAWS.md` → largely LANDED in HEAD (commit `3df4648`)

Landed (LAWS.bend / PROOF.bend / ledger `planning/LEGACY-LAW-SCOPE.md:570-574`):

- Corrected signing trio: quantified frozen law now threads
  `now/expiry_epoch/candidate/durable` (`LAWS.bend:6321-6337`, proof
  `PROOF.bend:12156`); changed-txid (`LAWS.bend:6296-6297`, `PROOF.bend:12153`);
  short-presented (`LAWS.bend:6349-6350`, `PROOF.bend:12165`). Ledger `:570`.
- Corrected permissions quartet + §5 mechanical threading (proposal §5,
  `A/PROPOSED_LAWS.md:133-148`): approval-event grant (`LAWS.bend:7400-7401`),
  `fresh_event_origin_imp` (`:7429-7434`), wrong-originator (`:7436-7445`),
  `find_event_step_ignores_other` restated on `fresh_event_hit2` (`:7447-7457`),
  `find_event_go_…` (`:7459-7465`), and the seven §5 laws (`:7467-7472`,
  `:7474-7484`, `:7486-7499`, `:7526-7534`, `:7536-7546`, `:7548-7559`,
  `unknown_extension_always_rejected` `:7594-7603`; proofs `PROOF.bend:5144-5214`,
  `:5357`). Ledger `:571`.
- Added six: `signing_expired/superseded/authority_unavailable/current_permitted`
  (`LAWS.bend:6353-6366`, proofs `PROOF.bend:12185-12194`) and
  `wrong_method_event_ignored` / `empty_nonce_event_ignored`
  (`LAWS.bend:7405-7411`, proofs `PROOF.bend:5149-5152`). Ledger `:573-574`.
- Library example updated as proposed (`library.bend:279-280`).

Remaining (tractable):

- `bsv_plan_cat_spend_policy_destcaps_present_min_allowed`
  (`A/PROPOSED_LAWS.md:99-110`): **absent** from LAWS.bend, PROOF.bend and the
  ledger (no `destcaps_present`/`present_min` match anywhere). Production
  present-only logic exists (`pkgs/protocols/spend_policy.bend:3077-3117`,
  `present_dest_caps`); A03 post-fix disposition is recorded at
  `A/TRACE.md:133-136`. This is a closed `{==}` law over a constructible
  envelope record — tractable for the integrator. Note the proposed
  over-cap neighbour also has no existing LAWS.bend counterpart (no
  "over per-destination cap" law found), so both halves are owed.

### B — `conformance/core-wave-6/B/PROPOSED-LAWS.md` → 7 in WT only, 11 named remain

18 named laws proposed (`B/PROPOSED-LAWS.md:14-23` BRC-125 ×3, `:33-46`
BRC-202 ×5, `:56-63` BRC-370 ×3, `:75-82` CHIRP ×3, `:99-103` BRC-117 ×2,
`:137-141` BRC-56 ×2).

- HEAD: **zero** `bsv_w6b_` laws (verified via `git show HEAD:LAWS.bend`).
- WT (uncommitted, the P02 seven): CHIRP ×3 (`LAWS.bend:8780-8790`), dest
  19/21 (`:8792-8798`), `brc56_minimal` ×2 (`:8800-8805`); proofs
  `PROOF.bend:6452-6472`. Production symbols behind them:
  `pkgs/protocols/resolution.bend:1791` (`chirp_uri_ok`),
  `pkgs/protocols/proof_tokens.bend:134` (`indexing_mint_claim_valid`),
  `pkgs/wallet/interface100.bend:3731` (`brc56_minimal`).
- Remaining, neither in HEAD nor WT: BRC-125 ×3, BRC-202 ×5, BRC-370 ×3 —
  plus the unnamed compositional `grant_check` Case-B law
  (`B/PROPOSED-LAWS.md:66-70`). **Tractability warning:** these traverse full
  curve decompression; the sibling closed curve laws were cut off at 120s in
  Wave 6 and are dispositioned MOVE-TO-FIXTURE by EMBER-SWEEP-7 P01
  (`:48-59`). Do not assume they are cheap `{==}` lifts; fixture route per
  AGENTS.md §3.3 is the documented alternative. B04b quantified `hlen` law is
  proposal-sketch only (`:111-126`, explicitly "NOT recommended" as closed
  laws).
- Pre-existing laws these corrections must not break: peerpay set
  (`LAWS.bend:8765-8771`), CHIRP ok (`:8073-8074`), legacy DID set (`:9768-9774`).

### C — `conformance/core-wave-6/C/proposed_laws.md` → 0/6 landed; two tractable now

No `bsv_w6c_brc12_*` name in HEAD or WT LAWS/PROOF.

- **Tractable immediately:** `frame_header_44` and `encode_frame_length` —
  proofs already exist as module helpers in
  `pkgs/transactions/tx_frame_proofs.bend:50-58` and `:60-81` (proposal
  `C/proposed_laws.md:19-25` says "proofs can be lifted from that file").
- **Tractable with premise fix:** `declared_max_resource` / `bad_magic`
  (`C/proposed_laws.md:94-109`) — proposal caveat `:112-114` requires
  `bytes_ok(rest)` premises or `BadByte` fires first.
- **Open:** `decode_sound` / `roundtrip` (`:51-76`) — needs a `bytes_eq`
  reflexivity lemma the proposal itself flags as "not yet proved locally"
  (`:79-86`), plus Cursor split lemmas. Keep explicitly open per
  EMBER-SWEEP-7 P03.

### D — `conformance/core-wave-6/D/proposed_laws.bend` → 0/8 landed

No `w6d_brc16_*` name in HEAD or WT. (Discrepancy: `D/integrator_notes.md:19-22`
says "six laws"; the proposal file actually lists **eight** names.)

- **Tractable-as-closed:** payload-layout-sevens, pinned mainnet encode/decode,
  pinned testnet encode, checksum-mutation, network-mismatch
  (`D/proposed_laws.bend:51-74`). These are single-input `{==}` laws —
  evidence for those inputs only per AGENTS.md §3.5; integrator may prefer
  fixtures (53-row vectors already exist, `D/proposed_laws.bend:10-12`).
- **Open:** quantified `address_roundtrip` / `script_address_agrees`
  (`:29-45`) — blocked on radix-conversion injectivity over the 25-byte
  payload (`:16-19`). Local helpers prove only slices/leading-zero facts
  (`pkgs/script/address_proofs.bend:17-43`). Do not retire to turn a gate green.

### E — `conformance/core-wave-6/E/NOTES.md` + `proposed_proofs.bend` → production landed, laws 0; E05 open

Production code from E01–E04/E06 **is** in HEAD: checked encode entry beside
`encode_bump_trusted` (`pkgs/merkle/bump_wire.bend:681,693`), exact-U64
`u64_decimal` (`:887-892`), `json_to_bump` (`:1783-1784`). But **no**
`bsv_w6e_bump_*` law and no `odd_tail_*` def is in LAWS.bend/PROOF.bend
(grep zero); they exist only in `E/proposed_proofs.bend:22-41`.

Proposed dispositions (`E/NOTES.md:204-226`): (1) five quantified
`encode_rejects_*` laws — sketched, no verbatim text; (2) quantified
`json_u64_decimal_exact` — sketched; (3) `json_roundtrip` — explicitly
proof-OPEN, vectors only (`:217-219`); (4) tree odd-tail `{==}` lemmas —
**tractable lifts** from `proposed_proofs.bend:22-35` (closed-shape, §3.5);
(5) E05 pair — do not add yet.

**E05 stuck goals (verbatim, preserved — EMBER-SWEEP-7 P03 requires keeping
these explicitly open):**

1. BUMP width-3 odd-tail validate-fold (`E/NOTES.md:125-135`,
   `E/proposed_proofs.bend:47-75`). Naive `{==}` reduces everywhere except the
   first leaf-ingestion check, stuck at
   `BV.leaf_level.go(…, BV.leaf_step.go(BV.leaf_to_node.hash(…, Bool.and(Bool.and(count_at_least(32n,a), rest_is_nil(drop_n(32n,a))), bytes_ok.go(a, True{})))))`.
   Remaining work: `Bool.and` congruence rewrites for the ten variable-hash
   checks through `leaf_to_node.hash → leaf_step.go → leaf_level.go →
   seed_of/onel/shape`, plus a `Hash.hash256` length/byte lemma.
2. Merge idempotence (`E/NOTES.md:136-144`, `E/proposed_proofs.bend:77-101`).
   Stuck at
   `BO.merge_leaves.go([], [l], [], l, U64.cmp_u64(offset_of(l), offset_of(l)), EqInfo{eq_flag.go(…), list_eq(hash,hash,True), …})`.
   Needs cmp reflexivity, `list_eq(x,x)` by induction, 3-way flag split, and
   sortedness preservation. The conditional law that consumes this as a
   premise is already in HEAD at `LAWS.bend:2074-2088` (`merged` premise
   `:2084-2085`); the tree-level induction it complements is at `:4869-4871`.

**w3-i12-15 status: correction LANDED in HEAD** (commit `9f94d9f`). The pinned
domain (offset 2^32 bump-json) is unchanged; the row now expects the exact
U64 JSON output `{"blockHeight":100,"path":[[{"offset":4294967296,…}]]}` with
a supersession note in its `source` field
(`conformance/core-sweep-3/I/W3-I12.jsonl:15`); the old `Wire:Unsupported`
expectation is gone. Neighbours intact: `w3-i12-13/14` JSON rows (`:13-14`);
carry/max coverage in `conformance/core-wave-6/E/W6-E02.jsonl:1-18`
(252/253, 65535/65536, 2^32−1, 2^32, 2^64−1 for both fields; tojson max at
`:17-18`); malformed/overflow parse-back neighbours in `W6-E03.jsonl`
(`W6-E03-overflow-offset/blockheight`, 2^64 rejected — `E/NOTES.md:68-71`).
Residual for the integrator: none on this row itself; the E05 general
round-trip proof (item 3 above) remains the open obligation behind it.

### F — `conformance/core-wave-6/F/proposed_laws.bend` → 9/10 landed in HEAD

Landed in commit `3df4648` (ledger `planning/LEGACY-LAW-SCOPE.md:572,575`):

- Corrected `bsv_plan_beef_atomic_missing_subject` via checked serializer
  (`LAWS.bend:2319-2320`, helper `pkgs/transactions/atomic_beef.bend:868-883`,
  proof `PROOF.bend:1455`).
- Added: txidonly 31 (`LAWS.bend:2324`), 33 (`:2329`), bad-bump-index (`:2334`),
  atomic subject short (`:2339`)/long (`:2344`), atomic parse trailing (`:2349`),
  quantified terminal-step done (`:2354`)/fail (`:2360`); proofs `:1460-1482`.

Remaining (the only F gap): quantified `w6f_beef_ser_txidonly_roundtrip_iff`
(`F/proposed_laws.bend:80-86`) — its helper `txidonly32_roundtrip_ok` exists
only in the proposal comments (`:19-36`); grep finds it in neither `pkgs/` nor
LAWS.bend. Needs helper + proof, so it is **not** a lift. F01 CLI dispatch
carries no new law by design (`F/proposed_laws.bend:117-123`).

### G — `conformance/core-wave-6/G/proposed_library_export.txt` §5 → 0 landed as laws

Production fixes landed (`8cd260a`): literal-text `wallet_payment_ok`
(`pkgs/wallet/interface100.bend:2519-2529`) and the pure transitions
(`pkgs/protocols/receive_discovery.bend:415,422,460,479,547,566,592,636,639,646`).
But none of the unnamed §5 candidate laws (`G/proposed_library_export.txt:55-66`)
is in LAWS.bend: no closed non-Base64 `wallet_payment_ok` law, no
empty/>800-byte law, no `allocate_next`-at-max (`IndexExhausted`,
`receive_discovery.bend:467,475`) law, no `adopt_receipt(False{})` law.
The quantified retry form is **already partly pre-existing**:
`discover`/`finish_delivery` failure laws at `LAWS.bend:15991-16014`;
G's requested extension to adopt/prune is the open part. Tractable closed
laws; each needs its ledger row when adopted (proposal `:66`).

### H — `conformance/core-wave-6/H/proposed-laws.txt` → 0/5 landed; corrections unapplied

No `bsv_h1wa10_*` law in HEAD/WT; no ledger row. The five proposed laws
(suffix padded/unpadded, fresh boundary/stale, base-gate-rejected,
`H/proposed-laws.txt:11-33`) are tractable closed/quantified checkpoints
**after** the literal fix the proposal itself flags (`:40-44` — the sketched
`U64{1719530000000,0}` must become a lo/hi pair, or use small times).

The two CORRECTED classifications (`H/proposed-laws.txt:52-60`) are also not
applied: `bsv_plan_cat_http402_x402_settlement_grant` still carries the
generic closed-vector comment (`LAWS.bend:8913-8915`, no LOCAL-SHAPE-ONLY
note), and `bsv_plan_proto_pay_swaps_http402_bad_gate_rejected`
(`LAWS.bend:15696-15705`) is still commented as the BRC-166 fail-closed gate
while its statement guards only the optional signed profile
(`verify_p2pkh402_signed_payment.gate`, `:15703`).

---

## P05 · Production exposure for B/C/D

Reference model: `library.bend:91-94` (callers reach items through the
aliases imported by `library.bend` itself); audit script result: transitive
closure 91 modules, forbidden set absent, all imports resolve (exit 0).

### B parsers — NOT on the library surface

`library.bend:1-79` imports none of `pay_identifiers`, `identity_discovery`,
`resolution`, `relay`, `proof_tokens` — B's own exposure note stands
(`B/PROPOSED-LAWS.md:150-154`). No capability descriptor for any of them in
`library.bend:129-175`, and no consumer-bridge op (grep over
`adapters/consumer/` for chirp/peerpay/did/indexing: zero hits).
Two precision notes:

- `pay_identifiers.bend` *is* in the transitive closure
  (`spend_policy.bend:18 → private_remittance.bend:5 → pay_identifiers`),
  but has no `Library.*` alias, so it is not part of the public surface.
- `brc56_minimal` **is** reachable today via `Interface100`
  (`library.bend:62`, `interface100.bend:3731`) — the only B symbol with a
  production caller path. The corrected curve parsers
  (`pay_identifiers.bend:1422`, `identity_discovery.bend:1411`) and
  `chirp_uri_ok` (`resolution.bend:1791`) / `indexing_mint_claim_valid`
  (`proof_tokens.bend:134`) remain runner-only.

### C BRC-12 frame codec — pure Bend yes; library no; consumer op missing

Codec exists and is complete at the pure layer:
`pkgs/transactions/tx_frame.bend:515` (`decode_frame_exact`), `:520`
(`frame_header`), `:524` (`encode_frame`), `:541` (`encode_frame_raw`).
But: `library.bend` imports only `TxBytes` (`:49`); capability 1001
(`:167`) still names "TxBytes" only. And the production consumer bridge has
**no frame op**: `adapters/consumer/bridge.bend` imports `Tx` (`:24`), not
the frame module; grep for `tx_frame|TxFrame|frame_exact` over
`adapters/consumer/` returns zero hits. What exists today is track-local
only — driver `conformance/core-wave-6/C/frame_driver.bend:78-94` (modes
0=exact, 1=stream, 2=encode-raw, `:8-15`), its own `consumer.mjs`/`worker.c`,
74 frozen cases (`C/README.md:37-54`).

Missing production subop (integrator spec, `C/README.md:59-66`): new op after
29 with exact-vs-stream modes mirroring `frame_driver.bend`, checked lengths,
explicit errors, JS+C declarations. **Code collision to resolve first:** the
proposal's status codes 42–46 are no longer free — D took 43/44/45
(`bridge.bend:68-70`, `bendbsv.h:70-72`). New frame codes must be allocated
≥46 (or remapped) consistently across `bridge.bend`, `protocol.h`
domain-status whitelist (`:168-173` pattern), `worker.c` field-count gate,
`host.c`, `bendbsv.h`, `consumer.mjs`/`consumer.d.ts`,
`capabilities.json`/`CAPABILITIES.md`. Raw-tx inspection (`inspectRawTx`,
bridge OP 1 at `bridge.bend:155`) is **not** a substitute: feeding a frame
to it returns `too-long` (`C/README.md:9`).

### D BRC-16 address conversion — consumer YES, library NO

- Library: **not exposed**. No `address.bend` import (cf. `library.bend:32-33`
  Templates only), capability 5 (`:135`) still reads "Templates; …" with no
  Base58Check mention, and no `example_p2pkh_address_*` defs. Integrator item
  1 of `D/integrator_notes.md:13-18` is undone.
- Consumer bridge: **fully wired** (D track work landed, `f280f1b`):
  subops 4–7 in `bridge.bend:705-807` (encode/decode-requested/decode-detect/
  script→address; error map `:711-726`, statuses 43/44/45 `:68-70`); JS
  `consumer.mjs:628-680` + types `consumer.d.ts:238-240`; C `host.c:1336-1406`
  and one-shot/session wrappers `:2173-2178`, `:2374-2379`, declarations
  `bendbsv.h:463-474,919-932`; status constants `bendbsv.h:70-72`; whitelist
  `protocol.h:168-173`; worker gate `worker.c:33`.
- Docs lag (integrator item 3 half-done): `capabilities.json:78` C-symbol list
  still omits `bendbsv_p2pkh_address_*` / `…_locking_script_to_address`;
  `CAPABILITIES.md:45` P2PKH row and `README.md:23` omit the address
  functions. Code is ahead of its registry rows.

For contrast, E's BUMP entries *are* library-reachable (`library.bend:38-40`,
capability 15 `:145`) — but the consumer bridge exposes no BUMP op at all
(`E/NOTES.md:157-159`, still true against `adapters/consumer/` grep).

---

## P06 · BRC-155 transitions (G05) — pure yes; library no; consumer no

**Not exposed on either production surface.** Evidence:

- Library: no `receive_discovery` import in `library.bend:1-79`; proposed
  capability 1011 (`G/proposed_library_export.txt:10-13`) absent (descriptor
  list ends at code 1008, `library.bend:174`); proposed signature examples
  (`:17-30`) absent.
- Consumer: no `OP_WALLET_RECEIVE_*` op (`G/proposed_library_export.txt:38-47`
  is still a sketch). Grep over all of `adapters/consumer/` for
  `ReceiveDiscovery|adopt_receipt|allocate_next|OP_WALLET_RECEIVE` returns
  zero hits; `wallet_bridge.bend` imports no receive-discovery module and
  its only `discover` is Color207's (`:3353`); `wallet.mjs`/`wallet.d.ts`
  expose no receive/adopt/allocate functions. G's own gap note stands
  (`G/README.md:75-82`).
- What exists is the pure layer, complete:
  `pkgs/protocols/receive_discovery.bend` — `decide/commit/finish_delivery`
  (`:322,336,343`), `discover` (`:415`), `unsee` (`:422`), `counter` (`:460`),
  `allocate_next` (`:479`), `prune_state` (`:547`), `deep_resurrect` (`:566`),
  `deep_scan_range` (`:592`), `recover_full` (`:636`), `adopt_receipt`/
  `adopt_delivery` save-then-adopt gates (`:639,646`).
- What *is* production-reachable from G is the BRC-29 half, not BRC-155:
  `wallet_payment_ok` literal-text rule (`interface100.bend:2519-2529`) via
  `Interface100` (`library.bend:62`, capability 1008 `:174`) and the wallet
  bridge's `internalizeAction` (`wallet.mjs:654`). That path has no
  ReceiptState persistence, no candidate→persist→adopt sequencing in the
  host, and no unsee/reorg entry point.
- Track-local only: `conformance/core-wave-6/G/driver.mjs` rcv lane and the
  G06 C/JS trace (`G/README.md:80-90`) drive the pure transitions from JSON
  snapshots — they are not the production adapters.

Consequence for EMBER-SWEEP-7 P06: the synthetic receive→spend corpus still
needs to run through production interfaces (library alias once added, plus
bridge ops with host save/load), including failed-save (`adopt_*(False{})`
returns live state), failed-ingestion retry (pure laws exist,
`LAWS.bend:15991-16014`), reorg `unsee`, wrong-peer (BRC-29 `check_output`),
and the non-Base64 derivation-text example. Until the bridge ops land, there
is no production double-credit protection to audit in the hosts — JS/C
wallets reimplement or skip seen-state (`G/README.md:75-77`), and no
synthetic success should be claimed on the missing-dependency paths
(host duties enumerated at `G/README.md:55-71`).

---

## P07 · Signer/payment audit — evidence pointers (not a re-audit)

Pointers only; each item names the production symbol, the law/fixture
evidence, and the residual the independent audit must still check.
Original failures are preserved at the cited locations; nothing here
enables unattended signing or live payments.

### A — event binding, freeze, dest caps, durable state, offline caller

| Audit item | Production evidence | Law/fixture evidence | Residual / pointer |
|---|---|---|---|
| Event nonce + method binding | `ApprovalEvent{originator, approved, op, method, nonce}` (`permissions.bend:307`); `nonce_present`/`event_nonce_ok` (`:690-698`); method+nonce+op conjunction in `fresh_event_pick` (`:763`); `fresh_event_hit2` (`:775`) | `LAWS.bend:7405-7411` (wrong-method, empty-nonce); proofs `PROOF.bend:5149-5152`; trace `A/TRACE.md:18-31,128-132` | **Single-use nonce consumption is host duty, not Bend state** (`permissions.bend:301-303` comment; `A/TRACE.md:130-132`) — replay-after-grant-replacement must be audited in the host, incl. sibling fixes (`A/TRACE.md:12,124-127`; sibling is outside this repo) |
| Absence of approval provider | Bend consumes supplied events only (`decide_wallet_perm`, `permissions.bend:1061`); in-tree JS host takes a caller-supplied `permission` string defaulting to `'authorized'` (`wallet.mjs:536,540`) — it is **not** an approval provider and must not be read as one | RED record: sibling default-approve (`A/TRACE.md:11-12`), fix disposition (`:124-127`) | Audit must confirm no production path manufactures an `ApprovalEvent` without a user decision; the sibling `WalletRuntime` default is the named hazard |
| Freeze between authorization and signing | `signing_authorization` re-checks in order frozen → expiry → authority (`spend_policy.bend:3224,3217,3206`), entry `:3243` (draft variant `:3248`) | `LAWS.bend:6321-6337` (frozen wins), `:6353-6366` (expired/superseded/unavailable/permitted); proofs `PROOF.bend:12156,12185-12194` | Denied attempts are pure; rollback-by-seq releases inputs — caller composition evidence is the offline caller below, not deployment |
| Partial destination-cap coverage | Present-only projection `present_dest_caps` (`spend_policy.bend:3077-3117`); global-min projection retained for envelope binding (`:2543-2547` comment) | **No law** (P03-A above); base RED + post-fix disposition `A/TRACE.md:57-65,133-140`; altered-input substitution remains a documented host-attestation gap (`A/TRACE.md:66-70,137-140`; `spend_policy.bend:3257-3269` per `A/cases.json:29`) | Partial coverage is the finding: dest-cap law owed, input-attestation sub-point open |
| Unavailable durable state | `DurableRevisionUnavailable{}` arm of the signing gate (`spend_policy.bend:3217-3248`) | `LAWS.bend:6361-6362`; `PROOF.bend:12191` | Fail-closed at signing (was reserve-only on base, `A/TRACE.md:77-79`) |
| Offline caller ≠ deployment | `conformance/core-wave-6/A/autonomous_caller.bend:6-17` — compiled Bend caller, signs/broadcasts nothing, envelope built via test-support `envelope_with_policy` | `A/TRACE.md:111-120` (no in-tree production caller; grep: `reserve_draft_spend` appears only in library examples `library.bend:276-277`, spend_policy internals, conformance drivers) and `:147-150` (A06 PARTIAL by design) | Deployment gap stays open; do not close the Bead on the offline caller |

### F — V1/Atomic dispatch and exact serialization boundaries

| Audit item | Production evidence | Evidence pointer |
|---|---|---|
| V1 vs V2 version dispatch | CLI: `cli/verify_core.bend:258` (`graph_verify_v1`), `:262` (dispatch by first four bytes, V1 `0100beef`); `project_v1`/`graph_verify_v1` at `pkgs/transactions/beef_validate.bend:595-600` | Card F01 (`F/README.md:14`): genuine V1+V2+Atomic controls, unknown/short versions, forward reference; fixtures `conformance/core-wave-6/F/cli_fixtures.jsonl` |
| Atomic subject/parse diagnostics | `atomic_parse.version` V1/V2 split (`atomic_beef.bend:409-446`) | Card F03 (`F/README.md:16`): widths, Trailing/Truncated/BadPrefix/Inner, MissingSubject |
| Exact serialization (checked paths) | `serialize_v2` returns `Result` (`beef_wire.bend:1426`, checked fold `:1259-1339`); `atomic_serialize` returns `Result` (`atomic_beef.bend:479`) | Laws `LAWS.bend:2324-2362`; proofs `PROOF.bend:1460-1482` |
| Exact serialization (unchecked residue) | **V1 `serialize` returns raw bytes** (`beef_wire.bend:547`) and encodes BUMPs via `encode_bump_trusted` (`:540`); V2 checked path also trusts bump bytes only after parse (`:1295-1298`) | Audit pointer: E06 gap 2 (`E/NOTES.md:160-162`) — V1 serializer rejection is the open boundary; do not generalize the V2/Atomic laws to V1 |
| Round-trip completeness | — | Missing `txidonly_roundtrip_iff` (P03-F) is the one quantified serialization obligation still open |

### H — raw-time vs Base64(time), replay/freshness, base BRC-166 rules

| Audit item | Production evidence | Evidence pointer / residual |
|---|---|---|
| Suffix = Base64(time), not raw time | `simple402_time_suffix` (`http402.bend:820`) feeding `verify_simple402_payment.suffix/vout_hi` (`:884-891`), entry `:938`; key binding `server_bound/sender_bound` (`:861,865`) | RED on base preserved at `H/README.md:47-60` (retained runner passed with raw-time derivation; spec-conforming input failed); fixtures `W6-H01/H02` (`H/README.md:33-37`). Proposed laws unlanded (P03-H) |
| Replay / freshness | `simple402_time_fresh` ±30s vs host `now_ms` (`http402.bend:838-843`); `isMerge` refusal in `replay/fresh/bound` chain (`:909-925`) | Fixtures `W6-H04` (`H/README.md:40-41`). Authenticity of host `now_ms`/`isMerge`/`ChainView` remains adapter duty (`H/README.md:113-115`) — freshness is only as good as the supplied clock |
| Base BRC-166 has no detached signature | Base verifier `verify_p2pkh402_payment` (`http402.bend:993`, gate `:988`) over wire fields alone; signed profile is a *separate* composition `verify_p2pkh402_signed_payment` = base + DER (`:1009-1022`) | Fixtures `W6-H03` (`H/README.md:38-39`); the surviving quantified gate law still sits on the signed entry (`LAWS.bend:15697-15705`) — classification correction owed (P03-H) |
| x402 = local shape only | `x402_settlement_decision` echoes a caller-supplied `EvidenceVerified` tag | Law `LAWS.bend:8914-8915` (generic comment); **unapplied corrections**: `planning/requirements/http402.md:38` still "IMPLEMENTED (evidence gate)"; `planning/capability-evidence.json:11612` (cl-120) and `:11667-11711` (cl-121, stale clause/assumptions/evidence) predate `H/proposed-docs.md:8-80` |
| Consumers vs real typed inputs | **No production consumer**: `http402.bend` is not imported by `library.bend` (grep zero) and has no bridge op | Only typed-input evidence is the retained runner `conformance/payments_swaps_real_runner.bend` + `H/driver.mjs` transcripts (`H/README.md:31,92-99`); H06 wrong-recipient controls at `:44-45`. P07 recheck against C/JS consumers is therefore BLOCKED-on-exposure, same shape as P06 |

---

## Summary for the integrator (next independent actions, P03/P05/P06/P07)

1. **P03 tractable lifts:** C `header_44`/`encode_length` (proofs exist in
   `tx_frame_proofs.bend:50-81`); C magic/resource checkpoints with
   `bytes_ok` premises; D closed pinned laws (or fixtures per §3.5); E
   tree odd-tail `{==}` lemmas (`proposed_proofs.bend:22-35`); F helper +
   `txidonly_roundtrip_iff`; G closed §5 laws; H five laws after literal fix;
   A `destcaps_present_min` law. Keep open: C decode sound/roundtrip, D
   quantified roundtrips, E05 both stuck goals, E json round-trip proof.
2. **P02 first:** commit or disposition the seven WT `bsv_w6b_` laws — every
   HEAD-based count above moves once they land.
3. **P05:** add library imports/capability rows for B parsers, `TxFrame`,
   `Address` (D item 1), and amend capability-15 note for E; build the C
   production frame op with **reassigned** status codes (43–45 are D's);
   finish D registry rows (`capabilities.json:78`, `CAPABILITIES.md:45`,
   `README.md:23`).
4. **P06:** land G's proposed library export + `OP_WALLET_RECEIVE_*` bridge
   ops, then run the receive→spend corpus (failed save/ingestion, retry,
   reorg-unsee, wrong peer, non-Base64 example) through the production
   hosts — this is the gating item for any double-credit claim.
5. **P07:** audit against the pointers above; unresolved-by-design hosts
   duties (nonce single-use, approval authenticity, clock/`isMerge`
   authenticity, input attestation) must stay labelled as such, and the
   H doc/evidence corrections (`proposed-docs.md`) applied before any
   capability claim is refreshed.
