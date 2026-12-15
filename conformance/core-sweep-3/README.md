# Core sweep 3 · Bend decisions, state and independent evidence

144 cards (`W3-A01`…`W3-L12`, explicit list in `cards.json`), 1,636
scenarios. Schema and per-track registers live in `schema.json` and
`registers/<track>.json`. Expectations were frozen before Bend runs
from pinned BRC text and independent Python oracles; observed outcomes
are recorded separately in the registers.

## Running

```sh
python -B conformance/check_core_wave3.py --validate
python -B conformance/check_core_wave3.py --self-test
python -B conformance/check_core_wave3.py --example
python -B conformance/check_core_wave3.py --track A   # one track; limited scope
python -B conformance/check_core_wave3.py             # baselines + all tracks
```

Dependencies: Python 3.10+ (stdlib), Node, pinned Bend 2.0.41 through
`scripts/conformance.py` (delegates to WSL2 on Windows). The default
run executes the retained baselines once (`check_core_sweeps.py`:
42 pilot + 240 sweep-2 cases; `check_coin_reservations.py`: 91 cases),
then every wave-3 track serially, preparing each Bend entry once.
It writes a machine-readable receipt to
`.scratch/check_core_wave3/receipt.json` (outside the tracked tree)
and exits nonzero while any card is RED, BLOCKED, HOST_ONLY, or
SPEC_CONFLICT. `--self-test` covers removed card/row, duplicate ID,
changed expectation, altered state, changed clause pin, swapped
method, stale artifact, truncated/premature output, unexpected skip,
and crash-as-denial, on temporary copies only.

## Card map

| Track | Domain | Cards | Scenarios |
|---|---|---:|---:|
| A | BRC-42 independent derivation (published-anchored Python oracle) | A01–A12 | 165 |
| B | BRC-43 invoice identity via real constructors (thin adapter) | B01–B12 | 124 |
| C | BRC-44/213 application restrictions (interface lanes) | C01–C12 | 130 |
| D | BRC-73/116 authorization (engine_policy) | D01–D12 | 148 |
| E | BRC-100 creation/signing lifecycle (trace adapter) | E01–E12 | 125 |
| F | BRC-100 output ownership/history returned rows | F01–F12 | 142 |
| G | BRC-181 spend authorization (native per-card runners) | G01–G12 | 140 |
| H | BRC-29/155 receipts (interface + receive-discovery lanes) | H01–H12 | 128 |
| I | BRC-74 BUMP structure/operations (native bump runner) | I01–I12 | 158 |
| J | BRC-62/95/96 packages (thin beef runner) | J01–J12 | 147 |
| K | Proof-to-header binding/chain trust (spv + header lanes) | K01–K12 | 129 |
| L | BRC-67 payment verification/receipt binding (spv lane) | L01–L12 | 100 |

Clause-level pins, symbols, routes, bounds and assumptions per card
are in `registers/<track>.json`. Bounded domains are finite and
reported per card (e.g. D03 exhausts grant×request peer 4×4; I01
exhausts CompactSize transitions; G11 uses small U64-boundary values).
Costly crypto uses small representative sets anchored to published
vectors, never search over HMAC preimages.

## Results at integration

Wave 3 (at `114a8b8`): 138 GREEN · 1 RED · 3 BLOCKED · 1 SPEC_CONFLICT ·
1 HOST_ONLY over 1,636 scenarios.

Wave 4 (decisions in `planning/brc-reviews/EMBER-SWEEP-4.md`, base
`e02541b`): all six outstanding decisions implemented. E06, F09, G04,
G12 and K08 are GREEN for their pure scope (host bounds in the
registers); J03 remains SPEC_CONFLICT by design — its executable
table-order profile passes and the BRC-96 source contradiction is
retained. 57 additive scenarios were appended (historical rows and
expectations byte-identical); the strict combined command therefore
exits nonzero only for the retained J03 disposition, listed
separately. Baselines retained separately: 282 pilot + sweep-2 rows
(281 distinct) and 91 coin-reservation cases.

Targeted repairs landed in this wave (each with baseline RED preserved
in the per-track commits):

- **G** (`spend_policy.bend`): zero-window guard order fixed;
  `FeeKnowledge` + `decide_spend_post_build` implementing BRC-181
  §5.3 five ordered checks with checked U64 sums and exact reason
  strings, wired through the G track runners. G04 supersession and
  G12 multi-call reservation/seq sentinels remain elided by the
  `PolicyRecord`/`LedgerState` shapes (see registers).
- **D12/E12** (`interface100.bend`): privileged requests are decided
  with standing grants emptied (BRC-0073:57; BRC-0116:689,782,784),
  and `sendWith` TXIDHexString entries are reversed display→wire at
  the matching site. Affected accepted expectations updated
  (15 interface rows, coin-checker privileged oracles, 12 wave-3 C
  rows); refusal is preserved everywhere — only the decision layer
  changed for privileged rows. The proposed quantified D12 law was
  not reflexivity-provable and was not landed (fixture evidence
  stands); E12/J02/I03 laws were landed (see below).
- **I** (`bump_validate.bend`, `bump_ops.bend`): `shl1` U64 carry
  fixed; extract level-0 sibling dedupe, `EmptyTargets`
  reachability, singleton tolerance.
- **J02** (`beef_wire.bend`): `check_records`/`check_v2_records`/
  `check_known_records` terminal case preserves the final record.

Laws added with ledger rows (LEGACY-LAW-SCOPE.md): BEEF record
preservation (×2), BUMP `shl1` carry/no-carry, sendWith display
reversal. Affected proof namespaces pass
(`bsv_av1e_brc100_`, `bsv_plan_wallet_brc100_engine_`,
`bsv_av1e_brc44_`, `bsv_core_brc213_`, `bsv_plan_cat_spend_policy_`,
`bsv_bump_wire_`, `bsv_plan_bump_`, `bsv_plan_beef_`, plus the new
law groups). `check_capability_evidence.py` and
`brc_review_queue.py` pass (fingerprints/links refreshed for the
touched fixture and law insertions). No kernel (`--verdict`) claim.

## Wave-4 decisions (EMBER-SWEEP-4)

- **W3-G12 GREEN (pure scope)** — `reserve_autonomous_spend` in
  `spend_policy.bend` is the only path that both debits and yields a
  signable reservation: it derives `max_fee` from the verified envelope
  internally, runs the full pre-build pipeline plus the §5.3 five
  checks, allocates a monotonic `seq` only on allowance, and returns
  the original ledger unchanged on any refusal. `signing_authorization`
  gates signing on seq + exact txid (changed transaction refused).
  Commit/rollback are seq-keyed and idempotent; rollback re-credits
  only that reservation's debit and removes only its window/destination
  entries. Reachable from `library.bend` v2 as `Library.SpendPolicy`;
  no autonomous production wallet caller exists in-tree, so host lock,
  durability, clock, coin holding and broadcast remain host obligations
  (see register G12). Historical sentinel rows pass from actual state.
- **W3-G04 GREEN (pure scope)** — `policy_revision_supersession`
  compares `issued_at` then canonical lowercase-hex nonce, refuses
  stale/replay/conflicting/different-key/invalid-signature, and returns
  the proposed effective revision. Durable current-revision storage and
  atomic adoption are host obligations; restart witnesses use supplied
  snapshots only.
- **W3-F09 GREEN (pure scope)** — labels-requested list projection
  signals whole-result `ERR_MISSING_REFERENCE` when any returned row
  lacks a supplied stable reference (legacy or Meta None/empty); no
  rows dropped, no reference invented, labels-disabled legacy domain
  unchanged. Host storage of the reference issued at create/sign time
  remains the storage contract (consumer bridge noted in register F09).
- **W3-E06 GREEN** — both-present `unlockingScript` +
  `unlockingScriptLength` rejected in `action_input_checked` as an
  explicit **local interoperability policy** (not a pinned JSON MUST);
  recorded compatibility change for consistent-duplicate callers.
- **W3-J03 SPEC_CONFLICT (retained)** — executable profile:
  `01 || CompactSize(bumpIndex) || rawTx` (BRC-96 rows 59–60), 17/17
  including exact-consumption, index boundaries and reserialization.
  The line-58 contradiction is retained; no second parse implemented.
- **W3-K08 GREEN (pure scope)** — caller-selected confirmation
  threshold is now a pure input: `HeaderChain.confirmations_verdict`
  compares checked inclusive depth against it with a distinct
  future-height verdict (local policy). Authenticated canonical tip and
  subject-ancestry evidence remain host-supplied inputs; no chain-trust
  claim.
- **D12 review (acceptance)** — standing-grant block traced to
  `policy_without_grants` in the Privileged branch; fresh-approval
  witnesses `w3d12-17..20` separate admission
  (PromptRequired/Denied) from the downstream authorised operation
  guard. The premise-restated quantified law
  `bsv_plan_wallet_brc100_privileged_decision_ignores_standing_grants`
  is landed; the grants-independence form remains unprovable in
  reflexivity form and was not stated.

Laws added (ledger in `planning/LEGACY-LAW-SCOPE.md`, 2026-12-16):
E06 exclusivity ×5 (labelled local policy), F09 supplied-reference
predicate ×6, D12 premise law ×1, G supersession/lifecycle closed
vectors ×6, K08 depth ×3 — all with `{==}` proofs; affected proof
groups pass. No existing law was corrected, weakened, moved or
retired. Proof evidence is check-level only, never kernel
`--verdict`. `verify.ps1` was deliberately not run (user gate);
nothing was pushed.


## Wave 5 (EMBER-SWEEP-5, base a5ec115)

All seven workstreams implemented; historical G12 and F09 sweep
fixtures remain regression controls and pass unchanged.

- **W5-01 frozen signing.** `signing_authorization` now yields the
  distinct `SignFrozen` ("sign:frozen") before reservation lookup on a
  frozen ledger; settlement while frozen is preserved (rollback
  re-credits exactly). Frozen probe `conformance/check_spend_freeze.mjs`
  reproduced RED on a5ec115 and is GREEN after the fix; the new trace
  (`check_spend_freeze_trace.mjs`) drives an actual reserve -> freeze ->
  refuse -> exact rollback with changed/missing/settled neighbours.
  A quantified law covers arbitrary entries/seq/digest/ledger fields.
- **W5-02 envelope binding.** `decide_spend_post_build_envelope` derives
  the full record (including dest_caps min projection) and max_fee from
  the verified envelope: incomplete envelope or any fieldwise mismatch
  vs the supplied PolicyRecord refuses before the pipeline, ledger
  unchanged. Vector A/B axes (expiry, per-tx, period, total,
  destination) are witnessed in the trace checker; G12 runners migrated
  to full matching synthetic envelopes (`envelope_with_policy`, test
  support only) with expectations byte-identical.
- **W5-03 draft binding.** `reserve_draft_spend` is the single
  production entry: it derives payout/destinations/off-allowlist/
  expected-origin/new-dests from typed outputs and the envelope, gates
  on the durable revision (unavailable/superseded/candidate-missing
  refuse; empty is genuine first install only), and commits to the
  unsigned-draft SHA-256 (exactly 32 bytes; signed txid is never
  presented to the signing gate). Trust assumptions (bearer-resolved
  origin, builder fee report, draft/outputs correspondence) are stated
  in `spend_policy.bend`. No production caller exists in-tree; library
  reachability is not deployment.
- **W5-04 overlap settlement.** The core refuses inputs already held by
  surviving reservations (or duplicated in one request);
  `check_spend_overlap.mjs` compares every counter against an
  independent S5/S6 model (shared/distinct dests, out-of-order and
  replay settlement, restart snapshot, seq overflow, pruned-window
  underflow fail-closed, 200 seeded ops). Snapshot/durability bounds
  are recorded in the module and checker.
- **W5-05 consumer bridge.** Op 50 gained includeLabels (mode bit 2):
  JS/C rows transport exact reference bytes into
  `ActionHistoryMeta.reference_bytes`; the shared queries100 projection
  strips forged reference labels and appends exactly one supplied
  `reference <lowercase hex>`; a selected row missing a reference fails
  the whole reply with status 42. Legacy modes 0-3 replies are
  byte-identical. JS+C parity tested
  (`adapters/consumer/test_list_actions_labels.py`).
- **W5-06 sibling wallet** (separate repo `bendbsv-wallet`, branch
  `codex/native-wallet-recovery`): `projectAction` now fails closed
  (`missing-reference`) for includeLabels listings whose selected action
  lacks a supplied reference instead of silently omitting the label.
  Restart test (`test/test_brc153_reference_history.mjs`): deferred
  create -> persist -> reopen -> recovered reference signs/aborts that
  exact action in separate wallets, zero broadcasts. Pre-existing
  `run_all.mjs` failure from the stale installed `@bendbsv/core` is
  unchanged and unrelated (verified identical at base).
- **W5-07 runner/J03.** BRC-96 contradiction retained; J03 stays
  SPEC_CONFLICT with its table-order profile passing. Strict combined
  mode stays nonzero for it. New `--execution-only` mode exits 0 only
  when every executed contract passes, the revision is clean, and the
  sole non-GREEN disposition is pinned W3-J03; it writes a
  machine-readable summary (fresh fixture hashes, expected/executed
  ids, controls) to `.scratch/check_core_wave3/execution-summary.json`.
  Freeze probe+trace are wired into full runs (missing = fail-closed).

Laws added (ledger rows 2026-12-16, ember-wave5): frozen signing
(quantified), envelope mismatch/incomplete, short presented/reserve
commitment, input already reserved, authority relation x4 - all with
`{==}` proofs; affected proof groups pass (`bsv_plan_cat_spend_policy_`,
`bsv_av1e_hist_`). No existing law was corrected, weakened, moved or
retired. Proof evidence is check-level only, never kernel
`--verdict`. `verify.ps1` was deliberately not run (user gate);
nothing was pushed in either repository.
