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

138 GREEN · 1 RED · 3 BLOCKED · 1 SPEC_CONFLICT · 1 HOST_ONLY.
1,636 scenario rows contain 1,515 distinct canonical whole-case
inputs (61 duplicate groups are mostly shared pre-build inputs across
G cards and published anchors reused as cross-links; 10 inputs are
also baseline witnesses). Baselines retained separately: 282 pilot +
sweep-2 rows (281 distinct) and 91 coin-reservation cases.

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

## Outstanding decisions (suite incomplete until resolved)

- **W3-E06 RED** — both-present unlockingScript+Length accepted when
  consistent. Pins (0100.md:669, 681) imply length-is-for-later but
  state no explicit MUST-reject-both at the JSON layer. Needs a spec
  clarification or an explicit local-policy decision; no repair was
  made to an unstated MUST.
- **W3-F09 BLOCKED** — legacy `ActionHistory` has no reference field;
  reference-absent actions collapse distinct required outcomes.
  Needs a type decision (host-supplied reference vs. Bend type change).
- **W3-G04/G12 BLOCKED** — supersession (`issued_at`/`nonce`/current
  pointer) and reservation/`seq` ledger transitions are not
  representable in `PolicyRecord`/`LedgerState` today. A production
  pre-sign caller mapping builder reports to `FeeKnowledge` also
  remains host/integrator work.
- **W3-J03 SPEC_CONFLICT** — BRC-96 line 58 table cell contradicts
  rows 59–60 order; fixtures encode the table reading explicitly.
- **W3-K08 HOST_ONLY** — confirmation-depth sufficiency is caller
  policy with no pure-Bend input in either runner; synthetic headers
  prove supplied-view binding only, never real chain trust.
- **W3-C07 tension** (GREEN under recorded interpretation) — BRC-100
  R029 root-linkage reading vs. BRC-44's narrower MUST; Bend adopts
  unconditional refusal, fixtures encode that with the tension noted.

Related Beads checked via the Beads CLI remain CLOSED
(`bsv-plan-brc42-real`, `bsv-plan-brc43-real`,
`bsv-plan-cat-substrates`, `bsv-plan-wallet-methods`); no new bead
was filed per row — repairs above are grouped by root cause in
commits. Tested revision is printed by the runner (`INFO
tested-revision`) and recorded in the receipt; sweep base was
`891a3cd`, I1 schema at `b1eded9`. `verify.ps1` was deliberately not
run (user gate).
