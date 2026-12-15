# Core sweep 2 · retained conformance runner

Retained execution for the Ember core pilot (42 cases) and sweep 2
(30 cards × 8 rows = 240 cases). This is an evidence and regression
sweep; it is not a proof, kernel, generated-wallet-ABI or end-to-end
wallet claim.

## Command

From the repository root:

```sh
python -B conformance/check_core_sweeps.py
python -B conformance/check_core_sweeps.py --self-test-failure-paths
```

Dependencies: Python 3.10+ (standard library only), Node, and the pinned
Bend toolchain reached through the repository harness
(`scripts/conformance.py --prepare-artifact`, which delegates to the
WSL2 Bend toolchain on Windows per AGENTS.md). No network, wallet, or
pre-existing scratch files are required; the runner creates
`.scratch/check_core_sweeps/` and `.scratch/E1/` as needed, prepares
each Bend entry (`pkgs/wallet/interface100.bend`,
`pkgs/crypto/brc43_contract.bend`) once, serially, reusing the
repository compiler cache.

The runner prints the tested git revision, verifies the BRC-42/43/56/100
pin hashes against `planning/brc-coverage.json`, runs the pilot checker
and drivers, structurally validates every sweep row against the frozen
matrix encoded in the runner (exact file names, sequential IDs, named
seed, source citations, capability, target-field shape/value, complete
expectation, unchanged fields vs. seed, no repeated case within a card),
runs each card's driver plus unchanged-seed sanity and a
`CONTROL_WRONG` mutation control, and fails closed (nonzero exit) on
any missing, duplicate, stale, or mismatched item. There is no
allowlist. `--self-test-failure-paths` verifies, on temporary copies
only, that a removed row, a duplicated ID, and a changed expectation
are each rejected.

## Card-to-clause map

Pilot (base `fc0ce6a`, retained unchanged): E1 `check_42.py`
(BRC-0042-R019/R020, `0042.md` lines 81–151, 10 driver rows);
E2 protocol names (BRC-0043-R009–R014, lines 45–50, 11 rows);
E3 key-ID bytes (BRC-0043-R017, lines 54–57, 7 rows);
E4 createAction description (BRC-0100-R021, line 695, 4 rows);
E5 listActions/listOutputs limits (BRC-0100-R024/R026, lines 812–829 /
930–946, 10 rows).

Sweep 2 (base `821aa95`; frozen contract in
`planning/brc-reviews/EMBER-SWEEP-2.md`). Cards 01–18 are
cross-method `validate_request` cells: P = protocol `name` UTF-8 byte
list (BRC-0043-R009–R014, `0043.md` lines 45–52); K = `keyID` string
(BRC-0043-R017, lines 54–57; BRC-0100-R020, `0100.md` lines 357–360);
L = protocol `security` integer (method protocolID type).

| Cards | Seed | Method clause | Cells |
|---|---|---|---|
| 01–03 | `crypto-encrypt-valid` | BRC-0100-R031, lines 1073–1098 | P / K / L |
| 04–06 | `crypto-createhmac-valid` | BRC-0100-R033, lines 1127–1152 | P / K / L |
| 07–09 | `crypto-verifyhmac-valid` | BRC-0100-R034, lines 1154–1181 | P / K / L |
| 10–12 | `crypto-createsignature-valid-data` | BRC-0100-R035, lines 1183–1210 | P / K / L |
| 13–15 | `crypto-verifysignature-valid` | BRC-0100-R036, lines 1212–1243 | P / K / L |
| 16–18 | `crypto-reveal-specific-valid` | BRC-0100-R030, lines 1039–1071 | P / K / L |

Cards 19–22 (boundaries): 19 input description
(BRC-0100-R021, line 701), 20 output description (R021, line 707) —
ASCII `a` lengths 5/6/1999/2000 accept, 0/1/4/2001 reject;
21 internalize description (BRC-0100-R025, line 912), same lengths;
22 HMAC byte list (BRC-0100-R034, lines 1154–1181; BRC-0056-R007,
`0056.md` line 57) — 32-byte accepts (zeros, 255s, 0–31), lengths
0/1/31/33/64 reject.

Cards 23–26 (`engine_policy`, seed `engine-policy-level2`; whole
decision strings): 23 protocol-name aliases allow
(BRC-0043-R004/R005 lines 37–39, R009/R015 lines 45–52;
BRC-0100-R019 lines 333–339, R028 lines 982–1009);
24 near-miss names deny; 25 `policy.originator`
`app1.example`…`app8.example` deny; 26 grant counterparty key replaced
by the first eight published SEC peers (public 0–4, then private 0–2)
deny. Each denial card also re-runs the unchanged authorized seed as a
positive control outside its eight rows.

Cards 27–30 (derivation driver): 27 `agree-explicit`, 28 `agree-self`
— only `input.keyId` varies ("a", "A", " a", "a ", "x-y", U+00E9,
U+0065+U+0301, U+1F600), expected `agree`;
29 `published-public-0`, 30 `published-public-1` — capability
`mutates`, baseline SEC from the seed, one UTF-8 suffix appended to the
raw invoice bytes, expected `differs`, with the unmodified published
row re-run as control (BRC-0042-R011/R012 lines 27–39, R020 lines
116–151).

## Assumptions and evidence boundaries

- Typed error strings (`fail:Invalid`), the exact existing success
  keys, and the whole policy decision strings are local regression
  expectations, not universal BRC guarantees. Accept means the
  driver's `ok` (or the exact permit string); a thrown exception never
  counts as rejection.
- Cards 01–22 test request validation only; no cryptographic operation
  is claimed from them. Card 22 checks the typed 32-byte HMAC shape
  only, not MAC authenticity.
- Cards 27–28 check agreement of the two computations for sampled key
  IDs; they are not independent published-vector checks and do not
  prove agreement for all key IDs. Cards 29–30 check that each sampled
  mutation differs from its published baseline; pairwise inequality
  among mutations is not proved.
- Cards 23–26 sample eight names/origins/peers each; alias acceptance
  in card 23 requires the same returned key for every alias, but
  sampled denial/alllowance does not prove classifier completeness.
- Invoice bytes are the literal UTF-8 encoding of `invoiceNumber`
  (never Base64-decoded); key IDs and protocol names are not
  normalized.
- No BRC is closed by these cards. Distinct tested inputs are counted
  separately from requirement IDs: 282 driver rows (42 pilot + 240
  sweep) contain 281 distinct cases — `s09-03` (security 2) and
  `s22-01` (32 zero HMAC bytes) both reproduce the unchanged
  `crypto-verifyhmac-valid` seed case — spanning 32 requirement IDs
  combined (30 from sweep 2 sources, expanded ranges; plus pilot-only
  BRC-0100-R024/R026).

## Status

All 30 sweep cards are GREEN (worker drivers, seed sanity, and
`CONTROL_WRONG` mutation controls; coordinator deep-compare review;
retained-runner pass). There are no RED or BLOCKED cards and no
confirmed Bend discrepancy, so no follow-up Bead was created for a
root cause. Related existing Beads were checked via the Beads CLI and
are CLOSED: `bsv-plan-brc42-real`, `bsv-plan-brc43-real`,
`bsv-plan-cat-substrates` (BRC-56), `bsv-plan-wallet-methods`
(BRC-100). Remaining work is the user's full gate (`verify.ps1`),
which this sweep deliberately did not run.
