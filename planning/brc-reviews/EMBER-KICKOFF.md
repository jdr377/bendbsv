# Ember kickoff · BendBSV core pilot

## Start here

Give each worker **one** assignment in a separate checkout at the same commit. Copy this message and replace `E2` with the assigned ID.

> Read `AGENTS.md` and `planning/brc-reviews/EMBER-KICKOFF.md`. You own **E2** only. Complete that card, run its positive and negative controls, commit only your assigned file locally, report the results and stop. Only the user runs `verify.ps1`. Do not push or spawn agents.

| Worker | Decision | Output under `conformance/core-pilot/` | Required cases |
|---|---|---|---:|
| E1 | BRC-42 published input and output bytes | `check_42.py` | 10 |
| E2 | BRC-43 normalized protocol names | `e2-protocol.jsonl` | 11 |
| E3 | BRC-43 UTF-8 key ID size | `e3-key-id.jsonl` | 7 |
| E4 | BRC-100 createAction description | `e4-description.jsonl` | 4 |
| E5 | BRC-100 listActions and listOutputs limits | `e5-limits.jsonl` | 10 |

These are coverage tasks. A temporary preflight at `4378980` passed all 32 validation cases and 10 published vectors. The work is to retain these checks, verify their provenance and demonstrate that wrong expectations are caught. A reproducible failing case is also a successful assignment. **Never invent a defect to justify editing Bend.** This round establishes acceptance tests before assigning repairs. No agent needs to read all 250 documents.

## Rules for every worker

1. Start in the repository root. Record `git rev-parse HEAD` and `git status --short`. If the assigned file exists or someone is editing it, stop and report the conflict. Create the output directory if needed.
2. Read your pinned lines and compare the SHA-256 of the file with the entry in [brc-coverage.json](../brc-coverage.json). On Windows use `Get-FileHash -Algorithm SHA256 <path>`. Look up the IDs in [the audit](../brc-formalization/reviews/). The audit is historical. If the pin or interpretation conflicts with your card, quote the exact disputed line and stop.
3. Use only the synthetic repository fixtures and published examples. No network, keys from a wallet, live funds or real transactions. No changes to wallets, adapters, Bend, laws, proofs, accepted fixtures, drivers, pins, ledgers, audit files, Beads or shared documents. Do not run generators over existing fixtures.
4. **Never run `verify.ps1` directly or indirectly**, kernel checks, full suites or concurrent proof jobs. Use the bounded compiler harness below with default resource settings. Report resource failures as blocked. Do not retry in a loop or override limits.
5. Temporary scripts and altered expectations belong in your own scratch directory. Only the single assigned file belongs in the commit. No resets, stashing, rebasing, pushing or changes to another worker's files.

## E1 · Check the published derivation vectors

**BRC-0042-R019 / R020** · [Pinned BRC-42 lines 81–151](../../ReferenceRepos/BRCs/key-derivation/0042.md#L81). Use [the existing vector file](../../conformance/fixtures/brc43-derive/fixtures.jsonl) and [driver](../../conformance/brc43_derive_driver.mjs).

Write a small Python 3 standard-library checker. Run it as `python -B conformance/core-pilot/check_42.py`. Read the pinned document directly. Extract the two published blocks as data using explicit field names. Never evaluate JavaScript. Require the exact pin hash, five entries per direction, unique fixture IDs and the following matches in source order, indexed 0 through 4.

| Fixture ID | input.priv | input.counterparty.sec | expected field |
|---|---|---|---|
| `published-private-N` | recipientPrivateKey | senderPublicKey | `priv` = privateKey |
| `published-public-N` | senderPrivateKey | recipientPublicKey | `sec` = publicKey |

Require the explicit counterparty, correct operation direction, `derive_child`, expected `ok`, and `input.rawInvoice` equal to the UTF-8 bytes of the literal invoiceNumber. Do not Base64-decode it. Compare every byte, including leading zeros. Ignore unrelated non-published rows. Reject missing, extra or duplicate published rows and missing expected bytes. Report the ID and field on mismatch without printing secrets. Use explicit failures that survive Python optimization.

Include an in-memory self-test that changes one expected byte and confirms the same checker rejects that exact field. Also run the compiled driver below on a scratch JSONL containing only the ten published rows. The Python check establishes transcription fidelity. The driver checks the actual Bend computation. Report both separately.

## E2–E5 · Shared fixture instructions

Read [interface100.bend](../../pkgs/wallet/interface100.bend) and [the existing fixture file](../../conformance/fixtures/interface100/fixtures.jsonl). In a temporary script, parse JSONL with UTF-8 and split on literal LF. Deep-copy the named valid seed for each case. Keep `capability` equal to `validate_request`. Change only the target field, ID, expected value and provenance. Use unique IDs such as `e3-key-id-801-utf8`. Add a top-level `source` string giving the requirement ID and pinned path with line numbers. Write one JSON object per line, UTF-8 without a BOM. Commit the JSONL only.

**Accept** means `expected.value` equals `ok`. **Reject** means it equals `fail:Invalid`. A crash, unsupported result or different error fails the case. Use the exact inputs below. Never derive the expected answers from a Bend run. These cases establish request validation only.

### E2 · Protocol names

**BRC-0043-R009 through R014** · [Pinned BRC-43 lines 45–50](../../ReferenceRepos/BRCs/key-derivation/0043.md#L45). Seed `crypto-getpublickey-valid-derivation`. Set `input.args.protocolID.value.name` to the list of UTF-8 byte values. Leave level 2 unchanged.

- Accept `"abcde"`, `"  ABCDE  "`, `"abc 1"`, 400 copies of `a`, and a name beginning with `"specific linkage revelation "` padded on the right with `a` to **430 total characters**.
- Reject `"abcd"`, `"abc  def"`, `"abc-d"`, `"hello protocol"`, 401 copies of `a`, and the same exceptional prefix padded to **431 total characters**.

The quotes delimit strings. Preserve the indicated spaces. Acceptance of two aliases alone does not establish equal derived keys.

### E3 · Key ID bytes

**BRC-0043-R017** · [Pinned BRC-43 lines 54–57](../../ReferenceRepos/BRCs/key-derivation/0043.md#L54). Seed `crypto-getpublickey-valid-derivation`. Set `input.args.keyID.value` to a string, retaining the `Some` constructor. Use U+00E9 for é.

- Accept `"a"`, 800 copies of `a`, 400 copies of é, and 399 copies of é followed by `"ab"`.
- Reject the empty string, 801 copies of `a`, and 400 copies of é followed by `"a"`.

Check the encoded lengths independently with `len(value.encode("utf-8"))`. Do not normalize the key ID.

### E4 · Action description boundaries

**BRC-0100-R021** · [Pinned BRC-100 line 695](../../ReferenceRepos/BRCs/wallet/0100.md#L695). Seed `actions-create-valid`. Set `input.args.description` to repeated ASCII `a`. Accept lengths 5 and 2000. Reject 4 and 2001. Keep every input, output and option unchanged. This card deliberately leaves Unicode counting to a separate review.

### E5 · Query limits

**BRC-0100-R024 / R026** · [listActions lines 812–829](../../ReferenceRepos/BRCs/wallet/0100.md#L812) and [listOutputs lines 930–946](../../ReferenceRepos/BRCs/wallet/0100.md#L930). Use both seeds `actions-listactions-valid` and `outputs-list-valid`.

For **each** seed set `input.args.limit` to `{"$":"Some","value":N}`. Accept 1, 10 and 10000. Reject 0 and 10001. Keep offset unchanged. This does not test default page size or returned rows.

## Run your card

From the root in PowerShell, set the two variables for your assignment. E1 must first create its ten-row scratch file at the indicated path.

```powershell
$id = 'E2'
$files = @{
  E1 = '.scratch/E1/published.jsonl'
  E2 = 'conformance/core-pilot/e2-protocol.jsonl'
  E3 = 'conformance/core-pilot/e3-key-id.jsonl'
  E4 = 'conformance/core-pilot/e4-description.jsonl'
  E5 = 'conformance/core-pilot/e5-limits.jsonl'
}
$file = $files[$id]
if (!$file -or !(Test-Path -LiteralPath $file)) { throw 'Missing card input' }
$entry = 'pkgs/wallet/interface100.bend'
$driver = 'conformance/interface100_driver.mjs'
if ($id -eq 'E1') {
  $entry = 'pkgs/crypto/brc43_contract.bend'
  $driver = 'conformance/brc43_derive_driver.mjs'
}
$plan = python -B scripts/conformance.py --prepare-artifact $entry | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$plan.artifact) { throw 'Compilation failed' }
node $driver $plan.artifact $file
if ($LASTEXITCODE -ne 0) { throw 'Preserve failing rows and report the discrepancy' }
```

Require one PASS per expected ID, the exact count in the table, no FAIL, exit 0 and `RESULT ok`. For E2–E5 copy one passing case to scratch, flip only its expected verdict and rerun the same driver on that scratch file. Require exit 1 and a FAIL for that ID with the original observed verdict. A missing file or exception is not a valid negative control.

If a case fails, rerun the unchanged seed and isolate the smallest differing field. Keep the required expectation. Return the candidate on your isolated branch as **RED** for review. Do not merge it or repair shared code. If the seed itself fails, report **BLOCKED** with the command and error.

## Handoff

Run `git diff --cached --check` after staging only your assigned path. Confirm the staged path list before committing. Use a local commit subject such as `E3: exercise BRC-43 key ID byte limits`. Return this compact report.

```text
Card / requirement IDs / base SHA / local commit SHA
Pinned file, lines and hash match
Changed path
Command, expected count, observed passes and failures
Negative control and exact failure
GREEN / RED / BLOCKED
Smallest discrepancy or remaining limitation
```

## Coordinator only

Review each diff against the frozen inputs above. Rerun each accepted card on the combined revision. Keep an explicit invocation for every accepted file in the retained suite, since a new JSONL file is not discovered automatically. Treat the pilot files as candidates until integrated. Record the tested revision and scoped evidence against existing requirement IDs. Never close a whole BRC based on these cards.

For a confirmed failure, freeze the test in a separate commit and assign one narrow pure Bend repair per affected helper. Serialize changes to shared files. Follow [CORE-GATES.md](CORE-GATES.md) and [AGENTS.md](../../AGENTS.md) for proofs, affected suites and evidence updates. Leave the full verification script to the user.
