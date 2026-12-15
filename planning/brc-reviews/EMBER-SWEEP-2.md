# Ember sweep 2 · Bend core conformance

## Paste this into the coordinating agent

> Work from the repository root. Read AGENTS.md, planning/brc-reviews/CORE-GATES.md and this entire file. Execute **all 30 cards and both integration tasks** in planning/brc-reviews/EMBER-SWEEP-2.md. Start by recording the base SHA and confirming the pilot is present. Delegate independent batches to available workers in isolated worktrees. If delegation is unavailable, execute batches sequentially yourself. Own integration, reruns and the final report. Do not stop after planning or after the first green batch. Continue independent cards when one is blocked. Never run verify.ps1, directly or indirectly. Only the user runs it. No pushes.

**Target** is 240 candidate cases across 30 cards, plus retained execution of the 42 pilot cases. This is an evidence and regression sweep. Count distinct tested inputs separately from requirement IDs and repaired defects. Do not claim a repair for a passing case. The starting pilot ends at `fc0ce6a`. Use the current checkout containing these instructions. Preserve unrelated work.

## Delegation and ownership

Use six batches of five cards, e.g. 01–05, 06–10, 11–15, 16–20, 21–25, 26–30. Each card owns exactly one file `conformance/core-sweep-2/sNN.jsonl` with **eight** rows. Use two-digit numbers. One local commit per card. A worker in a shared checkout must return its paths without staging or committing. In that case only the coordinator stages explicit paths and commits. Do not let workers edit a shared index concurrently. Do not duplicate completed cards on resume.

Worker prompt, replacing the range:

> Own cards 01–05 only. Follow planning/brc-reviews/EMBER-SWEEP-2.md literally. Read the pins, build only the assigned JSONL, run the matching compiled drivers and mutation controls, then report each card separately. Do not edit accepted tests, the oracle, drivers, implementation, shared files or Beads. If a result contradicts the contract, keep the expected value, isolate a reproduction, mark RED and proceed to your next independent card. Never run verify.ps1 or --verdict, spawn more agents, push or touch live wallets.

Coordinator prepares artifacts once per entry using the repository harness. Share them read-only only across identical source revisions and environments. Serialize compilation and expensive runs. No resource overrides, concurrent proof jobs, network, live keys, wallet repos, changes to existing tests or modifications to the full verification script. Use only synthetic or published material. On a resource kill record BLOCKED and continue independent work. Keep temporary generators, mutants and logs in card-specific scratch paths.

## Frozen contract

Verify each relevant file's SHA-256 against [brc-coverage.json](../brc-coverage.json) and the cited requirement source in [the audit](../brc-formalization/reviews/). Read the actual clauses. Record conflicts and stop the disputed card. Do not treat a fixture, SDK, audit summary or current Bend result as the normative authority.

- [BRC-42](../../ReferenceRepos/BRCs/key-derivation/0042.md) lines 27–39, 116–151. R011, R012 and R020.
- [BRC-43](../../ReferenceRepos/BRCs/key-derivation/0043.md) lines 19–39 and 45–59. R001, R004, R005, R009–R012, R014–R019 as applicable.
- [BRC-100](../../ReferenceRepos/BRCs/wallet/0100.md) lines 312–339 and the method ranges below. R018, R019 and the method ID. Use full IDs such as `BRC-0100-R028` in the files.
- Typed error strings, the exact existing success key and permission decision representation are local regression expectations. Changed invoice producing a different point is a sampled cryptographic check. Never promote these examples to universal BRC guarantees.

Read [interface seeds](../../conformance/fixtures/interface100/fixtures.jsonl) or [derivation seeds](../../conformance/fixtures/brc43-derive/fixtures.jsonl) using UTF-8 split on literal LF. Deep-copy a fresh seed for every row. Retain all unrelated fields, constructor tags and options. Use unique IDs `sNN-01` through `sNN-08` in the order given. Add top-level `seed` with the originating ID and `source` with full requirement IDs, relative pin paths and line ranges. Set `expected.value` from this contract **before running Bend**. No other edits beyond the explicit changes below. UTF-8 JSONL, LF, no BOM, no blank rows. Use actual Unicode characters or equivalent JSON escapes.

### 01–18 · Cross-method validation · 144 cases

All seeds have capability `validate_request`. Use `input.args` as the root. Each numbered cell is a separate card. P, K and L refer to the eight cases below.

| P | K | L | Seed | BRC-100 method and lines |
|---|---|---|---|---|
| 01 | 02 | 03 | crypto-encrypt-valid | R031 · 1073–1098 |
| 04 | 05 | 06 | crypto-createhmac-valid | R033 · 1127–1152 |
| 07 | 08 | 09 | crypto-verifyhmac-valid | R034 · 1154–1181 |
| 10 | 11 | 12 | crypto-createsignature-valid-data | R035 · 1183–1210 |
| 13 | 14 | 15 | crypto-verifysignature-valid | R036 · 1212–1243 |
| 16 | 17 | 18 | crypto-reveal-specific-valid | R030 · 1039–1071 |

In this section and cards 19–22, accept means `ok`, reject means `fail:Invalid`. A thrown exception never counts as rejection.

- **P** · BRC-43 lines 45–52. Replace `protocolID.name` with the UTF-8 byte list. Accept `"abcde"`, `"  ABCDE  "`, `"abc 1"`, `"a1 b2"`. Reject `"abcd"`, `"abc  def"`, `"abc-d"`, `"hello protocol"`. Preserve the indicated spaces.
- **K** · BRC-43 lines 54–57 and BRC-100 R020 lines 357–360. Replace `keyID` with a string. Accept one ASCII a, 800 ASCII a, 400 copies of U+00E9, 200 copies of U+1F600, and `"test-key-9"`. Reject empty, 801 ASCII a, and 400 copies of U+00E9 followed by one ASCII a. Check UTF-8 lengths independently. Do not normalize.
- **L** · BRC-100 method protocolID type. Replace `protocolID.security` with a JSON integer. Accept 0, 1, 2. Reject 3, 4, 255, 256, 4294967295. Stay inside U32. Use the interface driver because the derivation driver's level constructor maps other integers to level 2.

### 19–22 · Action, receipt and HMAC boundaries · 32 cases

Use `validate_request`. Replace the indicated string with ASCII a repeated **5, 6, 1999, 2000** times for acceptance and **0, 1, 4, 2001** times for rejection. Do not alter the containing arrays, amounts, scripts or BEEF.

| Card | Seed | Path below input.args | Clause |
|---|---|---|---|
| 19 | actions-create-valid | inputs.value[0].inputDescription | BRC-100 R021 L701 |
| 20 | actions-create-valid | outputs.value[0].outputDescription | BRC-100 R021 L707 |
| 21 | actions-internalize-valid-payment | description | BRC-100 R025 L912 |

**22** · BRC-100 R034 lines 1154–1181 specify Byte[]. [BRC-56 R007 line 57](../../ReferenceRepos/BRCs/wallet/0056.md#L57) supplies the 32-byte HMAC result. Rejecting wrong lengths at request validation is a local regression contract. Seed `crypto-verifyhmac-valid`. Change only `input.args.hmac`. Accept 32 zero bytes, 32 bytes of 255, and the sequence 0 through 31. Reject lists of 0, 1, 31, 33 and 64 bytes all filled with 7. This checks the typed 32-byte HMAC shape. No MAC authenticity claim.

### 23–26 · Authorization and actual key identity · 32 cases

Use `engine-policy-level2` with capability `engine_policy`. Keep `seekPermission = Some(false)`, the requested key ID, clock and wallet context unchanged. BRC-43 R004/R005 L37–39, R009/R015 L45–52, BRC-100 R019 L333–339 and R028 L982–1009. Inspect the policy driver's state, ledger and event checks. Require its **whole** decision/response string.

- **Allow** uses the unchanged seed's exact `PermitAuthorized/pubkey:029f3c8da8c78e3eae001ab664680d0f0aff2da3320eac3eefd58aba293995d899`.
- **Deny** uses `PermitDenied/error:ERR_PERMISSION_DENIED`. A prompt, invalid request or unsupported result fails. All names and origins below are UTF-8 byte lists.
- **23** · Change only `input.args.protocolID.value.name`. Allow `"SECURE CHAT"`, `"Secure Chat"`, `" secure chat"`, `"secure chat "`, `"  SECURE CHAT  "`, `"sEcUrE cHaT"`, `" SECURE chat "`, `"secure CHAT"`. Keep the grant canonical. Require the same returned key for every alias.
- **24** · Same field. Deny `"secure chats"`, `"secure chat 1"`, `"secure chat2"`, `"secure cat"`, `"securechat"`, `"insecure chat"`, `"secure chat extra"`, `"other chat"`. A space inside the name is significant.
- **25** · Change only `policy.originator` to `app1.example` through `app8.example`. Keep the token origin unchanged. Deny all eight.
- **26** · Change only `policy.grants[0].token.scope.counterparty.key` to the **compressed SEC byte list** from the first eight published vectors' `input.counterparty.sec` in this explicit order, public 0–4 then private 0–2. Verify eight unique, valid peers different from the request peer. If the published peers repeat, take the next unused private vector, then report BLOCKED if eight distinct peers are unavailable. Deny all eight. Do not use malformed peers to simulate a permission denial.

For each denial card also rerun the original unchanged authorized seed as a separate positive control outside the eight rows.

### 27–30 · BRC-42/43 computed behaviour · 32 cases

Use the derivation driver. BRC-42 R011/R012/R020 and BRC-43 R001/R016–R019 where applicable. Avoid substituting agreement checks for independent published vector checks.

- **27** · Copy `agree-explicit` with capability `agree`.
- **28** · Copy `agree-self` with capability `agree_self`.
- For both cards replace only `input.keyId` in order with `"a"`, `"A"`, `" a"`, `"a "`, `"x-y"`, U+00E9, U+0065 followed by U+0301, and U+1F600. Expect `agree` for each. This only checks agreement of the two computations. The driver constructs a typed invoice directly.
- **29** · Copy `published-public-0`. **30** · Copy `published-public-1`. For each seed use capability `mutates`, set `input.baselineSec` to that seed's original expected SEC hex and replace the whole expected object with `{"value":"differs"}`. Keep the Public operation. Append to the original raw invoice bytes the UTF-8 encoding of each suffix in order, `"a"`, `"A"`, one space, `"-"`, `"0"`, U+00E9, U+0065 followed by U+0301, U+1F600. Never Base64-decode the invoice. Rerun the unmodified published row as an additional control. The driver must produce a successful point different from the published baseline. This does not prove pairwise inequality among mutations.

## Worker execution and stopping rules

Use PowerShell from the root with Python 3.10+, Node and the pinned WSL toolchain. Example for one card when no matching artifact has been supplied:

```powershell
$n = 1
$file = 'conformance/core-sweep-2/s{0:D2}.jsonl' -f $n
$entry = 'pkgs/wallet/interface100.bend'
$driver = 'conformance/interface100_driver.mjs'
if ($n -ge 27) {
  $entry = 'pkgs/crypto/brc43_contract.bend'
  $driver = 'conformance/brc43_derive_driver.mjs'
}
$plan = python -B scripts/conformance.py --prepare-artifact $entry | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$plan.artifact) { throw 'Compilation blocked' }
node $driver $plan.artifact $file
if ($LASTEXITCODE -ne 0) { throw 'Isolate the discrepancy and preserve the expected result' }
```

Check every ID, eight PASS lines, final `RESULT ok` and exit 0. Run the unchanged seed as a sanity check. For each green card copy its first row to scratch and change only the expected verdict to an impossible value such as `CONTROL_WRONG`. Require exit 1, one FAIL naming that ID, want=CONTROL_WRONG and got equal to the original expected verdict, then `RESULT fail`. A crash or missing file is not a negative control. The E1 pilot has its own byte mutation.

- **GREEN** means the reviewed inputs, complete output and mutation control match. Run `git diff --cached --check` and inspect the staged paths before a local commit in an isolated worktree.
- **RED** means the approved expectation disagrees with a reproducible result. Report the exact ID, smallest seed delta, cited lines, expected and actual output. Preserve the test on its branch. Do not change the expectation or patch the implementation in the same assignment.
- **BLOCKED** means missing evidence, ambiguous text, conflicting edits, toolchain or resource failure. Give the exact cause. Do not count missing cases as passed. No speculative fixes.

## Coordinator integration · two deliverables

**I1 · Retained runner.** Add `conformance/check_core_sweeps.py` using Python standard library and existing drivers. Make `python -B conformance/check_core_sweeps.py` the single reproducible command. It must work without pre-existing scratch files. Reuse the repository compiler cache and prepare each entry once, serially. Do not edit the pilot, approved drivers or full gate.

1. Check the relevant pins and record the tested revision. Run `python -B conformance/core-pilot/check_42.py` and require its exact ten published IDs and mutation success. Feed the freshly written `.scratch/E1/published.jsonl` to the derivation driver. Run the four retained E2–E5 JSONL files with the interface driver. See [pilot instructions](EMBER-KICKOFF.md).
2. Require the exact 30 new file names, eight sequential unique IDs per card, named seed, source, correct capability, target field shape and complete expectation. Compare unchanged fields against each seed. Verify the frozen matrix independently of worker files. Detect repeated identical inputs within a card. Do not accept a worker-supplied count or just glob whatever exists.
3. Run every new file and the positive and negative controls above. Check exact PASS IDs and terminal result, not just exit code. Include E2–E5 altered verdicts. Fail closed on missing rows, duplicate IDs, missing expected bytes, stale pins, partial output, unexpected skips, premature termination or mismatched decisions. Preserve useful diagnostics and return a nonzero exit on any incomplete card. Do not hide red cases with an allowlist.
4. Test the runner's own failure path using temporary copies with a removed row, duplicated ID and changed expectation. Keep accepted files untouched. Report the specific rejection for each.

**I2 · Integration and traceability.** Add `conformance/core-sweep-2/README.md` with the command, dependencies, card-to-clause map, assumptions, evidence boundaries and pending RED/BLOCKED items. Link existing Beads when applicable. Reuse one follow-up per confirmed root cause if Beads is available. Do not create one issue per row, rewrite the audit snapshot, or close an entire BRC. Record any missing Beads access in the report.

Review every worker diff against the contract before integrating. Merge only reviewed green work. Preserve other work separately and report the suite incomplete until resolved. Rerun the retained command against the combined revision, check `git diff --check` and `git status --short`, and report local commits. No push. Stop after this tranche.

## Final report

Give the base and tested HEAD, card status table, 240 new and 42 pilot outcomes separately, distinct inputs, controls and integration results. Identify any confirmed Bend discrepancy versus a test or interpretation problem. Include exact rerun commands and remaining work. Qualify sampled behaviour, key agreement and permission decisions separately. No proof, kernel, generated wallet ABI or end-to-end wallet claims follow from these tests.
