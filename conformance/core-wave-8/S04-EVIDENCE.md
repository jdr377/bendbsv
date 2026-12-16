# S04 — Capability-evidence stale-binding triage (Ember Sweep 8)

Scope: partition the 163 stale bindings reported by
`scripts/check_capability_evidence.py` by unique stale target and revision,
classify each binding as formatting-only drift, semantic change, or missing
evidence, and hand S05 reviewed batches. This file is analysis only: no
hashes were refreshed, no evidence file was edited, and no Bend job was run.

- Analysis HEAD: `1e97da9c7d029eae90d2abd084d417c72b6122de`
  ("Sweep8 S01: doctor/deadline/F baseline PASS, evidence 163-binding
  baseline; fix W3-J09-12 …"). HEAD moved during analysis from `d3aeaf3`;
  `1e97da9` touches only `conformance/core-sweep-3/J/*` and
  `conformance/core-wave-8/REGISTER.md` (`git show --stat`), so neither target
  file, `LAWS.bend`/`PROOF.bend`, `pkgs/wallet/permissions.bend`, nor
  `planning/capability-evidence.json` changed. Recompute hashes at the S05
  HEAD before applying anything below (reproduction command in §7).
- Baseline: coordinator run
  `bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py`
  exits 1, "231 bound capabilities, 1694 refs (999 fixtures, 695 laws,
  0 kernel refs)", 163 problems. Log: `.scratch/s8-evidence-baseline.log`.
- Generator (read-only, reproducible): `conformance/core-wave-8/S04/triage.py`
  (see §7 for the exact invocation). It re-derives every number below from
  `planning/capability-evidence.json`, the two fixture files, `LAWS.bend`,
  and `git log`/`git show` history.

## 1. How the checker fingerprints (grounding)

`scripts/check_capability_evidence.py` (unchanged since initial commit
`e199657f336b814cb2d97d7e57b82003b0da6bce`; `git log --follow` shows only
that commit):

- **Fixture ref** (`resolve_ref`, lines 187–204): `sha256` of the *whole
  file's* bytes with CRLF normalised to LF (`raw.replace(b"\r\n", b"\n")`)
  must equal the recorded `file_sha256`. On mismatch it returns
  "stale fixture file fingerprint" immediately — the cited `id` is *not*
  checked. Only if the hash matches does it scan JSONL lines for an exact
  `id`. Consequence: one changed byte anywhere in a 391-line file stales
  every binding to that file (139 bindings share one recorded hash), which
  is why per-id comparison against the recorded-hash era is required before
  any re-fingerprint is credited.
- **Law ref** (lines 178–186, `_law_blocks` lines 49–55): the statement
  block is the text from `law <name>:` to the next `law` (or EOF), trailing
  newlines collapsed to one; `sha256` of its UTF-8 encoding must equal the
  recorded `statement_sha256`, and `PROOF.bend` must contain
  `def Laws.<name>(`. `Path.read_text` universal-newline translation makes
  the hash CRLF-insensitive. Any comment line between this law and the next
  law would be included in the block; blank lines would not matter.
  `statement_bytes` in the JSON is *not* checked by the validator (recorded
  metadata only — S05 should still keep it consistent).
- **Self-test** (`--self-test`, lines 305–312, 322–421): if the baseline
  evidence has any problem it prints "SELF-TEST FAILURE: baseline evidence
  does not pass; controls are meaningless" and exits 1 without running
  controls. Once the baseline passes, controls must reject mutants for:
  stale law fingerprint (zeroed sha), removed fixture id
  (`definitely-not-a-fixture-id-000`), missing proof (law id suffixed
  `_proof_absent`), helper-scope promotion on BRC-11, and — while the BRC-12
  release profile exists — stale `statement/closure/esm_inputs` profile
  fingerprints. Mutants are written under `.scratch/` and deleted.
  **S05 may run `--self-test` only after the plain baseline passes.**

Classification used below (per binding; unique-id counts in parentheses):

- **Formatting-only drift** — the cited fixture row is byte-identical at
  HEAD vs the recorded-hash era (or, at file level, the drift is caused by
  unrelated rows). Safe to re-fingerprint after verifying ids/content, which
  the generator does per id.
- **Semantic change** — the cited row's JSON, or the law statement changed.
  Requires rerunning the affected suite/proof prefix before crediting.
- **Missing evidence** — cited id/file/law/proof absent. **None found.**

## 2. Summary counts

| Target | Bindings | Unique | Formatting-only | Semantic | Missing |
|---|---:|---:|---:|---:|---:|
| `conformance/fixtures/interface100/fixtures.jsonl` | 139 | 138 ids | 137 (136 ids) | **2 (2 ids)** | 0 |
| `conformance/fixtures/batch-v-main/verify/fixtures.jsonl` | 22 | 17 ids | 22 (17 ids) | 0 | 0 |
| law `bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp` | 2 | 1 law | 0 | **2** | 0 |
| **Total** | **163** | — | **159** | **4** | **0** |

No cited fixture id is missing at HEAD or at its recorded era; no file has
duplicate ids at HEAD; the law and its proof (`PROOF.bend:5166`,
`def Laws.bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp(e, orig_match, method, op)`)
both exist. There are no non-stale bindings to either fixture file or to
this law elsewhere in `capability-evidence.json` (the inventory in §7
collects *all* refs to these targets; counts match the baseline exactly).

Duplicate citations (bindings > unique ids): interface100
`engine-brc111-list-actions-p-label-reject` is cited twice; batch-v cites
`spv-spend-no-anchor-missing-context`, `spv-spend-bad-pow-invalid`,
`spv-spend-beef-v2-valid`, `spv-spend-atomic-v2-valid`, and
`spv-spend-fee-below-policy-invalid` twice each (BRC-9 + BRC-67 clauses).

## 3. Target A — `conformance/fixtures/interface100/fixtures.jsonl` (139 bindings)

- Recorded `file_sha256` (all 139 refs):
  `bc11ab3534add35023d3a02378fd75bf353ab1f3ebde39808f9fb1fd9dedacef`
- Current (analysis HEAD): 
  `c68ea42ea0185d6f6859ce38477b4d4f5d7722acde3704f62a687966d83e3bac`
- Recorded era: file content at `bfe4a8ddc390b12c68be72b1709f542561d0525a`
  ("Repair E06/F09: unlocking-form exclusivity …", 2026-12-16 01:03:30 +1100)
  hashes to exactly the recorded value. The recorded hash entered
  `planning/capability-evidence.json` in
  `0b789cf1cc38dbe69799011512a72e56a57e772a` ("… refresh evidence
  fingerprints …", 2026-12-16 01:03:40 +1100) — `git log -S <hash>` shows
  that single introduction and no later re-recording.
- Sole post-era drift commit touching this file:
  `003d6a7fbbf082c1e1b45db207ff0f8dc2cb14e7`
  ("W6-A fix: present-only dest caps, signing-time expiry/authority,
  method-bound approval events", 2026-12-16 03:39 +1100). Its own message
  records that the interface100 suite passed at that commit. `git log
  --follow` lists 15 touching commits; `003d6a7` is the newest and its file
  hash is the current HEAD hash. (Note: `8cd260a` "literal UTF-8 BRC-29 …
  in interface100" does **not** touch this file — `git show --stat` shows
  `conformance/core-wave-6/G/*` + `pkgs/wallet/interface100.bend` only.)
- Per-id era→HEAD (all 138 cited ids checked individually):
  136 ids byte-identical raw rows; **2 ids semantically changed**, and these
  are the *only* two changed rows in the whole 391-line file
  (added=0, removed=0, changed=2):
  - `engine-policy-explicit-refusal` — cited by **BRC-100 `unwi-validation`**
    (scope `vector`). Only leaf differing:
    `policy.events[0].method`: absent → `{"$": "GetPublicKey"}`.
  - `engine-policy-explicit-refusal-normalized` — cited by
    **BRC-43 `brc43-derive`** (scope `validation`). Same single leaf change.
  Expected-outcome fields are unchanged in both rows (recursive JSON diff
  finds only the `method` leaf). Cause: `003d6a7` made approval events
  method-bound (`ApprovalEvent` gained a `method` field;
  `conformance/fixtures/interface100/generate_engine_fixtures.py` diff adds
  `"method": {"$": "GetPublicKey"}` to the refusal event). This is a real
  input-semantics change to those two rows, not formatting.
- Verdict: 137 bindings formatting-only (unrelated-row file drift);
  2 bindings semantic. Because the hash is per-file, S05 re-fingerprints
  all 139 to `c68ea42e…` in one edit, but only **after** rerunning the
  interface100 driver (which exercises all 391 rows, including the two
  changed ones) — see §6.

## 4. Target B — `conformance/fixtures/batch-v-main/verify/fixtures.jsonl` (22 bindings)

- Recorded `file_sha256` (all 22 refs):
  `c9173a35bb90ac364421249328b11a85c6f04fa79b1e3c3a8276152eec7ea028`
- Current: `eaf10416b3fae3072c953a89b502ff082ff98810f7bf06019d84b5b90555034a`
- Recorded era: file content at
  `2dfe3028c7e93e396a552bdfc3bd2e852ba2d2c6`
  ("Enforce PoW in verify_bump, separate SpvError details, and add
  brc9-payment CLI profile (bsv-av1e.32)", 2026-12-13 20:41:42 +1100);
  that same commit introduced the recorded hash into the evidence JSON
  (`git log -S <hash>` shows only it). Only 3 commits touch this file in
  HEAD ancestry (`e199657`, `2dfe302`, `11c174e`).
- Sole post-era drift commit:
  `11c174ec87f3bd95f82bb02453fec88c8e6c0087`
  ("Supply BRC-52 revocation outpoint evidence in CLI fixtures and retain
  serial-only control", 2026-12-16 02:57:07 +1100; touches only this
  `fixtures.jsonl` and `generate_v2_fixtures.py`).
- Per-id era→HEAD: **all 17 cited ids byte-identical**. Whole-file changes
  are unrelated to the cited SPV ids: +1 added row
  (`certificate-brc52-serial-only-missing-context`), 3 changed non-cited
  rows (`certificate-brc52-revoked-invalid`,
  `certificate-brc52-trusted-valid`,
  `certificate-brc52-wire-trusted-valid`); 62 → 63 lines.
- Verdict: all 22 bindings formatting-only (unrelated-row drift). Safe to
  re-fingerprint to `eaf10416…` after the affected-check rerun in §6
  (these are transaction/SPV references, so S05 batch 1 runs the CLI suite
  before crediting — see §6).

## 5. Target C — law `bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp` (2 bindings)

Both bindings carry identical recorded fingerprint material
(`statement_sha256` `51e7872f8832aaa12bf224ab97af68fb4a8400e57f72751638dd1a1dd32677c5`,
`statement_bytes` 256, scope `validation`), but they sit in **two different
clauses** (correcting the shorthand in the S04 tasking): **BRC-73
`cl-73-shape`** and **BRC-116 `cl-116-pact`**, matching baseline-log lines
for `BRC-73 cl-73-shape` and `BRC-116 cl-116-pact`.

### 5.1 What the law actually states, before and after

Scanning all 35 `LAWS.bend`-touching commits in HEAD ancestry there are
exactly **two distinct statement blocks** for this law (CRLF-normalised,
checker block extraction):

- **v0** — `e199657f336b…` (initial) through
  `7b8ad49c6aa050ceb5523ee90990e227e11a8c16` (2026-12-16 01:49 +1100);
  block sha256 = `51e7872f…` = recorded, 256 bytes:
  ```
  law bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp:
    for +e: WP.ApprovalEvent
    for +orig_match: Bool
    for +op: WP.OperationScope
    {WP.imp_bool(WP.notb(orig_match), WP.is_none_bool(WP.fresh_event_origin(e, orig_match, op))) == True{} : Bool}
  ```
  i.e. ∀e, orig_match, op: ¬orig_match ⇒ `fresh_event_origin(e, orig_match, op)` is `None`.
- **v1 (current, `LAWS.bend:7442`)** — first at
  `3df4648f5db1a7b994ce675b8d06f009594eac96`
  ("Wave 6 laws (A/F): correct signing/approval/atomic statements for new
  signatures; add sign-time gate, method-bound event …", 2026-12-16
  04:30:15 +1100); block sha256 =
  `163309527bc46e6eae19d406ecdf810bb17bc1c9818a7333496be440ae5b2ed8`, 298 bytes:
  ```
  law bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp:
    for +e: WP.ApprovalEvent
    for +orig_match: Bool
    for +method: MethodTypes.Method
    for +op: WP.OperationScope
    {WP.imp_bool(WP.notb(orig_match), WP.is_none_bool(WP.fresh_event_origin(e, orig_match, method, op))) == True{} : Bool}
  ```
  i.e. ∀e, orig_match, **method**, op: ¬orig_match ⇒
  `fresh_event_origin(e, orig_match, method, op)` is `None`.

Root cause chain: `003d6a7` changed `pkgs/wallet/permissions.bend`
`fresh_event_origin` from `(e, orig_match, op)` to
`(e, orig_match, method, op)` (new `fresh_event_match4` adds method-eq and
nonce-ok checks on the `True` branch; the `False` branch still returns
`None{}` — `pkgs/wallet/permissions.bend:765-770`). `3df4648` then restated
the law (and the `wrong_originator_event_ignored` caller chain) to the new
arity. The recorded hash entered the evidence JSON at `e199657` and was
never re-recorded (`git log -S 51e7872f…` shows only the initial commit);
it was valid for the entire v0 era and staled at `3df4648`. Proof exists at
HEAD (`PROOF.bend:5166`, cases on `orig_match`; caller updated at
`PROOF.bend:5173-5178`) — presence is not the defect.

Classification: **semantic statement change** (new quantified `method`
premise and 4-argument call), not formatting. Logically it is the same
origin-mismatch implication generalised over `method` (the `False` branch
ignores e/method/op, so the proof shape is unchanged), but per AGENTS.md
§3.4/§5 S05 must rerun the affected proof prefix before crediting the new
fingerprint (`16330952…`, `statement_bytes` 298).

### 5.2 Fit against both citations

- **BRC-116 `cl-116-pact`** — "Level 1 origin scope, Level 2 peer scope and
  full supplied PACT protocol set, certificate field subsets and cumulative
  calendar-month spending checks in the policy engine."
  The law genuinely supports only the **Level 1 origin-scope** component:
  an approval event whose origin does not match can never be a fresh
  authorising event, for any method/op. It says nothing about peer scope,
  PACT sets, certificate subsets, or spending caps; those rest on the
  clause's other refs (validation-scope `prm-prompt-pact-needed` fixture,
  `bsv_plan_cat_permissions_prompt_pact`, `…_denied_pact_deny`, granted-token
  vector law, and the 12 interface100 `engine-policy-*` fixtures). So the
  citation is partial-scope supporting evidence, not sole evidence, and
  promotion of this `validation` clause does not depend on it alone.
- **BRC-73 `cl-73-shape`** — "Grouped-permission declaration shape is
  represented as typed supplied records; the decision boundary evaluates
  explicit grant inputs and returns granted/denied/prompt-needed as three
  distinct outcomes. Admin-reserved requests are denied for non-admin
  originators."
  The law supports only the tail (a non-matching-originator event cannot
  authorise, so it cannot produce a grant); it does not pin group shape,
  the three outcomes, or the admin-reserved rule (the latter is pinned by
  the clause's other validation ref, `bsv_plan_cat_permissions_denied_reserved`).
- The law-triage register already reviewed both citations and kept the law
  (`planning/law-triage/wallet.jsonl:78`, disposition KEEP, evidence refs
  `#73/cl-73-shape` and `#116/cl-116-pact`). **Recommendation to S05/
  coordinator:** retaining both citations with a refreshed fingerprint after
  the proof-prefix rerun is defensible and is the default proposed below;
  downgrading either ref's scope (or removing it) is a claims decision for
  the coordinator, not an S04 fingerprint fix — either way promotion
  survives via the other validation refs named above.

## 6. Master triage table and proposed S05 batches

Owner for every row: **S05 coordinator** (evidence edit + validator);
the rerun lane is named in the action. "Era commit" = commit whose file
content hashes to the recorded fingerprint. New hashes below were computed
at analysis HEAD `1e97da9`; S05 must recompute at its own HEAD
(`python3 -B conformance/core-wave-8/S04/triage.py`) before writing.

| Target | Source commit(s) | Affected capability / clause (bindings) | Class | Proposed S05 action | Owner |
|---|---|---|---|---|---|
| interface100 fixtures | era `bfe4a8dd`; evidence `0b789cf1`; drift `003d6a7f` | BRC-100 `unwi-validation` (71: 70 byte-identical incl. 60 validation-scope, **1 semantic** `engine-policy-explicit-refusal` vector-scope) | mixed: 70 fmt, 1 sem | Batch 1: rerun interface100 driver (§7); then re-fingerprint file to current hash | S05 coord. (wallet lane S06–S09 rerun) |
| interface100 fixtures | same | BRC-43 `brc43-derive` (15: 14 byte-identical, **1 semantic** `engine-policy-explicit-refusal-normalized`) | mixed: 14 fmt, 1 sem | Batch 1 (with above; derivation/recovery-adjacent): same driver rerun, same file-hash refresh | S05 coord. (wallet lane) |
| interface100 fixtures | same | BRC-116 `cl-116-pact` fixtures (12: 5 validation + 7 vector, all byte-identical) | fmt | Batch 1 review priority (wallet permissions); refreshed by the same file-hash edit after driver rerun | S05 coord. |
| interface100 fixtures | same | BRC-2 `cl-2-encrypt-hmac` (3), BRC-3 `cl-3-ecdsa-sig` (6), BRC-44 `cl-044-reserved-namespaces` (8, kind vector), BRC-46 `baskets-wide` (2), BRC-65 `cl-65-labels` (1), BRC-98 `cl-98-prefix` (1), BRC-99 `cl-99-registry` (1) | fmt (all byte-identical) | Batch 2: same file-hash refresh; no separate rerun (driver covers whole file) | S05 coord. |
| interface100 fixtures | same | BRC-111 `cl-111-label` (3), BRC-112 `cl-112-balance` (4), BRC-114 `cl-114-time` (5), BRC-153 `cl-153-ref` (4), BRC-164 `cl-164-idtag` (3) | fmt (all byte-identical) | Batch 2: same file-hash refresh | S05 coord. |
| batch-v-main verify fixtures | era+evidence `2dfe3028`; drift `11c174ec` | BRC-9 `spv-chain-context` (2), BRC-9 `spv-script-and-package-checks` (5) | fmt (all byte-identical) | Batch 1 (transaction/SPV): rerun verify-CLI suite (§7); then re-fingerprint to current hash | S05 coord. (transaction lane) |
| batch-v-main verify fixtures | same | BRC-67 `spv-b67-chain-context` (2), BRC-67 `spv-b67-script-and-fee-boundary` (13) | fmt (all byte-identical) | Batch 1: same CLI rerun, same refresh | S05 coord. (transaction lane) |
| law `…_fresh_event_origin_imp` | v0 `e199657`–`7b8ad49`; impl. `003d6a7f`; restated `3df4648f` | BRC-73 `cl-73-shape` (1 law binding, validation) | sem (statement arity + ∀method) | Batch 1 (proof/wallet): rerun proof prefix (§7); then refresh `statement_sha256`→`16330952…`, `statement_bytes`→298. Coordinator confirms partial-scope retention (§5.2) | S05 coord. (serialized proof rerun) |
| law `…_fresh_event_origin_imp` | same | BRC-116 `cl-116-pact` (1 law binding, validation) | sem | Batch 1: same prefix rerun and refresh | S05 coord. |

**S05 batch 1 (exact capability IDs, wallet / transaction / proof priority):**
`BRC-100/unwi-validation`, `BRC-43/brc43-derive`, `BRC-116/cl-116-pact`
(12 fixture bindings + 1 law binding), `BRC-73/cl-73-shape` (law binding),
`BRC-9/spv-chain-context`, `BRC-9/spv-script-and-package-checks`,
`BRC-67/spv-b67-chain-context`, `BRC-67/spv-b67-script-and-fee-boundary`.
No recovery-specific BRC (140/157/39) appears among the 163 stale bindings;
BRC-43 derivation is the recovery-adjacent item and is in batch 1.
**Batch 2:** BRC-2 `cl-2-encrypt-hmac`, BRC-3 `cl-3-ecdsa-sig`,
BRC-44 `cl-044-reserved-namespaces`, BRC-46 `baskets-wide`,
BRC-65 `cl-65-labels`, BRC-98 `cl-98-prefix`, BRC-99 `cl-99-registry`,
BRC-111 `cl-111-label`, BRC-112 `cl-112-balance`, BRC-114 `cl-114-time`,
BRC-153 `cl-153-ref`, BRC-164 `cl-164-idtag` — all formatting-only and
cleared by the same single interface100 hash refresh once the batch-1
driver rerun passes (the per-file hash makes partial refreshes possible
but pointless unless the coordinator wants review-only splits).

## 7. Exact commands

Reproduce this triage (light, read-only; Windows or WSL, from repo root):

```bash
python3 -B conformance/core-wave-8/S04/triage.py
git log --follow --format="%H %cs %s" -- conformance/fixtures/interface100/fixtures.jsonl
git log --follow --format="%H %cs %s" -- conformance/fixtures/batch-v-main/verify/fixtures.jsonl
git log --format="%H %cs %s" -S bc11ab3534add35023d3a02378fd75bf353ab1f3ebde39808f9fb1fd9dedacef -- planning/capability-evidence.json
git log --format="%H %cs %s" -S c9173a35bb90ac364421249328b11a85c6f04fa79b1e3c3a8276152eec7ea028 -- planning/capability-evidence.json
git log --format="%H %cs %s" -S 51e7872f8832aaa12bf224ab97af68fb4a8400e57f72751638dd1a1dd32677c5 -- planning/capability-evidence.json
git log --format="%H %cs %s" -G fresh_event_origin -- pkgs/wallet/permissions.bend
git log --format="%H %cs %s" -S "fresh_event_origin(e, orig_match, method, op)" -- LAWS.bend PROOF.bend pkgs/wallet/permissions.bend
git show --stat 003d6a7fbbf082c1e1b45db207ff0f8dc2cb14e7
git show --stat 11c174ec87f3bd95f82bb02453fec88c8e6c0087
git show --stat 8cd260a968d634bd112dab067134067541314da2
```

Coordinator / S05 validator sequence (via the job queue; ARTIFACT pattern
as in EMBER-SWEEP-8 S01):

```bash
# baseline (expect exit 1, 163 problems) — already captured in .scratch/s8-evidence-baseline.log
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py
# affected reruns BEFORE crediting the semantic bindings:
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact pkgs/wallet/interface100.bend
# -> set ARTIFACT from the returned plan, then:
bash scripts/agent_job.sh job -- node conformance/interface100_driver.mjs "$ARTIFACT" conformance/fixtures/interface100/fixtures.jsonl
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact cli/verify_core.bend
# -> set ARTIFACT, then:
bash scripts/agent_job.sh job -- node conformance/fixtures/batch-v-main/verify/test-cli.mjs --core "$ARTIFACT"
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_plan_wallet_brc100_permissions_
# after S05 writes the reviewed fingerprint updates in planning/capability-evidence.json:
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py
# only once the plain baseline passes (exit 0):
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py --self-test
```

Caveats for whoever applies S05: (1) recompute all three current hashes at
the application HEAD — the worktree was moving during S04; (2) the law
`statement_bytes` refresh (256 → 298) is not validator-gated but should be
kept consistent; (3) if any batch-1 rerun fails on a touched id, that
binding stays semantic/open — do not re-fingerprint it to green; (4) S04
ran no Bend, proof, or conformance job, so every "safe to re-fingerprint"
above means "content verified unchanged", with the reruns in §7 still owed.
