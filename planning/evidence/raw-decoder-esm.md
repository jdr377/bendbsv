# BRC-12 raw decoder proof and ESM qualification

The public law `bsv_plan_raw_decoder_deserialize_checked_sound` quantifies over
the original byte list and the transaction returned by
`TxBytes.deserialize_checked`. The sole premise is equality of the actual
result with `Done{tx}`. The conclusion supplies byte spans for which
`RawPayloadSpec.holds(wire, tx, spans) == True{}`.

The model and fixture expectations use the
[BRC-12 raw payload clause ledger](../requirements/raw-decoder.md) at pinned BRC
revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

| Ledger ID | Evidence |
|---|---|
| RD-01 | `bsv_plan_raw_decoder_word_evidence` connects production LE32 reads to the version and locktime spans. |
| RD-02 | `bsv_plan_raw_decoder_compact_prefix_evidence` and `bsv_plan_raw_decoder_count_evidence` connect the accepted CompactSize prefix and count to the model. `bsv_plan_raw_decoder_inputs_sound` and `bsv_plan_raw_decoder_outputs_sound` cover exact record count, wire order and remainder. The binary count bridge uses the word bits and the actual record list. |
| RD-03 | `bsv_plan_raw_decoder_input_sound` establishes the original 32 previous-hash bytes, LE32 index and sequence, length-delimited unlocking script, and untouched suffix. |
| RD-04 | `bsv_plan_raw_decoder_output_sound` establishes the original eight LE value bytes, length-delimited locking script, and untouched suffix. |
| RP-01–RP-04 | **LOCAL POLICY.** Strict minimal CompactSize, U32/remaining-input work guards, byte-domain validation, a single exact payload and the typed diagnostic tags. `bsv_plan_raw_decoder_trailing` proves that a nonempty suffix after a successful locktime read yields `Trailing`. |

The exact-read bridge uses `bsv_plan_raw_decoder_cursor_actual_exact`,
`bsv_plan_raw_decoder_cursor_split_width`, and
`bsv_plan_raw_decoder_split_consumes`. It preserves byte validity in the
suffix. The script bridge and the public count bridge use the same CompactSize
model witnesses for the 1-, 3-, and 5-byte forms. The existing
`bsv_plan_raw_decoder_compactsize_canonical_nine_byte_is_wide` law excludes the
canonical nine-byte form under RP-02. The list proofs check a supplied fold
step against the actual parser call, induct on the remaining count, and match
zero before inspecting the step. They also check zero-count and active-failure
behavior explicitly.

## Isolated Bend evidence

Bend 2.0.40 reported `ALL PROOFS CHECK` and exit 0 for each group.
The harnesses used the canonical law statements and proof bodies with their
transitive law dependencies and production imports.

| Bounded label | Selected names | Laws | Wall | Group peak RSS |
|---|---|---:|---:|---:|
| `raw-output-sound` | `bsv_plan_raw_decoder_output_sound` | 22 | 0.77 s | 151,696 KiB |
| `raw-input-sound` | `bsv_plan_raw_decoder_input_sound` | 25 | 0.80 s | 159,868 KiB |
| `raw-lists-sound` | `bsv_plan_raw_decoder_inputs_sound`, `bsv_plan_raw_decoder_outputs_sound` and both `_zero` and `_active_failure` laws | 34 | 0.97 s | 167,100 KiB |
| `raw-decoder-sound` | `bsv_plan_raw_decoder_deserialize_checked_sound`, `bsv_plan_raw_decoder_trailing` | 34 | 0.90 s | 171,560 KiB |

The bounded command for each extracted proof group was
`python3 scripts/run_bounded.py --label <label> --timeout 60 --max-rss-mb 2048 -- bend .scratch/<group>_proof.bend --check-only`.
The groups were named `raw_decoder_output_scope`, `raw_decoder_input_scope`,
`raw_decoder_list_scope` and `raw_decoder_public_scope` respectively.
The full gate below uses the maintained grouped checker for the same canonical
corpus.

The corresponding per-bead package loops checked 147, 148, 149 and 150 modules.
Each ran `bend <module> --check-only` under
`scripts/run_bounded.py --timeout 150 --max-rss-mb 2048`. The loop wall times
were 92.19, 89.07, 91.02 and 95.24 seconds, respectively. The four process
groups peaked at 880,864, 870,176, 867,772 and 891,360 KiB.

The retained false-suffix control exits 1 with `SOME PROOFS FAIL` in
0.51 seconds at 146,348 KiB group peak RSS. Its clean-payload law checks.
The added FF produces the specific `False{} / True{}` mismatch at
`accepts_extra_byte`.

```bash
python3 scripts/run_bounded.py --label raw-decoder-model-negative --timeout 60 --max-rss-mb 2048 -- bend conformance/fixtures/raw-decoder/extra_byte_negative.bend --check-only
```

## Emitted Node ESM

The `raw_decoder.mjs` release entry exports `decode_raw` on the default module
object. It accepts a Bend `List<U32>` with `Con` and `Nil` constructors and
returns the actual decoder's `Done{TransactionBytes}` or `Fail{TxWireError}`.
All four-byte decoded fields are unsigned JS numbers. Hashes, amounts and
scripts cross as byte lists. In particular the eight value bytes stay opaque
and in their original wire order.

The retained fixtures include empty lists, two ordered records per side,
distinct LE32 words above the signed boundary, both empty and nonempty
scripts, high amount bytes, and a canonical three-byte script length. Typed
rejections cover invalid ABI bytes, truncation, nonminimal count and script
prefixes, count/length resource bounds, and trailing bytes. Five inputs reuse
the earlier raw count vectors. Each fixture records input provenance,
independent expectation provenance and clause IDs. The driver checks the
exact fixture IDs fixed in the build manifest.

```powershell
$prep = python scripts/conformance.py --prepare-artifact conformance/raw_decoder_runner.bend | ConvertFrom-Json
node --max-old-space-size=1024 conformance/raw_decoder_driver.mjs $prep.artifact
node --max-old-space-size=1024 conformance/raw_decoder_driver.mjs $prep.artifact --mutate-expectation
```

The existing artifact helper emitted the module with Bend 2.0.40 in 0.75 s
under its 120-second compile budget. Node v22.23.5 passed 14/14 in the positive
run with exit 0 and `RESULT ok`. The altered first amount byte in
`raw-distinct-fields` caused the single expected mismatch, exit 1 and
`RESULT fail`. The mandatory gate bounds each Node process to 120 seconds
and a 1,024 MiB old-space limit. The preflight runs peaked at 56,172 and
56,164 KiB RSS.

| ESM fingerprint | SHA-256 |
|---|---|
| Runner dependency closure, as computed by the artifact helper | `e653f6f4c19564863b3af51ae000cec4c9bcf6fc9d7d9a651eff8c52ee9f5fcf` |
| Emitted module | `a3b2d8f997c71c5bde132bb0ef5c533515f746bdbc0884afd5d6543e04c5cd0d` |
| Driver | `e3ea4793a94782e815f33dfacaab002379f716ab8acb6b2da6cdb51c0c6825cb` |
| Scored fixture corpus | `c9e9f2f213977f3e4f000de763901771fc360ee5a80b3fdd04cc320d98a75747` |
| Reused wire corpus | `15fb0423b9d8db447e1cb4711f4dc660a7fcc2a3ad0d80866a559b509441d876` |

### 2026-12-04 shared byte traversal replay

The `bsv-shea` change re-emitted the original `decode_raw` entry point with Bend 2.0.40 in 0.67 seconds. Node 22.23.5 passed the 14 retained case IDs with exit 0 and `RESULT ok`. Altering the amount expectation failed only `raw-distinct-fields` with exit 1 and `RESULT fail`. The dependency fingerprint was `92271518c40dfc135a6e90864d1a40a1a0ab27bcd968f8628607a3f9811dcc17` and the ESM SHA-256 was `c3d3278454a223ebd428a5c1dcfdbe30a48a17f6f9c5483f67007a599b4885fd`.

### 2026-12-05 transaction reserialization replay

`bsv-6x1q` re-emitted the same decoder with Bend 2.0.40 in 0.81 seconds.
Node 22.23.5 passed the 14 retained fixtures with exit 0. The altered
`raw-distinct-fields` expectation failed on that case alone with exit 1.
The dependency fingerprint was
`0417ef1abbe39f93c6100335f9dd47a687f9cde8d84422778f84988387391b85`
and the ESM SHA-256 was
`d3c930de3caabdbe67d74dc2266adcb7f55ca35837cc3ec7729e03121d1175f6`.

The source-level theorem certifies the named payload success relation.
The ESM evidence measures the named Node runtime against the fixture corpus.
The scoped kernel verdict remains a separate follow-up.

## Combined verification gate

Run from the staged `codex/batch-xii-integration` worktree on the frozen tree
`3cdd3bf19d9090b31e2fc5bfa49f05e2dc3cf0dc`, subsequently committed as
`0edd94a3e15234bb6856c6c3142bab2fbce3f2ed`.

```powershell
$env:BSV_PROOF_SLOTS = '4'
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1 *>&1 |
    Tee-Object -FilePath .scratch/raw-decoder-combined-gate.log
```

The gate exited **0** and emitted
`=== SUCCESS: All proofs, modules and fixtures pass verification! ===`.
It took 1,576.77 seconds including launch. The proof runner emitted
`ALL GROUPS CHECK (103 groups, 2163 laws)`, with zero failed groups.
All 150 package checks passed. The two canonical files gained 148 law-source
lines and 170 proof-source lines, with zero deleted lines.

| Frozen gate fingerprint | SHA-256 of checked bytes |
|---|---|
| `LAWS.bend` | `5e0306ec9738f990f972f16973994382345e6b05d54dd0e3f0dc9850110cff8b` |
| `PROOF.bend` | `7b488ff0d6e9b13881143e40dec5e79d361bbe797586d0f7b54a826ae8cafb9f` |
| Package manifest from the grouped proof report | `111ef036674081ffe395adaa77e39da0068eac6b9b0810c437e94f462423b796` |
| `scripts/verify.ps1` | `10d0164d6bb7cbf70e8b6ee1a24631321c8df0ff610c6c9d5c1b55b3451090e4` |

The proof phase admitted four of four slots with 12,304 MiB available in
WSL at start. The per-group timeout was 540 seconds and the RSS cap was
3,072 MiB. It completed in 879.31 seconds, with 170 memory samples, minimum
MemAvailable of 9,433,356 KiB, and maximum group RSS of 1,672,300 KiB.

The last stage used the source-keyed emitted ESM artifact fingerprinted above.
The positive suite passed 14/14 in 0.0129 s of fixture processing and peaked
at 56,168 KiB RSS. The altered-amount control rejected the single pinned
fixture in 0.0127 s and peaked at 56,224 KiB RSS. The gate prints both
`RESULT ok` for the positive suite and
`raw decoder fixtures: 14 pass; altered expectation rejected (raw-distinct-fields)`.
