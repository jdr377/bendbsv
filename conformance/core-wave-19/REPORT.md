# Sweep 19 report - canonical GAP1 decoding at the Bend boundary

Status: **offline repair verified and replayed**. Installed-wallet, live-wallet,
network and kernel (`--verdict`) evidence: **NOT RUN**.

## Intake

- Core intake HEAD `cc132e73f86178108d218886cb8257dcd47470b6`, clean
  (descendant of `97f3517`). Sibling wallet `E:\bendbsv-wallet` HEAD
  `0c2ba702319e7bc243fb93a7f182d04ce8af745b`, clean, never edited.
- First submission `74805f22bcac62e41186ecea8805c24719870677` (preserved,
  superseded). Final revision after the audit corrections:
  `04f42568cd484c0dea1cc9dead16d7bb16f12ab3`. Both measured builds ran from a
  clean tree.
- The W18 build (`ea48767`, `js/esm/wallet.mjs` `756e64b8...`) was used only to
  reproduce the baseline. Its manifest and baseline evidence are unchanged.
- Pinned BRC-155 lines 65-107 were read. The pin supplies the gap-scan stop
  rule (line 71: stop after `gapLimit` consecutive empty indices). GAP1 wire
  canonicality is a **local ABI contract**, not a claim extracted from the pin.

## Baseline (unchanged W18 build)

`node conformance/core-wave-19/check_gap_tags.mjs .scratch/w18/consumer-build`
(prior test version, run via `git show 74805f2^:...`) exits 1:

```
FAIL gap-noncanonical-tag-2 ok recovered
FAIL gap-noncanonical-tag-255 ok recovered
FAIL gap-noncanonical-tag-1 ok recovered
```

The first unmet criterion is `gap-noncanonical-tag-2`. Only byte 4 (the tag)
changed; every frame was accepted as stopped, including tag 1 with scanning
fields still set, and each folded to `ok recovered`.

## Repair

`adapters/consumer/wallet_bridge.bend` (`decode_gap_progress`):

- tag must be exactly 0 (scanning) or 1 (stopped); every other byte rejects;
- scanning requires `misses < gap_limit`;
- stopped requires `misses = 0` and `gap_limit = 0` (the encoder's form);
- the reply body is bounded at 65021 bytes (`BENDBSV_MAX_REPLY_BYTES` 65024
  minus the 3-byte `[tag][u16 length]` header), so a resumed chunk cannot wrap
  the u16 blob length or the u16 hit count; 65021 still allows at most 8125
  hits;
- all rejects are the typed bridge status `1` with an empty output.

Audit follow-up (separate commit): a stopped collection grows the recovered
RCV1 by one 11-byte entry per hit, so a high-hit stop could wrap the u16 length
of that reply even though the GAP1 progress path was bounded. The recovered
reply now shares the 65021-byte budget, measured structurally with
tail-recursive folds (never by walking the encoded bytes, which overflows the
JS call stack). Hit counting in the GAP1 encoder also moved off
`Base.List.length` to the local tail-recursive fold.

`adapters/consumer/wallet.mjs` (`decodeGapProgress`) applies the same
canonical-field checks; `gapProgressBytes` already enforced them. Op 65 and its
full-range semantics are untouched.

Progress is host-supplied and unauthenticated: the codec proves that a frame
is canonical and Bend applies the stop rule to the supplied observations. It
does **not** independently prove that any scan happened.

## Controls (fixed denominator, independent encoders)

- One shared raw-frame corpus (`gap_frames.json`, 59 frames: 9 valid controls,
  malformed tags/fields/framing/counts/observation bytes, and every proper
  prefix of a 35-byte two-hit frame) is driven through all three boundaries:
  the public JS helper, the compiled `wallet_core.mjs` called directly
  (bypassing the helper), and the C `host.c` entrypoint with the wallet worker.
  The C lane receives the same bytes as tab-separated lines generated from the
  same JSON, not a re-encoding.
- `conformance/core-wave-19/check_gap_tags.mjs`: **63/63** (59 shared frames +
  4 programmatic budget cases). Every frame whose helper rejects is also sent
  through the compiled bridge directly; the per-case lines print
  `helper=throws core=reject`, so the bypass is caught at the Bend boundary
  even when the helper already rejects. Valid cases: incomplete, hit resume,
  6/8/9 prefixes (6 and 8 incomplete, 9 recovered), canonical stopped,
  canonical stopped refused, zero limit and exact stop. Rejections are status
  1 with zero output bytes, by exact case ID.
- `conformance/core-wave-19/check_gap_tags.c` through the driver: **63/63**
  (same 59 frames + the same 4 budget cases), compiled against
  `libbendbsv.a` (`host.c`) and driving the worker. The larger cases are in
  both lanes: 8061 hits plus 64 activity observations reaches a 65019-byte
  GAP1 and is accepted with 8125 hits, while the 65th observation would make
  65027 bytes and is rejected; 5909 stopped hits give a 65013-byte RCV1
  (65016-byte reply) and are accepted, while 5910 would make 65024 and are
  rejected. All valid frames still work; no non-canonical frame publishes.
- Original 6/8/9 distinctions are preserved by the unchanged W18 replay
  (prefixes 6 and 8 incomplete, 9 stopped).

## Bounded W18 replay

Run from `/mnt/e/bendbsv` with explicit absolute paths (final run directory
`.scratch/w19-final-89RwaY`, ignored; the first-submission replay was
`.scratch/w19-run-EF8sPN` and had the same marker):

```
python3 -B conformance/core-wave-18/replay \
  --build /mnt/e/bendbsv/.scratch/w19-final-89RwaY/build \
  --manifest /mnt/e/bendbsv/.scratch/w19-final-89RwaY/build.stdout.json \
  --run-dir /mnt/e/bendbsv/.scratch/w19-final-89RwaY/replay
```

Result: `W18_REPLAY_OK completion=explicit op69=bend-c-js wallet=adopting
bounds=enforced w16=strict w17=baseline-bbfb6a9 tracked=clean` (all seven
steps PASS, including artifact freshness and the strict W16 controls).

## Other checks

| Check | Result |
|---|---|
| Probe (`agent_job.sh probe`) | node `v22.23.5`, cc `/usr/bin/cc`, `bend guide`/`bend base` printed, exit 0 |
| `bend adapters/consumer/wallet_bridge.bend --check-only` | `ALL PROOFS CHECK` |
| `python3 scripts/proof_groups.py --check-prefix bsv_plan_cat_receive_discovery_gap_` | `PREFLIGHT PASSED (2 groups)` |
| `bend library.bend --check-only` | `ALL PROOFS CHECK` |
| `python3 scripts/check_capability_evidence.py` | `EVIDENCE CHECK OK` (231 capabilities, 1694 refs) |
| New build (final) | revision `04f4256`, 23 artifacts, `source_status []`; `wallet_core.mjs` `6dba5f25...`, `wallet.mjs` `aa30b45d...`, wallet worker `28d6f8e6...`, `libbendbsv.a` `5136eb76...` |
| New build (first submission) | revision `74805f2`; `wallet_core.mjs` `ca41fc7c...`, wallet worker `f8947039...`, `libbendbsv.a` `5136eb76...` |

## Law-change summary

- Corrected: `bsv_plan_cat_receive_discovery_gap_exact_stop` - the closed
  boundary now uses the real cursor 2 (two prior misses) and the comment no
  longer claims a different cursor than the statement.
- Added: `bsv_plan_cat_receive_discovery_gap_before_stop` - one miss short of
  the limit stays scanning and advances to cursor 3 with two misses.
- Ledger rows are in `planning/LEGACY-LAW-SCOPE.md`. The general exact-stop
  theorem over an arbitrary miss count remains a separate task.

## Evidence tiers

| Tier | State |
|---|---|
| Contract | Pinned BRC-155 lines 65-107 (stop rule); local GAP1 ABI canonicality |
| Vectors | 63 JS controls, 63 C controls over one 59-frame corpus, W18 replay corpus (A/B/C), 6/8/9 prefixes |
| General proof | Corrected exact-stop boundary and new before-stop checkpoint; proof groups pass |
| Kernel | NOT RUN |

## Remaining limits

- The general exact-stop theorem over an arbitrary miss count is unproved
  (separate task); closed boundaries and the compiled corpus cover it.
- Installed/live wallet, multi-writer/power-loss behaviour and network evidence
  were not exercised. No push, no Beads remote, no installs.
