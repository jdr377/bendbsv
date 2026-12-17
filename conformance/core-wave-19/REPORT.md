# Sweep 19 report - canonical GAP1 decoding at the Bend boundary

Status: **offline repair verified and replayed**. Installed-wallet, live-wallet,
network and kernel (`--verdict`) evidence: **NOT RUN**.

## Intake

- Core intake HEAD `cc132e73f86178108d218886cb8257dcd47470b6`, clean
  (descendant of `97f3517`). Sibling wallet `E:\bendbsv-wallet` HEAD
  `0c2ba702319e7bc243fb93a7f182d04ce8af745b`, clean, never edited.
- Implementation commit `74805f22bcac62e41186ecea8805c24719870677`; the tree
  was clean before and during the measured build.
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

`adapters/consumer/wallet.mjs` (`decodeGapProgress`) applies the same
canonical-field checks; `gapProgressBytes` already enforced them. Op 65 and its
full-range semantics are untouched.

Progress is host-supplied and unauthenticated: the codec proves that a frame
is canonical and Bend applies the stop rule to the supplied observations. It
does **not** independently prove that any scan happened.

## Controls (fixed denominator, independent encoders)

- `conformance/core-wave-19/check_gap_tags.mjs`: **27/27**. Calls the compiled
  `wallet_core.mjs` directly (bypassing the JS helper) and checks the public
  helper separately. Valid incomplete/complete controls and a canonical
  stopped frame stay accepted; unknown tags 2/255, stopped frames with
  scanning fields, scanning frames at/over the limit, zero limit, bad magic,
  truncated cursor/hit, trailing byte and observation bytes 3/255 reject with
  status 1 and no output.
- `conformance/core-wave-19/check_gap_tags.c` through the driver: **21/21**.
  Compiled against the build's `libbendbsv.a` (`host.c`) and driving the wallet
  worker. Same accept/reject set.
- Resumed-chunk boundary: 8061 hits (64507-byte GAP1) plus 64 activity
  observations reaches a 65019-byte body and is accepted with 8125 hits; the
  65th observation would make 65027 bytes and is rejected.
- Original 6/8/9 distinctions are preserved by the unchanged W18 replay
  (prefixes 6 and 8 incomplete, 9 stopped).

## Bounded W18 replay

Run from `/mnt/e/bendbsv` with explicit absolute paths (run directory
`.scratch/w19-run-EF8sPN`, ignored):

```
python3 -B conformance/core-wave-18/replay \
  --build /mnt/e/bendbsv/.scratch/w19-run-EF8sPN/build \
  --manifest /mnt/e/bendbsv/.scratch/w19-run-EF8sPN/build.stdout.json \
  --run-dir /mnt/e/bendbsv/.scratch/w19-run-EF8sPN/replay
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
| New build | revision `74805f2`, 23 artifacts, `source_status []`; `wallet_core.mjs` `ca41fc7c...`, `wallet.mjs` `aa30b45d...`, wallet worker `f8947039...`, `libbendbsv.a` `5136eb76...` |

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
| Vectors | 27 JS controls, 21 C controls, W18 replay corpus (A/B/C), 6/8/9 prefixes |
| General proof | Corrected exact-stop boundary and new before-stop checkpoint; proof groups pass |
| Kernel | NOT RUN |

## Remaining limits

- The general exact-stop theorem over an arbitrary miss count is unproved
  (separate task); closed boundaries and the compiled corpus cover it.
- Installed/live wallet, multi-writer/power-loss behaviour and network evidence
  were not exercised. No push, no Beads remote, no installs.
