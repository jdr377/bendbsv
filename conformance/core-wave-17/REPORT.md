# Sweep 17 report - real lookup inputs, sparse recovery, interrupted restore

Status: **offline integration demonstrated**. Installed-wallet, live-wallet
and power-loss verdicts: **NOT RUN**. Sibling checkout `0c2ba70`:
**untouched** (read-only; every wallet run is a disposable archive).

## Intake

- Core HEAD `2fe274e89c5d959185e98661f4a1582b2383f4ee`, a checked descendant
  of `5cd9093`; working tree clean (no dirty paths) at intake. Local evidence
  commit during the sweep: `f2d14b1`.
- Sibling wallet `E:\bendbsv-wallet` HEAD
  `0c2ba702319e7bc243fb93a7f182d04ce8af745b`, clean, never edited.
- Pin `ReferenceRepos/BRCs/wallet/0155.md` sha256
  `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`
  equals the `planning/brc-coverage.json` entry for BRC 155 (verified by file
  hash and by walking the coverage JSON). The complete pinned text and
  `planning/brc-formalization/reviews/0155.json` (R001-R023) were read.
- `bd show bsv-av1e.35` read; the bead stays open (remaining BRC-155
  consumer surfaces, power loss, installed/live field work).
- Probe in WSL from `/mnt/e/bendbsv`
  (`run/probe-2/probe.log`):
  `bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'`
  -> node `v22.23.5`, cc `/usr/bin/cc`, `bend guide` and `bend base` ran,
  exit 0. Rule applied (AGENTS.md section 8): run Bend from a Linux/WSL2
  shell with the pinned toolchain on `PATH`; evidence lives outside
  `.scratch/` (section 4).
- Consumer inputs changed (library and receive-discovery sources), so the
  consumer artifacts were rebuilt from `f2d14b1`
  (`adapters/consumer/build.py --out .scratch/w17/consumer-build`,
  manifest `run/build-2/manifest.json`, ~279 s bounded child time). All 23
  artifact hashes are **byte-identical** to verified build `1824326`
  (`js/esm/wallet.mjs` `c2917716...`, wallet worker `21977200...`,
  `libbendbsv.a` `06f16815...`): the new library functions are unreachable
  from the current ABI, so the rebuild changes provenance, not behaviour.

## A - independently identify the addresses scanned

### Blind spot reproduced

`A/repro_blind_spot.sh` runs the W16 wallet test unchanged on the staged
archive, then replaces the unique indexed call
`scanAndAbsorb({ address: derived.address, deriv: derived.deriv })` with
`scanAndAbsorb({ address: 'wrong-address', deriv: derived.deriv })` and runs
it again. Both runs printed `W16_B_GAP_WALLET_OK` with exit 0
(`run/A-repro-3/baseline.log`, `wrong-address.log`). The W16 mock selected rows
from `progress.at(-1)`, never from the address argument.

### Address-keyed oracle

`A/w17_a_address_oracle.mjs` fixes an address table for
`(role, index)` under the fixed identity key (`receive:0..8`, `change:0..2`),
asserts the table is unique, and re-derives every literal through BRC-42 as an
independent check. The indexer returns rows only for the address it is
actually given; it never reads progress, a call count, or the value under
test. The test then asserts:

- ordered lookups equal the fixed expected sequence (receive `0..8` then
  change `0..2`), and no address is looked up twice;
- progress is validated separately: one progress event immediately before
  every lookup, its address equals the lookup address, and its role/index
  independently identify that address; a throwing progress callback does not
  abort;
- the gap-scan result keeps the funded identities `0,2,5` with their original
  indices (never renumbered), the frontier `6` is labelled policy, change
  entries carry the full schema, restart sees the same registry, `discover`
  scans exactly the recovered entries, and the next allocation is index 6.

Exact mutants (`A/w17_a_check.py`, each a string replacement in the staged
runtime, compared by exact failing-ID set):

| Mutant | Exact new failures |
|---|---|
| constant destination | `gap-ordered-lookups, gap-unique-destinations, gap-progress-fields, gap-index-step` |
| index swap | `gap-ordered-lookups, gap-progress-fields, gap-index-step` |
| receive/change confusion | `gap-ordered-lookups, gap-progress-fields, gap-role-monotone` |
| progress after lookup | `gap-progress-before-each-lookup` |
| progress names wrong address | `gap-progress-fields` |

### Hint semantics vs SPV credit

On a real regtest-style chain (real Bend-verified headers and BRC-74 BUMPs):

- a valid mined deposit at receive index 2 is internalized and credited
  exactly once (7000 sats), its entry keeps the seen mark, and a duplicate
  row in the same scan does not credit twice;
- a hint with no raw tx / Merkle path is skipped, credits nothing, and adds no
  seen mark;
- an unrelated mined output returned for receive index 1 fails ownership
  (`brc29-mismatch`) and is isolated (no abort, no credit);
- restart keeps the balance, `discover` does not re-credit, and a second
  forced recover neither re-credits nor loses the seen mark; the next
  allocation is index 3.

Before the W17 repair the same run aborted with `brc29-mismatch` on the
unrelated output (`run/replay-4/A/before-w16-only.log`), which is retained.

Indexer contract note: `src/interfaces.d.ts` declares
`getUtxosByScriptHash(scriptHashHex)`, while the wallet passes a P2PKH
address and the 1Sat adapter names the parameter `ownerOrScriptHash`. The
oracle keys on the exact string the wallet passes; the naming mismatch is
recorded, not silently assumed away.

## B - pinned semantics through pure Bend and exports

Adjudication: `B/SEMANTICS.md`. Summary:

- Line 71 gives two different outcomes. Counter supplied: full `0..N-1`,
  funded or not. Counter absent: only already-funded addresses, stopping
  after `gapLimit` consecutive empty indices. A supplied zero is a counter
  (empty range), never absence.
- The W16 fixture (hits `0,2,5` -> active entries `0..5`) was a **local
  extension**, not the pin's counter-less outcome; the frontier `6` is not in
  the text.
- Scan history, derivation bookkeeping, allocation frontier and recovered
  discovery entries are now documented separately. Sparse entries keep their
  durable identities; derivation records still cover scanned indices; the
  frontier is monotonic policy (`max(previous, last funded + 1, every
  recovered/allocated index + 1)`).

New pure Bend decision in `pkgs/protocols/receive_discovery.bend`:
`recover_gap` (validates strictly ascending unique identities, frontier ahead
of every entry, force on non-empty state; builds exactly the recovered
identities) and `recover_gap_scan` (the same over `gap_scan` output).
`library.bend` exports both. This is incremental: no arbitrary counter is
materialized and `recover_full` is untouched.

`B/w17_b_check.py` runs `B/recovery-corpus.json` on compiled Bend (12 cases),
public JS op 59/65 plus RCV1 (4), and an independent C caller (3): fixed
denominator 23 (Bend 12, JS 6, C 5), cohort guards reject a missing or extra case before result
selection, and per-surface sensitivity controls require a mutated expectation
to be rejected. Covered: absent vs explicit zero, sparse `0/2/5` with gap 3
stopping before a hit at 9, explicit 6 with the same hits, none funded,
forced/refused, frontier reuse, duplicate and reordered lists, next unused
index, sparse roundtrip, and late discover on a full-range restore.

Consumer ABI: op 65 is full-range only; there is no op for `gap_scan` or
`recover_gap`, so the new decision is Bend/library only. This is a recorded
gap (it would require a new consumer op and a rebuild), never substituted by
op 65 coverage.

## C - wallet adoption and interrupted restore

One ordered patch on the W16 series:
`C/patches/0001-w17-c-sparse-recovery-isolation-and-restore-merge.patch`
(sha256 `df505c3d...ac0f`). Repairs, all in `wallet_runtime.mjs`:

1. **Sparse discovery entries**: counter-less recovery persists only funded
   identities (the B decision's rule) instead of a contiguous range.
2. **Frontier policy**: `next*Index` is monotonic and covers every recovered
   or concurrently allocated identity.
3. **Per-hint isolation**: an unrelated/bad hint is reported through
   `onError` and cannot abort recovery; a duplicate row is not internalized
   twice.
4. **Credit bookkeeping**: a credited outpoint creates or updates the entry
   and its seen mark instead of having the later projection discard it.
5. **Schema completeness**: older change entries without
   `status/everFunded/seen` are normalized, not dereferenced blindly.
6. **Concurrent allocation**: entries allocated while a forced scan runs are
   merged; the final registry commit uses the latest snapshot version, so the
   allocation is not silently discarded.

Boundaries exercised (`A/w17_a_address_oracle.mjs`, same file before/after):
interrupted restore with no metadata (no partial receive range, no version
change, no derivation records), with existing metadata (forced rebuild does
not commit), and with a durable credit (credit and seen mark survive, retry
credits nothing twice); plus a forced rebuild racing a fresh allocation at
index 6 (entry preserved, frontier 7, unique indices).

The unchanged W16 wallet test now fails only
`gap-wallet-persists-full-scanned-range` (`run/A-w16-after-2/run.log`): that
fixture pinned the superseded contiguous behaviour. The old failure is kept,
not edited.

## Lead joins

| Check | Result |
|---|---|
| W17 replay (`run/replay-4`) | `W17_REPLAY_OK lanes=a,b,legacy oracle=address-keyed recovery=sparse controls=exact tracked=clean` |
| W16 strict controls + 10 negative controls | `INTEGRATION_C_OK actual=strict-exact altered=rejected-exact denominator=fixed` |
| Prior validator tests | `VALIDATOR_TESTS_OK 15` (against the W14-bound manifest `1824326`) |
| W15 C/JS export lane | `W15_B_EXPORT_OK` |
| Native S08/S13 on the rebuilt artifacts | `RESULT ok`, C/JS equal |
| Full offline sibling npm scope on the W17 archive | `WALLET_KIT_JS_OK`, `HEADER_STORE_OK`, `RECONCILER_OK`, `PEER_ADAPTERS_OK`, `RECOVERABLE_FLOW_OK`, `BRC100_OUTPUTS_OK` |
| Proof groups (`bsv_plan_cat_receive_discovery_`, `bsv_av1e_brc155_`) | `PREFLIGHT PASSED` (3 and 1 groups) |
| `audit_library_graph.py` | 101 modules, graph OK |
| `check_capability_evidence.py` | `EVIDENCE CHECK OK` (231 capabilities, 1694 refs) |
| Windows formalization validator | exactly the 15 recorded baseline errors, 0 warnings |

One bounded replay command (WSL, repository root):

```
python3 -B conformance/core-wave-17/replay \
  --build /mnt/e/bendbsv/.scratch/w17/consumer-build \
  --manifest /mnt/e/bendbsv/conformance/core-wave-17/run/build-2/manifest.json \
  --legacy-manifest /mnt/e/bendbsv/.scratch/wallet11/run.WjEcuSc6/manifest.json \
  --run-dir /mnt/e/bendbsv/conformance/core-wave-17/run/replay-4
```

The legacy control is bound to the retained W14 delta's build `1824326`; the
W17 lanes use the rebuilt consumer artifacts (identical artifact bytes).

## Evidence tiers

| Tier | State |
|---|---|
| Contract | Pinned BRC-155 text, 0155 review inventory, explicit surface applicability |
| Vectors | W17 A wallet oracle, W17 B sparse recovery corpus (Bend/JS/C), retained W16 baselines |
| General proof | Existing quantified BRC-155 laws; no new law this sweep |
| Kernel | NOT RUN (no `--verdict`) |

Separately: historical baseline (W16 contiguous fixture and W16 blind-spot
mock, retained), current execution (W17 oracle and corpus), patched wallet
(disposable archive), installed wallet (nothing installed), field evidence
(NOT RUN).

## Law-change summary

No existing law was changed. Added: none. Corrected: none. Strengthened:
none. Moved to fixtures: none. Retired: none. The new pure recovery helpers
follow the precedent of `gap_scan` and `recover_full`, which have compiled
corpus evidence and no quantified law; the W17 corpus is that evidence.

## Audit (Prompt B)

Submission SHA at audit start: `f2d14b1` (code), evidence HEAD `3c84c58`.
The audit stayed in context and reproduced each decisive claim from a fresh
staged archive before accepting it.

| Claim | Independent reproduction | Outcome |
|---|---|---|
| A wrong scan destination is invisible to the W16 test | `A/repro_blind_spot.sh`: baseline and `'wrong-address'` both exit 0 with the same marker | reproduced |
| The new oracle fails on the exact intended IDs | five mutants compared by exact failing-ID set (`run/replay-4/A/mutant-*.log`) | reproduced |
| A proof-backed deposit survives when the mock never reads progress | scenario 2 supplies no `onProgress` at all; the receive:2 deposit is still credited once | reproduced |
| Absent vs explicit 6 | gap: entries `0,2,5`, frontier 6; explicit 6: entries `0..5`, frontier 6; restart sees each; allocation is 6 in both | reproduced |
| Sparse state is not renumbered or reused | RCV1 roundtrip and op 59 on `{6,[0,2,5]}` -> index 6, entries `[0,2,5,6]` | reproduced |
| A bad bridge reply cannot be ignored while green | trailing-byte and truncated RCV1 rejected by the JS codec/op 59 and the C op 59 caller | reproduced |
| Second-role failure leaves no rebuild commit | version `0->0` (fresh), `2->2` (existing metadata); only the credit commit survives (`0->1`) | reproduced |
| Force/allocation race | version `6->8`, allocated index 6 preserved, frontier 7, entries `0,1,6` | reproduced |
| Wrong expectation or removed receipt cannot raise the score or shrink the denominator | W16 strict integration, 10 controls, every one `denominator_unchanged=True` (`run/w16-strict-1/strict.log`) | reproduced |

Defects found and repaired during the audit (not described and left standing):

1. The registry merge dereferenced `seen` on legacy change entries that never
   carried it, aborting `test_recoverable_flow.mjs`; every entry is now
   normalized to the full schema.
2. `internalizeDeposit` threw on an existing entry without `seen`, which the
   new per-hint isolation turned into a silently skipped credit; the credit
   path now creates or updates the entry and its seen mark.

Claim hygiene: the frontier is labelled policy, op 65 is labelled full-range
only, and no suite marker is equated with case evidence. Every W17 receipt is
from this sweep; W16/W15 results are labelled historical or re-run separately.
Host duties still untested here: caller-owned `onProgress`/`onError`
throttling, the proof source, header store, and CAS store atomicity.

Final exact outcomes: `W17_REPLAY_OK` (`run/replay-4`); full offline sibling
npm scope green (six suite markers); W16 strict controls
`INTEGRATION_C_OK`; native S08/S13 `RESULT ok`. Remaining blockers: no C/JS op
for gap recovery; power loss, cross-device and multi-writer stores;
installed/live field evidence.

## First unmet criteria

- Gap recovery has no C/JS ABI operation; it is exposed through
  `library.bend` only. Adding it needs a new consumer op and a rebuild.
- The frontier after a gap scan is policy, not pin text; a higher frontier
  would reduce index reuse for handed-out-but-unfunded addresses.
- Power loss, cross-device/network stores, multiple live writers,
  installed-wallet and live field validation remain unestablished.
