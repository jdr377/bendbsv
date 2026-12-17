# BRC-155 recovery semantics - adjudication (Sweep 17)

Pin: `ReferenceRepos/BRCs/wallet/0155.md`, sha256
`ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`,
equal to the `planning/brc-coverage.json` entry for BRC 155 (verified by file
hash and by walking the JSON). Requirements inventory:
`planning/brc-formalization/reviews/0155.json` (R001-R023).

## The clauses

Read lines 65-77 (operations) and 91-107 (durability, concurrency).

Line 71 is the decisive sentence:

> With the synced counter (`highestIndex = nextIndex`, ...), rescan the
> **full** handed-out range `0..N-1` and re-add every address, funded or not,
> so a late payment to an address that was empty at restore time is still
> caught by a subsequent `discover`. Without the counter, fall back to a
> best-effort **gap-scan** that finds only already-funded addresses and stops
> after `gapLimit` consecutive empty indices.

So the pin fixes two different recovery outcomes:

| Input | Recovered entries | Stop rule |
|---|---|---|
| counter N supplied (N >= 0) | every index `0..N-1`, funded or not | none, exact range |
| counter absent | only addresses the scan found funded | `gapLimit` consecutive empty indices |

An explicitly supplied zero is a counter: it is the empty range `0..N-1` with
`N = 0`. It is **not** absence, and it must never start a gap scan.

## What the W16 wallet fixture asserted

`conformance/core-wave-16/B/w16_b_gap_scan_wallet.mjs` supplied funded hits
`0,2,5` with no counter and required active entries `0,1,2,3,4,5` plus
`nextReceiveIndex = 6`. The first part contradicts the pin's counter-less
outcome (`0,2,5` only); the frontier `6` is not stated by the pin at all.
The fixture also selected indexer rows from `progress.at(-1)` instead of the
lookup address, so it could not tell which addresses were actually scanned
(reproduced in `conformance/core-wave-17/A/repro_blind_spot.sh`; the
wrong-address mutant still printed `W16_B_GAP_WALLET_OK`).

## The four things the wallet was conflating

| Concept | Meaning | Where it lives |
|---|---|---|
| Scan history | ordered indices actually queried, with role and address | transient logs / progress; not durable |
| Derivation bookkeeping | address, keyID, prefix/suffix, locking script per index, needed to sign and to match indexer rows | registry `scriptDerivations` / `outpointDerivations` and entry metadata |
| Allocation frontier | `nextReceiveIndex` / `nextChangeIndex`: the next index `nextAddress` may hand out | registry counters |
| Recovered discovery entries | the `active` entries `discover` will scan after a restore | `receiveEntries` / `changeEntries` |

The pin's `recover` is about the fourth row. Keeping a contiguous derivation
range (row two) is useful and harmless; calling that range "discovered
addresses" (row four) is not what the pin says for the counter-less path.
The frontier (row three) is a separate policy: nothing in the pin says what
`nextIndex` becomes after a gap scan. This implementation's policy is
`max(previous frontier, last funded + 1, every recovered/allocated index + 1)`,
so an allocation can never reuse a recovered identity. A higher frontier
(for example, the end of the scanned window) is equally consistent with the
text; the reuse risk of `last funded + 1` for handed-out-but-unfunded indices
is accepted and documented best-effort behaviour.

## Comparison with the pure model and the exports

- `gap_scan` (`pkgs/protocols/receive_discovery.bend`) returns only funded
  indices and stops after `gap_limit` consecutive misses. It already had the
  pin's counter-less shape; nothing decided what to do with its output.
- `recover_full` is the counter path: it requires `count == counter`
  (single-word counter), refuses non-empty state without `force`, and
  materializes `0..n-1`. It is the right operation for a supplied counter and
  the wrong operation for absence. `count == counter` and the `< 2^32`
  single-word bound are implementation limits, not pin text.
- `allocate_next` appends at `next_index` and increments; on sparse state
  `{next: 6, entries: [0,2,5]}` it yields index 6 and entries
  `[0,2,5,6]` - no renumbering and no reuse. RCV1 already carries sparse
  entries, so representation and roundtrip are not a limitation.
- `library.bend` now exposes `receive_discovery_recover_gap` and
  `receive_discovery_recover_gap_scan` (the gap-scan composition in one
  decision), alongside the existing `recover_full` and `gap_scan` wrappers.
- Consumer ops: op 59 (`receiveAllocate`) and op 65 (`receiveRecover`) are
  the only C/JS entry points. Op 65 is full-range only: it cannot express a
  sparse gap result, and the W17 corpus never uses it as gap coverage.
  There is no op for `gap_scan` or `recover_gap`, so the new decision is
  Bend/library only in the current ABI. That is a recorded gap, not a pass.
  Exposing it would require a new consumer op and a rebuild of the consumer
  artifacts; the verified-build work in W16/W17 did not change the ABI.

## Verdict

The wallet advertises BRC-155 recovery (`recoverFromChain` doc comment) but
its counter-less path was a **local extension**: contiguous entries up to the
last funded index, which is neither the pin's sparse funded set nor the
counter path's full range. The W17 repair makes the counter-less path
BRC-155-shaped (sparse funded identities) while keeping the contiguous
derivation records and a monotonic frontier as labelled policy. The
counter path is unchanged and remains full-range.

## Corpus

`conformance/core-wave-17/B/recovery-corpus.json` distinguishes:
absent vs explicit zero; sparse `0/2/5` with gap 3 stopping before a hit at 9;
explicit 6 with the same hits; none funded; forced vs refused non-empty;
frontier reuse refused; duplicate and reordered index lists refused; the next
unused index; sparse RCV1 roundtrip; late discovery on a full-range restore;
and malformed RCV1 replies (trailing byte, truncated) rejected by both the JS
codec/op 59 and the C caller. `w17_b_check.py` runs it on the compiled Bend
decision, the public JS codec/allocation, and an independent C caller, with a
fixed denominator and exact per-surface sensitivity controls.

## Hint semantics (separate from credit)

The wallet's funding fact is "the indexer returned at least one row for this
address". That is an untrusted hint, not SPV evidence: spent-only or
already-tracked rows still reset the consecutive-empty run, and no row ever
credits funds by itself. A row credits only after ownership matching and
Bend SPV internalization. `hasHistory` is not surfaced by the current
indexer shape, so using returned rows as activity is a documented local
choice; a host that wants history-based gap resets must supply it.

