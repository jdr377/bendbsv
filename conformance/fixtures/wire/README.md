# Wire regression fixtures (bsv-plan-wire-regressions)

Retained, pinned regression fixtures for the wire format family:
raw/Extended Format transactions, compound BUMP, TSC proofs, BEEF V1/V2
and Atomic BEEF, plus the shared-ancestor (diamond) merge. Expected data
never comes from the implementation under test.

## Layout

| file | executor | content |
|---|---|---|
| `fixtures.jsonl` | `conformance/wire_runner.bend` via `scripts/conformance.py --runner` (verify.ps1 step 6) | hex-argument lanes: raw tx parse/txid, EF roundtrip/project/error, BUMP validate/combine/trim, TSC roundtrip/root/error, BEEF V1/V2 roundtrip/error, diamond merge, STUMP roundtrip/compose |
| `atomic.jsonl` | `conformance/wire_driver.mjs` (verify.ps1 step 7) | structured lanes: Atomic BEEF outcome classes under pinned SPV anchor views and known-transaction trust sets; diamond merge/extract/verify |
| `pins.json` | -- | committed pinned inputs (all byte strings referenced by lanes) |
| `generate_wire_fixtures.py` | python3 stdlib | regeneration driver; recomputes every recomputable expectation at generation time and ABORTS on any mismatch |

The generator refreshes its wire rows from the committed pins. On existing
rows it checks the capability, inputs and expected outcome against the
generated values and preserves the original source metadata. It preserves
separately maintained wire rows and leaves the Atomic BEEF suite intact.

## Lanes

### Complete parsed results

- The synthetic three- and five-leaf BUMP rows compare all validation fields
  in order: eight little-endian block-height bytes, one tree-height byte and
  the 32-byte root.
- The reverse merge and both mark-upgrade orders compare exact serialized
  BUMP bytes and retain the marked flags.
- The TSC shape rows check block-hash target, index 12, five nodes and
  BRC-11 height 800000. The selector bytes are 00, 01, 02 and 03 respectively.
- The two published STUMP rows check the parsed trailer constructor in
  addition to the separately checked wire roundtrips.


### Raw and EF (raw-mainnet from ts-stack `Beef.test.ts`)
- `raw-mainnet-parse` / `raw-mainnet-txid` -- 1455-byte mainnet tx parses; dSHA-256 txid (internal order) equals the expected value
- `ef-known-roundtrip` / `ef-known-hi-roundtrip` / `ef-small-roundtrip` / `ef-small-hi-roundtrip` -- parse+reserialize byte-equality, including the 2^39-satoshi high-U32 boundary
- `ef-known-project` / `ef-small-project` -- raw projection byte-compared
- `ef-bad-marker` / `ef-truncated` / `ef-trailing` -- BadMarker / Truncated / Trailing

### Checked count guards (bsv-plan-checked-tx-count-bounds)
Synthetic count values for both public deserializers (raw and EF). The input/
output count is compared against the remaining cursor bytes (`Cursor.fits`)
before its low word is converted to Nat; the high word is checked first.
- `raw-count-zero` / `ef-count-zero` -- zero-count boundary: empty transaction parses/roundtrips
- `raw-count-lomax` / `ef-count-lomax` -- declared n_in 4294967295 (4-byte form) rejected by the remaining-bytes fits check, not by Nat conversion
- `raw-count-hi` / `ef-count-hi` -- 64-bit form with a nonzero high count word rejected before any Nat conversion
- `raw-count-fits-exact` / `ef-count-fits-exact` -- count equals the remaining bytes exactly: fits branch taken, parse still fails `Truncated`
- `raw-count-fits-minus1` / `ef-count-fits-minus1` -- count exceeds the remaining bytes by exactly one: rejected `TooLong`

### BUMP (block 813706 published compound + synthetic odd-tail trees)
- `bump-published-813706` -- the published BRC-074 compound folds byte-exactly to the published root (display form `57aab6e6...`; wire order pinned)
- `bump3-synthetic` / `bump5-synthetic` -- fold recomputed at regeneration
- `bump3-corrupt-sibling` -- corrupt sibling yields a DIFFERENT root, byte-compared
- `bump5-unmarked` -- no marked txid rejected (`NoMarkedTxid`)
- `bump1-single` -- single-txid path: root == the txid itself
- `bump-conflict-hash` -- conflicting sibling hashes at one offset rejected (`ConflictingHash`)
- `bump-truncated` -- byte-level parse failure (`BumpParseError`)
- `bump-combine-p1-p2` -- disjoint-path combine re-serializes byte-exactly
- `bump-combine-alt-sibling` / `bump-combine-alt-height` -- incompatible same-key proofs rejected (`RootMismatch` / `HeightMismatch`)
- `bump-combine-conflict-hash` -- tree-height mismatch rejected before merge (`HeightMismatch`)
- `bump-trim-p-merged-identity` -- trim is a no-op on an already-compounded proof
- `bump-trim-p-extra` -- trim folds away the unmarked subtree, preserving empty levels

### TSC (TS 2020.010-31 v0.5 / BRC-002 published vectors)
- `tsc-published-roundtrip` / `tsc-brc11-roundtrip` / `tsc-dup-roundtrip` / `tsc-empty-roundtrip` -- parse+reserialize byte-equality
- `tsc-published-root` / `tsc-brc11-root` / `tsc-dup-root` -- fold re-derived byte-exactly from pins
- rejection lanes for: truncated sibling, trailing byte, truncated target, node type 2, flags tree/composite, 65-node cap

### BEEF V1/V2 (BRC-62 published vector + minimal envelopes)
- `beef-v1-minimal-roundtrip` / `beef-v1-minimal-bump-roundtrip` / `beef-v1-brc62-roundtrip` -- parse+serialize byte-equality (BRC-62 vector, block 814435)
- `beef-v1-bad-presence` / `beef-v1-trailing` -- BadPresenceFlag / Trailing
- `beef-v1-bad-bump-index` -- parse OK, `check_bump_indices` rejects (BadBumpIndex)
- `beef-v2-minimal-roundtrip` / `beef-v2-minimal-bump-roundtrip` / `beef-v2-multi-bump-roundtrip` -- parse+serialize byte-equality
- `beef-v2-bad-format` / `beef-v2-truncated-txid` / `beef-v2-trailing` -- BadFormatFlag / Truncated / Trailing
- `beef-merge-diamond-ok` / `beef-merge-diamond-dedup-parent` / `beef-merge-diamond-left-branch` / `beef-merge-diamond-right-branch` -- shared-ancestor diamond merges, counts verified
- `beef-merge-conflict-bytes` -- same txid with different bytes rejected (ConflictingBytes)

### STUMP (BRC-119 SubTree Unified Merkle Path) -- 8 lanes
- `stump-nohash-roundtrip` / `stump-withhash-roundtrip` -- published STUMPs (with and without the 32-byte block-hash trailer) parse and re-serialize byte-exactly
- `stump-trailer16` / `stump-trailer31` -- short trailers rejected (`BadBlockHash`)
- `stump-trailer33` -- long trailer rejected (`Trailing`)
- `stump-zero-height` / `stump-height65` -- height out of 1..64 range rejected (`BadHeight`)
- `stump-compose-bad-offset` -- subtree slot out of range rejected at compose time (`Unsupported`)

### Atomic BEEF (BRC-0095, SPV anchor views) -- 21 lanes
- subject_mined / anchored / untrusted variants / full-raw termination / agreement (known matching/wrong/missing) / duplicate / missing subject / unrelated / bad bump index / forged bump / bad root / bad link
- shared-ancestor diamond: merged out-of-closure rejected (UnrelatedTransaction), extracted closure verifies end-to-end (AtomicVerified n=2), extract keeps exactly {D, P} and {D, Q}

### BRC-17 R-puzzle HASH160 template -- 7 lanes
- `rpuzzle-hash160-build` / `rpuzzle-hash160-checked-build` -- both `rpuzzle_lock_bytes` and `rpuzzle_lock_bytes_checked` emit the exact 33-byte BRC-17 HASH160 locking script for a 20-byte digest (`OVER 3 SPLIT NIP TRUE SPLIT SWAP SPLIT DROP HASH160 PUSH20 <digest> EQUALVERIFY CHECKSIG`)
- `rpuzzle-hash160-recognize` -- `recognize_rpuzzle_bytes` recognizes the 33-byte BRC-17 script and recovers the exact 20-byte digest
- `rpuzzle-hash160-reject-21bytes` / `rpuzzle-hash160-checked-reject-21bytes` -- both builders reject a 21-byte HASH160 digest as `Invalid`
- `rpuzzle-hash160-reject-bad-octet` / `rpuzzle-hash160-checked-reject-bad-octet` -- both builders reject a 20-element list containing non-octet `U32` (`256`) as `Invalid`

## Regeneration

```
python conformance/fixtures/wire/generate_wire_fixtures.py
```

The generator recomputes the published BUMP root (byte-exact against the BRC-002
display value `57aab6e6...`), both synthetic odd-tail folds, all three TSC roots,
and the raw-mainnet dSHA-256 txid before writing a single fixture line.
No private local oracle state is required.

## Notes

- The Atomic/SPV anchored lanes execute under ESM (node on the host,
  wall-clock bound only, no RSS watchdog): the ChainView trust set is not
  expressible as hex arguments to the Bend IO runner. Both libraries are
  compiled FRESH from current sources via the dependency-aware cache key.
- No law claims runtime correctness of the SPV decision path here; this is
  executable regression evidence retained in the ordinary gate.
- Every lane was demonstrated to fail nonzero under deliberately corrupted
  expectations (see .scratch/evidence/bsv-plan-wire-regressions.txt).
