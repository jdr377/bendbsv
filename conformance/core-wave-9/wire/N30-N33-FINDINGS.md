# Sweep 9 · worker-g · N30–N33 findings (bsv-av1e.34 / bsv-av1e.33)

Worker-g, repository `E:\bendbsv` (WSL `/mnt/e/bendbsv`). Base commit at the
start of this package: `e962528` ("Sweep9 N01: baseline + read-only --check …";
parent `f59d23d`, sweep baseline `313a37e`). Tree clean, no commit made.

**What was executed here (all cheap, no heavy queue):**

| Command | Exit |
|---|---|
| `python -B conformance/core-wave-9/wire/bump_witness.py --check` | 0 |
| `python -B conformance/core-wave-9/wire/bump_witness.py --emit` | 0 |
| `python -B conformance/core-wave-9/wire/wire_oracle.py --check` | 0 |
| `python -B conformance/core-wave-9/wire/wire_oracle.py --emit` | 0 |
| SHA-256 recomputation of the four pinned BRC documents | 0 (all match) |

**What was NOT executed:** no `bend`, no proof group, no fixture suite, no
build, no `agent_job.sh`, no `verify.ps1`, no `--verdict`. Every Bend/law
statement in this document is **UNRUN**; only the two Python oracles above
were executed. The oracles are models written from the pinned BRC text and
are validated against the frozen in-tree expectations (details below), never
against Bend output.

## Pin verification

Recomputed over `ReferenceRepos/BRCs/transactions/*.md` in this checkout and
compared with `planning/brc-coverage.json`:

| BRC | Path | SHA-256 (recomputed = pinned) |
|---|---|---|
| 62 | `ReferenceRepos/BRCs/transactions/0062.md` | `bfd8343fdd46f5ac4e82837df474ad0bab58480dbf047cecdb8b44cec6d5029c` |
| 74 | `ReferenceRepos/BRCs/transactions/0074.md` | `27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c` |
| 95 | `ReferenceRepos/BRCs/transactions/0095.md` | `fd78fbab40717284461b165484767d534c9baf5804716bd41b06f2f7ef83ae18` |
| 96 | `ReferenceRepos/BRCs/transactions/0096.md` | `a926b71552b4bb6f8bb95f0dabd7e21a445beaee7c1360edc9508e8d86944e79` |

Strength notes read from the pins: BRC-95 states MUST only for the header
layout and the two error conditions (Missing Subject, Unrelated
Transactions); it says nothing about trailing bytes, truncation, duplicates
or counts. BRC-96 defines the V2 record table but its row-58 prose conflicts
with the table on format-01 index placement (the preserved W3-J03
SPEC_CONFLICT). BRC-74 defines the binary/JSON formats in tables and prose
without RFC-2119 keywords for flags/heights/hashes; the checked-encode gate
is **local policy** (as `bump_wire.bend` already labels it).

---

# N30 · bsv-av1e.34 · every V1/V2/Atomic serializer entrypoint after S15

**Requirement.** Audit every V1/V2/Atomic serializer entrypoint after S15;
enforce byte, count, subject, txid and BUMP index preconditions in Bend.
Exercise 31/32/33-byte IDs, index last/equal count, malformed typed records
and trailing bytes; test overflow via small arithmetic helpers, never
allocate near a word limit; resolve unreachable `AtomicError.Trailing`
without breaking public v2; keep J09 attribution.

**Pins.** BRC-62 `bfd8343f…` (wire table lines 61–69; validation 172–191),
BRC-95 `fd78fbab…` (header 29–37, error conditions 65–71), BRC-96
`a926b715…` (record table 52–61, ordering 69).
Formalization rows: BRC-0062-R009 (PARTIAL), BRC-0062-R017 (PARTIAL),
BRC-0095-R001/R002 (IMPLEMENTED), BRC-0096-R003 (PARTIAL, prose tension),
BRC-0096-R004 (IMPLEMENTED).

## N30.1 Entrypoint audit

All line numbers are `pkgs/transactions/beef_wire.bend` (BW),
`pkgs/transactions/atomic_beef.bend` (AB) or `pkgs/merkle/bump_wire.bend`
(BUMP).

| Entrypoint | Kind | Guards present | Missing guard |
|---|---|---|---|
| `BW.encode_v1` (551–557) | total syntax encoder | none by design (header 545–550); uses `encode_bump_trusted` (531–540) | documented internal; `u64_from_nat_lo` count wrap (542–543), `bump_index_bytes` index wrap (512–517) |
| `BW.serialize_v1` (1487–1492) | checked entry | bump index < bumps length (`check_bump_indices` 604–616), BUMP representable (`ser_bumps` 1314–1334), raw tx reparse (`ser_v1_tx` 1437–1440) | count fits U32 (nBUMPs, nTx) |
| `BW.encode_v2` (1165–1171) | total syntax encoder | none by design (header 1128–1144) | same count wrap |
| `BW.serialize_v2` (1430–1431) | checked entry | txid-only width 31/33/non-byte (`txid_len` 1208–1217), bump index (`bump` 1242–1250), raw tx reparse (`ser_tx_bytes` 1182–1199), BUMP representable (`ser_bumps`) | count fits U32 |
| `AB.atomic_serialize` (479–481) | checked entry | subject 31/32/33/non-byte (`subject_len` 468–477), inner V2 checked (`inner` 454–459) | count fits transitively via V2 |
| `AB.atomic_parse` (446–447) | parser | prefix (`prefix_ok` 385–390), len ≥ 36 (`go2` 436–441), inner version dispatch (416–424) | subject `bytes_ok` (only length is checked) |
| `BUMP.encode_bump` (688–699) | checked entry | full structural shape (`encode_shape` 630–654) | none in scope (see N32) |
| `BUMP.encode_bump_trusted` (677–686) | trusted encoder | none (documented INTERNAL) | caller must have parsed/validated |

Adjacent parser dispatch (not a serializer): the original bead's first defect
(CLI `beef mode=graph` rejecting valid V1) is already fixed in place:
`cli/verify_core.bend:265-272` dispatches `0100beef` to `deserialize_checked`
and `graph_verify_v1`, and F01/CLI-F01 rows cover it. No action remains there.

Note on inner transaction counts: `tx_prefix.n_in`/`n_out` (BW:308–315,
287–294) use the same `read_count_nat` (no remaining-bytes cap) rather than
`TBytes.read_count`, which has one (`tx_bytes.bend:369-387`). A BEEF raw tx
with a huge declared count still fails `Truncated` because the loop is
bounded by the input bytes, and the checked serializer's `ser_tx_bytes`
reparses every emitted transaction with `TBytes.deserialize_checked`
(BW:1196-1199), so no unchecked bytes escape. Classification differs
(`Truncated` vs `TooLong`), acceptance does not.

Verdicts:

- **V1 checked serializer: PASS for index/BUMP/rawtx preconditions; GAP for
  count.**
- **V2 checked serializer: PASS for txid-only width, index, rawtx, BUMP;
  GAP for count.**
- **Atomic serializer: PASS for subject width/bytes and inner V2; GAP
  inherits count.**
- **Atomic parser: GAP for subject byte domain.**
- **`AtomicError.Trailing`: NOT unreachable** (see N30.3).

## N30.2 31/32/33-byte IDs, index last/equal count, malformed records, trailing bytes

Existing executed coverage (frozen F fixtures, `conformance/core-wave-6/F/fixtures.jsonl`;
NOT re-run here):

| Case | F row | Expected |
|---|---|---|
| txid-only 32 ok | W6F-F02-03 | Ok exact `02 00beef 00 01 02‖txid` |
| txid-only 31 | W6F-F02-04 | Fail:Truncated |
| txid-only 33 | W6F-F02-05 | Fail:Trailing |
| txid-only non-byte | W6F-F02-06 | Fail:BadFormatFlag |
| typed V2 index 0 / len 1 (last) | W6F-F02-07 | Ok |
| typed V2 index 0 / len 0 (equal) | W6F-F02-08 | Fail:BadBumpIndex |
| typed V2 index 5 / len 1 | W6F-F02-09 | Fail:BadBumpIndex |
| wire V2 index 253 / 253 (equal) | W6F-F02-01 | Fail:BadBumpIndex |
| wire V2 index 252 / 252 (equal) | W6F-F02-02 | Fail:BadBumpIndex |
| wire V2 index 252 / 253 (last) | W6F-F04-04 | Ok |
| wire V2 index 253 / 254 (last) | W6F-F04-05 | Ok |
| typed V1 index 0 / len 1 (last) | W6F-F02-14 (wire), W6F-F02-18 (typed) | Ok |
| typed V1 index 0 / len 0 (equal) | W6F-F02-19 | Fail:BadBumpIndex |
| wire V1 index 1 / 1 (equal) | W6F-F02-15 | Fail:BadBumpIndex |
| wire V1 trailing | W6F-F02-16 | Fail:Trailing |
| wire V1 header-only | W6F-F02-17 | Fail:Truncated |
| Atomic subject 31/32/33/non-byte | W6F-F03-02 / F03-01 / F03-03 / F03-04 | Truncated / Ok / Trailing / BadPrefix |
| Atomic inner txid 33 | W6F-F02-11 | Fail:Inner/Trailing |
| Atomic inner trailing | W6F-F03-07 | Fail:Trailing |

Gaps found (new independent rows, `W9-wire-sketch.jsonl`, generated by
`wire_oracle.py`):

1. **Atomic V1 inner trailing byte** is not exercised. F03-07 is V2 only.
   New row: `W9-N30-01-atomic-v1-inner-trailing-reject`, lane `atomic_parse`,
   bytes = `W6F-F03-06` bytes + `00`, expected `Fail:Trailing`
   (`atomic_error_of_wire` maps the inner V1 `BeefWire.Trailing` to the
   Atomic-level `Trailing`).
2. **Typed V1/V2 index == count with a non-empty BUMPs array** is not
   exercised (only 0/0). New rows:
   `W9-N30-02-typed-v1-idx-eq-len-nonzero-reject` (index 1, bumps 1) and
   `W9-N30-03-typed-v2-idx-eq-len-nonzero-reject` (index 1, bumps 1), both
   `Fail:BadBumpIndex`.
3. **Typed V1 index == last** is not exercised. New row:
   `W9-N30-04-typed-v1-idx-last-ok` (index 1, bumps 2), exact expected hex
   `0100beef026401010002…006401010002…000101000000000000000000 0101`
   (see the JSONL for the full string).

The wire oracle reproduces **33 frozen F rows** (wire1/wire2/wire1ser/
wire2ser/typed_*/atomic_parse) with **0 mismatches**, so the new rows use the
same independently validated layout model.

Install/run (coordinator):
`conformance/core-wave-6/F/fixtures.jsonl` gains the four rows (existing file,
coordinator edit), then
`bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --stage core`.

## N30.3 AtomicError.Trailing is reachable (dead-arm claim is stale)

Constructors of `AtomicError.Trailing` (AB:51–61):

| Site | Code | Reachable? | Witness |
|---|---|---|---|
| `atomic_error_of_wire` AB:392–400 | inner `BeefWire.Trailing` → `Atomic.Trailing` | **YES** | F03-07 (V2, retained), W3-J09-12, law `w6f_beef_atomic_parse_trailing` (LAWS:2470–2471); new V1 row W9-N30-01 |
| `atomic_serialize.subject_len` AB:468–477 | subject length > 32 → `Trailing` | **YES** | F03-03 (typed subject 33), law `w6f_beef_atomic_ser_subject_long` (LAWS:2465–2466) |

The original bead text ("AtomicError.Trailing is an unreachable dead arm",
`bd show bsv-av1e.34`) predates the S01-J09 attribution. S01 (register
`conformance/core-wave-8/REGISTER.md:9`) established that the parse lane
unwraps the wire `Trailing` (AB:392–400), while `Inner{Trailing}` is the
serializer-inner lane (F02-11). The spot check
`planning/brc-spot-checks/0095-atomic-beef-transactions.md:50-51,97` still
records the stale claim; it should be corrected, not the code.

**Resolution (no code change needed, public v2 untouched):** keep the arm,
add the V1 parse witness, and correct the spot-check note to say the arm is
reachable at two sites. BRC-95 itself attributes no `Trailing` outcome (only
Missing Subject / Unrelated), so the diagnostic is local policy; do not
remap it to `Inner{Trailing}` (that would break the J09 attribution and
F03-07/W3-J09-12).

## N30.4 Overflow via small arithmetic helpers

Two narrowing sites silently truncate a `Nat` above 2^32−1:

- `u64_from_nat_lo` (BW:542–543) is `U64{U32.from_nat(n), 0}`, used for both
  counts in `encode_v1` (BW:555,557) and `encode_v2` (BW:1169,1171);
- `bump_index_bytes` (BW:512–517) uses the same narrowing for `BumpAt`.

The truncation is documented in-tree
(`planning/brc-formalization/reviews/0062.md` finding 2; `GAPS.md`), not
proved. Proposed cheap witnesses (no list is ever allocated):

```bend
law w6f_beef_u64_from_nat_lo_wraps_at_2pow32:
  {BeefWireS.u64_from_nat_lo(4294967296n) == U64.U64{0, 0} : U64.U64}

law w6f_beef_bump_index_bytes_wraps_at_2pow32:
  {BeefWireS.bump_index_bytes(BeefWireS.BumpAt{4294967296n}) == [1, 0] : +List<U32>}

law w6f_beef_count_nat_fits_boundary:
  {CodecProofs.nat_fits_u32(4294967295n) == True{} && CodecProofs.nat_fits_u32(4294967296n) == False{} : Bool}
```

## N30.5 Exact proposed patch

**(a) Serialize-side count guard** (no public type change; the total syntax
encoders stay total):

```bend
# near u64_from_nat_lo (BW:542)
def count_fits_u32(n: Nat) -> Bool:
  Nat.is_lt(n, 4294967296n)

def count_gate(ok: Bool) -> Result<&2, &2, BeefWireError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{TooLong{}}

def v1_count_gate(beef: BeefV1) -> Result<&2, &2, BeefWireError, Unit>:
  match beef:
    case BeefV1{bumps, txs}:
      match count_gate(count_fits_u32(List.length(&2, BumpWire.Bump, bumps))):
        case Fail{e}:
          Fail{e}
        case Done{_}:
          count_gate(count_fits_u32(List.length(&2, BeefTxBytes, txs)))

def serialize_v1.gate(beef: BeefV1, r: Result<&2, &2, BeefWireError, Unit>) -> Result<&2, &2, BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      serialize_v1.checked(beef, check_bump_indices(beef))

def serialize_v1(+beef: BeefV1) -> Result<&2, &2, BeefWireError, +List<U32>>:
  serialize_v1.gate(beef, v1_count_gate(beef))
```

and the V2 analogue (`v2_count_gate` over `BeefV2{bumps, txs}` with
`BeefV2Record`). Why this is sound: every `BumpAt{index}` is already
range-checked against `bumps_len` by the existing pass, so once
`bumps_len` fits U32 every emitted index fits; counts are the only remaining
truncation source. No existing fixture can construct a >2^32-element list, so
the guard is unobservable in tests except through the unit laws above.

**(b) Parse-side subject byte domain** in `atomic_parse` (AB:426–434):

```bend
def atomic_parse.subject_ok(+inner: +List<U32>, +subject: +List<U32>, ok: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:
  match ok:
    case True{}:
      atomic_parse.subject(inner, subject)
    case False{}:
      Fail{BadPrefix{}}

def atomic_parse.split.go(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:
  match ok:
    case True{}:
      +subject = take_bytes(32n, Validated.drop_n(4n, bs))
      atomic_parse.subject_ok(Validated.drop_n(36n, bs), subject, Validated.bytes_ok(subject))
    case False{}:
      Fail{BadPrefix{}}
```

This mirrors `atomic_serialize` (which already rejects a non-byte subject as
`BadPrefix`) and is reachable only from the C ABI / typed callers, since hex
bytes can never carry a word ≥ 256. It changes an input that currently parses
(returning a non-byte subject) into a typed rejection; it does not change any
retained fixture (all use byte subjects). Coordinator should confirm the
error-taxonomy choice (`BadPrefix`, matching the serializer) before landing.

**(c) Parse-side count cap:** do **not** change it silently. Adding the
`Cursor.fits` check (mirroring `TBytes.read_count.narrow`, `tx_bytes.bend:369-387`)
to `read_count_nat.hi_check` would reclassify `conformance/core-sweep-3/J/W3-J01.jsonl`
row `W3-J01-07` (`0100beeffc`, nBUMPs 252, no bytes) from `Fail:Truncated` to
`Fail:TooLong`. BRC-62 does not require an upfront cap, the loop is bounded by
the remaining bytes, and exhaustion is fail-closed, so the recommended
disposition is: keep `Truncated`, record the rationale, and add the cap only
if the coordinator accepts the fixture change (with a supersession note, not a
silent edit). The serialize-side guard in (a) is independent and recommended.

## N30.6 Remaining obligation

- Land the serialize count guard + unit laws, the atomic subject parse check,
  and the four new F rows; run `check_f.py --stage core` and the `w6f_beef_`
  proof prefix (coordinator heavy queue).
- Decide the parse count-cap disposition (documented above).

---

# N31 · bsv-av1e.34 · tractable wire inverse components

**Requirement.** Prove tractable wire inverse components starting with
`txidonly_roundtrip_iff` and explicit well-formed domains; state
preconditions and remaining composition gaps; run F executable suites and
negative controls separately from F self-test; preserve W3-J03 ambiguity; no
universal claim from finite fixtures.

**Pins.** BRC-96 `a926b715…` table 52–61 (format 02 = 32-byte txid in reverse
byte order); BRC-62 `bfd8343f…`; BRC-95 `fd78fbab…`.
Formalization: BRC-0096-R004 IMPLEMENTED (closed single vector only,
`bsv_plan_beef_v2_txid_only_roundtrip`), BRC-0062-R009/R017 PARTIAL.

## N31.1 Current state

- `BeefWire.deserialize_v2_checked` BW:1125–1126; txid-only read
  `tx_v2.txid` BW:951–964 (`Cursor.read_exact(32, 32, c)`).
- `BeefWire.serialize_v2` BW:1430–1431; txid-only width check
  `serialize_v2_record.txid_len` BW:1208–1217; byte check BW:1201–1206.
- Existing closed law `bsv_plan_beef_v2_txid_only_roundtrip` (LAWS:2174–2176)
  is a single fixture, not the general statement.
- The proposed helper and law (`conformance/core-wave-6/F/proposed_laws.bend:19-36,80-86`)
  are **not** in `beef_wire.bend` or `LAWS.bend` (grep: no `txidonly32_roundtrip_ok`,
  no `w6f_beef_ser_txidonly_roundtrip_iff`).
- Sweep-8 S15 (`conformance/core-wave-8/REGISTER.md:23`) landed the checked
  `serialize_v1` and two V1 serializer laws; it did not address the quantified
  roundtrip, the count caps or the Atomic arm.

**Verdict: OPEN.** The iff is tractable but not yet proved; it needs three
independently bounded components (below), the first two of which are new.

## N31.2 Law statement and preconditions

Full law text in `PROPOSED_LAWS.bend` (N31 block):

```bend
law w6f_beef_ser_txidonly_roundtrip_iff:
  for +xs: +List<U32>
  {BeefWireS.txidonly32_roundtrip_ok(xs) == (Validated.exactly_32(xs) && Validated.bytes_ok(xs)) : Bool}
```

Well-formed domain: `Validated.exactly_32(xs)` (32 elements, no more/less)
and `Validated.bytes_ok(xs)` (every element < 256). No other precondition is
needed; `NoBump`, empty BUMPs and a nil remainder are structural.

Component chain:

1. `w6f_beef_exactly_32_bounds` (new): `exactly_32(xs)` equals
   `! (len < 32) && ! (32 < len)`; this is what turns the serializer's
   `txid_len` branches off exactly on the domain. Proof plan: two
   quantified auxiliaries (`count_at_least n xs == Nat.is_le(n, len)` and
   `rest_is_nil(drop_n n xs) == Nat.is_le(len, n)`) plus Nat trichotomy.
2. `w6f_beef_wire_list_eq_refl` (new): `BeefWire.list_eq(xs, xs, True) == True`.
   Proof: the same constructor induction as the already proved
   `BeefProofs.hash_eq_refl_pf` (`pkgs/transactions/beef_proofs.bend:264-273`)
   with `U32.is_eq` reflexivity.
3. `w6f_beef_ser_txidonly32_bytes` and `w6f_beef_deserialize_txidonly32`
   (new): under the domain, serialize emits exactly
   `[2,0,190,239,0,1,2] ++ xs` and that parses back to the singleton.
   Serializer proof: reduce through `serialize_v2.checked → check_bump_indices_v2
   (txid-only unchanged) → ser_bumps(Nil) → serialize_v2_records → txid_len
   (both comparisons false by 1) → txid_bytes (bytes_ok) → Done`, then
   `serialize_v2.records` returns `encode_v2(beef)` which is the literal bytes.
   Parser proof: version, two counts, format 02, `read_exact(32,32)` with
   exactly 32 bytes, nil remainder.
4. The iff is then `list_eq_refl` plus case analysis on
   `exactly_32`/`bytes_ok` (both Bool): when the RHS is false, either the
   length is not 32 (the two `Nat.is_lt` comparisons give Truncated or
   Trailing) or the byte domain fails (`BadFormatFlag`), so the helper is
   false in every branch.

## N31.3 F suites versus F self-test

Per the sweep rules and `conformance/core-wave-6/F/README.md:21-27`, run
separately (one heavy job each, coordinator queue):

```bash
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --stage all
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --self-test
```

Note: `--self-test` prepares both artifacts itself (`check_f.py:127-132`)
and runs only the two altered-expectation controls; it is not a substitute
for `--stage all`, and `--stage all` does not exercise the altered controls.
The S18 audit (conformance/core-wave-8/S18-BEADS-AUDIT.md §2) records that the
last F self-test/node evidence is not credited to track F; the receipt must
be produced fresh.

## N31.4 W3-J03 preserved

W3-J03 is a SPEC_CONFLICT: BRC-96's table orders format-01 records as
`01 || index || rawtx`, its row-58 prose says rawtx then index. The codec
follows the table (BW:999–1000, 1147–1154); F04-07 pins the table reading of
the tiny prose-shaped bytes (`Ok bumps=0 txs=1 idx=1`). Do not "fix" either
side; do not infer universal roundtrip from the fixture.

## N31.5 Remaining composition gaps

- V1 general inverse (`serialize_v1(parse_v1(bs)) == bs` for well-formed bs)
  and V2 general inverse for raw/BUMP records: OPEN (record-level pieces
  exist: `ser_tx_bytes` runtime reparse, BUMP E05 work; no quantified law).
- Parser-to-serializer direction for txid-only is covered by N31.2(3); the
  serializer-to-parser direction needs the case analysis in N31.2(4).
- Next tractable component (statement to design with the coordinator): a
  parse-range invariant "any `Done{beef}` from `deserialize_v2_checked` has
  only 32-byte txid-only payloads", by induction over
  `v2_records.go`/`parse_v2_record` (the reader is `Cursor.read_exact(32, 32)`).
  It supplies the well-formed domain from the parser side, complementing the
  serializer-side iff. Not landed, not claimed.
- No universal claim may be made from the 33 F rows or the 121 E rows; the
  quantified laws are the only general evidence.

---

# N32 · bsv-av1e.33 · S14 OPEN-A duplicate and ordering rejection proofs

**Requirement.** Take S14/NOTES.md OPEN-A duplicate and ordering rejection
proofs first; quantify over the intended invalid class with non-vacuous
witnesses; exercise E07 and adjacent valid/invalid encodings; record actual
remaining JSON and E05 proof obligations.

**Pins.** BRC-74 `27dff591…` (Level table 53–59, Leaf table 61–68, Flags
table 70–77). Formalization: BRC-0074-R011 (flags 00/01/02 IMPLEMENTED),
BRC-0074-R016 (PARTIAL), BRC-0074-R024 (offset bounds/order PARTIAL).
Ledger rows: `planning/LEGACY-LAW-SCOPE.md` (S14 rows for the 12 landed
`bsv_w6e_*` laws).

## N32.1 Current state

- Checked encode gate: `BumpWire.encode_shape` BUMP:630–654, first-error
  order shape → duplicate → order at BUMP:520–524, 606–628.
- `level_has_dup` BUMP:580–592, `canonical_order` BUMP:239–244,
  `level_order_err` BUMP:594–604.
- Landed S14 laws (`LAWS.bend:2365-2456`): flag3, flag1+hash, height 0/65,
  empty level 0, merge nil, two shape-gate congruences, four tree lifts.
  **No duplicate/bad-order law is landed** (the S14 disposition table keeps
  them OPEN; `conformance/core-wave-8/S14/PROPOSED_LAWS.bend:138-141`).
- E07 (`conformance/core-wave-6/E/W6-E07.jsonl`, 17 rows, the promoted
  S14 sketch) is **not executed by the retained checker's default run**:
  `check.py:23` `ALL_ITEMS = ("E01","E02","E03","E04","E06")`. The wave-8
  register records a 138/138 run with `--items E01..E07` (E07 17/17), but
  that explicit item list is not retained as the default, so a fresh run
  must pass it again (command below).

**Verdict: PARTIAL.** The laws are proposed and tractable, but unlanded; E07 is
not run by the retained checker's default item list.

## N32.2 Law statements (exact text in `PROPOSED_LAWS.bend`)

```bend
law bsv_w6e_bump_encode_rejects_duplicate_offset:
  for +lv: +List<BumpWire.Leaf>
  for hshape: {BumpWire.level_shape_err(lv) == None{} : Maybe<BumpWire.BumpError>}
  for hdup: {BumpWire.level_has_dup(lv) == True{} : Bool}
  for hne: {List.is_empty(&2, BumpWire.Leaf, lv) == False{} : Bool}
  {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.DuplicateOffset{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

law bsv_w6e_bump_encode_rejects_bad_order:
  for +lv: +List<BumpWire.Leaf>
  for hshape: {BumpWire.level_shape_err(lv) == None{} : Maybe<BumpWire.BumpError>}
  for hnodup: {BumpWire.level_has_dup(lv) == False{} : Bool}
  for hord: {BumpWire.canonical_order(lv) == False{} : Bool}
  for hne: {List.is_empty(&2, BumpWire.Leaf, lv) == False{} : Bool}
  {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}}) == Fail{BumpWire.BadOrder{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}
```

Preconditions are explicit: shape-valid level (so the first-error gate
reaches the order check), non-empty level 0, and the duplicate/order property
that selects the constructor. Proof reduction expected (UNRUN):
`encode_shape` with tree height 1 and one level reduces `check_height` and
the level-count check by `{==}`; `hne` rewrites `level0_ok` to `True`;
`level_err(lv) = level_err.go(level_shape_err(lv), level_order_err(lv))`
is rewritten by `hshape`, then `level_order_err.go(True, _)` (or
`go(False, False)`) reduces to the expected error by `{==}`; finally
`encode_bump.go(Some{e}, b)` reduces to `Fail{e}`.

Non-vacuous witnesses (closed instances exist in the retained E01 suite, same
premise set and same conclusion):

- duplicate: `W6-E01-duplicate-offsets` (enc, `fail:DuplicateOffset`) and
  `W8-S14-enc-duplicate-offset-L1` (E07);
- bad order: `W6-E01-unsorted-offsets` and `W6-E01-level1-unsorted` (enc,
  `fail:BadOrder`).

The two per-flag shape lemmas (`leaf_shape_err(Leaf{off,0,h}) == None` and
flag 2 under `exactly_32`/`bytes_ok`) are also proposed so `hshape` can be
discharged for the canonical leaf class instead of assumed forever.

## N32.3 E07 and adjacent encodings

- Run E07 now (coordinator), reproducing the register's 138-row run:
  `bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/E/check.py --items E01,E02,E03,E04,E06,E07`
  then add `"E07"` to `ALL_ITEMS` (`check.py:23`) so the retained default runs
  it. The explicit item list already satisfies `check.py`'s validation (all
  rows carry id/item/cap/args/expected/note), so no code change is needed for
  the first run.
- Adjacent valid/invalid encodings missing from E01/E07 are in
  `W6-E08.proposed.jsonl` (7 rows, generated by `bump_witness.py --emit`):
  enc duplicate at L0, enc bad order at L0 and L1, enc ascending accepted,
  wire unsorted accepted (parser sorts; tree height 2, marked offset 3, root
  `h2(C, h2(A, B))`), wire unsorted with asymmetric hashes, JSON unsorted
  accepted. Install as
  `conformance/core-wave-6/E/W6-E08.jsonl` and run
  `... check.py --items E08` (a new file; the coordinator owns the move).
  The `root`/`fromjson` expectations are computed by the oracle's BRC-74
  model, which reproduces **34 frozen E03/E04/E07 leaf roots with 0
  mismatches** and the published example root.
- Note the parser/serializer asymmetry is intentional: `parse_bump` sorts
  levels (BUMP:302, 271) and rejects only duplicates, while the typed encoder
  rejects descending order (`BadOrder`). Wire-unsorted is therefore a valid
  neighbour, not a bug.

## N32.4 Actual remaining JSON and E05 obligations (not closed)

- OPEN-B `bsv_w6e_bump_json_u64_decimal_exact`: see N33.
- OPEN-C general JSON round trip (`json_to_bump(bump_to_json(b)) == Done{b}`
  for canonical b): needs the parser/emitter inverse and E05(1) congruence;
  vectors W6-E03/E06 do not discharge it.
- OPEN-D E05(1) width-3/general validate fold == tree fold; exact stuck goal
  `conformance/core-wave-6/E/proposed_proofs.bend:63-68`.
- OPEN-E E05(2) merge idempotence; prerequisites in N33.

---

# N33 · bsv-av1e.33 · decimal exactness and E05 merge/fold prerequisites

**Requirement.** Split decimal exactness and E05 merge/fold prerequisites
into independently bounded lemmas; start with comparison reflexivity and list
equality or hash shape congruence as the blocked goal requires; publish
reduced stuck goals if necessary; exercise BUMP consumer availability and
implement the missing safe public operation or document the boundary with
exact obligations.

**Pins.** BRC-74 `27dff591…` (JSON encoding 158–162, root calculation 263–354,
merging 356–388). Formalization: BRC-0074-R013/R015/R016/R017/R019 PARTIAL.

**Verdict: PARTIAL.** The two prerequisite lemmas and the singleton merge are
bounded and proposed; the multi-leaf merge, the general decimal theorem and
the consumer BUMP operation remain open.

## N33.1 Independently bounded lemmas (proposed, UNRUN)

Exact law text in `PROPOSED_LAWS.bend`, proof text in `PROPOSED_PROOFS.bend`.
Sweep-8 S14 (`conformance/core-wave-8/REGISTER.md:22`) landed the 12 tractable
`bsv_w6e_*` laws; the rows below are the blocked E05(2) prerequisites it
explicitly left open.

| Lemma | Statement | Why bounded |
|---|---|---|
| `bsv_w6e_bump_u64_cmp_refl` | `for x: U64.U64 {U64.cmp_u64(x, x) == EQ{} : Cmp}` | one Word(64) induction through the existing U64 bridge `U64Proofs.u64_cmp_eq_word64_pf` + `WordProofs.word_cmp_refl` |
| `bsv_w6e_bump_list_eq_refl` | `for xs {BumpOps.list_eq(xs, xs, True{}) == True{}}` | list induction; same shape as the already-proved `BeefProofs.hash_eq_refl_pf` |
| `bsv_w6e_bump_merge_leaves_self_flag0/1/2` | singleton self-merge returns the leaf for canonical flags 0/1/2 | after the two lemmas the branch selection is closed; no multi-leaf walk |
| `bsv_w6e_bump_merge_levels_self_singleton` | `merge_levels([[l]],[[l]]) == Done{[[l]]}` | one level; outer-list reversal is identity on a singleton |

Where the merge proof gets stuck today, verbatim from S14/NOTES.md §5:
`BO.merge_leaves.go([], [l], [], l, U64.cmp_u64(offset_of(l), offset_of(l)), EqInfo{eq_flag.go(Cmp.is_eq(U32.cmp(flags,1)), …), list_eq(hash,hash,True), …}) == Done{[l]}`.
The two lemmas above rewrite exactly the two symbolic positions
(`cmp_u64(off,off)` and `list_eq(h,h,True)`); the flag literals then reduce.

The multi-leaf induction still needs sortedness preservation for the merge
walk (no lemma exists). That is the remaining E05(2) obligation.

## N33.2 Decimal exactness (S14 OPEN-B)

Closed boundary cases proposed now:

```bend
law bsv_w6e_bump_u64_decimal_zero:
  {BumpWire.u64_decimal(U64.U64{0, 0}) == "0" : String}
law bsv_w6e_bump_u64_decimal_ten:
  {BumpWire.u64_decimal(U64.U64{10, 0}) == "10" : String}
```

General theorem (OPEN, do not land):
`for x: U64.U64 {parse_u64_dec(u64_decimal(x)) == Done{DecOut{x, SNil{}}}: Result<…>}`.

Reduced stuck goals (source inspection, no verbatim normal form claimed):

1. `skip_ws`/`json_digit_val` on `digit_char(d)` for symbolic `d < 10`:
   the normalizer cannot select the literal `Chr{32/9/10/13/48..57}`
   branches because the code is `U32.from_nat(Nat.add(48n, U32.to_nat(d)))`.
   A variable `U32` cannot be case-split even with a bound premise; a proof
   needs a binary `Word(32n)` digit representation plus a bound invariant.
   No such digit lemma exists in-tree.
2. Division-algorithm reconstruction:
   `mul10_add(divmod10(x).first, divmod10(x).second) == Some{x}`
   (i.e. `10*q + d == x`, `d < 10`) over the four-16-bit-limb `divmod10`
   (BUMP:851–872) and the overflow-checked `mul10_add` (BUMP:1156–1202).
   No U32 division/modulo reconstruction lemma exists today.
3. Fuel sufficiency of the `20n` iteration bound (`10^20 > 2^64`).

## N33.3 Hash shape congruence (E05(1) prerequisite)

`Hash.hash256` is an opaque interface: its output length/byte domain (`exactly_32`,
`bytes_ok`) is not reducible and is taken as a premise by in-tree consumers
(e.g. `pkgs/transactions/tx_frame_proofs.bend:61`). `planning/PROOF-ENGINEERING.md`
§4 says to treat hash compression as a named interface, never as a `True` callback.
Proposed boundary (not a theorem): a `hash256_shape` premise pair
(`exactly_32(hash256(m))`, `bytes_ok(hash256(m))`) supplied by the hash interface,
plus the tractable `Bool.and` decomposition for `leaf_to_node.hash`'s validity
argument. The E05(1) stuck goal itself stays open (S14/NOTES.md §5 verbatim).

## N33.4 BUMP consumer availability

Grep over `adapters/consumer/` for `Bump|BUMP|bump`: **0 hits**. The consumer
opcode table (`adapters/consumer/protocol.h:7-69`) has no BUMP operation;
op 31 is free between `OP_TX_FRAME = 30` and `OP_BRC43 = 32`. Library exposure
exists (`library.bend:38-40`, capability 15/BRC-74, LAWS/E NOTES E06).

Boundary decision (documented, since this worker may not edit source):
the missing safe public operation is a pure BUMP codec round trip, e.g.
`OP 31 = OP_BUMP_CODEC` with fields `[mode, bytes]`:

- mode 0 (parse→checked encode): `BW.parse_bump(bytes)` then
  `BW.encode_bump` → reply `ok:<hex>` on `Done`, `[9]` on any typed
  `BumpError` (never a partial/usable result);
- mode 1 (JSON→wire): `BW.json_to_bump(text)` then `BW.encode_bump`;
- mode 2 (wire→JSON): `BW.parse_bump` then `BW.bump_to_json`.

Exact obligations before implementing: a new op code in `protocol.h` (op 31
is free between `OP_TX_FRAME = 30` and `OP_BRC43 = 32`, but the opcode-range
predicates at `protocol.h:131,135` exclude it today and must be widened),
`consumer.mjs`/`consumer.d.ts`, C host and worker dispatch, a `[1]`
bad-argument path (wrong field count/mode), `[9]` typed failure, `[17]` reply
limit (a BUMP can be long), and C/JS parity fixtures. A root-verification op
must also take a caller-supplied ChainView anchor; it must not claim
`Verified` from a computed root alone. Until that lands, capability 15 is
library-only and the consumer boundary is explicitly unsupported.

## N33.5 Remaining obligation

- Land the four prerequisite laws (proof text in `PROPOSED_PROOFS.bend`) and
  run `bsv_w6e_bump_` / `bsv_w6e_tree_` prefixes.
- Multi-leaf merge idempotence: sortedness preservation (OPEN).
- Decimal general theorem: the three obligations in N33.2 (OPEN).
- Consumer BUMP op: implement per N33.4 or record the boundary decision on
  the bead (no BUMP op exists today).

---

# Files produced

- `conformance/core-wave-9/wire/N30-N33-FINDINGS.md` (this file)
- `conformance/core-wave-9/wire/PROPOSED_LAWS.bend` (exact law text, UNRUN)
- `conformance/core-wave-9/wire/PROPOSED_PROOFS.bend` (proof text/plans, UNRUN)
- `conformance/core-wave-9/wire/wire_oracle.py` (independent BEEF V1/V2/Atomic model)
- `conformance/core-wave-9/wire/W9-wire-sketch.jsonl` (4 new F rows)
- `conformance/core-wave-9/wire/bump_witness.py` (independent BRC-74 model/witnesses)
- `conformance/core-wave-9/wire/W6-E08.proposed.jsonl` (7 new E rows)

# Ledger / evidence needs (coordinator-owned, not edited here)

- ADDED laws (proposed): N30 ×3 overflow witnesses, N31 ×5, N32 ×4,
  N33 ×8 landable (4 prerequisites + 4 merge) plus 1 OPEN not to land
  (general decimal exactness). Each needs a
  `planning/LEGACY-LAW-SCOPE.md` row and `planning/capability-evidence.json`
  citations, followed by `python scripts/check_capability_evidence.py`.
- Fixture moves: 4 F rows into `conformance/core-wave-6/F/fixtures.jsonl`;
  `W6-E08.proposed.jsonl` → `conformance/core-wave-6/E/W6-E08.jsonl`; add
  `E07` (and then `E08`) to `check.py:23`.
- Corrected document (not a pin): `planning/brc-spot-checks/0095-atomic-beef-transactions.md`
  dead-`Trailing` claim (N30.3).
- No pin or historical snapshot is changed by any proposal here.

# Summary

**Files:** findings + two proposed Bend fragments + two Python oracles +
two generated JSONL sketches (listed above).

**Commands and exit codes (executed):**
`bump_witness.py --check` 0; `bump_witness.py --emit` 0;
`wire_oracle.py --check` 0 (33 frozen F rows replayed, 0 mismatches);
`wire_oracle.py --emit` 0; BRC pin SHA-256 probe 0 (4/4 match).

**First missing check per ID:**
- **N30:** no serialize-side count-fits guard on `serialize_v1`/`serialize_v2`
  (and `atomic_parse` does not check the subject byte domain).
- **N31:** `w6f_beef_ser_txidonly_roundtrip_iff` is not in LAWS and its helper
  is not in beef_wire.
- **N32:** `E07` is not in the retained E checker's default item list and the
  OPEN-A duplicate/bad-order laws are not landed.
- **N33:** `bsv_w6e_bump_u64_cmp_refl` / `bsv_w6e_bump_list_eq_refl` are not
  landed, so the singleton merge law cannot be attempted; the general decimal
  theorem and the consumer BUMP op remain open.
