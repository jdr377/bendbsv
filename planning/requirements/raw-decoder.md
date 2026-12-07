# BRC-12 raw payload decoder requirements

Source: `ReferenceRepos/BRCs/transactions/0012.md` at
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

`RawPayloadSpec.holds(wire, tx, spans)` checks positive evidence for a decoded
record. `spans` supplies the exact bytes for the length prefixes and the
fixed-width fields represented as words. The decoded record supplies the opaque
hash, value bytes, and scripts. `consume` checks that each span is the next
part of the original payload and returns its untouched suffix. The model uses
the existing transaction types and the shared byte-domain predicate.

| ID | Origin and clause | Obligation and model component |
|---|---|---|
| RD-01 | BRC CLAUSE · Specification · Version and Locktime | The first and last fields each contain four little-endian bytes. `fields_match` consumes their spans in order. `word_matches` compares each span with its decoded wire word. |
| RD-02 | BRC CLAUSE · Specification · Input Count and Output Count · Variable Integers | The first prefix byte selects a one-, three-, five-, or nine-byte representation. The remaining bytes in the multi-byte forms are LE. `compact_value` interprets the supported forms under RP-01 and RP-02. `count_matches` and the list relations require that each count equals the number of ordered records. |
| RD-03 | BRC CLAUSE · Specification · Inputs · the five field bullets | `input_span` checks 32 previous hash bytes in wire order, a four-byte LE output index, the variable script length, that many unlocking script bytes, and a four-byte LE sequence. |
| RD-04 | BRC CLAUSE · Specification · Outputs · the three field bullets | `output_span` checks eight value bytes in LE wire order, the variable script length, and that many locking script bytes. The decoded record exposes the amount bytes directly. |
| RP-01 | LOCAL POLICY · minimal CompactSize | The project admits the shortest spelling for a magnitude. The `0xfd` form starts at 253 and the `0xfe` form starts at 65,536. `compact_value` checks those thresholds. |
| RP-02 | LOCAL POLICY · checked work bounds | The production reader admits U32 counts and lengths within the remaining input. A minimal nine-byte count or length is wider than U32. The model checks the admitted prefix widths and checks the count against actual record or byte spans. No declared magnitude is converted to unary Nat. |
| RP-03 | LOCAL POLICY · input ABI | The input list carries U32 values. `holds` checks that every value is a byte before relying on LE interpretation. |
| RP-04 | LOCAL POLICY · exact payload and diagnostic tags | `done` requires an empty suffix. The approved reader profile reports typed errors. The model describes successful results. Rejection evidence for `Trailing`, `NonMinimal`, `TooLong`, `Truncated`, and `BadByte` belongs to reader or export checks. |

**Excluded obligations.** TXID hashing and the 44-byte network frame are separate
BRC-12 obligations. Script execution, numerical amount conversion, consensus
validity, EF, BEEF, inclusion, and wallet operations are separate capabilities.

**Evidence scope.** The probes below check two closed cases of the model.
The scoped public decoder theorem has its own [kernel evidence](../evidence/raw-decoder-kernel.md).
TS-STACK INTEROP has no observations for this model.

## Replay the relation probes

Save the following as `.scratch/raw_decoder_profile_probe.bend` under this
worktree. The payload was laid out from RD-01 through RD-04 with single-byte
counts and script lengths. The two records differ only in the output index of
the prevout. The bytes `02 01 00 00` specify 258.

```bend
import Base
import ../pkgs/transactions/raw_payload_spec.bend as Model
import ../pkgs/transactions/tx_bytes.bend as Wire
import ../pkgs/transactions/outpoint.bend as Tx

def previous_hash() -> +List<U32>:
  [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32]

def payload() -> +List<U32>:
  [4,3,2,1,1,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,2,1,0,0,1,81,0,0,0,128,1,8,7,6,5,4,3,2,1,2,81,172,9,0,0,0]

def record(index: U32) -> Wire.TransactionBytes:
  Wire.TransactionBytes{16909060, [Wire.TxInBytes{Tx.Outpoint{previous_hash(),index}, [81], 2147483648}], [Wire.TxOutBytes{[8,7,6,5,4,3,2,1], [81,172]}], 9}

def spans() -> Model.PayloadSpans:
  Model.PayloadSpans{[4,3,2,1], [1], [Model.InputSpans{[2,1,0,0],[1],[0,0,0,128]}], [1], [Model.OutputSpans{[2]}], [9,0,0,0]}

law profile_matching_record:
  {Model.holds(payload(), record(258), spans()) == True{} : Bool}

def profile_matching_record():
  {==}

law profile_wrong_index:
  {Model.holds(payload(), record(259), spans()) == False{} : Bool}

def profile_wrong_index():
  {==}
```

From the WSL worktree directory, run these bounded checks.

```bash
python3 scripts/run_bounded.py --label raw-profile --timeout 60 --max-rss-mb 2048 -- bend pkgs/transactions/raw_payload_spec.bend --check-only
python3 scripts/run_bounded.py --label raw-profile-probes --timeout 60 --max-rss-mb 2048 -- bend .scratch/raw_decoder_profile_probe.bend --check-only
```

With Bend 2.0.40, both commands exited zero with `ALL PROOFS CHECK`.
The module check took 0.50 seconds at 153 MiB peak child RSS. The probes
took 0.59 seconds at 163 MiB peak child RSS.

For the negative control, change the right side of `profile_wrong_index` to
`True{}`. The checker refused that proof with exit 1 and `SOME PROOFS FAIL`
in 0.64 seconds. The production decoder did not supply either expectation.

The sequential package check ran `bend <module> --check-only` for every Bend
file under `pkgs/`. All 144 modules passed in 91.09 seconds under
`scripts/run_bounded.py` with a 150-second timeout and 2 GiB RSS cap.
The process group peaked at 852 MiB RSS.

## Record reserialization and TXID

BRC-12 **Specification** fixes the order of transaction fields and defines the
TXID as SHA-256d over the complete serialized transaction. **Variable
Integers** fixes the CompactSize thresholds used for record counts and script
lengths. `TxBytes.serialize` emits the payload from a supplied record and
`TxBytes.txid` hashes those bytes in internal order. The serializer assumes
the caller supplies a well-formed record when valid BRC-12 output is required.
The roundtrip proofs retain their existing width, byte-domain and record
well-formedness premises. The strict decoder owns errors for malformed wire.

On Bend 2.0.40 and Node 22.23.5, the previous implementation decoded the
16,064-byte regression transaction and then overflowed in generated
`List.length` when reserializing it. The serializer now counts with an
accumulator and emits records from reversed lists onto a suffix. It preserves
the byte order of each field and no longer needs a JavaScript call frame per
script byte or record. Equation lemmas in `codec_proofs.bend` link these
traversals to the existing length and concatenation model.

The independent Node encoder writes the exact BRC-12 byte layout with
`Buffer` and computes expected transaction IDs with `node:crypto`. The 13
compiled cases cover the reproduction, direct construction and roundtrips with
16,385-byte unlocking and 70,000-byte locking scripts, and 4,000 inputs plus
6,000 outputs. They also check a script mutation, preservation of opaque bytes
in an unchecked record, and typed truncation, trailing-data and non-byte
rejections. The ESM compiled in 0.86 seconds and the suite exited 0 in 1.65
seconds. Each of the four altered expectations exited 1 on its selected case.
[Fixtures](../../conformance/fixtures/large_transaction_serialization.mjs)
[Gate driver](../../conformance/check_receipts_and_positions.mjs)
