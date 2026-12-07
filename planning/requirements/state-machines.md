# State-machine contract coverage (Batch XIV)

| Pinned clause | Checked behavior and evidence | Open obligation |
|---|---|---|
| BRC-60, Discussion, hash chains and incrementing sequence numbers | `event_chain_valid` checks the supplied predecessor, advances the sequence, hashes the complete event, and compares the final digest with the supplied head. | The caller supplies the starting hash and expected head. On-chain transaction binding is open. |
| BRC-171 sections 2-5 and 8 | `covenant_state_valid` walks the trusted prefix and contiguous field pushes in the raw locking script. `rebuild_covenant_state` checks all encoded replacement widths and reproduces the surrounding bytes. | The application supplies field semantics, the trusted prefix and its expected source script. |
| BRC-172 sections 2-4, keyed driver | `delegated_op_valid` binds the driver signature and unlocking preimage to the tick transaction, instance, fuel floor and expected first output. | The caller authenticates the instance policy. General covenant execution, deriving the next state from script, and owner rights are separate obligations. |

BRC revision: 99ee33ea5980313a5c2b01a02a1e42569d981fd6.
The names above refer to closed fixture laws added by Batch XIV. The
[combined gate record](../evidence/batch-xiv-gate-combined-2026-11-23.md)
covers those cases. This ledger records the implemented checks and remaining
obligations. It does not grant conformance credit for unchecked behavior.

## Reopened Batch XIV obligations (base a712f26)

| Acceptance item | Pinned clause | Bend entry point | Expected test | Status |
|---|---|---|---|---|
| Bind event to supplied predecessor | BRC-60 Discussion (hash chain predecessor) | StateMachines.event_chain_valid(chain, predecessor) | compiled `single-event`, `wrong-input-anchor`, `payload-as-previous` | implemented below |
| Enforce sequence advancement | BRC-60 Discussion (incrementing sequence numbers) | StateMachines.event_chain_valid | compiled `sequence-changed` / `equal-sequence` | implemented below |
| Check fixed-width covenant layout | BRC-171 SS2-5 (width 1..75, push opcode equals width) | StateMachines.state_field_width_valid | state-field-ok / state-field-reject | implemented below |
| Keep vehicle/wallet/covenant ports typed | BRC-172 SS3 (authority as explicit ports) | vehicle_action, wallet_authority, covenant_execution | unavailable markers | retained |

Local policy: sequence must strictly increase by at least one; width range is 1..75. The BRC-60 history verifier receives its predecessor and event sequences from the caller.

The local event encoding is SHA256d of the event ID bytes, the unsigned
eight-byte little-endian sequence, the previous digest and the payload digest.
BRC-60 describes the predecessor hash and sequence and leaves this encoding
to the application. An empty batch retains a valid 32-byte seed. A nonempty
batch starts above sequence zero and compares sequences within the batch.
The caller must authenticate both endpoints and any prior sequence across batches.

The 15 compiled cases in `conformance/fixtures/state-machines/event_chain.mjs`
use Node SHA-256 twice and independent LE64 serialization. They include the
former single-event input with its corrected head, a high-word sequence, byte
domain checks and mutations. The gated driver rejects an altered `two-events`
expectation. The empty-hash rejection law checks a local boundary.

## Keyed driver authorization

`DriverPolicy` supplies the authenticated source outpoint, scriptCode, fuel,
fee ceiling, expected successor script and driver key. These values must come
from the current covenant instance and its transition rules independently of
the proposed transaction. In this local profile the covenant is input zero.
Its unlocking script pushes a DER signature with scope byte, then the ForkID
preimage. The verifier reconstructs that preimage from the decoded transaction.
It checks the source outpoint, output zero script and the fuel floor before
checking ECDSA. ALL|FORKID and ANYONECANPAY|ALL|FORKID commit to every output.
The latter permits a sponsor. A missing authenticated policy returns
`MissingDependency`. A malformed tick returns `Invalid`; an incorrect
well-formed signature returns `Done{False{}}`.

This is evidence of the driver's credential for the authenticated transition.
Selecting the most-work chain, verifying the whole locking script, establishing
the successor rule, setting the safe fee ceiling and any owner-only branch
remain separate. An ownerless/keyless instance takes a different path.

The gate runs 18 driver cases from `conformance/fixtures/state-machines/operator.mjs`.
Their fixed DER signatures use the independent Python SPV fixture generator's
RFC6979 arithmetic. Node serializes the transaction and computes its ForkID
preimage independently of Bend. The cases cover both scopes, a sponsored top-up,
a correctly signed below-floor output, a changed source, successor, preimage
and key, malformed signatures and byte-domain errors. An altered driver-advance
expectation fails on that case alone. The 9 retained state cases still run in
the 37-case catalog batch with three altered-expectation controls.

The KEEP dispositions at `planning/law-triage/protocols-c.jsonl` lines 359-360
described the removed Boolean authorization. AGENTS.md section 5.4 and the
implementation bead require replacement with evidence for a real driver.

## Fixed-width covenant state

Supply the prefix bytes up to the first field opcode, the ordered schema
(names, numeric or opaque kind and width), the encoded field values, and
the raw locking script. Checking the source consumes each width byte and
exactly the declared field bytes at that position. The optional six-byte
BRC-171 header is supported as a prefix. A headerless layout uses an empty
prefix. The local version-1 record requires at least one field.

Rebuilding takes replacement byte strings in schema order. Both field kinds
use their fixed-width wire bytes. The caller performs numeric sign-magnitude
encoding before calling this operation. The implementation preserves opaque
high bits, refuses truncation and copies the verified suffix unchanged.
The rebuilt bytes can supply the expected successor in the keyed driver
policy above. A BIP143 CompactSize length is outside the raw locking script.

The 14 compiled cases in `conformance/fixtures/state-machines/layout.mjs`
use the counter fields and displayed suffix from BRC-171 section 10. They
verify the 41-to-42 rewrite, byte-for-byte reconstruction, a 75-byte field
and rejection of a counterfeit push, misplaced prefix, truncation, malformed
bytes and the wrong replacement count or width. The gated suite alters the
expected `rewrite-counter` result as an independent failure control.

The bead closure rechecked the event, driver and fixed-width covenant paths together. The compiled suite has 47 cases and changes one expectation for each path. The nine retained state-machine cases run in the catalog fixture batch.
