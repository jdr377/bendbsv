# BRC-369 keyed message contract proof design

Design for `bsv-plan-law-design-keyed-message-contract-proofs`. Reviewed
repository revision `1fb7846` and pinned BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. The statements below are
implementation targets for `bsv-plan-proof-keyed-message-contracts`.

## Domain selection and hash inputs

BRC-369 §2.1.3 uses the ASCII domain `metanet keyed content symmetric v1`
followed by the 32-byte big-endian encoding of `k`. §2.2.1 uses `metanet
keyed content commitment v1` followed by the same encoding. §2.2.3 requires
the domains to differ. §2.1.4 excludes point-derived symmetric keys. Pin the
complete 34-byte and 35-byte literals and their order before the key. The
first different octet is at zero-based offset 22. A structural comparison
there proves the two inputs differ for all accepted keys.

Use `Msg` for the live `messages.bend` module. Use the following statement
shapes with exact Bend result types and equality witnesses.

```text
Msg.keyed_symmetric_domain() = ASCII("metanet keyed content symmetric v1")
Msg.keyed_commitment_domain() = ASCII("metanet keyed content commitment v1")
Msg.keyed_content_symmetric_key(k) = Done{SHA256(symmetric_domain ++ k)}
Msg.keyed_content_commitment_digest(k) = Done{SHA256(commitment_domain ++ k)}
```

For the last two statements, require `bytes_ok(k)` and exact 32-byte length.
Reduce `key32` and its gate to `Done{k}` using those predicates. This proves
that each hash receives the prescribed bytes. The codec accepts a byte
record. Scalar validity, uniform sampling and freshness belong to the
key source. The proof uses the actual SHA-256 operation without making a
claim about digest inequality or cryptographic security. [BRC-369 §§2.1–2.2](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L105), [live domain functions](../../pkgs/protocols/messages.bend#L425)

## Segment and release framing

| Pinned clause | Proposed equality and preconditions |
| --- | --- |
| §2.3.2 | `Msg.segment_iv(salt, index) = Done{salt ++ BE8(index)}` for four valid salt octets and a `U64` index after the correction below. The successful result is exactly 12 bytes. |
| §5.2 derivation table | `Msg.keyed_release_key_id(content_id, epoch) = Done{SHA256(content_id ++ BE4(epoch))}` for 32 valid content-ID octets and any `U32` epoch. |

Define the byte positions with the existing `U64.to_be_bytes` and its
inverse. For `BE4`, decode four octets with independent big-endian
reassembly, or add four leading zeros and apply the existing eight-byte
inverse to obtain `U64{epoch, 0}`. For the release law, reduce `hash32` on
checked bytes and compose the epoch encoding before applying SHA-256.
For the segment law, reduce `hash4` and prove the salt boundary and exact
output width. Fixed-width decoding can also show that distinct supported
indices under the same salt encode distinct IVs. Fresh salts and keys and
successful GCM tag validation are separate obligations.

The current `segment_iv` takes `U32`. Its high four output octets are always
zero. The live comment cites an upstream descriptor limit, but §2.3 and the
descriptor table give no such limit. The checked call site is the contract
runner. The module is outside `library.bend` and the ESM manifest. Widen the
original function to accept `U64` and reuse `U64.to_be_bytes`. Update the
runner in place. Preserve its existing four-byte fixture inputs by widening
them exactly before the call. Add the first wide boundary with salt
`4168fb26`, index `0000000100000000`, and IV `4168fb260000000100000000`.
Retain `BadHash` for short or non-octet salt. [BRC-369 §2.3](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L135), [§4.1](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L174), [§5.2](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L265), [live framing functions](../../pkgs/protocols/messages.bend#L456), [U64 codec](../../pkgs/primitives/u64.bend#L111)

The content-ID helper hashes the supplied bytes. It assumes the caller
already canonicalized the unsigned descriptor under §4.2. The release
invoice fixture covers the level-2 label and Base64 rendering. The release
key ID proof concerns its exact hash input. Counterparty authorization,
commitment verification, and actual release and decryption have separate
requirements. [BRC-369 §4.2](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L230), [§5.3](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L287)

## Basis-point sum

For all `payees : +List<Msg.KeyedPayee>`, prove both directions between
`Msg.payees_total_share_ok(payees) == True{}` and a nonempty list whose
unsigned shares sum mathematically to 10,000. Use an independent bounded
prefix relation in Bend. It starts at zero, requires every share and next
prefix to be at most 10,000, and ends at 10,000. Compare each accepted
addition to widened unsigned addition. Use binary words throughout.

Induct on the list with `payees_go`'s accumulator, `seen` and `ok`.
For `ok=True{}`, the accumulator represents the exact bounded prefix.
The sum of a bounded prefix and one bounded share is at most 20,000.
Prove that the comparison runs on that exact value. For `ok=False{}`,
induct separately and prove terminal rejection regardless of the accumulator.
Rejected calls can wrap in the current U32 fold. The false flag prevents
later acceptance. For example, the shares `4294967295` and `10001` wrap to
10,000 and must still reject. Use this tuple as a compiled control. In the
converse, all mathematical prefixes of an accepted list are bounded because
shares are nonnegative. The nonempty list sets `seen=True{}`.

The fold checks share arithmetic. Handle resolution, enumeration of every
intended recipient, and payment outputs under §7.2.2–3 are separate. The
requirements ledger's G3 attributes a product-width issue to the satoshi
amount itself. The live BRC-12 bound of 2,100,000,000,000,000 satoshis fits
U64; multiplying that bound by 10,000 can exceed U64. Correct that rationale
in the implementation handoff. Payment division stays outside this proof.
[BRC-369 §7.2](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L358), [live fold](../../pkgs/protocols/messages.bend#L537), [G3](../requirements/messages.md#L183), [transaction amount bound](../../pkgs/transactions/tx_bytes.bend#L112)

## Evidence and implementation gate

| Retained native cases | Evidence |
| --- | --- |
| `keyed-symmetric`, `keyed-commitment`, `keyed-symmetric-short-key` | Published fixed derivations and one typed key-width rejection. |
| `keyed-content-id`, `keyed-release-key-id`, `keyed-release-key-id-epoch1`, `invoice-release` | Published descriptor, epoch-zero and invoice bytes. The generator independently derives the epoch-one digest. |
| `segment-iv-0/1/2`, `segment-iv-short-salt` | Three published IVs and one salt rejection. These use indices within `U32`. |
| `payees-total-*` | Exact published handles and shares, a shares-only copy, under-allocation, an excessive share, and an exact total with a zero share. |

The previous gate executed 47/47 native cases and rejected all nine altered
expectations in the law migration. The design check recomputed 13 retained
hash, frame and sum results independently with Python. It checked the first
wide index and wrap examples separately. The fixture SHA-256 matches the
native run record. [Fixtures](../../conformance/fixtures/messages/contract_fixtures.jsonl), [native run](../evidence/2026-11-28-law-apply-message-contracts.md)

One implementation bead owns the general proofs, the in-place segment
correction, and the two boundary cases. Use the existing native gate and
retain its fixture IDs. Check the affected proof groups and use Lean verdict
for the new quantified statements. Keep point commitment, entropy, canonical
JSON, payment construction and release verification with their respective
boundaries.
