# BRC-77 and BRC-78 message codec proof design

Design for `bsv-plan-law-design-message-codec-proofs`. Reviewed repository commit `755ed09abddca694ceb4f96fd45c8cf3b6b597f7`, BRC revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`, and SDK revision `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`. The statements below specify work for `bsv-plan-proof-message-codecs`.

## BRC-77 signed envelopes

The BRC-77 Scope keeps the message outside the signature envelope. The Serialization format table gives the version bytes `42 42 33 01`, a 33-byte signer, a 33-byte designated verifier or the single byte `00`, a 32-byte key ID, and the complete DER signature. The Specification assigns BRC-42/43 derivation and ECDSA to the separate verification operation. A parser success provides the fields needed by that operation. [Pinned BRC-77](../../ReferenceRepos/BRCs/peer-to-peer/0077.md)

| Mode | Version | Signer | Verifier field | Key ID | DER signature |
| --- | --- | --- | --- | --- | --- |
| Designated | `[0,4)` | `[4,37)` | `[37,70)` | `[70,102)` | `[102,end)` |
| Anyone | `[0,4)` | `[4,37)` | `[37,38)` | `[38,70)` | `[70,end)` |

**Proposed statements.** Quantify over `wire : +List<U32>` and `env : Msg.SignedEnvelope`. Use `parse_signed(wire) == Done{env}` as the premise. Return a witness relating the actual wire slices to the same `env`. State the relations below as Bend equality witnesses and a mode case split.

```text
wire = [66,66,51,1] ++ env.signer ++ env.verifier ++ env.key_id ++ env.signature
bytes_ok(wire) = True{}
valid_compressed(env.signer) = True{}
length(env.key_id) = 32
Der.der_parse(env.signature) = Done{der}
mode = Anyone:     env.verifier = [0]
mode = Designated: length(env.verifier) = 33 and valid_compressed(env.verifier) = True{}
serialize_signed(env) = wire
```

For the converse, use independent record premises. Require octets in all four fields, a curve-checked 33-byte signer, the exact `[0]` marker or 33-byte curve-checked verifier, a 32-byte key ID, and a successful strict DER parse of the signature. Prove `parse_signed(serialize_signed(env)) == Done{env}` for those records. The serializer accepts `Nil{}` as an input alias for the `[0]` wire marker. If this alias appears in a statement, the expected parsed result must contain `[0]`. The real `sign_message_anyone` already produces `[0]` despite the older comment above `sign_message` about `Nil{}`.

**Proof order.** Prove exact split and append lemmas for the live `take_n` and `drop_n`. Invert the byte, version and signer guards. Use the nonzero compressed SEC prefix to select the designated branch and the exact byte `00` to select the anyone branch. Apply the split lemma at the chosen width and then at 32 bytes. The DER parser receives the entire suffix and requires its stated sequence length to consume that suffix. Apply the serializer after recovering the fields. For the converse, use the same split lemmas in the forward direction and reduce the guards under the record premises. Preserve `ShortInput` for the retained truncated DER case and `BadSignature` for the retained non-DER and trailing DER cases.

Treat SEC and DER checks as successful structural checks. They do not provide ECDSA witnesses. `verify_signed` receives the message separately. It derives the verification context from the signer, verifier mode and Base64 key ID under `2-message signing-`. A designated verification checks that the caller's key matches the verifier field. The `[0]` branch uses the public anyone convention. The proof of the wire layout must leave message authentication to the real verification operation and compiled controls. [Live message codec and verification](../../pkgs/protocols/messages_real.bend)

## BRC-78 encrypted envelopes

The BRC-78 Serialization format table gives the fixed fields. Its Specification uses BRC-2 and the Base64 key ID in the `2-message encryption-` invoice. The pinned BRC-2 Specification requires a 32-byte IV followed by ciphertext and a 16-byte GCM tag. The ciphertext body may be empty. The header is 102 bytes including the version. A complete frame requires at least 150 bytes. [Pinned BRC-78](../../ReferenceRepos/BRCs/peer-to-peer/0078.md), [pinned BRC-2](../../ReferenceRepos/BRCs/wallet/0002.md)

| Field | Wire slice |
| --- | --- |
| Version | `[0,4)` |
| Sender SEC key | `[4,37)` |
| Recipient SEC key | `[37,70)` |
| Key ID | `[70,102)` |
| IV | `[102,134)` |
| Ciphertext body | `[134,end-16)` |
| Authentication tag | `[end-16,end)` |

**Proposed statements.** Quantify over `wire : +List<U32>` and `env : Msg.EncryptedEnvelope`. Use `parse_encrypted(wire) == Done{env}` as the premise. Return a witness for the following equalities and guards.

```text
env.version = wire[0,4) and env.version in {10334242, 42421033} (hex bytes)
wire = env.version ++ env.sender ++ env.recipient ++ env.key_id ++ env.ciphertext
env.ciphertext = iv ++ body ++ tag, with length(iv) = 32 and length(tag) = 16
bytes_ok(wire) = True{}
length(env.sender) = length(env.recipient) = 33 and length(env.key_id) = 32
valid_compressed(env.sender) = True{}
valid_encryption_recipient(env.recipient) = True{}
serialize_encrypted(env) = wire
```

The current sender guard is `valid_compressed`. After the sender correction below, require the equivalent non-anyone guard for the sender too. For the converse, use independent premises on the four-byte version, both checked identity keys, the 32-byte key ID, and the octet-valid ciphertext with a minimum length of 48. Prove `parse_encrypted(serialize_encrypted(env)) == Done{env}` under those premises. Both directions must preserve the input word byte for byte.

**Proof order.** Invert the two version branches to recover the exact first four octets. The accepted words contain four nonzero octets and cannot be obtained from a shorter input by `at` zero fill. Invert `len_gate` before splitting the header. Then use the two 33-byte splits and the 32-byte key ID split. Reuse the split identities for the suffix and derive the same 32/body/16 decomposition used in `decrypt_encrypted.len_gate`. For an octet-valid frame with an accepted version, fewer than 98 body bytes yields `ShortInput`. With 98 through 145 body bytes it yields `BadCiphertext`. These checks precede identity validation. The final tag boundary is measured from the end of the supplied byte list. An appended octet is part of the parsed tail, so rejection of a mutated authenticated payload belongs to GCM or to the enclosing frame. BRC-77's DER trailing rejection does not carry over to this framing.

Keep a separate authentication claim. `decrypt_encrypted` checks the recipient key match, derives the child shared-point X coordinate, and calls AES-GCM over the framed data. Prove layout without assumptions about cipher results. Use compiled tests for plaintext release and failure after altering authenticated data. The raw entry point `parse_encrypted` checks version. The record entry point `decrypt_encrypted` does not bind the version bytes into the invoice or GCM operation. A caller using wire data must obtain the record from the checked parser. [Live message codec and decryption](../../pkgs/protocols/messages_real.bend), [offline verifier boundary](../../cli/verify_core.bend#L582)

### Sender check discovered during review

BRC-78 excludes `anyone` for encrypted data under Serialization format. The real parser rejects the reserved generator key as a recipient. For the sender it only checks compressed SEC validity. The public JS parser returned `Done` when the sender of a retained frame was replaced with that reserved key. It returned `BadIdentityKey` for the same substitution at the recipient position. This was a layout probe. The substituted frame did not establish valid authentication. Source inspection shows the same sender gap at record decryption and no rejection of the public scalar-one sender at fresh encryption. A ciphertext genuinely created with a publicly known sender secret cannot rely on that secret for confidentiality. [Pinned BRC-78](../../ReferenceRepos/BRCs/peer-to-peer/0078.md#serialization-format), [BRC-2 confidentiality assumptions](../../ReferenceRepos/BRCs/wallet/0002.md#confidentiality-and-key-linkage-disclosure)

Correct these three sender checks in the implementation bead before wiring the final encrypted proof. Preserve the existing recipient checks and signatures. Add native cases for the reserved sender key at the parser and record decryption, and for scalar one at fresh encryption. Use ordinary checked counterparties as positive controls. The legacy contract ledger's sender and recipient shape rules concern the one-byte marker. The real checks must also exclude the 33-byte compressed generator key. [Contract ledger](../requirements/messages.md#L73)

### Open owner decision on the emitted version

| Evidence | Bytes or value | Current handling |
| --- | --- | --- |
| Pinned BRC-78 Serialization format table | Numeric `0x42421033` | The table gives the value. The hex example supplies explicit bytes in another order. |
| Pinned BRC-78 Hex Examples | `10 33 42 42` | Reads and re-emits byte-exactly. |
| Pinned SDK `EncryptedMessage.ts` | `42 42 10 33` | Reads and re-emits byte-exactly. Fresh Bend encryption currently emits these bytes. The pinned SDK decoder requires them. |
| Pinned BRC-369 release payload example | `33 10 42 42` | Recorded for that example. The generic BRC-78 parser returns `BadVersion`. |

Decide the canonical word for fresh encryption separately before changing it or claiming a canonical emission policy. The unsafe outcome is a silent wire change. Keep the accepted input words and fresh emission behavior in the proof implementation. The structural proof can proceed with both retained words. [BRC-78 table and example](../../ReferenceRepos/BRCs/peer-to-peer/0078.md#serialization-format), [SDK codec](../../ReferenceRepos/ts-stack/packages/sdk/src/messages/EncryptedMessage.ts), [BRC-369 example](../../ReferenceRepos/BRCs/peer-to-peer/0369.md#L663)

## Retained evidence and implementation scope

| Cases | Scope |
| --- | --- |
| Published `parse-signed-designated`, `parse-signed-anyone`, their roundtrips, and `parse-encrypted` / `roundtrip-encrypted` | Fixed structural acceptance and exact re-emission for the published inputs, including BRC-78 `10334242`. |
| `parse-signed-designated-original-sdk-fields`, `serialize-signed-designated-original-sdk-fields`, `parse-encrypted-original-sdk-fields`, `serialize-encrypted-original-sdk-fields` | Four native direct checks over independently specified fields and bytes. The encrypted example uses `42421033`. The negative controls changed the expected outputs and all four failed. |
| SDK `verify-designated-sdk`, `verify-anyone-sdk`, `sign-anyone-verify`, wrong-recipient, wrong-message, tampered-signature and trailing-byte lanes | Actual ECDSA/derivation results or typed errors on fixed inputs. The signer produces the anyone marker directly. |
| SDK `decrypt-sdk-vector`, `encrypt-decrypt-roundtrip`, tampered IV, ciphertext and tag, wrong recipient, and `encrypted-minimum-frame` / `encrypted-below-minimum-frame` | Real AES-GCM outcomes and separate 150/149-byte structural checks. The 150-byte acceptance case establishes framing. |
| Retained `bsv_plan_certs_messages_complete_*` message laws | Both public parsers reject a leading `256` under arbitrary tails. DER helper laws quantify record fields for two fixed suffixes. The anyone-recipient helper rejection quantifies sender/version/tail. The public encryption and decryption laws separately reject the reserved recipient or recipient secret. The 149-byte limit is one fixed input. None of these statements provides a success-path field witness. |

Sources [published fixtures](../../conformance/fixtures/messages/fixtures.jsonl), [interop fixtures](../../conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl), [direct codec fixtures](../../conformance/fixtures/batch-v-worker/messages-interop/codec_fixtures.jsonl), [native execution record](../evidence/2026-11-26-message-codec-law-move.md), [per-law assessment](messages.jsonl).

The design check found 52 distinct retained fixture IDs. Independent byte slices matched all four exact SDK expectations. The cached public JS library confirmed the anyone offsets, the DER trailing rejection, both encrypted input words, and the 101/149/150-byte outcomes. It also confirmed the encrypted tail handling and sender discrepancy above. The library came from the C ABI spike. The library entry point and its modules have the same relevant sources at the design pin. The native counts and negative controls above come from the linked execution record.

Use one implementation bead for the exact parser and serializer statements and sender correction. Keep the existing four direct cases and both suites. Add direct field checks for the published BRC-77 anyone example and BRC-78 published version, using fixed byte slices and independent expected bytes. Run the sender controls and altered-expectation controls in the retained native gate. Keep the real-curve evidence in compiled cases. The existing message-contract apply bead owns BRC-369 and contract-law dispositions. The canonical emission choice stays with the owner.
