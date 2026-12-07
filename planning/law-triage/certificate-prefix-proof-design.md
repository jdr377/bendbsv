# BRC-52 signed prefix and verified revelation

Design for `bsv-plan-law-design-certificate-prefix-proof`. Reviewed repository commit `99bc12c`, BRC revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`, and SDK revision `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`. The proposed statements below are implementation targets.

## What binds the signature to the record

| Pinned BRC-52 clause | Obligation and live boundary |
| --- | --- |
| Primitive Types table and Certificate Binary Format, rows 1–9 | Preserve the five fixed-width byte fields, the output index, every field entry in order, and the signature suffix. `parse_certificate_binary` takes a 162-byte header and reads the index and field table with canonical CompactSize. |
| Field Encoding and Historical Ordering, lines 97–105 | Count UTF-8 octets. Preserve names and Base64 value text exactly. Reject malformed UTF-8, duplicates, invalid lengths, and malformed DER. Keep issuer order when retaining or reconstructing the unsigned prefix. An enclosing extension uses a length-prefixed core. |
| Signature Creation and Verification, lines 109–130 | Authenticate SHA-256 of the exact unsigned prefix with the certifier-derived key and the specified invoice. `verify_certificate_signature` uses the parsed certifier, type and serial to derive that key. SHA-256 receives the bytes from `certificate_preimage.build`. |
| Verifiable Certificates, line 218, and Selective Revelation | Verify the core signature before relying on a revealed field. Reveal only the field selected by the keyring entry. `reveal_field_decrypted` resolves the exact field name, checks authorization and the expected counterparty, verifies the core, and then calls the decryption helper. |
| Compatibility and Serialization Checks, checks 1–4 | Cover composed and decomposed names, Base64 text length, complete signed preimages with recorded collation, and rejection after reordering the signed entries. |

Sources [pinned BRC-52](../../ReferenceRepos/BRCs/peer-to-peer/0052.md), [real certificate module](../../pkgs/protocols/certificates_real.bend).

## Proposed Bend statements

Use `Cert` for `certificates_real.bend`. The following shapes omit Bend's universe and linearity annotations. Put proof witnesses in a proof module and bind the exported laws to the live entry points. Define the wire relation independently of `certificate_preimage` and `serialize_certificate_binary`.

### Accepted values and consumed bytes

For all byte lists `wire` and certificates `cert`, take the premise `Cert.parse_certificate_binary(wire) == Done{cert}`. Return a witness for a decomposition of the input. The witness must establish the following equalities for the same `cert`.

```text
wire = append(unsigned_prefix, cert.signature)
unsigned_prefix = header ++ CompactSize32(cert.revocation_vout)
                         ++ CompactSize32(field_count) ++ ordered_entries
header = cert.type_id ++ cert.serial ++ cert.subject ++ cert.certifier
                      ++ cert.revocation_txid
field_count = length(cert.fields)
each entry = CompactSize32(name_octet_count) ++ original_name_octets
             ++ CompactSize32(value_octet_count) ++ original_base64_octets
Cert.certificate_preimage.build(cert) = Done{unsigned_prefix}
Cert.serialize_certificate_binary(cert) = Done{wire}
```

Index `ordered_entries` by the exact `List<CertField>`. At each step the byte slices and both lengths must describe the corresponding record entry. The relation must include exact name and value bytes, including Base64 padding. Use the 32/32/33/33/32 header boundaries. Require both compressed SEC keys to pass the checked SEC decoder. Require accepted names to contain 1–50 well-formed UTF-8 bytes and unique exact byte sequences. Require Base64 text to pass the existing decoder. Distinguish that test from the later AES-GCM field check.

Split the last suffix case into `Nil{}` and a nonempty list accepted by `Der.der_parse`. The empty-suffix certificate is an unsigned encoding supported by this codec. Parsing an unsigned record or a syntactically valid DER suffix establishes structural acceptance only. The signature verifier rejects `Nil{}`. The DER decoder consumes all of a nonempty suffix. Appended bytes after a valid signed core therefore fail the raw parse. `decode_certificate_with_keyring` instead reads its declared core slice and checks that the keyring consumes the remaining input.

Prove the cursor slice identities first. Reuse the raw codec's exact read lemma and its U32 CompactSize work where their directions match. For successful decodes, require a witness that the consumed integer prefix equals its canonical encoding. A `decode(encode(x) ++ remainder)` lemma alone gives the other direction. Use the high-limb check before converting a decoded count to structural fuel. The parser limits entry count to 100,000 and a field value to 1,048,576 bytes. The 32-bit count-times-three test cannot overflow within that bound. Keep these limits as implementation policy.

Prove the entry step against the live `read_field`. Induct on the remaining entry count in `read_fields`. Keep the accumulator invariant that `reverse(rev)` represents the prefix already read. At zero, preserve the exact cursor for the DER suffix. Compose the header and table witnesses through the checked `Result.bind` branches. Derive the preimage equality from the recovered header and ordered slices. The bind through `certificate_preimage.build` already supplies the checked structural branch. Prove name uniqueness by relating the actual set insertion and membership checks to the list of exact names.

The priority is the accepted-wire direction above. A reverse theorem over structured records must include all parser limits and the accepted header, field and suffix checks. `serialize_certificate_binary` checks field structure and DER but omits the parser's count and value-size bounds. An unrestricted serializer-to-parser theorem would overstate the current implementation. The proof must keep the field order it reads from the wire. An order computed from JSON is a separate interoperability obligation.

### Successful verified revelation

For all certificate and reveal inputs, prove a success eliminator over the live `Cert.reveal_field_decrypted`. Given its result `Done{RevealedField{out_name, plaintext}}`, return witnesses for all of the following.

```text
Cert.verify_certificate_signature(cert) = SigValid{}
authorized = True{}
Cert.bytes_eq(peer, Cert.reveal_counterparty(verifier_kind, cert.subject, cert.certifier)) = True{}
out_name = name
Cert.find_field(cert.fields, name) = Done{signed_base64}
Cert.decrypt_revealed_field(cert.serial, name, signed_base64, wrapped_key,
                            peer, decrypter_key, verifier_kind) = Done{plaintext}
```

The auxiliary field witness identifies the exact entry by byte-equal name in `cert.fields`. Prove it by induction over `find_field.go` with the first-match accumulator. For a certificate with a valid signature, the checked preimage supplies uniqueness. Keep the keyring selection explicit because `reveal_field_decrypted` takes one wrapped value. A caller that accepts a keyring map must obtain that value by exact-name lookup and enforce the subset rule at its map boundary.

For the proof, split the actual `Result.bind` branches in order: field lookup, authorization, counterparty, `require_signature`, and decryption. Treat cryptographic results as opaque during branch reasoning. Establish that a failed prerequisite returns its error regardless of the remaining decryption inputs. For the signature branch, prove that `SigInvalid{}` gives `Fail{DecryptionFailed{}}` when lookup, authorization and peer checks pass. Preserve the existing first-error behavior. The successful branch must carry the actual `SigValid{}` result from the same certificate. Avoid a premise supplied by the caller that already asserts the success property.

Compose this eliminator with the accepted-wire witness for certificates read by `parse_certificate_binary`. The composed statement ties the selected encrypted field to a specific ordered entry in the authenticated prefix. It uses the existing verifier as the cryptographic boundary. ECDSA and GCM behavior have separate compiled evidence. Certifier trust, revocation, and user authorization still depend on caller context. Keep `bsv_plan_certs_messages_complete_unsigned_reveal_rejected`: it quantifies over field ciphertext, keyring and decryption key for one fixed unsigned record.

## Compiled evidence and missing cases

The retained native gate executes 35 unique cases. The [law-move record](../evidence/2026-11-27-certificate-transcripts-law-move.md) records a 35/35 pass and 0/7 pass for the altered-expectation control. This design matched the current suite and runner SHA-256 digests to that run. An independent byte check rebuilt the 377-byte unsigned prefix and the 448-byte signed input. It also matched the unsigned and invalid-signature reveal arguments to the successful master reveal after the signature position.

| Native IDs | What they check |
| --- | --- |
| `cert-sdk-preimage`, `cert-binary-signed` | Exact `alpha`, `beta` unsigned prefix from the structured record. The binary lane parses, verifies, and returns the byte-identical complete signed core. |
| `cert-binary-truncated`, `cert-binary-duplicate-field`, `cert-binary-noncanonical-vout`, `cert-binary-field-count-budget` | Fixed read, duplicate-name, canonical length and resource-limit failures for specific inputs. |
| `cert-sdk-verify`, `cert-sdk-verify-*-tampered` | Valid issuer signature and mutations of signed data or signature for the pinned SDK certificate. |
| `cert-reveal-unsigned`, `cert-reveal-bad-core-signature`, `cert-sdk-reveal-alpha-master`, `cert-sdk-reveal-alpha-verifier`, `cert-master-to-verifier-binary` | Same-field plaintext for the positive master and verifier cases. With the original usable master reveal arguments, the unsigned and bad-signature versions reject. The binary roundtrip checks the selected field and exact wrapped-key bytes. |

Sources [native fixture rows](../../conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl), [native runner](../../conformance/certificates_real_runner.bend), [gate registration](../../scripts/verify.ps1#L1606).

Add one complete signed SDK transcript with `A`, `B`, `a_b`, `a-b`, `é` (`c3a9`) and `é` (`65cc81`). Record SDK, Node, ICU, locale, input enumeration order, actual issuer order, prefix hex, signature hex and signed core hex. Use independently generated expected bytes. For example, Node `v22.23.5` with ICU `78.3` and locale `en-AU` sorted the input `B`, `a-b`, `a_b`, `A`, `é`, `é` into `A`, `a_b`, `a-b`, `B`, `é`, `é`. The two Unicode spellings compared equal under that locale. Reversing their input order also reversed their order in the sorted pair. This observation justifies the fixture shape. Use the generator's actual environment in the signed fixture provenance.

For the signed fixture, compare the exact preimage, then parse, verify and re-emit the complete core. Make a second binary input by swapping the two distinct Unicode entries and retaining the same DER bytes. Require successful structural parsing and `SigInvalid{}`. Include malformed UTF-8, an appended byte after DER, and an unsigned counterpart. Where a field is revealed, preserve all valid keyring inputs in the invalid-signature control. Exercise the byte framing for `é` with `AQ==` as `02 c3 a9 04 41 51 3d 3d` and for `é` as `03 65 cc 81 04 41 51 3d 3d`. Those short field encodings exercise layout only. Use a real encrypted value in the reveal transcript. Run an altered-expectation control on the new native lanes.

## Implementation owner

`bsv-plan-proof-certificate-prefix` owns the two proof statements and the matching additions to the existing native certificate gate. Keep the existing certificate-contract apply bead on its structured-record examples and dispositions. Serialize all shared law and evidence edits with other workers. The contract ledger's older G1 gap refers to the contract module. The real module already implements core binary parsing. Its open obligation is the general proof that the accepted values and the authenticated bytes agree. [Certificate contract ledger](../requirements/certificates.md)
