# Document contracts (Batch XIV)

| Pinned clause | Checked behavior and evidence | Open obligation |
|---|---|---|
| BRC-220, Algorithms, Canonical proof bytes, On-chain record, SPV envelope and Verification | `Documents.spv_check` verifies the direct full and hybrid ECDSA certificate, exact anchoring output and authenticated TSC or BUMP inclusion. `document_hash_valid` and `spv_payload_valid` check the local record shape and byte domain. The positive document version rule is local policy. | Batch anchors, BEEF envelopes, post-quantum algorithms and direct provider lookups remain open. |
| BRC-222 sections 1-3, parties and order | Validates the zero-based roster, supplied keys, stage membership, completion thresholds and recorded action order. The envelope compares both copies of the roster. | Full definition parsing, proof of party identity and chain history remain open. |

BRC revision: 99ee33ea5980313a5c2b01a02a1e42569d981fd6.
The names above refer to closed fixture laws added by Batch XIV. The
[combined gate record](../evidence/batch-xiv-gate-combined-2026-11-23.md)
covers those cases. This ledger records the implemented checks and remaining
obligations. It does not grant conformance credit for unchecked behavior.

## Reopened Batch XIV obligations (base a712f26)

| Acceptance item | Pinned clause | Bend entry point | Expected test | Status |
|---|---|---|---|---|
| Bind signing order to envelope parties | BRC-222 SS1-3 (party identity/order) | Documents.consent_envelope_valid | documents fixture consent-envelope-party-binding-ok / -reject | implemented below |
| Test wrong party/order same length | BRC-222 SS1-3 | Documents.consent_envelope_valid | consent-envelope-party-binding-reject | implemented below |
| Cover pinned document and SPV fields | BRC-220 canonical proof bytes / SPV cert | Documents.document_hash_valid, Documents.spv_payload_valid | document-hash-ok/reject, spv-payload-ok/reject | retained |
| Verify wallet step signatures and SPV evidence | BRC-222 §§4.1, 6.1, 6.3 and BRC-220 | Documents.signature_check, Documents.spv_check | Published SIGN and AUTHORISE vectors, altered outpoint, BRC-220 certificate and transaction mutations | Implemented for BRC-222 wallet steps and direct BRC-220 ECDSA certificates with TSC or BUMP. |

Local policy: envelope parties and signing-order parties must be the same ordered list. The caller supplies the expected step key from authenticated evidence.

## BRC-222 wallet step verification (2026-12-03)

The production entry point takes a structured step, an expected compressed SEC key and a DER signature. It checks byte domains and widths, encodes both optional hash fields with four-byte big-endian lengths, recomputes the section 6.1 SHA-256 transcript, and enforces low-S ECDSA. A well-formed signature for another digest returns `Done{False{}}`. Invalid fields or keys and high-S signatures return a typed error. The caller still verifies the key's association with the party, the chain anchor and predecessor history, stage policy and signing authority. This entry point covers the wallet-key form of the step certificate.

The instruction to verify signatures over `document_hash` in `planning/backlog.json` line 11301 conflicts with BRC-222 §§4.1 and 6.1. The pinned digest includes both the document root and the previous state. The pinned requirement governs the implementation.

The compiled fixtures retain the two published step transcripts, SEC keys, DER signatures and the moved-signature example from the BRC's vector section. Additional cases change the signer, party, document root, integer width, optional hash bytes or signature S. The fixture driver runs from `scripts/verify.ps1` and changes the expected result of `signed-step` as its negative control. [Fixture bytes](../../conformance/fixtures/documents/consent_steps.mjs)

Both changed Bend modules passed `--check-only`. The document namespace preflight passed groups 104 and 105 in 1.4 s and 1.8 s. The compiled suite passed 15 document cases and its altered expectation exited 1. The retained document contract runner passed 11 cases in 1.91 s and its changed expectation exited 1 in 1.79 s.

## BRC-222 roster and completed signing order

Section 3.1 assigns ascending IDs starting with the sender at zero and caps the roster at 64. Every supplied key must be a byte-valid 20-byte HASH160 reference (local wallet representation) or a 33-byte on-curve compressed SEC key. A party may still be known only by address before its key is established under section 10.2. A key reference alone supplies no identity evidence.

The list of stages encodes ascending stage order. The action list contains contributions that count toward stage completion. Each stage accepts its threshold of distinct listed signers or authorisers in any order, then closes. Each party can count only once across all stages. Witnesses and copy recipients cannot count toward a stage. The validator consumes the complete action list. Verifying the signed steps against this policy and the confirmed history remains open.

The universal roster permutation requested in `planning/backlog.json` line 11301 conflicts with BRC-222 section 3.2. The pinned clause permits a subset to satisfy a threshold and excludes witnesses and copy recipients from stages. At an all-members threshold, the stage segment is a permutation of its members.

The compiled suite uses roles and stages from the published section 3.1 definition, a published step key, and constructed threshold, byte and cardinality boundaries. The new law rejects repeated sender ID zero for any remaining roster. Module checking and proof groups 104 and 105 passed (1.3 and 1.8 seconds for the groups). [Policy fixtures](../../conformance/fixtures/documents/signing_order.mjs)

## BRC-220 direct certificate and SPV verification (2026-12-04)

`Documents.spv_check` takes a decoded certificate, an optional SPV envelope and a caller-selected `Spv.ChainView`. It verifies raw 64-byte or strict DER ECDSA on the existing 32-byte payload digest, including compressed and uncompressed SEC keys and either valid S form. It recomputes SHA-256 of the length-prefixed NotaryHash transcript, including the original signature bytes and the unsigned big-endian creation time.

The verifier computes the display-order txid from the exact raw transaction, selects the specified vout and compares every push of its `OP_FALSE OP_RETURN` record against the certificate. A hybrid record commits to SHA-256 of the original key and signature. It binds the exact transaction, Merkle root, block height and display-order block hash to headers that pass linkage and declared proof of work under the caller's trusted anchor. It checks the certificate's optional mined height and time against that evidence and returns the authenticated block timestamp.

The transport adapter supplies byte-exact decoding, including strict hex or base64 per the declared encoding, integral UTC seconds and internal-order TSC sibling hashes. The chain adapter establishes network, difficulty and best-chain status independently. The certificate network label is descriptive. The creation time is advisory. Applications that have the original document compare its own hash with the certificate payload digest. A missing SPV envelope returns `MissingDependency` and an absent or mismatched trusted anchor returns `UntrustedAnchor`. Batch, BEEF-format and post-quantum profiles have typed `Unsupported` paths. BRC-222's confirmed step history and action-to-stage authority remain open.

The pinned BRC-220 direct certificate supplies the payload hash, compressed key, raw signature and expected proof hash. Node independently serializes the signed-hash commitment, direct and hybrid output scripts, transactions and synthetic headers. The compiled suite covers raw and DER high-S signatures, singleton and two-leaf paths, wrong Merkle position, wrong txid and vout, recomputed integrity over a changed timestamp, malformed bytes and missing trust. The gated document suite has 73 cases and three altered-expectation controls, including `notary-full-bump`. The retained shape lane checks a non-byte proof. The quantified law checks the missing-SPV result for every certificate and chain view. [Notary fixtures](../../conformance/fixtures/documents/notary_spv.mjs)

The historical KEEP entry in `planning/law-triage/protocols-a.jsonl` line 362 protects the typed refusal while the backend is absent. The implemented verifier supersedes the unconditional stub. [Law ledger](../LEGACY-LAW-SCOPE.md)

Targeted verification passed for the three protocol modules and their runners. The document proof preflight passed group 105 in 31.6 seconds and group 106 in 19.7 seconds. The document ESM compiled in 3.8 seconds. All document cases passed and each altered expectation exited 1 on its selected case. The retained 37-case catalog batch exited 0. Its three exact negative controls exited 1, including the document control at 4.21 seconds.
