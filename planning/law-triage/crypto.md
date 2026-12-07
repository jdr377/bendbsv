# Crypto law assessment

This assessment for `bsv-plan-law-assess-crypto` is pinned to
`b35af74cec60d826ba844cd183e298ee52af8233` and BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. The [original inventory](inventory.json)
assigned 203 crypto laws. All remain in scope. Four quantified DER branch
theorems landed since the inventory. The [per-law ledger](crypto.jsonl) covers
185 fixed invocations and 22 quantified statements with source, proof,
dependent-law and evidence references.

| Disposition | Rows | First apply batch |
|---|---:|---:|
| KEEP | 152 | 0 |
| RETIRE | 35 | 35 |
| MOVE-TO-FIXTURE | 20 | 1 |

## First apply batch

`bsv-plan-law-apply-crypto` owns the exact list in the reviewed backlog. It uses retained
compiled suites and changes the law corpus and associated evidence.

- **33 quarantined laws.** These cover Nat-curve operations, toy ECDSA
  and the legacy BRC-42/43 paths. Their evidence is mapped to checked
  real-curve and derivation fixtures, current invoice checks, and
  structural laws. The two quantified toy identity laws have real
  limb-model counterparts. Preserve those counterparts.
  [Public graph exclusions](../../scripts/audit_library_graph.py#L13)
  [Qualified real-curve fixtures](../evidence/crypto-historical-closure.md)
- **Two exact duplicates.** Keep the earlier positive and negative
  BRC-29 namespace propositions. Their later copies use identical
  operands and outcomes and have no current proof users or capability
  citations.
  [Canonical namespace checks](../../LAWS.bend#L3338)
- **One exact fixture move.** The retained compiled
  `crypto-check-rfc6979-nonce` case matches the law’s fixed key,
  digest, candidate limit of 16, and all 32 output octets. Re-run the
  case and its failing altered-expectation control before removing
  the equality.
  [Native runner](../../conformance/crypto_runner.bend#L1036)

## Deferred dispositions and evidence gaps

- **Signing proof scope.** The quantified `sign_then_verify` law composes
  the first candidate under explicit signing equations and a `ver_ok`
  premise that already establishes verification for that signature.
  Keep the API composition result. The native vectors separately check
  signing with the matching public key and mismatches. The historical
  closure report also lists `scalar_zero` among quantified examples, although
  its input is the fixed generator and scalar zero. Carry the narrower
  scopes when reusing either result.
  [Signing premises](../../LAWS.bend#L12021)
  [Historical closure](../evidence/crypto-historical-closure.md#1-evidence-by-category-agentsmd-6)
- **Full-width vectors.** The ledger defers 19 moves across DER, ECDSA,
  curve and SEC coordinates, HMAC and KDF, and AES-GCM. The existing DER
  roundtrip starts with encoded bytes and returns encoded bytes. The
  full-width law starts with the two scalars and must recover both.
  Likewise, the deterministic sign-and-verify lane does not check the
  separate fixed-nonce preparation call. Preserve the exact direction,
  inputs, and typed result when adding replacements. Keep the
  quantified DER-33 rejection and success implications.
  [DER and signing checkpoints](../../LAWS.bend#L11929)
- **Scalar proofs.** The carry and Boolean laws are supporting arithmetic.
  Their use does not establish a complete Montgomery multiply or inverse
  theorem. `bsv-plan-scalar-row-proof` and
  `bsv-plan-scalar-composition-proof` already own the next CIOS obligations.
- **Signer boundary.** The shared library graph includes raw BRC-42/43
  and HD routines appropriate inside a trusted signer. BRC-42 §Security
  Considerations requires that master and derived private keys stay on
  that side of the boundary. The derivation laws and current fixture
  suite test mathematical outputs, including private-key values for
  public test cases. Review which functions an application-facing C or
  JS adapter exposes and test that the consumer surface returns public
  results only. The existing external C ABI design (`bsv-k9kc`) and
  release review own this surface question.
  [Pinned key-containment clause](../../ReferenceRepos/BRCs/key-derivation/0042.md#private-key-containment-and-public-counterparties)
  [Linked primitive imports](../../library.bend#L21)
- **Authenticated decryption.** BRC-2 specifies an X-coordinate key,
  32-byte IV, 16-byte tag and no plaintext on authentication failure.
  The crypto-area tag and byte laws cover the AES-GCM primitive.
  Invoice permissions, derivation and framing belong to the checked
  wallet/message receivers. Carry those distinctions into
  `bsv-plan-law-assess-wallet`.
  [Pinned BRC-2 specification](../../ReferenceRepos/BRCs/wallet/0002.md#specification)

The deferred rows stay in the ledger. Assign them in the next matching
implementation batch after checking the exact statement, subject and fixture
scope.

## Verification

The ledger and batch ownership were checked against the pinned law text,
proof references and inventory delta. An independent Python oracle confirmed
SHA-512, the two HMAC examples, PBKDF2, the nonce and the matching DER wire
bytes. The assessment makes no changes to Bend, proof or compiled fixture files.
