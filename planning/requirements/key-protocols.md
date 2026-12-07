# Reserved protocols and alternative key-derivation transcripts — ledger

Bead: `bsv-plan-cat-key-protocols` (Batch X, main lane). Contract module:
`pkgs/protocols/key_protocols.bend`. Fixture suite:
`conformance/fixtures/key-protocols/contract_fixtures.jsonl` (18 lanes; runner
`conformance/key_protocols_contract_runner.bend`) — **18/18 PASS under the
interpreter backend** (native emission stack-overflows on this host; never
relabeled).

**Coverage statement.** Exact clause coverage for the *reserved-protocol and
alternative-derivation request* boundary of BRC-44/BRC-84/BRC-86:
namespace rejection rules with the public-derivation/verification carve-out,
linked-derivation record width checks, BAD Privacy invoice framing, the
signed-data message shape and the verification-invoice name. BRC-84 linked
derivation and BRC-86 verification both have executable paths.
Normative clauses are assigned to exactly one of: **IMPLEMENTED** /
**DEPENDENCY** / **ADAPTER** / **GAP** / **AMBIGUITY**.

## BRC-44 — Admin-reserved and prohibited protocols

| Clause | Assignment | Notes |
|---|---|---|
| Any protocol ID starting with `admin` is reserved regardless of level | IMPLEMENTED | `admin_prefix_ok`; rejected for every method class; laws `bsv_plan_cat_key_protocols_admin_prefix`, `_admin_sign_rejected`; fixtures `keyproto-admin-reserved-sign`, `keyproto-admin-reserved-verify`. |
| Wallets MUST reject application requests involving `admin` protocols | IMPLEMENTED | `protocol_ok` fails closed with `AdminReserved{}` before any derivation step. |
| BRC-29 namespace `3241645161d8` rejects private-key operations at every level (signing, encryption, decryption, HMAC, protocol-specific linkage) | IMPLEMENTED | `brc29_namespace_ok` + `privacy_method_classify` → `Fail{Brc29Payment{}}`; fixtures `keyproto-brc29-sign`, `keyproto-brc29-decrypt`, and by symmetry encryption/HMAC/linkage dispatch through the same predicate. |
| Public derivation remains available under ordinary permissions | IMPLEMENTED | `PublicDerivation{}` passes the namespace; fixture `keyproto-brc29-public-derivation`. |
| Signature verification remains available under ordinary permissions | IMPLEMENTED | `SignatureVerify{}` passes; fixture `keyproto-brc29-signature-verify`. |
| Generic grants, privileged access and auxiliary methods MUST NOT bypass this boundary | DEPENDENCY / ADAPTER | The host's permission middleware routes every call through this namespace check first; this module is the choke point, not the whole permission system. |
| Root-linkage disclosures that expose protected payment keys blocked | IMPLEMENTED (kind) | `RootLinkage{}` is rejected under the namespace; `RootLinkage{}` exists so permission middleware can pin it as private-key-adjacent. |
| BRC-29 payment derivation itself is unchanged | DEPENDENCY | Out of this bead's scope; payment derivation is implemented elsewhere. |
| `p `-prefixed baskets and labels rejection | ADAPTER | BRC-206/229 homes (wallet-math bead); this contract has no basket/label role. |

## BRC-84 — Linked Key Derivation

The public and private operations apply the BRC-84 offset using the compressed
counterparty SEC bytes as the HMAC-SHA256 key and the UTF-8 invoice as its
message. The private path checks that the supplied scalar owns the stated
master public key. Both validate the counterparty curve point. The compiled
cases use Node/OpenSSL and independent BigInt scalar arithmetic to check
public and private results, including a non-ASCII invoice and wrong master key.
[Compiled derivation cases](../../conformance/fixtures/key-protocols/linked_derivation.mjs)

All six compiled cases and the altered-expectation control passed. The
retained suite passed 18 cases in 11.2 s at 416000 KiB peak RSS. The module,
runner, and affected proof group 67 also passed.


The P2P/wallet approach in `planning/backlog.json` line 11410 groups this module
under the Schnorr linkage work. The pinned BRC-84 uses a public-key HMAC and
point tweak. BRC-86 specifies BRC-3 ECDSA and a nonce check. BRC-94 Schnorr DLEQ
applies to the BRC-69 shared-point disclosure implemented in `linkage.bend`.

| Clause | Assignment | Notes |
|---|---|---|
| LPK = masterPubKey + [HMAC(invoice, serialized-counterparty) as scalar]·G | IMPLEMENTED | `derive_linked_public_key` uses HMAC-SHA256 and a checked point tweak. |
| Private: lpriv = masterPrivKey + h (owner only) | IMPLEMENTED | `derive_linked_private_key` checks ownership and applies the scalar tweak. |
| Public derivation does not need private key access | IMPLEMENTED (shape) | `LinkedPub{master_pub, counterparty, invoice}` — no private input type exists at this boundary. |
| Public derivation yields master-linkable public key without the master private key | IMPLEMENTED | The public operation takes only the public keys and invoice. |
| Master pubkey and counterparty pubkey: SEC-1 compressed form (33 bytes, prefix 02/03) | IMPLEMENTED | `sec1_pubkey_ok`; fixture `keyproto-linked-public-badmaster` rejected pre-arithmetic. |
| x-coordinate less than the secp256k1 field prime p | IMPLEMENTED | Both derivation routes check the curve points. |
| Invoice number is required for derivation | IMPLEMENTED | Non-empty invoice required; fixture `keyproto-linked-public-empty-invoice`. |
| HMAC key is the *serialized counterparty pubkey* | IMPLEMENTED | The API takes the 33-byte compressed SEC key for the HMAC. |
| h interpreted as big-endian scalar | IMPLEMENTED | Interpret the digest as a big-endian scalar reduced modulo the curve order. |
| No shared secret is generated; distinct from BRC-42 derivation universe | GAP / DEPENDENCY | No BRC-42 tuple is constructed anywhere; the schemes remain separate domains by construction (design intent, not a runtime product). |

## BRC-86 — BAD Privacy (Bidirectionally Authenticated Derivation)

`verify_bad_privacy` checks the stated sender and exact nonce against the
caller's expectations, verifies the BRC-3 signature using the Type-42
`anyone` counterparty and `2-BAD Signature-<nonce>` invoice, then derives the
child from the original full `2-BAD Privacy-…` invoice and compares it to the
expected child. It hashes the signed message and derives from invoice strings
as UTF-8. The protocol uses the case-sensitive invoice literals printed by
pinned BRC-86. The executable path checks DER, and the host issues and consumes
nonces, governs freshness and replay, and selects the expected sender and child
from its application context.

The BRC lists no complete test vector. The fixtures pin an independent Python
RFC6979 signature and use Node/OpenSSL with BigInt to derive expected child
keys. The cases cover a Unicode key ID, wrong nonce, altered signed fields,
root-key signatures, malformed DER, and child-key substitution. Twelve new
compiled cases and their altered-expectation control passed. The 18 retained
interpreter cases passed in 13.3 s at 413732 KiB peak RSS. The affected group
67 passed in 2.4 s at 245724 KiB peak group RSS. [Compiled BRC-86 cases](../../conformance/fixtures/key-protocols/bad_privacy.mjs)


| Clause | Assignment | Notes |
|---|---|---|
| Invoice number format `2-BAD Privacy-<key> <nonce> <sig> <keyID>` | IMPLEMENTED | `bad_privacy_parse`; prefix-gated then space-split into key/nonce/sig/key-ID-tail; framing failure → `BadPrivacyParse{}`; fixture `keyproto-bad-privacy-framing`. |
| Signed data = `BRC-86 BAD Privacy\\n<key>\\n<nonce>\\n<key ID>` | IMPLEMENTED | The verifier hashes these exact UTF-8 fields and verifies the detached ECDSA signature. |
| `key` field is the compressed SEC-1 sender key | IMPLEMENTED | 66-char lowercase hex; wrong width rejected → `BadPrivacyKeyField{}` (`keyproto-bad-privacy-keywidth`). |
| `nonce` field | IMPLEMENTED (framing) / AMBIGUITY | Exact nonce width and charset are **unspecified in the pinned BRC-86 text**; this module enforces lowercase-hex non-empty (record as AMBIGUITY-preserved decision); signers must not widen without a spec update. |
| `sig` field | IMPLEMENTED (shape) / AMBIGUITY | The executable path validates octets and canonical DER through the existing BRC-3 secp256k1 verifier. |
| `keyID` is the remainder (may contain single spaces) | IMPLEMENTED | Tail fields joined back with single spaces; fixture `keyproto-bad-privacy-ok` uses `deck mask 1`; empty tail rejected at framing (`keyproto-bad-privacy-empty-keyid`, expected `BadPrivacyParse{}`). |
| BRC-3 verification: identity key from message, invoice `2-BAD Signature-<nonce>`, counterparty `anyone` | IMPLEMENTED | The signature key is the BRC-42 public child under the printed verification invoice and `anyone` counterparty. |
| Verification checks signature, nonce, derivability of child key | IMPLEMENTED | `verify_bad_privacy` checks all three. |
| Third-party server derivation check uses type-42 + anyone counterparty | IMPLEMENTED | The verifier uses the full input invoice and compares the derived SEC key. |
| Sender authentication is built in (unlike BRC-84-style audit-only) | DEPENDENCY | The successful result binds the signed invoice to the expected sender. |

## Quantified scope (honest)

- 18 retained fixtures pin: 3 reserved-namespace lanes (admin ×2, BRC-29 ×2 + 2 carve-outs), 1 ordinary protocol lane, 3 linked-derivation lanes, 6 BAD Privacy lanes (+framing), 2 port lanes, 1 linked private-form lane.
- Laws: `bsv_plan_cat_key_protocols_admin_prefix`, `_brc29_namespace`, `_admin_sign_rejected`, `_brc29_sign_rejected`, `_brc29_public_derivation_ok`, `_bad_signature_invoice`, `_regular_protocol_ok` — all reflexivity.
- The scheme rows above that say IMPLEMENTED meet the *stated* width/kind/framing decision only; the compiled BRC-84 cases independently check concrete derivations.
- `kernel_checked = 0`; interpreter backend at the gate.
