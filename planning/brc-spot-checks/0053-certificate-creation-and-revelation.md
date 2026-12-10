# BRC-53: Certificate Creation and Revelation — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0053.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `8d4a3517e6e507d7a3fbf66d0e6b7ed2efd15cc914e23a9b296b7a30672329d2`.
  **Historical as a method set** — status note line 15: current behaviour
  is BRC-100 + BRC-52; `createCertificate`/`findCertificates` deprecated.)
- **Normative dependencies read:** BRC-52 (current certificate math:
  keyring matrix lines 151–159, verify-before-rely :218),
  BRC-31 (certifier handshake the historical flow assumed).
  Direct conflict noted: BRC-53's `validationKey`/nonce-hash serial
  derivation is superseded by BRC-52 ("no validationKey field", :77).
- **Bend modules reviewed:** revelation crypto in
  `pkgs/protocols/certificates_real.bend` (live), wrapper layer in
  `certificates.bend`; `interface100.bend` proveCertificate schema only.
- **Review date / mode:** 2026-12-09; inspection only (reveal/verifier
  entry points re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**selective revelation conforms
  boundedly; historical creation/CSR/HTTPS flow intentionally absent**).

## 1. What the BRC requires

Creation request `{certificateType, fieldObject, certifierUrl,
certifierPublicKey}`; wallet: init client, nonce, POST `/initialRequest`
→ `validationKey`+`serialNumber`, validate via nonces, BRC-2-encrypt
fields + store keyring, build CSR, POST `/signCertificate`, verify,
store (lines 25–42). Response cert has **no keyring** (46); errors
`{status,code,description}` (54–56). Proof request `{certificate,
fieldsToReveal, verifierPublicIdentityKey}` (72–76); wallet: verify
authenticity → optional access grants → decrypt revelation keys →
re-encrypt for verifier → attach keyring (80–86); response cert +
verifier keyring (90); `ERR_PERMISSION_DENIED` shape (98–108).
Certifier handshake: BRC-31 HTTPS authenticated as subject (114–116);
`validationKey = SHA256(clientNonce‖validationNonce)`,
`serialNumber = SHA256(clientNonce‖serialNonce)` (126–133); CSR fields
include nonces/keyring (141–149). Surviving revelation math is BRC-52's:
locate master → subset → decrypt `K_f` → re-encrypt for verifier
(0052.md:259–263) under the §151–159 matrix.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Step 1 verify authenticity (before relying, 0052:218) | `reveal_field_decrypted` order: field→auth→counterparty→**require_signature**→decrypt (`certificates_real.bend:644-653`, verified `:644`) | Signature failure maps to `DecryptionFailed` (fail-closed) |
| Step 2 access grants (optional) | Caller-supplied `authorized: Bool` only (`:623-628`); header: authorization cannot substitute crypto check | Consent machinery host duty |
| Steps 3–4 reveal math | Keyring open (b64→symkey→AES-GCM); symkey = BRC42 child ECDH **x-coord unhashed** (`:254-423` per research); invoices master `<fieldName>` / verifier `<b64(serial)> <fieldName>` (`:310-315`); counterparty master→certifier, verifier→subject (`:637-642`) | Spec matrix implemented exactly |
| Master creation (prep) | `encrypt_certificate_fields`: caller K_f/IVs, validates, encrypts fields, wraps master key vs peer (`:806-862`) | Entropy caller-supplied |
| Verifier keyring creation | `create_keyring_for_verifier` (`:913`, verified): require_signature, subset+count equality, subject-priv match, on-curve verifier, per-field decrypt-verify-rewrap (`:896-918`) | Stronger than shape-only wrappers |
| Proof request validation | Shape + subset (`certificates.bend:713-742`); execution-grade signature-first + on-curve verifier (`:793-908` per research) | |
| Response assembly (cert + `keyringForVerifier`) | **No `proveCertificate` executor:** single-field reveal or keyring loop only; BRC-100 types are schema-only (`interface100.bend:385-389`), `host_call` → `RespUnsupported` | Host composition (`create_keyring_for_verifier` + envelope encode) |
| Creation/CSR/HTTPS flow, `validationKey` derivation | **Absent** (superseded by BRC-52 anyway); no certifier client/handshake in `pkgs/` | Deliberate (status note) |
| JSON errors `{status,code,description}` | Not modelled in cert modules (`interface100 WalletError` validation-only exists) | Host |
| Wrapper error mapping | `certificates.bend map_reveal_error` lossy: `NotAuthorized→BadKeyring`, `DecryptionFailed→BadSignature` (`:869-876`) | Live `_real` consumers keep precise taxonomy |

## 3. Correctness argument

Revelation soundness is fail-closed composition: signature verified
before any decryption, counterparty bound before signature/decrypt
(wrong-peer fails pre-crypto), authorization gate explicit, field
decryption only via keyring-present entries with GCM tag check (wrong
keys fail at ECDH/GCM, never return plaintext). Quantified laws pin
successful-reveal witness shape and first-failure ordering (§4) — the
strongest proof tier among recent reviews. What remains caller-trusted:
the `authorized` decision itself, all entropy (K_f/IVs), subject-priv
identity (wrong priv fails only cryptographically), and response assembly.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed proof-request/keyring records; signature-first ordering in code | Authorization is a bare Bool input |
| Vectors | SDK-pinned lanes: alpha master reveal, alpha verifier reveal, unauthorized, unsigned-core, wrong-counterparty, tampered keyring/field, master→verifier full binary roundtrip, mixed composed/Unicode + swapped-order reject (`fixtures.jsonl:14-43`); independent node:crypto oracle (master/verifier decrypt, unauthorized, wrong-counterparty, tamper-refuses-decrypt) | Bob→Alice *general* analogue n/a here; creation flow has no lanes (absent by design) |
| General proof | **Quantified:** successful reveal ⇒ `RevealWitness` (sig valid ∧ authorized ∧ correct peer ∧ field selected/member ∧ decrypts) (`LAWS.bend:13832-13843`); first-failure ordering (lookup→auth→peer→signature exact typed error) (`:13866-13877`); unsigned-reveal rejection (`:11448-11452`) | Strongest laws in this batch; still conditional on caller inputs (auth/keys) |
| Kernel | Proof entries for quantified laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `53/cl-53-selective-reveal` is
`delivered-bounded` ("field/keyring AES-256-GCM, verifier keyring
creation, fail-closed decryption requiring valid signature +
authorization"; assumption: secrets/IVs/authorization are caller inputs).
Accurate **if read narrowly** as revelation-only.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Historical method set intentionally unimplemented:** creation
   request, CSR, `validationKey`/serial nonce derivation (superseded
   anyway), certifier HTTPS/BRC-31 handshake, storage, consent UI.
   Any "BRC-53 creation flow delivered" claim would be false.
2. **No `proveCertificate` executor:** response assembly (verifiable cert
   + `keyringForVerifier`) is host composition; interface100 execution
   uniformly unsupported.
3. **Authorization/entropy bare inputs:** consent verify, grant scope,
   CSPRNG quality unprovable in-library (assumption-conceded).
4. **Error-surface mismatch:** JSON error object unmodelled in cert
   modules; wrapper mapping conflates two precise errors.
5. **Verifier identity implicit:** decrypter-priv vs verifier-pub match
   checked only via ECDH/GCM failure, not typed identity check; revealed
   plaintext returned opaque (UTF-8 decode host-side).
6. Stale ledger rows label revelation ADAPTER/DEPENDENCY — superseded by
   `_real` code for the crypto portion.

## 6. Verdict

**Delivered-bounded for selective revelation only; not delivered as the
historical wallet method set.** Field/keyring AES-256-GCM, verifier
keyring creation, and signature+authorization-gated fail-closed
decryption are implemented in `certificates_real.bend` and evidenced by
SDK-pinned fixtures, independent oracle, and quantified
revelation/first-failure laws. Creation flow, certifier interface,
consent, and JSON errors are absent — deliberately, per the spec's own
historical status note and BRC-52 supersession. Carry that scope
exclusion explicitly in any citation.

## 7. Suggested follow-ups (separate tasks, not done here)

- Assemble a `proveCertificate` composition helper (request → keyring →
  envelope encode) in the adapter layer with a full-response lane.
- Preserve precise reveal errors through the wrapper mapping.
