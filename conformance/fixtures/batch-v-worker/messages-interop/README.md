# Messages SDK interop fixtures (bsv-plan-messages-real)

Fixed interoperability vectors between the Bend implementation and the pinned
TypeScript SDK. Kept in `conformance/fixtures/batch-v-worker/` (the worker
lane's retained additions), executed via the shared harness with the retained
driver `conformance/messages_runner.bend`.

## Pinned SDK provenance (honest account)

The pinned reference corpus is `ReferenceRepos/ts-stack` (git checkout at
`52d36a5ab`, package version 4.0.1). The corpus sources do not run under plain
node (their imports use `.js` specifiers that only resolve with the full
build toolchain), so the interop evidence was produced against the **npm
artifact of the same version**, `@bsv/sdk@4.0.1`, installed into ignored
`.scratch/sdk-interop/`. Spot checks confirmed the npm package's compiled
`dist/esm/src/messages/{SignedMessage,EncryptedMessage}.js` matches the corpus
sources semantically and that `package.json` reports version 4.0.1. The corpus
itself was not executed, modified or copied. The npm install lives outside
version control; to reproduce:

```
mkdir -p .scratch/sdk-interop && cd .scratch/sdk-interop
npm init -y && npm install @bsv/sdk@4.0.1
node ../../conformance/messages_sdk_driver.mjs /path/to/artifact.mjs
```

`conformance/messages_sdk_driver.mjs` compiles the Bend module to an ESM
artifact and checks the Bend→SDK direction with the live SDK (see below).
The SDK→Bend direction is checked by this fixture suite alone.

## Pinned key material (not secrets)

- `S` (signer/sender): `0x1000000000000000000000000000000000000000000000000000000000000001`
- `R` (recipient/verifier): `0x2000000000000000000000000000000000000000000000000000000000000002`
- message: `Bend-BSV Batch V worker: BRC-77/78 SDK interop vector`

The envelopes in the fixtures were produced once by the SDK at vector
generation time and are committed verbatim; each carries its provenance in
the fixture's `source` field. `generate_interop_fixtures.py` regenerates the
file deterministically from those pinned constants.

## Lanes (19)

SDK→Bend (Bend must agree with the SDK):

| id | check |
|---|---|
| verify-designated-sdk | the Bend verifier accepts the SDK-produced designated-verifier envelope |
| verify-anyone-sdk | the Bend verifier accepts the SDK-produced anyone envelope |
| decrypt-sdk-vector | the Bend decryptor opens the SDK-produced BRC-78 (v42421033) envelope and recovers the plaintext |
| roundtrip-encrypted-sdk-word | parse/serialize of the SDK word is byte-exact (retained version semantics) |
| roundtrip-signed-designated-sdk | parse/serialize of the SDK envelope is byte-exact |

Negative lanes:

| id | check |
|---|---|
| verify-wrong-recipient-sdk | verify with the sender's private key → WrongRecipient |
| verify-wrong-message-sdk | verify over a different message → BadSignature |
| verify-tampered-signature | one DER signature byte flipped → BadSignature |
| verify-tampered-signer-parity | signer SEC prefix 02→03 (same x, flipped y parity) → BadSignature |
| verify-trailing-bytes-sdk | envelope with trailing byte appended → CryptoBackend (strict DER) |
| decrypt-wrong-recipient-sdk | decrypt with the sender's private key → WrongRecipient |
| decrypt-tampered-iv | first IV byte flipped → BadCiphertext (GCM tag fails) |
| decrypt-tampered-ciphertext | first ciphertext byte (after the 32-byte IV) flipped → BadCiphertext |
| decrypt-tampered-tag | a tag byte flipped → BadCiphertext |

Bend→SDK through the Bend runner (internal consistency of the wired backend):

| id | check |
|---|---|
| sign-designated-verify | Bend signs with the pinned material; the Bend verifier accepts |
| sign-anyone-verify | Bend anyone-signature; the Bend verifier accepts |
| sign-designated-wrong-recipient | Bend-signed envelope verified with the sender's private key → WrongRecipient |
| sign-designated-wrong-message | Bend-signed envelope verified over a different message → BadSignature |
| encrypt-decrypt-roundtrip | Bend encrypts; the Bend decryptor recovers the message |

Bend→SDK against the live SDK (driver, not part of the conformance gate):

`node conformance/messages_sdk_driver.mjs <artifact.mjs>`
produces:

```
PASS bend-sign-designated-sdk-verify (sdk verify=true)
PASS bend-sign-designated-sdk-rejects-mutated (sdk verify=false)
PASS bend-sign-anyone-sdk-verify (sdk verify=true)
PASS bend-encrypt-sdk-decrypt
PASS bend-encrypt-sdk-rejects-wrong-recipient
PASS bend-encrypt-sdk-rejects-tampered-tag
SDK-INTEROP PASS 6/6
```

(verified 2026-11-17; artifact compiled from `pkgs/protocols/messages_real.bend`)

## Exact original codec fixtures

The four `*-original-sdk-fields` cases are transcribed from
`9dc09bb12881dbafcc2f152f395786a8554aa461:LAWS.bend` at lines
6225, 6229, 6234 and 6238. They retain the original 173-byte designated
BRC-77 envelope and 210-byte BRC-78 SDK-word envelope.

The parse cases compare the decoded fields individually via a
comma-separated hex expectation. For signed messages the fields are signer,
verifier, key ID and DER signature. For encrypted messages they are version,
sender, recipient, key ID and ciphertext. The serialization cases supply
those fields as separate inputs and compare the wire output directly to the
original bytes. The fixture generator keeps the wire bytes and fields
explicit. These cases exercise the codec without invoking its reverse
operation to construct the expectation.

The worker-suite stage in `scripts/verify.ps1` runs `codec_fixtures.jsonl`
with `conformance/messages_codec_runner.bend` on the native backend. This
entrypoint avoids compiling the codec cases into the larger cryptographic
interop runner, which exhausted the Bend 2.0.40 compiler stack. The existing
30-case `fixtures.jsonl` suite keeps its native runner.

## What this proves and what it does not

- Proves: the wired Bend backend agrees with the pinned SDK on the two fixed
  vectors in both directions, and that envelope framing is byte-exact.
- Does not prove: correctness on any other inputs; it is a two-vector
  interop anchor, not a fuzz campaign. The adversarial lanes above are fixed
  mutations, not exhaustive enumeration.
- The BRC-78 version-word discrepancy is unchanged: the published BRC text
  writes `10334242`, the SDK encoder `42421033`, BRC-369's release payload
  `33104242`. Bend accepts the BRC-text and SDK words on parse (retains the
  word read), emits the SDK word on fresh encryption; the published BRC
  example remains byte-exact through roundtrip. A decision for the codec's
  canonical word belongs to integration, not to this fixture suite.
