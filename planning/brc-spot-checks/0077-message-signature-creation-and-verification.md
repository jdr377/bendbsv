# BRC-77: Message Signature Creation and Verification — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0077.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `070e5ef334182da376e170fb5f9f089e171a93116329d8f8e6bb789918f3e0b1`.
  Privately-verifiable BRC-42/43 signatures fixing BSM key reuse, lines 6–9.)
- **Normative dependencies read:** BRC-3 (invoked for ECDSA — DER mandated
  at 0003.md:58, k/digest silent), ts-sdk SignedMessage (convention source).
- **Bend modules reviewed:** `pkgs/protocols/messages.bend` (shape layer,
  no crypto) + `messages_real.bend` (real codec/sign/verify).
- **Review date / mode:** 2026-12-09; inspection only (entries
  re-verified: `parse_encrypted :318` is BRC-78; signed entries in
  `messages_real.bend:514-795`). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded,
  substantiated; digest convention implicit in spec**).

## 1. What the BRC requires

Message itself **not serialized** in signature structure (line 12); no
"Bitcoin signed message" prefix needed (fresh derived key per message,
line 14). Protocol `message signing`, level 2, random 256-bit keyID per
counterparty; invoice = level/protocol + **base64(keyID)** (19–27).
Sender derives BRC-42 child private (counterparty or anyone), ECDSA-signs,
serializes signer pubkey, recipient pubkey, keyID, signature (23–25).
Wire: version `42423301` (4B) ‖ signer 33B ‖ verifier 33B-or-`00` anyone ‖
keyID 32B ‖ DER sig (32–56). Verifier recomputes invoice from sender pub
+ keyID, verifies over external message (26–27). No named "self" variant
(self-signing is just designated with verifier=signer). Envelope is
**binary** (hex in examples) — base64 only inside invoice keyID segment.

## 2. Bend implementation map (`messages_real.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Wire layout/version/anyone marker | `signed_version=[66,66,51,1]`, `SignedEnvelope` (`:21-58` per research); compressed-key curve validation (`:109-124`) | Parser: version gate, signer validation, anyone/designated dispatch on first verifier byte, 32B keyID, strict DER |
| Invoice `2-message signing-<b64 keyID>` | Exact-32 keyID gate (`:455-456`); RFC4648 base64 into invoice (`messages.bend:310-385` shape layer) | Base64 only in invoice, as spec |
| Signing | Child private via BRC-42 (verifier pub or anyone=G); digest `SHA256(message)`; low-S RFC6979 ECDSA; DER (`:616-795`) | Designated entry carries verifier SEC verbatim; anyone writes `[0]` (serializer also normalizes `Nil{}`→`[0]` alias) |
| Verification | Same digest; anyone⇒priv1, designated⇒envelope verifier must equal caller derived pub else `WrongRecipient`; child pub from signer+invoice; strict DER + ECDSA (low-S not enforced) (`:413-755`) | Message supplied externally, never in envelope |
| Shape layer | `messages.bend` transcript validators (version/marker/invoice) — explicitly non-crypto (`:28-37`) | Real codec is `messages_real.bend` — cite it |

## 3. Correctness argument

Agreement is BRC-42 child-key agreement (counterparty route for
designated, priv-1 route for anyone) composed with ECDSA over
SHA256(message): signer derives child priv, verifier derives matching
child pub, DER checks. Pinned-SDK vectors verify in both directions
(designated + anyone), Bend-signed lanes cross-check, tamper/wrong-
recipient/wrong-message lanes reject. The one convention risk: BRC-77
text never states the digest (only "BRC-3 ECDSA" + "verify over the
message") — Bend's SHA256(message) matches pinned SDK, but a
text-only implementer could choose differently; interop rests on
SDK vectors, correctly tiered as fixtures.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed envelope + strict parser (version/keys/keyID/DER) | Random keyID generation caller-side |
| Vectors | SDK-pinned: original-SDK designated/anyone parse+verify, Bend sign→verify both modes, tampered-signature reject, wrong-recipient/wrong-message (`messages-interop/fixtures.jsonl:1-18`); field-exact codec cases (`codec_fixtures.jsonl`) | Official spec example signatures: anyone-form SDK-published; designated original-SDK envelopes pinned |
| General proof | Quantified parse soundness + parse∘serialize roundtrips under valid-compressed/keyID-32/DER premises (`LAWS.bend:13687-13743`) | Codec laws only — **no quantified ECDSA/authenticity theorem** (fixture tier) |
| Kernel | Proof entries for codec laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `77/cl-77-signed-msg` is `delivered-bounded`
(assumption: caller supplies 32B keyIDs/keys; transport external).
Accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Digest convention implicit in spec** (§3): SHA256(message) is SDK/Bend
   choice, unpinned by BRC-77 text — record as convention, not spec clause.
2. **No self-signing path/fixture** (generic designated covers it; untested specifically).
3. **KeyID randomness host duty** (SDK Random(32)); caller-supplied here.
4. **No 16MiB message cap** (SDK imposes one; Bend sign/verify entries have no explicit cap found) — minor interop divergence.
5. Freshness/purpose explicitly not authenticated by signature alone
   (SDK note) — Bend correctly makes no such claim; applications must
   bind purpose/challenge into message bytes themselves.
6. Serializer accepts `Nil{}` as anyone-alias normalized to `[0]` —
   lenient superset, harmless but undocumented in spec.

## 6. Verdict

**Delivered-bounded, substantiated.** Binary wire codec, anyone/
designated BRC-42 derivation, SHA-256 digest ECDSA/DER sign+verify all
match pinned-SDK vectors in both directions via fixtures; laws cover
codec roundtrips. The digest choice and key-ID randomness are
SDK/host conventions BRC-77 leaves implicit — state them, don't claim
the spec pins them.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add self-designated sign/verify lane; consider SDK 16MiB cap parity or record omission.
