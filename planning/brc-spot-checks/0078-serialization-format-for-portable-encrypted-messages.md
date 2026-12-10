# BRC-78: Serialization Format for Portable Encrypted Messages — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0078.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `ddcba7efe4ea40223e6cc55bb5a758ab342391cf12a1697b440c0621e6e05e72`.
  **Spec self-contradicts on version word:** table `0x42421033`
  (line 29) vs hex example `10334242` (40–44). IV length unstated.)
- **Normative dependencies read:** BRC-2 (encryption scheme),
  BRC-42/43 (derivation), ts-sdk EncryptedMessage/SymmetricKey
  (convention source for IV/tag/word emission).
- **Bend modules reviewed:** `pkgs/protocols/messages_real.bend`
  (real codec), `messages.bend` (stricter transcript layer — different
  rules; cite correct layer).
- **Review date / mode:** 2026-12-09; inspection only (`parse_encrypted`
  re-verified at `:318`). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded with
  explicit ambiguity carve-out**).

## 1. What the BRC requires

BRC-2 encryption without bespoke protocol agreement (lines 6, 12):
sender level-2 protocol `message encryption`, random 256-bit keyID
(base64 in invoice), derive sender child priv + recipient child pub,
ECDH shared secret as AES-256-GCM key, random IV prepended (15–18);
recipient mirrors (21–22). Serialization: version ‖ sender ‖ recipient ‖
ciphertext-with-IV; **`anyone` not permitted** (25). Table: version
currently `0x42421033`, sender/recipient 33B, keyID 32B, ciphertext
variable (29–33). No AAD, replay, or purpose binding specified.

## 2. Bend implementation map (`messages_real.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Layout version‖sender‖recipient‖keyID‖IV‖CT‖tag | `parse_encrypted` (`:318`, verified) gates ≥98B header fields, ≥146 total; serialize retains read word (`:321-327`) | No length prefix — CT runs to end; truncation caught by ≥48B tail/GCM only |
| Version word ambiguity | **Parse accepts BRC + SDK words, retains read word byte-exact; fresh emission = SDK `42421033`; no other word accepted** (`:33-42` per research) | Documented resolution, not silent; third BRC-369 word accepted only in transcript layer (`messages.bend:987-988`), not real parser |
| Anyone rejection | Stronger than spec marker check: anyone **public key** (scalar-1 point) rejected on either identity + scalar-1 secrets rejected on encrypt/decrypt (`:126-145, 820-841`) | Cite `messages_real`, not transcript layer's single-`0x00` check |
| Crypto wiring | Invoice `2-message encryption-<b64(keyID)>`, exact-32 keyID; child priv/pub both directions; key = ECDH X-coord 32B BE unhashed; AES-256-GCM caller 32B IV, empty AAD (`:348-456, 592-809` per research) | IV/tag lengths SDK conventions (spec silent) |
| Decrypt authentication | WrongRecipient on verifier mismatch; GCM tag failure ⇒ error, no plaintext (`:482-557`) | Authenticate-before-release via primitive |

## 3. Correctness argument

Agreement is BRC-2 ECDH symmetry (see 0002 doc) over the `message encryption`
invoice, under the SDK conventions the spec leaves implicit (32B IV,
16B tag, no AAD, SDK emission word). Interop is pinned by SDK-word and
BRC-word codec fixtures plus SDK decrypt vector and tamper/anyone
rejections in both directions. The version-word fork is handled
conservatively: read both, write SDK — byte-exact preservation for
either input form, canonical emission matching current SDK.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed envelope + strict parser gates (lengths, version pick, anyone rejects) | Freshness/replay unrepresentable in types |
| Vectors | SDK decrypt + tamper lanes; anyone sender/recipient rejections (parse/encrypt/decrypt); codec field cases for both words incl. published BRC-word example (`messages-interop/fixtures.jsonl:8-33`, `codec_fixtures.jsonl:3-8`) | IVs/keys harness-supplied |
| General proof | Quantified parse soundness/serialize/roundtrip (either word), anyone rejects (parse/encrypt/decrypt), scalar-one decrypt, below-minimum frame (`LAWS.bend:11469-13821`) | Codec-framing tier; GCM/ECDH correctness is fixture-tier |
| Kernel | Proof entries for codec laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `78/cl-78-encrypted-msg` is
`delivered-bounded` (assumption: caller supplies keyIDs/IVs/keys) and
its text already names "(SDK & BRC words)" — accurate including carve-out.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Version word canonically unresolved in spec itself** (main caveat):
   Bend's parse-both/emit-SDK resolution is documented + fixtured, but
   no single canonical word can be claimed. Transcript layer stricter
   (one word per lane) than real parser (both) — cite correct layer.
2. **IV/tag lengths are SDK conventions**, not BRC-78 text (IV length
   unstated); freshness of keyIDs/IVs entirely caller duty.
3. **No length prefix:** truncation detection relies on ≥48B tail gate + GCM.
4. **No AAD/replay/purpose binding:** empty AAD; plaintext returned bare —
   applications must bind purpose/challenge themselves (SDK warns likewise;
   no forward secrecy claimed).
5. Anyone rejection broader than spec marker (scalar-1 point + secrets) —
   correct per BRC-42 semantics, cite real layer (§2).

## 6. Verdict

**Delivered-bounded, substantiated with explicit ambiguity carve-out.**
Parse accepts both documented version words byte-exactly, fresh emission
follows SDK word, ECDH-x AES-256-GCM (32B IV‖CT‖16B tag) interoperates
with pinned SDK vectors, and anyone-identity rejection is law+fixture
backed on parse/encrypt/decrypt. The canonical version word is
unresolved in the spec itself; IV/key-ID freshness and replay/purpose
binding remain caller duties. Never claim a single canonical word.

## 7. Suggested follow-ups (separate tasks, not done here)

- Record the parse-both/emit-SDK resolution in the requirements ledger
  as the standing interop decision (already code-documented).
- Consider AAD-binding the envelope header in a future profile revision
  (would be a breaking change — flag, don't fold in silently).
