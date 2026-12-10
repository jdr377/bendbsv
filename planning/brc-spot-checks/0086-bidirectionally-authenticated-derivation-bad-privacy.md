# BRC-86: Bidirectionally Authenticated Derivation of Privacy Restricted Type 42 Keys (BAD Privacy) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0086.md`
  (34 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `55142ad2e0af65b606a7b2cd61eb58727186f3d65802dfa7d79d7fdecdc2e01f`)
- **Normative dependencies read:** BRC-42/43 (anyone-counterparty
  derivation), BRC-3 (public signatures), BRC-84 (companion doc).
- **Bend modules reviewed:** BAD-Privacy section of
  `pkgs/protocols/key_protocols.bend` (`verify_bad_privacy :641` —
  verified; helpers `:148-149,257-260`). Not in public `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded verify-only;
  title-level promises — bidirectional auth, privacy, nonce lifecycle — not implemented**).

## 1. What the BRC requires

34-line text (7–34): sender uses type-42 with `anyone` counterparty;
invoice `` `2-BAD Privacy-<key> <nonce> <sig> <keyID>` `` (11–13)
(note: `<key ID>` with space in signed data vs `<keyID>` at 13). Signed
data `BRC-86 BAD Privacy\n<key>\n<nonce>\n<key ID>` (17–22). Verifier
checks signature, nonce, child derivability with invoice+anyone
(24–27): extract sender identity key from message; verification invoice
`2-BAD Signature-<nonce>`; counterparty `anyone`; BRC-3 signature (31–34).
No nonce format/entropy/freshness/replay, sig encoding, recipient-auth
step, or test vector. Abstract concedes: "privacy is lacking in all of
these proposals" (7).

## 2. Bend implementation map

| Spec clause | Bend definition (`key_protocols.bend`) | Notes |
|---|---|---|
| Invoice framing | Prefix gate + space-split + canonical rebuild + exact-bytes equality (`:445-460,626-633`) | Stricter than spec (canonical form enforced) |
| Signed-data shape | `bad_privacy_signature_message :257-260` = spec string verbatim | UTF-8 + SHA-256 at `:588,603` |
| Nonce check | Exact equality to caller `expected_nonce` (`:610-624`) | Before sender/sig/child (precedence ≠ spec list order; acceptance unaffected) |
| Sender extraction + bind | `hex_decode(key)` == caller `sender` (`:605-616`) | Fuses spec extraction with expectation bind |
| Verification invoice / anyone | `bad_signature_invoice :148-149`; signing pub = type-42 child of priv=1 + sender (BRC-43) | priv=1 ⇒ shared point = sender point (HMAC key = sender SEC) |
| Signature (BRC-3 ECDSA) | `Common.verify_der_ecdsa(digest, der, key, False{})` (`:584-588`) | Strict DER yes; **low-S not required** (`False{}`); keyword `require_low_s` only enforced when true (`common.bend:967`) |
| Child derivable (anyone + full invoice) | `brc42_child_public(1, sender, wire)` == caller child (`:566-575`) | Whole invoice string as type-42 invoice |
| Shapes | key=66 lowercase hex, nonce/sig nonempty lowercase hex, keyID nonempty tail (`:335-413`) | Nonce/sig formats local policy (ledger AMBIGUITY) |

Result `VerifiedBadPrivacy{sender, child, nonce, key_id}` in cleartext.

## 3. Correctness argument

Every check the pinned text actually specifies is implemented: canonical
framing, exact signed-data bytes, anyone-derived BRC-3 signature,
nonce equality, anyone child derivability — with stricter shape gates.
Authentication strength reduces to: caller supplies independently
authenticated expected sender + child + nonce; verifier proves the
invoice binds exactly those values. That is sound *given* the caller's
expectations; it proves nothing about who issued the nonce or whether
the invoice is fresh/single-use.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed parse/shape/canonical pipeline + closed errors (`:389-464,549-642`) | Verify-only surface |
| Vectors | 12 compiled cases (`bad_privacy.mjs`): valid accept (independent RFC6979 + Node HMAC/ECDH oracle, Unicode keyID), nonce-changed, keyID/sig-tampered, root-signature substitution, wrong sender/child, malformed sig, lowercase-invoice, nonbyte-child, bad prefix | Single valid vector; high-S re-DER case absent (tamper = last-byte flip); compiled ids **uncited** by clause |
| General proof | Quantified nonce-mismatch ∀sender/child (`LAWS.bend:8551-8554`, uncited) + closed invoice-naming law (`:8556-8557`, cited) | No law for signature/child acceptance or tamper rejection in general |
| Kernel | Not claimed for these laws beyond reflexivity; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `86/cl-086-bad-privacy-framing`
(`delivered-bounded`) cites 4 old shape-only fixtures (dummy sig `02aaaa…`)
+ naming law only; assumptions correctly state caller supplies
expected sender/child/nonce and nonce lifecycle is caller's — honest,
but the strong compiled evidence is uncited.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Verify-only** (main bound): no sender-side signing/invoice-building
   exists in `pkgs/` (only verifier + two helpers). Signer derives child
   priv + ECDSA externally.
2. **Nonce lifecycle entirely host-side:** issuance, entropy, freshness,
   TTL, single-use, replay store — none. Comment `:547-548` + ledger agree.
3. **"Bidirectional" unimplemented beyond text:** no recipient/
   counterparty authentication in spec or code; identity strength =
   caller's expected-sender authenticity.
4. **Anyone-sender not excluded:** shape-only gate; if caller passes
   `G` as expected sender, signing priv `1+tweak` is publicly computable
   — authentication vacuous. Host must reject.
5. **Low-S not required** (§2): ambiguity vs BRC-3, unpinned by fixture.
6. **No privacy property enforced:** invoice discloses sender/nonce/sig/
   keyID; child publicly derivable via anyone key. Spec concedes this;
   do not upgrade "privacy-restricted" to unlinkability.

## 6. Verdict

**Delivered-bounded (verify-only) — partial against the title-level
promise.** The verifier faithfully implements every check the 34-line
text specifies, oracle-pinned by 12 compiled cases. Sender-side signing,
nonce lifecycle/replay, recipient authentication, anyone-sender
exclusion, and any privacy property are absent and must be carried —
explicitly — by the host. Status is honest provided those duties are
repeated verbatim; cite compiled lanes, not the shape fixtures.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite `brc86-*` compiled ids + quantified nonce law under clause 86.
- Decide low-S policy explicitly; add high-S negative lane if rejected.
- Reject `sender == anyone` in verifier or document as caller duty.
