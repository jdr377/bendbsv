# BRC-52: Identity Certificates — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0052.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `31aeb7d62abf7efed7227f1b20ab24f21a068fd3bcb289f597a4861a09e8709f`.
  Authoritative for BRC-100/103/104 certificate behaviour, line 12.)
- **Normative dependencies read:** BRC-42/43 (signature/keyring
  derivations), BRC-2 (field encryption shape), BRC-100 (method surface).
  Note: there is no "certification matrix" in BRC-52 — the operative
  table is the master/verifier keyring parameter matrix (lines 151–159).
  `key_linkage.bend` (BRC-69) is **not** on this path.
- **Bend modules reviewed:** `pkgs/protocols/certificates_real.bend`
  (live module, exported as `Certificates` in `library.bend:65`),
  `certificates.bend` (contract wrapper delegating to `_real` — its
  "does NOT sign or verify" header `:22-29` is stale).
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded as claimed;
  JSON/locale/revocation/type-schema host duties**).

## 1. What the BRC requires

Certificate binds identity key to encrypted fields under certifier
signature; holder reveals selected fields to selected verifiers (line 10).
Primitives: type/serial 32B base64, keys 33B compressed, revocation
`<txid>.<vout>` (sentinel zero disabled), field names 1–50 UTF-8 bytes
order-preserved, values base64-text in binary (lines 35–42). Core JSON
exactly 7 members (46–56); signature member excluded from preimage;
**no `validationKey`** — verify via certifier identity key + BRC-100
derivation (75–77). Binary order: type‖serial‖subject‖certifier‖txid‖
VarInt(vout)‖VarInt(count)‖entries‖DER? (81–93). Field encoding MUST NOT
normalize/fold/decode-re-encode signed fields; historical TS sorts by
host-locale `localeCompare` (not byte order); reconstructors MUST
reproduce issuer order/text, no universal canonical comparator exists;
unrecoverable order ⇒ cannot-verify, never silently reordered (97–105).
Signature: preimage = exact unsigned prefix, SHA-256 hashed by BRC-100
method; sign `[2,"certificate signature"]`, keyID
`"<b64 type> <b64 serial>"`, counterparty anyone; verify same with
counterparty=certifier (109–130). Field encryption: per-field random
`K_f`, AES-256-GCM `Base64(IV‖ct‖tag)`, IV 32B/tag 16B (136–143).
Keyring matrix: `[2,"certificate field encryption"]`; master keyID
`<fieldName>`, verifier keyID `<serial> <fieldName>`; plaintext raw
`K_f`; master counterparty = decrypting party, verifier counterparty =
subject (151–159). Master MUST have exactly one nonempty keyring value
per field (184); verifiable MAY be empty (218). Revocation: spent UTXO
⇒ revoked, sentinel ⇒ disabled-by-policy (267).

## 2. Bend implementation map (`certificates_real.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Core record + binary order | `Certificate{type,serial,subject,certifier,rev_txid,rev_vout,fields,signature}` (`:36-46`); preimage type‖serial‖subject‖certifier‖txid‖VarInt(vout)‖frame (`:262-293` per research) | Type/serial stored decoded; revocation split fields |
| Order preservation, no normalization | Entries emitted in list order, never sorted (`:269-274`) | Preserved-verbatim by design |
| Structural validation | 32B type/serial/txid, on-curve subject/certifier, name 1–50B strict UTF-8, unique names, values base64-decodable (`:514-560`) | Stricter than contract layer's opaque values |
| Sign (anyone) | Signer pub == certifier enforced (`:562-577`, verified chain); `SHA256(wire)` → BRC42 child private vs anyone → ECDSA → DER (`:457-502`) | |
| Verify | DER parse → checked preimage → child **public** from (1, certifier, invoice) → ECDSA (`:579-611`, verified `:608`) | Matches spec `:124-128` |
| KeyID | `b64(type)␣b64(serial)` re-encoded canonically (`:295-308`) | Non-canonical issuer base64 would yield different keyID (§5.2) |
| Binary parse/serialize | Fixed 162B head, VarInt vout ≤U32max, field caps (count 100000 fits-checked, name≤50, value≤1MiB), DER-or-empty sig + preimage revalidation (`:704-804`) | Empty sig parses (unsigned transport legal; validity separate gate) |
| Keyring envelope | `VarInt(len)‖core‖keyring-frame`, subset-name enforcement, entries exactly 80B decoded (IV32‖Kf32‖tag16) (`:935-983`) | Master/verifier same envelope by context |
| Trust/revocation | `trust_status`: revoked-serial list → trusted-certifier list, never from signature (`:125-130`) | **No spent-UTXO check, no sentinel branch in `_real`** (sentinel parsing only in wrapper `:577-580,688`) — host chain duty |

Wrapper `certificates.bend` delegates verify/encode to `_real`
(`:846-928`); its header "does NOT sign or verify" is stale.

## 3. Correctness argument

Signature soundness rests on exact preimage reconstruction: checked
build from parsed fields (widths, on-curve, unique names, base64 values)
in emitted order, SHA-256, anyone-counterparty child derivation matching
BRC-100 verifier derivation — SDK-interop fixtures pin byte-identical
DER vs pinned `@bsv/sdk@4.0.1` and tamper classes (subject/certifier/
serial/txid/vout/field). Order preservation is the spec's own answer to
locale ambiguity: Bend never sorts, so a Bend-issued cert's preimage is
whatever field order the caller supplied — reproducible only if the
host retains issuer order (spec lines 101–105). JSON→order reconstruction
from an unordered map is impossible in principle here, correctly
treated as cannot-verify territory rather than silently canonicalized.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed certificate/keyring records; checked preimage builder | No JSON layer (host) |
| Vectors | SDK-pinned interop lanes: verify, sig/subject/certifier/serial/txid/vout/field tampers, byte-exact preimage/keyID/invoice, binary signed roundtrip, truncated, mixed-locale (en-AU/ICU78.3) signed + swapped-unicode reject, master→verifier binary (`fixtures.jsonl:1-38`); independent node:crypto oracle with deliberately non-alphabetical field order (`verified_certificates.mjs`) | One collation profile evidenced; SDK DER byte-identical claim via driver |
| General proof | Quantified prefix laws: accepted parsed cert binds to original wire incl. checked preimage (`LAWS.bend:13823-13862`, backed by `certificate_prefix_proofs.bend`); closed contract checkpoints (types, sentinel, keyring, trust) | Capability-cited `non_der_signature_rejected` law is actually over BRC-77 signed-message parser, not cert verifier (cert DER rejection is fixture/code-evidenced) |
| Kernel | Proof entries for prefix laws; manifest bounded | Inspection-level verdict only |

Repo cross-check: clause `52/cl-52-cert-wire-sig` is
`delivered-bounded` (assumption: trust/revocation caller-supplied).
Accurate. Coverage registry still says `planned` (lag).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Canonical serialization spec-ambiguous; Bend preserves-only.**
   Cannot reconstruct TS locale order from JSON map; signing a structured
   cert in a different list order yields different preimage than SDK
   issuer. Host must retain order/bytes. (Spec-sanctioned, but
   JSON-only issuance from Bend alone is incomplete.)
2. **No JSON layer:** member set, hex keys, base64 type/serial strings
   host duties. KeyID re-encodes canonical base64 from decoded bytes —
   non-canonical issuer spelling ⇒ different keyID than spec's
   as-presented strings. Keyring-envelope decode re-encodes base64
   (safe unsigned; lossy for any future signed-field roundtrip there).
3. **Revocation/trust policy-only:** no chain read, no sentinel branch
   in `_real`, no UTXO-spend detection; certifier legitimacy external.
4. **No per-type schemas:** type ID opaque 32B; "same fields/meanings"
   per type unenforced; BRC-200/201/203 profiles out of scope (ledger).
5. **Master completeness partial:** verifier-keyring creation enforces
   subset+count, but `verify_certificate_with_policy` checks
   signature+trust only — SHOULD-step "every master entry decrypts"
   (spec :190) is fixture-covered, not a standalone gate.
6. Stale ledger/header rows (§2 wrapper; `certificates.md` port rows)
   contradicted by code — cite code/fixtures, not those rows.

## 6. Verdict

**Delivered-bounded — as claimed.** Binary codec, checked preimage,
SHA-256, anyone-counterparty ECDSA/DER sign+verify, order preservation,
and signed-field-span quantified laws are implemented and
SDK-interop-evidenced. Whole-BRC conformance is not present: JSON
transport, locale-order reconstruction, revocation-chain lookup,
trust-anchor selection, and per-type schemas remain host/spec-ambiguous
by design. Cite `certificates_real.bend` (live), not the stale contract header.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh stale headers/ledger rows (`certificates.bend:22-29`,
  `certificates.md` port rows); rebind clause 52's DER-rejection law to
  a cert-verifier law or fixture.
- Add a master-completeness gate (every entry decrypts) to the policy verify path.
