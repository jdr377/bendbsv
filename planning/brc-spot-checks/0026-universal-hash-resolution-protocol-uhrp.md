# BRC-26: Universal Hash Resolution Protocol (UHRP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0026.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `506dc253e44535737ca8a9f92a952d738d74d7e75df3998eaced549384552bff`.
  Two layers: legacy PushDrop advert token (lines 32–44) and current-SDK
  layer — `ce00` Base58Check URLs, `ls_uhrp` lookup, HTTP storage routes
  (status-note lines 24–30).)
- **Normative dependencies read:** BRC-22 (submission topic), BRC-24
  (`ls_uhrp` provider), PushDrop field order (status-note lines 28–29).
- **Bend modules reviewed:** `pkgs/protocols/resolution.bend` (UHRP advert
  boundary), `pkgs/protocols/identity_discovery.bend` (caller-extracted
  hash only — not a resolver).
- **Review date / mode:** 2026-12-09; inspection only (validator and
  identifier-encoding absence re-verified by grep). No code changed, no
  gate re-run.
- **Status:** spot-checked with findings (**legacy advert shape only;
  `ce00` identifier encoding/decoding and resolution absent**).

## 1. What the BRC requires

- **Legacy token** (in locking script, lines 34–42): `1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG`
  protocol prefix + `<pubkey> OP_CHECKSIG` + `<address>` (base58 of
  pubkey) + `<hash>` (32B SHA-256 of content) + `<url>` (HTTPS download)
  + `<expiryTime>` (UTF-8 decimal) + `<contentLength>` (UTF-8 decimal)
  + `<signature>` (over concatenated fields, host key). Submitted to a
  BRC-22 node under topic `UHRP`; lookup via `UHRP` provider; spent
  token cancels the advertisement (lines 32–44).
- **Current SDK** (lines 24–30): UHRP URLs encode the SHA-256 hash with
  **Base58Check prefix `ce00`** (bare or `uhrp:`/`uhrp://`); resolution
  queries BRC-24 `ls_uhrp` with `{"uhrpUrl": …}` expecting `output-list`;
  PushDrop fields: download URL field 3, expiry field 4; HTTP routes
  `POST /upload`, `GET /find?uhrpUrl=`, `GET /list`, `POST /renew`, PUT upload.

## 2. Bend implementation map (`pkgs/protocols/resolution.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Legacy advert shape | `UhrpAdvert{prefix, address, content_hash, url, expiry_time, content_length, signature}` (`:400-401`); `uhrp_advert_ok` (`:437-451`, verified entry): prefix exact, address **nonempty only**, hash exactly 32B, URL https-shape, expiry/length checked uint64 decimals, signature ≥1B | **No pubkey field, no OP_CHECKSIG component at all** (cf. spec lines 34–35) |
| URL shape | `uhrp_url_ok`: `https://` + printable-ASCII nonempty (`:232-272`) | No host/path grammar |
| CHIRP binding (adjacent) | `chirp_advert_binding_ok`: `contentHash == SHA256(rootBytes)` + length == root length (`:1521-1531`) | Binds to operator-supplied root bytes, explicitly not signature/content verification |
| `ce00` Base58Check identifier encode/decode | **Absent** — grep `ce00` over `pkgs/` : no matches (verified); no `uhrp:`/`uhrp://` parser; header admits "Base58Check decoding itself is NOT implemented … checksum can never be verified here" (`:60-65`) | Main gap (§5.1) |
| `uhrp://` construction | Only CHIRP→UHRP scheme swap: `"uhrp://" ++ id` after base58-alphabet/length check (`:1544-1617`) | No checksum — not a BRC-26 identifier codec |
| Resolution/execution | `uhrp_resolve_availability() = ResolutionUnavailable{}` (`:1627-1637`); storage/fetch likewise unavailable | `ls_uhrp` query, HTTP routes, download+verify: host |
| Submission/tracking/spent-cancels, expiry enforcement | **Absent** — no locking-script/UTXO parser, no clock check (grep-verified: only type/validator/binding) | Host duties |

## 3. Correctness argument

The validator checks legacy-advert *field shapes*: exact prefix string,
32-byte hash length, https-shaped URL, uint64-decimal expiry/length,
nonempty address/signature. Those are correct as shape predicates. The
security-bearing properties — signature over concatenated fields, pubkey/
CHECKSIG linkage, `ce00` checksum integrity, hash-of-downloaded-content
verification, expiry/spent tracking — have no Bend counterpart, so no
correctness argument beyond shapes exists. The CHIRP binding adds one
real equality (hash/length vs supplied root bytes), still not content
verification.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `UhrpAdvert` + closed `uhrp_advert_ok` chain (`resolution.bend:400-451`) | No pubkey/CHECKSIG representation to contract-check |
| Vectors | `uhrp-ok`, prefix/url/hash-length/expiry/content-length rejects, decimal lanes, CHIRP binding ok/rejects, `chirp-to-uhrp` scheme-swap, `port-uhrp-resolve → unavailable` (`conformance/fixtures/resolution/contract_fixtures.txt:1-9,47-56`) | Canned records; no identifier-encoding lanes exist to run |
| General proof | Closed laws: `uhrp_ok`, reject-prefix, decimal helpers, chirp→uhrp derivation (`LAWS.bend:7835-7892`) | No law quantifies identifier encoding (none exists) |
| Kernel | Reflexivity stubs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `26/cl-26-uhrp` is `delivered-bounded`
(assumption: "UHRP fetch is an ADAPTER duty; only record grammar is
validated here"). Accurate — but clause prose ("exact content-hash
binding; sequenced URI derivation") names behaviours whose evidence is
not bound in the clause (only `uhrp-ok` + one law cited).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Identifier encoding absent (main gap):** no `ce00`+Base58Check
   encoder, no `uhrp:`/`uhrp://` parser, no Base58Check decoder in
   `pkgs/` (grep-verified). The sole `uhrp://` construction is a CHIRP
   scheme-swap with alphabet check and **no checksum verification** —
   ledger-recorded GAP (`resolution.md:60`).
2. **Legacy advert authentication absent:** pubkey/OP_CHECKSIG fields
   unmodelled; signature unchecked beyond ≥1 byte; address nonempty-only
   (no base58 decode); PushDrop parsing absent; field-order vs SDK
   (URL field 3 / expiry field 4) recorded AMBIGUITY, unenforced.
3. **Resolution absent:** `ls_uhrp {"uhrpUrl"}` query, output-list
   handling, storage HTTP routes, download + hash verification, upload/
   renew — all host.
4. **Lifecycle absent:** BRC-22 submission/tracking, spent-cancels,
   expiry-vs-clock enforcement.
5. No UHRP code in `adapters/`/`cli/` (grep-verified).

## 6. Verdict

**Partial — legacy advert-record shape only; the resolution protocol is
not implemented.** Delivered: prefix string, 32-byte hash length,
https-shaped URL, uint64-decimal fields, nonempty signature/address,
plus the separate CHIRP hash/length binding. Missing against both spec
layers: pubkey/CHECKSIG linkage, signature/address validation, PushDrop
parsing, `ce00` Base58Check encode/decode, `uhrp://` parsing, `ls_uhrp`
resolution, fetch/upload, and lifecycle tracking. `delivered-bounded`
is accurate only under its own assumption (record grammar only).

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement the `ce00` Base58Check identifier codec (encode/decode with
  checksum) — Bend has Base58Check machinery for extended keys
  (`hd.bend`) that could be generalized; pin with spec-shaped vectors.
- Bind the CHIRP-binding/derivation lanes in clause `26` evidence or
  trim its prose to the bound lanes.
