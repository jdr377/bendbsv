# BRC-31: Authrite Mutual Authentication — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0031.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `50e772b64c947dee810cf943794e2e4ed187a37c3ab4085dde72213d50c967a8`.
  Historical predecessor of BRC-103/104 — status note lines 17–19.)
- **Normative dependencies read:** BRC-42/43 (derived signing keys),
  BRC-3 (signature format), BRC-52 (identity certificates).
- **Bend modules reviewed:** `pkgs/protocols/legacy_auth.bend` (**the**
  BRC-31 module — header `:14-15`; `auth_real.bend`/`auth.bend` are
  BRC-103/104 and must not be credited here), outside public
  `library.bend` graph (only `Auth`/`AuthReal` exported).
- **Review date / mode:** 2026-12-09; inspection only (entry points and
  invoice protocol re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**core cryptography conforms;
  sessions/replay/transport absent; several stale comments**).

## 1. What the BRC requires

Mutual authentication exchanging BRC-52 certificates selectively, built
on BRC-42 identity keys + BRC-43 permissions (line 7): nonce = 256-bit
base64 (line 33); `RequestedCertificateSet{certifiers, types→fields}`
(lines 41–83); InitialRequest (Alice→Bob) **unsigned** — she cannot sign
before knowing Bob's key (lines 146–154); InitialResponse (Bob→Alice)
signed over transcript `aliceNonce ‖ bobNonce` under BRC-43
`[2, "authrite message signature"]`, keyID `"<aliceNonce> <bobNonce>"`,
counterparty=Alice (lines 190–198, 257–270); verifier checks signature,
cert subject = Bob identity, then BRC-52 validity (lines 272–276).
General messages: same invoice with keyID
`<counterpartyNonce> <senderNonce>`, signed data = **payload only**
(lines 278–313); verifier also ensures `yourNonce` was originally
theirs. Transports: JSON embedding or `X-Authrite-*` HTTP headers
(lines 315–387). Rescoping via `rescopingTrigger` error (390–404).

## 2. Bend implementation map (`pkgs/protocols/legacy_auth.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Version `"0.1"` gate; message family (no certRequest/Response types) | `legacy_version_ok` (`:244-246`); `legacy_known_message_type` (`:248-253`) | General decision takes no messageType — spec-faithful |
| identityKey / nonce shapes | 66 lowercase hex + 02/03 (+ on-curve in verified paths, `:262-287, 839-861`); nonce/yourNonce/TypeID = canonical base64 of 32B (`:293-308`) | |
| Invoice `[2,"authrite message signature"]`, keyID `"<nA> <nB>"` | `authrite_invoice` (`:995-1003`, verified protocol string) | Distinct from BRC-103's `"auth message signature"` |
| InitialResponse sign/verify | `sign_initial_response` (`:1151`), `verify_initial_response` (`:1158`, verified signatures): child-priv derive (sign) / child-pub `forSelf=False` (verify), digest `SHA256(nonceA‖nonceB)`, RFC6979 ECDSA low-S sign, strict DER parse + lowercase hex | Verify accepts high-S (math view) |
| General sign/verify | `sign_general_message` (`:1171`), `verify_general_message` (`:1179`, verified): invoice `(your_nonce, nonce)`, signed data = payload only; optional `expected_your_nonce` provenance check | `None` skips provenance (§5.2) |
| Certificates | Subject == sender identity, real BRC-52 signature, caller Trusted-only policy; wrappers verify message then certs (`:1193-1258`) | Empty cert list always passes; requested-set completeness unenforceable here (no requested-set input to wrappers) |
| Rescoping | Shape decision only (version + type + nonempty ≤4096 msg) (`:692-693`) | No state machine |
| Sessions/replay/nonce generation | **Ports:** `nonce_generation_availability`/`session_state_availability` = `LegacyAuthUnavailable` (`:784-794`) | Host duties |
| JSON/HTTP transport | **Absent:** payloads are hex-input byte lists; JSON canonicalisation + `X-Authrite-*` extraction host-side | |

## 3. Correctness argument

Transcript binding is spec-faithful but narrow: signature covers
nonce-concat (initial) or payload (general); identities bind indirectly
via counterparty ECDH in BRC-42 derivation — tampering either nonce or
party breaks derivation. Explicitly **not** signed: `authrite` version,
`messageType` (checked as separate gates), and certificates/
requestedCertificates (verified separately, swappable for other valid
material without invalidating the signature). Digest convention
`SHA256(data)` + RFC6979 + low-S-sign is the ts-stack convention: BRC-31
says only "BRC-3 digital signature" and BRC-3 pins DER but is silent on
k and digest — interop rests on that convention, mirrored by the Node
oracle but never verified against the spec's own example signature (no
known private key; shape-checked only in contract lanes).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed message records/decisions, version/type gates, requested-set validators (`legacy_auth.bend:244-993`) | Shape decisions (`legacy_general_decision`) check no signature at all |
| Vectors | 39 contract lanes (shape; spec example values reused as shapes) + **32 compiled crypto cases vs independent node:crypto oracle** (BRC-42 child + `createSign('sha256')`): initialResponse 9 (incl. BRC-103-protocol rejected, swapped nonces, tamper), general 8, certs 6, on-curve 5, guards 4 (`conformance/fixtures/legacy-auth/verified_legacy_auth.mjs`) | Bob→Alice *general* direction unfixtured (functions role-generic); spec example signature never cryptographically verified |
| General proof | 19 laws, mostly closed vectors; only 2 quantified (nonbyte-sig reject, empty-certs-ok) (`LAWS.bend:9334-9405`) | **No law proves sign/verify roundtrip or transcript soundness** |
| Kernel | Reflexivity stubs (`PROOF.bend:6873-6930`); not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `31/cl-31-transcript` is `delivered-bounded`
(vector), citing only 4 contract fixtures + 1 law — **under-cites** the
32-case verified suite. Its assumption "Signature verification …
remain[s a] dependenc[y]" is now stale (verification is implemented;
live sessions remain dependencies).

## 5. Gaps, divergences, and adapter-delegated parts

1. **No session/replay/freshness:** nonce generation + session state are
   unavailable ports; `expected_your_nonce=None` skips provenance (used
   in fixtures); `verify_initial_response` takes no expected Alice nonce
   — exact replays of valid messages pass both verifiers. Host duty per
   ledger — but consumers must not mistake verify for freshness.
2. **Certificates/requested-sets unsigned** (§3): swap-undetectable at
   signature layer; completeness ("include every matching cert", spec
   line 196) unenforceable — wrappers take no requested-set input.
3. **Unsigned InitialRequest is spec-faithful** — but requested-set is a
   separate decision entrypoint, not composed into the initreq decision.
4. **Transport absent:** JSON parse/serialize, `X-Authrite-*` headers,
   body-vs-URL signing choice, cert selection/decryption, revocation —
   all host. Payload hex-input means JSON canonicalisation is host's.
5. **Stale comments** (code ahead of prose): `:31` on-curve-is-port,
   `:37-50,545,776-778` "nothing verifies… Unavailable" — contradicted
   by `:787-822, 839-861, 1079-1191`. Ledger rows similarly stale.

## 6. Verdict

**Delivered-bounded (vector) — core BRC-31 cryptography passes;
whole-protocol/live-session conformance not present.** The
`[2,"authrite message signature"]` derivation, nonce/payload transcripts,
DER ECDSA both directions, and BRC-52 subject/signature/trust checks
are implemented in `legacy_auth.bend` (not the BRC-103 modules) and
pinned by 39 shape lanes + 32 independent-oracle crypto cases. Gaps are
the disclosed host half (sessions, replay, transport, cert exchange
completeness) plus a digest convention the BRC text never pins. The
spec itself steers new work to BRC-103/104.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh stale comments (`legacy_auth.bend:31,37-50,545`) and the
  capability assumption; cite the verified suite in clause 31.
- Add the missing Bob→Alice general-direction fixture lane.
