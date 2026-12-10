# BRC-104: HTTP Transport for BRC-103 Mutual Authentication — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0104.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `0a90375e0bc394fe850c7b991f115c2d91541c642bb92b647065fd97287e196f`)
- **Normative dependencies read:** BRC-103 (authoritative on conflicts,
  32–35; doc 0103), HTTP header/preimage rules (§6 of spec).
- **Bend modules reviewed:** preimage + gating in
  `pkgs/protocols/auth_real.bend` (`verify_http_request :1702` —
  verified), header selection in `pkgs/protocols/auth.bend`.
  Public cap 32 (`library.bend:158`). **No HTTP code in adapters/cli**
  (search-verified) beyond offline verifier lane.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**byte-exact preimage crypto delivered; HTTP transport itself unimplemented**).

## 1. What the BRC requires

MUST implement/rely on BRC-103, 103 authoritative (32–35). MUST define
`POST /.well-known/auth` accepting JSON non-general AuthMessage; MAY
reply non-general; 4xx incomplete/invalid (61–65). General messages via
headers + encoded payload on normal paths (67). Headers
`x-bsv-auth-version/-identity-key/-nonce/-your-nonce/-signature/
-request-id/-message-type/-requested-certificates` (73–79);
`x-bsv-auth-*` MUST be excluded from signed headers (81). Signed set:
method, path/query, whitelisted headers (authorization both sides,
content-type client-only, `x-bsv-*` except `x-bsv-auth-*`), body
(87–94); lexicographic (105); server doesn't sign content-type
(100–103). Encoding: path UTF-8 LP empty→`/` (166–167); query incl `?`
LP or `-1` (171–172); body LP, JSON empty→`{}` (176–184). Preimages:
request reqId‖method‖path‖query‖headers‖body (192–199); response
reqId‖status‖headers‖body (207–212). Auth failure MUST 401 (157);
reject repeated nonces (238); SHOULD HTTPS (240).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Request/response preimages | ReqId→method→path→query→headers→body (`auth_real.bend:1409-1420`); resp reqId→status→headers→body (`:1426-1429`); absent `-1` sentinel (`:49-51,1370-1372`); query requires leading `?` (`:1394-1396`) | Byte-exact per §6.3/6.7/6.8 oracle |
| Header inclusion/order | Delegated to `auth.bend`: inclusion (`:69-73`), lowercased inclusion (`:833-837`), lexicographic selected headers (`:929-940`) | `x-bsv-auth-*` excluded from signed set |
| Authenticated construction | `Parsed*` unauthenticated vs `AuthenticatedHttpRequest/Response` only after `receive_general_message` verifies identity/time/nonce/ECDSA over reconstructed preimage (`auth_real.bend:42-48,237-247`) | Type-level gating |
| Sign/verify entries | `verify_http_request :1702` (verified), `sign_http_request :1682`, response pair + request-id match (`:1719,1743`) | CLI offline lane consumes verify (`verify_core.bend:867`) |
| `/.well-known/auth` endpoint, HTTP server/client, `x-bsv-auth-*` header I/O, JSON AuthMessage, 401/4xx emission | **Absent everywhere** (adapters grep-verified no matches) | Transport entirely host |
| Empty-JSON-body→`{}` (178–180) | **Not implemented:** body opaque bytes/`None` (`:1398-1403`) | Host must supply `{}` bytes to get rule |
| `POST /.well-known/auth` routing/JSON non-general flow | Absent (BRC-103 typed transitions exist, no HTTP binding) | |

## 3. Correctness argument

Preimage framing is byte-exact and signature-gated by construction:
authenticated types are unconstructible without successful ECDSA over
the reconstructed components (method/path/query/headers/body in spec
order, sentinel `-1`, server content-type exclusion). Tamper lanes bind
each component. What cannot be argued is transport behavior — endpoint,
header extraction, JSON conversion, status mapping — because none exists.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Parsed vs Authenticated type split, closed errors | No HTTP/header-wire types |
| Vectors | Preimage/parse-roundtrip lanes (GET empty→`/`, POST+query+body, response excludes content-type) + e2e/tamper lanes, independent §6 wire oracle (`auth-real/fixtures.jsonl:2-26`) | Offline bytes only |
| General proof | Quantified: bad-sig general, clock-violation (`LAWS.bend:12306-12383`); uncited: response req-id mismatch ∀, query-`?` closed (`:12432-12447`) | Gate laws; some 104 laws uncited by clause |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `104/cl-104-http-transport` ("exact preimage
framing/parsing, sentinel, real ECDSA over reconstructed components",
`delivered-bounded`; assumption: transport returns unauthenticated
frames only) accurately scopes to crypto layer. Public cap 32 present.

## 5. Gaps, divergences, and adapter-delegated parts

1. **HTTP layer absent** (main finding): endpoint/routing, JSON↔record, header I/O, 401/400 mapping, sockets/TLS host-side.
2. Empty-body `{}` rule unimplemented (§2) — host byte duty.
3. Session/clock/nonce-cache storage host duties (from 103).
4. Uncited response/query laws — bind under clause 104.

## 6. Verdict

**Bounded-delivered at exactly the claimed layer:** byte-exact preimage
framing/parsing + signature-gated verification, vector-backed. The HTTP
transport itself (endpoint, wire headers, JSON, status codes) has no
implementation beyond the offline verifier lane. Cite as preimage-crypto
conformance, never as HTTP service conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite req-id/query laws under clause 104; implement `{}`-body rule or document host duty at API.
- If transport required: adapter HTTP binding with header/JSON/401 lanes.
