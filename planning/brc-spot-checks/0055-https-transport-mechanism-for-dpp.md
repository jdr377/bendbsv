# BRC-55: HTTPS Transport Mechanism for DPP — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0055.md`
  (36 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `84f22bf1d53c4749356c389fd47fd453e16cd3d6d9fef51f2335c1d199213cc2`)
- **Normative dependencies read:** BRC-27 (messages this transports).
- **Bend modules reviewed:** transport surface of
  `pkgs/protocols/dpp.bend` (single unavailable port) — absence verified
  by grep over the module and adapters/cli.
- **Review date / mode:** 2026-12-09; inspection only (port re-verified).
  No code changed, no gate re-run.
- **Status:** spot-checked with findings (**not implemented in Bend;
  capability clause conflated/mis-titled**).

## 1. What the BRC requires

Concrete HTTPS transport for DPP with size limits (line 5), paymentID
assumed known (21):

- **GET** `/api/v1/payment/{paymentID}`, `application/json` → 200
  PaymentTerms / 404 not found / 500 internal (lines 23–25).
- **POST** same path → 201 PaymentACK / 400 invalid input / 404 / 500
  (line 26).
- **Size limits (DoS):** PaymentTerms >10MB rejected by wallet (28);
  Payment >10MB rejected by host (30); PaymentACK >11MB rejected by
  wallet (32, embeds full Payment).
- TLS: nothing specified beyond "HTTPS" — no cert/version/timeout/auth
  rules in the text (11–32). External example implementation only (34–36).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| HTTPS POST transport | `https_post_availability() -> DppUnavailable{}` (`dpp.bend:188-191`, verified `:190`) | Hard-coded unavailable; no GET port at all |
| Routes/status codes/content-type/paymentID | **Absent** — no route strings, status types, or path handling in module (grep-verified) | Host |
| Size limits 10MB/10MB/11MB | **Absent** — no constants or byte-count checks in module | Host (ledger ADAPTER) |
| TLS duties | Absent (spec states none beyond HTTPS) | Host |
| `https://` prefix check | BRC-27 record-field check on `paymentUrl` (`:167-168`) | String prefix only — not TLS, fetch, or route |

Module header is explicit: "No DNS, no HTTPS, no HTTP client" (`dpp.bend:40-42`);
"BRC-55 is a route table and size limits only (transport, not records)" (`:50-51`).

## 3. Correctness argument

There is nothing to argue: no clause of BRC-55 is implemented. The sole
artefacts are an unavailable port pin and an unrelated record-field
prefix check from BRC-27. Correctness of the *absence* is by design
(pure library, host transport) — but it must be reported as absence, not
bounded conformance to BRC-55's clauses.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed unavailable port (`DppUnavailable`) | Pins absence only |
| Vectors | Exactly **one** lane: `port-https → unavailable` (`contract_fixtures.jsonl:32`) | Pins unavailability, not behaviour; **not cited** by clause 55 |
| General proof | One closed law: https-post-unavailable (`LAWS.bend:8634-8636`) | Also uncited by clause 55 |
| Kernel | Reflexivity proof for port law; manifest `validated: false` for BRC-55 | Inspection-level verdict only |

Repo cross-check (**conflation defect**): capability entry `"55"` is
titled "Hybrid on-Chain Payment Mode" (neither BRC-55's nor BRC-54's
title) with clause `cl-055-hybrid-receipt` describing BRC-54/28 record
checks ("receive rawtx hex, rawtx-response, transaction id acks remain
consistent…") — its three cited fixtures are BRC-28/BRC-54 lanes, none
a BRC-55 route/status/size clause, and the genuine `port-https` lane is
uncited. `capabilities.json` counterweights honestly:
`validated: false`, `fully_conformant: false`. The
`delivered-bounded` label on this clause must not be read as BRC-55 coverage.
(Note the BRC-27 spot-check §5 already flagged this conflation.)

## 5. Gaps, divergences, and adapter-delegated parts

**HTTPS transport entirely absent in Bend:** no GET/POST client or
server, no `/api/v1/payment/{paymentID}` routing, no
`application/json` enforcement, no 200/201/400/404/500 mapping, no
10MB/10MB/11MB rejection, no TLS handling. All declared adapter
territory (ledger `dpp.md:95-100`) — defensible for a pure library, but
then **no BRC-55 normative clause is implemented or evidenced**, and
the capability clause text/evidence under number 55 describes other
BRCs' record shapes.

## 6. Verdict

**Not implemented in Bend (adapter-declared); capability clause
conflated/mis-titled.** The only Bend artefacts are a hard-coded
unavailable POST port and a BRC-27 field prefix check. Clause
`cl-055-hybrid-receipt` evidences BRC-28/54 shapes under a BRC-55
number; quote `capabilities.json`'s `validated: false` /
`fully_conformant: false` as the accurate status for BRC-55 itself.

## 7. Suggested follow-ups (separate tasks, not done here)

- Retitle/re-scope clause 55 to record-shape evidence actually bound,
  or index it honestly as transport-unavailable with `port-https` cited.
- If DPP-over-HTTPS is ever required, routes/status/size-limit
  enforcement is a host adapter build with HTTP-level fixtures.
