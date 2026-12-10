# BRC-5: HTTP Wallet Communications Substrate — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0005.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `9facbb0a77e055c6531342f561968923c34154c65791ecc5979eb44c8b87719a`)
- **Normative dependencies read:** BRC-100 (method set, call codes, wire
  formats are normative there per 0005.md line 76).
- **Bend modules reviewed:** `pkgs/protocols/substrates.bend` (sole
  substrate module), `library.bend` (public graph), `adapters/consumer/`
  and `cli/` (transport absence searches), `substrates` fixture suite.
- **Review date / mode:** 2026-12-09; inspection only (module header,
  validator, and absence in public graph re-verified directly). No code
  changed, no gate re-run.
- **Status:** spot-checked with findings (**transport not implemented;
  record validator only**).

## 1. What the BRC requires

Current text (0005.md lines 16–18): the original `/v1/...` route table is
historical; interoperable implementations expose the **BRC-100 method
set** over HTTP without a versioned prefix. Two substrates:

1. **Binary:** default `http://localhost:3301`, `POST /<methodName>`,
   body `application/octet-stream` carrying the BRC-100 wallet-wire
   parameter payload (excluding call code + originator frame, which the
   client substrate uses for routing/`Origin` header) (lines 24–29).
2. **JSON:** `http://localhost:3321` (secure dev `https://localhost:2121`),
   `POST /<methodName>`, JSON args/result; browsers rely on the
   browser-managed `Origin` header (lines 31–37).

Route table: 28 BRC-100 methods, all POST (lines 43–74). Headline
obligations are therefore transport-level: listen/serve or client-call,
route by path, frame bodies, set/check `Origin`, map results/errors.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| POST-only + content-type + route whitelist | `http_request_validate` on `HttpRequestRecord{method, content_type, route, origin_present}` — `pkgs/protocols/substrates.bend:44-45, 310-313`; name table `:122-181` | Validator over a **collapsed record with no body field** |
| Binary vs JSON content types | `content_type_ok`: octet-stream / application/json (`substrates.bend:189-191`) | |
| Origin handling | **Discarded**: pattern `HttpRequestRecord{method, content_type, route, _}` (`substrates.bend:312`); separate `origin_binding_present` (`:356-359`) has no caller | Ledger overstates this (§5.1) |
| `/v1` prefix rejected | Route must equal a bare method name (`call_name_valid`, `:290-291`) | Spec route is `/<method>`; adapter must strip `/` or real paths fail (§5.2) |
| HTTP transport (ports, TLS, serve/client, body framing, status mapping) | **Absent** — module header: "No HTTP client/server … Those stay in host adapters" (`substrates.bend:14-18`); no matches in `adapters/consumer/` or `cli/` (searched) | `substrates.bend` is also **not imported by `library.bend`** (verified: no match) |
| BRC-100 wallet-wire bodies | **Absent in Bend** (`interface100.bend:94-95, 103-104`: wire codec explicitly not implemented) | Supersession is spec-level only |

## 3. Correctness argument

What exists is a pure upstream gate: a host adapter that has already
terminated HTTP/TLS, parsed the request line and headers into an
`HttpRequestRecord`, and decided not to read a body can ask Bend
"POST? right content-type? known route?" and get a closed fault
discriminant (`FaultInvalidMethod/ContentType/Route`,
`substrates.bend:259-263`). That gate is correct as far as it goes —
method/content-type/route checks are simple equalities over the pinned
28-name table — but it is not a substrate: no bytes are framed, parsed,
or answered. The module says so itself (`substrates.bend:14-21`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `HttpRequestRecord` + closed fault type; pinned 28-name table (`substrates.bend:122-181`) — note prose elsewhere says "29 names" (doc bug, 28 actual) | No body/result representation exists to contract-check |
| Vectors | `conformance/fixtures/substrates/contract_fixtures.jsonl:1-7` (binary-route, json-route, unknown-route, `/v1/…` rejected, wrong-content-type, GET rejected, origin-present), runner hard-codes the records (`conformance/substrates_contract_runner.bend:84-97`); origin lane passes a literal `True{}` instead of reading the record, so it cannot catch a missing Origin | `"args": []` throughout; canned records, no HTTP bytes |
| General proof | Two closed laws only: `call_name_valid("createAction")`, legacy-name rejection (`LAWS.bend:8810-8814`, header `:8792-8795` "No universal claim") | **No law covers `http_request_validate`**; the POST-only half of the clause rests on an uncited fixture lane |
| Kernel | Reflexivity proofs for the two name laws (`PROOF.bend:6471-6489`); manifest `quantified: false, kernel_checked: false` | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause `5/cl-5-routes` is
`delivered-bounded` with assumption "Binary octet-stream subsets only;
Origin behaviour of browser is adapter-side" — defensible **only** under
that assumption. `capabilities.json` agrees: `wire_compatible: false`,
`fully_conformant: false`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Origin is not validated, despite the ledger claiming presence
   validation** (`planning/requirements/substrates.md:39`): the field is
   discarded at `substrates.bend:312`. BRC-5 requires Origin only "when
   available" (line 29), so this is spec-tolerable — but the ledger row
   and the origin fixture lane overstate the code.
2. **Route-shape mismatch for future adapters:** spec paths are
   `/<method>`; Bend compares bare names. An adapter must strip the
   leading slash before calling, or every real request fails closed.
3. **Everything transport-shaped is absent:** listening, ports/TLS,
   body framing (wallet-wire or JSON), `Origin` header semantics,
   response framing and HTTP status mapping (the BRC does not specify
   status codes — ledger GAP, `substrates.md:42`). The ts-stack
   reference substrates (`ReferenceRepos/ts-stack/.../substrates/`) are
   interoperability evidence, not shipped here.
4. **Name table duplicated as literals** rather than derived from the
   `MethodTypes` enum — drift risk, mitigated only by two closed laws.

## 6. Verdict

**Bounded record-validator delivered; HTTP substrate not implemented.**
`delivered-bounded` is accurate only as a claim about typed
`HttpRequestRecord`s a substrate would carry. No HTTP server/client,
wire framing, or Origin enforcement exists in Bend, the consumer
adapters, or the CLI, and `substrates.bend` is outside the public
`library.bend` graph. Read no more into the capability status than its
own assumption states.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix the ledger's Origin-validation row, or wire `origin_present` into
  `http_request_validate` if presence is intended policy.
- If an HTTP adapter is ever built, it owns: `/<method>` → bare-name
  stripping, wallet-wire/JSON body codec (BRC-100), `Origin` semantics,
  and status mapping — each needs its own fixtures (real bytes, not records).
