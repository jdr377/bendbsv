# BRC-6: XDM Wallet Communications Substrate — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0006.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `d0848252b8bbf20fbeeeb89e6190efcd8df3328bfcceceeb54920a917d1e7233`)
- **Normative dependencies read:** BRC-100 (current method set per status
  note, 0006.md line 15); BRC-56 envelope concepts as referenced.
- **Bend modules reviewed:** `pkgs/protocols/substrates.bend` (sole
  substrate module), `library.bend`, `adapters/consumer/`, `cli/`
  (absence searches).
- **Review date / mode:** 2026-12-09; inspection only. No code changed, no
  gate re-run.
- **Status:** spot-checked with findings (**transport/wallet-side absent;
  app-side correlation binder only**).

## 1. What the BRC requires

Topology: parent page runs the wallet, child pages are apps (lines
19–26). Two halves:

- **App side** (lines 57–70): send `{type:"CWI", isInvocation:true, id,
  call, params}` via `postMessage` with a random `id`; listener drops
  events with wrong `type`, `!isTrusted`, `isInvocation` echoes, or
  mismatched `id`; handles `status:"error"` via `code`/`description`,
  else uses `result`.
- **Wallet side** (lines 88–141): bind handler before clients load; drop
  non-`CWI`/untrusted/call-less events; unknown call → error response;
  reply `{type:"CWI", id, result}` or `{type:"CWI", status:"error", id,
  code, description}` to `e.origin` (originator passed "for permission
  purposes", line 90).

Status note (line 15): the BRC-56 method table is historical; current
bridges SHOULD expose BRC-100 names/payloads (line 167).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| App-side drop logic (type/echo/trusted/id/exclusive) | `binding_decide` order type→echo→trusted→id→payload-kind (`pkgs/protocols/substrates.bend:409-441`); closed discriminants `BindingWrongType/InvocationEcho/Untrusted/IdMismatch/Exclusive/Malformed` (`:322-329`) | Over **collapsed records**, see below |
| Invocation shape | `xdm_invocation_ok`: CWI + invocation + nonempty id + pinned call (`substrates.bend:348-354`) | `XdmRequest` has **no `params` and no `origin`** (`:35-36`) |
| Response shape | `XdmResponse` with `result` collapsed to `result_present: Bool`, `is_trusted` modelled as payload (`substrates.bend:38-39`) | DOM-event property modelled as data (ledger-admitted) |
| Error exclusivity | result XOR well-formed error (`substrates.bend:361-380`); malformed error also maps to `BindingExclusive{}` (`:368-373`) | Two failures conflated in one discriminant |
| `postMessage`, listeners, windows, reply-to-origin, permission flow, wallet dispatch | **Absent** — module imports only `Base` (`substrates.bend:24`), header disclaims transport (`:14-18`); no matches in `adapters/consumer/`/`cli/` (searched); not in `library.bend` graph (verified) | Wallet side of the spec does not exist here |
| Origin-permission binding | Impossible: no origin field on either record | Spec line 90's `originator: e.origin` has no Bend counterpart |

## 3. Correctness argument

The binder implements exactly the app-side *decision procedure* of
0006.md lines 58–64 over pre-collapsed booleans/strings supplied by a
hypothetical honest adapter: wrong type → drop, invocation echo → drop,
untrusted → drop, id mismatch → drop, result XOR error → accept one
shape. The drop order and closed discriminants are faithful to the spec's
listing order. But every hard input (`isTrusted` from the DOM event,
origin, actual `params`/`result` payloads, the message port itself) is
outside the record — the module proves a decision table, not a bridge.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `XdmRequest`/`XdmResponse`/`CwiBinding` closed types (`substrates.bend:35-39, 322-329`) | Payloads deliberately unmodelled (`result_present` Bool) |
| Vectors | `conformance/fixtures/substrates/contract_fixtures.jsonl:8-15` (invocation-valid, legacy-call, binding-ok, id-mismatch, echo, wrong-type, untrusted, exclusive) + JS boundary vectors (`conformance/fixtures/substrates/byte_boundaries.mjs`: surrogate description/id handling) | Canned records (`"args": []`), runner literals (`substrates_contract_runner.bend:98-113`); no DOM events ever exist in evidence |
| General proof | Closed laws: `binding_ok`, `binding_id_mismatch`, `cwi_type_ok` (`LAWS.bend:8798-8805`) | No laws for invocation-ok, echo, untrusted, exclusive, wrong-type; the type-CWI lane is bound to BRC-56's clause, not cl-6 |
| Kernel | Reflexivity proofs (`PROOF.bend:6471-6489`); manifest `quantified: false` | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause `6/cl-6-xdm-binding`
is `delivered-bounded` with the honest assumption "isTrusted from the DOM
message event remains host-side; this boundary checks the collapsed
record." `capabilities.json`: `wire_compatible: false`,
`fully_conformant: false`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet side entirely absent:** handler binding-before-load, unknown-
   call error generation, reply routing to `e.origin`, permission
   prompting (spec lines 88–141). Only the app-side drop decision exists.
2. **Origin cannot be checked** (no field), so the spec's
   permission-purpose originator flow (line 90) has no Bend hook at all.
3. **No shipped adapter implements XDM here.** The reference TS SDK's
   `XDM.ts` (postMessage, pending-invocation limits) is interop evidence
   only. Note also a future bridging hazard: Bend pins error `code` as
   any nonempty string (`substrates.bend:206-216`), the reference XDM
   substrate uses numeric codes 1–255 — a translator would be needed.
4. `BindingExclusive{}` conflates "both result and error" with
   "error present but malformed" (`substrates.bend:361-380`) — minor
   diagnostic loss for adapter authors.

## 6. Verdict

**Application-side correlation binder delivered-bounded; XDM substrate
not implemented.** The drop-decision logic faithfully encodes 0006.md
lines 58–64 over collapsed records, with its assumption stated plainly
in the capability ledger. No message port, window topology, wallet
handler, origin routing, or permission flow exists in Bend, the
consumer adapters, or the CLI. "Delivered-bounded" must not be read as
XDM conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- If an XDM adapter is ever built, it owns: messageport listeners,
  `isTrusted`/origin extraction, `params`/`result` payloads, numeric
  error-code translation, and the wallet-side handler — with DOM-event
  fixtures, not record literals.
- Split `BindingExclusive` into both-present vs malformed-error cases.
