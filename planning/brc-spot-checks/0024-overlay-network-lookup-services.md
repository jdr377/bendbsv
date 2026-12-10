# BRC-24: Overlay Network Lookup Services — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0024.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `466c1ce8be3c871b97fc0bcfdcfcff2851edfe6b34aae3349f515c44df88258b`.
  Provider/BRC-36 framing deprecated (line 26); current form uses
  `service`, `output-list`, BEEF payloads, optional compact octet-stream.)
- **Normative dependencies read:** BRC-22 (admission events feeding
  services), BRC-178 (compact encoding conventions Bend imports),
  BRC-195 paid-lookup funding (adjacent optional layer, lines 82).
- **Bend modules reviewed:** `pkgs/protocols/overlay_core.bend`
  (lookup records/verify/compact decode), `overlay_sessions.bend`
  (BRC-178 market-lookup reuse), `private_overlays.bend` (paid funding).
  No IO; not in public `library.bend` graph.
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**lookup-answer validation
  delivered-bounded; lookup service/endpoint/query execution absent**).

## 1. What the BRC requires

POST `/lookup` with JSON `{service, query:{…}}` (lines 30–39); service
names expected `ls_` (line 41). Processing: (1) check service supported
else error; (2) pass query to service implementation; (3) service
produces currently-admitted outputs + optional per-output `context`;
(4) return `{type:"output-list", outputs:[{beef, outputIndex, context?}]}`
(lines 53–66); (5) MAY instead return compact octet-stream: count,
per-output txid+index+context-length+context, then shared BEEF
sufficient to reconstruct (lines 68–72). Services are node-assigned,
receive admit/spend events, own storage independently (lines 76–78).
Auth/payment MAY be layered; baseline requires neither BRC-31 nor
BRC-41 per lookup (line 82). Duty: expose POST `/lookup`, preserve
BRC-64 ancestry (line 129). Note: the text imposes **no SPV proof
requirement** beyond "BEEF sufficient to reconstruct" (lines 72, 125).

## 2. Bend implementation map (`pkgs/protocols/overlay_core.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Request `{service, query}` | `LookupRequest{service: String, query: +List<U32>}` (`:371-372`); `lookup_request_ok` checks full BRC-87 `ls_` (`:394-395`) | Query opaque bytes — no JSON object model; decode/dispatch host |
| Output-list answer shape | `LookupOutput{beef, output_index, context}` (`:374-382`); shallow `lookup_answer_shape_ok` magic-only per entry (`:397-433`) | No `"type":"output-list"` wire string in types |
| Verified answer (stronger than spec) | `verify_lookup_answer` (`:566-567`, verified): per-entry SPV package must reach `FullSpvVerified`, subject txid→raw tx→output at exact index, context byte-domain (`:437-533`) | Caller supplies `ChainView`+`PackagePolicy` (trusted anchor) |
| Compact octet-stream | `decode_compact_lookup_answer` (`:664-665`, verified): CompactSize count ≤ caller `max_outputs`, per-entry 32B txid + CompactSize index/ctxlen + bounded context, remainder = shared BEEF (`:577-657`); `verify_compact_lookup_answer` (`:667-671`) | Encoding follows BRC-178 CompactSize layout (header `:569-570`), **not pinned by BRC-24 text**; limits caller-supplied |
| Steps 1–3 execution (supported-service check, query, indexing, events, storage) | **Port:** `lookup_execute_availability() = OverlayUnavailable` (`:684-685`, verified); header `:47-48` | Wholly host |
| BRC-178 sessions reuse (adjacent) | `verify_market_lookup_delivery` (`overlay_sessions.bend:3704-3708`): signed delivery over compact payload + supplement, canonical-order gate, then core verify | BRC-178/194 semantics, not BRC-24 execution |
| Paid funding layer (BRC-195, optional per line 82) | `verify_paid_lookup_funding` (`private_overlays.bend:1274-1275`): authenticated buyer/quote binding, BRC-29-derived P2PKH, strict Atomic SPV, exactly-one matching output at quoted amount/index | Real verification; context/quote/storage host. Not baseline BRC-24 |

## 3. Correctness argument

Two tiers: *shape* (ls_ name, BEEF magic per entry, compact count/txid/
context integrity under caller limits) and *verified* (each entry's
BEEF reaches `FullSpvVerified` against the caller's anchored view, and
the claimed output index resolves to the exact satoshis/script/context
bytes). The verified tier proves returned outputs *exist in
SPV-verified BEEF at the claimed index* — strictly stronger than the
spec's reconstructive-BEEF floor. It cannot prove completeness,
admission, or unspent status (ledger `overlay-core.md:103-107`): an
incomplete responder omits outputs undetectably, and empty answers
verify vacuously.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed lookup records; closed ports (`overlay_core.bend:371-404, 684-688`) | No JSON wire representation |
| Vectors | Contract lanes: service ok/prefix/empty rejects, output-list ok, bad-beef reject, compact ok/txid/count rejects, execute-port unavailable (`contract_fixtures.jsonl:15-23`, stub inputs). **Compiled stronger lane (uncited for BRC-24):** 32-case `verified_lookup.mjs` — V1/V2/Atomic answers, context, untrusted-anchor/forged-spend/trailing rejects, compact resolution + limit/truncation/nonminimal rejects, with independent JS framing checks | Stub lanes bound in capability; compiled lane registered in gate but not cited for BRC-24's clause |
| General proof | Quantified: compact missing-entries rejection ∀bytes/view/policy (`LAWS.bend:5578-5582`); market-lookup split gate (`:8114-8116`); funding duplicate/operation-id gates (`:7985-7998`) | **No law for full `verify_lookup_answer`/`verify_compact_lookup_answer`/`verify_paid_lookup_funding`** — fixture-evidenced compositions |
| Kernel | Reflexivity proofs exist; manifest `kernel_checked: false` | Inspection-level verdict only |

Repo cross-check: clause `24/overlay-lookup-response-validation` is
`delivered-bounded` ("output-list BEEF framing and compact txid/count
integrity"; assumption: live query execution host). Its wording matches
the weaker bound evidence; the verified lane exceeds it uncited.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No lookup service:** endpoint, JSON codec (request/answer incl.
   `"type":"output-list"`), supported-service check, query execution,
   indexing, admit/spend events, storage — all host.
2. **No completeness/admission/unspent proof** (§3) — inherent to
   answer-validation scope; context is opaque bytes carrying no chain
   evidence (`overlay_core.bend:435-436`).
3. **Stronger-than-spec verification:** full SPV+anchor required where
   BRC-24 asks only reconstructive BEEF. Conversely empty answers pass.
4. **Compact format is BRC-178-pinned, not BRC-24-pinned:** CompactSize
   widths + display-order txids imported from BRC-178/TS conventions;
   BRC-24 text pins neither. Interop with a literal-BRC-24 compact
   producer is assumed, not proven.
5. **No dedup/ordering in core** (canonical order lives in BRC-178
   sessions layer); duplicate entries verify repeatedly.
6. Context semantics GAP: preserved opaquely; wire-empty conflates `None`.

## 6. Verdict

**Delivered-bounded lookup-answer validation; not a BRC-24 lookup
service, endpoint, or query executor.** Typed `ls_` request checks,
output-list/compact shape validation, and — via the uncited compiled
lane — full SPV-bound output resolution are implemented and evidenced.
Completeness, admission, and unspent status are unprovable at this
layer by design. `fully_conformant: false` is the correct reading.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite `verified_lookup.mjs` lanes in clause 24 evidence (they exceed
  the bound stub lanes) or record the exclusion rationale.
- Add quantified laws for the full verify compositions, or explicitly
  fixture-only labelling consistent with neighbouring clauses.
