# BRC-101: Diverse Facilitators and URL Protocols for SHIP and SLAP — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0101.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `4d9fa338ba4fd28a9484700f052f565a2c399d0d7bb7ea713a2e68d1d7d92de3`)
- **Normative dependencies read:** BRC-88 (SHIP/SLAP consumer, doc 0088).
- **Bend modules reviewed:** scheme classifier in
  `pkgs/protocols/overlay_adverts.bend` (`classify_scheme :581`,
  `base_url_ok :648` — verified). No `Capability{…,101,…}` in `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**conformant to spec's present-day SHOULD; no facilitator engine exists or is required yet**).

## 1. What the BRC requires

Self-declared aspirational (7,16): mechanisms are "future extension
ideas, not present-day interoperability requirements". Present-day
expectation: concrete host base URLs (11), `https:` production (12),
plain `http:` only SDK `local` preset (13), do **not** negotiate
composite schemes (14). Future examples only: `https+bsvauth+smf://`
(39), `+scrypt-offchain` (41), `https+rtt://` (43), SLAP `wss://` (45),
`js8c+bsvauth+smf:` (47). Sole present SHOULD (51): assume plain HTTPS
(or local HTTP dev).

## 2. Bend implementation map

Header frames rejection-only scope (`overlay_adverts.bend:39-45`).

| Spec point | Bend disposition | Notes |
|---|---|---|
| HTTPS production | `base_url_ok :648` (verified) accepts https if tail ok (`:608-613`) | Consumed by signed SHIP/SLAP admission (0088 path) |
| HTTP local only | Accepted only under caller-asserted `local_preset` (`:615-625`), "never inferred from URL" (`:649-650`) | Matches preset semantics |
| Composite/other schemes | `classify_scheme :581` (verified) → composite `SchemeComposite{}`, other `SchemeNotAllowed{}` (`:633-637`) | Never interpreted |
| Facilitator semantics (auth/payment/realtime/radio) | **Absent by design** (ledger GAP); reachability/trust/manifest ports unavailable (`:777-787`) | Per spec status, not a gap vs present SHOULD |
| Transport (`/submit`, `/lookup` resolution) | Host duty | No negotiation code exists (search-verified) |

## 3. Correctness argument

Classifier decision table exactly implements the status text:
https ✓, http-with-asserted-local ✓, any `+` composite ✗ typed, other
✗ typed. Because the spec's normative present-day content *is* this
rejection, conformance here is complete for what 101 currently requires.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed scheme classification + closed errors | No facilitator representation (none specified) |
| Vectors | 8 URL lanes: https-ok, http-local-ok, http-reject, composite-reject, other/missing/no-host/space rejects (`overlay-adverts/contract_fixtures.jsonl:25-32`) | Signed-discovery vectors are BRC-88, not 101 |
| General proof | 2 closed laws (`LAWS.bend:7811-7816`) | Single-input pins |
| Kernel | `quantified:false, kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `101/cl-101-url-scheme` ("bsv/bsvauth/smf
reserved; HTTP/HTTPS opt-in; other rejected", `delivered-bounded`;
assumption: endpoint fetching host) accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. All facilitator semantics GAP by spec design (§2) — revisit only if 101 promotes schemes to normative.
2. Endpoint fetch/DNS/HTTPS/reachability/trust host duties.
3. No capability descriptor in `library.bend` (contrast 103/104).

## 6. Verdict

**Implemented exactly to present-day SHOULD** (plain https / asserted-local
http; everything else typed-rejected). No diverse-facilitator implementation
exists — and per `0101.md:7,16` none is normatively required yet.
Bounded/conformant-to-status verdict; do not describe as facilitator engine.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add `library.bend` descriptor for 101 classifier if public surface desired; revisit when spec promotes schemes.
