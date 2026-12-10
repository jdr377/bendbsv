# BRC-28: Paymail Payment Destinations — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0028.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `dd579a1f82d6bee1bead851536cdc799bbdfd28e4a8ba133aef04fba99fbf3ff`;
  external to ts-sdk BRC-100 surface, lines 19–21)
- **Normative dependencies read:** BRC-70 (BEEF submission variant,
  capability `5c55a7fdb7bb`), BRC-52 (profile certificates — examined to
  test whether Bend's paymail signature machinery is BRC-28's; it is not).
- **Bend modules reviewed:** `pkgs/protocols/dpp.bend` (BRC-28 records
  live here, **not** in `pay_identifiers.bend` — that module is
  BRC-125/235), `pkgs/protocols/pay_identifiers.bend` (reused helpers +
  availability ports only).
- **Review date / mode:** 2026-12-09; inspection only (records and the
  satoshis wildcard re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**destination-result/submission
  record shapes only; paymail resolution does not exist in Bend**).

## 1. What the BRC requires

Two components (line 23):

- **P2P Transactions:** discovery via `.well-known/bsvalias`
  `capabilities.5f1323cddf31` receive-rawtx URL (lines 29–40); client
  POSTs `{hex, metadata:{sender, pubkey, signature, note?}, reference}`
  (lines 44–56); server "must validate the transaction" and responds
  `{txid, note?}` (lines 61–68).
- **P2P Payment Destination:** discovery via capability
  `2a40af698840` URL (lines 74–85); client POSTs `{satoshis}` (lines
  89–95); server generates outputs + reference, responds
  `{outputs:[{script, satoshis}], reference}` (lines 99–115).
- Auxiliary: address `<alias>@<domain.tld>` alphanumeric/periods/hyphens
  (line 132); SRV `_bsvalias._tcp`, TTL 3600, port 443, priority/weight
  10 (lines 136–148); well-known fetched over HTTPS after SRV (154–162).

## 2. Bend implementation map (`pkgs/protocols/dpp.bend`, records `:59-75` verified)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Destination result: outputs + reference | `destination_result_decision` (`dpp.bend:597-600`, verified): reference nonempty → outputs nonempty → each script hex-valid | **`satoshis` wildcarded — no positivity/range check** (`destination_output_ok`, `:413-416`, verified); empty script `""` passes hex-validity |
| Destination request `{satoshis}` | **No record/decision exists** — U64 by construction, host JSON number | Ledger "implicit" |
| Receive rawtx `{hex, metadata, reference}` | `rawtx_request_decision` (`:580-583`): hex-decode + `TxBytes.parse_prefix`, **trailing bytes tolerated**; metadata: sender nonempty, pubkey = identity-key hex (66 hex, 02/03), signature **nonempty only**, note ignored; reference nonempty | Does not discharge server "must validate" — no consensus/script/SPV check in decision path |
| Rawtx response `{txid, note?}` | `rawtx_response_decision` (`:493-496`): txid exactly 64 lowercase hex | Note unchecked |
| BEEF variant (BRC-70) | `beef_request_decision` (`:585-588`): checked BEEF deserialization incl. version bytes, then same metadata chain | Standalone `verify_dpp_beef_spv` (`:646-657`) exists but is **not called** by the decision |
| Discovery (SRV/well-known/capability URLs) | **Absent:** `dns_lookup_availability`/`https_post_availability` = `DppUnavailable` (`:185-196`); capability IDs recorded in ledger only | No fetch, parse, or template substitution |
| Address syntax (line 132) | **Not enforced in this flow** — sender is nonempty-only. `pay_identifiers.paymail_ok` implements *BRC-235 profile* rules, is never called here | Do not credit it as BRC-28 validation |
| Metadata signature authenticity (line 52: "signature_of_<txid>") | Nonempty-string only in decisions. Standalone `verify_dpp_remittance_signature` uses a locally invented preimage (not "signature of txid"), unintegrated | §5.4 |

## 3. Correctness argument

The bounded claim is shape validation over supplied records: nonempty
outputs/reference, hex scripts, parseable rawtx/checked BEEF, metadata
field shapes, 64-lower-hex response txids. That is exactly what the
decision functions compute — and no more: satoshis values, script
emptiness beyond hex-validity, transaction validity beyond prefix-parse,
and signature authenticity are all outside the predicates (two by
wildcard, verified at `:413-416` and `:611`-style wildcarding in the
terms decision). Resolution (SRV → well-known → template → POST) has no
Bend counterpart to argue about.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed destination/submission records (`dpp.bend:59-75`) | No request record for §2.2; amounts unvalidated |
| Vectors | DPP suite lanes `receive-rawtx-ok/bad-hex`, `rawtx-response-ok/bad-txid`, `destination-result-ok/bad-script/bad-reference/empty-outputs`, BEEF lanes (`conformance/fixtures/dpp/contract_fixtures.jsonl:11-21` per research); runner builds records in Bend | "Rawtx" vector is a minimal parseable hex — consistent with parse-only checking |
| General proof | Closed laws: destination-result ok, BEEF-request ok, DNS-unavailable (`LAWS.bend:8620-8633`) | Single-input pins; BRC-125/235 pay-identifier laws in the same file are **not** BRC-28 evidence |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `28/cl-028-destination-result` is
`delivered-bounded` (assumption: BEEF authorization/SPV is adapter/BRC-95
duty). Its clause text says "script/amount validation" — amounts are in
fact unchecked (§5.1); the clause also folds BRC-70 into BRC-28.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Amounts unchecked:** `satoshis` wildcarded in
   `destination_output_ok` (`dpp.bend:413-416`, verified) — zero/negative-
   impossible (U64) but also unbounded; empty script passes `hex_valid`.
   The capability clause's "amount validation" overstates the code.
2. **Discovery/resolution absent:** SRV, well-known fetch/parse,
   capability-ID extraction, `{alias}@{domain}` substitution, HTTPS
   transport — all host adapters (typed `Unavailable` ports).
3. **Server duties absent:** output generation, transaction validation
   ("must validate", line 61 — decision path checks prefix-parse only,
   trailing bytes tolerated), broadcast-on-accept.
4. **Signature authenticity not integrated:** decisions check
   nonempty-only; the standalone verifier's preimage is invented, not
   the spec's signature-of-txid, and nothing calls it. (Real BRC-52
   profile verification exists standalone in `pay_identifiers.bend`
   for BRC-235 — also unintegrated, and not BRC-28 machinery.)
5. **Stale comments:** `pay_identifiers.bend:43-44, 1281-1282` still say
   signature verification is unavailable vs `:201-202` returning
   Available — documentation drift to fix alongside §5.1's clause text.
6. Neither `dpp.bend` nor `pay_identifiers.bend` is in the public
   `library.bend` graph.

## 6. Verdict

**Delivered-bounded destination-result/submission record shapes only;
not whole-BRC conformance.** Bend validates supplied destination
results (nonempty outputs, hex scripts, nonempty reference) and
rawtx/BEEF submission records (parseable payloads, metadata shapes,
64-hex response txids) with DNS/SRV/well-known discovery, HTTPS,
request generation, server validation/generation, and SPV all host
duties. Paymail *resolution* as an executable flow does not exist in
Bend, and amounts/signatures are shape-checked at most.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add satoshis positivity/range + nonempty-script checks to
  `destination_output_ok`, or correct the clause text to "script validation".
- Refresh stale availability comments in `pay_identifiers.bend`.
