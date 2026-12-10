# BRC-70: Paymail Receive BEEF — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0070.md`
  (77 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `12103ae7d56975ea62f03a7cde407898335fd0ee40c1004785750955fb8bd49b`)
- **Normative dependencies read:** BRC-62 (beef encoding), BRC-28
  (paymail submission records this reuses — see 0028 doc).
- **Bend modules reviewed:** `pkgs/protocols/dpp.bend`
  (`beef_request_decision`, typed records `:59-75`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: record/syntax
  boundary only; server validation absent from decision path**).

## 1. What the BRC requires

Replace BRC-12 RawTx hex with BRC-62 BEEF hex in paymail receive flow
(lines 7–11). Capability: server ought to advertise BRFCID
`5c55a7fdb7bb` with template `https://paymail.domain.tld/api/v1/beef/{alias}@{domain.tld}`
(lines 18–41). Client MUST substitute a valid paymail handle and POST
`{beef, metadata{sender,pubkey,signature,note?}, reference}`, beef =
BRC-62 binary string (45–60; signature = `signature_of_txid`, encoding
unpinned). Server **must validate the transaction** and respond
`{txid, note?}` (62–71) — the entire server duty; no SPV/signature/
binding procedure spelled out.

## 2. Bend implementation map (`dpp.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Submission record mirrors spec JSON | `BeefRequest{beef:String, metadata, reference}` (`:71-72`); metadata/response types (`:65-75`) | Typed records, no JSON |
| BEEF validity (syntax) | `beef_request_decision` (`:585-588`): hex-decode → `BeefWire.deserialize_checked` whole-payload (V1 `0100beef` exact, trailing rejects) | **Syntax only** — see §5.1 |
| Metadata shapes | sender nonempty; pubkey identity-hex shape; signature **nonempty only**; note ignored (`:441-506` per research) | No signature-of-txid verification |
| Response `{txid,note?}` | `rawtx_response_decision`: 64 lowercase hex shape (`:493-496`) | TxID not computed/bound to submitted BEEF |
| Capability discovery `5c55a7fdb7bb` | **Absent in code** (grep: ledger only) | Host |
| SPV / graph / bump-index checks | **Not in decision path.** Standalone `verify_dpp_beef_spv` (`:646-657`) delegates to `SpvPackage` but is never called by the decision; header still claims "BEEF SPV is not performed" (`:51-52`, stale) | §5.1 |
| Signature verification | Standalone `verify_dpp_remittance_signature` uses **invented preimage** `SHA256(sender‖ref‖payload)` — not signature-of-txid; unintegrated | §5.2 |

## 3. Correctness argument

What is proved: supplied string hex-decodes to a whole-payload-valid
BEEF V1 stream (version bytes exactly once, trailing rejects) with
well-shaped metadata. The spec's sole server MUST ("must validate",
line 64) is discharged only at that syntax level in the decision path —
no SPV, DAG/index checks, signature check, or txid binding occurs.
Standalone helpers exist for SPV and ECDSA but are disconnected (and the
signature preimage doesn't match the spec's label).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed submission/metadata/response records | No transport/discovery representation |
| Vectors | `beef-ok` (accepted), `beef-bad-version`, `beef-truncated` rejects (`contract_fixtures.jsonl:19-21`) | Positive lane minimal; **cited positive in capability evidence is actually a DPP payment lane** (§5.4) |
| General proof | 1 closed law: fixed minimal BEEF+metadata → accepted (`LAWS.bend:8623-8624`); quantified bad-domain gate for standalone SPV helper (`:15500-15507`) | No law for decision-path validation semantics |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `70/cl-070-beef-submission` is
`delivered-bounded` with honest assumptions (BEEF authorization/SPV =
adapter; no SPV authenticity claim), but cites `payment-ok` (DPP lane)
instead of the actual `beef-ok` positive lane — citation defect.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Server validation absent from decision path** (main gap): no SPV,
   bump-index/graph checks, signature verification, or txid derivation/
   binding; `accepted` ≠ validated.
2. **Signature preimage invented** (standalone helper): not
   signature-of-txid; unintegrated either way.
3. **Discovery absent:** BRFCID/template, DNS/HTTPS, well-known fetch.
4. **Citation defect:** clause cites wrong positive lane (§4).
5. Stale header vs standalone SPV helper existence (§2).

## 6. Verdict

**Partial (delivered-bounded record boundary only).** Submission-record
shape + checked BEEF-V1 syntax + metadata non-emptiness are implemented
and lane-pinned. Capability-id handling, transport, SPV/signature
validation, and txid response binding are not implemented in the
decision path. The capability assumptions disclose this honestly;
`accepted` must never be read as "server validated".

## 7. Suggested follow-ups (separate tasks, not done here)

- Compose decision path with `verify_dpp_beef_spv` (+ bump-index/graph
  checks) or rename decision to `beef_syntax_ok` to prevent misreading.
- Fix clause citation (`beef-ok`); implement spec-labeled txid signature
  check or record invented preimage as local profile.
