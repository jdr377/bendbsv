# Track H — proposed documentation/evidence patches for the integrator

Worker-owned files were not edited outside the track. Apply these to the
shared docs, then run `python scripts/check_capability_evidence.py`.

## 1. `planning/requirements/http402.md`

- BRC-120 table, row "§3.6 Settlement-gated execution … IMPLEMENTED (evidence
  gate)": reclassify to **LOCAL SHAPE ONLY**. Replacement note: "Presence/
  shape of opaque designated headers plus a profile-tagged decision over
  caller-supplied evidence. The `EvidenceVerified` tag is asserted by the
  caller; nothing here verifies a proof, binds a request, honours a nonce
  UTXO, or executes after settlement. No BRC-120/x402-v1.0 role conformance
  is claimed (BRC-120 §3, §5); the shape decisions are never payment
  acceptance." Move the `x402-settlement-grant` lane citation under this
  classification (it remains a shape lane).
- BRC-121 table:
  - §3 client row: note the verifier side is now IMPLEMENTED
    (`simple402_time_suffix` = canonical `base64(ascii(x-bsv-time))`;
    raw/unpadded/double-encoded suffix derivations reject — W6-H01).
  - §5 validation-order row: replace "checks field shapes only" with:
    "Pure verifier `verify_simple402_payment` now enforces, in order: header
    shapes; server_priv↔`x-bsv-server` and sender_pub↔`x-bsv-sender` binding;
    ±30 s freshness against host-supplied `now_ms`; host wallet `isMerge`
    refusal; base64 decode; Atomic BEEF SPV via `SpvPackage.verify_atomic_spv`
    (untrusted anchor distinguished as `UntrustedAnchor`, malformed package
    distinguished from wrong intended payment); exact derived P2PKH script
    and ≥ sats at `vout`. HTTP status/body/CORS and the wallet call itself
    remain adapter duties; `now_ms`/`isMerge` are host-authenticated inputs."
  - §5 wallet row: host must supply the wallet's `isMerge` result and its
    clock as typed inputs (new verifier parameters); execution/broadcast
    still `Http402Unavailable{}`.
- BRC-166 table:
  - §5.5 payload row: add "Real BASE verifier `verify_p2pkh402_payment(req,
    rawtx)` (W6-H03): exact `deserialize_checked` parse (trailing bytes are
    malformed, unlike the prefix-tolerant shape preflight), checked-U64 sum
    to `extra.lockingScriptHex`, ≥ amount with overpay accepted, no output
    to the required script distinguished from partial underpay. No detached
    signature or payer identity is required or accepted as base evidence."
  - §5.6 step 6 row: cite the base verifier (real, not shape `Nat.is_le`).
- Assumptions: #4 replace with SPV-validated-through-verifier wording;
  #5 replace "skew is not [checked]" with "skew is checked in pure Bend
  against host-supplied `now_ms`; the clock itself is the host's".
- "Real Crypto Wiring Update" section, bullet 1: append "(suffix is
  base64(time); keys bound to headers; freshness/isMerge host inputs —
  bsv-h1wa.10)"; bullet 2: retitle to OPTIONAL local signed profile and add
  the base verifier as the BRC-166 entry point.

## 2. `planning/capability-evidence.json` (then regenerate/check)

- Capability "121", clause `cl-121-simple402`:
  - clause text: `x-bsv-amount` → `x-bsv-sats`; replace "server certificate
    and payment nonce bound to the same server key" with the accurate
    verifier binding: "server_priv derives `x-bsv-server` and sender_pub
    equals `x-bsv-sender`; derivation suffix is base64(ascii(x-bsv-time))".
  - assumptions: replace both with "BEEF Atomic content is SPV-validated by
    the reviewed package validator against a host-supplied trusted chain
    view; HTTP transport, wallet internalizeAction call and clock are host
    duties whose outputs (ChainView, now_ms, isMerge) are typed inputs."
  - evidence: add fixture refs to `conformance/core-wave-6/H/W6-H01.jsonl`
    (h01-simple-valid-b64time), `W6-H02.jsonl` (binding mutants),
    `W6-H04.jsonl` (freshness/replay/SPV classes) with fresh file_sha256.
- Capability "166", clause `cl-166-p2pkh-required`:
  - clause text: "`assets` extra dictionary" → "`extra` with chain/unit/
    invoiceId/lockingScriptHex/expiresAt/payloadFormat.kind=p2pkh-rawtx";
    "`bsv:mainnet` network" → "`bsv:mainnet|bsv:testnet`".
  - assumptions: replace signature assumption with "Base payload carries no
    detached signature (BRC-166 §5.5); input-signing/broadcast validity is
    network arbitration. A Bend-local optional signed profile exists
    separately and is not base evidence or the §9.1 origin receipt."
  - evidence: add `W6-H03.jsonl` (base overpay/exact, signed valid/altered).
- Capability "120", clause `cl-120-x402-challenge`:
  - clause text: append "LOCAL SHAPE EVIDENCE ONLY: headers are opaque
    strings; no frozen x402 v1.0 verification exists in-tree and shape
    decisions are never payment acceptance or BRC-120 conformance."
  - assumptions: replace verifier-key-pair assumption with "All frozen-spec
    verification (request binding, RFC 8785, nonce UTXO, proof checks) is
    absent by explicit non-scope; the delivered boundary is header shape
    plus a caller-supplied evidence-tag echo."
  - evidence: add `W6-H05.jsonl` h05-x402-shape-verified-echo lane.

## 3. Spot-check addenda (append; do not rewrite the dated reviews)

Append to each of `planning/brc-spot-checks/0120-*.md`, `0121-*.md`,
`0166-*.md` a "Wave-6 correction (2026-12-16, bsv-h1wa.10)" section:

- 0121: "Suffix discrepancy fixed in place: `verify_simple402_payment` now
  derives with `simple402_time_suffix(time) = base64(ascii(time))`; key
  binding, ±30 s freshness (host `now_ms`) and `isMerge` refusal (host
  wallet input) are enforced in pure Bend; SPV package errors are classified
  (malformed vs `UntrustedAnchor` vs wrong payment). Evidence:
  `conformance/core-wave-6/H/W6-H01/W6-H02/W6-H04.jsonl`. HTTP/internalize
  execution and clock/wallet authenticity remain host adapters."
- 0166: "Detached-signature gate removed from the base path: new
  `verify_p2pkh402_payment` implements §5.5/§5.6(6) over wire fields alone;
  `verify_p2pkh402_signed_payment` is retained only as a labelled optional
  local profile (composition: base + DER over sha256d(rawtx)), not the §9.1
  origin signed receipt (still absent/adapter). Evidence: `W6-H03.jsonl`."
- 0120: "Classification restated: x402 boundary is local shape evidence
  only; `x402_settlement_decision` over a caller-supplied verified tag is
  an echo, never payment acceptance and never BRC-120 conformance.
  Evidence: `W6-H05.jsonl` (lane suffix `:local-shape-only-not-acceptance`)."

## 4. Bookkeeping suggestions (I3)

- `bsv-j64p.267` overlaps only via BRC-0121-R011 / BRC-0166-R013; its other
  bundled items (0221, 0162, 0255, 0065) remain open and untouched.
- Requirement records BRC-0121-R010/R011/R012 and BRC-0166-R013 can cite
  W6-H01–H06 as the implementation follow-up evidence once integrated.
