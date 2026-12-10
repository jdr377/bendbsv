# BRC-121: Simple 402 Payments — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0121.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `da3ef88472137d6e66ed5f5262857b964ea43b4a43a5202e690b4c43d817038f`)
- **Normative dependencies read:** BRC-29 (derivation invoice, `2-3241645161d8`),
  BRC-95 AtomicBEEF transport, BRC-105/120 alternatives (7,13).
- **Bend modules reviewed:** `pkgs/protocols/http402.bend`
  (`verify_simple402_payment :826` — verified; shape layer `:561-740`
  per research), `pkgs/protocols/private_remittance.bend:368-382`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL-BOUNDED with load-bearing suffix/key-binding discrepancies; NOT conformant**).

## 1. What the BRC requires

Stateless: 402 advertises price+identity; client builds BRC-29 payment,
BEEF b64, retransmits; server validates, internalizes, serves (7);
protocol `2-3241645161d8` (23–26). Headers: `x-bsv-sats`,
`x-bsv-server` (compressed hex) ↓; `x-bsv-beef`, `-sender`, `-nonce`
(b64 prefix), `-time` (ms decimal), `-vout` ↑ (34–42). Server 402 MUST
NOT serve content, empty body (46–51); SHOULD CORS-expose (53–57).
Client: suffix = **base64(time)**; invoice `2-3241645161d8-<nonce>
<base64(time)>`; paid request MUST be identical method/URL/headers/body
(61–69,83). Server MUST: all 5 headers else 402 (89); time invalid or
>30s stale ⇒ reject 402 (90); decode BEEF (91); `internalizeAction`
{prefix: nonce, suffix: base64(time), sender} @vout (92–96);
`isMerge==true` ⇒ replay MUST reject (97); success+`isMerge==false`
⇒200, failure⇒402 (98–99); MUST NOT keep per-client state (101).

## 2. Bend implementation map

| Requirement | Bend disposition (`http402.bend`) | Notes |
|---|---|---|
| Header shapes | Records (`:72-77`); decimal sats/identity-hex server; b64 beef/nonce, decimal time/vout chain (`:377-681` per research) | Shape `decimal_ok` digits-only, no U64 bound |
| Real verifier | `verify_simple402_payment :826` (verified): shape ✓ + priv/pub shapes, b64 decode, U64 parse, vout hi-zero (`:801-830`); BRC-29 derive + Atomic SPV + exact script/amount@vout (`:796-799`) | Real SPV core present |
| Suffix | **DISCREPANCY:** passes **raw time** as suffix (`:804-806`→`private_remittance.bend:373`), spec requires `base64(time)` (67,95); no b64-encode in path; runner feeds ascii time so "valid" fixture encodes code convention | Load-bearing interop bug vs pinned text |
| Key binding | **Absent:** never checks server_priv↔`x-bsv-server` hex nor sender_pub↔`x-bsv-sender` (`:826-830` hex/key shapes only) | Contradicts clause "bound to same server key" (`capability-evidence.json:9049`) |
| Freshness ±30s, identical-request, internalize/isMerge/200-402, empty-body/CORS | **Absent** (adapter rows; execution `Http402Unavailable :164-167`); consumer internalize returns no `isMerge` field → cannot supply replay signal (97) as-is | Flow host-side |
| Clause header name | Clause says `x-bsv-amount`; spec/code `x-bsv-sats` (36) | Documentation defect |

## 3. Correctness argument

Shape gate + BRC-29/Atomic SPV verifier core (script+amount@vout) is
real. But derivation uses wrong suffix encoding — a spec-conforming
client (base64(time)) derives a different P2PKH than verifier expects,
so valid payments reject and only non-conforming clients pass — and
unbound keys mean any keypair can satisfy verifier for any advertised
server/sender hex. Freshness/replay/flow duties absent, so stateless
security claims (±30s, isMerge) are unevidenced.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed challenge/paid records, profile-tagged evidence gate | Shape settlement grants on supplied evidence w/o cross-binding |
| Vectors | Shape suite §§2/4/5 oracles; real lanes valid/wrong-vout (independent Node oracle) — **subject to suffix discrepancy** (generator encodes code convention) | Valid lane proves code-path, not spec interop |
| General proof | Closed toy laws (`LAWS.bend:8697-8701`: `"AQID"` beef + supplied evidence); no quantified 121 law (quantified http402 law is BRC-166's); real verifier has no law | Weakest tier for real path |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `121/…` (`delivered-bounded`; assumptions BEEF/
server-sig validation adapter, identity never decision-claimed — latter
accurate per §2) contains false key-binding claim + wrong header name.
Ledger stale on Atomic content (code truth at `:796-799`).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Suffix discrepancy** (main finding, §2) — fix to base64(time) + fixture regeneration, or pin as labelled local profile (interop break either way vs spec clients).
2. **Key↔header binding absent** — derive/compare pubkeys from priv/hex params.
3. Freshness/identical-request/internalize/isMerge/HTTP flow adapter duties; no stateless purity enforced (no state type exists to violate §101 — vacuous).
4. Clause defects: header name + key-binding sentence.

## 6. Verdict

**PARTIAL-BOUNDED with load-bearing discrepancy — not BRC-121 conformant.**
Shape + real verifier delivered, but suffix contradicts pinned
`base64(time)`, header keys unbound, freshness/internalize/HTTP absent.
`fully_conformant:false` correct. Do not cite valid lane as spec interop.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix suffix to base64(time) (regenerate fixtures with spec-conforming oracle) or explicitly downgrade claim.
- Bind server_priv→x-bsv-server and sender_pub→x-bsv-sender; fix clause header name.
