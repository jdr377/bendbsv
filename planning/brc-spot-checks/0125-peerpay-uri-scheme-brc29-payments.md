# BRC-125: PeerPay URI Scheme for BRC-29 Payments — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0125.md` (71 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3a169ed1cff22c532f5e51cfcd8475275f2e8ab73f34210e677a6302eb2691e7`)
- **Normative dependencies read:** BRC-29 (execution target), RFC 3986
  (scheme case, line 31), BRC-235 (adjacent module content — fenced §5).
- **Bend modules reviewed:** `pkgs/protocols/pay_identifiers.bend`
  (`parse_peerpay_uri :1409`, `peerpay_uri_decision :1412` — verified).
  No wallet caller in repo (grep-verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**conforms boundedly at parser boundary; on-curve + wallet duties adapter; three recorded divergences/short doc**).

## 1. What the BRC requires

`peerpay:` + identity key (DER compressed) + optional sats, no
Paymail/HTTP resolution (7,11–13). Syntax `peerpay-URI="peerpay:"
identity-key ["?" query]`; key=66HEXDIG; `sats=1*DIGIT`; extension
`token=*pchar` (20–25). MUSTs: key exactly 66 **lowercase** hex prefix
`02`/`03` (28); sats nonnegative, `0`=unspecified, user MAY override
absent (29); unknown params MUST ignore (30); scheme case-insensitive,
SHOULD normalize lowercase (31). Wallet MUST: (1) decode+validate key as
compressed pubkey, (2) prepopulate if sats>0 else prompt, (3) show
confirmation UI, (4) execute BRC-29; MUST NOT broadcast before explicit
confirmation (49–56). Security: MUST reject invalid compressed keys
(64); SHOULD display amount prominently (65); URI unauthenticated (66);
replay dedup app duty (67).

## 2. Bend implementation map

| Requirement | Bend disposition (`pay_identifiers.bend`) | Notes |
|---|---|---|
| Syntax/verbatim | `PeerPayUri :55-56`; `parse_peerpay_uri :1409` (verified); bytes verbatim never normalized (`:19-21`) | |
| Scheme | Exact bytes match (`:312-329`); fail `Invalid{"scheme"}` | **Stricter:** uppercase scheme rejected vs case-insensitive spec (31) — recorded AMBIGUITY |
| 66 lower-hex + prefix | len==66 (`:1389`), `all_lower_hex` (`:1375`), checked decode, `identity_prefix_ok` 02/03 (`:493-498`) | Prefix only — see on-curve |
| On-curve validity (51(1),64) | **Not checked in parser:** never calls `sec_compressed_ok` (used only in adjacent signed gate `:1448`) | Off-curve `02…` passes parser — divergence if relied on alone |
| sats checked u64 / 0⇒unspecified | Checked ×10/add (`:1027-1034`); 0→`None`, absent→`None` (`:298-303,955-962,1317-1320`); decisions ok:sats/unspecified | No supply cap (ledger GAP) |
| Unknown params/pct | Whole-query pct check (`:1293-1308`); extensions accepted+ignored; bare `?`→empty-query | `token` grammar undefined in spec → recorded resolution |
| Duplicate sats | Rejected `duplicate-sats` (`:778-781`) | **Local fail-closed choice**, spec silent |
| Wallet MUST 1–4 / no-broadcast | **Absent:** module disclaims execution/prompts (`:47-48`); no actions100 caller (grep) | Correctly adapter |

## 3. Correctness argument

Parser grammar (lowercase-66, prefix, checked sats, zero-unspecified,
pct well-formedness, extension-ignore) is correctly fail-closed and
lane-pinned. Two semantic gaps bound the claim: on-curve validity —
spec's MUST-reject-invalid-keys — is delegated, so parser alone accepts
off-curve keys; authority for schedule (wallet steps 1–4, confirmation)
exists nowhere in-repo. Signed-request verifier in same module is a
local extension (spec: URI unauthenticated, 66) — must not credit.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed PeerPayUri + closed errors | No wallet/execution types |
| Vectors | 12 PeerPay lanes spec-oracles (`pay-identifiers/...:1-12`), runner dispatch; capability cites 4; lanes 13–28 are BRC-235 | Parser predicates |
| General proof | 3 closed laws canonical/zero/uppercase-reject (`LAWS.bend:8565-8585` "no universal claim") | Single-input pins |
| Kernel | `kernel_checked:false` recorded despite PROOF entries; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `125/…` (`delivered-bounded`; assumption "URI
is portable claim not wallet payment; no whole-standard claim")
accurate. `fully_conformant:false` correct.

## 5. Gaps, divergences, and adapter-delegated parts

1. **On-curve unchecked in parser** (main divergence, §2) — wallet must call compressed-ok; or parser should.
2. **Scheme-case stricter** (recorded AMBIGUITY); caller lowercases.
3. **Duplicate-sats fail-closed** local choice (spec silent).
4. Host: amount prompt/override + prominent display, confirmation UI, no-broadcast rule, BRC-29 execution, dedup, supply cap.
5. Mis-credit traps: signed-request extension + BRC-235 lanes in same module/fixtures.

## 6. Verdict

**Conforms boundedly at pure parser boundary; does not conform as whole
BRC.** Syntax/lowercase/prefix/checked-sats/zero-unspecified/pct/
extension-ignore implemented and backed; scheme-case + duplicate-sats
stricter recorded resolutions; on-curve + wallet/execution adapter duties.

## 7. Suggested follow-ups (separate tasks, not done here)

- Call `sec_compressed_ok` in parser (or document mandatory caller step at API).
- Normalize scheme case-insensitively or record uppercase-reject as explicit local policy in ledger.
