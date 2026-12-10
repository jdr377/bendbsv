# BRC-145: Registry-Free Typed Content Anchor with On-Chain Code Provenance — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0145.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `24bc218da09ab34397e85d033394a2ceedd71ada9028712b6b9472dce326db08`.
  Ledger cites different SHA at old revision — unresolved pin discrepancy, §5.)
- **Normative dependencies read:** BRC-102 (same module, doc 0102).
- **Bend modules reviewed:** `pkgs/protocols/app_provenance.bend`
  (`parse_code :190`, `anchor_octets :217`, `build_anchor :231`,
  `seal_verification_unavailable :552` — verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded anchor/fingerprint/signed-record core with TV evidence; NFC/Cn/Seal-PNG/inscription adapter duties**).

## 1. What the BRC requires

Anchor `SHA-256(INKAN_DOMAIN‖u8(len(kind))‖kind‖data)`, domain fixed,
raw octets MUST NOT normalize, text NFC, kind>255 reject (57–65,75);
human input as text, raw only files/binary (69); unassigned `Cn` except
66 noncharacters reject never hash (71); constants unaltered (51).
Codes `ik1`+64hex full / +16hex short label-only, trust uses full 32B,
reject unsupported versions e.g. `ik2` (84–90). Kinds opaque UTF-8
≤255, invalid UTF-8 reject no substitution (94–96); presentation
resolution affects presentation only, anchor independent of
`(cells,k,motif)`, no NFC step in derivation (104–132). Seal §5:
Seal-v3 tables pinned SHA, recompute, reject non-uniform upscale/
rendering chunks, verifiable-PNG profile on verifier decode (144–175).
Fingerprint `SHA-256(u8(len(adopter))‖adopter‖"/inkan/v"‖dec(ver)‖0x00
‖payload)` raw; adopter printable no-NUL/control, not `nkan/` prefix;
version positive explicit (182–193). Signed record: OP_RETURN +
`INKANC1` + 4 pushes, canonical JSON sorted keys, sign SHA256, low-S,
high-S INVALID, statuses MALFORMED/UNSUPPORTED/INVALID/STALE/OK exact,
unknown v never OK/INVALID, shape before OK, seq/height ≤2⁵³−1, real
Gregorian date, detached hex edge-trim only (201–255). Provenance:
`anchor(kind="code", hex(SHA256(file)))`, seal PNG inscribed (tags
hints), fingerprint beside never inscribed (259–273).

## 2. Bend implementation map

| Requirement | Bend disposition (`app_provenance.bend`) | Notes |
|---|---|---|
| Codes/version | `FullCode`/`ShortLabel` (`:160-162`); `parse_code :190` (verified) only `ik1`, other `ik*`→Unsupported, lower-hex roundtrip 32B vs 8B body | Exact |
| Anchor preimage | `anchor_octets :217` (verified): kind 0–255 UTF-8 + octet data, domain+len1+kind+data → SHA256 (`:206-219`); `build_anchor :231` file-hash then anchor hex under `code`, short rejected as trust, full compare (`:221-251`) | NFC is caller duty (`:215-216`); `normalized_text_unavailable` port (`:549-550`) — Cn rejection therefore adapter-side |
| Fingerprint | `nkan/` reject (`:255-260`), printable/control check (`:262-267`), zero-version reject, `"/inkan/v"++dec+NUL` (`:269-284`) | Version narrowed to positive U32 (larger need adapter) |
| Signed record | OP_RETURN+4 pushes+marker (`:287-316`); status type (`:323-328`); Gregorian date (`:346-405`); inclusive freshness (`:412-420`); ECDSA SHA256(record) (`:428-432`); canonical re-render compare (`:434-445`); exact v1 fields (`:472-484`); unknown v→`CanaryUnsupported` (`:486-492`); detached-hex whitespace set (`:521-546`) | Shape-before-OK + status semantics honored |
| Seal §5 | **Absent:** only `seal_verification_unavailable :552` (verified) → `MissingDependency` renderer/decoder; no kind resolution, renderer, PNG verifier | Presentation half unimplemented |
| Inscription §7.4/7.5 | External (broadcast MAY any path/SHOULD testnet; custody/retrieval host) | |

## 3. Correctness argument

Anchor/fingerprint/signed-record equalities are implemented exactly
(domain+length prefixing, minimal pushes, canonical re-render byte
compare, low-S via shared ECDSA gate, exact status taxonomy) and pinned
by TV1/TV6/TV7 vectors with independent Node rebuild oracle. Trust
boundary is explicit: NFC/Cn/Unicode-version reporting and Seal/PNG
verification are typed unavailable, so text-input anchors are only as
canonical as caller's preprocessing — same pattern as BRC-75 mnemonic.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed codes/anchor/fingerprint/record/status | No seal/PNG types |
| Vectors | TV1 anchor + TV6 fingerprint pinned bytes; TV7 record/sig/script with Node oracle rebuild (lengths 222/339, digest pre-check) + canonical/malformed extras; 50-case app_provenance lane with named controls | Recorded, not re-run here |
| General proof | 6 closed laws (`LAWS.bend:10397-10413`); `fingerprint_tv6` law exists but uncited by clause | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `145/…` ("anchors validate markers/fingerprints/
signed outputs, reject unknown versions", `delivered-bounded`; assumption
artifact fetching host) accurate. Cite TV6 law under clause (currently missing).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Seal/PNG + kind resolution absent** (main bound, §2): Seal-v3 tables/renderer/decoder/upscale checks typed unavailable.
2. **NFC/Cn preprocessing caller duty** — normalized_text port unavailable; text anchors inherit caller risk.
3. Fingerprint version U32-narrowed (spec positive-int unbounded).
4. Host: trusted clock/max-age, operator auth, chain-tip corroboration, output discovery, broadcast/key custody, inscription retrieval.
5. **Pin discrepancy:** ledger cites SHA `6624b440…` at old rev `99ee33ea` vs coverage `24bc218d…` — resolve which text TV vectors bind.

## 6. Verdict

**Delivered-bounded anchor/code/fingerprint/signed-record core with
compiled TV1/TV6/TV7 evidence; not whole-BRC conformant.** NFC/Cn,
Seal-v3 presentation/PNG, and on-chain inscription duties remain
adapter/`MissingDependency`. Status accurate under clause as written.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind `fingerprint_tv6` law under clause 145; resolve ledger SHA discrepancy.
- If seal required: renderer/PNG verifier as separate scoped work with §5 vectors.
