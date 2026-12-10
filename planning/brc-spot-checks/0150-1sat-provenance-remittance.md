# BRC-150: 1Sat Provenance Remittance for Basket `1sat` — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0150.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `478ed999f9cc4b1af3bb1fe4ffd892c9dec2a64e75f2761b9855a4e468d2482c`)
- **Normative dependencies read:** BRC-147 (CI transport, doc 0147),
  BRC-159 (sat ordering per hop), BRC-158 (alternative envelope —
  not a beefB64 option, 142).
- **Bend modules reviewed:** `pkgs/protocols/ordinal_provenance.bend`
  (`provenance.check :484` — verified). **Not** `private_remittance.bend`
  (BRC-228, derivation records only — fence §5).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**structural v2 check only; explicitly not receiver conformance or proof**).

## 1. What the BRC requires

Scope basket `1sat` + 1-sat tip (21–24); transport `provenance` in
BRC-147 CI; display MUST NOT be proven unless remittance verifies (30);
non-implementers store/forward unchanged (32). **v2 object:** `v` MUST
2; origin/tip underscore outpoints, `tip==path[0]`; path tip→origin
inclusive ≥1; `beefB64` MUST cover every path tx **and** every preceding
input source for BRC-159 ordering per hop (AtomicBEEF only if covering);
`contentType` OPTIONAL (47–54); dot↔underscore per 147 (56);
`v≠2`/path-only-no-beef MUST NOT conform (60). Sender SHOULD 1–7:
determine origin, extend verified pkg, each hop BRC-159 1→1 ordering
(`sum(in before vin)===sum(out before vout)`, input exactly 1 sat —
spend insufficient), assemble incl. preceding sources (omit missing
rather than guess), prefer full BEEF, self-verify, invalid ⇒ MUST NOT
claim verified via tags (64–72). Receiver MUST (any failure ⇒ unproven,
MUST NOT adopt sender name/app/origin: authoritative) (76):
1 parse BEEF/Atomic (78); 2 `Beef.verifyValid`, txid-only trusted-only
(79); 3 Atomic subject==tip (80); 4 `tip==path[0]==T` (81); 5 settle
inherit only if parent verifies on P, T spends P, 1 sat, ordering maps
vin→vout, preceding fail-closed (82–88); 6 `path[last]==origin` (89);
7 per-hop ordinal continuity, unknown preceding MUST fail (90–93);
8 every path outpoint in BEEF known-value MUST 1 sat (94); 9 origin
script MUST contain valid first `ord` envelope on 1-sat output (95);
10 headers RECOMMENDED tracker/67 (97); success MAY treat proven (99).

## 2. Bend implementation map

Header structural-only + delegation (`ordinal_provenance.bend:42-70`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| v2 structure | `provenance.check :484` (verified): `v==2` else Unsupported (`:456-487`), path nonempty/all-parse, `tip_binds` head, `origin_binds` last via parsed-byte equality (dot/underscore normalized) | Steps 4,6 structural core ✓ |
| beefB64 presence | Base64 decode ≥1 byte (`:446-487`); embedded recheck in remittance (`:500-543`) | **Shape only:** fixture bytes `DEADBEEF…` admitted as shape constant, explicitly "NOT a real BEEF" (generator `:36-38`) |
| Steps 1–3 parse/verifyValid/Atomic subject | **Absent** (DEPENDENCY ports `:553-557`) | No BEEF parse/coverage check |
| Step 5 settle-inherit, step 7 sat-ordering continuity | **Absent** (GAP G2 ports) | Core receiver proof missing |
| Step 8 value check, step 9 `ord` envelope, step 10 headers | **Absent** (ports `:559-567`) | |
| Proven verdict | **Unconstructible:** success carries structure only; errors `:90-99` | Correctly never "proven" |
| Sender 1–7 | Adapter/DEPENDENCY (ledger `:123`) | Construction host-side |

## 3. Correctness argument

Structural equalities (version, head/tail binding under normalized
outpoint equality, nonempty path, decodable beef) are exact. But every
*proof* obligation — coverage of path+preceding sources, per-hop sat
ordering, settle inheritance, atomic subject, ord envelope, headers —
is ported out, so `Done` means "structurally consistent, never proven"
(ledger `:134,204`). A DEADBEEF-shaped payload passes structure while
proving nothing — fixture honesty makes the boundary explicit.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed Provenance + closed errors, unavailable ports | No graph/order/envelope types |
| Vectors | Provenance ok/version/tip/origin/path/beef lanes + remittance lanes + port lanes; collective oracle cites steps 1–10 (`generate...:27-38,97-162`) | Shape negatives only; DEADBEEF constant |
| General proof | Closed laws (`LAWS.bend:6285-6366` states DEADBEEF shape constant) | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `150/…` ("v==2, tip==path[0], origin==path[last],
beef decodes ≥1B…", `delivered-bounded`; assumption BEEF/BUMP out of
boundary, never proves chain) accurate and exemplary in honesty.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Receiver conformance absent** (main finding): steps 1–3,5,7–10 ports/GAPs (G2 ordering/inherit, G5 envelope, G4 contentType semantics).
2. Sender construction adapter duties 1–7.
3. Host/graph validator: BEEF parse+coverage, sat-ordering engine, settle logic, ord-envelope parse, chain headers, BRC-158 alternative carrying preceding sources.
4. Fence: `private_remittance.bend` (BRC-228 derivation) shares "remittance" name — no provenance object there.

## 6. Verdict

**Delivered-bounded structural v2 check only. Explicitly not BRC-150
receiver conformance or tip→origin proof.** Version/binding/base64
structure conforms; BEEF coverage, sat-ordering, settle-inherit, Atomic
subject, ord envelope, headers remain graph/host duties reporting
`Unavailable`. Never quote `Done` as proven origin.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement graph validator steps (§2 ports) before any proven-origin claim surface exists.
- Keep DEADBEEF fixture labeling; add real-BEEF positive lane when validator lands.
