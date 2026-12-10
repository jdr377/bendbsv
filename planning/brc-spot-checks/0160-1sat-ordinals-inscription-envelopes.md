# BRC-160: 1Sat Ordinals — Inscription Envelopes — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0160.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `b2991f47919a4a7c6ddd07b03863479d02d2b3a3c1d9accb3fd5d4573dd5f21d`)
- **Normative dependencies read:** BRC-14 script formats (push grammar),
  BRC-159 validity sat=1 (doc 0159), BRC-150 step-9 origin envelope rule.
- **Bend modules reviewed:** `pkgs/protocols/inscriptions.bend`
  (`envelope_check :1239` — verified), checked path in
  `ordinal_validate.bend:590-640` per research. **Trap:** identically
  named `envelope_check` in `bsv21.bend:769` is a *validity envelope* —
  different protocol, must not credit.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**syntax delivered-bounded as claimed; full validity semantics partial/coupled**).

## 1. What the BRC requires

Grammar `OP_FALSE OP_IF <"ord"> OP_1 <content-type> OP_0 <content>
OP_ENDIF` (40–45); field 0 terminates → OP_ENDIF follows; aliases
single-byte push `0x00/0x01` ≡ `OP_0/OP_1`, parsers MUST accept both;
repeated fields **last wins** (49–52). Content-type (field1) MUST when
creating; content (field0) MUST terminate, MAY empty (58–59). Parent
(field3): 36B txid+LE-vout preferred or 32B txid-only=vout0; parent
outpoint MUST appear as **input** of creating tx (67–73). Unknown fields
MAY appear/ignore (77); envelope anywhere in locking script, any lock
(81–89); value/body MUST be **single push**, MUST NOT split (93).
Valid iff sats===1 AND well-formed envelope (97–102); chain identity
unchanged (106–109); inscription id = carrying outpoint (113). MAP:
optional OP_RETURN+SET after inscription, app MAY, type/name SHOULD,
unknown MUST ignore (131–149).

## 2. Bend implementation map

| Requirement | Bend disposition (`inscriptions.bend`) | Notes |
|---|---|---|
| Grammar/aliases | `envelope_check :1239` (verified) over OP_FALSE OP_IF "ord" fields OP_ENDIF (`:23-34`); tags SmallInt OP_0..16 or 1B push 0/1 (`:803-828`) | MUST-accept-both ✓ |
| Single-push/termination | Walk consumes exactly one Push per field (`:849-850`); field0 then OP_ENDIF (`:845-848`) — split fails as invalid tag | Structural enforcement (93) |
| Last-wins/unknown | Resolve overwrites 0/1/3 in order (`:374-389`); unknown preserved verbatim | ✓ |
| Content-type gate | Present/UTF-8/nonempty else `BadContentType` (`:1035-1040`); body MAY empty | Creator-MUST approximated as parse gate (label) |
| Parent shape | 32B (vout0) / 36B (LE) else `BadParent` (`:890-897`) | **Shape only in parser** |
| Validity sat=1 + parent spend | Only on coupled path: amount bytes `[1,0,…]` + envelope (`ordinal_validate.bend:618-635`), same-tx parent spend (`:590-616`) **coupled to BRC-217 author verify** (`:609`); header: "exact linkage, not Script validity" (`:637-640`); legacy wrapper discards parent/sig (`:302-310`) | No isolated pure-160 entrypoint |
| MAP metadata/selection | **Absent** from syntax boundary (`:23-34` envelope only) | Adapter duty |
| BRC-150 step-9 wiring | Origin first-envelope still `Unavailable` port in provenance module (`:559-562`) despite `envelope_check` existing | Composition gap (as 148) |

## 3. Correctness argument

Syntax layer is exact: alias equivalence, single-push walk, termination,
last-wins, unknown preservation, content preservation byte-exact (no
normalization/decode at boundary — clause assumption). Validity
(sat=1 ∧ parent-spent ∧ well-formed) is *not* a property of
`envelope_check` alone — it lives only on the 217-coupled checked path,
so quoting parser success as "valid inscription" overclaims.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed Envelope + closed errors | No MAP/selection types |
| Vectors | Contract ok/alias/parent-36/missing-CT lanes + runtime body sizes (PUSHDATA1/2) + parent-missing→`ParentNotSpent`, spec-section oracles | Syntax + coupled-path lanes |
| General proof | Closed Case-A/missing-CT/legacy/empty-body vectors (`LAWS.bend:6378-6392,10877-10881,11532-11533` "no universal claim"); no quantified envelope law | Single-input pins |
| Kernel | No clause binds kernel (group-48 is BRC-114's); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `160/cl-160-envelope` ("boundary markers preserved,
parent valid, content bit-exact; preservation not interpretation",
`delivered-bounded`) accurate for syntax slice.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Validity composition missing** (main bound, §2): isolated sat=1+envelope+parent-spend entrypoint without BRC-217 coupling.
2. MAP parsing/selection app duties (109,141–149,167).
3. Indexer duties: on-chain discovery, tip-descent proof, first-envelope enforcement (150 step 9 port).
4. Trap: `bsv21.envelope_check` ≠ inscription envelope — disambiguate in docs/call sites.

## 6. Verdict

**Delivered-bounded for envelope syntax as claimed.** Grammar (aliases,
single-push, termination, last-wins, unknown preservation, CT gate,
parent shape, placement) implemented + closed-lane pinned. Full
"valid 1Sat inscription" semantics partial (217-coupled path) or
adapter/indexer duties. Bounded, not complete.

## 7. Suggested follow-ups (separate tasks, not done here)

- Extract pure sat=1+envelope+parent-spend checker from 217-coupled path with lanes.
- Wire first-envelope check into BRC-150 graph validator ports.
