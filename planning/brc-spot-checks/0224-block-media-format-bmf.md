# BRC-224: Block Media Format (BMF) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0224.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `61941df7c7cfafd11913364b40ed177845b2b6ab3ca834a62c3c72a6d675af58`.
  Ledger cites different SHA/revision — drift noted §5.)
- **Normative dependencies read:** BRC-160 inscription envelopes
  (payload substrate — unwired, §2).
- **Bend modules reviewed:** `pkgs/protocols/media.bend`
  (`resolve_reference :106`, `parse_cue_line :167`,
  `validate_json :241`, `check_bundle :316`, `check_range :389` —
  verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded manifest/resolution/range contract over supplied records only; no player/.bmc/ZIP/codec**).

## 1. What the BRC requires

Two forms: `.bmf` manifest referencing txid/outpoint or local filename;
`.bmc` ZIP exactly one `.bmf` + referenced media (28–31). Encodings:
cue `[mm:ss.cc]<name>` optional `# key: value` headers (33–43) and JSON
`{tx,name}` (45–57). Fields bmf=0, audio tx/name, optional tempo,
scenes[] t/tx/name (59–63). Playback scene until next cue; looping
restarts frame0 on cue (65). Resolution MUST: load manifest; tx present
fetch chain (raw tx→extract payload) else name from .bmc/folder; play
audio switch/restart cues (67–70). Media MUST standard WebP (incl
animated/VFR), FLAC, or MP3, no new codec (72); MIME informal (74).

## 2. Bend implementation map

Module self-scopes v0 manifest/resolution/evidence (`media.bend:7`);
imports common/bytes/u64/validated only — no inscription import.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Cue grammar | `parse_cue_line :167` (verified) literal `[mm:ss.cc]<name>`, sec<60 nonempty (`:153-173`); headers adapter-owned (`:35-38`) | Exact-shape |
| JSON manifest | `validate_json :241` (verified): bmf≠0 Unsupported, scene nondecreasing order (`:178-244`); adapter-projected version/tempo, omitted version allowed (`:260-279`) | Typed records, no JSON tokenizer |
| Resolution precedence | `resolve_reference :106` (verified): tx present⇒chain else local else Invalid; txid hex→32B re-encode lowercase (`:78-113`) | No malformed-chain local fallback ✓ |
| Bundle completeness | `check_bundle :316` (verified): supplied manifest_count==1 + local names present; chain bypasses membership (`:286-323`) | Supplied lists, no ZIP parse |
| Range/codec | `check_range :389` (verified) matches Component ignoring codec tag (`:389-393`); length/overflow (`:352-378`); byte-domain wrapper (`:419-427`) | Codec validity unchecked |
| Fetch/extract/play/mux | **Absent:** both extraction paths `MissingDependency` (`component_unavailable :397-402`); inscriptions parser exists unwired | Spec MUSTs 67–72 adapter-side |
| Headers/JSON tokenization/dup entries/extraction safety/budgets | Absent (ledger `:13-19`) | Host duties |

## 3. Correctness argument

Record-level predicates are sound: cue time conversion/bounds, JSON
version/order gates, chain-precedence resolution (no silent local
fallback on malformed tx — spec-consistent fail-closed), bundle
count/membership, exact range arithmetic with overflow guards.
Playback/fetch/codec properties (resolution MUST, decodability MUST)
have no executable form — extraction explicitly stubbed.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed manifest/cue/scene/component/range records | No player/ZIP types |
| Vectors | 18 cases cue/JSON/precedence/bundle/range/backend-unwired×2, spec-section oracles + negative control (range expectation flip); JS byte-domain/port extras | Recorded, not re-run here |
| General proof | 11 closed laws (`LAWS.bend:10415-10460` "closed media contract vectors") + 1 quantified byte-domain reject (`:15594-15597`) | Single-input pins + 1 ∀ |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `224/…` ("cue/JSON validation, chain precedence
w/o fallback, bundle completeness, exact ranges, byte-domain guards",
`delivered-bounded`; assumption muxing/playback/fetching host adapters)
accurate. Ledger SHA drift (§ header) — refresh pin citation.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Player/ZIP/codec absent** (main bound, §2): ZIP parse/dup/safety/authenticity, header/line/UTF8 parsing + unknown-header policy, JSON tokenization/field types/decimal conversion, playback switching, chain/local fetch + raw-tx extraction, WebP/FLAC/MP3 validation (codec tag ignored), MIME delivery.
2. Inscription extraction unwired (§2) — ord envelope parser exists separate module.
3. Local Component/MediaRange records invented (spec defines no frame format, module `:49-52`) — label local.

## 6. Verdict

**Delivered-bounded accurate only for typed manifest/resolution/range
contract over supplied records. Not a BMF player or .bmc implementation:**
both spec MUSTs (fetch-and-play, universally-decodable media) remain
adapter duties, explicitly stubbed MissingDependency.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire inscription extraction (ord payload → Component) adapter-side; fix ledger SHA drift.
