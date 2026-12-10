# BRC-18: False Return — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0018.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `517df30bdb4b84732cda16b39428c09c1267689fd204c1d6abfeea980ee2f38f`.
  Whole spec is 32 lines.)
- **Normative dependencies read:** none beyond script execution
  semantics (OP_FALSE/OP_RETURN behave per consensus underneath).
- **Bend modules reviewed:** `pkgs/script/templates_extra.bend`
  (FalseReturn builder/recognizer), `pkgs/script/binary.bend`
  (ReturnTail), `pkgs/script/control.bend` + `interpreter.bend`
  (execution).
- **Review date / mode:** 2026-12-09; inspection only (builders
  re-verified directly at `templates_extra.bend:540-558`). No code
  changed, no gate re-run.
- **Status:** spot-checked with findings (**substantively conformant for
  well-formed pushes; recognizer silently drops opaque tails**).

## 1. What the BRC requires

Locking script = `OP_FALSE OP_RETURN <data…>` (line 13), data pushed as
one or more stack elements after OP_RETURN (example lines 17–23).
Semantics: **non-spendable** output, data appended "for storage"
(line 5); limitation noted: non-spendability/pruning, "records rather
than tokens" (line 32). No data-size limit, minimal-push rule, or
satoshi requirement is stated.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Bytes `00 6a <pushes>` | `FalseReturn{data}` distinct from TrueReturn (`templates_extra.bend:540-544`, verified); `false_return_bytes = [0,106] ++ encode_fields(data)` (`:550-553`, verified) | PushDrop canonical minimality (empty→`[0]`, `[129]`→`[79]`, small ints, else direct/PUSHDATA tiers) — **local policy stricter than spec silence** |
| Recognition (exact head + fields) | `recognize_false_return_bytes` shared engine, `expected_first=0` (`:677-678`); fields accept only minimal pushes (`nonminimal==False`) (`:571-642` per research) | Builder is total/unchecked (words ≥256 emitted unchecked); recognizer side is parser-gated |
| Non-spendable execution | OP_0 pushes empty, RETURN halts unconditioned, empty/false top → `Invalid{FalseFinalTop{}}` (`control.bend:353-358, 604-613`; `interpreter.bend:1039` per research) | Matches spec semantics end-to-end |
| Post-RETURN bytes | Binary parser tolerates undecodable tail as opaque `ReturnTail`, byte-exact re-encode (`binary.bend:85, 402-439, 514-515`); strict parser rejects (`:483-484`) | Execution halts before tail — sound |

## 3. Correctness argument

Builder/recognizer are exact inverses on well-formed minimal-push data
(law-pinned roundtrip), and execution reduces to: push falsy, halt at
RETURN, final truth false ⇒ invalid — precisely "non-spendable, data
stored never executed." The three strictness levels (builder imposes
canonical pushes, recognizer requires them, interpreter accepts any
parseable tail) differ, but only the first two are normative claims;
execution correctness doesn't depend on push canonicality because
RETURN halts first.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Distinct `FalseReturn` type; canonical minimal-push builder | Builder unchecked (total function) |
| Vectors | Script-engine lane `brc18-return-opaque-tail` (lock `006a4c` → `invalid:FalseFinalTop`, `conformance/fixtures/script-engine/fixtures.jsonl:48`) | **Capability clause cites the generic `00` falsy-top lane instead of this BRC-18-specific lane** (§5.3) |
| General proof | Closed laws: builder bytes `[[1,2],[3]] → [0,106,2,1,2,83]`, recognizer roundtrip, cross-distinctness vs BRC-19, opaque-tail parse/serialize + strict-reject (`LAWS.bend:2554-2556, 2602-2608, 11267-11287`) | Single-input pins |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `18/false-return` is `delivered-bounded`
("template bytes pinned"; assumption: reject-path-only, full spend
success NOT claimed — appropriately, since success must not exist).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Recognizer silently drops opaque tails (correctness-relevant for
   recognition fidelity):** recognizers consume the lenient parser, so
   truncated post-RETURN data (or a sole trailing nonminimal push)
   becomes a `ReturnTail` that `instr_field` maps to `None`, and the
   field walk returns the accumulated fields as `Done` — e.g.
   `recognize_false_return_bytes([0,106,76])` yields `FalseReturn{[]}`
   by inspection: tail data lost rather than rejected/recovered.
   Execution unaffected (RETURN halts first), but recognition ≠ data
   fidelity for unparseable tails. Unpinned by any law/fixture.
2. **No data limits** anywhere (mirrors spec silence; field count and
   total length unbounded in builder/recognizer).
3. **Evidence citation miss:** capability clause cites generic
   false-final-top lane; the stronger BRC-18-specific lane exists uncited.
4. Minimal-push canonicality is local policy beyond the spec (builder +
   recognizer), as in BRC-19.

## 6. Verdict

**Delivered-bounded and substantively conformant for well-formed
pushes.** Template bytes, recognition, opaque-tail parsing, and
reject-path execution all match the spec's template and
non-spendability semantics, law- and fixture-backed. Residual defects:
the recognizer's silent opaque-tail truncation (§5.1) and the miscited
evidence lane. The "reject-path only" claim scope is correct — a
successful spend must not exist for this template.

## 7. Suggested follow-ups (separate tasks, not done here)

- Make the recognizer reject (or surface) a trailing `ReturnTail`
  instead of dropping it; add a lane pinning `[0,106,76]` recognition.
- Fix the capability citation to `brc18-return-opaque-tail`.
