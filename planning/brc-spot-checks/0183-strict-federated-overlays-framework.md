# BRC-183: A Framework for Strict and Federated Overlays — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0183.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `2979d8f404ffb6b23a1e40f3fd3d6bdc0adb619948bc2239cf298ab9bd6847cb`.
  Purely definitional — prescribes no protocol/wire, 24–26.)
- **Normative dependencies read:** BRC-136 (Strict fit, 86–88), BRC-178
  (race markets), BRC-101 facilitators, BRC-81 module host.
- **Bend modules reviewed:** declaration records in
  `pkgs/protocols/private_overlays.bend` (`overlay_declaration_ok :291`
  — verified); admission in `overlay_validate.bend` (unwired fence).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded as definitional declaration validator — full stop; absence of admission wiring is spec-conformant, capability ACL framing misplaced**).

## 1. What the BRC requires

Definitions only: "does not prescribe a new protocol, establish new wire
formats, or change requirements… without certifying implementations or
automatically classifying existing topics" (24–26). **Strict:** topical
rules define common state all conforming hosts expected to agree at same
checkpoint (40–46). **Federated:** rules permit different collections,
results may be complementary, "not a requirement for permissioned
membership" (50–56). **Using terms:** topical/TM docs *should* state
model, explain state/collection, lookup docs say equivalent-or-differ
(60–61); examples documentation-only, not metadata schema (64–68);
distinction belongs to topical protocol/scope not server/operator/library
(70). Relationships 136 Strict / 178 race / 101 facilitators (86–102);
adoption via topic spec/versioning (106).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Model discriminator | `OverlayDeclaration{model,topic,scope,expectation}` (`:261-262`); `model_ok` exact `"Strict Overlay"\|\|"Federated Overlay"` (`:264-266`) | Exact strings |
| Expectation wording | `expectation_ok` exact `"equivalent"\|\|"differs-by-provider"` (`:268-270`) | **Bend-invented tokens** for spec prose (60–61) — label local |
| Declaration validity | `overlay_declaration_ok :291` (verified) nonempty topic/scope (`:291-303`); comment upgrades should→MUST (`:292-296`) | Stricter comment vs spec should |
| Admission wiring | **Absent by design correctly:** `topic_admission_valid` has no model field (`overlay_validate.bend:66-70`) | Spec forbids inferring classification (26) |
| Docs authorship duty | Unimplementable in code (documentation behavior) | Host/docs duty |

## 3. Correctness argument

String-shape validation is exact for the two model tokens + invented
expectation tokens. Semantic correctness (is a topic *actually* strict?)
is explicitly non-certifiable per spec (26) — Bend correctly claims
only descriptor discrimination. No protocol behavior exists to diverge.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed declaration + exact-token gates | No classification semantics (by spec) |
| Vectors | decl-ok strict/federated + model/topic/expectation rejects, Definitions-section oracles (`private-overlays/...:5-9`) | Shape predicates |
| General proof | Closed strict-ok/model-reject laws (`LAWS.bend:7937-7942`) | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `183/…` ("declaration boundary: discriminator;
topic/scope; expectation wording", `delivered-bounded`) accurate except
assumption "Federated ACL membership resolution ADAPTER" misframes spec:
federated explicitly ≠ permissioned membership (54). Fix assumption.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Expectation tokens invented** (§2) — record as local vocabulary, not spec strings.
2. Comment MUST-upgrade vs spec should (§2).
3. No wiring possible/required: TM admission, equivalence checking, 136 determinism, 178 racing, 101 capabilities all out of definitional scope.
4. Host/docs: authors state model in topic documentation.

## 6. Verdict

**PASS-bounded as definitional declaration validator.** Since BRC
prescribes no wire/protocol/admission behavior, absence of admission
wiring is not nonconformance — record proves only declaration-string
shape validity, never correct topic classification (which spec forbids
inferring). Fix ACL assumption framing.

## 7. Suggested follow-ups (separate tasks, not done here)

- Correct capability assumption (federated ≠ ACL); label expectation tokens local.
