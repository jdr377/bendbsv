# BRC-68: Publishing Trust Anchor Details at an Internet Domain — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0068.md`
  (79 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `2224376ad918bffb1b0a97f5243799b604cf15ed23e00b2c35cace3f740be66b`)
- **Correction to the common framing:** BRC-68 defines **no signature
  scheme** — no signature field exists (lines 23–28). Trust derives from
  HTTPS hosting at a known domain; "SigniCert" is merely the example
  entity (54–60). Spec inconsistency: `publicKey` "MUST be DER" yet
  MUST be compressed 66-hex (42–46) — implementations follow the latter.
- **Bend modules reviewed:** `pkgs/protocols/identity_discovery.bend`
  (`brc68_trust_anchor_decision`, `:747-752` — four strings only, no
  domain/URL/JSON envelope, verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed, no gate re-run.
- **Status:** spot-checked with findings (**field-shape validator only;
  publication/retrieval/trust entirely host**).

## 1. What the BRC requires

Publish at `https://<fqdn>/manifest.json` under `metanet.trust`
(lines 7, 17–23; legacy `babbage.trust` MAY still be read, 75).
Fields: `name` string 5–30 chars MUST; `note` 5–50 MUST; `icon` valid
image URL MUST, SHOULD be HTTPS; `publicKey` compressed secp256k1 hex
66 chars MUST (25–46). No signature, fetching algorithm, or verification
duties beyond field validation are stated.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| name 5–30 / note 5–50 | Bounds via UTF-8 **byte** length (`:719-752` per research) | Spec says characters — ambiguity recorded; stricter for multibyte |
| icon valid image URL | `https_url_ok`: https prefix **enforced as MUST** + ≤2048 + no controls/spaces + nonempty host (`:590-595`) | Inversion: spec makes image-validity the MUST (unchecked — port) and HTTPS the SHOULD (Bend requires it) |
| publicKey 66-hex compressed | 66 lowercase hex + 02/03 + 33B probe (`:356-384`) | **No on-curve check** (header `:87` admits); lowercase stricter than spec "hexadecimal" |
| manifest.json location / HTTPS transport / FQDN-only | **Absent from decision** (no domain/URL inputs); `fqdn_ok` exists in module but never called here; fetch port `IdentityDiscoveryUnavailable` (`:1664-1665`) | Host duties |
| `metanet.trust` extraction / JSON / `babbage.trust` fallback | **Absent** (no JSON parser by design, `:86-100`; fallback ledger "not modeled") | Host |
| Signature over record | None in spec or code | N/A — do not invent a signing duty |

Distinct same-named concept: `identity_app.bend` weighted `TrustAnchor`
policy (caller-supplied certifier weights) is BRC-189-style trust, not
BRC-68 record validation, and fills none of the transport gaps.

## 3. Correctness argument

Field predicates are correct as shape checks (lengths, https structure,
key shape) with two recorded divergences from spec text (bytes-vs-chars;
HTTPS-as-MUST inversion). Trust establishment — that this key belongs
to this domain — is entirely outside the decision: no fetch, no TLS, no
point validation. Consuming the key requires host validation the module
explicitly warns it does not provide (`:92-96`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed 4-field decision with closed rejections | No envelope/transport representation |
| Vectors | 9 lanes: SigniCert ok, name 4-char reject (pins BRC-68 min over BRC-169's violating example), name/note bounds, icon not-https/empty-host, key uncompressed/uppercase rejects (`contract_fixtures.jsonl:1-9`) | Canned strings; no manifest bytes |
| General proof | 2 closed laws (SigniCert accepted, short-name rejected) (`LAWS.bend:9502-9506`) | Note/icon/key boundaries fixture-only; no quantified law |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `68/cl-68-signicert` is `delivered-bounded`
("Trust and external lookup are adapters") citing fixtures only
(uncited laws exist). Accurate at shape scope.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Publication/retrieval absent:** manifest fetch, TLS, FQDN enforcement,
   JSON parse, `metanet.trust` extraction, `babbage.trust` fallback — all host.
2. **No point validation:** well-formed-but-off-curve 02 keys pass.
3. **Icon image-validity unchecked** (port); HTTPS enforced stricter than spec SHOULD.
4. **Bytes-vs-chars** length semantics stricter for multibyte (recorded ambiguity).
5. Lowercase-only hex stricter than spec.

## 6. Verdict

**Delivered-bounded field-shape validator, accurately claimed; NOT an
end-to-end trust-anchor publication/retrieval implementation.** F1/F2
lengths, icon structure, and key shape (66-hex/02/03) are implemented
with 9 lanes + 2 closed laws. Location/HTTPS/FQDN/JSON/trust-decision
and point validity are entirely host-side. There is no signed record in
either spec or code — do not frame BRC-68 as a signature scheme.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add on-curve validation to the key check (SEC decode exists in-repo).
- Record bytes-vs-chars decision in clause text; cite the 2 laws.
