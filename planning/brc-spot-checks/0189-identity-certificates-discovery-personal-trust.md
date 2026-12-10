# BRC-189: Identity, Certificates, Discovery, and Personal Trust in Applications — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0189.md` (1039 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3523ba82e0d5d61e6816e38bbf3f4b94d8da1462cbec01c5e28912d3fa65ea3f`)
- **Normative dependencies read:** BRC-52 cert core, BRC-68 trust-anchor
  manifest (doc 0068), BRC-100 discovery methods, BRC-103 handshake bind.
- **Bend modules reviewed:** three trust mechanisms traced separately —
  `identity_discovery.bend` (68 shape), `certificates_real.bend`
  (`trust_status` unweighted), `identity_app.bend`
  (`trust_decision :738` — verified). Conflation trap §2.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded discovery-args + weighted-trust + real cert-sig scope accurate; overlay/revelation/contacts/issuance/currentness absent**).

## 1. What the BRC requires

Separation: key control / issuer assertion / trust basis / currency /
permission are five distinct questions, success≠all (52–58); overlay≠
certifier trust, registry≠trusted issuer (40). Cert core: type/serial
canonical b64 of 32B, compressed subject/certifier, BRC-52 binary
preimage (field values UTF-8 of b64 string, txid not reversed) (64–96);
signing `[2,"certificate signature"]` keyID type+serial anyone (100–102);
GCM 32B IV, master keyring `[2,"certificate field encryption"]`/field,
verifier serial+field, subset/cover rules (106–125). Acquisition:
verify sig+subject pre-store, complete master keyring, decrypt all
(155–157); interactive authenticate certifier, check challenge/serial/
fields/sig/decryptability, HTTP200≠acquired (163–175). proveCertificate
binds verifier, no extra fields (207–211); 103 subject=authenticated peer
(215–219). Revocation: spend non-sentinel revokes; all-zero txid0
**disables** ≠checked; distinguish revoked/not-observed/disabled/
unavailable (227–233); revoke/withdraw/relinquish/remove-contactdistinct
(237–244). Public revelation anyone-verifier keyring subset, JSON exactly
8 members encrypted fields only (250–260); PushDrop `[1,"identity"]`
subject-signed 2 fields (264–275); withdrawal spends exact output (279–283).
tm_identity per-output validation, admission proves neither revocation
nor trust (291–304). ls_identity bounds, selector precedence serial>
attributes>identityKey+types>identityKey>certifiers, types-alone unsupported,
attributes AND within one cert, no universal normalization, no stable/first
authority (351–426); wallet page 10/max 10000/partition>32 never discard
anchors/codes21-22/no forceRefresh field (456–478); validation pipeline
rebind/dedupe/no revocation claim unless performed (480–493). **Personal
trust:** anchors=user-selected certifier keys; BRC-68 metanet.trust only
proposal, user selects, never silently replace (509–511); weighted policy:
ignore unselected, group subject, dedupe (type,serial,certifier), sum
distinct issuer weights once/issuer/subject, keep iff ≥trustLevel
(1..2560; trust1..10; ≤256 issuers), order weight-desc (524–533);
threshold discovery-only, retain per-cert attribution (539–541); §16.3
A=3 B=2 thr5 (969–980). Contacts saver assertion, never fabricate cert/
wire result (555–617).

## 2. Bend implementation map (three mechanisms — do not conflate)

| Mechanism | Bend disposition | Notes |
|---|---|---|
| BRC-68 proposal shape | `identity_discovery.bend:716-752` name/note/icon/66hex-key checks; fetch port Unavailable (`:1664-1665`); 169 rule2 certifier==caller-manifest-key (`:1113-1153`) | Shape only, caller-retrieved |
| **189 weighted policy (real)** | `identity_app.bend`: TrustAnchor/Policy types (`:134-138`), `trust_policy` bounds level1..2560/≤256/distinct/trust1..10 (`:759-797`), `trust_decision :738` (verified): subject filter, revoked excluded, dedupe (type,serial,certifier), distinct-issuer sum, unknown=0, qualify iff level≤weight (`:599-748`); 4-state revocation input, worst-observed, empty⇒StatusUnavailable (`:54-111,709-729`) | §16.3 rows fixture-pinned |
| BRC-52 policy (unweighted, separate) | `certificates_real`: {trusted,revoked} lists; serial-revoked⇒Revoked elif certifier-listed⇒Trusted else Untrusted (`:125-130`); real sig verify DER+BRC42-anyone+SHA256+limb (`:579-611`) | Supplied policy, never inferred from sig validity |
| Bridge | `verify_identity_certificate` (`identity_app:825-830`): real sig then policy lookup (unlisted⇒UntrustedAnchor, bad⇒Invalid, ok⇒weight) — no threshold/revocation-spend itself; caller composes trust_decision | Composition caller-duty |
| Discovery records | Request/key-selection/cert-request types (`:113-132`); header disclaims overlay/pagination/forceRefresh/contacts/revelation (`:69-82`) | Args only |
| Overlay/revelation/contacts/issuance/currentness/expiry | **Absent/GAP** G1–G7 (ledger `:94-104`): tm_identity lifecycle, ls matching, contacts, 256-bound transformer | Host duties |

## 3. Correctness argument

Weighted enumeration is correct per deployed policy: dedupe-before-sum,
distinct-issuer-once, unknown contributes 0 (never error), revoked
excluded while status still reported, threshold compares checked sums,
ordering retained — §16.3 five rows + real-crypto lanes pin each rule.
Separation principle honored structurally: sig validity (certificates_real)
≠ anchor membership (identity_app bridge) ≠ threshold qualification
(trust_decision) ≠ BRC-68 proposal shape — conflating tiers is the
main misuse risk, guarded by distinct types/ports.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed policy/evidence/request records | No overlay/store types |
| Vectors | §16.3 contract rows (A+B qualify, thr6 reject, removed/repeated issuer, revoked excluded) + real lanes (weight return, UntrustedAnchor, Invalid, statement valid/forged; Node oracle) + BRC-68 SigniCert lanes | Recorded, not re-run here |
| General proof | 12 closed `_fixture` laws (`LAWS.bend:5865-5927` "no universal claim"); **no quantified trust law** ∀evidence | Per-row pins only |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `189/…` ("discovery queries, threshold qualification,
revocation exclusion, real cert/statement signatures", `delivered-bounded`;
assumption storage/overlay host) accurate at traced scope.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Whole-app surface absent** (main bound, §2): ls_identity execution/precedence/pagination, tm_identity admission/withdrawal lifecycle, private disclosure/handshake enforcement, issuance exchange, contacts, certifier settings persistence, manifest fetching, revocation chain reads, expiry.
2. Host: overlay queries, storage, clocks/freshness, HTTP discovery.
3. Recorded decisions: unknown=0 never error; revoked excluded + unavailable reported (ledger `:111-112`) — keep verbatim.

## 6. Verdict

**Delivered-bounded accurate at discovery-args + weighted-trust-decision +
real-cert-signature scope.** Sound only if three trust mechanisms kept
separate (68 proposal / 52 unweighted status / 189 weighted decision).
Whole-BRC (overlay/revelation/contacts/issuance/currentness) not implemented.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add quantified trust law (∀evidence dedupe/distinct-sum invariant) if budget allows.
- Keep tier-separation diagrams in ledger; never merge trust mechanisms in claims.
