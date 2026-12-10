# BRC-235: Paymail Public Profile Lookup — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0235.md` (249 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ed9f0faf2ef7b83a0c40b49e5488cde6f2ae59dc2b0b114a32f5aa2bdd3164a3`)
- **Normative dependencies read:** BRC-52 certs (signing substrate),
  BRC-169 handles (explicitly distinct regime, 22–33), BRC-28 paymail
  discovery unchanged.
- **Bend modules reviewed:** `pkgs/protocols/pay_identifiers.bend`
  (joint 125/235 module header `:8-12`; `profile_expectation_decision :1394`,
  `verify_paymail_profile_certificate :1430` — verified). No HTTP/DNS code.
- **Review date / mode:** 2026-12-09; inspection only (direct after subagent stall). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**strongest supplied-record contract in group: §5 field rules + §8 expectation checks + real BRC-52 verifier separate; discovery/HTTP/host/UI absent, verifier uncomposed, stale texts**).

## 1. What the BRC requires

Two capabilities bind handle@domain↔identity key both ways; every profile
self-signed BRC-52 subject==certifier=holder (7); discovery SRV
`_bsvalias._tcp` + `/.well-known/bsvalias` unchanged (9). BRFC ids
`0ace65da5987`/`43dcf83ddc5f` from trimmed title+author+version leading-v
in hash (49–65). Discovery MUST SRV; non-self target MUST DNSSEC-authenticated
else fail no fallback; no SRV⇒`https://domain:443`; SERVFAIL=failure; MUST
fetch well-known capability absolute https fixed placeholder; SHOULD refuse
IP/localhost/private template/SRV hosts; MAY cache ~10min (69–77). Host MUST
list capabilities BRFC ids MAY only these two; clients MUST NOT require
pki/paymentDestination (81–94). Handle `^[a-z0-9]([a-z0-9._-]{0,30}[a-z0-9])?$`
1–32; host MAY min/reserve SHOULD refuse confusable skeleton (host rule)
(98–104). Cert rules1–7: exact type b64 SHA256("public profile lookup");
subject==certifier hex case-insensitive; sig verifies BRC-52 certifier
anyone; zero revocationOutpoint; serial canonical b64 32B fresh/issuance;
plaintext fields paymail required lower handle@domain, issuedAt RFC3339
later-profile-later, released=="true" tombstone, displayName never ID,
others free; limits ≤32 fields name<50B value≤1024B cert≤16384B (108–137).
host SHOULD verify 1–7 write, bound issuedAt minutes-ahead, serve no tombstones
(137). Lookup query replace {query} GET; client SHOULD lower/trim SHOULD NOT
send <2/>32 post-strip or outside [a-z0-9._-] MUST NOT `.`/`..` (141–143);
host lower+strip @domain suffix (domain-prefix typing accepted other nothing),
empty out-of-limit, handle-only never displayName, rank exact>prefix>skeleton>
contains(≥3), ≤10 no tombstones (145–151); 200 JSON array [] never 404/null
(153–159). Reverse {pubkey} 66 lowerhex `^0[23][0-9a-f]{64}$`; 200 single or
404, malformed 400; ≤1 active handle/key (163–167). Client MUST apply every
rule every cert discard-failing-not-response except freshness; paymail ends
@domain resolved case-sensitive-vs-lowercase; not tombstoned; SHOULD ≤10 +
bound size/time (171–176); lookup suggestions show full paymail user chooses
MUST NOT position-select; complete typed exact-only (178–182); reverse subject
== queried ci; MAY forward-resolve same key; SHOULD pin paid key warn change
(183–188). Errors non-2xx 404/400 body host choice rate-limit SHOULD MUST NOT
treat error as result (192). Test vector spec cert example.com passes, example.org
fails rule2, other-key reverse fails rule7, field change invalidates sig (208–232).

## 2. Bend implementation map

Joint 125/235 typed `ProfileCert` (`pay_identifiers:65-66` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| §5 field rules | Exact type (`:415-418`), subject==certifier compressed-decode (`:1127-1157`), zero revocation (`:427-430`), 32B serial (`:432-437`), tombstone (`:1046-1047`), RFC3339 shape/ranges (`:1193-1218`, calendar validity host `:379-380`), paymail lower+domain (`:994-1109`), limits via cert_fields_ok (`:1016-1019`) | Supplied-record validation exact-shape |
| §8 expectation chain | `profile_expectation_decision :1394` (verified) type→subject→revocation→serial→limits→tombstone→paymail/issuedAt→exact/reverse (`:1220-1397` per research) | Decision chain present |
| Signature rule3 | **Separate real verifier** `verify_paymail_profile_certificate :1430` (verified): subject==certifier byte-eq then CertsReal.verify_certificate_signature (`:1420-1435`); port Available (`:199-202`) | **Not composed** into expectation decision; header/comment stale ("NOT decided here", `:35-44,1279-1282`) |
| §4 handle / §6 query | handle_ok regex-shape (`:991-992`); query trim/lower/suffix-strip (`:1118-1177`) | Client-side shapes |
| §7 reverse key shape | 66-hex regex-ish (`:1024-1139`) | Shape only |
| §2 BRFC derivation | **Absent GAP** (ledger `:62`) — ids are constants in text/fixtures | Identifier derivation unchecked |
| §3 discovery SRV/DNSSEC/well-known/cache/host-refusal | **Absent:** destination_resolution Unavailable (`:194-197`) | Client/host runtime missing |
| Host matching/ranking/≤10/HTTP, reverse 404/400 cardinality, result bounding/UI/pin-warn, §9 errors | Absent ADAPTER/GAP (ledger `:63-99`) | Lookup service host-side |

## 3. Correctness argument

Supplied-record equalities hold: exact type string, subject/certifier
key equality (decoded, ci-hex at decision layer), zero-outpoint, serial
width, tombstone semantics, limits, paymail/domain casing, issuedAt shape.
Signature crypto is real but *parallel*: expectation decision can return
ok for unsigned/forged certs if caller forgets separate verifier — the
§8 MUST-apply-every-rule composition is caller discipline, documented
nowhere in composed API. Fresh-serial and later-issuedAt replay/freshness
are host-state properties pure records cannot prove.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed ProfileCert + decision chain + sig verifier | No discovery/HTTP types |
| Vectors | 16 lanes handle/every §5 rule/reverse/exact/query/port-unavailable w/ per-lane oracles + pinned spec vector reproduced (generator never-from-impl) + real-crypto self-signed valid/subject-mismatch (Node oracle) | Recorded, not re-run here |
| General proof | Closed handle/profile-ok/wrong-domain/destination-unavailable laws (`LAWS.bend:8563-8597` "no universal claim") + quantified subject≠certifier ∀certs (`:15509-15514`) + sig-port-available — **quantified laws uncited, flag stale** | Mixed tiers |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `235/cl-235-profile-records` (`delivered-bounded`;
assumptions sig-verification ADAPTER **stale** vs wired verifier, destination
resolution not performed) — refresh assumption + header comments, bind
quantified laws, fix quantified flag.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Lookup system absent** (main bound, §2): BRFC derivation GAP, SRV/DNSSEC/well-known/cache/host-refusals ADAPTER, host min/reserved/confusable ADAPTER, fresh-serial/later-issuedAt replay + 16384B serialized bound + JSON parse ADAPTER, calendar validity GAP, host matching/ranking/≤10/HTTP ADAPTER, reverse HTTP/cardinality ADAPTER, result bounding/UI/no-auto-select/forward-resolve ADAPTER, pin-warn GAP, errors ADAPTER.
2. **Uncomposed verifier** (§2): compose sig check into expectation decision or enforce at API entrypoint.
3. Stale texts (§2): header port claims + clause assumption.

## 6. Verdict

**Strongest supplied-record contract of the 227–235 group: complete §5 field
rules + §8 expectation checks over typed record, pinned vector reproduced,
real BRC-52 signature verifier now wired as separate entrypoint. But not a
lookup/reverse-lookup client or host** — no discovery/HTTP/JSON/UI — and sig
verifier uncomposed into decision. `fully_conformant:false` correct.

## 7. Suggested follow-ups (separate tasks, not done here)

- Compose verify_paymail_profile_certificate into profile_expectation_decision (single entrypoint); fix stale header/assumption texts.
- Bind quantified subject≠certifier law under clause 235; BRFC derivation lanes.
