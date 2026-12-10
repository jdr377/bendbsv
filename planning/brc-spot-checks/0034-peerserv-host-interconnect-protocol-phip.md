# BRC-34: PeerServ Host Interconnect Protocol (PHIP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0034.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `22e276c94f85c70ec51765d360d7cea4450eb409baf1b6acb422a095a3e7b325`.
  Spec itself: "no known implementations", lines 205–207.)
- **Normative dependencies read:** BRC-33 (relay endpoints PHIP extends),
  BRC-69 (key linkage Method 2), BRC-3 (recipient signature scheme,
  line 45), BRC-42/43/48 (locking-key derivation), BRC-22/24 (overlay
  hosting/lookup).
- **Bend modules reviewed:** `pkgs/protocols/relay.bend` (record layer
  + disconnected crypto layer, `:70-84, 1530-1829`).
- **Review date / mode:** 2026-12-09; inspection only (decision
  signatures re-verified: token decision has no signature parameter;
  crypto verifiers exist separately). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**record validators +
  standalone crypto verifiers; no token parsing/admission/discovery/
  transport, layers unintegrated**).

## 1. What the BRC requires

Peer discovery proving original-sender authenticity to peer hosts via
BRC-69 linkage (line 7). Token = BRC-48 output, ordered fields:
(1) `PHIP` (2) operator BRC-31 identity key (3) HTTPS domain
(4) recipient identity key (5) recipient authorization signature
(6) optional box-regex, fail-fast only (lines 17–26). Signed template
`<host key> <host domain> <box regex|ALL>` (lines 34–43); recipient
signature via BRC-3: level 1, protocol `PHIP authorization`, keyID `1`,
counterparty `anyone` (line 45). Creation: obtain recipient sig →
derive locking key (level 2, `PHIP`, key `1`, anyone) → BRC-48-sign
fields → broadcast to overlay (lines 51–63). Admission MUST reject
unless: identifier, locking-key derivation match, BRC-48 signature,
recipient signature, optional blacklist all pass (lines 67–79).
Endpoints: `POST /authorizeRouting {message, signature}` and
`POST /propagateMessage {originalSender, keyLinkage(BRC-69 M2),
signedMessage, senderSignature}` (BRC-31-protected; lines 105–185).
Delivery flow: save Authrite evidence → PHIP lookup (query key prose
says `recipient`, example uses `"user"` — spec-internal inconsistency,
lines 83–101) → regex-test box, discard failures → re-validate tokens →
deliver (lines 187–199). BRC-41/402 monetization optional (201–203).

## 2. Bend implementation map (`pkgs/protocols/relay.bend`)

**Record layer** (validators only):

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Fields 1–4, 6 shape | `phip_token_decision(discriminant, operator_key, domain, recipient_key, box_regex)` (`:758`, verified) — discriminant exact, keys hex-ok, domain grammar (lowercase labels, ≥2 labels, ≤253), regex ≤512B bound-only | **Field 5 (recipient signature) is not a parameter at all** — token `accepted` proves nothing about it |
| Signed template construction | `phip_signature_message` = `<host key> <host domain> <regex\|ALL>` (`:715-717`) | Pure construction, matches spec |
| `/authorizeRouting` record | `phip_authorize_decision`: message split key/domain/regex, key+domain checks, signature width 1..1024B (`:761-824`) | **No signature verification, no storage** — any well-formed hex sig passes |
| `/propagateMessage` record | `phip_propagate_decision`: sender hex-ok, linkage/signedMessage opaque hex bounds (1..1024B / 1..16MiB), sig width (`:836-866`) | **No BRC-69 parse, no verify, no box extraction** in this layer |

**Crypto layer** (later, disconnected — decisions never call it):

| Verification | Bend definition (`file:line`) | Notes |
|---|---|---|
| Recipient signature | `verify_phip_recipient_signature` (`:1715`): BRC-43 L1 `PHIP authorization`/`1`, anyone-derived child pub, DER ECDSA over `SHA256(template)` | Matches spec line 45; signature *creation* absent (verification only) |
| Operator locking key | `derive_phip_operator_locking_key` (`:1734`): public derivation `"2-phip-1"` via raw BRC-42 (bypasses 5-byte protocol floor for legacy `phip`) | Public side only; no private derivation |
| Token signatures | `verify_phip_token_signatures` (`:1772`, verified): locking-pub equality + operator DER over **caller-supplied** `token_fields_payload` + recipient sig | No BRC-48/PushDrop parsing; fixture payload is a harness pipe-string stand-in, not wire format |
| Propagation linkage | `verify_phip_propagated_message` (`:1828`, verified): on-curve sender+linkage point, point addition, infinity reject, DER verify, returns child pubkey | Spec steps 1–2 only; box examination/storage absent; record layer expects opaque hex linkage, crypto layer 33B point — no bridge |

Host duties with no Bend code: token creation/broadcast, overlay
admission/blacklist, PHIP lookup service (`ls_phip`/`tm_phip` appear
only in a ledger DEPENDENCY row — grep-verified), regex routing,
authorization/message storage, revelation saving, endpoints/HTTPS/BRC-31,
BRC-41/402. Module header anticipates this (`:75-77`).

## 3. Correctness argument

Two disjoint half-arguments: (a) record decisions correctly validate
field shapes (discriminant, keys, domain grammar, bounds, template
construction); (b) crypto verifiers correctly check the two MAP
signatures and BRC-69 linkage addition *given caller-assembled inputs*.
Neither composes: `phip_token_decision` cannot see Field 5, authorize/
propagate decisions never verify, and `verify_phip_token_signatures`
consumes a harness-assembled payload rather than parsed BRC-48 bytes.
End-to-end PHIP admission ("all checks pass ⇒ admit", spec lines 67–79)
exists nowhere as a single Bend function.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed decisions + standalone verifiers; unavailable delivery/session/storage ports (`relay.bend:1530-1543`) | Record/crypto layers unintegrated |
| Vectors | Contract lanes: token ok/regex/bad-discriminant/bad-keys/bad-domain variants, authorize ok/bad-key/bad-domain/empty-regex/bad+empty-sig, propagate ok/bad-sender/missing-linkage/missing-sig (`contract_fixtures.jsonl:36-53`). Compiled crypto (`verified_relay.mjs`): recipient-sig valid/wrong-domain/wrong-recipient/nonbyte, token full-valid/wrong-lockkey, propagate BRC-69 valid/bad-sig — **not cited** in capability entry | Propagate-ok lane uses a BRC-33 example key as linkage (opaque-bound only); token payload is harness stand-in |
| General proof | Closed laws: domain grammar, PHIP template (`LAWS.bend:9450-9475`); one quantified byte-domain law for identity-key verify (`:15559-15562`) | **No laws for token/authorize/propagate decisions or crypto verifiers** |
| Kernel | Reflexivity/diff proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `34/cl-34-phip` is `delivered-bounded`
("record fields"; assumption "Trust and delivery are adapters") citing
only contract fixtures — honestly scoped, and *under*-cites the crypto
lane rather than overclaiming from it.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Field 5 absent from token decision** (main structural gap, verified
   signature at `:758`).
2. **Layers unintegrated:** decisions never call verifiers; linkage
   representation mismatch (opaque hex ≤1024B vs 33B point) has no bridge.
3. **No token parsing/creation/broadcast**, no overlay admission/
   blacklist, no lookup/discovery (incl. unresolved `recipient` vs
   `"user"` query-key inconsistency — moot while no lookup code exists),
   no regex engine (bound-only), no storage.
4. **No transports:** `/authorizeRouting`, `/propagateMessage`, HTTPS,
   BRC-31, BRC-41/402 — all host.
5. **Signature creation absent** (verification only); private
   locking-key derivation absent.
6. Bounds are ts-stack work limits (domain ≥2 labels/≤253, regex ≤512,
   sig/linkage ≤1024, message ≤16MiB) beyond spec text.
7. Stale ledger rows call signing "a port" — superseded by crypto layer
   for verification; creation still absent.

## 6. Verdict

**Partial/bounded — accurately labelled, crypto stronger than the
capability entry cites.** Record validators plus fixture-proven
standalone verifiers (recipient sig, operator locking derivation,
token sigs over caller payload, BRC-69 propagation) exist; Field 5,
token parsing, admission, discovery, routing, storage, and transport
do not, and the two layers are never composed. The `verified_relay`
cases must not be read as end-to-end PHIP conformance (harness-assembled
payload/locking inputs).

## 7. Suggested follow-ups (separate tasks, not done here)

- Compose one admission function: token decision + Field 5 +
  `verify_phip_token_signatures` over *parsed* BRC-48 bytes, with the
  `recipient`/`user` query-key ambiguity resolved in the ledger.
- Cite `verified_relay.mjs` PHIP cases in clause 34 evidence.
