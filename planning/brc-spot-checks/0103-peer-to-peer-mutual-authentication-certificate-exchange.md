# BRC-103: Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0103.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `014561dcae0a13ad232970a63be06b6ebc9535b131db453d0718f2336a2f8c18`)
- **Normative dependencies read:** BRC-52 (cert format MUST reuse,
  40–42), BRC-53 (field encryption), BRC-31 Authrite (distinct —
  `legacy_auth.bend` rejects 103 semantics, §2), BRC-104 transport.
- **Bend modules reviewed:** `pkgs/protocols/auth_real.bend`
  (`sign_auth_message :607`, `receive_initial_request :903` — verified),
  sibling `auth.bend`, `legacy_auth.bend` (fenced). Public cap 31
  (`library.bend:157`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**strongest of 101–105 batch: real signature-gated state machine; JSON/transport/RNG/revocation-polling host-side**).

## 1. What the BRC requires

Certs MUST reuse BRC-52 format/preimage/encryption, MUST NOT alternate
(40–42); master vs verifiable + selective revelation (46–58). Creation/
verification per BRC-52; verifier MUST verify core signature *before*
accepting decrypted fields, MUST treat spent non-sentinel
`revocationOutpoint` as revoked (62). Messages: version, messageType
{initialRequest, initialResponse, certificateRequest,
certificateResponse, general}, identityKey, nonces, signature, optional
certs/payload (70–78); transport not mandated (82–86). Session:
isAuthenticated, 256-bit nonces, peer key (92–95). Handshake:
initialRequest+nonce (105–111); initialResponse echoes `yourNonce`,
signed over `A_Nonce+B_Nonce` (113–123); CSPRNG 32B nonces (127–128,196);
BKDS/BRC-100 signing (135–137). Security: single-use nonces (177),
mutual verification (179), revocation polling (181), partial-auth must
not gain privileges (186).

## 2. Bend implementation map

Real module `auth_real.bend` (header `:20-41`: no caller `sig_ok` booleans;
real secp256k1/RFC6979/DER/BRC-43, protocol `[2,"auth message signature"]`;
replay cache + time policy caller inputs).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Message/session types | Mirror spec: Initial/Response/CertReq/CertResp/General (`:121-170`), AuthSession/State (`:96-119`), version `"0.1"`, 32B nonces, 33B compressed on-curve identity (`:294-362`) | Typed records, no JSON |
| Handshake transitions | `receive_initial_request :903` (verified), response `:986`, cert req/resp `:1043-1219`, general `:1274,1333`; `sign_auth_message :607` (verified) | Nonce echo + `(A+B)` signature enforced in transitions |
| Cert verification order | `verify_one_cert` (`:773-790`): subject → BRC-52 signature → trust(revoked/untrusted) → allowlist → BRC-52/53 decrypt; cert-required gates general (`:1242,1277`) | Signature-before-fields honored (62) |
| Revocation | Caller-supplied `revoked_serials` policy list (`:89-94,752`) | **Not** outpoint ledger polling (62,181) — host populates |
| Replay/time | Explicit cache + TimePolicy inputs (`:30-33`); quantified fail-closed laws (§4) | Detection fixture-proven; laws fix gate Bools |
| BRC-31 fence | `legacy_auth.bend:51-53` explicitly rejects certRequest/Response semantics; no messageType (BRC-31) | Must not credit 31 code to 103 |
| JSON/transport/RNG/storage/clock | **Absent:** no AuthMessage JSON serialization in module; all caller/host inputs | Spec leaves transport open (82–86) |

## 3. Correctness argument

Pure state machine is genuinely signature-gated: transitions construct
authenticated states only after BRC-43-bound ECDSA verification over
nonce transcript, replay/time checks, and (for certs) signature-before-
decrypt ordering with fail-closed gates. Quantified laws prove the
gates *fire* ( ∀ replayed/bad-sig/mismatched ⇒ reject ) while fixture
vectors prove *detection* (real RFC6979 oracle signatures). Residual
trust sits exactly where spec/host boundary puts it: RNG, clock reads,
session persistence, revocation-outpoint polling via supplied serials.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed messages/session/errors, real-crypto primitives | No JSON/wire representation |
| Vectors | 38 lanes, independent pure-Python RFC6979 low-S DER oracle: handshake-accepted, wrong-identity, replays, bad-echo, cert bad-sig/untrusted/revoked/wrong-subject/field/tamper/empty (`auth-real/fixtures.jsonl:7-38`) | Fixed cases |
| General proof | **Quantified gate laws** (`LAWS.bend:12246-12430`): replay ∀, bad-sig fail-closed, identity mismatch, cert gates, cert-required-blocks-general | Laws fix detector Bools (`replayed=True` etc.) — prove wiring, detection is vector-tier |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `103/cl-103-handshake-replay` ("replayed nonces,
invalid sigs, wrong identities, expired sessions, clock violations,
unvalidated certs rejected", `delivered-bounded`) matches delivered
behavior including its gate-vs-detection split. Public cap 31 present.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Revocation polling replaced** by caller serial list — host must derive from chain outpoints (main adapter duty).
2. No JSON AuthMessage codec, transport, RNG, persistence, clock reads in Bend.
3. TLS/confidentiality explicitly out of protocol (188–189) — host.
4. Quantified laws prove gate wiring, not detector completeness (§4) — cite vectors for detection claims.

## 6. Verdict

**Strongest of the 101–105 batch: delivered-bounded real implementation.**
Signature-gated pure state machine with quantified fail-closed laws and
independent-oracle vectors; BRC-52 signature-before-decrypt honored.
Still bounded: JSON/transport/storage/RNG/revocation-polling remain
adapter duties. BRC-31 (`legacy_auth.bend`) evidence must not be counted here.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind quantified detection (replay cache membership, signature validity) if proof budget allows; currently fixture-tier.
- Document serial-list population duty (outpoint polling) at call sites.
