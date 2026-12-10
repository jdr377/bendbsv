# BRC-154: Pluggable Backup Services for BRC-140 Share Vaults — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0154.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `16f2569886d3b6c7b0faaeea0fa5c527d4b5e85e0978aa09195143b66e7156c5`)
- **Normative dependencies read:** BRC-140 (share format — math absent,
  doc 0140; end-to-end dependency §5), BRC-100 wallet boundary.
- **Bend modules reviewed:** `pkgs/protocols/vaults.bend`
  (`backup_info_check :245` — verified), `recovery.bend` operation record.
  No HTTP anywhere (search-verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**records/predicates only; vault service absent; clause "version pinned" exceeds code**).

## 1. What the BRC requires

Service stores ≤1 BRC-140 share per authenticated account; MUST NOT
receive root key; wallet MUST NOT send ≥threshold to one service (7–9,
47–56); reconstruction wallet-only (49–50). Bearer session bound to
provider-local account; endpoints MUST NOT accept caller-supplied
email/handle/pubkey to select another's share (60–62). `GET /info`:
name MUST, version SHOULD, role SHOULD `"backup-service"`, authMethods
MUST nonempty, lifecycle MUST (68–94); active enroll+retrieve / sunset
retrieve-only (enrolls MUST reject) / retired retrieve MUST fail
(98–111). Auth: `POST /auth/start`→{requestId,expires,action},
`/auth/complete`→{token,expires} bearer-validated — recovery auth MUST
NOT depend solely on root-derived key (113–171). Share endpoints
(bearer): enroll (validate BRC-140 string, MUST 403 lifecycle-forbidden),
retrieve (MUST 404 absent, MUST fail retired/past retireAt), rotate
SHOULD, delete idempotent (173–217). Wallet URL list (empty valid),
≤1 share/origin, reconstruct locally (219–225); TLS+at-rest duties (239).

## 2. Bend implementation map

| Requirement | Bend disposition (`vaults.bend`) | Notes |
|---|---|---|
| /info record | `BackupInfo{name,role,auth_methods:Nat,lifecycle,retire_at_present}` (`:177-178`); `backup_info_check :245` (verified): name nonempty→role exact→auth≥1→sunset⇒retire-present (`:217-248`) | **No version field** (clause overclaims); authMethods=count, times=presence flag |
| Lifecycle predicates | Enroll iff Active (`:187-192`); retrieve Active\|Sunset, refuse Retired (`:194-201`) | Matches 98–111 decisions |
| Retrieve response | `{share,enrolled_at}` nonempty shape (`:264-270`) | "shape check only" per ledger |
| Operation names | Closed-set record (`recovery.bend:52-53`) | Names only |
| HTTP service (info/auth/share endpoints, bearer binding, status codes, TLS, rate limiting) | **Absent:** grep endpoint paths hits docs/fixtures/predicates only; storage typed port, "Nothing stores or retrieves" (ledger `:136-138`) | Entire subject of BRC absent |
| Enroll-time BRC-140 validation, ≤1/service, topology | Not wired into vault predicate (wallet policy) | |
| E2E dependency | BRC-140 split/reconstruct absent (doc 0140) — no in-tree enroll/recover path possible | Compound gap |

## 3. Correctness argument

Lifecycle decision predicates are correct as far as they go (enroll/
retrieve gating incl. sunset asymmetry) and lane-pinned. Everything
that makes a *service* — account binding, auth flows, HTTP semantics,
storage, share validation, transport security — is adapter absence.
No server or client exists to argue authorization properties (60–62)
against.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed BackupInfo/RetrieveResponse + predicates | No HTTP/auth/storage types |
| Vectors | 6 lanes: info-ok/role-wrong/empty-auth, enroll-sunset refused, retrieve-sunset allowed, retrieve-retired refused (spec-oracles) | Record predicates |
| General proof | 2 closed laws enroll-sunset-reject / retrieve-sunset-allow (`LAWS.bend:8834-8838`); no retired-retrieve law despite lane | Single-input pins |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `154/…` ("lifecycle /info: name, version, role,
authMethods, lifecycle pinned; retired forbids retrieve",
`delivered-bounded`; assumption auth endpoints adapter) — "version
pinned" false (no field; ledger assigns ADAPTER). Fix wording.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Vault service absent** (main finding, §2): all endpoints/auth/bearer/storage/TLS/rate-limit host duties.
2. **Compound dependency:** presumes BRC-140 math absent in-tree (doc 0140).
3. RFC3339/clock semantics for sunsetAt/retireAt adapter (presence flag only).
4. Clause version overclaim (§4).

## 6. Verdict

**Delivered-bounded covers exactly /info shape + two lifecycle predicates.
No vault service exists in-tree.** Records-only boundary; status accurate
only under narrowed reading + assumption. Fix clause version wording.

## 7. Suggested follow-ups (separate tasks, not done here)

- Correct clause (drop "version pinned"); add retired-retrieve law.
- If service required: adapter HTTP implementation on records + BRC-140 validator wiring.
