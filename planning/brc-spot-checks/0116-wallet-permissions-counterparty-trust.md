# BRC-116: Wallet Permissions and Counterparty Trust — Spot Check

> Historical review. The [December 12 implementation follow-up](../evidence/brc-p1-bend.md) records the revised behavior, tests and remaining limits.

- **BRC text:** `ReferenceRepos/BRCs/wallet/0116.md` (1127 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bd5a71d5977e1a452431340552114230319db6367c1cbde4ce115d4618dfac79`)
- **Normative dependencies read:** BRC-43 (levels), BRC-73 (grouped
  declarations, doc 0073), BRC-98/99 (extension gate), BRC-100.
- **Bend modules reviewed:** two engines —
  `pkgs/protocols/permissions.bend` (A: `decide_admin :507`,
  `token_expired :341` — verified) and `pkgs/wallet/permissions.bend`
  (B: `decide_wallet_perm :1002`, `apply_wallet_perm :1034` — verified).
  Public cap code 23 (`library.bend:149`, shared with 73/98/99).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded supplied-data decision boundary, accurately claimed; NOT a wallet implementation; engine-A defects + public-reachability split**).

## 1. What the BRC requires

Originator-scoped permissions, grant to one ⇒ none for another (66–67);
wallet resolves originator from context, host prevents forgery (69–71).
Manifest: apps SHOULD serve `https://{domain}/manifest.json` (77);
`metanet.groupPermissions`/`.counterpartyPermissions` (84–85), optional,
schemaVersion SHOULD be 1 (148,152), tolerate missing/legacy/unknown
(156–158). Wallet MUST: check token → fetch manifest → check coverage →
filter → single grouped prompt → recheck op (175–181). L2
protocolPermissions MUST include counterparty, L1 MAY omit (171).
Four token types DPACP/DSAP/DBAP/DCAP + renewal flags (446–453).
Deterministic evaluation from canonical state; caches never authoritative;
on-chain wins; revocation invalidates immediately (459–462). Protocol
scope `[level,name]` + counterparty self/anyone/key (477–482); L0 open,
L1 app-scoped, L2 specific + display compressed pubkey (486–488).
Label grants distinct from crypto, internal `admin label` IDs (500–524).
Spending one-time/monthly/denial; amounts from structured fields, DSAP
no expiry, calendar-month tracking (541–553). Basket name-scoped binary
(566,572). Cert type+verifier+fields, subset lookup vs exact-set grouped
(584–601). PACT per originator+counterparty, routing + lifecycle MUSTs
(617–727). Request flow incl. grouped-prompt conditions, denial
`ERR_PERMISSION_DENIED` (745–799). Tokens PushDrop fields/expiry/session
invariants (830–978). Security MUSTs incl. HTTPS manifest, no implicit
grant, `admin`/`p ` denial (1014–1025). P-module interface informative.

## 2. Bend implementation map

**Engine A** (`protocols/permissions.bend`, header `:6-16` supplied-data only):

| Requirement | Bend disposition | Notes |
|---|---|---|
| Typed scopes | ProtocolId/Counterparty/RequestKind/TokenScope/Token (`:133-185`) | **No `privileged` field** (spec 854,873); no ephemeral/session/description types |
| Protocol match | Exact level+name+counterparty (`:299-304`) | **Stricter than spec L1** (487 any counterparty) — Engine B correct |
| Cert subset | `fields_covered` (`:249-285`) | Matches lookup subset (597); grouped exact-set (601) absent |
| Spending match | **Exact equality** monthly==satoshis (`:287-292`) | **Defect vs cap semantics (553)** — below-cap refused; Engine B correct |
| Expiry | `token_expired :341` (verified): 0=never else now>expiry | Renewal decision only, no minting |
| Reserved | Protocol admin-prefix, basket `p ` (`:377-387`); basket `admin…` passes | Spec 1023 covers basket names too |
| Precedence | admin→reserved→seeking-off→**PactDeny→token→whitelist→PACT** (`:393-505`) | PactDeny-before-token invented; token before PACT-set completeness (spec 704–711 full set) |

**Engine B** (`wallet/permissions.bend`, header `:8-50`, imports A):

| Requirement | Bend disposition | Notes |
|---|---|---|
| Method binding/L0-L2 | `method_kind :342-399`, L0 open, L2 gated (`:542-605,888-901`) | Correct L1 handling |
| DSAP cumulative | `prior+requested ≤ authorized` checked (`:511-530`); ledger append on authorized (`:1016-1032`) | Matches 553 arithmetic; calendar reset absent (supplied ledger) |
| Revocation | `grant_live :620-638` supplied Bool | No spend-UTXO mechanics (954) |
| Approval events | `ApprovalEvent :299-301`, nonce never read (`:702-734`) | Authenticity host-asserted |
| Extension gate | exact registry, before L0 (`:770-985`) | Fail-closed (98) |
| Entry | `decide_wallet_perm :1002`/`apply_wallet_perm :1034` (verified) | Public via `library.bend:62,149` |

Absent by design both engines: manifest fetch/JSON/namespaces,
grouped bundling+inclusion (exact-set cert, spending-declared, privileged
exclusion), peer-grouped bundles, PushDrop mint/revoke/renewal, session
grants, label grants (§4.1.1), originator normalization, 66-char-hex
validation (bytes_ok only), concurrency/dedup.

## 3. Correctness argument

Engine B's core is sound supplied-data determinism: originator isolation,
exact matching, expiry, cumulative DSAP with checked addition,
revocation-Bool exclusion, extension-before-L0 ordering — quantified
isolation/overflow laws pin parts. Engine A carries two real defects
(exact-match spending, L1 over-strict) plus invented precedence — A must
not be cited where B differs. Neither engine can argue manifest/grouping/
token lifecycle: those duties are typed host ports, not code.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed scopes/decisions both engines | No manifest/token/session types |
| Vectors | A: 30 lanes (PACT/expiry/ports); B: 31 lanes (L0-L2/revoked/DSAP cumulative+overflow/events) — B oracles cite stale revision `@99ee33ea`, not pinned SHA | Supplied-data predicates |
| General proof | Closed admin/token/pact (`LAWS.bend:6061-6094`), cert subset (`:6644-6657`); quantified byte-exactness + originator/ledger isolation/overflow/unknown-ext (`:6097-6124,7259-7449`) | No whole-flow theorem |
| Kernel | `kernel=0` (`library.bend:149`); only word-bridge lemmas kernel-bound repo-wide; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `116/…` (PACT deterministic outcomes, expiry,
verbatim reasons; `delivered-bounded`; assumption PACT mechanics host,
cert-subset stale predates repair) accurate for decision boundary.
Public-reachability split (98/99 pattern — registered `p ` passes
decision lane + fixtures but Amounts/Interface100 reject all `p `)
undisclosed in clause.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet implementation absent** (main bound): manifest/grouping/persistence/session/label surface host-side.
2. **Engine-A defects:** spending exact-match, L1 over-strict, PactDeny precedence; basket-admin not denied (A), no admin check (B).
3. **Public unreachability:** supported `p ` schemes still unconstructible publicly (98/99 pattern).
4. Stale oracles/assumption text (§4).
5. Host: HTTP manifest, token PushDrop lifecycle, revocation spends, clocks/month reset, concurrency.

## 6. Verdict

**Delivered-bounded supplied-data decision boundary, accurately claimed;
NOT a BRC-116 wallet implementation.** Deterministic originator-scoped
matching/expiry/DSAP (Engine B) lane+law-pinned. Fix-or-deprecate
Engine-A spending/L1 defects; disclose public-reachability split.
Manifest/grouping/persistence/session/label surface absent by design.

## 7. Suggested follow-ups (separate tasks, not done here)

- Deprecate/fix Engine-A exact-match spending; align L1 counterparty semantics across engines.
- Refresh stale oracle SHA + cert-subset assumption; disclose 98/99 reachability split in clause.
