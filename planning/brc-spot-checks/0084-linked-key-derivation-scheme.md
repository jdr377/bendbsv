# BRC-84: Linked Key Derivation Scheme — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0084.md`
  (51 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `63abb8a757cf744c2bddd1bcab8e66d73b6bcbd1f9635149113b91aaf83dfb3f`)
- **Normative dependencies read:** BRC-42 (scheme extended), BRC-69
  (contrast: shared-secret offset, §2), BRC-86 (whose abstract notes
  84-style proposals lack sender authentication).
- **Bend modules reviewed:** `pkgs/protocols/key_protocols.bend`
  (`linked_offset :496`, `derive_linked_public_key :513`,
  `derive_linked_private_key :544` — entry points verified). Not in
  public `library.bend` graph (verified: no import).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded for the pinned
  formula; evidence-tier and spec-ambiguity caveats, no formula error**).

## 1. What the BRC requires

Public-key derivation from *public keys only*, extending type-42 so
non-custodial wallets derive child public keys from a master public key
without private-key access; only the master-private owner derives the
child private key (6, 12, 15). Formula (23–33):

`h = HMAC-SHA256(key = serialized counterparty public key, message = invoice)`,
big-endian scalar; `LPK = masterPubKey + h·G`; private: `lpriv = masterPriv + h`.
Explicitly **no shared secret** (15) — unlike BRC-69 Method 2, whose
offset is HMAC(ECDH(shared point), invoice). Spec pins no key encoding,
invoice encoding, or scalar reduction (only "big-endian" at 30/46).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Offset HMAC (counterparty key = HMAC key, invoice = message) | `linked_offset` (`key_protocols.bend:496-497`, verified): decode counterparty point, `Hmac.hmac_sha256(counterparty, utf8(invoice))` | Compressed-33B key + UTF-8 invoice are local decisions (spec silent); comment `:472` states compressed choice |
| `h` big-endian scalar | `Scalar.digest_to_scalar` fold (`scalar256.bend:956-964`), applied `key_protocols.bend:524` | Full-width mod-n reduction; add-then-mod equivalence per `brc42_limb.bend:50-54` |
| `LPK = masterPub + h·G` | `derive_linked_public_key :513` → `derive_child_public_from_offset` checked-add + SEC encode (`key_linkage.bend:588-605`); infinity rejected | Full curve decode in derivation path (request gate alone is shape-only) |
| `lpriv = masterPriv + h`, owner-only | `derive_linked_private_key :544`; `pub_of_priv(secret)==master_pub` else `WrongMasterKey` (`:531-542`); `add256s` + zero-sum rejection (`brc42_limb.bend:126-132`) | Ownership bound stricter than spec (spec assumes correspondence) |
| Public path needs no private key | `LinkedPub` has no private field (`:121-123`) | Shape-level; Anyone-with-pubs derivation is by design |
| Request gates | SEC-1 compressed shape, 32B nonzero priv shape, nonempty invoice (`:365-465` per research) | `≥n` scalar passes gate, fails later in `secret_from_bytes` (wrapped `BadPrivateKey`) |

Distinctness from BRC-69 is real and load-bearing: no ECDH anywhere in
84's offset; the two schemes share only the final tweak-addition helper.
Consequence by design: **anyone** holding masterPub + counterpartyPub +
invoice computes the LPK (privacy/audit-shaped, not enforced). Minor
wart: cross-kind request confusion fails as `BadMasterPrivateKey`,
leaving `WrongMasterKey` fallbacks unreachable via public entries.

## 3. Correctness argument

Commutativity carries the scheme: `pub(lpriv) = (masterPriv+h)·G =
masterPub + h·G = LPK`, so public derivation without the private key is
sound and private derivation is owner-only via the key-correspondence
bound. Offset correctness is pinned by the independent oracle (below):
Node `createHmac('sha256', cp)` + BigInt `(master+offset) mod n`.
Derivation also validates curve membership (decode) beyond the gate's
shape checks, so off-curve inputs fail derivation, not just validation.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed requests + checked derivation entries (`key_protocols.bend:485-545`) | Encodings (compressed/UTF-8/free-form invoice) are local, unpinned by spec |
| Vectors | Compiled oracle lane `linked_derivation.mjs`: 6 ids — linked-public, linked-private, wrong-master, off-curve counterparty, empty-invoice, nonbyte-master (non-ASCII invoice `café`) | Single master/counterparty/invoice; **uncited by clause 84** |
| General proof | Shape-only laws (`LAWS.bend:8528-8560`); **no derivation law** | Vector tier is the ceiling |
| Kernel | Ledger records `kernel_checked=0`; not re-run here | Inspection-level verdict only |

Repo cross-check (**citation lag**): clause `84/cl-084-linked-records`
(`delivered-bounded`) cites only 3 shape-gate contract fixtures; the six
compiled derivation ids — its strongest evidence — are uncited. Assumption
("boundary enforces widths/prefixes only") is true of the request gate,
not the full derivation path (curve decode occurs).

## 5. Gaps, divergences, and adapter-delegated parts

1. **No general proof** (main evidence bound): no quantified derivation
   law; single-oracle-vector tier.
2. **Spec ambiguities resolved locally:** compressed-only key, UTF-8
   invoice, nonempty invoice, free-form invoice string (not BRC-43
   structured). Interop requires host to pin the same choices; wrong
   protocol/keyID string still derives validly (semantic mismatch undetectable).
3. **Privacy not enforced:** LPK public-derivable by formula; host must
   not mistake derivability for authorization. Only child-priv secrecy
   is enforced (ownership bound).
4. **Host keyring duties:** authentic master/counterparty keys, canonical
   invoice both parties use, master-priv safeguarding.
5. Unreachable-fallback wart (§2) — cosmetic.

## 6. Verdict

**Delivered-bounded — PASS for the pinned formula.** Both directions
implemented with the correct non-BRC-69 offset, curve-point validation,
and an extra ownership check; oracle-pinned by compiled fixtures.
Caveats are evidence-tier (no law, clause under-cites the compiled ids)
and spec-ambiguity (encodings are local), not formula errors. Do not cite
the shape-gate fixtures alone as derivation evidence.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite the six `brc84-*` compiled ids under clause 84; narrow assumption text.
- If interop matters, pin compressed/UTF-8 choices in the ledger explicitly.
