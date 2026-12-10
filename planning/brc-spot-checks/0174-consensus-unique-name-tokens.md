# BRC-174: Consensus-Unique Name Tokens — Identity Binding and Verified Resolution — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/tokens/0174.md` (666 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `e7db827db89b2be70182440524f94452fc0e20b0d290932822aea3b65329b408`)
- **Normative dependencies read:** BRC-42/43 (locking-key re-derivation),
  BRC-169 handles (distinct regime, 126–131), SHIP/SLAP index discovery.
- **Bend modules reviewed:** `pkgs/protocols/names.bend`
  (`brc174_binding_decision :617`, `verify_opns_binding :922` — verified).
  Spec admits own §4 resolver unimplemented by authors (630–632).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE (bounded): strongest crypto slice — real derivation+ECDSA binding — but resolver/uniqueness/descent unimplemented**).

## 1. What the BRC requires

Namespace ≤1 token/name in script; genesis-outpoint ID, explicit
client-config root (183–192). Concurrent registration no coordinator,
contention=double-spend, spawn MUST spend parent (200–209); OpNS ref
(219–231). Identity binding = signed PushDrop on current output:
protocol `[0,'p 1sat']`, counterparty `anyone`, `keyID=opns:{txid}_{vout}`
of spent input, `forSelf=true`, fields[0]=33B identity key, field sig
REQUIRED, locking key re-derivable BRC-42/43 (267–284). Presentation
slots positional/optional, trailing-unset omitted, unattested (305–313);
unrecognized preserved on rebuild (319–323). Resolver MUST do all §4
locally: index candidate→BEEF/output-index→tip-to-origin walk→
origin-to-root descent→unspent→PushDrop decode→re-derive+verify;
MUST NOT trust index assertion (362–398). Index via SHIP/SLAP (415–421);
freshness ≤60s before value moves (472–478); spend destroys binding,
name never revoked/recycled (485–512).

## 2. Bend implementation map

Header self-fences shape-only + ports (`names.bend:57-73`; stale `:28-30`
superseded by `:849-924`).

| Requirement | Bend disposition (`names.bend`) | Notes |
|---|---|---|
| Name/keyID syntax | `[a-z0-9-]`, nonempty, 255B bound (`:370-408`); keyID shape (`:438-508`) | |
| Binding record decision | `brc174_binding_decision :617` (verified): protocol/cp/forSelf/keyID/id-key/sig presence (`:562-621`); slots (`:623-752`); resolution records (`:754-837`) | Records caller-supplied |
| **Real binding crypto** | `verify_opns_binding :922` (verified): BRC-42 child-pub derivation of locking key (`:863-890`) + ECDSA field-sig verify (`:892-924`, grep-verified `Common.verify_der_ecdsa` over sha256(fields)) | Strongest slice in batch |
| Ports split | Derivation/sig `Available`; chain-history/BEEF/script/unspent/index `Unavailable` (`:926-961`) | Explicit |
| §4 resolver (walk/descent/decode/unspent/freshness), SHIP index client, transfer/rebind | **Absent:** no BEEF parse, walks, PushDrop-from-script decode, freshness, index client (NOT/hdr `:57-63,935-954`) | Uniqueness/authenticity-by-descent caller evidence |

## 3. Correctness argument

Binding crypto is genuinely sound: asserted identity key derives
expected locking key via BRC-42, signature verifies over fields payload
— tamper-evident against asserted records. But uniqueness (≤1/name),
descent authenticity, and resolution freshness are *inputs* (validated
history port), not computed: `resolution_result_decision` accepting a
record proves nothing about ancestry (module says so `:832-837`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed name/binding/slot/resolution records | No chain/index types |
| Vectors | `names/contract_fixtures.jsonl` lanes (recorded) | Record predicates + binding crypto cases |
| General proof | Closed vectors only, header admits no universal claim (`LAWS.bend:9605-9682`) | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `cl-174-binding` (`delivered-bounded`; assumption
"Uniqueness uses validated history. Signature verification is separate")
accurate. Header port text stale vs wired crypto (§2).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Resolver unimplemented** (main finding, §2): walks, decode-from-script, unspent/freshness, index client, rebuild/rebind host duties.
2. Host: index+tx source (spec separates, 455–460), chain tracker, wallet backup/disclosure (507–518).
3. Traps: record-acceptance ≠ ancestry proof; BRC-169 handles different regime.

## 6. Verdict

**FENCE (bounded).** Strongest crypto slice of the 170–174 group (real
BRC-42 derivation + ECDSA binding verification), but uniqueness,
authenticity-by-descent, and resolution remain caller-supplied evidence
behind typed Unavailable ports. Cite binding lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement §4 resolver composition (BEEF+walks+decode+freshness) on existing SPV/walk substrate if name resolution required.
- Refresh stale header port lines.
