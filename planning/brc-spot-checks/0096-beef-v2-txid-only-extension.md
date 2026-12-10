# BRC-96: BEEF V2, Txid Only Extension — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0096.md`
  (78 lines, no example hex; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `a926b71552b4bb6f8bb95f0dabd7e21a445beaee7c1360edc9508e8d86944e79`)
- **Normative dependencies read:** BRC-62 (V1 frame), BRC-95 (atomic
  consumer of V2, doc 0095). Delta over 0062 doc: quantified
  known/not-verified laws, Nil-known production gate, merge upgrade, fixture mislabel (§4).
- **Bend modules reviewed:** `pkgs/transactions/beef_wire.bend`
  (`deserialize_v2_checked :1117`, `serialize_v2_record :1124`,
  `check_bump_indices_v2 :1212` — verified), `beef_validate.bend`,
  `pkgs/merkle/spv_package.bend`. **Public graph** (`library.bend:51-53,169`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded; stricter agreement gate + citation defect**).

## 1. What the BRC requires

Version `0200BEEF` (46,54–57), same frame: VarInt nBUMPs, BUMPs, VarInt
nTransactions. Per-tx first byte = Tx Data Format (48–50,58): `00` raw
no index, `01` raw with BUMP index, `02` txid-only. Format `01`: VarInt
index then raw (59–60) — tension: row 58 prose says "raw followed by
index". Format `02`: exactly 32B txid reversed, no raw/index (61).
Txid-only "implicitly valid", no BUMP needed (65); consumers treat its
inputs "fully validated" (67); ordering parents-before-children incl.
txid-only (69); merge collapses common BUMPs/parents (21,33–34,77).

## 2. Bend implementation map

| Requirement | Bend definition | Notes |
|---|---|---|
| Version/frame | `beef_v2_version()=4022206466`, `[2,0,190,239]` (`beef_wire.bend:933-937`); `deserialize_v2_checked :1117` (verified); exact remainder else `Trailing{}` (`:1048-1056`) | V1 bytes at V2 entry ⇒ `BadVersion{}` |
| Format-first records | `tx_v2.format` 0/1/2 else `BadFormatFlag{}` (`:994-1003`); format-01 index **before** raw (`:979-992`); txid `read_exact(32)` (`:955-956`) | Follows table/TS over prose (96-C tension) |
| Serialize | `serialize_v2_record :1124` (verified): `[0]+raw`, `[1]+index+raw`, `[2]+txid`; frame `:1146-1152` | **Unchecked** txid length/index range on emit |
| Bump-index range | Separate `check_bump_indices_v2 :1212` (verified); txid-only pass-through | Parse alone doesn't range-check |
| Txid-only semantics | **Stricter:** must be in caller `known` else `MissingDependency{}` (`:1241-1254`, note `:899-906`); graph inserts `SeenAgreement`, status `GraphKnownAssumed` never `GraphVerified` (`beef_validate.bend:343-355,498-513`) | Spec states no known-set condition (§5) |
| Ordering | Inputs resolve only vs earlier records/known (`beef_validate.bend:24-28,527-582`) | |
| Merge/atomic upgrade | `merge_same` TxidOnly→raw (`beef_ops.bend:131-140`); atomic closure → `VertexAgreement` (`atomic_beef.bend:172-179`) | |
| Production SPV | `verify_beef_v2` hardcodes known=`Nil{}` (`spv_package.bend:404-405`); `KnownAssumed`⇒fail, `TxidOnly` record rejected (`:339-395`) | Txid-only can never reach FullSpvVerified there |

## 3. Correctness argument

Wire layer is byte-exact: version dispatch, format-first framing,
index-before-raw, exact-32 txid, exact-remainder acceptance give correct
typed errors per class. Acceptance layer adds the sound strengthening
that txid-only is *agreement*, not proof: known-set membership +
`GraphKnownAssumed` status (never verified) is exactly the honest
accounting — a txid asserts existence by consensus of parties, not by
Merkle proof. Quantified law pins "accepted envelope containing
TxidOnlyV2 never claims GraphVerified" (`LAWS.bend:13588-13602`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `BeefV2`/`TxidOnlyV2`, closed errors, layered syntax/index/known/graph gates | Syntax ≠ acceptance (separate passes caller must run) |
| Vectors | 9 wire lanes (minimal/multi-bump roundtrips, bad-format, truncated-txid, bad-index); oracle "roundtrip codec identity" + Python SHA256d txid cross-check | **No published V2 vector exists** (spec has none). **Citation defect:** minimal-roundtrip lane is format `00` raw but noted "txid-only"; only format-02 lane is truncated negative — positive txid roundtrip is law/internal only |
| General proof | 10 closed laws (`LAWS.bend:2140-2178`) + quantified known-witness (`:13575-13586`) and not-verified (`:13588-13602`) | No quantified serialize∘parse identity |
| Kernel | Closed = reflexivity; quantified = explicit proof functions; library scope fixtures-only kernel 0 (`library.bend:169`) | Not re-run here |

Repo cross-check: clause `96/beef-v2` (`delivered-bounded`, "roundtrip,
truncation and wrong-known rejection") honest; strongest quantified laws
only partially bound. Spec-literal unconditional txid acceptance is
*not* what ships — see §5.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Agreement gate stricter than spec text** (main divergence): fresh verifier receiving txid-only BEEF per 96-E/F must reject
   (`MissingDependency`); production SPV hardcodes empty known so
   txid-only never verifies there. Callers needing agreement semantics
   use `graph_verify` with explicit known set, quoted as
   `GraphKnownAssumed`. Spec motivation ("agreed upon transactions",
   15–19) supports Bend's reading. Adapter supplies known set.
2. **Syntax permissiveness:** parse accepts duplicates/forward refs/
   out-of-range indices; separate passes required.
3. **Unchecked serializer** (§2); count narrowing hi-word-zero only (as 0062).
4. **96-C prose tension** resolved to TS/table — prose-literal peer incompatible.
5. Fixture mislabel (§4).

## 6. Verdict

**PASS (bounded), consistent with `delivered-bounded`.** V2 framing
byte-exact on synthetic vectors, txid-only agreement accounting
quantified at graph level. Not claimed: published-vector interop,
quantified roundtrip, or spec-literal unconditional txid-only
acceptance. Acceptance must go through `graph_verify` with explicit
known set, quoted as `GraphKnownAssumed`, never `GraphVerified`.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add positive format-02 roundtrip lane; fix minimal-lane note; bind quantified laws under clause 96.
- Validate txid length/index range in `serialize_v2_record`.
