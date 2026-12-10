# BRC-10: Merkle Proof Standardised Format (TSC) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0010.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8d9884c46ad0597b8ea986d94b30aaac9a0fa28c9e54e45bf4ef7f6c4ca48682`)
- **Normative dependencies read:** the external TSC standard
  TS 2020.010-31 v0.5 that BRC-10 points to (BRC-10's entire
  Specification is one link, lines 11–13; Bend snapshots the standard at
  `pkgs/merkle/tsc_wire.bend:22-30`), BRC-74 BUMP reducer (conversion
  target), BRC-11 height amendment (separate doc).
- **Bend modules reviewed:** `pkgs/merkle/tsc_wire.bend` (sole TSC codec),
  `pkgs/merkle/bump_validate.bend` (reducer), `pkgs/merkle/spv.bend`
  (binding — not composed, see §5.3).
- **Review date / mode:** 2026-12-09; inspection only (module header,
  records, conversion entry points re-verified directly). No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**binary simple-proof codec
  delivered-bounded; JSON ingestion and target binding absent**).

## 1. What the BRC requires

BRC-10 itself is only a reference point (line 5) to the external TSC
standard. That standard defines:

- **Binary:** `flags:byte ‖ index:varint ‖ [txLength:varint] ‖
  txOrId:byte[32|txLength] ‖ target:byte[32|80] ‖ nodeCount:varint ‖
  nodes[]` (node = type byte + hash / nothing / varint index).
  Flags: bit0 full-tx vs txid; bits1–2 targetType (hash/header/
  merkleRoot); bit3 proofType tree (extension); bit4 composite
  (extension).
- **JSON:** mandatory `index`, `txOrId` (hex; 64 chars = txid, longer =
  full tx), `target`, `nodes[]` (hex strings, `"*"` = duplicate, integer
  = index-node); optional `targetType`/`proofType`/`composite`. Digests
  display-order hex in JSON, wire-order in binary.
- **Execution:** `c0 = SHA256d(tx)` (or given txid); fold by positional
  parity (`index mod 2` per level, duplicates double in place); final
  root must equal the trusted header's merkle root (singleton: `c0`
  itself). Header validity/PoW is out of TSC scope.
- There is **no `txNum` field** anywhere (spec, standard, or this repo);
  the positional field is `index`.

## 2. Bend implementation map (`pkgs/merkle/tsc_wire.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Records | `TscProof{index:U64, full_tx, tx_or_id, target, nodes}`, `TscNode{TscHash|TscDup}`, `TscTarget{BlockHash|BlockHeader|MerkleRoot|Height}` (`:84-106`, verified) | Height is BRC-11's addition, shared codec |
| Binary parse (exact consumption) | flags→index→txOrId→target→nodeCount(<65)→nodes→trailing check (`:423-512` per research); CompactSize canonical varints throughout | Truncated/non-minimal/oversize are typed errors (`:97-106`) |
| Binary serialize (mirror) | (`:517-578`) | Canonical by construction |
| Extension shapes | Tree/composite flags and node-type ≥2 **rejected** (`UnsupportedFlag`/`UnsupportedNodeType`, `:46-48, 226-234, 375-394`) | By design (documented) |
| Positional fold to root | `to_bump` maps levels onto BUMP (sibling offset `(index>>h)^1`, dup→flag-1, `treeHeight=nodeCount`, `:580-670`); `reduce_to_root` = convert + `validate_bump` (`:701-720`), errors collapsed to `ValidateFailed{}` | Full tx hashed to txid at conversion (`:679-699`) |
| Target→header binding | **Only singleton path binds target** (`target_root`, `:634-662`); non-empty paths ignore `target` (`:664-670`). Module: parsed proof is "NOT SPV-verified… reduce + caller's trusted header" (`:75-77`, verified) | No TSC→SPV composite function exists |
| JSON form | **Emission only** (`to_json`, `:722-828`): display-order hex, `"*"` dup, `<2^32` decimals; header: "adapter convenience, not a wire interop proof" (`:78-81`, verified) | No JSON parser; no `proofType`/`composite`/index-node handling |

## 3. Correctness argument

Binary correctness is positional-fold correctness: level-0 leaf is the
txid (raw or `SHA256d(full tx)`), each level's sibling comes from
`nodes[h]` at offset `(index>>h)^1`, duplicates double the working hash
only at valid (odd-slot) positions — exactly the TSC execution
algorithm, delegated to the already-reviewed BUMP reducer
(`bump_validate`: marked-txid-to-slot-0 folding, missing-sibling and
offset-fit rejection). The independent Python oracle in the fixture
generator re-implements the fold positionally and asserts the same roots
(limits in §5.4). What this establishes is *root computation from a
well-formed proof*, not proof *acceptance*: with non-empty nodes the
`target` is never compared to the computed root inside this module.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Closed error taxonomy incl. extension refusals (`tsc_wire.bend:97-106`); exact-consumption parse | JSON has no input contract (emission only) |
| Vectors | Wire suite: published/dup/empty roundtrips, published roots (`702f61bb…`), truncated/trailing/type-2/flag/cap rejects, shape lanes, odd-index combine, genesis singleton (`conformance/fixtures/wire/fixtures.jsonl:44-57,77,102-107`); independent Python oracle with regeneration asserts (`generate_wire_fixtures.py:154-210`, "expected bytes NEVER come from the implementation under test") | Oracle skips target bytes and folds `tx_or_id` as-if-txid: full-tx hashing and target semantics are **not** oracle-covered. No JSON lanes; no retained Node TSC oracle (cited TS fixture set absent from current ts-stack checkout) |
| General proof | Nine closed TSC laws (`LAWS.bend:1987-2021`: dup root, extension rejects, truncations, empty path, cap) + singleton/JSON-wire-order laws (`:11039-11045`) | **No quantified TSC fold law**; general Merkle induction is an open bead per the capability assumption |
| Kernel | Reflexivity proofs (`PROOF.bend:1279-1304`); not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `10/tsc-roundtrip` is `delivered-bounded` with
assumption "the general Merkle-induction proof is bsv-plan-merkle-induction
(open)". Accurate. One doc contradiction found: `LAWS.bend:1982-84` calls
the binary/JSON examples the same proof (correct: display vs wire order)
while `tsc_wire.bend:28-30` calls them different proofs.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No JSON ingestion:** external JSON proofs (`proofType`, `composite`,
   integer index-nodes) cannot be parsed by the library at all; the sole
   JSON evidence is one synthetic emission law. Any JSON-facing consumer
   needs a host parser — direction of conversion is emission-only today.
2. **Extensions refused by design:** tree/composite flags and index
   nodes are valid TSC but rejected (`UnsupportedFlag`/`UnsupportedNodeType`).
3. **Target unbound (except singleton):** a proof with wrong block-hash/
   header/root target still reduces successfully. Binding requires the
   caller to compose `Spv.spv_verify` — no composite entry point exists,
   so this is a caller-discipline boundary, not a type-level one.
4. **Local caps beyond standard:** nodeCount ≤64; JSON decimals <2³²
   (emission). TS reference converter instead caps nodes at 32 and
   requires ≥1 node; Bend parses 0 nodes and rejects only at conversion.
5. Oracle limits (§4): target/full-tx semantics unpinned by independent
   implementation; stale `.scratch/tsc_oracle.py` is buggy (superseded by
   the generator).

## 6. Verdict

**Delivered-bounded binary TSC codec (simple branch proofs).** Binary
parse/serialize, positional folding, duplicate handling, full-tx/txid
forms, canonical varints, exact consumption, and malformed-input rejects
are implemented and pinned against an independent Python oracle +
closed laws — exactly the capability clause's claim. Not delivered: JSON
ingestion, tree/composite/index-node extensions, target-to-header
binding/SPV composition, and any general fold proof. No stronger claim
is supported.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add a composed `tsc → spv_verify` entry point binding computed root to
  the target's header (hash/header/merkleRoot/height), with fixtures.
- Fix the contradictory example comment (`tsc_wire.bend:28-30` vs
  `LAWS.bend:1982-84`); add a JSON-input lane once a parser exists.
