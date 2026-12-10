# BRC-12: Raw Transaction Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0012.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `51d6ee22bd9781a3599b4100fe2b667e38cbfaad96f836efac82b7decdabe079`)
- **Normative dependencies read:** BRC-14 (script bytecode inside payload).
- **Bend modules reviewed:** `pkgs/transactions/tx_bytes.bend`,
  `pkgs/primitives/compactsize.bend`, `pkgs/primitives/cursor.bend`.
- **Review date / mode:** 2026-12-09; inspection only (CompactSize
  canonicality header re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**payload delivered-bounded and
  proof-backed; §Wire Frame Format entirely unimplemented**).

## 1. What the BRC requires

Two layers in one document:

1. **Payload** (lines 13–41): version u32LE ‖ varint(in-count) ‖ inputs
   (prevhash 32B, vout u32LE, varint(scriptlen), script, sequence u32LE) ‖
   varint(out-count) ‖ outputs (value u64LE, varint(scriptlen), script) ‖
   locktime u32LE. VarInts: `<0xfd` 1-byte; `0xfd`+u16LE; `0xfe`+u32LE;
   `0xff`+u64LE (lines 32–37 — note: the pinned text states **no explicit
   minimality MUST**). TXID = SHA256d(entire transaction) (line 41).
2. **Wire Frame Format** (lines 43–109): 44-byte header, all multi-byte
   header ints **big-endian**: magic `0xE3E1F3E8` (receivers MUST reject
   others), protocol version `0x02BF` (informational, not validated),
   frame version `0x01` (unknown MUST be rejected), reserved byte `0x00`,
   TXID in internal byte order, payload-length u32BE, then the raw
   serialized transaction as payload.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Payload field layout | Records mirror spec (`pkgs/transactions/tx_bytes.bend:44-56`); `serialize` (`:291-298`), `serialize_input/output` (`:251-276`) | Serialize does not validate records (caveat `:288-290`) |
| Checked parse, exact consumption | `deserialize_checked`: sequential cursor reads, `Trailing{}` on remainder (`tx_bytes.bend:442-644` per research) | Syntax-only at this boundary (`:40-41`) |
| CompactSize canonical forms | Strict decode: 0xfd-form iff ≥253, 0xfe iff >0xffff, 0xff iff >0xffffffff, else `NonMinimal` (`pkgs/primitives/compactsize.bend:10-15` header verified; gates `:83-176`) | **Stricter than pinned text** (§5.2); legacy `varint.bend` no longer exists (stale comment at `compactsize.bend:17`) |
| Count/script bounds | High-word-zero + fits-remaining-bytes before narrowing, else `TooLong{}` (`tx_bytes.bend:363-423`) | Local policy, not in spec (§5.4) |
| TXID = SHA256d(serialized) | `txid(tx) = Hash.hash256(serialize(tx))` (`tx_bytes.bend:300-301`) | Internal byte order only; display form not produced (`:34-37`) |
| Canonical validity (nonempty, money range, coinbase exception) | Separate boundary `deserialize_transaction` (`tx_bytes.bend:155-227, 660-663`) | `deserialize_checked` accepts zero-in/zero-out (§5.3) |
| Wire Frame Format (44B header) | **Absent** — no frame parser/serializer in `pkgs/` (searched magic/version constants; hits are other BRCs' multicast frames) | §5.1 — unclaimed gap |

## 3. Correctness argument

Payload correctness is exact-consumption parsing over a cursor with
length checks *before* narrowing (counts compared against remaining
bytes in U64 domain — no unary magnitudes, no overflow-then-truncate),
plus canonical CompactSize decoding. The composition `serialize` ∘
`deserialize_checked` is the identity on well-formed records, and the
decoder is *sound*: success implies the independent payload model
(including exact consumption) — both stated as quantified laws (§4).
Minimality rejection is a deliberate strictness layer on top of the
spec's four forms (matching the TS strict reference), labelled LOCAL
POLICY in the law that pins it.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed error taxonomy `BadByte/Truncated/Trailing/NonMinimal/TooLong/Unsupported` (`tx_bytes.bend:58-64`); two-tier boundaries (syntax vs canonical validity) | Frame format has no representation at all |
| Vectors | Wire suite: `raw-mainnet-parse`, `raw-mainnet-txid` (internal-order dSHA256 vs independent generator), count-bound lanes `raw-count-{zero,lomax,hi,fits-exact,fits-minus1}` (`conformance/fixtures/wire/fixtures.jsonl:1-2,12-16`); truncation lane (weak `"-"` expected marker — thin) | No frame-format lanes exist |
| General proof | **Strongest in this series so far:** quantified roundtrip `deserialize_checked(serialize(tx)) == tx ∀tx under wf_tx` (`LAWS.bend:13017-13023`), decoder soundness ∀wire,tx (`:10237-10245`), quantified CompactSize roundtrips + zero-high minimality rejection (`:12947-13982`), quantified trailing rejection (`:13025-13035`); closed boundary vectors for encode/decode at every tier edge (`:820-932, 1770-1792, 9198-9217`) | Laws cover payload only; `wf_tx` preconditions are the caller's |
| Kernel | Proof entries exist for the quantified laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: capability clauses `12/raw-roundtrip`,
`12/compactsize-minimality`, `12/cl-12-count-bounds` are all
`delivered-bounded`, and the release-profile scope is explicitly
"payload decode success and exact consumption" — the frame section is
unclaimed, not misclaimed.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wire Frame Format (§43–109) entirely unimplemented.** No 44-byte
   header parse/serialize, magic/version/reserved rejection, BE length,
   or header-TXID handling exists in Bend. If any consumer speaks this
   framing, it is host code with no Bend evidence. (Unclaimed gap.)
2. **Minimality stricter than pinned text:** spec describes four forms
   without a shortest-form MUST; Bend rejects non-minimal spellings.
   Consensus/TS-aligned and law-labelled LOCAL POLICY — but a
   spec-literal peer sending e.g. `fd fc 00` (=252) would be refused
   here and accepted by a literal reader.
3. **Two acceptance boundaries:** syntax-only `deserialize_checked`
   accepts zero-input/zero-output transactions; canonical validity
   requires the separate `deserialize_transaction`. Callers picking the
   wrong boundary silently accept empty transactions.
4. **Count/script `TooLong` bounds are invented policy** (sound
   necessary conditions; error names not spec-derived).
5. TXID display (byte-reversed hex) form not produced — internal order
   only; adapters must reverse for display.

## 6. Verdict

**Payload: conforms, delivered-bounded with quantified-law support
(roundtrip + soundness + minimality) — the strongest proof tier of any
BRC reviewed so far. Frame format: not implemented and not claimed.**
Strict-minimality and count bounds are deliberate, labelled policy
beyond the pinned text. Quote the claim as payload-only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement the 44-byte frame (`0xE3E1F3E8`, version `0x01` reject,
  reserved-zero, BE length, header TXID) or record it as a permanent
  host-only boundary in `planning/requirements/` for tx_bytes.
- Strengthen the weak truncation fixture marker (`"-"`) to a typed error.
