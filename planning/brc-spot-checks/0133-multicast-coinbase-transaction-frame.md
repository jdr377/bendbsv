# BRC-133: Multicast Coinbase Transaction Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0133.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `0500c89d172795c1833007055c026de5a1a74a5ea585fad9717c80e8f962d131`)
- **Normative dependencies read:** BRC-131 (MsgType `0x02` home,
  inline-coinbase supersession §2), BRC-129 (`0xFFF8` virtual flow).
- **Bend modules reviewed:** `pkgs/protocols/multicast_anchors.bend`
  (`parse_coinbase_frame :567`, `verify_coinbase_frame :855` — verified).
  Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**BOUNDED-DECODE for deprecated reserved profile; drop-gate host policy; stale cross-spec text**).

## 1. What the BRC requires

**Not** a new frame version: BRC-131 FrameVer `0x04` MsgType `0x02`,
ContentID=`SHA256d(raw coinbase)`, HashKey
`XXH64(sender∥0xFFF8∥zeros)`, LayoutPad32 zero, PayloadLen@88, raw
BRC-12 coinbase (83–99). Status deprecated deliberately retained: never
produced, dropped by default gate, number/MsgType/`0xFFF8` reserved
(15–36). Egress `FF0E::B:FFFE` (SSM `FF3E::`), virtual flow never an
address (63–79,106–117).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_anchors.bend`) | Notes |
|---|---|---|
| Discriminant | FrameVer 4 (`:549`), MsgType pin 2 (`:333,533`), LayoutPad32 zero (`:340-354`); `parse_coinbase_frame :567` (verified) | Exact pinning |
| Payload/ContentID | Framing via `deserialize_checked` (`:765`); opt-in `ContentID==SHA256d(payload)` (`:775-778`); `verify_coinbase_frame :855` (verified) tx-parse+hash gate | Two strengths (framing vs verified) |
| Deprecated drop-gate | **Not encoded:** codec accepts `0x02` (valid lane) — correct for retained decoding (29–36); production/gating host policy (header `:28-30`) | Spec-conformant decode posture |
| Cross-spec text | 133 says announce carries `CoinbaseTxID` in payload (121–125) — superseded by 131 inline model (178–181); Bend follows inline, no ordering implementation | Stale spec text, noted |
| Egress/flow/NACK | Host duties | |

## 3. Correctness argument

Wire pinning is exact and opt-in hash binding is correct when invoked.
Acceptance at framing tier proves discriminant/shape only — neither
ContentID nor drop-policy. That split matches spec's reserved-deprecated
status: decode retained, production forbidden, gating is policy layer.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed CoinbaseRaw + gates | No gate/policy types |
| Vectors | 13 contract lanes (deprecated-retained provenance, non-palindromic hashes) + 2/14 verified lanes | Recorded, not re-run here |
| General proof | Closed MsgType ok/reject (`LAWS.bend:9066-9085` "no universal claim"); no quantified law | Single-input pins |
| Kernel | Corpus pass recorded; per-BRC `kernel_checked:false`; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `133/…` ("discriminant pinned; magic/reserved
rejected", `delivered-bounded`; assumption "coinbase verification is
script-engine territory") contradicts verified tx+hash layer (`:855`) —
script *execution* out of scope, tx/hash verification in scope. Refresh.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Drop-by-default gate host policy** (main boundary) — never produce on wire.
2. Framing acceptance ≠ ContentID proof (opt-in verify named separately).
3. Stale cross-spec announce text (§2) — follow 131 model.
4. Host: flow separation, group egress, NACK.

## 6. Verdict

**BOUNDED-DECODE delivered for deprecated reserved profile; not
whole-BRC conformant (and not producible per spec).** Wire pinning +
opt-in hash check evidenced; gate/production duties host policy.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh capability assumption (tx+hash verified here; script execution host).
