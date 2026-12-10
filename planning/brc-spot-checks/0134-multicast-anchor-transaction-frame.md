# BRC-134: Multicast Anchor Transaction Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0134.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `88d061c78790fe2be1fd181019e03dd3a6adb83b5a5caa52d7d10ce400ed533e`)
- **Normative dependencies read:** BRC-124 layout, BRC-129 (`0xFFF9`
  virtual GroupAnchorFlow).
- **Bend modules reviewed:** `pkgs/protocols/multicast_anchors.bend`
  (`parse_anchor_frame :475`, `verify_anchor_frame :829` — verified).
  Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**BOUNDED-DELIVERED framing + opt-in TxID; anchor semantics/policy host-side**).

## 1. What the BRC requires

92B BRC-124-layout header, FrameVer `0x06`, Reserved byte7 `0x00`,
TxID=`SHA256d(anchor tx)` internal@8–39, HashKey
`XXH64(sender∥0xFFF9∥zeros)` (virtual, never address), LayoutPad32 zero,
PayloadLen@88, raw serialised anchor tx (69–90,97–101,112–114). Egress
`FF0E::B:FFFE`/SSM `FF3E::B:FFFE`, broader user-submitted sources
(44–61). Anchor = first tx of dependent chain (7–11) — chain semantics
are policy, not frame syntax.

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_anchors.bend`) | Notes |
|---|---|---|
| Header | FrameVer 6 (`:457`), Reserved byte 0 (`:441`), shared pad-zero (`:354`); `parse_anchor_frame :475` (verified) | TxID carried opaque at framing tier (`:21-24`) |
| Payload | Framing decision exact tx parse (`:711-721`) | Raw-tx parse only |
| TxID binding (opt-in) | `mc134_txid_decision` TxID==SHA256d(payload) (`:737-747`); `verify_anchor_frame :829` (verified) parse+hash (`:813-818`) | Framing acceptance ≠ binding |
| Anchor/chain semantics | **Absent:** no chain-root check (anchor definition is policy) | Host duty |
| Egress/flow/sources/NACK | Host duties (`:57-59`; 58–61,105–106) | |
| Trailing tolerance | Fixture `:14` tolerates trailing bytes — house rule, not spec text (generator `:169-171`) | Labelled local |

## 3. Correctness argument

Framing gates (ver/reserved/pad/exact tx parse) are exact; TxID binding
is correct when opt-in verifier invoked. Anchor *semantics* (first-tx-
of-chain, source legitimacy) are outside frame layer by spec design —
no code claims them.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed AnchorRaw + gates | No chain/policy types |
| Vectors | 14 contract lanes (reversed-digest pin, trailing-tolerated) + 4/14 verified (valid/hash-mismatch/bad-tx/nonbyte) | Recorded, not re-run here |
| General proof | Closed reserved/error-tag vectors (`LAWS.bend:9075-9115`); no quantified law | Single-input pins |
| Kernel | Corpus pass recorded; per-BRC `kernel_checked:false`; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `134/…` ("txid presence/selection discriminant
pinned", `delivered-bounded`; assumption anchoring policy host-side)
accurate, provided framing-vs-verified split named.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Anchor policy/addressing/reliability host-side** (main bound).
2. Trailing-tolerance house rule (§2) — spec-silent, label provenance.
3. HashKey `0xFFF9` identity/egress/SSM source set host duties.

## 6. Verdict

**BOUNDED-DELIVERED, not whole-BRC conformant.** Framing + opt-in TxID
verification evidenced; anchor policy, addressing, reliability host duties.

## 7. Suggested follow-ups (separate tasks, not done here)

- Label trailing-tolerance as local policy in ledger (shared with 124/126/127 length fixes).
