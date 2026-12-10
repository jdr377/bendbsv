# BRC-142: Multicast Transaction Bundle Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0142.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ff5b8dee312130cb483decc1eddd267dc10099d0011ec76a3cdafd4494ec7a68`)
- **Normative dependencies read:** BRC-124 (explicitly *not* layout-
  compatible, 36–40), BRC-30 EF member variant, BRC-129 shard groups.
- **Bend modules reviewed:** `pkgs/protocols/multicast_data.bend`
  (`parse_bundle_frame :946`, `mc142_frame_decision :1359` — verified).
  Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded codec delivered; capability text stale; coalescing transport absent**).

## 1. What the BRC requires

66B header FrameVer `0x08`: Magic@0 Flags@7 (bit0 TxIDsPresent,
bits1–7 reserved 0), SubtreeID@8, HashKey@40, SeqNum@48, GroupIdx@56,
ShardBits@58 (1–12; 0=unset MUST NOT read as width), Reserved@59,
TxCount@60, PayloadLen@62, members@66 (42–56). Member: TxLen u16BE +
optional 32B TxID (flag only) + BRC-12 raw or BRC-30 EF (58–90). Every
member group must equal GroupIdx at ShardBits — *encoder invariant, not
decoder-enforced* (94–99,160). Parsers read to PayloadLen; TxCount
cross-check (89–90). Coalesce/decoalesce, bundle retransmission,
re-bucketing on ShardBits change (113–149); error table (151–161).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_data.bend`) | Notes |
|---|---|---|
| Header/members | Header cites 142 (`:14-34`); `parse_bundle_frame :946` (verified); decision `mc142_frame_decision :1359` (verified) | Members deserialized raw/EF |
| TxID binding (stricter) | `verify_mc142_bundle_frame:1803` recomputes canonical TxIDs (raw SHA256d/EF de-extended) vs carried (`:1562-1606`) — **fixture decision does not bind** | Split-strength (named in claim) |
| GroupIdx equality | Not checked — matches spec encoder-invariant allowance (94–99) | Correct non-enforcement |
| Coalesce/MTU/re-bucket/SeqNum/NACK/HashKey | Absent host duties (`:53-66`) | Transport layer missing |
| Ceiling | Local 16MiB payload (`:320`); spec none (u16-delimited members) | Local policy |

## 3. Correctness argument

Bundle framing + member deserialization and the opt-in TxID-binding
verifier are correct for parsed inputs. Framing acceptance alone
doesn't bind carried TxIDs (only verifier does) — same two-strength
pattern as 124/128/149 documents.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed BundleFrame + gates | No coalescing state |
| Vectors | 12 `mc142-*` lanes; capability cites 4 + EF-count clause; verified runner 3 lanes uncited | Spec-section oracles |
| General proof | Cited laws generic `u32_le_eq/lt` — **no bundle-specific law** in closed section (`LAWS.bend:8865-8917` covers 124/128/149 helpers) | Citation defect |
| Kernel | Not re-run here; `wire_compatible:false` recorded | Inspection-level verdict only |

Repo cross-check (**stale clause**): capability title "Shard Group
Announcements" ≠ spec; assumption "no payload validation beyond bounds"
false — members *are* deserialized and verifier binds TxIDs. Rewrite
clause/assumption to credit shipped behavior.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Coalescing transport absent** (main bound): packing/MTU, re-bucketing, gap/NACK, stamping host-side.
2. Framing-vs-verify split (§2) — name tier in claims; group-equality is encoder duty by spec.
3. Local 16MiB ceiling unlabelled vs spec silence.

## 6. Verdict

**Bounded codec delivered, capability text stale.** Bundle framing +
member validation correct; coalescing transport absent. Refresh
clause/assumption + bundle-specific laws; credit verifier tier.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rewrite clause 142 (title/assumption); add bundle-specific closed laws; cite verified lanes.
