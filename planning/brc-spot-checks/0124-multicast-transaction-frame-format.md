# BRC-124: Multicast Transaction Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0124.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `5c6e5972f83a3203fb3e658a64667ab9b05498efe8933374420bd943542b2629`)
- **Normative dependencies read:** BRC-12 (payload), BRC-82/129
  (addressing deferred to 129), BRC-128 (EF variant, doc 0128).
- **Bend modules reviewed:** `pkgs/protocols/multicast_data.bend`
  (`parse_data_frame :728`, `mc124_frame_decision :1323`,
  `verify_mc124_tx_frame :1533` — verified). Not in public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded codec delivered; transport/stamping/legacy absent; citation misfiles**).

## 1. What the BRC requires

92-byte header, BE (29): Magic `0xE3E1F3E8`@0 (35,50); ProtoVer
`0x02BF`@4 informational, receivers don't validate (36,54); FrameVer
`0x02`@6 any other rejected (37,58); Reserved `0x00`@7 (38,62); TXID
32B@8; HashKey 8B@40 XXH64(senderIPv6∥groupIdx∥subtreeID), 0=unstamped
(40,68–78); SeqNum 8B@48, 0=unstamped (41,80–86); SubtreeID 32B@56
(42,88–90); PayloadLen u32BE@88 (43,92–94); BRC-12 raw payload@92
(44,96–98). Max payload application-determined (94). Legacy 44B
FrameVer `0x01` variant (111–123); TCP concatenated reader (125–134).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_data.bend`) | Notes |
|---|---|---|
| Magic/FrameVer/Reserved | Magic `[227,225,243,232]` (`:482`); FrameVer `==2` (`:630`); reserved `==0` (`:610`) | ProtoVer read unchecked (`:483`) — matches spec |
| Field reads/payload | TXID/HashKey/SeqNum/SubtreeID/PayloadLen (`:505-594`); payload `read_payload` (`:319,:460`); fixed decision deser BRC-12 (`:1314-1324`) | `mc124_frame_decision :1323` (verified) |
| TXID↔payload binding | Stricter `verify_mc124_tx_frame :1533` (verified) checks TXID==SHA256d(payload) (`:1517-1534`) — **not used by fixture decision** | Two strengths again |
| HashKey XXH64 stamping, SeqNum gap tracking | **Absent** (`:53-56` header) | Host duties |
| Legacy `0x01`, TCP stream reader, reassembly | **Absent** (rejects ≠2) | |
| Exact length | **Absent:** trailing bytes after payload ignored (`:572`) | Datagram-length permissiveness |
| Payload ceiling | Local 16 MiB (`:320`) vs spec none; siblings 128 MiB — inconsistency (0082 doc) | Labelled local policy |

## 3. Correctness argument

Header boundary parsing is correct field-for-field (offsets, BE widths,
reject classes for magic/ver/reserved/truncation), and ProtoVer
non-validation matches spec exactly. Correctness stops at the codec
boundary: no stamping/gap/transport semantics exist to argue, and the
fixture decision doesn't even bind TXID to payload (stricter verifier
exists unwired into decision).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed DataFrame + closed errors | No transport/state types |
| Vectors | 8 `mc124-*` lanes, oracle "BRC-124 Header+Payload" (`multicast-data/...:1-8`); capability cites only 4/8 | ProtoVer/bad-tag/payload lanes uncredited |
| General proof | Cited laws closed + **misfiled**: `take_eq` tests BRC-149 helper, `ef_marker_ok` is BRC-128 predicate (`LAWS.bend:8883-8893`); genuine quantified byte-domain law on `verify_mc124_tx_frame` uncited (`:15549-15552`) | Citation defect, not code defect |
| Kernel | `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `124/cl-124-frame` ("headers/widths/reserved
pinned; truncation/wrong-tag rejects", `delivered-bounded`; assumption:
delivery/reassembly host) accurate for codec slice. Title in registry
("Data Plain Frames") ≠ spec title.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Transport layer absent:** stamping, gap tracking, TCP reader, reassembly, legacy compat.
2. **Trailing-bytes permissiveness** (§2) + TXID-binding only in stricter unwired verifier.
3. **Ceiling inconsistency** 16MiB here vs 128MiB siblings (local policy).
4. **Law misfiles** (§4): rebind ef_marker→128, take_eq→149, cite quantified law here.
5. Host: sockets, relay, dedup/gap state, addressing (129).

## 6. Verdict

**Bounded codec delivered** — 92-byte header + BRC-12 payload boundary
correctly parsed; `delivered-bounded` defensible for that slice only,
not transport/stamping/gap-tracking/legacy. Fix law citations.

## 7. Suggested follow-ups (separate tasks, not done here)

- Enforce exact datagram length; route fixture decision through TXID-binding verifier or document split.
- Harmonize payload ceilings across multicast modules as labelled local policy.
