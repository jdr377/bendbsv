# BRC-149: Multicast BEEF Object Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0149.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `38eb85e11fcb2f2df1ffaf0195ba5dd079b2e388d7b5e1ed9a32ac83534826ed`)
- **Normative dependencies read:** BRC-124 layout, BRC-130 fragmentation
  (OrigFrameVer `0x09` keying), BRC-148 BEEF plane (fabric-never-parses).
- **Bend modules reviewed:** `pkgs/protocols/multicast_data.bend`
  (`parse_beef_frame :1042`, `verify_mc149_beef_frame :2032` — verified).
  Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded codec delivered incl. opt-in verification; ingress/transport host-side; multiple citation misfiles to fix**).

## 1. What the BRC requires

Three forms. (1) FrameVer `0x09` 92B layout: DeliverCount@7 (0=legacy→1,
ingress-set never publisher), ContentID@8=SHA256d(payload-as-carried),
HashKey@40, SeqNum@48, TopicID@56=SHA256(first topic), PayloadLen@88,
payload submission-record verbatim or bare object (41–57); version words
`0100BEEF/0200BEEF/01010101` (59–74); fragmentation 130 Orig `0x09`
keyed `(ContentID,TopicID)` (76–87). (2) Submission record: `0xBEEF`
tag, RecordVer 0x01, TopicCount 1..15, NameLen 1..64, ObjectLen≥1;
TopicID MUST hash first topic; malformed ⇒ close connection (89–110);
DeliverCount ingress rules (112–139); shared-port detection (141–154).
(3) Delivery record: TopicID32 ∥ PayloadLen-u32BE≥1 ∥ payload (156–177).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_data.bend`) | Notes |
|---|---|---|
| Frame parse | Header cites 149 (`:14-51`); `parse_beef_frame :1042` (verified); decisions `mc149_frame_decision:1428`, content-id `:1448`, delivery `:1503` | Three forms parsed |
| Verified layer (opt-in) | `verify_mc149_beef_frame :2032` (verified): ContentID==SHA256d, TopicID==SHA256(first), DeliverCount≤TopicCount, checked BEEF V1/V2/Atomic parse (`:1806-2030`) | Framing decision does **not** verify ContentID (documented `:45-48`) |
| Fragment carriage | Orig `0x09` admitted in fragments (`multicast_fragments.bend:22-27`) | Keying host-side |
| Ingress policy (DeliverCount overwrite/=1 open, size bound), shared-port/TCP, election/retransmit | Absent host duties (`:53-66`) | Transport missing |
| Verifier BEEF-parse vs fabric stance | Opt-in verification parses BEEF (beyond 148 fabric-never-parses) — fine as verification tier, must not claim as framing behavior | Tier naming required |
| Ceiling | Generic local 16MiB; spec operator-bound | Local policy |

## 3. Correctness argument

Frame/record grammars and opt-in bindings (ContentID/TopicID/DeliverCount
bounds + checked BEEF parse) are correct when verifier invoked. Framing
acceptance alone proves none of the bindings (separate decisions) —
same 142/143/144 split-strength pattern.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed BeefObjectFrame/records + decisions | No ingress state |
| Vectors | 18 `mc149-*` lanes (records/version/topics/deliver/content-id/delivery) capability cites 5; verified runner 6 uncited | Spec-section oracles |
| General proof | Closed version-word laws here (`LAWS.bend:8901-8908`); **misfiled:** `take_eq` laws cited under 124 but semantic use is 149 tag check (`is_submission_record :1045-1046`); `ef_marker_ok` under 124 is 128's (paired reject correctly under 128) | Rebind both |
| Kernel | Not re-run here | Inspection-level verdict only |

Repo cross-check: clause `149/…` title ≠ spec; "count of tables" wording
doesn't describe submission grammar — rewrite clause. Codec ahead of citations.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Ingress/transport absent** (main bound): DeliverCount policy, connection-close on malformed, shared-port detection, reassembly, election filtering host-side.
2. Framing-vs-verify split (§2) — name tier in claims.
3. Citation misfiles (§4): take_eq 124→149, ef_marker_ok 124→128 (also fixes 124 doc follow-ups).

## 6. Verdict

**Bounded codec delivered (frame + both records + opt-in
ContentID/BEEF verification).** Fix citations (move take_eq/ef_marker
laws), rewrite clause/titles to name actual grammar; ingress/transport
remain host duties.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind laws per §4 (also closes 0124/0128 follow-ups); cite verified lanes under 149.
