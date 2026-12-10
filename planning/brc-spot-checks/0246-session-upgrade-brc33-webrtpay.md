# BRC-246: Session Upgrade — BRC-33 Messages over WebRTPay — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0246.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8134fbc87fb80a5d825d2744985cb055092867038204eab2855d883e9abf31ae`.
  Reuses webrtpay/1 unchanged + messages purpose/device/session frames, 9,17.)
- **Normative dependencies read:** BRC-33 relay (doc 0033 substrate),
  webrtpay/1 signalling (external protocol — dial/timeouts/ICE host duties).
- **Bend modules reviewed:** session section of
  `pkgs/protocols/relay.bend` (`brc246_device_ok :1153` — verified;
  purpose/session/dial `:1135-1520` per research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded structural contract + vectors as claimed; live session transport absent, error/bye outside gate**).

## 1. What the BRC requires

Reuse webrtpay/1 signalling/presence/framing/handshake; add messages
purpose, device addressing, msg/ack frames (9,17). Endpoint identity+device
1–128 [A-Za-z0-9._-]; installs sharing identity MUST differ device; SHOULD
NOT derive device from key/hardware (40). Signalling purpose="messages";
fromDevice/toDevice; toDevice MUST when to=from and every ring/answer/reject,
MAY empty knock/offer another identity (44–48). Messagebox-carrier signals in
box webrtpay_messages never webrtpay_signals; relay carrier unchanged (48).
Receiver ignore own+own-device; ignore other-device addressed MUST NOT ack
on box; ack every other processed (50–54). Shared-box applies w/o channel (56).
Dial webrtpay knock/ring/offer/answer presence/dial timeouts; peer_unreachable/
timeout/rejected fallback messagebox; polling adds interval both timeouts;
polling reads signalling ≥2.5s receiving/1s dialing (60–62). SHOULD ring/answer
only known identities+own installs else reject not_receiving/silence; intake
limits webrtpay §7.6 (64). ≤1 messages session/pair; simultaneous dials lower
identityKey+"\n"+device keeps dial (66). Frames {t:"msg",id,body}/{t:"ack",id}
plus error/bye; other t protocol error (70–77). Receiver MUST pass body same
ingest as box message from handshake identity ack only post-ingest-accept;
msg ≤256KiB; no ack 1s⇒close resend box ingest tolerate duplicates (79–82).
Ends channel close/ICE fail/bye; SHOULD 10min idle close; MUST lock/account
switch close (86).

## 2. Bend implementation map

Header purpose/device/frames/tiebreak; NOT network/storage/sockets/state,
ports Unavailable (`relay.bend:63-74`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Device grammar | `brc246_device_ok :1153` (verified) 1..128 charset (`:1153-1155`) | Exact |
| Purpose | `brc246_purpose_ok` =="messages" (`:1157-1159`); decisions BadDevice/BadSignalling (`:1168-1179`) | Discriminant only |
| Session id | 1..64 printable 33–126 (`:613-622,1135-1136`) | Spec chars — printable restriction local stricter |
| Dial tiebreak | `brc246_dial_before` identity-then-device bytewise (`:1208-1220`) | §66 exact |
| Frames | t∈{msg,ack} gate (`:1519-1520`); msg opaque ≤262144 empty allowed boundary (`:1497-1499`); ack empty body (`:1471-1488`) | **Deviation:** spec error/bye frames (77) rejected by gate (fixture bye→rejected) — adapter must route outside |
| Envelope device rules/box selection/ack suppression | Absent (no signalling envelope parse) | §44–56 host-side |
| Transport/presence/timeouts/polling/Known-identity/intake/one-session/ingest-ack/lifecycle | Absent ports (`:1530-1543` all RelayUnavailable) | Session runtime host-side |

## 3. Correctness argument

Record predicates exact: charset/length gates, purpose equality, id bounds,
body caps, ack-emptiness, deterministic tiebreak order (total order on
identity‖device). Session *liveness* properties (one-session, timeouts,
fallback, ack-after-ingest, dedup) are sequencing over transport Bend
cannot observe — decisions prove frame shape, not session correctness.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed device/purpose/session/dial decisions | No transport/session types |
| Vectors | 16 lanes purpose ok/payment-reject, device ok/long/bad-char, session msg/ack/bad-t/id-long/ack-body/empty-id, dial lower/same/not-before/equal/id-longer — hand-pinned BRC oracles (generator `:13-15`) | Recorded, not re-run here |
| General proof | Closed device/dial/port laws (`LAWS.bend:9459-9484`); no purpose/session-message law, no quantified theorem | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `246/…` ("session messages and dial order records",
`delivered-bounded`; assumption live transport adapter) accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Transport absent** (main bound, §2): WebRTC/ICE/STUN/TURN, handshakes, box selection, envelope rules, admission/intake, one-session enforcement, presence/dial/poll/ack/idle clocks, BRC-78/box ingest+dedup, device generation/persistence, lock teardown — all host duties per spec.
2. **error/bye narrowing** (§2) — route in adapter or widen gate.
3. Printable-id stricter (§2) — label local.

## 6. Verdict

**Delivered-bounded structural contract + vectors, as capability record
states. Not a live session implementation; error/bye explicitly outside
Bend gate.** Cite record lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Widen session gate to error/bye frames (typed) or document adapter routing at API.
- Add purpose/session decision laws.
