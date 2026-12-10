# BRC-185: Wallet Substrate Discovery, Selection, and Encrypted Mobile Connections — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0185.md` (577+ lines; status:
  proposed draft, no implementation/security-audit asserted, 10,577)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c90705d9960c3259fd5309d85ef5795d389000128ce7b2edc3efba24dcf9ad23`)
- **Normative dependencies read:** BRC-100 core (all 28 methods mandatory,
  no subset negotiation, 24–30), BRC-325 slice (same module).
- **Bend modules reviewed:** `pkgs/protocols/wallet_discovery.bend`
  (descriptor/selection predicates per research; BRC-155 doc fenced module
  correctly as 185/325). Not public graph beyond module.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded descriptor/selection-shape PASS; all runtime incl. mandatory mobile Noise §§8–10 absent — spec status itself unimplemented**).

## 1. What the BRC requires

§1 §§1–12 normative; complete BRC-100 core mandatory, MUST NOT subset/
add params/fields (22–30); full vs BRC-100 originator distinguished (45).
§2 Discovery/controller/chooser outside core SDK; controller returns
complete WalletInterface (55–71); ConnectionRequest/Provider/Bound shapes
modes automatic/ask/explicit (76–94); JS registration rules (96);
concurrent first calls share resolution (98); explicit never opens chooser
(100). §3 Discovery noninteractive MUST NOT sign/balance/unlock/permission
(106); descriptor v1 exact, UUIDv4, name 1–80 label 0–80 vendor rev-domain
1–253, 32B continuityKey, 1–32 endpoint ids (110–121); Ed25519 over
JCS{origin,challenge,descriptor} ≤16384B (127–133); merge only proven same
(instanceId,continuityKey) (135); legacy unverified (137); icon profile
(145–157). §4 Ports 3301 bin/3321 JSON/2121 HTTPS ascending exclusive bind
(171–179); GET `/.well-known/brc-wallet` (181); loopback+Host/Origin (183);
scan offsets 0–63 ≤16 concurrent 1000ms MUST NOT stop first gap (185);
blocked≠absent (187); connect proof+epoch (191); RPC POST headers mismatch
412 PROVIDER_CHANGED no fallback replay (193–197); extension events no CWI
overwrite (201–205); XDM/RN envelopes (209–217). §5 Selection explicit→ask→
account-change→remembered→embedded→single→chooser (221–239); neutral
chooser equal prominence sorted (245); lock≠absence (247); memory scoped
store only id/continuity/instance/mode/locator (249). §6 Immutable epoch;
account-change invalidates pre-call (273–275); rebinding fresh proof+notify+
fresh epoch no replay (277–279); switching rules; ConnectionError +
delivery not-sent/unknown (281–298). §8 Mobile MUST E2E Noise_NNpsk0_
25519_ChaChaPoly_SHA256, reject zero DH, no plaintext fallback (316);
PSK erasure (318); URI `brc-wallet://pair#<b64url(JCS(offer))>` ≤4096B
expiry≤300s (333–356); confirmation code both-endpoint APPROVE pre-dispatch
(366–373). §§9–10 Relay sessions/WS attach, prologue JCS, 49B handshake,
record `0x02‖seq‖ct` with AD, fragmentation ACK/HELLO/APPROVE/REQ/RESP/FAIL,
≤64MiB ≥16 outstanding, seq-dedup/gap/ACK retransmit at-most-once, revocation
(401–483). §§11–12 Report + independent review MUST precede production
claim (497–519); legacy preserve no downgrade (523–529).

## 2. Bend implementation map

| Requirement | Bend disposition (`wallet_discovery.bend`) | Notes |
|---|---|---|
| Descriptor shape | Closed endpoint types (`:155-185`); `HandshakeDescriptor{...}` (`:187-188`); decide chain (`:548-614`): v1, UUIDv4, 32B continuity/challenge, name/label/vendor bounds, endpoints 1–32 (`:204-482` per research) | Shape exact, JCS/Ed25519 **not verified** (header `:27-34`) |
| Selection shape | Modes automatic/ask/explicit (`:239-245`); decide accepts auto/ask, explicit needs provider, rejects empty ctx/originator (`:258-417`) | Record validation ≠ §5 policy (no candidates/memory/chooser) |
| BRC-325 slice | Granted→probe etc (`:310-429`) | Adjacent profile, distinct |
| Ports | Reachability/permission/storage/sig-verify `Unavailable` (`:329-339`) | Runtime typed out |
| Ports/scan/well-known/RPC/extensions/controller/epoch-lifecycle/icon | **Absent** (ledger GAP icon `:26`) | Discovery runtime missing |
| §§8–10 Mobile Noise/relay/fragmentation | **Entirely absent:** no pairing URI/offer, Noise, relay, ACK/replay, revocation | Mandatory-for-claimants profile missing |

## 3. Correctness argument

Descriptor/selection predicates correctly enforce bounds/classes
(version, UUIDs, lengths, endpoint counts, mode requirements) as pure
records. Conformance-critical properties — signed-descriptor verification,
exclusive bind/scan discipline, epoch invalidation, provider-change
detection, Noise confidentiality/at-most-once dispatch — have no code;
capability assumption relabeling mobile as "adapter" doesn't satisfy a
spec whose mobile profile is mandatory for claiming implementations (49,316).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed descriptor/selection records | No transport/session types |
| Vectors | 12 handshake (§3) + 4 BRC-325 + 7 selection lanes (spec-section oracles) | Shape predicates |
| General proof | Closed matched/version/instance/browser/explicit-missing laws (`LAWS.bend:7710-7725`) | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `185/…` ("selection/handshake record validation;
no method negotiation", `delivered-bounded`; assumption mobile/relay
adapter) accurate for shape slice. Ledgerloopback/legacy ADAPTER/GAP.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Runtime absent** (main bound, §2): origin serialization, JCS+Ed25519, port bind/scan, well-known/connect/RPC, XDM/RN, controller/chooser/memory/switching, wrapper composition.
2. **Mobile §§8–10 absent** — Noise/relay/fragmentation/ACK/revocation entirely; deferral-as-adapter ≠ conformance for mandatory profile.
3. Host: HTTP/WS servers, DOM extension, QR pairing UX, storage, clocks.
4. Spec status (10,577) itself asserts no implementation — Bend slice proportionate, claim must stay shape-scoped.

## 6. Verdict

**Bounded descriptor/selection-shape PASS; BRC-185 conformance NOT
delivered.** Encrypted mobile wholly absent. Cite shape lanes only;
never substrate-discovery conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- If substrate required: adapter discovery/scanning + controller composition; Noise relay as separate scoped crypto work with §8 vectors.
