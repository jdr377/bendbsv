# BRC-22: Overlay Network Data Synchronization — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0022.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c0a3bf23e7a32a43f67a5e0358706656e2afe75f5693b38f7c4af82db0739759`.
  Historical JSON/BRC-8 framing deprecated (lines 19–26); current form
  POST `/submit` octet-stream BEEF + `X-Topics` header.)
- **Normative dependencies read:** BRC-62/95 (BEEF bodies), BRC-87
  (`tm_` topic grammar), BRC-88/136 (adjacent sync in same modules —
  not BRC-22 itself).
- **Bend modules reviewed:** `pkgs/protocols/overlay_core.bend`
  (framing/admittance), `overlay_validate.bend` (SPV-bound transition),
  `overlay_adverts.bend` (names/SHIP), `overlay_sync.bend` (BRC-88/136).
  None are in the public `library.bend` graph; no IO anywhere.
- **Review date / mode:** 2026-12-09; inspection only (framing/verify
  entry points re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**bounded framing + transition
  boundary; not a node/endpoint implementation**).

## 1. What the BRC requires

Submit BEEF + topic names, receive per-topic newly-admitted outputs and
retained historical inputs (line 7). Framing (lines 34–47): body =
BEEF with `Content-Type: application/octet-stream`; `X-Topics` JSON-array
header; optional `x-includes-off-chain-values: true` → body =
`VarInt(beefLen) ‖ beef ‖ offChainBytes`; topic names "expected" to begin
`tm_`. Processing (lines 51–76): (1) parse/validate BEEF; (2) if node
hosts none of the topics → early response admitting nothing; (3) verify
per node policy/SPV stack; (4) per topic: check inputs already in
overlay, determine newly admitted/retained/removed coins, update
tracking, notify lookup services if BRC-24 implemented; (5) return JSON
per topic `{outputsToAdmit, coinsToRetain, coinsRemoved?}`; (6) notify
peers per operator arrangements. Auth/payment MAY be layered (line 78).
Duty: expose POST `/submit`, preserve ancestry for BRC-64 (line 122).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Body forms (plain / length-prefixed+off-chain) | `SubmitBody{PlainBeef,LengthPrefixedBeef}`, `submit_body` (`overlay_core.bend:171-173, 287-292`, verified); CompactSize length decode, BEEF magic required (`:205-263`) | `includes_offchain` bool is caller-supplied (header is host) |
| `tm_` topics | Full BRC-87 validation (`overlay_adverts.bend:275-321` via `topics_ok`, `overlay_core.bend:294-311`) | **Stronger** than spec's "expected `tm_`" |
| Step 5 admittance shape | `TopicAdmittance{topic, outputs_admit, coins_retain, coins_removed}` (`overlay_core.bend:175-176`); dup-index rejection per array (`:320-365`) | `coinsRemoved` always-present list (`Nil`=empty); JSON encoding host |
| Steps 1+3 verify (SPV/policy) | `verify_submission` → `Package.verify_atomic_spv`/`verify_beef_spv`, requires `FullSpvVerified` (`overlay_validate.bend:286-295`, verified) | Only if caller uses this path — core framing alone checks magic+bytes |
| Step 4 transition (admit/retain/remove, spent marking) | `apply_live_transition`: binds verified id = event id = subject, hosted = decision topic, index fits, coin-set invariants (dedup, live∩spent=∅, retained⊆spent), coinbase retain/remove rejected (`overlay_validate.bend:149-313`) | **Single hosted topic only**; eligibility *decision* is host-supplied `TopicDecision` (`:170-171, 303-304`) |
| Step 2 early response, multi-topic loop, lookup notification, peer notification (step 6) | **Absent/ports:** no hosted-set check anywhere; `overlay_deliver_availability = OverlayUnavailable` (`overlay_core.bend:687-688`) | Host duties |
| HTTP endpoint, `X-Topics` JSON decode, JSON ack | **Absent** — `topics_ok` takes pre-decoded `List<String>`; module header/ledger: HTTP and JSON are adapters (`overlay-core.md:33,36`) | No unified `/submit` handler; caller must wire framing→SPV→decision→transition→ack |
| Adjacent (not BRC-22) | BRC-88 SHIP signed admission (`overlay_sync.bend:686-689` → `overlay_adverts.bend:968-976`, real ECDSA PushDrop verification, public-self profile unsupported `:925`); BRC-136 TBA/BASM sync (`overlay_sync.bend:315-909`, reconcile port unavailable `:907-909`) | Real crypto, separate BRCs |

## 3. Correctness argument

Two layers: (a) *framing* — length-prefixed split must consume exactly a
checked CompactSize length + BEEF magic (V1/V2/Atomic), plain path
requires whole-body byte domain; (b) *transition* — given an
SPV-verified package id and a host topic decision, Bend applies it
consistently: subject/topic/index bindings, no duplicate or
live-or-spent revival on admit, retain only spent non-coinbase coins,
consumed coins leave the live set. The composition (a)→(b)→ack is never
assembled in Bend, and the eligibility decision itself (which outputs
belong to the topic) is host policy by design.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `SubmitBody`/`TopicAdmittance`/`TopicDecision`; unavailable ports for admit/lookup/deliver (`overlay_core.bend:681-688`) | No HTTP/JSON representation |
| Vectors | Contract suite 25 lanes (framing/admittance/lookup shapes, ports→unavailable) with **stub BEEF inputs** (`beef_stub` magic-level, `overlay_core_contract_runner.bend:30-31`); compiled stronger lanes (runtime-registered, not cited for BRC-22): `verified_lookup.mjs` submit cases with real SPV vectors, `topic_state` (20 ids) + `live_positions` (13) transition suites | Cited capability evidence binds only stub-level lanes; stronger compiled evidence exists uncited |
| General proof | Closed laws: topics ok/reject, admit dup/distinct, magic/not-beef, port-unavailable (`LAWS.bend:5541-5571`); quantified: plain-path nonbyte rejection ∀tail (`:5565-5567`), unknown-retention ∀point (`:10867-10869`) | **No quantified law for `apply_live_transition` or length-prefixed byte-domain** (plain path only is quantified) |
| Kernel | Reflexivity proofs exist but manifest credits `kernel_checked: false`, `kernel_refs: 0` | Inspection-level verdict only |

Repo cross-check: clause `22/overlay-submit-topic-validation` is
`delivered-bounded` ("BEEF magic, tm_ naming, duplicate rejection,
byte-domain bounds"; assumption: HTTP + persistent storage host). The
clause text matches the stub-level evidence actually bound; the stronger
compiled lanes are not cited for BRC-22.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No node/endpoint:** HTTP, headers/JSON, hosted-topic routing +
   step-2 early response, multi-topic loop, lookup notification, peer
   notification, persistence/atomic commit — all host.
2. **No composition:** framing, SPV, decision, transition, ack must be
   wired by the caller; core framing alone proves magic+bytes only.
3. **Length-prefixed byte-domain hole:** plain path checks whole-body
   octets; length-prefixed path checks only prefix+magic — non-byte
   words in beef interior/off-chain tail pass framing (quantified law
   covers plain path only).
4. **`coinsRemoved` is validation-only:** consumed inputs leave the live
   set regardless (`overlay_validate.bend:231-239`); removal list
   doesn't drive removal; retain∩remove overlap allowed (recorded).
5. **Name-strength inconsistency:** core uses full BRC-87 `tm_name_ok`,
   sync token-shape uses prefix-only check, signed path full again;
   dead weak helper `admittance_topic_ok` has no caller.
6. SHIP `Brc88Public` profile unsupported (owner-self/SDK-anyone only) —
   adjacent-BRC limitation, recorded for completeness.

## 6. Verdict

**Delivered-bounded pure framing + admittance-shape + SPV-bound
single-topic transition boundary; not a BRC-22 node, endpoint, or wire
implementation.** Body forms, `tm_` grammar, admittance invariants, and
the verified transition are implemented and evidenced (stub contract
lanes bound; stronger compiled transition/SPV lanes exist uncited).
HTTP, routing, decisions, persistence, and notifications are host
duties. `fully_conformant: false` is the correct reading.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite the compiled `verified_lookup` submit cases + `topic_state`/
  `live_positions` suites in clause 22 evidence.
- Close the length-prefixed byte-domain hole (check interior octets);
  add quantified law for `apply_live_transition` invariants.
