# BRC-231: Binary Encoding for the Message Relay Interface — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0231.md` (30 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `106b5901b0dff98fc50c59b0ed522e71d3a7c600502de0c7f2d12858e33ac885`.
  Depends on BRC-33 endpoints/auth/semantics, 17.)
- **Normative dependencies read:** BRC-33 relay (doc 0033 — JSON profile
  validators in same module, distinct decisions §2), DAG-CBOR spec.
- **Bend modules reviewed:** `pkgs/protocols/relay.bend`
  (`brc231_send_decision :1304`, `brc231_list_entry_decision :1278`,
  `brc231_ack_decision :1368` — verified). Module: no CBOR/JSON parser
  (`:70-74`).
- **Review date / mode:** 2026-12-09; inspection only (direct after subagent stall). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**field-shape validators only; no CBOR wire implementation, validated:false accurate**).

## 1. What the BRC requires

Endpoints/auth/semantics BRC-33; CBOR request answered CBOR, JSON in JSON;
each JSON object → DAG-CBOR map same keys (17). `POST /sendMessage`
`{message:{recipient:bstr(33),messageBox:tstr,body:bstr}}` resp
`{status:tstr,messageId:tstr}` (21). listMessages resp
`messages[]:{messageId:tstr,body:bstr,sender:bstr(33)}` (22).
acknowledgeMessage `{messageIds:[tstr]}` resp `{status}` (23).
recipient/sender 33B compressed keys; body opaque delivered as submitted (25).

Spec pins no other fields — everything else (limits, auth, storage) is
BRC-33's.

## 2. Bend implementation map

| Requirement | Bend disposition (`relay.bend`) | Notes |
|---|---|---|
| Send fields | `brc231_send_decision :1304` (verified): recipient hex→33B+parity (`:339-347`), box 1..128 no-controls (`:433-434`), body nonempty ≤4MiB (`:444-457`) | Types match table; bounds ts-stack local (ledger `:143-146`) |
| List entry | `brc231_list_entry_decision :1278` (verified): id tstr ≤256 (`:463-464`), sender compressed boundary, body boundary (`:1262-1271`) | No messageId on send-op decision (by design — server mint at 0033:103) |
| Ack | `brc231_ack_decision :1368` (verified): 1..1000 ids ≤256B (`:1330-1339,491-500`), empty→BadMessageCount | Distinct from BRC-33 JSON integer ids (ledger `:70`) |
| CBOR encode/decode, Content-Type negotiation | **Absent:** "nothing here parses JSON or CBOR, no encoding invented" (`:70-84` header; ledger `:175-176`) | Wire format unimplemented |
| HTTPS / BRC-31 auth, mailbox store/delivery/ack-deletion, messageId generation | Absent ports/host (header `:70-81`) | Endpoints host-side |

## 3. Correctness argument

Record-level type/bound predicates correct for supplied typed fields
(hex-decoded 33B parity-only keys — note: length+parity, **not on-curve**
here; on-curve verifier exists elsewhere in relay module for identity-key
paths but send/list decisions use the compressed-shape boundary only).
DAG-CBOR canonicality (definite lengths, key ordering, no floats/indefinite)
has no codec to argue about.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed decisions + closed errors | No CBOR byte types |
| Vectors | 11 lanes send/entry/ack spec-derived verdicts (`relay/...:25-35`), runner executes entrypoints | Recorded, not re-run here |
| General proof | **No 231 law cited** (adjacent laws are BRC-33 JSON profile; quantified identity-key nonbyte law targets verify fns, labelled 34/231 but not decisions) | Zero direct proof tier |
| Kernel | `validated:false, quantified:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `231/cl-231-message` ("binary mailbox message and
acknowledgement record fields", `delivered-bounded`; assumption mailbox/
delivery adapters) accurate. Capabilities validated:false understates
existing lanes — fix flag, keep wire false.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wire absent** (main finding, §2): DAG-CBOR codec, Content-Type negotiation, HTTPS/BRC-31 auth, storage/delivery/ack-deletion, messageId minting.
2. Bounds (128B box/4MiB body/256B id/1000 ack) are ts-stack work limits adopted locally, not pinned by 231/33 (ledger `:143-146`) — label provenance.
3. Host: relay server, mailbox persistence, sender authentication.

## 6. Verdict

**Field-shape contract validators only.** Three binary-profile record
decisions match spec table types/boundaries; no wire CBOR implementation
and no direct law — `wire_compatible:false, validated:false` accurate for
whole-BRC purposes (validated flag itself stale vs lanes).

## 7. Suggested follow-ups (separate tasks, not done here)

- Add DAG-CBOR codec adapter-side with round-trip lanes; bind 231 laws for decisions.
- Correct validated flag in capabilities record.
